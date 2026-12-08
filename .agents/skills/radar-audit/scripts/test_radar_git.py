#!/usr/bin/env python3
import base64
import hashlib
import importlib.util
import io
import itertools
import json
import os
from pathlib import Path
import subprocess
import tarfile
import zipfile

import pytest

spec = importlib.util.spec_from_file_location("radar_git", Path(__file__).with_name("radar_git.py"))
rg = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rg)

TICK = itertools.count()
GUARD = "export function act(page) {\n  return unguardedEvaluate(page);\n}\n"
BASE_ENV = {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_SYSTEM": os.devnull,
            "GIT_AUTHOR_NAME": "Ada Human", "GIT_AUTHOR_EMAIL": "ada@example.org",
            "GIT_COMMITTER_NAME": "Ada Human", "GIT_COMMITTER_EMAIL": "ada@example.org"}


def g(repo, *args, input=None):
    n = next(TICK)
    when = f"2026-01-{1 + n // 24:02d}T{n % 24:02d}:00:00+0000"
    env = {**BASE_ENV, "GIT_AUTHOR_DATE": when, "GIT_COMMITTER_DATE": when}
    return subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, text=True,
                          input=input, env=env).stdout.strip()


def init(tmp_path, name="repo"):
    repo = tmp_path / name
    repo.mkdir()
    g(repo, "init", "-q", "-b", "main")
    return repo


def commit(repo, files=None, message="change"):
    for path, text in (files or {}).items():
        target = repo / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text)
    g(repo, "add", "-A")
    g(repo, "commit", "-q", "--allow-empty", "-m", message)
    return g(repo, "rev-parse", "HEAD")


def run(tmp_path, *argv):
    name = f"r{next(TICK)}"
    code = rg.main([*argv, "--out", str(tmp_path / "evidence"), "--name", name])
    receipt = json.loads((tmp_path / "evidence" / f"{name}.json").read_text())
    assert receipt["exit"] == code and receipt["schema"] == rg.SCHEMA and receipt["captured_utc"]
    assert "summary" in receipt
    return receipt


def test_commit_reports_identity_trailers_and_marker_leads(tmp_path):
    repo = init(tmp_path)
    sha = commit(repo, {"a.py": "x\n"}, "Add parser\n\nCo-authored-by: Claude <noreply@anthropic.com>")
    receipt = run(tmp_path, "commit", "--repo", str(repo), sha[:10])
    info = receipt["result"]["commits"][0]
    assert info["sha"] == sha and info["author"]["email"] == "ada@example.org"
    assert {"key": "Co-authored-by", "value": "Claude <noreply@anthropic.com>"} in info["trailers"]
    assert any("Claude" in lead["line"] for lead in info["marker_leads"])
    assert receipt["repository"]["is_shallow"] is False
    failed = run(tmp_path, "commit", "--repo", str(repo), "f" * 40)
    assert failed["exit"] == 1 and "not a commit" in failed["error"]


def test_parent_diff_shows_a_path_the_parent_lacks(tmp_path):
    repo = init(tmp_path)
    commit(repo, {"a.py": "x\n"})
    child = commit(repo, {"lib/bridge.js": "return arr[index];\n"})
    receipt = run(tmp_path, "parent-diff", "--repo", str(repo), "--path", "lib/bridge.js", child)
    path = receipt["result"]["comparisons"][0]["paths"][0]
    assert path["in_parent"] is False and path["in_child"] is True and path["changed"] is True
    assert "arr[index]" in (tmp_path / "evidence" / receipt["raw"]["path"]).read_text()


def test_landing_separates_members_merges_squashes_and_branches(tmp_path):
    repo = init(tmp_path)
    base = commit(repo, {"readme": "0\n"})
    g(repo, "switch", "-q", "-c", "feature")
    member = commit(repo, {"f.py": "check = False\n"}, "member")
    g(repo, "switch", "-q", "main")
    direct = commit(repo, {"other": "1\n"}, "direct")
    g(repo, "merge", "-q", "--no-ff", "-m", "merge feature", "feature")
    merge = g(repo, "rev-parse", "HEAD")
    g(repo, "switch", "-q", "-c", "feature2", base)
    squashed = commit(repo, {"g.py": "squash me\n"}, "squashed member")
    g(repo, "switch", "-q", "main")
    g(repo, "merge", "-q", "--squash", "feature2")
    g(repo, "commit", "-q", "-m", "squash feature2")
    squash = g(repo, "rev-parse", "HEAD")
    g(repo, "switch", "-q", "-c", "release", base)
    g(repo, "cherry-pick", member)
    picked = g(repo, "rev-parse", "HEAD")

    via_merge = run(tmp_path, "landing", "--repo", str(repo), "--branch", "main", member)["result"]["branches"][0]
    assert via_merge["on_first_parent"] is False
    assert via_merge["ancestry_landing"]["sha"] == merge and via_merge["ancestry_landing"]["first_parent_contains"] is False
    on_main = run(tmp_path, "landing", "--repo", str(repo), "--branch", "main", direct)["result"]["branches"][0]
    assert on_main["on_first_parent"] is True and on_main["ancestry_landing"] is None
    via_squash = run(tmp_path, "landing", "--repo", str(repo), "--branch", "main", "--path", "g.py",
                     squashed)["result"]["branches"][0]
    assert via_squash["ancestry_landing"] is None and via_squash["content_landing"][0]["landing"]["sha"] == squash
    both = run(tmp_path, "landing", "--repo", str(repo), "--branch", "main", "--branch", "release",
               "--path", "f.py", member)["result"]["branches"]
    assert both[1]["ancestry_landing"] is None and both[1]["content_landing"][0]["landing"]["sha"] == picked


def test_releases_report_boundaries_per_line_by_ancestry_and_content(tmp_path):
    repo = init(tmp_path)
    first = commit(repo, {"f.py": "open\n"})
    g(repo, "tag", "v1.0.0")
    fix = commit(repo, {"f.py": "open\nguard()\n"}, "fix")
    g(repo, "tag", "v1.1.0")
    commit(repo, {"g.py": "later\n"})
    g(repo, "tag", "-a", "v1.2.0-beta.1", "-m", "beta")
    g(repo, "switch", "-q", "-c", "old", first)
    commit(repo, {"h.py": "x\n"})
    g(repo, "tag", "v0.9.0")
    commit(repo, {"f.py": "open\nguard()\n"}, "backport")
    g(repo, "tag", "v0.9.1")
    result = run(tmp_path, "releases", "--repo", str(repo), "--commit", fix, "--path", "f.py",
                 "--pattern", r"guard\(\)", "--line-depth", "1")["result"]
    assert result["by_ancestry"]["1"] == {"tags": 3, "latest": "v1.2.0-beta.1", "first_with": "v1.1.0",
                                          "last_without": "v1.0.0", "unknown": [], "without_after_first": []}
    assert result["by_ancestry"]["0"]["first_with"] is None and result["by_ancestry"]["0"]["latest"] == "v0.9.1"
    assert result["by_content"]["0"] == {"tags": 2, "latest": "v0.9.1", "first_with": "v0.9.1",
                                         "last_without": "v0.9.0", "unknown": [], "without_after_first": []}
    assert {r["tag"]: r["prerelease"] for r in result["tags"]}["v1.2.0-beta.1"] is True
    assert result["pattern_check"]["parent_matches"] is False and "warning" not in result["pattern_check"]
    loose = run(tmp_path, "releases", "--repo", str(repo), "--commit", fix, "--path", "f.py",
                "--pattern", "open")["result"]["pattern_check"]
    assert loose["parent_matches"] is True and "isolate" in loose["warning"]


def test_prereleases_precede_the_final_tag_in_both_boundaries(tmp_path):
    repo = init(tmp_path)
    commit(repo, {"f.py": "old\n"})
    g(repo, "tag", "v3.13.0-beta.1")
    fix = commit(repo, {"f.py": "guard\n"}, "fix")
    for name in ("v3.13.0rc10", "v3.13.0", "v3.13.0rc2"):
        g(repo, "tag", name)
    result = run(tmp_path, "releases", "--repo", str(repo), "--commit", fix, "--path", "f.py")["result"]
    for method in ("by_ancestry", "by_content"):
        line = result[method]["3.13"]
        assert (line["last_without"], line["first_with"], line["latest"]) == (
            "v3.13.0-beta.1", "v3.13.0rc2", "v3.13.0")


def test_carriers_keep_every_commit_of_a_shared_tree_moves_and_unreachable_objects(tmp_path):
    repo = init(tmp_path)
    commit(repo, {"readme": "0\n"})
    origin = commit(repo, {"src/guard.ts": GUARD}, "add guard")
    blob = g(repo, "rev-parse", f"{origin}:src/guard.ts")
    tree = g(repo, "rev-parse", f"{origin}^{{tree}}")
    twin = g(repo, "commit-tree", tree, "-p", f"{origin}^", "-m", "same tree, other commit")
    g(repo, "update-ref", "refs/pull/7/head", twin)
    dangling = g(repo, "commit-tree", tree, "-m", "pre-force-push\n\nCo-authored-by: Claude <noreply@anthropic.com>")
    after = commit(repo, {"src/other.ts": "x\n"}, "unrelated")
    (repo / "src" / "nav").mkdir()
    g(repo, "mv", "src/guard.ts", "src/nav/guard.ts")
    moved = commit(repo, message="move")
    edited = commit(repo, {"src/nav/guard.ts": GUARD + "// tidy\n"}, "edit")

    result = run(tmp_path, "carriers", "--repo", str(repo), "--blob", blob)["result"]
    found = {r["commit"] for r in result["carriers"]}
    assert found == {origin, twin, dangling, after, moved}
    assert result["paths"]["discovered"] == ["src/guard.ts", "src/nav/guard.ts"]
    assert set(result["commits_by_root_tree"][tree]) == {origin, twin, dangling}
    lost = next(r for r in result["carriers"] if r["commit"] == dangling)
    assert lost["reachable"] is False and lost["marker_leads"]
    assert result["universe"]["unreachable"] == 1 and result["completeness"]["complete_for_local_objects"] is True

    by_pattern = run(tmp_path, "carriers", "--repo", str(repo), "--blob", blob, "--pattern",
                     r"unguardedEvaluate\(page\)")["result"]
    assert edited in {r["commit"] for r in by_pattern["carriers"] if r["match"] == "pattern"}


def test_carriers_mark_a_shallow_clone_incomplete(tmp_path):
    repo = init(tmp_path)
    origin = commit(repo, {"src/guard.ts": GUARD})
    commit(repo, {"b": "1\n"})
    blob = g(repo, "rev-parse", f"{origin}:src/guard.ts")
    shallow = tmp_path / "shallow"
    g(tmp_path, "clone", "-q", "--depth", "1", f"file://{repo}", str(shallow))
    result = run(tmp_path, "carriers", "--repo", str(shallow), "--blob", blob)["result"]
    assert result["completeness"]["complete_for_local_objects"] is False
    assert any("shallow" in limit for limit in result["completeness"]["limits"])


def test_carriers_work_in_a_blobless_clone_without_fetching(tmp_path):
    repo = init(tmp_path)
    origin = commit(repo, {"src/guard.ts": GUARD, "big.txt": "data\n" * 100})
    later = commit(repo, {"big.txt": "other\n" * 100})
    blob = g(repo, "rev-parse", f"{origin}:src/guard.ts")
    g(repo, "config", "uploadpack.allowfilter", "true")
    partial = tmp_path / "partial.git"
    g(tmp_path, "clone", "-q", "--bare", "--filter=blob:none", f"file://{repo}", str(partial))
    receipt = run(tmp_path, "carriers", "--repo", str(partial), "--blob", blob)
    assert receipt["repository"]["partial_filter"] == "blob:none"
    assert {r["commit"] for r in receipt["result"]["carriers"]} == {origin, later}
    pattern = run(tmp_path, "carriers", "--repo", str(partial), "--path", "src/guard.ts", "--pattern", "unguarded")
    assert pattern["result"]["completeness"]["complete_for_local_objects"] is False
    assert pattern["result"]["unreadable_blobs"] == [blob]


def partial_clone(tmp_path, repo, name="partial.git"):
    g(repo, "config", "uploadpack.allowfilter", "true")
    g(repo, "config", "uploadpack.allowanysha1inwant", "true")
    target = tmp_path / name
    g(tmp_path, "clone", "-q", "--bare", "--filter=blob:none", f"file://{repo}", str(target))
    return target


def test_unreadable_versions_are_unknown_not_absent_and_fetch_is_opt_in(tmp_path, monkeypatch):
    repo = init(tmp_path)
    commit(repo, {"f.py": "open\n"})
    g(repo, "tag", "v1.0.0")
    fix = commit(repo, {"f.py": "open\nguard()\n"}, "fix")
    g(repo, "tag", "v1.1.0")
    commit(repo, {"g.py": "1\n"})
    g(repo, "tag", "v1.2.0")
    partial = partial_clone(tmp_path, repo)
    monkeypatch.setitem(rg.ENV, "GIT_NO_LAZY_FETCH", "1")
    monkeypatch.setattr(rg, "LOCAL", {})
    monkeypatch.setattr(rg, "FETCH_MISSING", False)
    blind = run(tmp_path, "releases", "--repo", str(partial), "--commit", fix, "--path", "f.py",
                "--pattern", r"guard\(\)", "--line-depth", "1")["result"]["by_content"]["1"]
    assert blind["first_with"] is None and blind["last_without"] is None
    assert blind["unknown"] == ["v1.0.0", "v1.1.0", "v1.2.0"]
    diff = run(tmp_path, "parent-diff", "--repo", str(partial), "--path", "f.py", fix)["result"]["comparisons"][0]
    assert diff["diff_unavailable"] is True and diff["paths"][0]["changed"] is True
    fetched = run(tmp_path, "releases", "--repo", str(partial), "--fetch-missing", "--commit", fix, "--path", "f.py",
                  "--pattern", r"guard\(\)", "--line-depth", "1")["result"]["by_content"]["1"]
    assert fetched["first_with"] == "v1.1.0" and fetched["last_without"] == "v1.0.0" and fetched["unknown"] == []
    shared = tmp_path / ".ai-slop" / "state" / "repos" / "product"
    shared.parent.mkdir(parents=True)
    g(tmp_path, "clone", "-q", "--bare", str(repo), str(shared))
    refused = run(tmp_path, "commit", "--repo", str(shared), "--fetch-missing", fix)
    assert refused["exit"] == 1 and "scratch clone" in refused["error"]


def test_github_queries_are_read_only_and_bind_pr_disclosures(tmp_path, monkeypatch):
    calls = []
    sha = "a" * 40

    def fake(argv, lines=False):
        calls.append(argv)
        path = argv[1] if argv[1] != "-X" else argv[3]
        if path.endswith("/pulls") and "/commits/" in path:
            return [{"number": 13719}]
        if path.endswith("/pulls/13719"):
            return {"title": "Fix gateway path", "state": "closed", "merged_at": "2026-02-12T00:00:00Z",
                    "merge_commit_sha": "b" * 40, "base": {"ref": "main"}, "head": {"ref": "codex/an-07"},
                    "user": {"login": "maintainer"}, "body": "AI-assisted: yes\nModel: GPT-5.3-Codex"}
        if path.endswith("/pulls/13719/commits"):
            return [{"sha": sha, "login": "maintainer", "author": {"name": "M"},
                     "message": "Guard raw path\n\nGenerated by staged fix workflow."}]
        if path.endswith("security-advisories"):
            return [{"ghsa_id": "GHSA-w8jc-g24h-crhw", "cve_id": None, "summary": "ls_remote residual",
                     "published_at": "2026-09-30T00:00:00Z", "withdrawn_at": None}]
        if path == "advisories":
            return []
        raise AssertionError(argv)

    monkeypatch.setattr(rg, "run_gh", fake)
    pr = run(tmp_path, "github", "pr", "--slug", "openclaw/openclaw", "--commit", sha)
    pull = pr["result"]["pulls"][0]
    assert pull["members"][0]["sha"] == sha and pull["merge_commit_sha"] == "b" * 40
    assert any("GPT-5.3-Codex" in lead["line"] for lead in pull["body_leads"])
    assert json.loads((tmp_path / "evidence" / pr["raw"]["path"]).read_text())["pulls/13719"]["head"]["ref"] == "codex/an-07"
    advisories = run(tmp_path, "github", "advisories", "--slug", "gitpython-developers/GitPython",
                     "--package", "pip:GitPython")
    assert advisories["result"]["repository_advisories"][0]["ghsa_id"] == "GHSA-w8jc-g24h-crhw"
    assert all(a[0] == "api" and "POST" not in a and "PATCH" not in a for a in calls)


def tarball(members, mode="w:gz"):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode=mode) as archive:
        for name, data in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


def test_cve_history_recovers_original_claim_and_replacement_ids(tmp_path, monkeypatch):
    identifier = "CVE-2025-0123"
    first, last = "a" * 40, "b" * 40
    date = "2026-08-25T00:00:00Z"
    commits = [{"sha": last, "date": "2026-09-01T00:00:00Z"}, {"sha": first, "date": date}]
    issuer = {"orgId": "test-issuer"}
    replacements = ["CVE-2025-10001", "CVE-2025-10002"]
    records = {}
    for sha, state, fields in [(first, "PUBLISHED", {"references": [{"url": "https://example.org/original"}]}),
                               (last, "REJECTED", {"replacedBy": replacements,
                                                  "rejectedReasons": [{"lang": "en", "value": "Duplicate."}]})]:
        record = {"cveMetadata": {"cveId": identifier, "state": state},
                  "containers": {"cna": {"providerMetadata": issuer, **fields}}}
        records[sha] = (json.dumps(record, indent=2) + "\n").encode()

    def index(argv, lines):
        assert lines and "--paginate" in argv and f"path=cves/2025/0xxx/{identifier}.json" in argv
        assert "until=2026-11-29T00:00:00+00:00" in argv
        return commits

    monkeypatch.setattr(rg, "run_gh", index)
    monkeypatch.setattr(rg, "FETCH", lambda url: records[url.split("/")[5]])
    args = ("cve-history", identifier.lower(), "--until", "2026-11-29T00:00:00Z")
    receipt = run(tmp_path, *args)
    assert receipt["exit"] == 0
    old, new = receipt["result"]["revisions"]
    assert old["state"] == "PUBLISHED" and old["references"][0]["url"].endswith("/original")
    assert new["state"] == "REJECTED" and new["replacedBy"] == replacements
    assert new["rejectedReasons"][0]["value"] == "Duplicate."
    raw = receipt["result"]["original_records"]
    for rev in (old, new):
        data = raw[rev["archive_commit"]].encode()
        assert data == records[rev["archive_commit"]] and hashlib.sha256(data).hexdigest() == rev["sha256"]
    records[last] = records[last].replace(identifier.encode(), b"CVE-2025-0999")
    assert "another CVE" in run(tmp_path, *args)["error"]
    commits[:] = [{"sha": last, "date": "2026-11-29T00:00:01Z"}]
    assert "out-of-window" in run(tmp_path, *args)["error"]
    commits.clear()
    assert "no archive revisions" in run(tmp_path, *args)["error"]
    assert "timezone" in run(tmp_path, "cve-history", identifier, "--until", "2026-11-29")["error"]


def test_artifact_verifies_digests_and_finds_members(tmp_path, monkeypatch):
    sdist = tarball({"pkg-1.0/server/key-server/app/config.py": b'cors_origins = ["*"]\n',
                     "pkg-1.0/README": b"hi\n"})
    wheel = io.BytesIO()
    with zipfile.ZipFile(wheel, "w") as archive:
        archive.writestr("pkg/__init__.py", "")
    gem = tarball({"data.tar.gz": tarball({"lib/bsv/wallet_interface/wallet_client.rb":
                                           b"def acquire_certificate\n  store\nend\n"}),
                   "metadata.gz": b""}, mode="w")
    npm = tarball({"package/index.js": b"module.exports = 1\n"})
    crate = tarball({"demo-crate-0.2.6/.cargo_vcs_info.json": b"{}"})
    urls = {
        "https://crates.io/api/v1/crates/Demo_Crate/0.2.6": json.dumps({"version": {
            "crate": "demo-crate", "num": "0.2.6", "checksum": hashlib.sha256(crate).hexdigest(),
            "created_at": "2026-07-10T15:16:37Z"}}).encode(),
        "https://static.crates.io/crates/demo-crate/demo-crate-0.2.6.crate": crate,
        "https://pypi.org/pypi/pkg/1.0/json": json.dumps({"urls": [
            {"filename": "pkg-1.0.tar.gz", "url": "https://files/pkg-1.0.tar.gz", "packagetype": "sdist",
             "digests": {"sha256": hashlib.sha256(sdist).hexdigest()}},
            {"filename": "pkg-1.0-py3-none-any.whl", "url": "https://files/pkg.whl", "packagetype": "bdist_wheel",
             "digests": {"sha256": "0" * 64}}]}).encode(),
        "https://files/pkg-1.0.tar.gz": sdist, "https://files/pkg.whl": wheel.getvalue(),
        "https://rubygems.org/api/v2/rubygems/bsv-sdk/versions/0.7.0.json":
            json.dumps({"sha": hashlib.sha256(gem).hexdigest(), "platform": "ruby"}).encode(),
        "https://rubygems.org/downloads/bsv-sdk-0.7.0.gem": gem,
        "https://registry.npmjs.org/@scope%2Flib/1.2.3": json.dumps({"dist": {
            "tarball": "https://registry/lib-1.2.3.tgz",
            "integrity": "sha512-" + base64.b64encode(hashlib.sha512(npm).digest()).decode()}}).encode(),
        "https://registry/lib-1.2.3.tgz": npm,
    }
    monkeypatch.setattr(rg, "FETCH", lambda url: urls[url])
    dest = tmp_path / "scratch" / "downloads"
    pypi = run(tmp_path, "artifact", "--registry", "pypi", "--package", "pkg", "--version", "1.0",
               "--dest", str(dest), "--glob", "*/server/*", "--pattern", r"cors_origins")["result"]
    sdist_row, wheel_row = pypi["versions"][0]["files"]
    assert sdist_row["digest_ok"] is True and wheel_row["digest_ok"] is False
    assert sdist_row["glob_matches"] == ["pkg-1.0/server/key-server/app/config.py"]
    assert sdist_row["pattern_matches"][0]["lines"] == [1] and (dest / "pkg-1.0.tar.gz").read_bytes() == sdist
    gem_row = run(tmp_path, "artifact", "--registry", "rubygems", "--package", "bsv-sdk", "--version", "0.7.0",
                  "--dest", str(dest), "--glob", "lib/bsv/wallet_interface/*")["result"]["versions"][0]["files"][0]
    assert gem_row["digest_ok"] and gem_row["glob_matches"] == ["lib/bsv/wallet_interface/wallet_client.rb"]
    npm_row = run(tmp_path, "artifact", "--registry", "npm", "--package", "@scope/lib", "--version", "1.2.3",
                  "--dest", str(dest))["result"]["versions"][0]["files"][0]
    assert npm_row["digest_ok"] and npm_row["members_total"] == 1
    crate_row = run(tmp_path, "artifact", "--registry", "crates.io", "--package", "Demo_Crate", "--version", "0.2.6",
                    "--dest", str(dest), "--glob", "*/.cargo_vcs_info.json")["result"]["versions"][0]["files"][0]
    assert crate_row["digest_ok"] and crate_row["published"] == "2026-07-10T15:16:37Z"
    assert crate_row["glob_matches"] == ["demo-crate-0.2.6/.cargo_vcs_info.json"]


def test_parent_diff_detects_renames_and_config_only_commits(tmp_path):
    repo = init(tmp_path)
    commit(repo, {"src/old.py": "def parse(x):\n    return eval(x)\n"}, "origin")
    g(repo, "mv", "src/old.py", "src/new.py")
    moved = commit(repo, message="refactor: move parser")
    diff_move = run(tmp_path, "parent-diff", "--repo", str(repo), moved)["result"]["comparisons"][0]
    assert any(r["old_path"] == "src/old.py" and r["new_path"] == "src/new.py" and r["similarity"] == 100 for r in diff_move["renames"])
    assert diff_move["only_non_attributable_config_paths"] is False

    cfg = commit(repo, {"CLAUDE.md": "# Instructions\n", ".cursorrules": "strict\n"}, "chore: add agent docs")
    diff_cfg = run(tmp_path, "parent-diff", "--repo", str(repo), cfg)["result"]["comparisons"][0]
    assert diff_cfg["only_non_attributable_config_paths"] is True


def test_disclosure_convention_and_verify_bic_catch_all_fp_traps(tmp_path):
    repo = init(tmp_path)

    def dated_commit(files, message, when, author_name="Ada Human", author_email="ada@example.org"):
        for path, text in files.items():
            target = repo / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(text)
        g(repo, "add", "-A")
        env = {
            **BASE_ENV,
            "GIT_AUTHOR_NAME": author_name, "GIT_AUTHOR_EMAIL": author_email,
            "GIT_COMMITTER_NAME": author_name, "GIT_COMMITTER_EMAIL": author_email,
            "GIT_AUTHOR_DATE": when, "GIT_COMMITTER_DATE": when,
        }
        subprocess.run(["git", "-C", str(repo), "commit", "-q", "--allow-empty", "-m", message], check=True, env=env)
        return g(repo, "rev-parse", "HEAD")

    # 1. Pre-AI-era commit (2020)
    old_bic = dated_commit({"app.py": "def run(x): return eval(x)\n"}, "feat: initial eval", "2020-05-01T12:00:00+0000")
    dc_none = run(tmp_path, "disclosure-convention", "--repo", str(repo), "--commit", old_bic)["result"]
    assert dc_none["disclosure_convention"] == "CONVENTION_NOT_OBSERVED"

    # 2. Policy file commit (CONFIG_ONLY_COMMIT + POLICY_MENTIONS_AI)
    cfg_sha = dated_commit({"CLAUDE.md": "Use strict review.\n"}, "docs: add CLAUDE.md", "2025-06-01T12:00:00+0000")
    dc_pol = run(tmp_path, "disclosure-convention", "--repo", str(repo), "--commit", cfg_sha)["result"]
    assert dc_pol["disclosure_convention"] == "POLICY_MENTIONS_AI" and "CLAUDE.md" in dc_pol["policy_files"]
    v_cfg = run(tmp_path, "verify-bic", "--repo", str(repo), cfg_sha)["result"]
    assert "CONFIG_ONLY_COMMIT" in {t["code"] for t in v_cfg["fp_traps"]}

    # 3. Pure rename + AI fix (FIX_ONLY_AI_MARKER + PURE_RENAME_OR_MOVE + UNRELEASED_VULNERABLE_WINDOW)
    (repo / "pkg").mkdir()
    g(repo, "mv", "app.py", "pkg/app.py")
    rename_sha = dated_commit({}, "refactor: move app", "2026-01-10T12:00:00+0000")
    fix_sha = dated_commit(
        {"pkg/app.py": "def run(x): return int(x)\n"},
        "fix: block eval\n\nCo-authored-by: Claude <noreply@anthropic.com>",
        "2026-01-12T12:00:00+0000",
    )
    g(repo, "tag", "v1.0.0")  # Tag contains both rename_sha and fix_sha -> UNRELEASED_VULNERABLE_WINDOW

    v_rename = run(tmp_path, "verify-bic", "--repo", str(repo), "--fix", fix_sha, rename_sha)["result"]
    trap_codes = {t["code"] for t in v_rename["fp_traps"]}
    assert {"PURE_RENAME_OR_MOVE", "FIX_ONLY_AI_MARKER", "UNRELEASED_VULNERABLE_WINDOW"} <= trap_codes
    assert v_rename["disclosure"]["disclosure_convention"] == "CONVENTION_PRESENT_UNUSED"
    assert v_rename["identity_class"] == "HUMAN"

    # 4. Pre-AI-era + FIX_PREDATES_BIC + BIC_EQUALS_FIX + ANACHRONISTIC_MARKER
    v_old = run(tmp_path, "verify-bic", "--repo", str(repo), old_bic)["result"]
    assert "PRE_AI_ERA_COMMIT" in {t["code"] for t in v_old["fp_traps"]}

    v_eq = run(tmp_path, "verify-bic", "--repo", str(repo), "--fix", fix_sha, fix_sha)["result"]
    assert "BIC_EQUALS_FIX" in {t["code"] for t in v_eq["fp_traps"]}

    v_rev = run(tmp_path, "verify-bic", "--repo", str(repo), "--fix", old_bic, fix_sha)["result"]
    assert "FIX_PREDATES_BIC" in {t["code"] for t in v_rev["fp_traps"]}

    anach = dated_commit(
        {"pkg/anach.py": "x = 1\n"},
        "feat: old\n\nCo-authored-by: Claude <noreply@anthropic.com>",
        "2023-01-01T12:00:00+0000",
    )
    v_anach = run(tmp_path, "verify-bic", "--repo", str(repo), anach)["result"]
    assert "ANACHRONISTIC_MARKER" in {t["code"] for t in v_anach["fp_traps"]}

    # 5. Merge carrier detection
    g(repo, "switch", "-q", "-c", "side", old_bic)
    dated_commit({"side.txt": "side\n"}, "side work", "2026-02-01T12:00:00+0000")
    g(repo, "switch", "-q", "main")
    g(repo, "merge", "-q", "--no-ff", "-m", "merge side", "side")
    merge_sha = g(repo, "rev-parse", "HEAD")
    v_merge = run(tmp_path, "verify-bic", "--repo", str(repo), merge_sha)["result"]
    assert "MERGE_CARRIER" in {t["code"] for t in v_merge["fp_traps"]}

    # 6. carriers --reachable-only excludes dangling commits cleanly
    tree = g(repo, "rev-parse", f"{fix_sha}^{{tree}}")
    dangling = g(repo, "commit-tree", tree, "-m", "dangling")
    blob = g(repo, "rev-parse", f"{fix_sha}:pkg/app.py")
    reach_only = run(tmp_path, "carriers", "--repo", str(repo), "--blob", blob, "--reachable-only")["result"]
    assert dangling not in {r["commit"] for r in reach_only["carriers"]}
    assert fix_sha in {r["commit"] for r in reach_only["carriers"]}


def test_git_session_commit_notes_merge_decomposition_and_no_patch(tmp_path):
    repo = init(tmp_path)
    base = commit(repo, {"app.py": "x = 1\n"}, "init")

    # 1. Commit with clean message + Qwen Code attribution ONLY in refs/notes/ai-attribution
    qwen_sha = commit(repo, {"qwen.py": "def run(): return 1\n"}, "feat: add runner")
    g(repo, "notes", "--ref=refs/notes/ai-attribution", "add", "-m", "AI-Attribution: Qwen Code", qwen_sha)

    # 2. Feature branch with AI commit merged via --no-ff
    g(repo, "switch", "-q", "-c", "ai-feat", base)
    member_sha = commit(
        repo,
        {"feat.py": "def unsafe(x): return eval(x)\n"},
        "feat: eval helper\n\nCo-authored-by: Claude <noreply@anthropic.com>",
    )
    g(repo, "switch", "-q", "main")
    g(repo, "merge", "-q", "--no-ff", "-m", "Merge PR #99", "ai-feat")
    merge_sha = g(repo, "rev-parse", "HEAD")

    # Test persistent GitSession, commit_notes, ai_commit_index, disclosure_convention_fast
    with rg.GitSession(repo) as sess:
        qinfo = sess.commit_info(qwen_sha)
        assert any(h["tool"] == "qwen_code" and h["attributable"] for h in qinfo["attributable_markers"])
        assert any(n["ref"] == "refs/notes/ai-attribution" for n in qinfo["git_notes"])
        _ts_list, entries = sess.ai_commit_index()
        assert any(e["sha"] == member_sha for e in entries)
        disc = sess.disclosure_convention_fast(qwen_sha, "2026-01-15T00:00:00Z")
        assert disc["disclosure_convention"] == "CONVENTION_PRESENT_UNUSED"
        assert len(disc["witness_commits"]) >= 1

    # Test merge decomposition
    members = rg.decompose_merge_members(repo, merge_sha, paths=["feat.py"])
    assert len(members) == 1 and members[0]["sha"] == member_sha
    assert any(h["tool"] == "claude_code" for h in members[0]["attributable_markers"])

    # Test parent-diff --no-patch
    pd_rec = run(tmp_path, "parent-diff", "--repo", str(repo), "--no-patch", member_sha)
    comp = pd_rec["result"]["comparisons"][0]
    assert pd_rec.get("raw", "") == ""
    assert any(p["path"] == "feat.py" and p["changed"] for p in comp["paths"])


def test_anti_attribution_policy_squash_analysis_and_extended_identity(tmp_path):
    repo = init(tmp_path)
    commit(
        repo,
        {
            ".claude/settings.json": '{"includeCoAuthoredBy": false}\n',
            "src/a.py": "x = 1\n",
        },
        "init",
    )
    pol = rg.detect_anti_attribution_policy(repo, ref="HEAD")
    assert pol["suppressed"] is True
    assert any(d["path"] == ".claude/settings.json" for d in pol["directives"])

    # Universal AI squash vs mixed AI squash
    univ = rg.analyze_squash_commit({
        "parents": ["a" * 40],
        "subject": "fix: guard routes (#12)",
        "message": "fix: guard routes (#12)\n\n* part 1\n\nCo-authored-by: Claude <noreply@anthropic.com>\n\n* part 2\n\nCo-authored-by: Claude <noreply@anthropic.com>",
        "committer": {"email": "noreply@github.com", "date": "2026-03-01T00:00:00Z"},
        "author": {"name": "Ada", "email": "ada@corp.io", "date": "2026-03-01T00:00:00Z"},
        "identity_class": "HUMAN",
        "attributable_markers": [{"tool": "claude_code", "line": "Co-authored-by: Claude <noreply@anthropic.com>", "attributable": True}],
        "trailers": [],
    })
    assert univ["universal_ai_coverage"] is True
    assert univ["squash_kind"] == "UNIVERSAL_AI_SQUASH"

    mixed = rg.analyze_squash_commit({
        "parents": ["a" * 40],
        "subject": "feat: bundle (#13)",
        "message": "feat: bundle (#13)\n\n* part 1\n* part 2\n\nCo-authored-by: Copilot <175728472+Copilot@users.noreply.github.com>",
        "committer": {"email": "noreply@github.com", "date": "2026-03-01T00:00:00Z"},
        "author": {"name": "Ada", "email": "ada@corp.io", "date": "2026-03-01T00:00:00Z"},
        "identity_class": "HUMAN",
        "attributable_markers": [{"tool": "github_copilot", "line": "Co-authored-by: Copilot <175728472+Copilot@users.noreply.github.com>", "attributable": True}],
        "trailers": [],
    })
    assert mixed["universal_ai_coverage"] is False
    assert mixed["mixed_ai_human_squash"] is True
    assert mixed["squash_kind"] == "MIXED_AI_SQUASH"

    # Extended identity recovery via Signed-off-by trailer
    ext = rg.resolve_author_identity_extended(repo, {
        "identity_class": "PLACEHOLDER",
        "author": {"name": "ada", "email": "ada@localhost", "date": "2026-03-01T00:00:00Z"},
        "committer": {"name": "GitHub", "email": "noreply@github.com", "date": "2026-03-01T00:00:00Z"},
        "message": "feat: helper\n\nSigned-off-by: Ada Lovelace <ada@gatech.edu>",
    })
    assert ext["identity_class"] == "HUMAN"
    assert ext["resolved_via"] == "signed_off_by_trailer"



