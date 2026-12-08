#!/usr/bin/env python3
"""Comprehensive tests for fast deterministic analysis, blame-to-BIC tracing, hardened gates,
focus-router normalization, duplicate_tps cache invalidation, and cycle loop detection."""
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys

import pytest

REPO = Path(__file__).resolve().parents[2]
SCRIPTS = REPO / "scripts"
sys.path.insert(0, str(SCRIPTS))

import audit_record_gates as gates
import radar_case
import radar_fast_analyze as rfa
import radar_focus


def _git(repo: Path, *args: str, env_extra: dict | None = None) -> str:
    env = {
        **os.environ,
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_CONFIG_SYSTEM": os.devnull,
        "GIT_AUTHOR_NAME": "Ada Human",
        "GIT_AUTHOR_EMAIL": "ada@gatech.edu",
        "GIT_COMMITTER_NAME": "Ada Human",
        "GIT_COMMITTER_EMAIL": "ada@gatech.edu",
        **(env_extra or {}),
    }
    return subprocess.run(
        ["git", "-C", str(repo), *args], check=True, capture_output=True, text=True, env=env
    ).stdout.strip()


def _commit(repo: Path, files: dict[str, str], msg: str, when: str, author_name="Ada Human", author_email="ada@gatech.edu") -> str:
    for rel, content in files.items():
        target = repo / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    _git(repo, "add", "-A")
    _git(
        repo, "commit", "-q", "-m", msg,
        env_extra={
            "GIT_AUTHOR_NAME": author_name, "GIT_AUTHOR_EMAIL": author_email,
            "GIT_COMMITTER_NAME": author_name, "GIT_COMMITTER_EMAIL": author_email,
            "GIT_AUTHOR_DATE": when, "GIT_COMMITTER_DATE": when,
        },
    )
    return _git(repo, "rev-parse", "HEAD")


def test_triage_ledger_lossless_prioritization_and_tiering(tmp_path):
    ledger = tmp_path / "ledger.jsonl"
    rows = [
        {"class_id": "alias-tp", "status": "AI_ROOT_CAUSE", "repo": "acme/hot", "advisory_ids": ["GHSA-1111-2222-3333"]},
        {"class_id": "alias-open-hot", "status": "UNANALYZED", "repo": "acme/hot", "advisory_ids": ["CVE-2026-10001"]},
        {"class_id": "alias-open-old", "status": "UNANALYZED", "repo": "acme/legacy", "advisory_ids": ["CVE-2020-99999"]},
        {"class_id": "alias-open-kernel", "status": "PARTIALLY_ANALYZED", "repo": "git.kernel.org/pub/scm/linux/kernel/git/stable/linux", "advisory_ids": ["CVE-2026-20001"]},
        {"class_id": "alias-open-advdb", "status": "UNANALYZED", "repo": "pypa/advisory-database", "advisory_ids": ["GHSA-4444-5555-6666"]},
        {"class_id": "alias-folded", "status": "UNANALYZED", "repo": "acme/hot", "advisory_ids": ["CVE-2026-10001"], "duplicate_of_class_id": "alias-open-hot"},
    ]
    ledger.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
    census = tmp_path / "census.json"
    census.write_text(json.dumps({"per_repo": {"acme/hot": {"total": 100, "families": {"claude": {"marked": 25}}}}}), encoding="utf-8")
    months = tmp_path / "months.json"
    months.write_text(json.dumps({"months": {"CVE-2026-10001": "2026-06", "CVE-2020-99999": "2020-04"}}), encoding="utf-8")

    res = rfa.triage_ledger(ledger, census, months)
    assert res["triaged_open_cases"] == 4
    by_id = {item["class_id"]: item for item in res["items"]}
    assert by_id["alias-open-hot"]["tier"] == "TIER_1_HIGH_AI_SIGNAL"
    assert by_id["alias-open-old"]["tier"] == "TIER_4_PRE_AI_ERA_LOW_SIGNAL"
    assert by_id["alias-open-kernel"]["tier"] == "TIER_3_KERNEL_BULK"
    assert by_id["alias-open-advdb"]["tier"] == "TIER_5_NON_PRODUCT_OR_MISSING_REPO"
    # Highest priority must be first
    assert res["items"][0]["class_id"] == "alias-open-hot"


def test_blame_trace_sees_through_ai_rename_refactor_to_human_origin(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q", "-b", "main")
    human_origin = _commit(
        repo,
        {"src/auth.py": "def verify(token):\n    if token:\n        return eval(token)\n    return None\n"},
        "feat: add token verifier",
        "2021-04-01T12:00:00+0000",
    )
    # AI later renames the file without changing the vulnerable line
    (repo / "src" / "core").mkdir(parents=True)
    _git(repo, "mv", "src/auth.py", "src/core/auth.py")
    _git(
        repo, "commit", "-q", "-m", "refactor: relocate auth\n\nCo-authored-by: Claude <noreply@anthropic.com>",
        env_extra={"GIT_AUTHOR_DATE": "2026-01-10T12:00:00+0000", "GIT_COMMITTER_DATE": "2026-01-10T12:00:00+0000"},
    )
    fix = _commit(
        repo,
        {"src/core/auth.py": "def verify(token):\n    if token:\n        return str(token)\n    return None\n"},
        "fix: remove eval on token",
        "2026-02-01T12:00:00+0000",
    )
    trace = rfa.trace_fix_to_candidates(repo, fix)
    assert trace["candidates"][0]["sha"] == human_origin
    assert trace["any_candidate_has_ai_marker"] is False
    assert trace["all_candidates_pre_ai_era"] is True


def test_build_case_dossier_and_batch_dossiers_end_to_end(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q", "-b", "main")
    _commit(repo, {"server.py": "def handle(p):\n    return p\n"}, "init", "2025-01-01T12:00:00+0000")
    ai_bic = _commit(
        repo,
        {"server.py": "def handle(p):\n    return open(p).read()\n"},
        "feat: serve files\n\nCo-authored-by: Claude <noreply@anthropic.com>",
        "2026-01-15T12:00:00+0000",
    )
    _git(repo, "tag", "v1.0.0")
    fix = _commit(
        repo,
        {"server.py": "import os\ndef handle(p):\n    return open(os.path.basename(p)).read()\n"},
        "fix: prevent path traversal",
        "2026-02-15T12:00:00+0000",
    )
    _git(repo, "tag", "v1.0.1")

    run_dir = tmp_path / "run"
    case_dir = run_dir / "001"
    (case_dir / "inputs").mkdir(parents=True)
    (case_dir / "case.json").write_text(json.dumps({
        "class_id": "alias-demo-ai",
        "advisory_ids": ["GHSA-1234-5678-90ab"],
        "repo": "acme/demo",
        "cutoff": "2026-11-28T23:59:59Z",
    }), encoding="utf-8")
    adv_bytes = json.dumps({
        "ghsa_id": "GHSA-1234-5678-90ab",
        "published_at": "2026-02-20T00:00:00Z",
        "updated_at": "2026-02-20T00:00:00Z",
        "withdrawn_at": None,
        "references": [f"https://github.com/acme/demo/commit/{fix}"],
        "vulnerabilities": [{"vulnerable_version_range": "< 1.0.1", "first_patched_version": "1.0.1"}],
    }).encode("utf-8")
    (case_dir / "inputs/00-GHSA-1234-5678-90ab.json").write_bytes(adv_bytes)
    (case_dir / "inputs/SOURCES.json").write_text(json.dumps({
        "cutoff": "2026-11-28T23:59:59Z",
        "sources": [{
            "id": "GHSA-1234-5678-90ab",
            "retained": True,
            "file": "00-GHSA-1234-5678-90ab.json",
            "sha256": hashlib.sha256(adv_bytes).hexdigest(),
            "url": "https://api.github.com/advisories/GHSA-1234-5678-90ab",
        }],
    }), encoding="utf-8")

    dossier = rfa.build_case_dossier(case_dir, repo_path=repo)
    assert dossier["route_hint"] == "HIGH_PRIORITY_AI_CANDIDATE"
    assert dossier["git_forensics"]["blame_trace"]["candidates"][0]["sha"] == ai_bic
    assert dossier["git_forensics"]["bic_verification"]["suggested_ai_marker_state"] == "PRESENT"
    assert dossier["git_forensics"]["bic_verification"]["release_window"]["tags_shipping_vulnerable_only"] == 1
    assert (case_dir / "scratch/fast_dossier.json").is_file()

    batch = rfa.batch_dossiers([case_dir], workers=2, write_output=False)
    assert batch["succeeded"] == 1 and batch["failed"] == 0


def test_hardened_gates_eliminate_regex_and_prose_false_positives_and_catch_git_defects(tmp_path):
    # 1. Eliminate regex/prose FPs in review_signals & check_record_strict
    clean_not_ai = {
        "class_id": "alias-fp-check",
        "protocol_version": gates.CURRENT_PROTOCOL,
        "verdict": "NOT_AI",
        "advisory_ids": ["GHSA-1234-5678-90ab"],
        "advisory_disposition": "ACTIVE",
        "advisory_aliases": [{"id": "GHSA-1234-5678-90ab", "state": "ACTIVE"}],
        "introducer_sha": "a" * 40,
        "bic_granularity": "ATOMIC",
        "fix_sha": "b" * 40,
        "fix_granularity": "ATOMIC",
        "ai_marker": {"state": "ABSENT"},
        "fix_ai_marker": {"state": "ABSENT"},
        "identity_class": "HUMAN",
        "disclosure_convention": "CONVENTION_NOT_OBSERVED",
        "flip_condition": "A primary disclosure linking an AI tool to introducer_sha.",
        "impact": {"affected": "parser v1", "prerequisites": "untrusted input", "effect": "panic"},
        "evidence": (
            "rg -i 'co-authored-by|generated-with|claude|copilot|openai' returned 0 matches. "
            "The direct fix is authored by Joe Chen. Neither commit has Claude or Copilot metadata. "
            "An unclosed '{' triggered the panic; parent 12345678 still vulnerable; Fix 2 closes the residual."
        ),
    }
    assert gates.review_signals(clean_not_ai) == []
    assert gates.check_record_strict(clean_not_ai) == []

    # 2. Catch new git-level accuracy defects
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q", "-b", "main")
    base = _commit(repo, {"a.py": "x = 1\n"}, "base", "2020-01-01T12:00:00+0000")
    anach_ai = _commit(
        repo,
        {"a.py": "x = 2\n"},
        "feat: old\n\nCo-authored-by: Claude <noreply@anthropic.com>",
        "2023-06-01T12:00:00+0000",
    )
    cfg_only = _commit(
        repo,
        {"CLAUDE.md": "rules\n"},
        "docs: claude\n\nCo-authored-by: Claude <noreply@anthropic.com>",
        "2026-01-01T12:00:00+0000",
    )
    bot_commit = _commit(
        repo,
        {"a.py": "x = 3\n"},
        "feat: bot change",
        "2026-02-01T12:00:00+0000",
        author_name="claude[bot]",
        author_email="209825114+claude[bot]@users.noreply.github.com",
    )
    _git(repo, "switch", "-q", "-c", "feat", base)
    _commit(repo, {"b.py": "y = 1\n"}, "side", "2026-02-02T12:00:00+0000")
    _git(repo, "switch", "-q", "main")
    _git(repo, "merge", "-q", "--no-ff", "-m", "merge feat", "feat")
    merge_sha = _git(repo, "rev-parse", "HEAD")

    # Merge commit labeled ATOMIC
    merge_errs = gates.check_git_evidence({**clean_not_ai, "introducer_sha": merge_sha, "fix_sha": bot_commit}, repo)
    assert any("multi-parent merge commit" in e for e in merge_errs)

    # introducer_sha == fix_sha
    eq_errs = gates.check_git_evidence({**clean_not_ai, "introducer_sha": base, "fix_sha": base}, repo)
    assert any("introducer_sha equals fix_sha" in e for e in eq_errs)

    # NOT_AI contradicting AI_CODER_BOT author
    bot_errs = gates.check_git_evidence({**clean_not_ai, "introducer_sha": bot_commit, "fix_sha": merge_sha}, repo)
    assert any("contradicts AI coding agent author" in e for e in bot_errs)

    # Anachronistic AI marker on AI_ROOT_CAUSE
    ai_base = {
        **clean_not_ai,
        "verdict": "AI_ROOT_CAUSE",
        "ai_on_bic": True,
        "ai_marker": {"state": "PRESENT", "sha": anach_ai, "quote": "Co-authored-by: Claude <noreply@anthropic.com>"},
        "introducer_sha": anach_ai,
        "fix_sha": merge_sha,
    }
    anach_errs = gates.check_git_evidence(ai_base, repo)
    assert any("anachronistic" in e for e in anach_errs)

    # Config-only introducer on AI_ROOT_CAUSE
    cfg_errs = gates.check_git_evidence(
        {**ai_base, "introducer_sha": cfg_only, "ai_marker": {"state": "PRESENT", "sha": cfg_only, "quote": "Co-authored-by: Claude <noreply@anthropic.com>"}},
        repo,
    )
    assert any("non-attributable repo AI config files" in e for e in cfg_errs)

    # Full audit_record_full check
    audit = rfa.audit_record_full({**clean_not_ai, "introducer_sha": base, "fix_sha": bot_commit}, repo=repo)
    assert audit["passed"] is True
    assert "PRE_AI_ERA_COMMIT" in {t["code"] for t in audit["fp_traps"]}


def test_focus_comparable_details_normalizes_list_order_and_case():
    a = radar_focus.comparable_details({
        "affected_versions": ["< 2.0", "< 1.5"],
        "fixed_versions": ["2.0", "1.5"],
        "minimum_fix_set": ["A" * 40, "b" * 40],
        "identity_class": "human-gh-noreply",
        "disclosure_convention": "convention_not_observed",
        "versions": None,
    })
    b = radar_focus.comparable_details({
        "affected_versions": ["< 1.5", " < 2.0 "],
        "fixed_versions": ["1.5", "2.0"],
        "minimum_fix_set": ["b" * 40, "a" * 40],
        "identity_class": "HUMAN_GH_NOREPLY",
        "disclosure_convention": "CONVENTION_NOT_OBSERVED",
    })
    assert a == b


def test_duplicate_tps_cache_invalidates_on_ledger_update(tmp_path, monkeypatch):
    ledger = tmp_path / "ledger.jsonl"
    row1 = {"class_id": "alias-1", "status": "AI_ROOT_CAUSE", "advisory_ids": ["GHSA-aaaa-bbbb-cccc"]}
    ledger.write_text(json.dumps(row1) + "\n", encoding="utf-8")
    monkeypatch.setattr(radar_case.ledger_store, "DEFAULT_LEDGER", ledger)
    assert radar_case.duplicate_tps({"class_id": "alias-2", "advisory_ids": ["GHSA-AAAA-BBBB-CCCC"]}) == ["alias-1"]
    # Overwrite with a new TP row and verify cache invalidates immediately
    row3 = {"class_id": "alias-3", "status": "AI_CODE_FLAWED", "advisory_ids": ["GHSA-dddd-eeee-ffff"]}
    ledger.write_text(json.dumps(row1) + "\n" + json.dumps(row3) + "\n", encoding="utf-8")
    assert radar_case.duplicate_tps({"class_id": "alias-4", "advisory_ids": ["GHSA-dddd-eeee-ffff"]}) == ["alias-3"]


def test_role_session_watch_detects_alternating_cycles():
    spec = importlib.util.spec_from_file_location("role_session", REPO / ".agents/skills/radar-lead/scripts/role_session.py")
    mod = importlib.util.module_from_spec(spec)
    sys.path.insert(0, str(REPO / ".agents/skills/radar-lead/scripts"))
    spec.loader.exec_module(mod)
    watch = mod.Watch(loop_limit=12)
    for i in range(12):
        cmd = "git status" if i % 2 == 0 else "ls -la"
        watch.feed(json.dumps({"type": "item.started", "item": {"type": "command_execution", "command": cmd}}))
    assert watch.loop is not None and watch.loop["period"] == 2


def test_denied_around_handles_interior_negation():
    rec = {
        "class_id": "alias-interior-neg",
        "protocol_version": gates.CURRENT_PROTOCOL,
        "verdict": "NOT_AI",
        "advisory_ids": ["GHSA-1234-5678-90ab"],
        "advisory_disposition": "ACTIVE",
        "advisory_aliases": [{"id": "GHSA-1234-5678-90ab", "state": "ACTIVE"}],
        "introducer_sha": "a" * 40,
        "bic_granularity": "ATOMIC",
        "fix_sha": "b" * 40,
        "fix_granularity": "ATOMIC",
        "ai_marker": {"state": "ABSENT"},
        "fix_ai_marker": {"state": "ABSENT"},
        "identity_class": "HUMAN",
        "disclosure_convention": "CONVENTION_NOT_OBSERVED",
        "flip_condition": "Primary disclosure naming an AI agent on the introducing commit.",
        "impact": {"affected": "pkg v1", "prerequisites": "local input", "effect": "crash"},
        "evidence": "Authored by bashonly with no Co-Authored-By/Generated-with and no Claude or Copilot.",
    }
    assert gates.review_signals(rec) == []
    assert gates.check_record_strict(rec) == []


def _make_case(root: Path, key: str, class_id: str, advisory_ids: list[str], payloads: list[tuple[str, str, dict]], repo_slug: str = "acme/demo") -> Path:
    case_dir = root / key
    (case_dir / "inputs").mkdir(parents=True, exist_ok=True)
    (case_dir / "case.json").write_text(json.dumps({
        "class_id": class_id,
        "advisory_ids": advisory_ids,
        "repo": repo_slug,
        "cutoff": "2026-11-28T23:59:59Z",
    }), encoding="utf-8")
    sources = []
    for idx, (aid, url, body) in enumerate(payloads):
        raw = json.dumps(body).encode("utf-8")
        fname = f"{idx:02d}-{aid}.json"
        (case_dir / "inputs" / fname).write_bytes(raw)
        sources.append({
            "id": aid,
            "retained": True,
            "file": fname,
            "sha256": hashlib.sha256(raw).hexdigest(),
            "url": url,
        })
    (case_dir / "inputs" / "SOURCES.json").write_text(json.dumps({
        "cutoff": "2026-11-28T23:59:59Z",
        "sources": sources,
    }), encoding="utf-8")
    return case_dir


def test_new_case_16_scenario_end_to_end_accuracy_suite(tmp_path):
    """End-to-end 16-scenario accuracy, 100%-recall, and 0%-FP suite across all discovery strategies,
    verdict classes, git-notes, merge decomposition, rename-aware blame, and all 8 FP traps."""
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q", "-b", "main")

    # Commit timeline covering all 16 real-world scenarios
    # Base pre-AI human commit (2020)
    pre_ai_human = _commit(
        repo,
        {
            "src/legacy.py": "def run_legacy(cmd):\n    return eval(cmd)\n",
            "src/human_auth.py": "def check_path(p):\n    return open(p).read()\n",
            "src/rename_target.py": "def parse_old(x):\n    return eval(x)\n",
            "src/fix_only.py": "def load_cfg(x):\n    return eval(x)\n",
        },
        "init: legacy core",
        "2020-05-01T12:00:00+0000",
    )
    _git(repo, "tag", "v0.9.0")

    # Scenario 1: Direct commit URL -> AI_ROOT_CAUSE
    s1_bic = _commit(
        repo,
        {"src/s1_direct.py": "def fetch_s1(url):\n    return eval(url)\n"},
        "feat: add s1 fetcher\n\nCo-authored-by: Claude <noreply@anthropic.com>",
        "2026-01-10T12:00:00+0000",
    )
    _git(repo, "tag", "v1.0.0")
    s1_fix = _commit(
        repo,
        {"src/s1_direct.py": "def fetch_s1(url):\n    return str(url)\n"},
        "fix: sanitize s1 fetcher",
        "2026-01-20T12:00:00+0000",
    )
    _git(repo, "tag", "v1.0.1")

    # Scenario 2: PR-only advisory (no commit URL) -> Strategy 2B offline PR lookup -> AI_ROOT_CAUSE
    s2_bic = _commit(
        repo,
        {"src/s2_pr.py": "def render_s2(t):\n    return eval(t)\n"},
        "feat: add s2 template\n\nMade-with: Cursor",
        "2026-01-25T12:00:00+0000",
    )
    _git(repo, "tag", "v1.1.0")
    _commit(
        repo,
        {"src/s2_pr.py": "def render_s2(t):\n    return str(t)\n"},
        "fix(s2): escape template input (#42)",
        "2026-01-28T12:00:00+0000",
    )
    _git(repo, "tag", "v1.1.1")

    # Scenario 3: Version-range-only advisory (fixed: 1.2.0, no commit/PR URL) -> Strategy 2C -> AI_ROOT_CAUSE
    s3_bic = _commit(
        repo,
        {"src/s3_ver.py": "def export_s3(q):\n    return eval(q)\n"},
        "feat: export helper\n\nCo-authored-by: Copilot <223556219+Copilot@users.noreply.github.com>",
        "2026-02-01T12:00:00+0000",
    )
    _git(repo, "tag", "v1.1.9")
    _commit(
        repo,
        {"src/s3_ver.py": "def export_s3(q):\n    return str(q)\n"},
        "fix: prevent injection in export_s3 (CVE-2026-30003)",
        "2026-02-05T12:00:00+0000",
    )
    _git(repo, "tag", "v1.2.0")

    # Scenario 4: Unpatched 0-day advisory (no fix commit, symbol/file in prose) -> Strategy 2D -> AI_ROOT_CAUSE
    s4_bic = _commit(
        repo,
        {"src/s4_zero.py": "def insecure_zero_day_exec(payload):\n    return eval(payload)\n"},
        "feat: add zero day handler\n\nCo-authored-by: Codex <noreply@openai.com>",
        "2026-02-08T12:00:00+0000",
    )
    _git(repo, "tag", "v1.2.1")

    # Scenario 5: Incomplete AI fix on prior human file -> AI_CODE_FLAWED
    s5_bic = _commit(
        repo,
        {"src/human_auth.py": "def check_path(p):\n    p = p.replace('../', '')\n    return open(p).read()\n"},
        "fix: harden path check\n\nCo-authored-by: Claude <noreply@anthropic.com>",
        "2026-02-10T12:00:00+0000",
    )
    _git(repo, "tag", "v1.2.2")
    s5_fix = _commit(
        repo,
        {"src/human_auth.py": "import os\ndef check_path(p):\n    return open(os.path.basename(p)).read()\n"},
        "fix: properly resolve basename in check_path",
        "2026-02-12T12:00:00+0000",
    )
    _git(repo, "tag", "v1.2.3")

    # Scenario 6: Qwen Code attribution stored ONLY in refs/notes/ai-attribution -> AI_ROOT_CAUSE
    s6_bic = _commit(
        repo,
        {"src/s6_qwen.py": "def run_qwen_cmd(c):\n    return eval(c)\n"},
        "feat: add qwen runner",
        "2026-02-14T12:00:00+0000",
    )
    _git(repo, "notes", "--ref=refs/notes/ai-attribution", "add", "-m", "AI-Attribution: Qwen Code", s6_bic)
    _git(repo, "tag", "v1.2.4")
    s6_fix = _commit(
        repo,
        {"src/s6_qwen.py": "def run_qwen_cmd(c):\n    return str(c)\n"},
        "fix: remove eval in qwen runner",
        "2026-02-16T12:00:00+0000",
    )
    _git(repo, "tag", "v1.2.5")

    # Scenario 7: Multi-parent merge commit carrying AI member commit -> auto-decomposed -> AI_ROOT_CAUSE
    cur_tip = _git(repo, "rev-parse", "HEAD")
    _git(repo, "switch", "-q", "-c", "s7-branch", cur_tip)
    s7_member = _commit(
        repo,
        {"src/s7_merge.py": "def merge_exec(x):\n    return eval(x)\n"},
        "feat: add merge exec\n\nCo-authored-by: Claude <noreply@anthropic.com>",
        "2026-02-18T12:00:00+0000",
    )
    _git(repo, "switch", "-q", "main")
    _commit(repo, {"README.md": "docs update\n"}, "docs: readme", "2026-02-18T13:00:00+0000")
    _git(
        repo, "merge", "-q", "--no-ff", "-m", "Merge branch s7-branch", "s7-branch",
        env_extra={"GIT_AUTHOR_DATE": "2026-02-19T12:00:00+0000", "GIT_COMMITTER_DATE": "2026-02-19T12:00:00+0000"},
    )
    _git(repo, "tag", "v1.2.6")
    s7_fix = _commit(
        repo,
        {"src/s7_merge.py": "def merge_exec(x):\n    return str(x)\n"},
        "fix: close merge_exec eval",
        "2026-02-20T12:00:00+0000",
    )
    _git(repo, "tag", "v1.2.7")

    # Scenario 8: Pure AI rename over pre-AI human flaw -> NOT_AI
    (repo / "src" / "moved").mkdir(parents=True, exist_ok=True)
    _git(repo, "mv", "src/rename_target.py", "src/moved/rename_target.py")
    _git(
        repo, "commit", "-q", "-m", "refactor: move file\n\nCo-authored-by: Claude <noreply@anthropic.com>",
        env_extra={"GIT_AUTHOR_DATE": "2026-02-21T12:00:00+0000", "GIT_COMMITTER_DATE": "2026-02-21T12:00:00+0000"},
    )
    s8_fix = _commit(
        repo,
        {"src/moved/rename_target.py": "def parse_old(x):\n    return str(x)\n"},
        "fix: remove eval in moved parser",
        "2026-02-22T12:00:00+0000",
    )
    _git(repo, "tag", "v1.2.8")

    # Scenario 9: Fix-only AI marker on human-introduced bug -> NOT_AI (with ai_admissibility)
    s9_fix = _commit(
        repo,
        {"src/fix_only.py": "def load_cfg(x):\n    return str(x)\n"},
        "fix: sanitize load_cfg\n\nCo-authored-by: Claude <noreply@anthropic.com>",
        "2026-02-24T12:00:00+0000",
    )
    _git(repo, "tag", "v1.2.9")

    # Scenario 10: Pre-AI-era human commit -> NOT_AI
    s10_fix = _commit(
        repo,
        {"src/legacy.py": "def run_legacy(cmd):\n    return str(cmd)\n"},
        "fix: remove legacy eval",
        "2026-02-25T12:00:00+0000",
    )
    _git(repo, "tag", "v1.2.10")

    # Scenario 11: Unreleased vulnerable window (AI BIC and fix both land only in v1.3.0) -> EVIDENCE_GAP
    _commit(
        repo,
        {"src/s11_unrel.py": "def unreleased_bug(x):\n    return eval(x)\n"},
        "feat: wip\n\nCo-authored-by: Claude <noreply@anthropic.com>",
        "2026-02-26T12:00:00+0000",
    )
    s11_fix = _commit(
        repo,
        {"src/s11_unrel.py": "def unreleased_bug(x):\n    return str(x)\n"},
        "fix: patch before release",
        "2026-02-26T13:00:00+0000",
    )
    _git(repo, "tag", "v1.3.0")

    # Scenario 12: Anachronistic Claude trailer on 2023 commit -> NOT_AI (0% FP)
    _commit(
        repo,
        {"src/s12_anach.py": "def old_bug(x):\n    return eval(x)\n"},
        "feat: old code\n\nCo-authored-by: Claude <noreply@anthropic.com>",
        "2023-03-01T12:00:00+0000",
    )
    _git(repo, "tag", "v1.3.1")
    s12_fix = _commit(
        repo,
        {"src/s12_anach.py": "def old_bug(x):\n    return str(x)\n"},
        "fix: remove old_bug eval",
        "2026-02-27T12:00:00+0000",
    )
    _git(repo, "tag", "v1.3.2")

    # Scenario 13: Repo-config-only commit (CLAUDE.md) -> EVIDENCE_GAP
    s13_cfg = _commit(
        repo,
        {"CLAUDE.md": "instructions\n"},
        "docs: add CLAUDE.md\n\nCo-authored-by: Claude <noreply@anthropic.com>",
        "2026-02-28T12:00:00+0000",
    )

    # Scenario 14: Placeholder/anonymous author (root@localhost) -> EVIDENCE_GAP
    _commit(
        repo,
        {"src/s14_anon.py": "def anon_bug(x):\n    return eval(x)\n"},
        "feat: anon change",
        "2026-03-01T12:00:00+0000",
        author_name="root",
        author_email="root@localhost",
    )
    _git(repo, "tag", "v1.3.3")
    s14_fix = _commit(
        repo,
        {"src/s14_anon.py": "def anon_bug(x):\n    return str(x)\n"},
        "fix: close anon_bug",
        "2026-03-02T12:00:00+0000",
    )
    _git(repo, "tag", "v1.3.4")

    run_dir = tmp_path / "run"

    def ghsa(gid: str, refs: list[str] | None = None, summary: str = "", vulns: list[dict] | None = None) -> dict:
        return {
            "ghsa_id": gid,
            "summary": summary,
            "published_at": "2026-03-05T00:00:00Z",
            "updated_at": "2026-03-05T00:00:00Z",
            "withdrawn_at": None,
            "references": refs or [],
            "vulnerabilities": vulns or [],
        }

    # Build all 16 case packets
    scenarios = [
        ("001", "AI_ROOT_CAUSE", None, _make_case(run_dir, "001", "alias-s01", ["GHSA-0001-0001-0001"], [
            ("GHSA-0001-0001-0001", "https://api.github.com/advisories/GHSA-0001-0001-0001", ghsa("GHSA-0001-0001-0001", [f"https://github.com/acme/demo/commit/{s1_fix}"])),
        ])),
        ("002", "AI_ROOT_CAUSE", None, _make_case(run_dir, "002", "alias-s02", ["GHSA-0002-0002-0002"], [
            ("GHSA-0002-0002-0002", "https://api.github.com/advisories/GHSA-0002-0002-0002", ghsa("GHSA-0002-0002-0002", ["https://github.com/acme/demo/pull/42"])),
        ])),
        ("003", "AI_ROOT_CAUSE", None, _make_case(run_dir, "003", "alias-s03", ["CVE-2026-30003"], [
            ("CVE-2026-30003", "https://cveawg.mitre.org/api/cve/CVE-2026-30003", {
                "cveMetadata": {"cveId": "CVE-2026-30003", "state": "PUBLISHED", "datePublished": "2026-03-05T00:00:00Z"},
                "containers": {"cna": {
                    "descriptions": [{"lang": "en", "value": "Command injection in `export_s3` inside src/s3_ver.py fixed in 1.2.0."}],
                    "affected": [{"versions": [{"version": "< 1.2.0", "lessThan": "1.2.0", "status": "affected"}]}],
                }},
            }),
        ])),
        ("004", "AI_ROOT_CAUSE", None, _make_case(run_dir, "004", "alias-s04", ["GHSA-0004-0004-0004"], [
            ("GHSA-0004-0004-0004", "https://api.github.com/advisories/GHSA-0004-0004-0004", ghsa("GHSA-0004-0004-0004", [], summary="Unpatched RCE in `insecure_zero_day_exec` in src/s4_zero.py")),
        ])),
        ("005", "AI_CODE_FLAWED", None, _make_case(run_dir, "005", "alias-s05", ["GHSA-0005-0005-0005"], [
            ("GHSA-0005-0005-0005", "https://api.github.com/advisories/GHSA-0005-0005-0005", ghsa("GHSA-0005-0005-0005", [f"https://github.com/acme/demo/commit/{s5_fix}"])),
        ])),
        ("006", "AI_ROOT_CAUSE", None, _make_case(run_dir, "006", "alias-s06", ["GHSA-0006-0006-0006"], [
            ("GHSA-0006-0006-0006", "https://api.github.com/advisories/GHSA-0006-0006-0006", ghsa("GHSA-0006-0006-0006", [f"https://github.com/acme/demo/commit/{s6_fix}"])),
        ])),
        ("007", "AI_ROOT_CAUSE", None, _make_case(run_dir, "007", "alias-s07", ["GHSA-0007-0007-0007"], [
            ("GHSA-0007-0007-0007", "https://api.github.com/advisories/GHSA-0007-0007-0007", ghsa("GHSA-0007-0007-0007", [f"https://github.com/acme/demo/commit/{s7_fix}"])),
        ])),
        ("008", "NOT_AI", None, _make_case(run_dir, "008", "alias-s08", ["GHSA-0008-0008-0008"], [
            ("GHSA-0008-0008-0008", "https://api.github.com/advisories/GHSA-0008-0008-0008", ghsa("GHSA-0008-0008-0008", [f"https://github.com/acme/demo/commit/{s8_fix}"])),
        ])),
        ("009", "NOT_AI", None, _make_case(run_dir, "009", "alias-s09", ["GHSA-0009-0009-0009"], [
            ("GHSA-0009-0009-0009", "https://api.github.com/advisories/GHSA-0009-0009-0009", ghsa("GHSA-0009-0009-0009", [f"https://github.com/acme/demo/commit/{s9_fix}"])),
        ])),
        ("010", "NOT_AI", None, _make_case(run_dir, "010", "alias-s10", ["GHSA-0010-0010-0010"], [
            ("GHSA-0010-0010-0010", "https://api.github.com/advisories/GHSA-0010-0010-0010", ghsa("GHSA-0010-0010-0010", [f"https://github.com/acme/demo/commit/{s10_fix}"])),
        ])),
        ("011", "EVIDENCE_GAP", None, _make_case(run_dir, "011", "alias-s11", ["GHSA-0011-0011-0011"], [
            ("GHSA-0011-0011-0011", "https://api.github.com/advisories/GHSA-0011-0011-0011", ghsa("GHSA-0011-0011-0011", [f"https://github.com/acme/demo/commit/{s11_fix}"])),
        ])),
        ("012", "NOT_AI", None, _make_case(run_dir, "012", "alias-s12", ["GHSA-0012-0012-0012"], [
            ("GHSA-0012-0012-0012", "https://api.github.com/advisories/GHSA-0012-0012-0012", ghsa("GHSA-0012-0012-0012", [f"https://github.com/acme/demo/commit/{s12_fix}"])),
        ])),
        ("013", "EVIDENCE_GAP", s13_cfg, _make_case(run_dir, "013", "alias-s13", ["GHSA-0013-0013-0013"], [
            ("GHSA-0013-0013-0013", "https://api.github.com/advisories/GHSA-0013-0013-0013", ghsa("GHSA-0013-0013-0013", [])),
        ])),
        ("014", "EVIDENCE_GAP", None, _make_case(run_dir, "014", "alias-s14", ["GHSA-0014-0014-0014"], [
            ("GHSA-0014-0014-0014", "https://api.github.com/advisories/GHSA-0014-0014-0014", ghsa("GHSA-0014-0014-0014", [f"https://github.com/acme/demo/commit/{s14_fix}"])),
        ])),
        ("015", "FALSE_POSITIVE", None, _make_case(run_dir, "015", "alias-s15", ["CVE-2026-30015"], [
            ("CVE-2026-30015", "https://cveawg.mitre.org/api/cve/CVE-2026-30015", {
                "cveMetadata": {"cveId": "CVE-2026-30015", "state": "REJECTED", "dateRejected": "2026-03-04T00:00:00Z"},
                "containers": {"cna": {
                    "providerMetadata": {"shortName": "MITRE"},
                    "rejectedReasons": [{"lang": "en", "value": "This is not a security vulnerability; intended behavior by design."}],
                }},
            }),
        ])),
        ("016", "AI_ROOT_CAUSE", None, _make_case(run_dir, "016", "alias-s16", ["CVE-2026-30016", "GHSA-0016-0016-0016"], [
            ("CVE-2026-30016", "https://cveawg.mitre.org/api/cve/CVE-2026-30016", {
                "cveMetadata": {"cveId": "CVE-2026-30016", "state": "REJECTED", "dateRejected": "2026-03-04T00:00:00Z"},
                "containers": {"cna": {
                    "providerMetadata": {"shortName": "MITRE"},
                    "rejectedReasons": [{"lang": "en", "value": "Duplicate of GHSA-0016-0016-0016."}],
                }},
            }),
            ("GHSA-0016-0016-0016", "https://api.github.com/advisories/GHSA-0016-0016-0016", ghsa("GHSA-0016-0016-0016", [f"https://github.com/acme/demo/commit/{s1_fix}"])),
        ])),
    ]

    results = {}
    with rfa.radar_git.GitSession(repo) as sess:
        for key, expected_verdict, intro_hint, cdir in scenarios:
            res = rfa.analyze_new_case(cdir, repo_path=repo, intro_hint=intro_hint, session=sess)
            results[key] = res
            assert res["self_verified"] is True, f"scenario {key} failed self-verification: {res['gate_errors']}"
            assert res["gate_errors"] == [], f"scenario {key} gate errors: {res['gate_errors']}"
            assert res["review_signals"] == [], f"scenario {key} review signals: {res['review_signals']}"
            assert res["verdict"] == expected_verdict, f"scenario {key} got {res['verdict']}, expected {expected_verdict}"

    # Verify exact BIC binding & strategy assertions across key scenarios
    assert results["001"]["record"]["introducer_sha"] == s1_bic
    assert results["002"]["discovery_strategy"] == "offline_pr_lookup"
    assert results["002"]["record"]["introducer_sha"] == s2_bic
    assert results["003"]["discovery_strategy"] == "version_range_tag_search"
    assert results["003"]["record"]["introducer_sha"] == s3_bic
    assert results["004"]["discovery_strategy"] == "advisory_symbol_history"
    assert results["004"]["record"]["introducer_sha"] == s4_bic
    assert results["004"]["record"]["fix_granularity"] == "UNRESOLVED"
    assert results["005"]["record"]["introducer_sha"] == s5_bic
    assert pre_ai_human in results["005"]["record"]["flaw_origin"]
    assert results["006"]["record"]["introducer_sha"] == s6_bic
    assert results["007"]["record"]["introducer_sha"] == s7_member
    assert results["008"]["record"]["introducer_sha"] == pre_ai_human
    assert results["009"]["record"]["fix_ai_marker"]["state"] == "PRESENT"
    assert "ai_admissibility" in results["009"]["record"]
    assert results["010"]["record"]["introducer_sha"] == pre_ai_human
    assert "UNRELEASED_VULNERABLE_WINDOW" in results["011"]["fp_trap_codes"]
    assert "ANACHRONISTIC_MARKER" in results["012"]["fp_trap_codes"]
    assert "CONFIG_ONLY_COMMIT" in results["013"]["fp_trap_codes"]
    assert results["015"]["record"]["false_positive_ground"] == "ADVISORY_REJECTED_ALIAS"
    assert "CVE-2026-30016" in results["016"]["record"]["withdrawal_review"]

    # Also test batch_analyze across all 15 auto-discovered cases (excluding explicit intro_hint case 013)
    batch = rfa.batch_analyze([cdir for key, _, hint, cdir in scenarios if hint is None], repo_path=repo, write_output=False)
    assert batch["succeeded"] == 15 and batch["failed"] == 0 and batch["all_self_verified"] is True


def test_changelog_noise_and_advisory_path_scoping(tmp_path):
    """Ensure doc/changelog AI commits never hijack pre-AI production BICs and advisory file hints scope blame."""
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q", "-b", "main")
    pre_bic = _commit(
        repo,
        {"src/util.py": "def parse(s):\n    return eval(s)\n", "doc/source/changes.rst": "v1.0\n"},
        "init: legacy util",
        "2022-05-01T00:00:00+0000",
    )
    _git(repo, "tag", "v1.0.0")
    # Unrelated AI commit touches changelog + unrelated provider files
    _commit(
        repo,
        {
            "doc/source/changes.rst": "v1.0\n- prior AI change\n",
            "providers/other1.js": "export const a = 1;\nexport const b = 2;\nexport const c = 3;\n",
        },
        "feat: unrelated\n\nCo-authored-by: Cursor <cursoragent@cursor.com>",
        "2026-06-01T00:00:00+0000",
    )
    # Root-level server file introduced by Cursor
    server_bic = _commit(
        repo,
        {"custom-server.js": "const ip = req.socket.remoteAddress;\nreq.headers['x-real'] = ip;\n"},
        "feat: add custom-server.js\n\nCo-authored-by: Cursor <cursoragent@cursor.com>",
        "2026-06-05T00:00:00+0000",
    )
    _git(repo, "tag", "v2.0.0")
    # Fix #1: touches pre-AI src/util.py AND doc/source/changes.rst with AI fix marker
    fix1 = _commit(
        repo,
        {"src/util.py": "def parse(s):\n    return str(s)\n", "doc/source/changes.rst": "v1.0\n- prior AI change\n- fix parse\n"},
        "fix: bound parse\n\nAssisted-by: GPT 6.0",
        "2026-09-01T00:00:00+0000",
    )
    # Fix #2: mega-commit touching custom-server.js (1 line) + unrelated providers/other1.js (3 lines)
    fix2 = _commit(
        repo,
        {
            "custom-server.js": "const ip = req.socket.remoteAddress || '';\nreq.headers['x-real'] = ip;\n",
            "providers/other1.js": "export const a = 10;\nexport const b = 20;\nexport const c = 30;\n",
        },
        "feat: mega update\n\nCo-authored-by: Cursor <cursoragent@cursor.com>",
        "2026-09-02T00:00:00+0000",
    )

    run_dir = tmp_path / "run"
    c1 = _make_case(run_dir, "001", "alias-reg-01", ["GHSA-1111-2222-3331"], [(
        "GHSA-1111-2222-3331", "https://api.github.com/advisories/GHSA-1111-2222-3331",
        {"ghsa_id": "GHSA-1111-2222-3331", "summary": "Bug in src/util.py", "published_at": "2026-09-03T00:00:00Z",
         "withdrawn_at": None, "references": [f"https://github.com/acme/demo/commit/{fix1}"], "vulnerabilities": []},
    )])
    c2 = _make_case(run_dir, "002", "alias-reg-02", ["GHSA-1111-2222-3332"], [(
        "GHSA-1111-2222-3332", "https://api.github.com/advisories/GHSA-1111-2222-3332",
        {"ghsa_id": "GHSA-1111-2222-3332", "summary": "Header trust in custom-server.js", "published_at": "2026-09-03T00:00:00Z",
         "withdrawn_at": None, "references": [f"https://github.com/acme/demo/commit/{fix2}"], "vulnerabilities": []},
    )])

    r1 = rfa.analyze_new_case(c1, repo_path=repo, write_output=False)
    assert r1["verdict"] == "NOT_AI" and r1["self_verified"] is True
    assert r1["record"]["introducer_sha"] == pre_bic
    assert r1["credit_route"]["tier"] == "TIER_0_ZERO_CREDIT"

    r2 = rfa.analyze_new_case(c2, repo_path=repo, write_output=False)
    assert r2["verdict"] == "AI_ROOT_CAUSE" and r2["self_verified"] is True
    assert r2["record"]["introducer_sha"] == server_bic


def test_strategy2d_bounds_large_migration_trap_and_poc_repo(tmp_path):
    """Verify Strategy 2D publication-date/symbol guards, LARGE_MIGRATION_OR_REFORMAT trap, and PoC repo detection."""
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q", "-b", "main")
    _commit(repo, {"src/init.js": "export const x = 1;\n"}, "init", "2024-01-01T00:00:00+0000")
    # 55-file TypeScript migration carrying AI marker -> must NOT auto-close as AI_ROOT_CAUSE
    mig_files = {f"src/mod_{i:02d}.ts": f"export function f{i}(x: string) {{ return eval(x); }}\n" for i in range(55)}
    _commit(
        repo,
        mig_files,
        "feat!: migrate to TypeScript with ES module builds\n\nCo-Authored-By: Claude Fable 5.1 <noreply@anthropic.com>",
        "2026-09-01T00:00:00+0000",
    )
    _git(repo, "tag", "v2.0.0")
    mig_fix = _commit(
        repo,
        {"src/mod_00.ts": "export function f0(x: string) { return String(x); }\n"},
        "fix: sanitize f0",
        "2026-09-05T00:00:00+0000",
    )
    # Post-publication commit mentioning generic 'bash' and repo name 'nginx-ui'
    _commit(
        repo,
        {"src/cert.ts": "// nginx-ui bash helper\nexport const ok = true;\n"},
        "feat(cert): migration guide\n\nCo-Authored-By: Claude Fable 5.2 <noreply@anthropic.com>",
        "2026-12-07T00:00:00+0000",
    )

    run_dir = tmp_path / "run"
    # 1. Bulk migration trap -> held open as EVIDENCE_GAP (zero AI FP!)
    c_mig = _make_case(run_dir, "001", "alias-mig-01", ["GHSA-2222-3333-4441"], [(
        "GHSA-2222-3333-4441", "https://api.github.com/advisories/GHSA-2222-3333-4441",
        {"ghsa_id": "GHSA-2222-3333-4441", "summary": "Bug in src/mod_00.ts", "published_at": "2026-09-06T00:00:00Z",
         "withdrawn_at": None, "references": [f"https://github.com/acme/demo/commit/{mig_fix}"], "vulnerabilities": []},
    )])
    res_mig = rfa.analyze_new_case(c_mig, repo_path=repo, write_output=False)
    assert res_mig["verdict"] == "EVIDENCE_GAP" and res_mig["self_verified"] is True
    assert "LARGE_MIGRATION_OR_REFORMAT" in res_mig["fp_trap_codes"]
    assert res_mig["evidence_gap_category"] == "AMBIGUOUS_FIX_OR_UNRESOLVED_MECHANISM"

    # 2. Strategy 2D must NOT match post-publication commit or generic 'bash' / repo-name 'nginx-ui'
    c_2d = _make_case(run_dir, "002", "alias-2d-02", ["GHSA-2222-3333-4442"], [(
        "GHSA-2222-3333-4442", "https://api.github.com/advisories/GHSA-2222-3333-4442",
        {"ghsa_id": "GHSA-2222-3333-4442", "summary": "Remote takeover in `nginx-ui` via `bash` command",
         "published_at": "2026-06-15T00:00:00Z", "withdrawn_at": None, "references": [], "vulnerabilities": []},
    )], repo_slug="0xjacky/nginx-ui")
    res_2d = rfa.analyze_new_case(c_2d, repo_path=repo, write_output=False)
    assert res_2d["verdict"] == "EVIDENCE_GAP" and res_2d["self_verified"] is True
    assert res_2d["record"]["introducer_sha"] is None

    # 3. PoC / CVE dump repository -> WRONG_OR_NON_PRODUCT_REPO at $0.00 (TIER_0_ZERO_CREDIT)
    c_poc = _make_case(run_dir, "003", "alias-poc-03", ["GHSA-2222-3333-4443"], [(
        "GHSA-2222-3333-4443", "https://api.github.com/advisories/GHSA-2222-3333-4443",
        {"ghsa_id": "GHSA-2222-3333-4443", "summary": "Upstream phpwcms flaw",
         "published_at": "2025-06-01T00:00:00Z", "withdrawn_at": None, "references": [], "vulnerabilities": []},
    )], repo_slug="3em0/cve_repo")
    res_poc = rfa.analyze_new_case(c_poc, repo_path=repo, write_output=False)
    assert res_poc["verdict"] == "EVIDENCE_GAP" and res_poc["self_verified"] is True
    assert res_poc["evidence_gap_category"] == "WRONG_OR_NON_PRODUCT_REPO"
    assert res_poc["credit_route"]["tier"] == "TIER_0_ZERO_CREDIT"
    assert res_poc["credit_route"]["estimated_usd"] == 0.0


def test_triage_ledger_excludes_hygiene_ineligible_and_maps_month_lists(tmp_path):
    ledger = tmp_path / "ledger.jsonl"
    rows = [
        {"class_id": "alias-good", "status": "UNANALYZED", "repo": "acme/app", "advisory_ids": ["CVE-2026-11111"]},
        {"class_id": "alias-old", "status": "UNANALYZED", "repo": "acme/app", "advisory_ids": ["CVE-2020-22222"]},
        {
            "class_id": "alias-hygiene-fp",
            "status": "UNANALYZED",
            "repo": "acme/app",
            "advisory_ids": ["CVE-2026-33333"],
            "ledger_hygiene": {"funnel_eligible": False, "exclusion_reasons": ["ALL_CVES_REJECTED"]},
        },
        {"class_id": "alias-poc-repo", "status": "UNANALYZED", "repo": "xyh4ck/iot_poc", "advisory_ids": ["CVE-2026-44444"]},
    ]
    ledger.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
    census = tmp_path / "census.json"
    census.write_text(json.dumps({"per_repo": {}}), encoding="utf-8")
    months = tmp_path / "months.json"
    # Real advisory-months.json maps YYYY-MM -> [class_id, ...]
    months.write_text(json.dumps({"months": {"2026-06": ["alias-good"], "2020-02": ["alias-old"]}}), encoding="utf-8")

    res = rfa.triage_ledger(ledger, census, months)
    by_id = {item["class_id"]: item for item in res["items"]}
    assert "alias-hygiene-fp" not in by_id
    assert by_id["alias-old"]["tier"] == "TIER_4_PRE_AI_ERA_LOW_SIGNAL"
    assert by_id["alias-poc-repo"]["tier"] == "TIER_5_NON_PRODUCT_OR_MISSING_REPO"
    assert by_id["alias-good"]["advisory_month"] == "2026-06"
    assert by_id["alias-good"]["repo_census_status"] == "UNCENSUSED"


def test_zero_fp_guards_pure_insertion_vuldb_defense_in_depth_and_no_ai_bias(tmp_path):
    """Regression suite for real-world Batch 1-2 AI FP root causes:
    1. No AI confirmation bias overriding a higher modified-line human origin (nodemailer pattern).
    2. Pure-insertion blocklist fix traces newly guarded symbol origin, never adjacent AI fix (crawl4ai pattern).
    3. Unreviewed VulDB CNA + defense-in-depth fix blocks deterministic AI promotion (a2a-java pattern).
    4. Wide multi-file hardening fix blocks wiring-line AI blame (openssl_encrypt pattern).
    """
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q", "-b", "main")

    # 1. Human origin + minor downstream AI refactor -> human origin must win (NOT_AI, 0 AI FP)
    human_orig = _commit(
        repo,
        {
            "src/mailer.js": "function send(msg) {\n  const a = 1;\n  const b = 2;\n  const c = 3;\n  const d = 4;\n  return raw(msg);\n}\n",
            "src/strategies.py": "class RegexExtractionStrategy:\n    def run(self, p): return p\n",
            "src/blocklist.py": "FORBIDDEN = {\n    'OldField': {'x'},\n}\n",
        },
        "init: core human implementation",
        "2020-01-01T00:00:00+0000",
    )
    _commit(
        repo,
        {
            "src/mailer.js": "function send(msg) {\n  const a = 1;\n  const b = 2;\n  const c = 3;\n  const d = 4;\n  return raw(msg.trim());\n}\n",
            "src/blocklist.py": "FORBIDDEN = {\n    'OldField': {'x'},\n    'PdfField': {'img'},\n}\n",
        },
        "fix(security): block PDF image-write fields\n\nCo-Authored-By: Claude Opus 4.6 <noreply@anthropic.com>",
        "2026-02-01T00:00:00+0000",
    )
    _git(repo, "tag", "v1.0.0")
    fix_mailer = _commit(
        repo,
        {"src/mailer.js": "function send(msg) {\n  return safe(msg);\n}\n"},
        "fix: sanitize send\n\nCo-Authored-By: Claude <noreply@anthropic.com>",
        "2026-03-01T00:00:00+0000",
    )
    fix_blocklist = _commit(
        repo,
        {
            "src/blocklist.py": (
                "FORBIDDEN = {\n"
                "    'OldField': {'x'},\n"
                "    'PdfField': {'img'},\n"
                "    'RegexExtractionStrategy': {'custom'},\n"
                "}\n"
            ),
        },
        "fix(security): refuse RegexExtractionStrategy from untrusted bodies",
        "2026-03-02T00:00:00+0000",
    )
    # 3. Defense-in-depth + VulDB unreviewed third-party CNA on an AI-authored file
    _commit(
        repo,
        {"src/decorator.java": "public class Decorator {\n  List listTasks(Ctx c) { return store.list(c); }\n}\n"},
        "feat: add decorator\n\nCo-Authored-By: Claude Opus 4.6 <noreply@anthropic.com>",
        "2026-03-05T00:00:00+0000",
    )
    _git(repo, "tag", "v1.1.0")
    fix_did = _commit(
        repo,
        {"src/decorator.java": "public class Decorator {\n  List listTasks(Ctx c) { check(c); return store.list(c); }\n}\n"},
        "fix(security): add list gate\n\nPer-task checkRead filtering in the TaskStore list() remains unchanged.",
        "2026-03-10T00:00:00+0000",
    )
    _git(repo, "tag", "v1.2.0")

    run_dir = tmp_path / "run"
    # Case A: mailer (human 4 deleted lines vs AI 1 deleted line) -> NOT_AI
    c_mailer = _make_case(run_dir, "001", "alias-zfp-01", ["GHSA-aaaa-1111-2222"], [(
        "GHSA-aaaa-1111-2222", "https://api.github.com/advisories/GHSA-aaaa-1111-2222",
        {"ghsa_id": "GHSA-aaaa-1111-2222", "summary": "Flaw in send", "published_at": "2026-03-12T00:00:00Z",
         "withdrawn_at": None, "references": [f"https://github.com/acme/demo/commit/{fix_mailer}"], "vulnerabilities": []},
    )])
    res_a = rfa.analyze_new_case(c_mailer, repo_path=repo, write_output=False)
    assert res_a["verdict"] == "NOT_AI" and res_a["record"]["introducer_sha"] == human_orig

    # Case B: pure-insertion blocklist fix -> traces RegexExtractionStrategy back to 2020 human commit, NOT adjacent AI PdfField commit!
    c_blk = _make_case(run_dir, "002", "alias-zfp-02", ["GHSA-aaaa-1111-2223"], [(
        "GHSA-aaaa-1111-2223", "https://api.github.com/advisories/GHSA-aaaa-1111-2223",
        {"ghsa_id": "GHSA-aaaa-1111-2223", "summary": "ReDoS via RegexExtractionStrategy", "published_at": "2026-03-12T00:00:00Z",
         "withdrawn_at": None, "references": [f"https://github.com/acme/demo/commit/{fix_blocklist}"], "vulnerabilities": []},
    )])
    res_b = rfa.analyze_new_case(c_blk, repo_path=repo, write_output=False)
    assert res_b["verdict"] == "NOT_AI" and res_b["record"]["introducer_sha"] == human_orig

    # Case C: VulDB unreviewed CNA + defense-in-depth fix -> MUST NOT emit AI_ROOT_CAUSE, routes to Tier 1 semantic check!
    c_vuldb = _make_case(run_dir, "003", "alias-zfp-03", ["CVE-2026-99901", "GHSA-aaaa-1111-2224"], [
        ("CVE-2026-99901-CNA", "https://cveawg.mitre.org/api/cve/CVE-2026-99901", {
            "cveMetadata": {"cveId": "CVE-2026-99901", "state": "PUBLISHED", "datePublished": "2026-03-11T00:00:00Z"},
            "containers": {"cna": {
                "providerMetadata": {"shortName": "VulDB"},
                "descriptions": [{"lang": "en", "value": "Missing auth in Decorator.listTasks"}],
                "references": [{"url": f"https://github.com/acme/demo/commit/{fix_did}"}],
            }},
        }),
        ("GHSA-aaaa-1111-2224", "https://api.github.com/advisories/GHSA-aaaa-1111-2224", {
            "ghsa_id": "GHSA-aaaa-1111-2224", "type": "unreviewed", "summary": "Missing auth in listTasks",
            "published_at": "2026-03-12T00:00:00Z", "withdrawn_at": None,
            "references": [f"https://github.com/acme/demo/commit/{fix_did}"], "vulnerabilities": [],
        }),
    ])
    res_c = rfa.analyze_new_case(c_vuldb, repo_path=repo, write_output=False)
    assert res_c["verdict"] == "EVIDENCE_GAP"
    assert "DEFENSE_IN_DEPTH_FIX" in res_c["fp_trap_codes"]
    assert "UNREVIEWED_THIRD_PARTY_CNA" in res_c["fp_trap_codes"]
    assert res_c["evidence_gap_category"] == "AMBIGUOUS_FIX_OR_UNRESOLVED_MECHANISM"
    assert res_c["credit_route"]["tier"] == "TIER_1_MICRO_SEMANTIC"


def test_zero_fp_guards_route_scoping_bundled_multi_advisory_and_pure_format(tmp_path):
    """Verify v2.1 real-world zero-FP guards:
    1. Route-scoped multi-advisory bundled fix (readest #4638 pattern) isolates the advisory's own
       endpoint route and prevents high-line-count AI edits on another route from causing a false positive.
    2. Un-scoped multi-advisory bundled fix emits MULTI_ADVISORY_BUNDLED_FIX and blocks AI FP.
    3. Pure code-formatting commit (`make format` / `code formatting`) on >=5 files emits
       LARGE_MIGRATION_OR_REFORMAT and blocks AI FP (openssl_encrypt CVE-2026-81718 pattern).
    """
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q", "-b", "main")

    # Human introduces /api/stripe/check route
    _commit(
        repo,
        {
            "src/app/api/stripe/check/route.ts": "export async function POST(req: Request) {\n  return ok(req);\n}\n",
            "src/mod_a.py": "def f_a(x):\n    return 'a' + str(x)\n",
            "src/mod_b.py": "def f_b(x):\n    return 'b' + str(x)\n",
            "src/mod_c.py": "def f_c(x):\n    return 'c' + str(x)\n",
            "src/mod_d.py": "def f_d(x):\n    return 'd' + str(x)\n",
            "src/mod_e.py": "def f_e(x):\n    return 'e' + str(x)\n",
        },
        "feat: add stripe check route and core helpers",
        "2025-06-29T10:00:00+0000",
        author_name="Alice Maintainer",
        author_email="alice@example.com",
    )
    # AI introduces a completely separate route /api/send/fetch-url with many lines
    _commit(
        repo,
        {
            "src/pages/api/send/fetch-url.ts": "\n".join(
                [f"export const rule{i} = {i};" for i in range(25)]
            ) + "\n",
        },
        "feat(send): add fetch-url endpoint\n\nCo-Authored-By: Claude Opus 4.7 <noreply@anthropic.com>",
        "2026-05-19T10:00:00+0000",
        author_name="Bob Dev",
        author_email="bob@example.com",
    )
    # Bundled security PR fixes BOTH /api/stripe/check (1 line) and /api/send/fetch-url (25 lines)
    fix_bundled = _commit(
        repo,
        {
            "src/app/api/stripe/check/route.ts": (
                "export async function POST(req: Request) {\n  checkOwner(req);\n  return ok(req);\n}\n"
            ),
            "src/pages/api/send/fetch-url.ts": "export const unified = true;\n",
        },
        "fix(security): harden fetch-url and stripe check (GHSA-1111-2222-3333, GHSA-4444-5555-6666)",
        "2026-06-18T10:00:00+0000",
        author_name="Alice Maintainer",
        author_email="alice@example.com",
    )
    # AI applies a 5-file pure formatting commit (`make format`)
    _commit(
        repo,
        {
            "src/mod_a.py": 'def f_a(x):\n    return "a" + str(x)\n',
            "src/mod_b.py": 'def f_b(x):\n    return "b" + str(x)\n',
            "src/mod_c.py": 'def f_c(x):\n    return "c" + str(x)\n',
            "src/mod_d.py": 'def f_d(x):\n    return "d" + str(x)\n',
            "src/mod_e.py": 'def f_e(x):\n    return "e" + str(x)\n',
        },
        "fix: Apply comprehensive code formatting via make format\n\nCo-Authored-By: Claude Opus 4.7 <noreply@anthropic.com>",
        "2026-06-20T10:00:00+0000",
        author_name="Bob Dev",
        author_email="bob@example.com",
    )
    fix_after_fmt = _commit(
        repo,
        {"src/mod_a.py": 'def f_a(x):\n    if x < 0:\n        raise ValueError()\n    return "a" + str(int(x))\n'},
        "fix: reject negative input in f_a",
        "2026-06-25T10:00:00+0000",
        author_name="Alice Maintainer",
        author_email="alice@example.com",
    )

    run_dir = tmp_path / "run"

    # Case 1: Advisory explicitly mentions /api/stripe/check -> route-scoped to stripe/check/route.ts -> NOT_AI!
    c_scoped = _make_case(run_dir, "001", "alias-route-scoped-01", ["GHSA-4444-5555-6666"], [
        ("GHSA-4444-5555-6666", "https://api.github.com/advisories/GHSA-4444-5555-6666", {
            "ghsa_id": "GHSA-4444-5555-6666",
            "type": "reviewed",
            "summary": "Subscription hijack in /api/stripe/check binds session to caller",
            "published_at": "2026-06-20T00:00:00Z",
            "withdrawn_at": None,
            "references": [f"https://github.com/acme/demo/commit/{fix_bundled}"],
            "vulnerabilities": [],
        }),
    ])
    res_scoped = rfa.analyze_new_case(c_scoped, repo_path=repo, write_output=False)
    assert res_scoped["verdict"] == "NOT_AI"
    assert res_scoped["dossier"]["git_forensics"]["blame_trace"]["advisory_path_scoped"] is True

    # Case 2: Generic advisory without route/file hint on same multi-advisory PR -> MULTI_ADVISORY_BUNDLED_FIX blocks FP!
    c_unscoped = _make_case(run_dir, "002", "alias-route-unscoped-02", ["GHSA-4444-5555-6666"], [
        ("GHSA-4444-5555-6666", "https://api.github.com/advisories/GHSA-4444-5555-6666", {
            "ghsa_id": "GHSA-4444-5555-6666",
            "type": "reviewed",
            "summary": "Server-side entitlement bug in checkout flow",
            "published_at": "2026-06-20T00:00:00Z",
            "withdrawn_at": None,
            "references": [f"https://github.com/acme/demo/commit/{fix_bundled}"],
            "vulnerabilities": [],
        }),
    ])
    res_unscoped = rfa.analyze_new_case(c_unscoped, repo_path=repo, write_output=False)
    assert res_unscoped["verdict"] == "EVIDENCE_GAP"
    assert "MULTI_ADVISORY_BUNDLED_FIX" in res_unscoped["fp_trap_codes"]

    # Case 3: Pure formatting commit (`make format`) on 5 files -> LARGE_MIGRATION_OR_REFORMAT blocks AI FP!
    c_fmt = _make_case(run_dir, "003", "alias-pure-format-03", ["GHSA-7777-8888-9999"], [
        ("GHSA-7777-8888-9999", "https://api.github.com/advisories/GHSA-7777-8888-9999", {
            "ghsa_id": "GHSA-7777-8888-9999",
            "type": "reviewed",
            "summary": "Negative value bypass in f_a",
            "published_at": "2026-06-26T00:00:00Z",
            "withdrawn_at": None,
            "references": [f"https://github.com/acme/demo/commit/{fix_after_fmt}"],
            "vulnerabilities": [],
        }),
    ])
    res_fmt = rfa.analyze_new_case(c_fmt, repo_path=repo, write_output=False)
    assert res_fmt["verdict"] == "EVIDENCE_GAP"
    assert "LARGE_MIGRATION_OR_REFORMAT" in res_fmt["fp_trap_codes"]






