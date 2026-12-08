#!/usr/bin/env python3
"""Comprehensive tests for EVIDENCE_GAP de-gapping, reclassification, anti-spoofing gates,
and 100%-coverage classification across all real ledger EVIDENCE_GAP/BLOCKED vulnerabilities."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

REPO = Path(__file__).resolve().parents[2]
SCRIPTS = REPO / "scripts"
SKILL_SCRIPTS = REPO / ".agents" / "skills" / "radar-audit" / "scripts"
for _p in (str(SCRIPTS), str(SKILL_SCRIPTS)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import audit_record_gates as gates
import evidence_gap_resolver as egr
import radar_fast_analyze as rfa
import radar_git as rg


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


def _commit(
    repo: Path,
    files: dict[str, str],
    msg: str,
    when: str,
    author_name: str = "Ada Human",
    author_email: str = "ada@gatech.edu",
    committer_name: str | None = None,
    committer_email: str | None = None,
) -> str:
    for rel, content in files.items():
        target = repo / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    _git(repo, "add", "-A")
    _git(
        repo, "commit", "-q", "-m", msg,
        env_extra={
            "GIT_AUTHOR_NAME": author_name,
            "GIT_AUTHOR_EMAIL": author_email,
            "GIT_COMMITTER_NAME": committer_name or author_name,
            "GIT_COMMITTER_EMAIL": committer_email or author_email,
            "GIT_AUTHOR_DATE": when,
            "GIT_COMMITTER_DATE": when,
        },
    )
    return _git(repo, "rev-parse", "HEAD")


def _make_case(
    root: Path,
    key: str,
    class_id: str,
    advisory_ids: list[str],
    payloads: list[tuple[str, str, dict]],
    repo_slug: str = "acme/demo",
) -> Path:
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


def _ghsa(gid: str, refs: list[str] | None = None, summary: str = "", vulns: list[dict] | None = None) -> dict:
    return {
        "ghsa_id": gid,
        "summary": summary,
        "published_at": "2026-03-05T00:00:00Z",
        "updated_at": "2026-03-05T00:00:00Z",
        "withdrawn_at": None,
        "references": refs or [],
        "vulnerabilities": vulns or [],
    }


def test_evidence_gap_de_gapping_scenarios_17_to_24_end_to_end(tmp_path):
    """Verify all 8 advanced EVIDENCE_GAP resolution and structured gap-classification scenarios end-to-end."""
    # Repo 1: Main de-gapping repo (Scenarios 17, 18, 19, 20, 21a, 21b, 23)
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q", "-b", "main")

    # Scenario 18: Pre-AI 2016 parentless 20-file bulk root import -> NOT_AI via pre_ai_era_boundary!
    bulk_files = {f"legacy/mod_{i:02d}.py": f"VAL_{i} = {i}\n" for i in range(19)}
    bulk_files["legacy/xml_parse.py"] = "def parse_xml(ptr):\n    return eval(ptr)\n"
    root_import = _commit(
        repo, bulk_files, "Initial public import from SVN trunk", "2016-06-15T12:00:00+0000",
        author_name="root", author_email="root@localhost",
    )
    _git(repo, "tag", "v1.0.0")
    s18_fix = _commit(
        repo,
        {"legacy/xml_parse.py": "def parse_xml(ptr):\n    return str(ptr)\n"},
        "fix: null check in parse_xml",
        "2026-01-05T12:00:00+0000",
    )
    _git(repo, "tag", "v1.0.1")

    # Scenario 17: Pre-AI 2019 atomic commit with placeholder author (laotzu <devnull@localhost>) -> NOT_AI!
    s17_bic = _commit(
        repo,
        {"src/stream.py": "def decode_stream(filters):\n    return eval(filters)\n"},
        "feat: chained stream filters",
        "2019-03-10T12:00:00+0000",
        author_name="laotzu",
        author_email="devnull@localhost",
    )
    _git(repo, "tag", "v1.1.0")
    s17_fix = _commit(
        repo,
        {"src/stream.py": "def decode_stream(filters):\n    return str(filters)\n"},
        "fix: bound stream filter loop",
        "2026-01-10T12:00:00+0000",
    )
    _git(repo, "tag", "v1.1.1")

    # Scenario 19: Universal-AI 2-member squash incomplete fix over prior human origin (dgraph pattern) -> AI_CODE_FLAWED!
    s19_human = _commit(
        repo,
        {"src/admin.py": "def handle_admin(req):\n    return run_admin(req)\n"},
        "feat: add admin endpoints",
        "2020-02-01T12:00:00+0000",
    )
    s19_squash = _commit(
        repo,
        {"src/admin.py": "def handle_admin(req, strict=False):\n    return run_admin(req) if not strict else deny()\n"},
        (
            "fix(admin): guard admin endpoints (#88)\n\n"
            "* chore: consolidate shared helpers\n\n"
            "Co-authored-by: Claude <noreply@anthropic.com>\n\n"
            "* chore: unify server startup plumbing\n\n"
            "Co-authored-by: Claude <noreply@anthropic.com>\n\n"
            "Co-authored-by: Claude <noreply@anthropic.com>"
        ),
        "2026-01-15T12:00:00+0000",
        committer_name="GitHub",
        committer_email="noreply@github.com",
    )
    _git(repo, "tag", "v1.2.0")
    s19_fix = _commit(
        repo,
        {"src/admin.py": "def handle_admin(req, strict=True):\n    return deny() if strict else run_admin(req)\n"},
        "fix(admin): enforce strict auth on all admin endpoints",
        "2026-01-20T12:00:00+0000",
    )
    _git(repo, "tag", "v1.2.1")

    # Scenario 20: Mixed AI + human 3-member squash (1 Copilot trailer at bottom only, rustfs pattern) -> EVIDENCE_GAP!
    _commit(
        repo,
        {"src/events.py": "def add_target(req):\n    return eval(req)\n"},
        (
            "feat(admin): enhance event handlers (#530)\n\n"
            "* add event admin api\n"
            "* refact bucket replication\n"
            "* update disk endpoint\n\n"
            "Co-authored-by: Bob Human <bob@corp.io>\n"
            "Co-authored-by: Copilot <175728472+Copilot@users.noreply.github.com>"
        ),
        "2026-01-22T12:00:00+0000",
        committer_name="GitHub",
        committer_email="noreply@github.com",
    )
    _git(repo, "tag", "v1.3.0")
    s20_fix = _commit(
        repo,
        {"src/events.py": "def add_target(req):\n    return str(req)\n"},
        "fix(admin): enforce event admin auth",
        "2026-01-24T12:00:00+0000",
    )
    _git(repo, "tag", "v1.3.1")

    # Scenario 21a: Post-AI placeholder author WITH DCO Signed-off-by trailer -> recovered -> NOT_AI!
    s21a_bic = _commit(
        repo,
        {"src/dco.py": "def parse_dco(x):\n    return eval(x)\n"},
        "feat: add dco parser\n\nSigned-off-by: Ada Lovelace <ada@gatech.edu>",
        "2026-01-26T12:00:00+0000",
        author_name="ada",
        author_email="ada@localhost",
        committer_name="GitHub",
        committer_email="noreply@github.com",
    )
    _git(repo, "tag", "v1.4.0")
    s21a_fix = _commit(
        repo,
        {"src/dco.py": "def parse_dco(x):\n    return str(x)\n"},
        "fix: sanitize dco parser",
        "2026-01-28T12:00:00+0000",
    )
    _git(repo, "tag", "v1.4.1")

    # Scenario 21b: Post-AI placeholder author correlated via same-repo verified human commit -> NOT_AI!
    _commit(
        repo,
        {"src/helper.py": "X = 1\n"},
        "chore: helper",
        "2026-01-29T12:00:00+0000",
        author_name="Catalin Dev",
        author_email="catalin@realcorp.io",
    )
    s21b_bic = _commit(
        repo,
        {"src/corr.py": "def load_corr(x):\n    return eval(x)\n"},
        "feat: add corr loader",
        "2026-01-30T12:00:00+0000",
        author_name="Catalin Dev",
        author_email="catalin@localhost",
    )
    _git(repo, "tag", "v1.5.0")
    s21b_fix = _commit(
        repo,
        {"src/corr.py": "def load_corr(x):\n    return str(x)\n"},
        "fix: sanitize corr loader",
        "2026-02-01T12:00:00+0000",
    )
    _git(repo, "tag", "v1.5.1")

    # Scenario 23: External npm publish-token compromise (tags skip v2.3.0) -> NOT_AI!
    _git(repo, "tag", "v2.2.3")
    _git(repo, "tag", "v2.4.0")

    # Repo 2: Anti-attribution policy repo (Scenario 22: CLAUDE.md forbids Co-Authored-By -> EVIDENCE_GAP!)
    policy_repo = tmp_path / "policy_repo"
    policy_repo.mkdir()
    _git(policy_repo, "init", "-q", "-b", "main")
    _commit(
        policy_repo,
        {
            "CLAUDE.md": "# Guidelines\nDo not add Co-Authored-By or AI attribution trailers to commits.\n",
            "src/session.py": "SESSIONS = {}\n",
        },
        "init: repo with anti-attribution policy",
        "2026-01-01T12:00:00+0000",
    )
    _commit(
        policy_repo,
        {"src/session.py": "SESSIONS = {}\ndef register(k, v):\n    SESSIONS[k] = v\n"},
        "feat: unbounded session registry",
        "2026-02-01T12:00:00+0000",
    )
    _git(policy_repo, "tag", "v1.0.0")
    s22_fix = _commit(
        policy_repo,
        {"src/session.py": "SESSIONS = {}\ndef register(k, v):\n    if len(SESSIONS) < 1000: SESSIONS[k] = v\n"},
        "fix: cap session registry",
        "2026-02-10T12:00:00+0000",
    )
    _git(policy_repo, "tag", "v1.0.1")

    run_dir = tmp_path / "run"

    # Run Scenarios 17, 18, 19, 20, 21a, 21b, 23 on main repo
    main_cases = [
        ("017", "NOT_AI", None, _make_case(run_dir, "017", "alias-s17", ["GHSA-0017-0017-0017"], [
            ("GHSA-0017-0017-0017", "https://api.github.com/advisories/GHSA-0017-0017-0017", _ghsa("GHSA-0017-0017-0017", [f"https://github.com/acme/demo/commit/{s17_fix}"])),
        ])),
        ("018", "NOT_AI", None, _make_case(run_dir, "018", "alias-s18", ["GHSA-0018-0018-0018"], [
            ("GHSA-0018-0018-0018", "https://api.github.com/advisories/GHSA-0018-0018-0018", _ghsa("GHSA-0018-0018-0018", [f"https://github.com/acme/demo/commit/{s18_fix}"])),
        ])),
        ("019", "AI_CODE_FLAWED", None, _make_case(run_dir, "019", "alias-s19", ["GHSA-0019-0019-0019"], [
            ("GHSA-0019-0019-0019", "https://api.github.com/advisories/GHSA-0019-0019-0019", _ghsa("GHSA-0019-0019-0019", [f"https://github.com/acme/demo/commit/{s19_fix}"])),
        ])),
        ("020", "EVIDENCE_GAP", "UNREACHABLE_POST_AI_AGGREGATE", _make_case(run_dir, "020", "alias-s20", ["GHSA-0020-0020-0020"], [
            ("GHSA-0020-0020-0020", "https://api.github.com/advisories/GHSA-0020-0020-0020", _ghsa("GHSA-0020-0020-0020", [f"https://github.com/acme/demo/commit/{s20_fix}"])),
        ])),
        ("021a", "NOT_AI", None, _make_case(run_dir, "021a", "alias-s21a", ["GHSA-0021-0021-0021"], [
            ("GHSA-0021-0021-0021", "https://api.github.com/advisories/GHSA-0021-0021-0021", _ghsa("GHSA-0021-0021-0021", [f"https://github.com/acme/demo/commit/{s21a_fix}"])),
        ])),
        ("021b", "NOT_AI", None, _make_case(run_dir, "021b", "alias-s21b", ["GHSA-0021-0021-0022"], [
            ("GHSA-0021-0021-0022", "https://api.github.com/advisories/GHSA-0021-0021-0022", _ghsa("GHSA-0021-0021-0022", [f"https://github.com/acme/demo/commit/{s21b_fix}"])),
        ])),
        ("023", "NOT_AI", None, _make_case(run_dir, "023", "alias-s23", ["GHSA-0023-0023-0023"], [
            ("GHSA-0023-0023-0023", "https://api.github.com/advisories/GHSA-0023-0023-0023", _ghsa(
                "GHSA-0023-0023-0023", [],
                summary="Unauthorized package 2.3.0 published via stolen npm publish token (registry-side tarball modification).",
                vulns=[{"vulnerable_version_range": "= 2.3.0", "first_patched_version": "2.4.0"}],
            )),
        ])),
    ]

    out = {}
    with rg.GitSession(repo) as sess:
        for key, exp_v, exp_cat, cdir in main_cases:
            res = rfa.analyze_new_case(cdir, repo_path=repo, session=sess)
            out[key] = res
            assert res["self_verified"] is True, f"{key} errors: {res['gate_errors']}"
            assert res["gate_errors"] == []
            assert res["review_signals"] == []
            assert res["verdict"] == exp_v, f"{key} got {res['verdict']} expected {exp_v}"
            assert res["evidence_gap_category"] == exp_cat, f"{key} cat {res['evidence_gap_category']} != {exp_cat}"

    assert out["017"]["record"]["introducer_sha"] == s17_bic
    assert out["017"]["record"]["pre_ai_era_boundary"]["earliest_observed_date"] == "2019-03-10"
    assert out["018"]["record"]["introducer_sha"] == root_import
    assert out["018"]["record"]["pre_ai_era_boundary"]["evidence_type"] == "GIT_ROOT_IMPORT"
    assert out["019"]["record"]["introducer_sha"] == s19_squash
    assert out["019"]["record"]["universal_ai_squash"]["member_count"] == 2
    assert s19_human in out["019"]["record"]["flaw_origin"]
    assert out["021a"]["record"]["introducer_sha"] == s21a_bic
    assert out["021b"]["record"]["introducer_sha"] == s21b_bic
    assert out["023"]["record"]["no_bic_reason"] == "EXTERNAL_REGISTRY_COMPROMISE"

    # Scenario 22: Anti-attribution policy suppression -> EVIDENCE_GAP (SUPPRESSED_AI_DISCLOSURE_POLICY)
    c22 = _make_case(run_dir, "022", "alias-s22", ["GHSA-0022-0022-0022"], [
        ("GHSA-0022-0022-0022", "https://api.github.com/advisories/GHSA-0022-0022-0022", _ghsa("GHSA-0022-0022-0022", [f"https://github.com/acme/policy/commit/{s22_fix}"])),
    ], repo_slug="acme/policy")
    res22 = rfa.analyze_new_case(c22, repo_path=policy_repo)
    assert res22["self_verified"] is True and res22["gate_errors"] == []
    assert res22["verdict"] == "EVIDENCE_GAP"
    assert res22["evidence_gap_category"] == "SUPPRESSED_AI_DISCLOSURE_POLICY"
    assert "ANTI_ATTRIBUTION_POLICY_SUPPRESSION" in res22["fp_trap_codes"]

    # Scenario 24a: Closed-source product repo without clone -> CLOSED_SOURCE_OR_PRIVATE_REPO
    c24a = _make_case(run_dir, "024a", "alias-s24a", ["GHSA-0024-0024-0001"], [
        ("GHSA-0024-0024-0001", "https://api.github.com/advisories/GHSA-0024-0024-0001", _ghsa("GHSA-0024-0024-0001", [], summary="Closed-source CLI sandbox issue")),
    ], repo_slug="anthropics/claude-code")
    res24a = rfa.analyze_new_case(c24a, repo_path=None)
    assert res24a["self_verified"] is True
    assert res24a["verdict"] == "EVIDENCE_GAP"
    assert res24a["evidence_gap_category"] == "CLOSED_SOURCE_OR_PRIVATE_REPO"

    # Scenario 24b: Non-product meta/exploit repo without clone -> WRONG_OR_NON_PRODUCT_REPO
    c24b = _make_case(run_dir, "024b", "alias-s24b", ["GHSA-0024-0024-0002"], [
        ("GHSA-0024-0024-0002", "https://api.github.com/advisories/GHSA-0024-0024-0002", _ghsa("GHSA-0024-0024-0002", [], summary="Advisory tracked in https://github.com/vendor/real-product")),
    ], repo_slug="pypa/advisory-database")
    res24b = rfa.analyze_new_case(c24b, repo_path=None)
    assert res24b["self_verified"] is True
    assert res24b["verdict"] == "EVIDENCE_GAP"
    assert res24b["evidence_gap_category"] == "WRONG_OR_NON_PRODUCT_REPO"
    assert "vendor/real-product" in (res24b["evidence_gap_classification"].get("suggested_upstream_repos") or [])


def test_anti_spoofing_gates_reject_fake_chronology_and_fake_universal_squash(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q", "-b", "main")
    _commit(repo, {"a.py": "x = 1\n"}, "init", "2026-01-01T12:00:00+0000")
    mixed_squash = _commit(
        repo,
        {"a.py": "x = 2\n"},
        "feat: mixed (#9)\n\n* part 1\n* part 2\n\nCo-authored-by: Claude <noreply@anthropic.com>",
        "2026-02-01T12:00:00+0000",
        author_name="root",
        author_email="root@localhost",
        committer_name="GitHub",
        committer_email="noreply@github.com",
    )
    fix_sha = _commit(repo, {"a.py": "x = 3\n"}, "fix: a", "2026-02-10T12:00:00+0000")

    # 1. Spoofing pre_ai_era_boundary on a 2026 commit MUST fail check_git_evidence
    spoof_pre_ai = {
        "class_id": "alias-spoof1",
        "protocol_version": gates.CURRENT_PROTOCOL,
        "verdict": "NOT_AI",
        "advisory_ids": ["GHSA-1111-2222-3333"],
        "advisory_disposition": "ACTIVE",
        "advisory_aliases": [{"id": "GHSA-1111-2222-3333", "state": "ACTIVE"}],
        "introducer_sha": mixed_squash,
        "bic_granularity": "ATOMIC",
        "fix_sha": fix_sha,
        "fix_granularity": "ATOMIC",
        "ai_marker": {"state": "ABSENT"},
        "fix_ai_marker": {"state": "ABSENT"},
        "identity_class": "PLACEHOLDER",
        "disclosure_convention": "CONVENTION_NOT_OBSERVED",
        "pre_ai_era_boundary": {
            "earliest_observed_date": "2019-01-01",
            "evidence_type": "GIT_COMMIT_DATE",
            "basis": "Claimed 2019 date on a 2026 commit to test anti-spoofing gate.",
        },
        "flip_condition": "New evidence.",
        "impact": {"affected": "v1", "prerequisites": "none", "effect": "bug"},
        "evidence": "Testing anti-spoofing.",
    }
    errs_pre = gates.check_git_evidence(spoof_pre_ai, repo)
    assert any("pre_ai_era_boundary contradicts commit" in e for e in errs_pre)

    # 2. Spoofing universal_ai_squash on a mixed squash (0/2 member blocks marked) MUST fail check_git_evidence
    spoof_uas = {
        **spoof_pre_ai,
        "verdict": "AI_ROOT_CAUSE",
        "ai_on_bic": True,
        "bic_granularity": "AGGREGATE_MEMBERS_UNREACHABLE",
        "decomposition_probe": "Checked local refs and object store with zero pre-squash commits found.",
        "ai_marker": {"state": "PRESENT", "sha": mixed_squash, "source": "commit", "quote": "Co-authored-by: Claude <noreply@anthropic.com>"},
        "universal_ai_squash": {"member_count": 2, "ai_marked_members": 2, "quote": "Co-authored-by: Claude <noreply@anthropic.com>"},
    }
    errs_uas = gates.check_git_evidence(spoof_uas, repo)
    assert any("universal_ai_squash" in e and "not supported" in e for e in errs_uas)

    # 3. Invalid evidence_gap_category or placing it on NOT_AI MUST fail strict gates
    assert any("evidence_gap_category" in e for e in gates.check_record_strict({**spoof_pre_ai, "evidence_gap_category": "CLOSED_SOURCE_OR_PRIVATE_REPO"}))
    assert any("evidence_gap_category" in e for e in gates.check_record_strict({
        **spoof_pre_ai, "verdict": "EVIDENCE_GAP", "remaining_gap": "open", "evidence_gap_category": "BOGUS_CAT",
    }))


def test_real_ledger_all_85_evidence_gap_cases_100_percent_classified():
    """Read-only regression audit confirming 100% classification of all EVIDENCE_GAP/BLOCKED rows in artifacts/ledger.jsonl."""
    report = egr.classify_all_ledger_gaps()
    total = report["total_evidence_gap_cases"]
    assert total >= 85
    assert report["classified_cases"] == total
    assert report["classification_coverage"] == "100.0%"
    assert (
        report["reclassifiable_now_count"]
        + report["verify_timestamp_for_not_ai_count"]
        + report["irreducible_evidence_gap_count"]
        == total
    )
    assert sum(report["irreducible_gap_category_counts"].values()) == report["irreducible_evidence_gap_count"]

    by_id = {item["class_id"]: item for item in report["items"]}

    # Verify key deterministically reclassifiable real-world cases
    assert by_id["alias-97e271a7ec3c79f3e4a69b09"]["target_verdict"] == "AI_CODE_FLAWED"  # dgraph universal-AI squash
    assert by_id["alias-97e271a7ec3c79f3e4a69b09"]["rule"] == "UNIVERSAL_AI_SQUASH"
    for cid in (
        "alias-0008d293b73f0bed3565865b",  # iccdev 2016
        "alias-29dedb40ead513739ee1d647",  # filebrowser 2017
        "alias-7a2459dc49282ed43dc68597",  # lucee pre-2009
        "alias-8f3e3e7d9693a1f45aefbbf6",  # c3p0 pre-2001
        "alias-864d00c2b4f5a22536a51fd8",  # ognl 2019
        "alias-a8224a660420162524597711",  # russh 2020 Pijul
        "alias-e674a98ac232317d8ce19044",  # ironic 2020-12-30
        "alias-4dd7bb843485e57830ea20b0",  # cline npm token theft
        "alias-ebad1708d89d12f7d64f6ef2",  # guardrails-ai PyPI token theft
    ):
        assert by_id[cid]["resolution_status"] == "RECLASSIFY_NOW"
        assert by_id[cid]["target_verdict"] == "NOT_AI"
    # alias-4167753889fa36da2c3814f0 (AIT Themes 2020, CVE-2025-34083) was folded as a CNA-rejected duplicate of CVE-2020-36849
    if "alias-4167753889fa36da2c3814f0" in by_id:
        assert by_id["alias-4167753889fa36da2c3814f0"]["resolution_status"] == "RECLASSIFY_NOW"
        assert by_id["alias-4167753889fa36da2c3814f0"]["target_verdict"] == "NOT_AI"

    # Verify key irreducible structured gap categories
    assert by_id["alias-7b1fd26aee87918eee2d6f4a"]["evidence_gap_category"] == "SUPPRESSED_AI_DISCLOSURE_POLICY"
    assert by_id["alias-ff3fa870e1a23f5c964f7fb2"]["evidence_gap_category"] == "UNRELEASED_VULNERABLE_WINDOW"
    assert by_id["alias-12f214da878061b7ee08fe43"]["evidence_gap_category"] == "POST_AI_PLACEHOLDER_IDENTITY"
    assert by_id["alias-06463c37d2ade710082409c5"]["evidence_gap_category"] == "CLOSED_SOURCE_OR_PRIVATE_REPO"
    assert by_id["alias-3971bb398db5bccb6946398f"]["evidence_gap_category"] == "UNREACHABLE_POST_AI_AGGREGATE"
    assert by_id["alias-8714708274c217315eb47ceb"]["evidence_gap_category"] == "AMBIGUOUS_FIX_OR_UNRESOLVED_MECHANISM"
    assert by_id["alias-7d2ced369e9c2874e10e31c5"]["evidence_gap_category"] == "MISSING_POST_AI_HISTORY_OBJECT"
    assert by_id["alias-3a1abe0d3f5edb00919e3084"]["evidence_gap_category"] == "WRONG_OR_NON_PRODUCT_REPO"
