#!/usr/bin/env python3
"""Standalone public-site data contract tests (`vibe-security-radar` & `vsr-research`).

Uses ONLY the Python standard library plus the public helper modules (`site_preflight`,
`verify_cache`, `check_advisory_links`, `catalog_tool`) so `npm run build` (`postbuild`)
executes cleanly inside bare Node + Python containers (including Cloudflare Pages) with
zero `pip install` or private compiler dependencies, while also being natively collected
by `pytest`.
"""
from __future__ import annotations

from copy import deepcopy
import csv
import hashlib
import io
import json
from pathlib import Path
import re
import sys
import tempfile
import time

SCRIPTS_DIR = Path(__file__).resolve().parents[1]
ROOT = SCRIPTS_DIR.parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import catalog_tool  # type: ignore
import site_preflight  # type: ignore
import verify_cache  # type: ignore

DEFAULT_GATE_KEYS = (
    "identity",
    "ai_hunk",
    "topology",
    "but_for",
    "fix_reversal",
    "release",
    "uniqueness",
)


def _sample_public_case() -> dict:
    cand_sha = "a" * 40
    fix_sha = "b" * 40
    return {
        "case_id": "CVE-2026-12345",
        "aliases": ["GHSA-1111-2222-3333"],
        "repository": "acme/app",
        "repository_metadata": {
            "full_name": "acme/app",
            "language": "Python",
            "archived": False,
        },
        "contribution_class": "AI_DIRECT_ROOT",
        "candidate_set": [cand_sha],
        "carrier_set": [],
        "minimum_fix_set": [fix_sha],
        "publication_status": "confirmed",
        "publication_issues": [],
        "advisory_url": "https://www.cve.org/CVERecord?id=CVE-2026-12345",
        "gates": {k: "PASS" for k in DEFAULT_GATE_KEYS},
        "vulnerable_release": {"version": "1.0.0"},
        "fixed_release": {"version": "1.0.1"},
        "published_at": "2026-01-15",
        "severity": "HIGH",
        "cwes": ["CWE-78"],
        "description": "The AI-assisted change passed untrusted input to a shell command.",
        "references": ["https://www.cve.org/CVERecord?id=CVE-2026-12345"],
        "mechanism": "Unvalidated user options cross the command execution boundary.",
        "cause_category": "injection",
        "ai_provenance": {
            "family": "claude",
            "coverage": "complete",
            "candidate_count": 1,
            "named_candidate_count": 1,
        },
        "fix_authorship": {
            "classification": "no_ai_marker",
            "families": [],
            "fixes": [
                {
                    "sha": fix_sha,
                    "classification": "no_ai_marker",
                    "author": {
                        "name": "Example Maintainer",
                        "email": "maintainer@example.com",
                    },
                }
            ],
        },
        "code_evidence": {
            "summary": "The AI-assisted change left user input able to cross the security boundary.",
            "candidate_url": f"https://github.com/acme/app/commit/{cand_sha}",
            "fix_url": f"https://github.com/acme/app/commit/{fix_sha}",
            "advisory_url": "https://www.cve.org/CVERecord?id=CVE-2026-12345",
            "steps": [
                {
                    "title": "Root cause",
                    "detail": "The handler forwards raw input into the command runner.",
                },
                {
                    "title": "Fix",
                    "detail": "The later patch validates the argument list before execution.",
                },
            ],
            "display_hunks": [
                {
                    "file": "src/app.py",
                    "code": "@@ -1 +1 @@\n-old()\n+unsafe(user_input)",
                    "annotation": "The AI-assisted change forwards unchecked input to unsafe().",
                    "role": "candidate",
                },
                {
                    "file": "src/app.py",
                    "code": "@@ -1 +1 @@\n-unsafe(user_input)\n+safe(user_input)",
                    "annotation": "The fix routes input through safe() before execution.",
                    "role": "fix",
                },
            ],
            "candidate_patch_sha256": None,
            "fix_patch_sha256": None,
        },
        "unpatched": None,
        "ir_chain": None,
    }


def _isolated_eval_kwargs(case: dict) -> dict:
    cid = str(case.get("case_id") or "CVE-2026-12345").upper()
    repo = case.get("repository") or "acme/app"
    objs = sorted(
        [
            {
                "case_id": cid,
                "object_type": "commit",
                "repository": repo,
                "sha": str(sha).lower(),
            }
            for sha in (case.get("minimum_fix_set") or [])
        ],
        key=lambda r: (r["case_id"], r["sha"]),
    )
    objs_sha = hashlib.sha256(
        json.dumps(objs, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    return {
        "allowlist": {},
        "fix_object_witness": {
            "schema_version": 1,
            "verified_at": "2026-12-26",
            "verification_method": site_preflight.OFFLINE_WITNESS_VERIFICATION_METHOD,
            "live_verification_method": site_preflight.LIVE_WITNESS_VERIFICATION_METHOD,
            "objects_sha256": objs_sha,
            "objects": objs,
        },
        "publication_adjudications": {
            "schema_version": 1,
            "adjudications": [{"cve_id": "CVE-2026-99999", "label": "NOT_AI_CAUSAL"}],
        },
        "evidence_fetch_overrides": {},
        "evidence_required_roles": {
            "schema_version": 1,
            "artifact_kind": "code_evidence_required_roles",
            "roles": [],
            "role_count": 0,
            "roles_sha256": hashlib.sha256(b"").hexdigest(),
        },
        "publication_overrides": {},
    }


def _eval_sample(cases: list[dict], **kwargs) -> tuple[list[str], list[str], dict]:
    old_generated = site_preflight.GENERATED_CODE_EVIDENCE
    try:
        site_preflight.GENERATED_CODE_EVIDENCE = ROOT / "scripts" / "__nonexistent_cache__.json"
        return site_preflight.evaluate(
            {"cases": cases, "snapshot": _snapshot_for(cases)},
            **kwargs,
        )
    finally:
        site_preflight.GENERATED_CODE_EVIDENCE = old_generated


def _snapshot_for(cases: list[dict]) -> dict:
    confirmed = sum(1 for c in cases if c.get("publication_status") == "confirmed")
    qualified = sum(1 for c in cases if c.get("publication_status") == "qualified")
    provisional = sum(1 for c in cases if c.get("publication_status") == "provisional")
    return {
        "status": "PUBLISHED",
        "case_count": len(cases),
        "ai_root_cause": len(cases),
        "ai_code_flawed": 0,
        "ledger_total": 100,
        "ledger_reviewed": 40,
        "ledger_in_progress": 10,
        "ledger_not_started": 50,
        "confirmed_cases": confirmed,
        "qualified_cases": qualified,
        "provisional_cases": provisional,
        "exact_publication_dates": len(cases),
        "unknown_publication_dates": 0,
    }


def test_generated_site_data_passes_public_contract() -> None:
    data_path = ROOT / "web" / "src" / "generated" / "research-data.json"
    raw_text = data_path.read_text(encoding="utf-8")
    payload = json.loads(raw_text)
    allowlist = (
        json.loads((SCRIPTS_DIR / "site_preflight_allowlist.json").read_text(encoding="utf-8"))
        if (SCRIPTS_DIR / "site_preflight_allowlist.json").is_file()
        else {}
    )
    witness = (
        json.loads((SCRIPTS_DIR / "published-fix-object-witness.json").read_text(encoding="utf-8"))
        if (SCRIPTS_DIR / "published-fix-object-witness.json").is_file()
        else None
    )

    old_generated = site_preflight.GENERATED_CODE_EVIDENCE
    try:
        # Verify the contract passes even without the internal 3.8 MB generated-code-evidence cache.
        site_preflight.GENERATED_CODE_EVIDENCE = ROOT / "scripts" / "__nonexistent_cache__.json"
        errors, _, stats = site_preflight.evaluate(
            payload,
            allowlist,
            fix_object_witness=witness,
        )
    finally:
        site_preflight.GENERATED_CODE_EVIDENCE = old_generated

    assert errors == [], f"site_preflight errors: {errors[:10]}"
    assert sum(stats["publication_statuses"].values()) == len(payload["cases"])
    synthetic_prefix = "alias" + "-"
    assert not re.search(rf"\b{synthetic_prefix}[0-9a-f]{{6,}}\b", raw_text, re.I)

    cases = {case["case_id"]: case for case in payload["cases"]}
    assert "GHSA-723W-CRW6-P9HX" in cases["GHSA-8H88-GXP3-J7PG"]["aliases"]
    assert "GHSA-WV46-XPJ8-PW53" in cases["GHSA-WVPP-8HX9-P66J"]["aliases"]
    for cid, case in cases.items():
        hl = str(case.get("headline") or "").strip()
        assert 30 <= len(hl) <= 115, f"{cid}: missing or oversized headline: {hl!r}"
        assert "`" not in hl, f"{cid}: backtick in headline: {hl!r}"


def test_public_projection_and_leak_rejection() -> None:
    case = _sample_public_case()
    kwargs = _isolated_eval_kwargs(case)
    errors_ok, _, _ = _eval_sample([deepcopy(case)], **kwargs)
    assert errors_ok == [], f"baseline sample case failed: {errors_ok}"

    synthetic_internal_id = "alias" + "-" + "abcdef123456"
    leaked = deepcopy(case)
    leaked["class_id"] = synthetic_internal_id
    leaked["aliases"] = ["GHSA-1111-2222-3333", synthetic_internal_id]
    leaked["code_evidence"]["ai_marker"] = "Co-Authored-By: Claude"
    errors_leak, _, _ = _eval_sample([leaked], **kwargs)
    assert any("internal identifiers" in e for e in errors_leak)
    assert any("code_evidence.ai_marker" in e for e in errors_leak)

    projected = site_preflight.project_public_case(deepcopy(leaked))
    assert set(projected) <= site_preflight.PUBLIC_CASE_KEYS
    assert set(projected["code_evidence"]) <= site_preflight.PUBLIC_EVIDENCE_KEYS
    assert projected["aliases"] == ["GHSA-1111-2222-3333"]


def test_preflight_rejects_fail_gates_bad_copy_and_short_shas() -> None:
    base = _sample_public_case()
    kwargs = _isolated_eval_kwargs(base)

    c_fail = deepcopy(base)
    c_fail["gates"]["release"] = "FAIL"
    c_fail["publication_status"] = "qualified"
    errs_fail, _, _ = _eval_sample([c_fail], **kwargs)
    assert any("FAIL gates" in e for e in errs_fail)

    c_copy = deepcopy(base)
    c_copy["mechanism"] = "The AI candidate commit introduced an unsafe eval call."
    errs_copy, _, _ = _eval_sample([c_copy], **kwargs)
    assert any("forbidden reader copy" in e for e in errs_copy)

    c_sha = deepcopy(base)
    c_sha["candidate_set"] = ["abcd1234"]
    errs_sha, _, _ = _eval_sample([c_sha], **kwargs)
    assert any("full 40-hex commit SHAs" in e for e in errs_sha)


def test_preflight_blocks_adjudicated_not_ai_and_unwitnessed_fixes() -> None:
    base = _sample_public_case()
    kwargs = _isolated_eval_kwargs(base)
    kwargs["publication_adjudications"] = {
        "schema_version": 1,
        "adjudications": [
            {"cve_id": "GHSA-1111-2222-3333", "label": "NOT_AI_CAUSAL"},
        ],
    }
    errs_adj, _, _ = _eval_sample([base], **kwargs)
    assert any("adjudicated NOT_AI" in e for e in errs_adj)

    kwargs2 = _isolated_eval_kwargs(base)
    kwargs2["fix_object_witness"]["objects"] = []
    kwargs2["fix_object_witness"]["objects_sha256"] = hashlib.sha256(b"[]").hexdigest()
    errs_wit, _, _ = _eval_sample([base], **kwargs2)
    assert any("witness" in e.lower() for e in errs_wit)


def test_verify_cache_roundtrip_and_corrupt_recovery() -> None:
    with tempfile.TemporaryDirectory() as td:
        tmp_cache = Path(td) / ".verify-cache.json"
        old_path = verify_cache.CACHE_PATH
        try:
            verify_cache.CACHE_PATH = tmp_cache
            assert verify_cache.load() == {}
            now = time.time()
            verify_cache.save({"advisory_links": {"https://example.com": {"verified_at": now, "status": 200}}})
            loaded = verify_cache.load()
            assert verify_cache.fresh(loaded["advisory_links"]["https://example.com"])
            assert not verify_cache.fresh({"verified_at": now - 90 * 86400})
            tmp_cache.write_text("{corrupt-json", encoding="utf-8")
            assert verify_cache.load() == {}
        finally:
            verify_cache.CACHE_PATH = old_path


def test_catalog_tool_summary_lookup_diff_and_csv() -> None:
    payload = catalog_tool.load_catalog()
    summary = catalog_tool.summarize_catalog(payload, data_path=catalog_tool.DEFAULT_DATA)
    assert summary["case_count"] == len(payload["cases"])
    assert sum(summary["publication_statuses"].values()) == summary["case_count"]
    assert summary["data_sha256"] and len(summary["data_sha256"]) == 64

    found = catalog_tool.find_case(payload, "CVE-2025-4143")
    assert found is not None
    dossier = catalog_tool.format_case_dossier(payload, found)
    assert dossier["preferred_id"] == "CVE-2025-4143"
    assert dossier["url"] == "https://vibesecradar.com/cves/CVE-2025-4143/"

    csv_text = catalog_tool.render_findings_csv(payload)
    rows = list(csv.reader(io.StringIO(csv_text)))
    assert tuple(rows[0]) == catalog_tool.CSV_COLUMNS
    assert len(rows) == len(payload["cases"]) + 1
    assert ("alias" + "-") not in csv_text.lower()
    assert catalog_tool.csv_cell("=CMD()") == "'=CMD()"

    # Identity-aware diff recognizes alias promotion vs genuine add/remove
    old_p = {
        "snapshot": {"case_count": 2},
        "cases": [
            {"case_id": "GHSA-AAAA-BBBB-CCCC", "aliases": [], "contribution_class": "AI_DIRECT_ROOT"},
            {"case_id": "GHSA-DDDD-EEEE-FFFF", "aliases": [], "contribution_class": "AI_CODE_FLAWED"},
        ],
    }
    new_p = {
        "snapshot": {"case_count": 2},
        "cases": [
            {
                "case_id": "CVE-2026-99991",
                "aliases": ["GHSA-AAAA-BBBB-CCCC"],
                "contribution_class": "AI_INCOMPLETE_REMEDIATION",
            },
            {"case_id": "CVE-2026-99992", "aliases": [], "contribution_class": "AI_DIRECT_ROOT"},
        ],
    }
    diff = catalog_tool.compute_catalog_diff(old_p, new_p)
    assert diff["removed_case_ids"] == ["GHSA-DDDD-EEEE-FFFF"]
    assert diff["added_case_ids"] == ["CVE-2026-99992"]
    assert diff["rekeyed_count"] == 1
    assert diff["modified_count"] == 1


def main() -> int:
    tests = [
        fn
        for name, fn in sorted(globals().items())
        if name.startswith("test_") and callable(fn)
    ]
    for fn in tests:
        fn()
    print(f"{len(tests)} public contract tests passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
