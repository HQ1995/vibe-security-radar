#!/usr/bin/env python3
"""Offline unit tests for scripts/ledger_audit.py."""
from __future__ import annotations

import json
from pathlib import Path
import sqlite3
import sys
import zipfile

REPO = Path(__file__).resolve().parents[2]
SCRIPTS = REPO / "scripts"
sys.path.insert(0, str(SCRIPTS))

import ledger_audit as la


def _make_ghsa_db(path: Path) -> None:
    conn = sqlite3.connect(str(path))
    conn.execute(
        """
        CREATE TABLE ghsa (
            ghsa_id TEXT PRIMARY KEY,
            kind TEXT,
            published TEXT,
            modified TEXT,
            withdrawn TEXT,
            aliases_json TEXT,
            refs_json TEXT,
            pkgs_json TEXT,
            cwe_json TEXT,
            summary TEXT
        )
        """
    )
    rows = [
        # 1. Withdrawn GHSA matching ledger row
        (
            "GHSA-1111-2222-3333",
            "reviewed",
            "2026-06-01T00:00:00Z",
            "2026-06-02T00:00:00Z",
            "2026-06-03T00:00:00Z",
            json.dumps([]),
            json.dumps([{"type": "WEB", "url": "https://github.com/acme/app/security/advisories/GHSA-1111-2222-3333"}]),
            json.dumps([]),
            json.dumps([]),
            "Withdrawn advisory",
        ),
        # 2. Pre-window GHSA
        (
            "GHSA-2222-3333-4444",
            "reviewed",
            "2024-03-01T00:00:00Z",
            "2024-03-02T00:00:00Z",
            None,
            json.dumps([]),
            json.dumps([{"type": "PACKAGE", "url": "https://github.com/acme/legacy"}]),
            json.dumps([]),
            json.dumps([]),
            "Old advisory",
        ),
        # 3. Active GHSA linking CVE + GHSA split across two ledger rows
        (
            "GHSA-3333-4444-5555",
            "reviewed",
            "2026-07-01T00:00:00Z",
            "2026-07-02T00:00:00Z",
            None,
            json.dumps(["CVE-2026-30001"]),
            json.dumps([{"type": "PACKAGE", "url": "https://github.com/acme/split"}]),
            json.dumps([]),
            json.dumps([]),
            "Split duplicate advisory",
        ),
        # 4. Active reviewed GHSA missing from ledger (tests recall numerator/denominator)
        (
            "GHSA-4444-5555-6666",
            "reviewed",
            "2026-09-01T00:00:00Z",
            "2026-09-02T00:00:00Z",
            None,
            json.dumps(["CVE-2026-40001"]),
            json.dumps([{"type": "PACKAGE", "url": "https://github.com/acme/missed-app"}]),
            json.dumps([]),
            json.dumps([]),
            "Missed in-window advisory",
        ),
        # 5. Active reviewed GHSA linking a newly assigned alias to an existing CVE-only row
        (
            "GHSA-5555-6666-7777",
            "reviewed",
            "2026-08-01T00:00:00Z",
            "2026-08-02T00:00:00Z",
            None,
            json.dumps(["CVE-2026-50001"]),
            json.dumps([{"type": "PACKAGE", "url": "https://github.com/acme/clean"}]),
            json.dumps([]),
            json.dumps([]),
            "Clean advisory with linked alias",
        ),
    ]
    conn.executemany("INSERT INTO ghsa VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", rows)
    conn.commit()
    conn.close()


def _make_cvelist_zip(path: Path) -> None:
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr(
            "cves/2026/60xxx/CVE-2026-60001.json",
            json.dumps({"cveMetadata": {"cveId": "CVE-2026-60001", "state": "REJECTED", "datePublished": "2026-06-01T00:00:00Z"}}),
        )
        zf.writestr(
            "cves/2024/10xxx/CVE-2024-10001.json",
            json.dumps({"cveMetadata": {"cveId": "CVE-2024-10001", "state": "PUBLISHED", "datePublished": "2024-05-01T00:00:00Z"}}),
        )
        zf.writestr(
            "cves/2026/50xxx/CVE-2026-50001.json",
            json.dumps({"cveMetadata": {"cveId": "CVE-2026-50001", "state": "PUBLISHED", "datePublished": "2026-08-01T00:00:00Z"}}),
        )


def test_ledger_audit_detects_all_precision_and_recall_defects(tmp_path: Path) -> None:
    ledger = tmp_path / "ledger.jsonl"
    rows = [
        # Clean row missing official GHSA alias
        {"class_id": "alias-clean", "status": "UNANALYZED", "repo": "acme/clean", "advisory_ids": ["CVE-2026-50001"]},
        # Withdrawn GHSA row
        {"class_id": "alias-withdrawn", "status": "UNANALYZED", "repo": "acme/app", "advisory_ids": ["GHSA-1111-2222-3333"]},
        # Pre-window GHSA row
        {"class_id": "alias-pre-ghsa", "status": "UNANALYZED", "repo": "acme/legacy", "advisory_ids": ["GHSA-2222-3333-4444"]},
        # Pre-window CVE row
        {"class_id": "alias-pre-cve", "status": "UNANALYZED", "repo": "acme/old", "advisory_ids": ["CVE-2024-10001"]},
        # Rejected CVE row
        {"class_id": "alias-rejected", "status": "UNANALYZED", "repo": "acme/old", "advisory_ids": ["CVE-2026-60001"]},
        # Split duplicate pair
        {"class_id": "alias-split-1", "status": "UNANALYZED", "repo": "acme/split", "advisory_ids": ["CVE-2026-30001"]},
        {"class_id": "alias-split-2", "status": "UNANALYZED", "repo": "Acme/Split", "advisory_ids": ["GHSA-3333-4444-5555"]},
        # Non-product advisory db row
        {"class_id": "alias-advdb", "status": "UNANALYZED", "repo": "pypa/advisory-database", "advisory_ids": ["CVE-2026-70001"]},
        # Hygiene-excluded row should be ignored in live_eligible counts
        {
            "class_id": "alias-excluded",
            "status": "UNANALYZED",
            "repo": "xyh4ck/iot_poc",
            "advisory_ids": ["CVE-2026-80001"],
            "ledger_hygiene": {"funnel_eligible": False, "exclusion_reasons": ["POC_OR_CVE_DUMP"]},
        },
        # Renamed repo row
        {"class_id": "alias-renamed", "status": "UNANALYZED", "repo": "oldorg/tool", "advisory_ids": ["CVE-2026-90001"]},
        # Not-found 404 repo row
        {"class_id": "alias-404", "status": "UNANALYZED", "repo": "ghost/missing", "advisory_ids": ["CVE-2026-90002"]},
    ]
    ledger.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")

    months = tmp_path / "months.json"
    months.write_text(json.dumps({"months": {"2024-05": ["alias-pre-cve"], "2026-08": ["alias-clean"]}}), encoding="utf-8")

    gql = tmp_path / "gql.json"
    gql.write_text(
        json.dumps(
            {
                "oldorg/tool": {
                    "status": "OK",
                    "repo": {
                        "nameWithOwner": "neworg/tool",
                        "primaryLanguage": {"name": "Go"},
                        "isEmpty": False,
                        "defaultBranchRef": {
                            "name": "main",
                            "target": {"tree": {"entries": [{"name": "main.go", "type": "blob"}]}},
                        },
                    },
                },
                "ghost/missing": {"status": "ERROR"},
            }
        ),
        encoding="utf-8",
    )
    ghsa_db = tmp_path / "ghsa.sqlite"
    _make_ghsa_db(ghsa_db)
    cve_zip = tmp_path / "cves.zip"
    _make_cvelist_zip(cve_zip)

    report = la.audit_ledger(
        la.load_ledger(ledger),
        month_map=la.load_month_map(months),
        graphql_repos=json.loads(gql.read_text(encoding="utf-8")),
        ghsa_db_path=ghsa_db,
        cvelist_zip_path=cve_zip,
    )
    assert report["counts"]["active_rows"] == 11
    assert report["counts"]["hygiene_excluded_rows"] == 1
    assert report["counts"]["live_eligible_rows"] == 10

    pf = report["precision_findings"]
    assert pf["non_product_live_rows"] == 1
    assert pf["non_product_by_reason"] == {"METADATA_OR_ADVISORY_DB": 1}
    assert pf["pre_window_live_rows_offline"] == 1
    assert pf["renamed_live_repos"] == 1
    assert pf["not_found_live_repos"] == 1
    assert pf["repo_case_splits"] == 1

    gh = report["ghsa_crosscheck"]
    assert gh["all_withdrawn_live_rows"] == 1
    assert gh["pre_window_ghsa_live_rows"] == 1
    assert gh["split_duplicate_clusters"] == 1
    # alias-clean (missing GHSA-5555), alias-split-1 (missing GHSA-3333), alias-split-2 (missing CVE-2026-30001)
    assert gh["active_rows_missing_official_aliases"] == 3
    # In-window active reviewed product GHSAs: 3333 (in ledger), 4444 (missed), 5555 (in ledger) => 2/3
    assert gh["reviewed_in_window_product_total"] == 3
    assert gh["reviewed_in_window_product_in_ledger"] == 2

    cv = report["cvelist_crosscheck"]
    assert cv["all_rejected_live_rows"] == 1
    assert cv["pre_window_cve_live_rows"] == 1
