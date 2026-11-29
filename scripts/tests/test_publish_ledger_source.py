from __future__ import annotations

import hashlib
import json

import pytest

import publish_tp_ledger


def test_load_ledger_rows_requires_database_url(monkeypatch) -> None:
    monkeypatch.setattr("ledger_store.load_env", lambda: None)
    monkeypatch.delenv("DATABASE_URL", raising=False)
    monkeypatch.delenv("DATABASE_URL_UNPOOLED", raising=False)
    with pytest.raises(SystemExit, match="DATABASE_URL"):
        publish_tp_ledger.load_ledger_rows(from_export=False)


def test_from_export_reads_jsonl_backup() -> None:
    rows = publish_tp_ledger.load_ledger_rows(from_export=True)
    assert rows
    assert any(row.get("status") in publish_tp_ledger.TP_STATUSES for row in rows)
    census = publish_tp_ledger.ledger_census(publish_tp_ledger.coverage_rows(rows))
    assert census["total"] == sum(not row.get("duplicate_of_class_id") for row in rows)
    assert census["closed"] + census["in_progress"] + census["not_started"] == census["total"]


def test_refreshing_export_marker_preserves_archived_hardlink(tmp_path, monkeypatch):
    import ledger_store

    export = tmp_path / "ledger.jsonl"
    export.write_bytes(b"")
    marker = ledger_store._marker_path(export)
    marker.write_text("{}")
    archive = tmp_path / "archived-marker.json"
    archive.hardlink_to(marker)
    monkeypatch.setattr(ledger_store, "_max_updated_at", lambda: "2026-11-28T12:00:00Z")
    monkeypatch.setattr(ledger_store, "snapshot_sha256", lambda: hashlib.sha256(b"").hexdigest())
    assert ledger_store.export_jsonl_incremental(export) is False
    assert json.loads(marker.read_bytes()) == {"updated_at": "2026-11-28T12:00:00Z"}
    assert archive.read_text() == "{}"


def test_export_matches_neon_gate(tmp_path, monkeypatch) -> None:
    import ledger_store

    monkeypatch.setattr(ledger_store, "load_env", lambda: None)
    digest = hashlib.sha256(publish_tp_ledger.LEDGER.read_bytes()).hexdigest()
    monkeypatch.setattr(ledger_store, "snapshot_sha256", lambda: digest)
    assert publish_tp_ledger.export_matches_neon() is True

    monkeypatch.setattr(ledger_store, "snapshot_sha256", lambda: "0" * 64)
    assert publish_tp_ledger.export_matches_neon() is False

    monkeypatch.setattr(publish_tp_ledger, "LEDGER", tmp_path / "absent.jsonl")
    assert publish_tp_ledger.export_matches_neon() is False


def test_only_canonical_ai_rows_are_published() -> None:
    row = {"class_id": "alias-a", "status": "AI_ROOT_CAUSE"}
    assert publish_tp_ledger.publishable(row, set())
    assert not publish_tp_ledger.publishable({**row, "status": "NOT_AI"}, set())
    assert not publish_tp_ledger.publishable({**row, "site_publication": {"publish": False}}, set())
    assert not publish_tp_ledger.publishable({**row, "duplicate_of_class_id": "alias-b"}, set())
    assert not publish_tp_ledger.publishable(row, {"alias-a"})


def test_research_coverage_counts_canonical_rows_by_publication_month() -> None:
    rows = [
        ("alias-a", "AI_ROOT_CAUSE", False, None),
        ("alias-b", "UNANALYZED", False, None),
        ("alias-c", "NOT_AI", True, None),
        ("alias-d", "PARTIALLY_ANALYZED", False, "2026-09-10T21:13:24Z"),
        ("alias-e", "NOT_AI", False, "2026-10-02T08:00:00Z"),
        ("alias-f", "BLOCKED", False, None),
    ]
    assert publish_tp_ledger.ledger_census(rows) == {
        "total": 5, "closed": 3, "in_progress": 1, "not_started": 1,
    }
    months = {"2026-08": ["alias-a", "alias-b", "alias-c"], "2024-01": ["alias-f"]}
    assert publish_tp_ledger.research_coverage(rows, months, "2025-05", "2026-09") == [
        {"month": "2026-08", "advisories": 2, "researched": 1},
        {"month": "2026-09", "advisories": 1, "researched": 0},
    ]
