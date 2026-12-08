"""Runtime guard keeping offline pytest suites off live Neon database connections."""
from __future__ import annotations

from pathlib import Path
import sys

import pytest

SCRIPTS = str(Path(__file__).resolve().parents[1])
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)


@pytest.fixture(autouse=True)
def _forbid_live_neon_connect(monkeypatch):
    import ledger_store

    def _blocked(*args, **kwargs):
        raise RuntimeError(
            "Tests must stay off live Neon (metered free tier); mock ledger_store.connect or use fixtures."
        )

    monkeypatch.setattr(ledger_store, "connect", _blocked)
