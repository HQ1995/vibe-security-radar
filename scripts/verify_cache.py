#!/usr/bin/env python3
from __future__ import annotations

import json
import math
import time
from pathlib import Path

CACHE_PATH = Path(__file__).resolve().parent / ".verify-cache.json"
DEFAULT_TTL = 7 * 24 * 3600


def load() -> dict:
    try:
        data = json.loads(CACHE_PATH.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def save(cache: dict) -> None:
    CACHE_PATH.write_text(json.dumps(cache, indent=0, sort_keys=True) + "\n", encoding="utf-8")


def fresh(entry: object, ttl: int = DEFAULT_TTL) -> bool:
    if not isinstance(entry, dict):
        return False
    verified = entry.get("verified_at")
    if isinstance(verified, bool) or not isinstance(verified, (int, float)) or not math.isfinite(verified):
        return False
    return time.time() - verified < ttl
