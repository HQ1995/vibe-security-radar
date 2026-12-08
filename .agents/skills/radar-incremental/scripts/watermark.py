#!/usr/bin/env python3
from __future__ import annotations

import argparse
from datetime import timezone
import fcntl
import hashlib
import json
from pathlib import Path
import shutil

from intake_rows import instant

ROOT = Path(__file__).resolve().parents[4]
WATERMARK = ROOT / "artifacts" / "source-watermark.json"
SOURCES = ROOT / ".ai-slop" / "sources"


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def advance(run: Path, watermark: Path = WATERMARK, sources: Path = SOURCES) -> dict:
    sources.mkdir(parents=True, exist_ok=True)
    with (sources / ".watermark.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        return advance_locked(run, watermark, sources)


def advance_locked(run: Path, watermark: Path, sources: Path) -> dict:
    current = json.loads(watermark.read_text())
    capture_bytes = (run / "capture" / "coverage.json").read_bytes()
    coverage = json.loads(capture_bytes)
    delta, summary = run / "classification" / "delta.jsonl", run / "classification" / "summary.json"
    summary_bytes = summary.read_bytes()
    recorded = json.loads(summary_bytes)
    if coverage.get("status") != "COMPLETE":
        raise ValueError("capture is incomplete; its coverage gaps stay open and the watermark stays")
    if recorded.get("delta_sha256") != digest(delta):
        raise ValueError("delta does not match its summary")
    chain = current["delta_chain"]
    if [p["sha256"] for p in recorded.get("prior_deltas", [])] != [c["sha256"] for c in chain]:
        raise ValueError("the increment was not classified against the complete recorded chain")
    window = {key: coverage["window"][key] for key in ("start", "end", "inclusive")}
    if recorded.get("coverage") != coverage:
        raise ValueError("classification must use this exact completed capture")
    if instant(window["start"]) != instant(current["next_window_start"]) or window["inclusive"] is not True:
        raise ValueError("the increment must overlap the recorded boundary day")
    if instant(window["end"]) <= instant(current["source_capture_watermark"]):
        raise ValueError("the increment does not extend the watermark")
    target = sources / "deltas" / f"{len(chain) + 1:03d}-{window['end'].replace('-', '').replace(':', '')}"
    target.mkdir(parents=True, exist_ok=True)
    summary_sha = hashlib.sha256(summary_bytes).hexdigest()
    for src, expected in ((delta, recorded["delta_sha256"]), (summary, summary_sha)):
        dest = target / src.name
        if not dest.exists():
            temp = dest.with_suffix(".tmp")
            shutil.copyfile(src, temp)
            if digest(temp) != expected:
                raise ValueError(f"classified input changed during copy: {src}")
            temp.replace(dest)
        elif digest(dest) != expected:
            raise ValueError(f"existing delta chain file differs: {dest}")
    copied = target / "delta.jsonl"
    chain.append({"path": str(copied.relative_to(ROOT) if ROOT in copied.parents else copied), "sha256": recorded["delta_sha256"],
                  "summary_sha256": summary_sha, "window": window,
                  "components": recorded.get("components")})
    end_utc = instant(window["end"]).astimezone(timezone.utc)
    current.update(source_capture_watermark=window["end"], next_window_start=end_utc.strftime("%Y-%m-%dT00:00:00Z"),
                   verified_by={"run": run.name, "coverage_sha256": hashlib.sha256(capture_bytes).hexdigest(),
                                "classified_components": recorded.get("components")})
    temporary = watermark.with_suffix(".tmp")
    temporary.write_text(json.dumps(current, indent=2) + "\n")
    temporary.replace(watermark)
    return {"source_capture_watermark": window["end"], "chain_length": len(chain)}


def main() -> int:
    parser = argparse.ArgumentParser(description='Advance the source-capture watermark after a complete, classified increment')
    parser.add_argument("run", type=Path, help="increment directory holding capture/ and classification/")
    print(json.dumps(advance(parser.parse_args().run), sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
