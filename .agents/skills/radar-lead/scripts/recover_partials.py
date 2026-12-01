"""Index retained work for the leader before selecting partial cases for blind audit."""
import argparse
import hashlib
import json
from pathlib import Path


def recover(ledger, archive):
    with ledger.open() as source:
        pending = {r["class_id"]: r for r in map(json.loads, source)
                   if r["status"] == "PARTIALLY_ANALYZED" and not r.get("duplicate_of_class_id")}
    matches = {}
    with archive.open("rb") as source:
        for number, raw in enumerate(source, 1):
            if not raw.strip():
                continue
            old = json.loads(raw)
            cid = old["class_id"]
            if cid not in pending:
                continue
            if cid in matches:
                raise ValueError(f"ambiguous archive entry for {cid}")
            current = pending[cid]
            shared = {i.upper() for i in old.get("advisory_ids", [])} & {i.upper() for i in current["advisory_ids"]}
            pointer = {"path": str(archive), "line": number, "line_sha256": hashlib.sha256(raw).hexdigest()}
            if not shared or not old.get("repo") or old["repo"].casefold() != str(current.get("repo")).casefold():
                matches[cid] = {"route": "VERIFY_IDENTITY", "archive": pointer}
                continue
            # Keep distinct prior gaps visible when historical assessments disagree.
            gaps = {key: value["remaining_gap"] for key, value in old.items()
                    if isinstance(value, dict) and isinstance(value.get("remaining_gap"), str)
                    and value["remaining_gap"].strip().lower() not in {"", "none", "null", "n/a", "unknown"}}
            fields = [k for k in ("partial_wave", "round6_research", "notai_causal_review",
                                  "blocked106", "blocked535") if old.get(k)]
            if gaps:
                route = "RECHECK_RECORDED_GAP"
            elif fields:
                route = "CHECK_PRIOR_WORK"
            else:
                route = "LOCATE_PRIMARY_EVIDENCE"
            matches[cid] = {"route": route, "archive": pointer, "historical_gaps": gaps,
                            "prior_work_fields": fields}
    for cid in sorted(pending):
        yield {"class_id": cid, "repo": pending[cid].get("repo"),
               **matches.get(cid, {"route": "LOCATE_ARCHIVE", "archive": None})}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("--ledger", type=Path, default=Path("artifacts/ledger.jsonl"))
    args = parser.parse_args()
    for row in recover(args.ledger, args.archive):
        print(json.dumps(row, ensure_ascii=False, sort_keys=True))
