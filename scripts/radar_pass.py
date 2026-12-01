"""Freeze the canonical review population and count independent reviews from this pass."""
import argparse
from collections import Counter
import json
from pathlib import Path
from tempfile import TemporaryDirectory

import radar_case as case
import ledger_store


def freeze(out, ledger, cutoff, batch_size):
    if out.exists() or not 1 <= batch_size <= 999:
        raise ValueError("choose a new pass directory and a batch size of 1 to 999")
    case.run_dir(out.name)  # Same identifier rules as prepare.
    data = ledger.read_bytes()
    rows = [json.loads(line) for line in data.splitlines() if line.strip()]
    ids = sorted(row["class_id"] for row in rows if not row.get("duplicate_of_class_id"))
    if not ids or len(set(ids)) != len(ids):
        raise ValueError("empty population or repeated canonical identity")
    meta = dict(name=out.name, cutoff=cutoff, ledger_sha256=ledger_store.sha256(data), raw=len(rows),
                canonical=len(ids), batches={})
    out.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=out.parent) as tmp:
        staged = Path(tmp) / "pass"
        staged.mkdir()
        for start in range(0, len(ids), batch_size):
            run = f"{out.name}-{start // batch_size + 1:04d}"
            if case.run_dir(run).exists():
                raise ValueError(f"run name already in use: {run}")
            path = staged / f"{run}.txt"
            path.write_text("".join(cid + "\n" for cid in ids[start:start + batch_size]))
            meta["batches"][run] = case.digest(path)
        case.write(staged / "pass.json", meta)
        staged.rename(out)
    return {k: v for k, v in meta.items() if k != "batches"} | {"batches": len(meta["batches"])}


def reviewed_followup(directory, info, landed, previous, current):
    """Verify a reviewed revision against the ledger history saved at readback."""
    path = directory / "land/followup-history.json"
    if not path.is_file() or not current or current["status"] != previous["status"]:
        return False
    history = case.read(path)
    if history["class_id"] != info["class_id"] or not current.get("causal_research", {}).get("withdrawal_review"):
        return False
    if len(history["versions"]) < 2:
        return False
    before, after = history["versions"][-2:]
    if (before["revision"] != landed["revision"] or before["row"] != previous
            or before["change_set_id"] != landed["change_set_id"]
            or after["revision"] != before["revision"] + 1 or after["row"] != current
            or after["checksum"] != ledger_store.sha256(ledger_store.raw_row(current))):
        return False
    owners = {case.auditor_model(role["model"]) for name, role in info["roles"].items()
              if name in {"reviewer", "adjudicator"}}
    for assessment in history["assessments"]:
        if (assessment["assessment_id"] not in after["source_assessment_ids"]
                or assessment["base_ledger_revision"] != before["revision"]
                or assessment["base_row_checksum"] != before["checksum"]
                or assessment["metadata"].get("kind") != "withdrawal_review"
                or case.auditor_model(assessment["model_name"]) not in owners):
            continue
        response = json.loads(assessment["raw_output"])
        review = case.radar_focus.reply_object(response)
        if (case.auditor_model(response.get("model")) == case.auditor_model(assessment["model_name"])
                and review.get("decision") == "ACCEPT" and review.get("row_sha256") == after["checksum"]):
            return True
    return False


def review_state(directory, info, state, current):
    review = case.review_of(directory)
    gate = case.read(directory / "gate.json")
    seal = case.read(directory / "SEAL.json")
    if info.get("focused") and case.direct_review(directory):
        case.verify_direct(directory, info)
        required = {"auditor1", "factcheck", "inputs"}
    else:
        lanes = case.lanes_of(info)
        models = {case.auditor_model(info["roles"][lane]["model"]) for lane in lanes}
        if len(lanes) < 2 or len(models) != len(lanes) or not all(models):
            return "NEEDS_RECHECK"
        required = {*lanes, "adjudicator"}
        if info.get("focused"):
            required.add("factcheck")
    if not required <= seal.keys() or case.changes(directory):
        return "NEEDS_RECHECK"
    if review["decision"] == "RETURN":
        return "RETURNED"
    if gate["outcome"] == "BLOCKED":
        return "RESEARCH_BLOCKED"
    if gate["outcome"] != "ACCEPTED" or not gate["delivery_valid"]:
        return "NEEDS_RECHECK"
    if state["phase"] == "CHECKED":
        if current is None or ledger_store.sha256(ledger_store.raw_row(current)) != info["base"]["row_sha256"]:
            return "NEEDS_RECHECK"
        return "REVIEW_ACCEPTED"
    patch = case.read(directory / "land/patch.jsonl")
    if ("reviewer" not in seal or not state.get("change_set_id")
            or state["revision"] != patch["expected_revision"] + 1
            or state["status"] != patch["row"]["status"] or state["status"] == "BLOCKED"):
        return "NEEDS_RECHECK"
    if current != patch["row"] and not reviewed_followup(directory, info, state, patch["row"], current):
        return "NEEDS_RECHECK"
    return "VERIFIED_AND_LANDED"


def progress(out, ledger):
    meta = case.read(out / "pass.json")
    current = {row["class_id"]: row for _, row in ledger_store.read_jsonl(ledger)}
    counts, seen = Counter(), set()
    for run, expected in meta["batches"].items():
        path = out / f"{run}.txt"
        if case.digest(path) != expected:
            raise ValueError(f"batch manifest changed: {run}")
        ids = path.read_text().splitlines()
        if len(set(ids)) != len(ids) or seen.intersection(ids):
            raise ValueError(f"duplicate pass member in {run}")
        seen.update(ids)
        states = dict.fromkeys(ids, "UNSTARTED")
        root = case.run_dir(run)
        if root.exists():
            if case.read(root / "run.json")["cutoff"] != meta["cutoff"]:
                raise ValueError(f"{run}: mismatched source cutoff")
            for directory in case.cases(run):
                info, state = case.read(directory / "case.json"), case.state_of(directory)
                cid, phase = info["class_id"], state["phase"]
                if cid not in states or states[cid] != "UNSTARTED":
                    raise ValueError(f"{run}: unexpected or repeated case {cid}")
                if phase == "LANDED" or (phase == "CHECKED" and (directory / "reviewer/review.json").exists()):
                    try:
                        phase = review_state(directory, info, state, current.get(cid))
                    except (ValueError, TypeError, OSError, KeyError):
                        phase = "NEEDS_RECHECK"
                elif phase in ("VERIFIED_AND_LANDED", "REVIEW_ACCEPTED", "UNSTARTED"):
                    raise ValueError(f"{run}: unknown workflow phase {phase}")
                states[cid] = phase
        counts.update(states.values())
    if len(seen) != meta["canonical"]:
        raise ValueError("frozen denominator changed")
    return {"canonical": len(seen), "verified": counts["REVIEW_ACCEPTED"] + counts["VERIFIED_AND_LANDED"],
            "verified_and_landed": counts["VERIFIED_AND_LANDED"], "by_state": dict(counts)}


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    sub = cli.add_subparsers(dest="command", required=True)
    new = sub.add_parser("freeze")
    new.add_argument("directory", type=Path)
    new.add_argument("--batch-size", type=int, default=50)
    new.add_argument("--cutoff", required=True)
    sub.add_parser("status").add_argument("directory", type=Path)
    args = cli.parse_args()
    ledger = ledger_store.DEFAULT_LEDGER
    result = (freeze(args.directory, ledger, args.cutoff, args.batch_size)
              if args.command == "freeze" else progress(args.directory, ledger))
    print(json.dumps(result, sort_keys=True))
