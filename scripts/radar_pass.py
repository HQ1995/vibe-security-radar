"""Freeze the canonical review population and count independent reviews from this pass."""
import argparse
import fcntl
from collections import Counter, defaultdict
from datetime import datetime
import hashlib
import json
from pathlib import Path
import re
from tempfile import TemporaryDirectory

import radar_case as case
import ledger_store

PUBLIC_DATA = case.REPO / "web/src/generated/research-data.json"
_LEDGER_MAP_CACHE: tuple[tuple, dict[str, dict]] | None = None


def _load_ledger_map(ledger: Path) -> dict[str, dict]:
    """Cache parsed ledger.jsonl map keyed by inode/mtime/size (with exact digest for small test files)."""
    global _LEDGER_MAP_CACHE
    p = Path(ledger)
    st = p.stat()
    small_sig = hashlib.sha256(p.read_bytes()).hexdigest() if st.st_size <= 65536 else None
    key = (str(p.resolve()), st.st_ino, st.st_mtime_ns, st.st_size, small_sig)
    if _LEDGER_MAP_CACHE is not None and _LEDGER_MAP_CACHE[0] == key:
        return _LEDGER_MAP_CACHE[1]
    loaded = {row["class_id"]: row for _, row in ledger_store.read_jsonl(p)}
    _LEDGER_MAP_CACHE = (key, loaded)
    return loaded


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
    direct = info.get("focused") and case.direct_review(directory)
    if direct:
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
    blocked = gate["outcome"] == "BLOCKED"
    if direct:
        valid = gate["delivery_valid"] and gate["outcome"] in {"ACCEPTED", "BLOCKED"}
    else:
        valid = gate["outcome"] in {"ACCEPTED", "BLOCKED"} and gate["outcome"] == case.outcome(
            gate, info["class_id"], require_frontier=info.get("contract", {}).get("case_dossier"))
    if not valid:
        return "NEEDS_RECHECK"
    if state["phase"] == "CHECKED":
        if current is None or ledger_store.sha256(ledger_store.raw_row(current)) != info["base"]["row_sha256"]:
            return "NEEDS_RECHECK"
        return "RESEARCH_BLOCKED" if blocked else "REVIEW_ACCEPTED"
    patch = case.read(directory / "land/patch.jsonl")
    if ("reviewer" not in seal or not state.get("change_set_id")
            or state["revision"] != patch["expected_revision"] + 1
            or state["status"] != patch["row"]["status"] or (state["status"] == "BLOCKED") != blocked):
        return "NEEDS_RECHECK"
    if current != patch["row"] and not reviewed_followup(directory, info, state, patch["row"], current):
        return "NEEDS_RECHECK"
    return "VERIFIED_BLOCKED" if blocked else "VERIFIED_AND_LANDED"


def landed_successors():
    by_base = defaultdict(list)
    for patch in case.RESEARCH.glob("*/[0-9][0-9][0-9]/land/patch.jsonl"):
        directory = patch.parent.parent
        try:
            if case.state_of(directory)["phase"] != "LANDED":
                continue
            info = case.read(directory / "case.json")
            base = info["base"]
            key = (info["class_id"], info["cutoff"], base["revision"], base["change_set_id"], base["row_sha256"])
            by_base[key].append(directory)
        except (OSError, ValueError, TypeError, KeyError):
            continue
    return by_base


def successor_state(directory, info, state, current, by_base):
    while True:
        previous = case.read(directory / "land/patch.jsonl")["row"]
        if review_state(directory, info, state, previous) not in {"VERIFIED_BLOCKED", "VERIFIED_AND_LANDED"}:
            return "NEEDS_RECHECK"
        if previous == current or reviewed_followup(directory, info, state, previous, current):
            return "VERIFIED_BLOCKED" if state["status"] == "BLOCKED" else "VERIFIED_AND_LANDED"
        key = (info["class_id"], info["cutoff"], state["revision"], state["change_set_id"],
               ledger_store.sha256(ledger_store.raw_row(previous)))
        matches = by_base.get(key, [])
        if len(matches) != 1:
            return "NEEDS_RECHECK"
        directory = matches[0]
        info, later = case.read(directory / "case.json"), case.state_of(directory)
        if later["phase"] != "LANDED" or later["revision"] != state["revision"] + 1:
            return "NEEDS_RECHECK"
        state = later


def pass_cases(out, ledger, current=None):
    meta = case.read(out / "pass.json")
    if current is None:
        current = _load_ledger_map(ledger)
    seen = set()
    successors = None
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
        prepared = {}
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
                        if phase == "NEEDS_RECHECK" and state["phase"] == "LANDED" and current.get(cid):
                            if successors is None:
                                successors = landed_successors()
                            phase = successor_state(directory, info, state, current[cid], successors)
                    except (ValueError, TypeError, OSError, KeyError):
                        phase = "NEEDS_RECHECK"
                elif phase in ("VERIFIED_AND_LANDED", "VERIFIED_BLOCKED", "REVIEW_ACCEPTED", "UNSTARTED"):
                    raise ValueError(f"{run}: unknown workflow phase {phase}")
                elif (phase != "STOPPED" and info.get("roles") and cid in current
                      and not case.same_sources(info, current[cid])):
                    phase = "NEEDS_RECHECK"
                states[cid] = phase
                prepared[cid] = directory
        for cid, phase in states.items():
            row = current.get(cid)
            if row is None:
                phase = "MISSING_FROM_LEDGER"
            elif row.get("duplicate_of_class_id"):
                phase = "FOLDED"
            yield run, cid, phase, prepared.get(cid), row
    if len(seen) != meta["canonical"]:
        raise ValueError("frozen denominator changed")


def published_ids(page):
    return {key.upper() for key in [page["case_id"], *page.get("aliases", [])]}


def reconcile(current, public, phases):
    canonical = {cid: row for cid, row in current.items() if not row.get("duplicate_of_class_id")}
    statuses = Counter(row["status"] for row in canonical.values())
    owners = defaultdict(set)
    for cid, row in canonical.items():
        for key in row["advisory_ids"]:
            owners[key.upper()].add(cid)
    invalid_folds = {}
    for cid, row in current.items():
        target = row.get("duplicate_of_class_id")
        if target and (target not in canonical or
                       any(target not in owners.get(key.upper(), ()) for key in row["advisory_ids"])):
            invalid_folds[cid] = target

    pages_by_owner = defaultdict(list)
    missing, ambiguous = {}, {}
    for page in public["cases"]:
        page_id, ids = page["case_id"], published_ids(page)
        absent = {key for key in ids if key not in owners}
        if absent:
            missing[page_id] = sorted(absent)
        matches = {cid for key in ids for cid in owners.get(key, ())}
        if len(matches) == 1:
            pages_by_owner[matches.pop()].append(page_id)
        else:
            ambiguous[page_id] = sorted(matches)

    positives = {cid for cid, row in canonical.items() if row["status"] in ledger_store.AI_STATUSES}
    unique_pages = {cid for cid, pages in pages_by_owner.items() if len(pages) == 1 and pages[0] not in missing}
    public_states = Counter(phases.get(cid, "OUTSIDE_PASS") for cid in unique_pages)
    if len(public["cases"]) > len(unique_pages):
        public_states["UNRESOLVED_IDENTITY"] = len(public["cases"]) - len(unique_pages)
    snapshot = public["snapshot"]
    return {
        "ledger": {"rows": len(current), "canonical": len(canonical), "folded": len(current) - len(canonical),
                   "terminal": sum(statuses[s] for s in ledger_store.TERMINAL_STATUSES),
                   "ai_positive": len(positives), "by_status": dict(statuses),
                   "canonical_outside_pass": len(canonical.keys() - phases.keys())},
        "publication": {"snapshot_at": snapshot["generated_at"], "cases": len(public["cases"]),
                        "terminal_at_snapshot": snapshot["ledger_reviewed"], "by_pass_state": dict(public_states),
                        "reviewed_and_landed_this_pass": public_states["VERIFIED_AND_LANDED"] + public_states["VERIFIED_BLOCKED"],
                        "positive_without_unique_page": sorted(positives - unique_pages)},
        "identity": {"shared_ledger_ids": {key: sorted(ids) for key, ids in owners.items() if len(ids) > 1},
                     "invalid_folds": invalid_folds, "missing_public_ids": missing,
                     "unresolved_public_pages": ambiguous,
                     "multiple_pages_per_case": {cid: pages for cid, pages in pages_by_owner.items() if len(pages) > 1},
                     "public_cases_no_longer_positive": sorted(pages_by_owner.keys() - positives)},
    }


def progress(out, ledger):
    current = _load_ledger_map(ledger)
    counts, verdicts = Counter(), Counter()
    phases = {}
    for _, cid, phase, _, row in pass_cases(out, ledger, current):
        phases[cid] = phase
        counts[phase] += 1
        if phase in {"VERIFIED_AND_LANDED", "VERIFIED_BLOCKED"}:
            verdicts[row["status"]] += 1
    return {"pass_name": out.name, "canonical": sum(counts.values()),
            "verified": counts["REVIEW_ACCEPTED"] + counts["VERIFIED_AND_LANDED"],
            "verified_and_landed": counts["VERIFIED_AND_LANDED"], "reviewed_and_landed": sum(verdicts.values()),
            "attribution_classified": sum(verdicts[s] for s in ("AI_ROOT_CAUSE", "AI_CODE_FLAWED", "NOT_AI")),
            "claim_refuted": verdicts["FALSE_POSITIVE"], "attribution_unresolved": verdicts["BLOCKED"],
            "by_state": dict(counts), **reconcile(current, case.read(PUBLIC_DATA), phases)}


def source_hints(inputs, row):
    recorded = (row.get('repo') or '').casefold().rstrip('/').removeprefix('https://').removeprefix('github.com/').removesuffix('.git')
    index = case.read(inputs / 'SOURCES.json')
    receipts = {item.get('file'): item for item in index['sources'] if item.get('retained')}
    later = {}
    def document(name, ident):
        path = inputs / name
        if name not in receipts or not path.is_file() or path.is_symlink() or case.digest(path) != receipts[name].get('sha256'):
            return {}
        try:
            doc = case.read(path)
        except (ValueError, UnicodeError):
            return {}
        issuer = name.endswith('-CNA.json')
        meta = doc.get('cveMetadata') if issuer else doc
        if not isinstance(meta, dict) or str(meta.get('cveId' if issuer else 'ghsa_id')).upper() != ident.upper():
            return {}
        updated = meta.get('dateUpdated' if issuer else 'updated_at')
        if isinstance(updated, str) and isinstance(index.get('cutoff'), str):
            try:
                revision, cutoff = (datetime.fromisoformat(t.replace('Z', '+00:00')) for t in (updated, index['cutoff']))
                if revision.tzinfo and cutoff.tzinfo and revision > cutoff:
                    later[name] = updated
            except ValueError:
                pass
        return doc

    repositories, linked = {}, {}
    known = {ident.upper() for ident in row['advisory_ids']}
    for name, receipt in receipts.items():
        match = re.fullmatch(r'ref-\d+-(GHSA-(?:[a-z0-9]{4}-){2}[a-z0-9]{4})-repository\.json', name or '', re.I | re.ASCII)
        if match and match[1].upper() == str(receipt.get('id')).upper():
            document(name, match[1])
    for number, ident in enumerate(row['advisory_ids']):
        if re.fullmatch(r'CVE-\d{4}-\d{4,}', ident, re.I | re.ASCII):
            name = f'{number:02d}-{ident}-CNA.json'
            if document(name, ident):
                for repo, ghsa in case.cna_repository_advisories(inputs / name, ident):
                    if ghsa.upper() not in known:
                        url = f'https://github.com/{repo}/security/advisories/{ghsa}'
                        linked.setdefault(ident, set()).add(url)
            continue
        if not re.fullmatch(r'GHSA-(?:[a-z0-9]{4}-){2}[a-z0-9]{4}', ident, re.I | re.ASCII):
            continue
        doc = document(f'{number:02d}-{ident}.json', ident)
        document(f'{number:02d}-{ident}-repository.json', ident)
        if recorded and not re.fullmatch(r'[a-z0-9-]+/[\w.-]+', recorded, re.ASCII):
            continue
        url = doc.get('source_code_location')
        match = re.fullmatch(r'https://github\.com/([a-z0-9-]+/[\w.-]+)/?', url, re.I | re.ASCII) if isinstance(url, str) else None
        if match and match[1].split('/')[1] not in {'.', '..'} and match[1].casefold().removesuffix('.git') != recorded:
            repositories[ident] = url
    return {**({'ledger_repo': row.get('repo'), 'ghsa_source_code_locations': repositories} if repositories else {}),
            **({'issuer_linked_advisories': {k: sorted(urls) for k, urls in linked.items()}} if linked else {}),
            **({'revisions_after_cutoff': later} if later else {})}


def next_case(out, ledger, leader, fetch=True, *, new_only=False):
    records = list(pass_cases(out, ledger))  # Validate the complete frozen population before claiming.
    meta = case.read(out / "pass.json")
    occupancy = case.claims.state(case.claims.load(case.claims.DEFAULT_CLAIMS))
    priority_path = out / "priority.txt"
    priority = priority_path.read_text().splitlines() if priority_path.exists() else []
    rank = {cid: i for i, cid in enumerate(priority)}
    if set(rank) - {cid for _, cid, *_ in records}:
        raise ValueError("priority list contains a case outside this pass")
    ready = {"REVIEW_ACCEPTED": 0, "RESEARCH_BLOCKED": 0, "CHECKED": 1, "SEALED": 1}
    public = {key for page in case.read(PUBLIC_DATA)["cases"] for key in published_ids(page)}
    records.sort(key=lambda item: (item[3] is None, ready.get(item[2], 2), rank.get(item[1], len(rank)),
                                   not any(key.upper() in public for key in (item[4] or {}).get("advisory_ids", []))))
    for run, cid, phase, directory, row in records:
        if new_only and directory is not None:
            continue
        root = case.run_dir(run)
        if not row or phase in {"FOLDED", "VERIFIED_AND_LANDED", "VERIFIED_BLOCKED", "STOPPED"} or (root / "STOP").exists():
            continue
        if (root / "run.json").is_file() and case.read(root / "run.json")["leader"] != leader:
            continue
        names = {cid.casefold(), *(v.casefold() for v in row["advisory_ids"])}
        if any(holder["claimed"] and holder["owner"] != leader and key.casefold() in names
               for (key, _), holder in occupancy.items()):
            continue
        if phase in {"FOREIGN_HOLD", "PREPARING"}:
            with (case.RESEARCH / ".prepare.lock").open("a") as lock:
                fcntl.flock(lock, fcntl.LOCK_EX)
                if case.state_of(directory)["phase"] in {"FOREIGN_HOLD", "PREPARING"}:
                    case.prepare_case(case.read(root / "run.json"), directory, cid, case.fetch_advisory if fetch else None,
                                      len(case.lanes_of(case.read(directory / "case.json"))), retry_hold=True)
        elif phase == "PREPARED" and not case.same_sources(case.read(directory / "case.json"), row):
            case.prepare(run, directory / "manifest.txt", leader, meta["cutoff"], fetch=fetch)
            if not case.same_sources(case.read(directory / "case.json"), row):
                phase = "NEEDS_RECHECK"
        elif directory is None:
            with TemporaryDirectory(dir=out) as tmp:
                manifest = Path(tmp) / "one.txt"
                manifest.write_text(cid + "\n")
                case.prepare(run, manifest, leader, meta["cutoff"], fetch=fetch)
            directory = next(p for p in case.cases(run) if case.read(p / "case.json")["class_id"] == cid)
        state = case.case_status(directory)
        if state["phase"] == "FOREIGN_HOLD":
            continue
        record = row.get("causal_research") or {}
        action = state.get("next") or "Start the primary and the independent blind fact check."
        if phase == "NEEDS_RECHECK":
            action = "Reconcile the changed ledger revision with its source review."
            if case.read(directory / "case.json")["advisory_ids"] != row["advisory_ids"]:
                action = "Reconcile the changed advisory identity with the assigned review."
            elif case.read(directory / "case.json").get("repo") != row.get("repo"):
                action = "Reconcile the changed product repository with the assigned review."
        elif phase in {"REVIEW_ACCEPTED", "RESEARCH_BLOCKED"}:
            action = "Land the existing source-reviewed record and verify its ledger readback."
        pending = []
        if state.get("stage") == "evidence":
            work = case.read(directory / "auditor1/research.json")["research"]
            for dimension in sorted(state.get("problems", []), key=case.WORK_DIMENSIONS.index):
                finding = work[dimension]
                for route in finding["routes"]:
                    if route["id"] == finding["next_permitted_route"]:
                        pending.append({"dimension": dimension, "question": route["question"], "source": route["source"]})
        hints = source_hints(directory / "inputs", row) if state["phase"] == "PREPARED" else {}
        if hints.get("issuer_linked_advisories") and phase != "NEEDS_RECHECK":
            action = "Check whether each issuer link identifies this vulnerability, a replacement, or a related issue. " + action
        if hints.get("revisions_after_cutoff") and phase != "NEEDS_RECHECK":
            action = "Check a dated source for decisive fields in the advisory revisions after the cutoff. " + action
        return {"run": run, "case": directory.name, "class_id": cid, "advisory_ids": row["advisory_ids"],
                **hints,
                "phase": phase if phase == "NEEDS_RECHECK" else state["phase"],
                "next": action,
                "last_accepted_conclusion": case.radar_dossier.conclusion(record),
                "open_question": state.get("next_question") or (pending[0]["question"] if pending else record.get("remaining_gap")),
                **({"next_sources": pending} if pending else {}),
                **({"problems": state["problems"]} if state.get("problems") else {})}
    message = "No available unstarted case for this leader." if new_only else "No available case for this leader."
    return {"next": message, **progress(out, ledger)}


def resume(out=None, leader=None, *, new_only=False):
    pointer = case.REPO / ".ai-slop" / "state" / "active-pass.json"
    pointer.parent.mkdir(parents=True, exist_ok=True)
    with pointer.with_suffix(".lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        saved = case.read(pointer) if pointer.exists() else {}
        if out is None and not saved:
            raise ValueError("select a frozen pass once with next DIRECTORY --leader NAME")
        out = Path(out or saved["directory"]).resolve()
        leader = leader or (saved.get("leader") if saved.get("directory") == str(out) else None) or "codex-case-review"
        result = next_case(out, ledger_store.DEFAULT_LEDGER, leader, new_only=new_only)
        case.write(pointer, {"directory": str(out), "leader": leader})
        return result


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    sub = cli.add_subparsers(dest="command", required=True)
    new = sub.add_parser("freeze")
    new.add_argument("directory", type=Path)
    new.add_argument("--batch-size", type=int, default=50)
    new.add_argument("--cutoff", required=True)
    status = sub.add_parser("status")
    status.add_argument("directory", nargs="?", type=Path, help="defaults to the active pass")
    status.add_argument("--verify-export", action="store_true", help="check the export digest against Neon")
    nxt = sub.add_parser("next", help="resume or claim one available case from the active pass")
    nxt.add_argument("directory", nargs="?", type=Path)
    nxt.add_argument("--leader")
    nxt.add_argument("--new", action="store_true", help="claim an unstarted case while other cases are in progress")
    args = cli.parse_args()
    ledger = ledger_store.DEFAULT_LEDGER
    if args.command == "freeze":
        result = freeze(args.directory, ledger, args.cutoff, args.batch_size)
    elif args.command == "next":
        result = resume(args.directory, args.leader, new_only=args.new)
    else:
        out = args.directory or Path(case.read(case.REPO / ".ai-slop/state/active-pass.json")["directory"])
        if args.verify_export:
            verified_digest = ledger_store.snapshot_sha256()
            if case.digest(ledger) != verified_digest:
                raise SystemExit("ledger export differs from Neon; refresh it before reporting progress")
        result = progress(out, ledger)
        if args.verify_export:
            if case.digest(ledger) != verified_digest:
                raise SystemExit("ledger export changed during reconciliation; retry status")
            result["ledger"]["verified_export_sha256"] = verified_digest
    print(json.dumps(result, sort_keys=True))
