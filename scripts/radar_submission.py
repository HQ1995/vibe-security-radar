"""Render a role's working draft into the existing Radar delivery contract."""
import json
from pathlib import Path
from tempfile import NamedTemporaryFile

from audit_record_gates import load_record
from audit_reduction_gate import CAUSAL_DIMENSIONS, RESEARCH_CONTRACT, WORK_DIMENSIONS


def encoded(obj):
    return json.dumps(obj, indent=2, ensure_ascii=False, sort_keys=True) + "\n"


def documents(draft, adjudicator, *, attribution_first=False):
    fields = {"record", "research"} | ({"decision"} if adjudicator else set())
    if draft.get("contract") == RESEARCH_CONTRACT:
        draft = {k: v for k, v in draft.items() if k != "contract"}
    if set(draft) - {"execution_notes"} != fields:
        raise ValueError(f"expected {sorted(fields)} and optional execution_notes")
    record, work = draft["record"], draft["research"]
    decision = draft.get("decision", {})
    if not all(isinstance(x, dict) for x in (record, work, decision)):
        raise ValueError("record, research and decision must be objects")
    if set(work) == {"class_id", "contract", "protocol_version", "research"}:
        if (work["class_id"] != record.get("class_id") or work["protocol_version"] != record.get("protocol_version")
                or work["contract"] != RESEARCH_CONTRACT or not isinstance(work["research"], dict)):
            raise ValueError("research sidecar does not match the submitted record")
        work = work["research"]
    required = set(CAUSAL_DIMENSIONS if attribution_first else WORK_DIMENSIONS) | work.keys()
    missing = sorted(dim for dim in required if not isinstance(work.get(dim), dict) or "evidence" not in work[dim])
    if missing:
        raise ValueError("provide finding-level evidence pins for research dimensions: " + ", ".join(missing))
    summary = [f"{record['class_id']} — {record['verdict']}"]
    report = [f"# {summary[0]}"]
    if record.get('case_summary'):
        report.append(record['case_summary'])
        summary.append(record['case_summary'])
    for title, dimensions in (("Cause", ("advisory", "mechanism")), ("Impact", ()),
                              ("History", ("bic", "fix", "versions")), ("AI role", ("ai",))):
        report.append(f"## {title}")
        findings = []
        if title == "Impact":
            impact = record.get("impact")
            if isinstance(impact, dict):
                findings.extend(f"{k}: {v}" for k, v in impact.items() if v)
            if not findings:
                findings.append(work["mechanism"]["finding"])
        for dim in dimensions:
            if dim not in work:
                continue
            entry = work[dim]
            report.append(f"**{dim}** ({entry['evidence_grade']}, {entry['work_state']})")
            report.append(entry["finding"])
            report.extend(f"- {r['path']} ({r['sha256']})" for r in entry["evidence"])
            if entry.get("missing_fact"):
                report.append(f"Open question: {entry['missing_fact']}")
        if not dimensions:
            report.extend(findings)
    for alias, item in (record.get("withdrawal_review") or {}).items():
        report.extend([f"## Withdrawal of {alias}", item["reason"], item["case_effect"]])
        if item["replaced_by"]:
            report.append("Replacement: " + ", ".join(item["replaced_by"]))
        report.extend(pin["url"] for pin in item["sources"])
    for key in ("reasoning", "flaw_origin", "flip_condition"):
        if value := record.get(key):
            report.append(f"**{key}**: {value}")
    if decision:
        report.extend(["## Decision", decision["status"], decision["basis"]])
        for dim, item in decision["resolutions"].items():
            report.append(f"### {dim}")
            report.extend(f"- {role}: {claim}" for role, claim in item["claims"].items())
            report.extend(item[k] for k in ("observation", "reasoning", "conclusion"))
            report.extend(f"- {r['path']} ({r['sha256']})" for r in item["evidence"])
    summary.append("Findings: REPORT.md (cause, impact, history and AI role).")
    boundaries = [f"{dim}: {entry['evidence_grade']}, {entry['work_state']}" for dim, entry in work.items()
                  if entry['evidence_grade'] != 'BOUND' or entry['work_state'] != 'COMPLETE']
    if boundaries:
        summary.append("Qualifications: " + "; ".join(boundaries))
    handoff = []
    gaps = [entry['missing_fact'] for entry in work.values() if entry.get('missing_fact')]
    gaps += [x for x in [record.get("remaining_gap"), decision.get("next_question")] if x]
    if gaps:
        handoff.append("Open questions: " + " ".join(" ".join(dict.fromkeys(gaps)).split()))
    if notes := draft.get("execution_notes"):
        handoff.append("Execution notes: " + " ".join(notes.split()))
    report.extend(handoff)
    summary.extend(handoff)
    if decision:
        summary.append(f"Decision: {decision['status']}. See REPORT.md for resolutions.")
    sidecar = {k: record[k] for k in ("class_id", "protocol_version")}
    sidecar.update(contract=RESEARCH_CONTRACT, research=work)
    out = {"record.json": encoded(record), "research.json": encoded(sidecar),
           "REPORT.md": "\n\n".join(report) + "\n", "SUMMARY.md": "\n".join(summary) + "\n"}
    if adjudicator:
        out["decision.json"] = encoded(decision)
    return out


def render(directory: Path, draft_path: Path):
    """Save the working draft last. On retry accept either old or current generated bytes."""
    case = directory.parent
    info = load_record((case / "case.json").read_text())
    if not info.get("single_draft"):
        raise ValueError("render requires a single-draft run")
    role = directory.name
    if role not in [*info.get("lanes", ("auditor1", "auditor2")), "adjudicator"]:
        raise ValueError("choose an assigned audit or adjudication directory")
    seal = case / "SEAL.json"
    if (case.parent / "STOP").exists() or (seal.exists() and role in load_record(seal.read_text())):
        raise ValueError("cannot render a stopped run or sealed role")
    archive = directory / "submission.json"
    if archive.is_symlink() or draft_path.resolve() == archive.resolve():
        raise ValueError("edit the draft in the role's scratch directory")
    raw = draft_path.read_bytes()
    draft = load_record(raw.decode())
    attribution_first = info.get("contract", {}).get("attribution_first", False)
    outputs = documents(draft, role == "adjudicator", attribution_first=attribution_first)
    if draft["record"]["class_id"] != info["class_id"]:
        raise ValueError("draft belongs to another case")
    previous = documents(load_record(archive.read_text()), role == "adjudicator",
                         attribution_first=attribution_first) if archive.exists() else {}
    for name, content in outputs.items():
        path = directory / name
        if path.is_symlink() or (path.exists() and path.read_bytes() not in
                                (content.encode(), previous[name].encode() if name in previous else None)):
            raise ValueError(f"preserve existing hand-written or edited file: {path}")
    for name, content in {**outputs, "submission.json": raw.decode()}.items():
        path = directory / name
        if not path.exists() or path.read_bytes() != content.encode():
            with NamedTemporaryFile(dir=directory, delete=False) as temp:
                temp.write(content.encode())
            Path(temp.name).replace(path)
    return {"role": role, "rendered": list(outputs)}
