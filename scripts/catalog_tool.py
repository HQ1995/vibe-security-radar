#!/usr/bin/env python3
"""Public dataset inspection, diffing, CSV export, and verification CLI for Vibe Security Radar.

Pure Python standard-library helper for `web/src/generated/research-data.json`.
Works identically in both `vsr-research` and the public `vibe-security-radar` repository.
"""
from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
from typing import Any
from urllib.parse import quote

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = Path(__file__).resolve().parent
DEFAULT_DATA = ROOT / "web" / "src" / "generated" / "research-data.json"
SITE_URL = "https://vibesecradar.com"
PUBLIC_ISSUES_URL = "https://github.com/HQ1995/vibe-security-radar/issues/new"

OFFICIAL_ID_RE = re.compile(r"^(?:CVE-\d{4}-\d{4,7}|GHSA-[A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4})$", re.I)
FORMULA_CELL_RE = re.compile(r"^[=+\-@\t\r]")
CJK_HEADLINE_RE = re.compile(r"[\u3000-\u30ff\u3400-\u4dbf\u4e00-\u9fff\uf900-\ufaff\uac00-\ud7af]")
GENERIC_HEADING_RE = re.compile(r"^(?:summary|details|description|overview):?$", re.I)

CSV_COLUMNS = (
    "id",
    "aliases",
    "repository",
    "language",
    "published",
    "ai_tool",
    "ai_role",
    "root_cause",
    "summary",
    "url",
)

CONTRIBUTION_LABELS: dict[str, str] = {
    "AI_DIRECT_ROOT": "Direct introduction",
    "AI_CAUSAL_CONTRIBUTOR": "Weakened protection",
    "AI_INCOMPLETE_REMEDIATION": "Incomplete remediation",
    "AI_NEW_SURFACE_CONTRIBUTOR": "Human flaw exposed by AI",
    "AI_ROOT_NEW_COMPONENT": "New vulnerable component",
    "AI_CODE_FLAWED": "Indirect AI contribution",
    "AI_ROOT_CAUSE": "AI root cause",
}

CAUSE_LABEL_OVERRIDES: dict[str, str] = {
    "other_ambiguous": "Other or unclear",
}


def load_catalog(path: Path = DEFAULT_DATA) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def strip_markdown_plain(value: object) -> str:
    text = str(value or "")
    if not text:
        return ""
    text = re.sub(r"```[\s\S]*?```", lambda m: re.sub(r"^```[^\n]*\n?|```$", "", m.group(0)), text)
    text = re.sub(r"!\[([^\]]*)\]\([^)]*\)", r"\1", text)
    text = re.sub(r"\[([^\]]+)\]\([^)]*\)", r"\1", text)
    text = re.sub(r"^\s{0,3}#{1,6}\s+", "", text, flags=re.M)
    text = re.sub(r"^\s{0,3}>\s?", "", text, flags=re.M)
    text = re.sub(r"`([^`]+)`", r"\1", text)
    text = re.sub(r"(\*\*|__)(.*?)\1", r"\2", text)
    text = re.sub(r"(?<!\w)(\*|_)(?!\s)(.+?)(?<!\s)\1(?!\w)", r"\2", text)
    return text.strip()


def official_ids_of(case: dict[str, Any]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for raw in [case.get("case_id"), *(case.get("aliases") or [])]:
        val = str(raw or "").strip()
        if val and OFFICIAL_ID_RE.match(val) and val.upper() not in seen:
            seen.add(val.upper())
            out.append(val)
    return out


def preferred_case_id(case: dict[str, Any]) -> str:
    ids = [str(case.get("case_id") or ""), *[str(a) for a in (case.get("aliases") or [])]]
    cve = next((v for v in ids if v.upper().startswith("CVE-")), None)
    ghsa = next((v for v in ids if v.upper().startswith("GHSA-")), None)
    return cve or ghsa or str(case.get("case_id") or "")


def format_contribution_class(value: object) -> str:
    key = str(value or "")
    return CONTRIBUTION_LABELS.get(key, key.replace("_", " ").lower())


def ai_tool_label(case: dict[str, Any], ai_families: dict[str, Any]) -> str:
    prov = case.get("ai_provenance") or {}
    family_key = prov.get("family")
    coverage = prov.get("coverage")
    family_label = None
    if family_key and isinstance(ai_families.get(family_key), dict):
        family_label = ai_families[family_key].get("label")
    if coverage == "complete" and family_label:
        return str(family_label)
    if coverage == "partial" and family_label:
        return f"{family_label} + unidentified tool"
    if coverage == "generic":
        return "Unidentified AI tool"
    return "Tool not identified"


def cause_category_label(key: object, cause_categories: dict[str, Any]) -> str:
    if not key:
        return "Not classified"
    k = str(key)
    if k in CAUSE_LABEL_OVERRIDES:
        return CAUSE_LABEL_OVERRIDES[k]
    entry = cause_categories.get(k)
    if isinstance(entry, dict) and entry.get("label"):
        return str(entry["label"])
    return k


def case_headline(case: dict[str, Any]) -> str:
    if case.get("headline"):
        return str(case["headline"])
    evidence = case.get("code_evidence") or {}
    summary = re.sub(r"\s+", " ", strip_markdown_plain(evidence.get("summary"))).strip()
    if summary:
        return summary
    for raw_line in strip_markdown_plain(case.get("description")).splitlines():
        line = raw_line.strip()
        if line and not GENERIC_HEADING_RE.match(line) and not CJK_HEADLINE_RE.search(line):
            return line
    repo = case.get("repository")
    base = format_contribution_class(case.get("contribution_class"))
    return f"{base} in {repo}" if repo else base


def csv_cell(value: str) -> str:
    safe = f"'{value}" if FORMULA_CELL_RE.match(value) else value
    if any(ch in safe for ch in ('"', ",", "\r", "\n")):
        escaped = safe.replace('"', '""')
        return f'"{escaped}"'
    return safe


def render_findings_csv(payload: dict[str, Any]) -> str:
    cases = payload.get("cases") or []
    ai_families = payload.get("ai_provenance_families") or {}
    cause_categories = payload.get("cause_categories") or {}
    lines = [",".join(CSV_COLUMNS)]
    for item in cases:
        pid = preferred_case_id(item)
        aliases = [
            str(val)
            for val in [item.get("case_id"), *(item.get("aliases") or [])]
            if val and str(val) != pid and OFFICIAL_ID_RE.match(str(val))
        ]
        lang = str(((item.get("repository_metadata") or {}).get("language") or ""))
        published = str(item.get("published_at") or "")[:10]
        row = [
            pid,
            " ".join(aliases),
            str(item.get("repository") or ""),
            lang,
            published,
            ai_tool_label(item, ai_families),
            format_contribution_class(item.get("contribution_class")),
            cause_category_label(item.get("cause_category"), cause_categories),
            case_headline(item),
            f"{SITE_URL}/cves/{pid}/",
        ]
        lines.append(",".join(csv_cell(col) for col in row))
    return "\n".join(lines) + "\n"


def summarize_catalog(payload: dict[str, Any], *, data_path: Path | None = None) -> dict[str, Any]:
    snapshot = payload.get("snapshot") or {}
    cases = payload.get("cases") or []
    ai_families = payload.get("ai_provenance_families") or {}
    cause_categories = payload.get("cause_categories") or {}

    statuses = Counter(str(c.get("publication_status") or "unknown") for c in cases)
    classes = Counter(str(c.get("contribution_class") or "unknown") for c in cases)
    tools = Counter(ai_tool_label(c, ai_families) for c in cases)
    causes = Counter(cause_category_label(c.get("cause_category"), cause_categories) for c in cases)
    languages = Counter(
        str(((c.get("repository_metadata") or {}).get("language") or "Unknown"))
        for c in cases
    )
    repos = Counter(str(c.get("repository") or "Unknown") for c in cases)

    digest = None
    if data_path and data_path.is_file():
        digest = hashlib.sha256(data_path.read_bytes()).hexdigest()

    return {
        "case_count": len(cases),
        "data_sha256": digest,
        "coverage_from": snapshot.get("coverage_from"),
        "coverage_to": snapshot.get("coverage_to"),
        "source_cutoff": snapshot.get("source_cutoff"),
        "generated_at": snapshot.get("generated_at"),
        "ledger_total": snapshot.get("ledger_total"),
        "ledger_reviewed": snapshot.get("ledger_reviewed"),
        "publication_statuses": dict(sorted(statuses.items())),
        "contribution_classes": dict(classes.most_common()),
        "ai_tools": dict(tools.most_common()),
        "root_causes": dict(causes.most_common()),
        "top_languages": dict(languages.most_common(10)),
        "top_repositories": dict(repos.most_common(10)),
        "distinct_repositories": len(repos),
    }


def find_case(payload: dict[str, Any], query_id: str) -> dict[str, Any] | None:
    target = query_id.strip().upper()
    cases = payload.get("cases") or []
    for item in cases:
        if str(item.get("case_id") or "").upper() == target:
            return item
    for item in cases:
        if any(str(a).upper() == target for a in (item.get("aliases") or [])):
            return item
    return None


def format_case_dossier(payload: dict[str, Any], case: dict[str, Any]) -> dict[str, Any]:
    ai_families = payload.get("ai_provenance_families") or {}
    cause_categories = payload.get("cause_categories") or {}
    pid = preferred_case_id(case)
    evidence = case.get("code_evidence") or {}
    return {
        "case_id": case.get("case_id"),
        "preferred_id": pid,
        "aliases": list(case.get("aliases") or []),
        "url": f"{SITE_URL}/cves/{pid}/",
        "correction_issue_url": f"{PUBLIC_ISSUES_URL}?title={quote(f'Correction: {pid}')}",
        "repository": case.get("repository"),
        "language": (case.get("repository_metadata") or {}).get("language"),
        "published_at": case.get("published_at"),
        "severity": case.get("severity"),
        "cwes": list(case.get("cwes") or []),
        "publication_status": case.get("publication_status"),
        "ai_tool": ai_tool_label(case, ai_families),
        "contribution_class": case.get("contribution_class"),
        "contribution_label": format_contribution_class(case.get("contribution_class")),
        "cause_category": case.get("cause_category"),
        "cause_label": cause_category_label(case.get("cause_category"), cause_categories),
        "vulnerable_release": (case.get("vulnerable_release") or {}).get("version"),
        "fixed_release": (case.get("fixed_release") or {}).get("version"),
        "candidate_set": list(case.get("candidate_set") or []),
        "minimum_fix_set": list(case.get("minimum_fix_set") or []),
        "candidate_url": evidence.get("candidate_url"),
        "fix_url": evidence.get("fix_url"),
        "advisory_url": case.get("advisory_url"),
        "headline": case_headline(case),
        "summary": evidence.get("summary"),
        "mechanism": case.get("mechanism"),
    }


def compute_catalog_diff(old_payload: dict[str, Any], new_payload: dict[str, Any]) -> dict[str, Any]:
    """Compute identity-aware semantic diff between two research-data.json payloads."""
    old_cases = old_payload.get("cases") or []
    new_cases = new_payload.get("cases") or []
    old_snap = old_payload.get("snapshot") or {}
    new_snap = new_payload.get("snapshot") or {}

    old_by_cid = {str(c["case_id"]): c for c in old_cases}
    new_by_cid = {str(c["case_id"]): c for c in new_cases}

    old_id_to_cid: dict[str, str] = {}
    for c in old_cases:
        cid = str(c["case_id"])
        for oid in official_ids_of(c):
            old_id_to_cid[oid.upper()] = cid

    new_id_to_cid: dict[str, str] = {}
    for c in new_cases:
        cid = str(c["case_id"])
        for oid in official_ids_of(c):
            new_id_to_cid[oid.upper()] = cid

    removed_ids: list[str] = []
    rekeyed: list[dict[str, str]] = []
    matched_old_to_new: dict[str, str] = {}

    for old_c in old_cases:
        old_cid = str(old_c["case_id"])
        if old_cid in new_by_cid:
            matched_old_to_new[old_cid] = old_cid
            continue
        overlap_new = next(
            (new_id_to_cid[oid.upper()] for oid in official_ids_of(old_c) if oid.upper() in new_id_to_cid),
            None,
        )
        if overlap_new:
            matched_old_to_new[old_cid] = overlap_new
            rekeyed.append({"old_case_id": old_cid, "new_case_id": overlap_new})
        else:
            removed_ids.append(old_cid)

    added_ids: list[str] = []
    for new_c in new_cases:
        new_cid = str(new_c["case_id"])
        if new_cid in old_by_cid:
            continue
        overlap_old = next(
            (old_id_to_cid[oid.upper()] for oid in official_ids_of(new_c) if oid.upper() in old_id_to_cid),
            None,
        )
        if not overlap_old:
            added_ids.append(new_cid)

    modified: list[dict[str, Any]] = []
    unchanged_count = 0
    seen_pairs: set[tuple[str, str]] = set()
    for old_cid, new_cid in sorted(matched_old_to_new.items()):
        if (old_cid, new_cid) in seen_pairs:
            continue
        seen_pairs.add((old_cid, new_cid))
        oc = old_by_cid[old_cid]
        nc = new_by_cid[new_cid]
        changes: dict[str, Any] = {}
        for field in ("contribution_class", "publication_status", "cause_category", "repository", "headline"):
            if oc.get(field) != nc.get(field):
                changes[field] = {"old": oc.get(field), "new": nc.get(field)}
        old_sum = (oc.get("code_evidence") or {}).get("summary")
        new_sum = (nc.get("code_evidence") or {}).get("summary")
        if old_sum != new_sum:
            changes["summary"] = {"old": old_sum, "new": new_sum}
        for set_field in ("candidate_set", "minimum_fix_set"):
            old_set = sorted(str(x).lower() for x in (oc.get(set_field) or []))
            new_set = sorted(str(x).lower() for x in (nc.get(set_field) or []))
            if old_set != new_set:
                changes[set_field] = {"old": old_set, "new": new_set}
        old_fam = (oc.get("ai_provenance") or {}).get("family")
        new_fam = (nc.get("ai_provenance") or {}).get("family")
        if old_fam != new_fam:
            changes["ai_family"] = {"old": old_fam, "new": new_fam}
        if changes:
            modified.append({"case_id": new_cid, "previous_case_id": old_cid, "changes": changes})
        else:
            unchanged_count += 1

    snap_fields = (
        "case_count",
        "ledger_total",
        "ledger_reviewed",
        "confirmed_cases",
        "qualified_cases",
        "provisional_cases",
        "source_cutoff",
        "generated_at",
    )
    snapshot_delta = {
        k: {"old": old_snap.get(k), "new": new_snap.get(k)}
        for k in snap_fields
        if old_snap.get(k) != new_snap.get(k)
    }

    return {
        "old_case_count": len(old_cases),
        "new_case_count": len(new_cases),
        "net_case_delta": len(new_cases) - len(old_cases),
        "added_count": len(added_ids),
        "removed_count": len(removed_ids),
        "rekeyed_count": len(rekeyed),
        "modified_count": len(modified),
        "unchanged_count": unchanged_count,
        "added_case_ids": sorted(added_ids),
        "removed_case_ids": sorted(removed_ids),
        "rekeyed_cases": rekeyed,
        "modified_cases": modified,
        "snapshot_delta": snapshot_delta,
    }


def _cmd_summary(args: argparse.Namespace) -> int:
    payload = load_catalog(args.data)
    info = summarize_catalog(payload, data_path=args.data)
    if args.json:
        print(json.dumps(info, indent=2, sort_keys=True))
        return 0
    print(f"Vibe Security Radar Catalog ({args.data})")
    print(f"  Findings:          {info['case_count']} (distinct repos: {info['distinct_repositories']})")
    print(f"  Statuses:          {info['publication_statuses']}")
    print(f"  Covered universe:  {info['ledger_total']} advisories ({info['ledger_reviewed']} with recorded outcome)")
    print(f"  Coverage window:   {info['coverage_from']} .. {info['coverage_to']} (cutoff: {info['source_cutoff']})")
    print(f"  Generated at:      {info['generated_at']}")
    if info["data_sha256"]:
        print(f"  SHA-256:           {info['data_sha256']}")
    print("  AI tools:")
    for k, v in info["ai_tools"].items():
        print(f"    - {k}: {v}")
    print("  Root causes:")
    for k, v in info["root_causes"].items():
        print(f"    - {k}: {v}")
    return 0


def _cmd_show(args: argparse.Namespace) -> int:
    payload = load_catalog(args.data)
    case = find_case(payload, args.case_id)
    if case is None:
        print(f"error: case {args.case_id!r} not found in {args.data}", file=sys.stderr)
        return 1
    dossier = format_case_dossier(payload, case)
    if args.json:
        print(json.dumps(dossier, indent=2, sort_keys=True))
        return 0
    print(f"{dossier['preferred_id']} (canonical key: {dossier['case_id']})")
    if dossier["aliases"]:
        print(f"  Aliases:           {', '.join(dossier['aliases'])}")
    print(f"  Repository:        {dossier['repository']} ({dossier['language']})")
    print(f"  Published:         {dossier['published_at']}  Severity: {dossier['severity']}")
    print(f"  Status:            {dossier['publication_status']}")
    print(f"  AI tool / role:    {dossier['ai_tool']} / {dossier['contribution_label']}")
    print(f"  Root cause:        {dossier['cause_label']} ({', '.join(dossier['cwes']) or 'no CWE'})")
    print(f"  Releases:          vulnerable={dossier['vulnerable_release']} -> fixed={dossier['fixed_release']}")
    print(f"  AI-assisted URL:   {dossier['candidate_url']}")
    print(f"  Security fix URL:  {dossier['fix_url']}")
    print(f"  Public page:       {dossier['url']}")
    print(f"  Correction link:   {dossier['correction_issue_url']}")
    print(f"  Headline:          {dossier['headline']}")
    print(f"  Summary:           {dossier['summary']}")
    return 0


def _cmd_diff(args: argparse.Namespace) -> int:
    old_payload = load_catalog(args.old_data)
    new_payload = load_catalog(args.new_data)
    diff = compute_catalog_diff(old_payload, new_payload)
    if args.json:
        print(json.dumps(diff, indent=2, sort_keys=True))
        return 0
    sign = "+" if diff["net_case_delta"] >= 0 else ""
    print(f"Catalog diff: {diff['old_case_count']} -> {diff['new_case_count']} ({sign}{diff['net_case_delta']})")
    print(
        f"  Added: {diff['added_count']}  Removed: {diff['removed_count']}  "
        f"Rekeyed: {diff['rekeyed_count']}  Modified: {diff['modified_count']}  Unchanged: {diff['unchanged_count']}"
    )
    if diff["removed_case_ids"]:
        print(f"  Removed IDs ({len(diff['removed_case_ids'])}): {', '.join(diff['removed_case_ids'][:20])}"
              + (" ..." if len(diff["removed_case_ids"]) > 20 else ""))
    if diff["added_case_ids"]:
        print(f"  Added IDs ({len(diff['added_case_ids'])}):   {', '.join(diff['added_case_ids'][:20])}"
              + (" ..." if len(diff["added_case_ids"]) > 20 else ""))
    return 0


def _cmd_export_csv(args: argparse.Namespace) -> int:
    payload = load_catalog(args.data)
    csv_text = render_findings_csv(payload)
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(csv_text, encoding="utf-8")
        print(f"wrote {len(payload.get('cases') or [])} rows to {args.out}")
    else:
        sys.stdout.write(csv_text)
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    if str(SCRIPTS_DIR) not in sys.path:
        sys.path.insert(0, str(SCRIPTS_DIR))
    import check_advisory_links  # type: ignore
    import site_preflight  # type: ignore

    sp_argv = ["site_preflight.py", str(args.data)]
    if args.live:
        sp_argv.append("--verify-fix-objects-live")
    rc = site_preflight.main(sp_argv)
    if rc != 0:
        return rc

    contract_test = SCRIPTS_DIR / "tests" / "test_public_site_contract.py"
    if contract_test.is_file():
        proc = subprocess.run(
            [sys.executable, str(contract_test)],
            cwd=str(ROOT),
            env={"PYTHONPATH": str(SCRIPTS_DIR), "PATH": ""},
            check=False,
        )
        if proc.returncode != 0:
            return proc.returncode

    if args.live:
        link_rc = check_advisory_links.main([str(args.data)])
        if link_rc != 0:
            return link_rc
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Inspect, diff, export CSV, and verify the public Vibe Security Radar dataset."
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_sum = sub.add_parser("summary", help="Summarize catalog statistics and distributions")
    p_sum.add_argument("--data", type=Path, default=DEFAULT_DATA)
    p_sum.add_argument("--json", action="store_true")
    p_sum.set_defaults(func=_cmd_summary)

    p_show = sub.add_parser("show", help="Show a single finding by CVE or GHSA ID/alias")
    p_show.add_argument("case_id", help="Primary CVE/GHSA ID or alias")
    p_show.add_argument("--data", type=Path, default=DEFAULT_DATA)
    p_show.add_argument("--json", action="store_true")
    p_show.set_defaults(func=_cmd_show)

    p_diff = sub.add_parser("diff", help="Compute identity-aware semantic diff between two catalog JSON files")
    p_diff.add_argument("old_data", type=Path, help="Baseline research-data.json path")
    p_diff.add_argument("new_data", type=Path, nargs="?", default=DEFAULT_DATA, help="Target research-data.json path")
    p_diff.add_argument("--json", action="store_true")
    p_diff.set_defaults(func=_cmd_diff)

    p_csv = sub.add_parser("export-csv", help="Export findings.csv offline matching /data/findings.csv")
    p_csv.add_argument("--data", type=Path, default=DEFAULT_DATA)
    p_csv.add_argument("--out", type=Path, default=None, help="Output CSV path (stdout if omitted)")
    p_csv.set_defaults(func=_cmd_export_csv)

    p_ver = sub.add_parser("verify", help="Run offline preflight + contract checks (add --live for online URL/SHA checks)")
    p_ver.add_argument("--data", type=Path, default=DEFAULT_DATA)
    p_ver.add_argument("--live", action="store_true", help="Also verify GitHub commit objects and advisory URLs online")
    p_ver.set_defaults(func=_cmd_verify)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
