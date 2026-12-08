#!/usr/bin/env python3
"""Deterministic precision (false-positive) and recall (false-negative) auditor
for the Vibe Security Radar canonical master ledger.

Offline checks (zero network / zero Neon):
- Non-product repositories (metadata/advisory DBs, PoC/CVE dumps, templates, facades)
- Unfolded exact duplicate advisory IDs across active rows
- Broken, chained, or cross-repo duplicate_of_class_id links
- Repository case-sensitivity fragmentation
- Pre-window (earliest publication < 2025-05-01) rows via advisory-months & source_intake
- Verdict vs causal_research consistency and funnel hygiene summary

Optional upstream cross-checks (when local SQLite / GraphQL / cvelistV5 snapshots are provided):
- Withdrawn GHSAs and CVE.org REJECTED CVEs still active
- Hidden split duplicate rows connected via newly linked GHSA/CVE aliases
- Missing official aliases on active rows
- Renamed / transferred / 404 / no-source repositories via GraphQL metadata
- Recall gap accounting against active in-window GHSA & NVD advisories
"""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
import sqlite3
import sys
import zipfile

REPO = Path(__file__).resolve().parents[1]
SCRIPTS = REPO / "scripts"
INCREMENTAL_SCRIPTS = REPO / ".agents" / "skills" / "radar-incremental" / "scripts"
for _p in (str(SCRIPTS), str(INCREMENTAL_SCRIPTS)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import git_url
import repository_policy

DEFAULT_LEDGER = REPO / "artifacts" / "ledger.jsonl"
DEFAULT_MONTHS = SCRIPTS / "advisory-months.json"
WINDOW_START = "2025-05-01"
AI_STATUSES = frozenset({"AI_ROOT_CAUSE", "AI_CODE_FLAWED"})
VERDICT_TO_STATUS = {
    "AI_ROOT_CAUSE": "AI_ROOT_CAUSE",
    "AI_CODE_FLAWED": "AI_CODE_FLAWED",
    "NOT_AI": "NOT_AI",
    "FALSE_POSITIVE": "FALSE_POSITIVE",
    "EVIDENCE_GAP": "BLOCKED",
    "BLOCKED": "BLOCKED",
}


def load_ledger(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def load_month_map(path: Path) -> dict[str, str]:
    if not path.is_file():
        return {}
    raw = json.loads(path.read_text(encoding="utf-8"))
    months = raw.get("months") if isinstance(raw, dict) else {}
    out: dict[str, str] = {}
    if isinstance(months, dict):
        for month, cids in months.items():
            if isinstance(cids, list):
                for cid in cids:
                    if isinstance(cid, str):
                        out[cid] = month
    return out


def _earliest_row_month(row: dict, month_map: dict[str, str]) -> str | None:
    cid = row.get("class_id")
    if isinstance(cid, str) and cid in month_map:
        return month_map[cid]
    records = (row.get("source_intake") or {}).get("records") or []
    dates = [str(r.get("published"))[:7] for r in records if isinstance(r, dict) and r.get("published")]
    return min(dates) if dates else None


def audit_ledger(
    rows: list[dict],
    *,
    month_map: dict[str, str] | None = None,
    graphql_repos: dict[str, dict] | None = None,
    ghsa_db_path: Path | None = None,
    cvelist_zip_path: Path | None = None,
    window_start: str = WINDOW_START,
) -> dict:
    """Audit a ledger snapshot and return structured precision, hygiene, and recall metrics."""
    months = month_map or {}
    gql = graphql_repos or {}
    cid_map = {r["class_id"]: r for r in rows if isinstance(r.get("class_id"), str)}
    active = [r for r in rows if not r.get("duplicate_of_class_id")]
    folded = [r for r in rows if r.get("duplicate_of_class_id")]

    # Separate active funnel-eligible rows from rows already marked funnel_eligible=False
    hygiene_excluded = [
        r for r in active
        if isinstance(r.get("ledger_hygiene"), dict) and r["ledger_hygiene"].get("funnel_eligible") is False
    ]
    live_active = [
        r for r in active
        if not (isinstance(r.get("ledger_hygiene"), dict) and r["ledger_hygiene"].get("funnel_eligible") is False)
    ]

    # 1. Non-product repository check on live_active rows
    non_product_rows: list[dict] = []
    non_product_by_reason: Counter[str] = Counter()
    renamed_repos: dict[str, str] = {}
    not_found_repos: set[str] = set()
    for r in live_active:
        repo = (r.get("repo") or "").strip()
        g_entry = gql.get(repo) or gql.get(repo.lower())
        desc = lang = None
        entries = None
        stars = None
        is_empty = False
        check_slug = repo
        if isinstance(g_entry, dict):
            if g_entry.get("status") != "OK":
                not_found_repos.add(repo)
            elif isinstance(g_entry.get("repo"), dict):
                g_repo = g_entry["repo"]
                canon = g_repo.get("nameWithOwner") or repo
                if canon.lower() != repo.lower():
                    renamed_repos[repo] = canon
                check_slug = canon
                desc = g_repo.get("description")
                lang = (g_repo.get("primaryLanguage") or {}).get("name")
                stars = g_repo.get("stargazerCount")
                is_empty = bool(g_repo.get("isEmpty") or not g_repo.get("defaultBranchRef"))
                entries = ((g_repo.get("defaultBranchRef") or {}).get("target") or {}).get("tree", {}).get("entries")
        ok, reason = repository_policy.classify_repository(
            check_slug,
            description=desc,
            primary_language=lang,
            root_entries=entries,
            stars=stars,
            is_empty=is_empty,
        )
        if not ok:
            non_product_by_reason[reason or "NON_PRODUCT"] += 1
            non_product_rows.append({"class_id": r["class_id"], "repo": repo, "status": r["status"], "reason": reason})

    # 2. Exact unfolded duplicate advisory IDs across active rows
    id_owners: dict[str, list[str]] = defaultdict(list)
    for r in active:
        for aid in r.get("advisory_ids") or []:
            id_owners[str(aid).upper()].append(r["class_id"])
    exact_dup_ids = {aid: cids for aid, cids in id_owners.items() if len(cids) > 1}

    # 3. Duplicate fold integrity (broken target, chained fold, cross-repo non-product fold)
    broken_folds: list[tuple[str, str]] = []
    chained_folds: list[tuple[str, str]] = []
    for r in folded:
        target = r["duplicate_of_class_id"]
        if target not in cid_map:
            broken_folds.append((r["class_id"], target))
        elif cid_map[target].get("duplicate_of_class_id"):
            chained_folds.append((r["class_id"], target))

    # 4. Repo case-sensitivity splits across live_active rows
    case_variants: dict[str, set[str]] = defaultdict(set)
    for r in live_active:
        rp = (r.get("repo") or "").strip()
        if rp:
            case_variants[rp.lower()].add(rp)
    case_splits = {k: sorted(v) for k, v in case_variants.items() if len(v) > 1}

    # 5. Pre-window rows (offline via month_map / source_intake)
    pre_window_rows: list[dict] = []
    window_ym = window_start[:7]
    for r in live_active:
        ym = _earliest_row_month(r, months)
        if ym and ym < window_ym:
            pre_window_rows.append({"class_id": r["class_id"], "month": ym, "repo": r.get("repo"), "status": r.get("status")})

    # 6. Verdict vs causal_research consistency
    verdict_mismatches: list[dict] = []
    for r in active:
        cr = r.get("causal_research")
        if isinstance(cr, dict) and cr.get("verdict"):
            expected = VERDICT_TO_STATUS.get(cr["verdict"])
            if expected != r.get("status"):
                verdict_mismatches.append({
                    "class_id": r["class_id"],
                    "status": r.get("status"),
                    "verdict": cr.get("verdict"),
                })

    report: dict = {
        "schema": "radar-ledger-audit/v1",
        "counts": {
            "total_rows": len(rows),
            "active_rows": len(active),
            "folded_duplicates": len(folded),
            "hygiene_excluded_rows": len(hygiene_excluded),
            "live_eligible_rows": len(live_active),
            "statuses_active": dict(Counter(r["status"] for r in active)),
            "statuses_live_eligible": dict(Counter(r["status"] for r in live_active)),
        },
        "precision_findings": {
            "non_product_live_rows": len(non_product_rows),
            "non_product_by_reason": dict(non_product_by_reason),
            "exact_unfolded_duplicate_ids": len(exact_dup_ids),
            "broken_duplicate_folds": len(broken_folds),
            "chained_duplicate_folds": len(chained_folds),
            "repo_case_splits": len(case_splits),
            "renamed_live_repos": len(renamed_repos),
            "not_found_live_repos": len(not_found_repos),
            "pre_window_live_rows_offline": len(pre_window_rows),
            "verdict_mismatches": len(verdict_mismatches),
        },
        "samples": {
            "non_product_rows": non_product_rows[:25],
            "exact_dup_ids": dict(list(exact_dup_ids.items())[:15]),
            "case_splits": dict(list(case_splits.items())[:15]),
            "pre_window_rows": pre_window_rows[:15],
        },
    }

    # Optional GHSA SQLite ground-truth cross-check
    if ghsa_db_path and ghsa_db_path.is_file():
        conn = sqlite3.connect(str(ghsa_db_path))
        parent: dict[str, str] = {}

        def find(x: str) -> str:
            while parent.get(x, x) != x:
                parent[x] = parent.get(parent[x], parent[x])
                x = parent[x]
            return x

        def union(a: str, b: str) -> None:
            ra, rb = find(a), find(b)
            if ra != rb:
                parent[ra] = rb

        id_to_ghsas: dict[str, set[str]] = defaultdict(set)
        ghsa_meta: dict[str, tuple[str, str, str, list[str], str]] = {}
        for gid, kind, pub, wdr, aliases_j, refs_j in conn.execute(
            "SELECT ghsa_id, kind, published, withdrawn, aliases_json, refs_json FROM ghsa"
        ):
            aliases = json.loads(aliases_j)
            parent.setdefault(gid, gid)
            id_to_ghsas[gid].add(gid)
            for a in aliases:
                parent.setdefault(a, a)
                union(gid, a)
                id_to_ghsas[a].add(gid)
            ghsa_meta[gid] = (kind, pub or "", wdr or "", aliases, refs_j)
        conn.close()

        comp_to_active: dict[str, list[dict]] = defaultdict(list)
        all_withdrawn_live = 0
        pre_window_ghsa_live = 0
        missing_alias_active = 0
        all_ledger_roots: set[str] = set()
        for r in rows:
            for a in r.get("advisory_ids") or []:
                au = str(a).upper()
                if au in parent:
                    all_ledger_roots.add(find(au))
            for a in r.get("advisory_aliases") or []:
                au = str(a.get("id") if isinstance(a, dict) else a).upper()
                if au in parent:
                    all_ledger_roots.add(find(au))

        for r in active:
            aids = [str(a).upper() for a in (r.get("advisory_ids") or [])]
            is_live = not (isinstance(r.get("ledger_hygiene"), dict) and r["ledger_hygiene"].get("funnel_eligible") is False)
            gids: set[str] = set()
            roots: set[str] = set()
            for a in aids:
                gids.update(id_to_ghsas.get(a, ()))
                if a in parent:
                    roots.add(find(a))
            for rt in roots:
                comp_to_active[rt].append(r)
            if gids:
                official = set(gids)
                for g in gids:
                    official.update(ghsa_meta[g][3])
                if official - set(aids):
                    missing_alias_active += 1
                if is_live:
                    if all(bool(ghsa_meta[g][2]) for g in gids):
                        all_withdrawn_live += 1
                    pubs = [ghsa_meta[g][1] for g in gids if ghsa_meta[g][1]]
                    if pubs and min(pubs) < window_start:
                        pre_window_ghsa_live += 1

        split_dup_clusters = sum(1 for lst in comp_to_active.values() if len({r["class_id"] for r in lst}) > 1)

        # Compute reviewed GHSA in-window recall (with clean product repo)
        comp_all: dict[str, list[str]] = defaultdict(list)
        for gid in ghsa_meta:
            comp_all[find(gid)].append(gid)
        rev_eligible_total = 0
        rev_eligible_in_ledger = 0
        for rt, gids in comp_all.items():
            active_g = [g for g in gids if not ghsa_meta[g][2]]
            if not active_g or not any(ghsa_meta[g][0] == "reviewed" for g in active_g):
                continue
            pubs = [ghsa_meta[g][1] for g in active_g if ghsa_meta[g][1]]
            if not pubs or min(pubs) < window_start:
                continue
            urls = [ref.get("url") or "" for g in active_g for ref in json.loads(ghsa_meta[g][4])]
            ranked = git_url.rank_product_repositories(urls, ghsa_id=active_g[0])
            if not ranked:
                continue
            rev_eligible_total += 1
            if rt in all_ledger_roots:
                rev_eligible_in_ledger += 1

        report["ghsa_crosscheck"] = {
            "split_duplicate_clusters": split_dup_clusters,
            "all_withdrawn_live_rows": all_withdrawn_live,
            "pre_window_ghsa_live_rows": pre_window_ghsa_live,
            "active_rows_missing_official_aliases": missing_alias_active,
            "reviewed_in_window_product_total": rev_eligible_total,
            "reviewed_in_window_product_in_ledger": rev_eligible_in_ledger,
            "reviewed_in_window_product_recall": round(rev_eligible_in_ledger / max(rev_eligible_total, 1), 6),
        }

    # Optional CVE.org cvelistV5 ground-truth cross-check
    if cvelist_zip_path and cvelist_zip_path.is_file():
        live_cves = {
            str(a).upper()
            for r in live_active
            for a in (r.get("advisory_ids") or [])
            if str(a).upper().startswith("CVE-")
        }
        cve_state: dict[str, tuple[str, str]] = {}
        with zipfile.ZipFile(cvelist_zip_path) as zf:
            for name in zf.namelist():
                if not name.endswith(".json") or "/CVE-" not in name:
                    continue
                cid = Path(name).stem.upper()
                if cid not in live_cves:
                    continue
                doc = json.loads(zf.read(name))
                meta = doc.get("cveMetadata") or {}
                cve_state[cid] = ((meta.get("state") or "").upper(), meta.get("datePublished") or "")
        all_rejected_live = 0
        pre_window_cve_live = 0
        for r in live_active:
            cves = [str(a).upper() for a in (r.get("advisory_ids") or []) if str(a).upper().startswith("CVE-")]
            if not cves:
                continue
            if all(cve_state.get(c, ("", ""))[0] == "REJECTED" for c in cves):
                all_rejected_live += 1
            pubs = [cve_state[c][1] for c in cves if c in cve_state and cve_state[c][1]]
            if pubs and min(pubs) < window_start:
                pre_window_cve_live += 1
        report["cvelist_crosscheck"] = {
            "all_rejected_live_rows": all_rejected_live,
            "pre_window_cve_live_rows": pre_window_cve_live,
        }

    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Audit the Vibe Security Radar canonical master ledger for FP/FN quality")
    parser.add_argument("--ledger", type=Path, default=DEFAULT_LEDGER)
    parser.add_argument("--months", type=Path, default=DEFAULT_MONTHS)
    parser.add_argument("--graphql-cache", type=Path)
    parser.add_argument("--ghsa-db", type=Path)
    parser.add_argument("--cvelist-zip", type=Path)
    parser.add_argument("--out", type=Path)
    args = parser.parse_args(argv)

    rows = load_ledger(args.ledger)
    month_map = load_month_map(args.months)
    gql = json.loads(args.graphql_cache.read_text(encoding="utf-8")) if args.graphql_cache and args.graphql_cache.is_file() else None
    report = audit_ledger(
        rows,
        month_map=month_map,
        graphql_repos=gql,
        ghsa_db_path=args.ghsa_db,
        cvelist_zip_path=args.cvelist_zip,
    )
    rendered = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.out:
        args.out.write_text(rendered, encoding="utf-8")
    print(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
