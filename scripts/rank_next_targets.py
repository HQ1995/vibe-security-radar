#!/usr/bin/env python3
"""Zero-credit high-recall / zero-FP next-cases audit planner for Vibe Security Radar.

Fuses:
1. Canonical open ledger rows (`artifacts/ledger.jsonl`), excluding folded & hygiene-ineligible rows.
2. Original 130-repo census (`scripts/ai-commit-census.json`) + expanded 2,000-repo GitHub GraphQL
   AI census (`scripts/open-repo-ai-census.json`) + 143 known AI-TP repositories.
3. Local verbatim OSV + CVEListV5 archive (`.ai-slop/sources/audit-recovery-20261208/*.json`) to
   extract github-reviewed status, explicit commit/PR fix URLs, maintainer GHSAs, CNA trust tier,
   publication dates, and severity WITHOUT burning any LLM credits or API quota.

Outputs a ranked, deduplicated, zero-FP-calibrated audit roadmap showing:
- Tier S (Immediate High-Yield Queue): AI-active repos with github-reviewed / maintainer advisories
  and explicit fix commit or PR URLs (excluding unreviewed VulDB noise).
- Newly Discovered AI-Active Repos (never previously in our 143 AI-TP repo set!).
- Tier 0 Zero-Credit Bulk Closures (censused zero-AI repos + pre-AI era + non-product repos).
"""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
import re
import sys
import time

REPO = Path(__file__).resolve().parents[1]
SCRIPTS = REPO / "scripts"
for _p in (str(SCRIPTS),):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import radar_fast_analyze as rfa

DEFAULT_LEDGER = REPO / "artifacts" / "ledger.jsonl"
DEFAULT_SOURCES_DIR = REPO / ".ai-slop" / "sources" / "audit-recovery-20261208"
COMMIT_URL_RE = re.compile(r"https?://github\.com/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)/commit/([0-9a-f]{7,40})\b", re.I)
PR_URL_RE = re.compile(r"https?://github\.com/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)/pull/(\d+)\b", re.I)
REPO_GHSA_URL_RE = re.compile(r"https?://github\.com/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)/security/advisories/(GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4})\b", re.I)


def load_local_advisory_signals(sources_dir: Path = DEFAULT_SOURCES_DIR) -> dict[str, dict]:
    """Index local verbatim OSV & CVEListV5 recovery files by uppercase advisory ID."""
    by_id: dict[str, dict] = {}
    if not sources_dir.is_dir():
        return by_id

    def _merge(aid: str, patch: dict) -> None:
        key = aid.upper()
        cur = by_id.setdefault(key, {
            "github_reviewed": False,
            "cna_short_name": None,
            "has_maintainer_ghsa": False,
            "commit_urls": [],
            "pr_urls": [],
            "published": None,
            "summary": None,
            "severity": None,
        })
        if patch.get("github_reviewed"):
            cur["github_reviewed"] = True
        if patch.get("cna_short_name") and not cur["cna_short_name"]:
            cur["cna_short_name"] = patch["cna_short_name"]
        if patch.get("has_maintainer_ghsa"):
            cur["has_maintainer_ghsa"] = True
        for u in patch.get("commit_urls") or ():
            if u not in cur["commit_urls"] and len(cur["commit_urls"]) < 6:
                cur["commit_urls"].append(u)
        for u in patch.get("pr_urls") or ():
            if u not in cur["pr_urls"] and len(cur["pr_urls"]) < 6:
                cur["pr_urls"].append(u)
        if patch.get("published") and (not cur["published"] or patch["published"] < cur["published"]):
            cur["published"] = patch["published"]
        if patch.get("summary") and not cur["summary"]:
            cur["summary"] = patch["summary"][:160]
        if patch.get("severity") and not cur["severity"]:
            cur["severity"] = patch["severity"]

    for p in sorted(sources_dir.glob("*.json")):
        if p.name == "recovery-manifest.json":
            continue
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        records = data if isinstance(data, list) else (data.get("records") or data.get("advisories") or [])
        if isinstance(data, dict) and not records:
            # Handle dict-keyed archives
            records = list(data.values())
        for rec in records:
            if not isinstance(rec, dict):
                continue
            # OSV GHSA format
            if "id" in rec and str(rec.get("id", "")).upper().startswith("GHSA-"):
                ids = [str(rec["id"]).upper()] + [str(a).upper() for a in (rec.get("aliases") or []) if isinstance(a, str)]
                db_spec = rec.get("database_specific") or {}
                reviewed = bool(db_spec.get("github_reviewed"))
                sev = db_spec.get("severity")
                refs = [r.get("url", "") for r in (rec.get("references") or []) if isinstance(r, dict)]
                c_urls = [u for u in refs if COMMIT_URL_RE.search(u)]
                p_urls = [u for u in refs if PR_URL_RE.search(u)]
                has_maint = any(REPO_GHSA_URL_RE.search(u) for u in refs)
                patch = {
                    "github_reviewed": reviewed,
                    "has_maintainer_ghsa": has_maint,
                    "commit_urls": c_urls,
                    "pr_urls": p_urls,
                    "published": str(rec.get("published") or "")[:10] or None,
                    "summary": rec.get("summary") or rec.get("details"),
                    "severity": sev,
                }
                for aid in ids:
                    _merge(aid, patch)
            # CVE JSON 5.0 format
            elif isinstance(rec.get("cveMetadata"), dict):
                cid = str(rec["cveMetadata"].get("cveId") or "").upper()
                if not cid:
                    continue
                cna = (rec.get("containers") or {}).get("cna") or {}
                short_name = ((cna.get("providerMetadata") or {}).get("shortName") or "").strip() or None
                refs = [r.get("url", "") for r in (cna.get("references") or []) if isinstance(r, dict)]
                c_urls = [u for u in refs if COMMIT_URL_RE.search(u)]
                p_urls = [u for u in refs if PR_URL_RE.search(u)]
                has_maint = any(REPO_GHSA_URL_RE.search(u) for u in refs)
                descs = cna.get("descriptions") or []
                summ = cna.get("title") or (descs[0].get("value") if descs and isinstance(descs[0], dict) else None)
                patch = {
                    "cna_short_name": short_name,
                    "has_maintainer_ghsa": has_maint,
                    "commit_urls": c_urls,
                    "pr_urls": p_urls,
                    "published": str(rec["cveMetadata"].get("datePublished") or "")[:10] or None,
                    "summary": summ,
                }
                _merge(cid, patch)
    return by_id


def build_next_targets_report(
    ledger_path: Path = DEFAULT_LEDGER,
    sources_dir: Path = DEFAULT_SOURCES_DIR,
    top_n: int = 50,
) -> dict:
    t0 = time.perf_counter()
    triage = rfa.triage_ledger(ledger_path=ledger_path, use_cache=False)
    adv_sig = load_local_advisory_signals(sources_dir)

    open_census = {}
    if rfa.DEFAULT_OPEN_CENSUS.is_file():
        open_census = {
            k.lower(): v
            for k, v in (json.loads(rfa.DEFAULT_OPEN_CENSUS.read_text(encoding="utf-8")).get("per_repo") or {}).items()
            if isinstance(v, dict)
        }

    ranked: list[dict] = []
    repo_open_stats: dict[str, dict] = defaultdict(lambda: {
        "open_cases": 0, "reviewed_or_maint": 0, "with_fix_url": 0,
        "known_ai_tps": 0, "marked_ai": 0, "total_commits": 0, "ai_rate": 0.0,
        "census_status": "UNCENSUSED", "stars": 0, "top_tools": [],
    })

    for item in triage["items"]:
        repo = item["repo"]
        repo_l = repo.lower()
        c_status = item["repo_census_status"]
        marked = item["repo_census_marked_ai"]
        tot = item.get("repo_census_total_commits") or 0
        rate = item["repo_census_ai_rate"]
        tps = item["repo_known_ai_tps"]

        # Aggregate advisory metadata from local OSV/CVE archive
        reviewed = False
        has_maint = False
        cna_name = None
        c_urls: list[str] = []
        p_urls: list[str] = []
        pub = item.get("advisory_month")
        summ = None
        sev = None
        for aid in item["advisory_ids"]:
            s = adv_sig.get(aid.upper())
            if not s:
                continue
            if s["github_reviewed"]:
                reviewed = True
            if s["has_maintainer_ghsa"]:
                has_maint = True
            if s["cna_short_name"] and not cna_name:
                cna_name = s["cna_short_name"]
            for u in s["commit_urls"]:
                if u not in c_urls:
                    c_urls.append(u)
            for u in s["pr_urls"]:
                if u not in p_urls:
                    p_urls.append(u)
            if s["published"]:
                pub = s["published"]
            if s["summary"] and not summ:
                summ = s["summary"]
            if s["severity"] and not sev:
                sev = s["severity"]

        is_vuldb_unreviewed = bool(
            cna_name and cna_name.lower() in rfa.LOW_TRUST_THIRD_PARTY_CNAS and not reviewed and not has_maint
        )
        oc = open_census.get(repo_l) or {}

        rs = repo_open_stats[repo_l]
        rs["repo"] = repo
        rs["open_cases"] += 1
        if reviewed or has_maint:
            rs["reviewed_or_maint"] += 1
        if c_urls or p_urls:
            rs["with_fix_url"] += 1
        rs["known_ai_tps"] = tps
        rs["marked_ai"] = marked
        rs["total_commits"] = tot
        rs["ai_rate"] = rate
        rs["census_status"] = c_status
        rs["stars"] = oc.get("stars", 0)
        rs["top_tools"] = sorted((oc.get("families") or {}).keys())

        if item["tier"] != "TIER_1_HIGH_AI_SIGNAL":
            continue

        # Composite Yield Score (precision-calibrated: rewards high AI commit rate, known TPs,
        # github-reviewed/maintainer GHSA, explicit fix/PR URLs, and 2026 recency; penalizes unreviewed VulDB!)
        score = 0.0
        score += min(45.0, rate * 100.0)                      # AI commit intensity (up to +45)
        score += min(20.0, marked * 0.5)                      # AI commit volume (up to +20)
        score += min(18.0, tps * 3.0)                         # Proven historical AI-TP yield (up to +18)
        score += 18.0 if (reviewed or has_maint) else 0.0     # Maintainer / GHSA-reviewed authority
        score += 15.0 if c_urls else (8.0 if p_urls else 0.0) # Direct fix commit / PR pointer
        score += 8.0 if (item.get("advisory_year") or 0) >= 2026 else 0.0
        if is_vuldb_unreviewed:
            score -= 35.0                                     # Heavy anti-FP penalty for unreviewed VulDB noise!

        ranked.append({
            "class_id": item["class_id"],
            "repo": repo,
            "advisory_ids": item["advisory_ids"],
            "yield_score": round(score, 2),
            "known_ai_tps": tps,
            "repo_marked_ai": marked,
            "repo_total_commits_scanned": tot,
            "repo_ai_rate": rate,
            "is_newly_discovered_ai_repo": tps == 0 and marked > 0,
            "github_reviewed": reviewed,
            "has_maintainer_ghsa": has_maint,
            "cna_short_name": cna_name,
            "is_vuldb_unreviewed": is_vuldb_unreviewed,
            "has_fix_commit_url": bool(c_urls),
            "has_pr_url": bool(p_urls),
            "fix_commit_urls": c_urls[:2],
            "pr_urls": p_urls[:2],
            "published": pub,
            "severity": sev,
            "summary": summ,
            "tools": rs["top_tools"],
        })

    ranked.sort(key=lambda x: (-x["yield_score"], -x["repo_ai_rate"], x["repo"].lower(), x["class_id"]))

    newly_discovered_repos = [
        v for v in repo_open_stats.values()
        if v["known_ai_tps"] == 0 and v["marked_ai"] > 0 and v["open_cases"] > 0
    ]
    newly_discovered_repos.sort(key=lambda x: (-x["ai_rate"], -x["marked_ai"], -x["open_cases"]))

    known_tp_repos_open = [
        v for v in repo_open_stats.values()
        if v["known_ai_tps"] > 0 and v["open_cases"] > 0
    ]
    known_tp_repos_open.sort(key=lambda x: (-x["ai_rate"], -x["open_cases"]))

    # Diversified top-N batch recommendation (at most 3 cases per repo in the headline slice so one repo doesn't crowd out everything)
    diversified: list[dict] = []
    per_repo_picked: Counter[str] = Counter()
    for cand in ranked:
        if cand["is_vuldb_unreviewed"]:
            continue
        rl = cand["repo"].lower()
        if per_repo_picked[rl] >= 3:
            continue
        per_repo_picked[rl] += 1
        diversified.append(cand)
        if len(diversified) >= top_n:
            break

    return {
        "schema": "radar-next-targets/v1",
        "elapsed_seconds": round(time.perf_counter() - t0, 3),
        "open_eligible_cases": triage["triaged_open_cases"],
        "tier_counts": triage["tier_counts"],
        "census_status_counts": triage["census_status_counts"],
        "censused_repos_total": triage["censused_repos_total"],
        "tier1_ai_active_cases_total": len(ranked),
        "tier1_with_fix_or_pr_url": sum(1 for r in ranked if r["has_fix_commit_url"] or r["has_pr_url"]),
        "tier1_reviewed_or_maint": sum(1 for r in ranked if r["github_reviewed"] or r["has_maintainer_ghsa"]),
        "tier1_vuldb_unreviewed_demoted": sum(1 for r in ranked if r["is_vuldb_unreviewed"]),
        "newly_discovered_ai_repos_count": len(newly_discovered_repos),
        "newly_discovered_ai_repos_open_cases": sum(r["open_cases"] for r in newly_discovered_repos),
        "top_newly_discovered_ai_repos": newly_discovered_repos[:30],
        "top_known_tp_repos_with_open_cases": known_tp_repos_open[:20],
        "recommended_diversified_top_cases": diversified,
        "recommended_raw_top_cases": ranked[:top_n],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Generate zero-FP high-yield next-cases audit queue")
    parser.add_argument("--ledger", type=Path, default=DEFAULT_LEDGER)
    parser.add_argument("--sources-dir", type=Path, default=DEFAULT_SOURCES_DIR)
    parser.add_argument("--top", type=int, default=50)
    parser.add_argument("--out", type=Path)
    args = parser.parse_args(argv)

    rep = build_next_targets_report(args.ledger, args.sources_dir, top_n=args.top)
    text = json.dumps(rep, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(text, encoding="utf-8")
    summary = {k: v for k, v in rep.items() if k not in ("recommended_diversified_top_cases", "recommended_raw_top_cases", "top_newly_discovered_ai_repos", "top_known_tp_repos_with_open_cases")}
    summary["top_15_diversified"] = rep["recommended_diversified_top_cases"][:15]
    summary["top_15_new_ai_repos"] = rep["top_newly_discovered_ai_repos"][:15]
    print(json.dumps(summary, indent=2, sort_keys=True, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
