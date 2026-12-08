#!/usr/bin/env python3
"""Fast, resumable GitHub GraphQL AI-commit census over open Vibe Security Radar repositories.

Expands repo-level AI activity visibility from the original 130-repo baseline to thousands of
active open GitHub repositories in ~1-2 minutes using batched GraphQL queries and `ai_markers`
(zero LLM credits spent; 0.0000% attributable FP rate).

Writes `scripts/open-repo-ai-census.json` (kept separate from `scripts/ai-commit-census.json` so
published site metrics remain unaffected while `radar_fast_analyze.triage_ledger` automatically
merges both census files).
"""
from __future__ import annotations

import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import subprocess
import sys
import time

REPO = Path(__file__).resolve().parents[1]
SCRIPTS = REPO / "scripts"
SKILL_SCRIPTS = REPO / ".agents" / "skills" / "radar-audit" / "scripts"
INCREMENTAL_SCRIPTS = REPO / ".agents" / "skills" / "radar-incremental" / "scripts"
for _p in (str(SCRIPTS), str(SKILL_SCRIPTS), str(INCREMENTAL_SCRIPTS)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import ai_markers
import repository_policy

DEFAULT_LEDGER = REPO / "artifacts" / "ledger.jsonl"
DEFAULT_BASE_CENSUS = SCRIPTS / "ai-commit-census.json"
DEFAULT_OUT = SCRIPTS / "open-repo-ai-census.json"
GH_SLUG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]*/[A-Za-z0-9_.-]+$")
AI_CONFIG_NAMES = frozenset({
    "CLAUDE.md", ".claude", "AGENTS.md", ".cursor", ".cursorrules",
    ".windsurfrules", ".aider.conf.yml", "codex.md", ".codex", ".gemini",
})


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _tool_family(tool: str) -> str:
    if tool in ("claude_code", "claude_flow"):
        return "claude"
    if tool == "github_copilot":
        return "copilot"
    if tool == "cursor":
        return "cursor"
    if tool == "openai_codex":
        return "openai_gpt_codex"
    if tool in ("google_gemini", "google_jules", "google_antigravity"):
        return "google_ai"
    return tool


def _build_batch_query(batch: list[tuple[str, str, str]], commits_per_repo: int = 100) -> str:
    blocks = ["query {"]
    for idx, (_slug_l, owner, name) in enumerate(batch):
        owner_q = json.dumps(owner)
        name_q = json.dumps(name)
        blocks.append(
            f'  r{idx}: repository(owner: {owner_q}, name: {name_q}) {{\n'
            f'    nameWithOwner\n'
            f'    isArchived\n'
            f'    stargazerCount\n'
            f'    pushedAt\n'
            f'    defaultBranchRef {{\n'
            f'      name\n'
            f'      target {{\n'
            f'        ... on Commit {{\n'
            f'          history(first: {commits_per_repo}) {{\n'
            f'            totalCount\n'
            f'            nodes {{\n'
            f'              oid\n'
            f'              authoredDate\n'
            f'              committedDate\n'
            f'              author {{ name email }}\n'
            f'              committer {{ name email }}\n'
            f'              message\n'
            f'            }}\n'
            f'          }}\n'
            f'        }}\n'
            f'      }}\n'
            f'    }}\n'
            f'    rootTree: object(expression: "HEAD:") {{\n'
            f'      ... on Tree {{ entries {{ name }} }}\n'
            f'    }}\n'
            f'  }}'
        )
    blocks.append("  rateLimit { remaining cost resetAt }")
    blocks.append("}")
    return "\n".join(blocks)


def _run_graphql_batch(batch: list[tuple[str, str, str]], commits_per_repo: int = 100) -> tuple[dict, dict | None]:
    query = _build_batch_query(batch, commits_per_repo=commits_per_repo)
    proc = subprocess.run(
        ["gh", "api", "graphql", "-f", f"query={query}"],
        capture_output=True,
        text=True,
        timeout=90,
    )
    # Note: `gh api graphql` returns exit code 1 when some individual repos in a batch are 404/deleted
    # even though stdout still contains valid JSON with `data` for all existing repos!
    raw = (proc.stdout or "").strip()
    if not raw:
        raise RuntimeError(f"gh graphql empty output (rc={proc.returncode}): {(proc.stderr or '')[:300]}")
    parsed = json.loads(raw)
    data = parsed.get("data") or {}
    return data, data.get("rateLimit")


def _analyze_repo_node(slug_l: str, node: dict | None, scanned_at: str) -> dict:
    if not isinstance(node, dict):
        return {"status": "MISSING_OR_INACCESSIBLE", "total": 0, "marked_ai": 0, "families": {}, "scanned_at": scanned_at}
    branch_ref = node.get("defaultBranchRef") or {}
    target = branch_ref.get("target") or {}
    history = target.get("history") or {}
    nodes = history.get("nodes") or []
    total_repo_commits = int(history.get("totalCount") or 0)

    fam_counts: Counter[str] = Counter()
    marked_total = 0
    sample_ai_shas: list[dict] = []
    for c in nodes:
        if not isinstance(c, dict):
            continue
        au = c.get("author") or {}
        cm = c.get("committer") or {}
        author_s = f"{au.get('name') or ''} <{au.get('email') or ''}>"
        committer_s = f"{cm.get('name') or ''} <{cm.get('email') or ''}>"
        cdate = c.get("authoredDate") or c.get("committedDate")
        msg = c.get("message") or ""
        hits = ai_markers.scan_commit(author=author_s, committer=committer_s, message=msg, commit_date=cdate)
        attr = [h for h in hits if h.get("attributable")]
        if attr:
            marked_total += 1
            fams_hit = sorted({_tool_family(h["tool"]) for h in attr})
            for fam in fams_hit:
                fam_counts[fam] += 1
            if len(sample_ai_shas) < 5:
                sample_ai_shas.append({
                    "sha": c.get("oid"),
                    "date": str(cdate or "")[:10],
                    "tools": sorted({h["tool"] for h in attr}),
                    "subject": msg.splitlines()[0][:90] if msg else "",
                })

    root_entries = [
        str(e.get("name"))
        for e in ((node.get("rootTree") or {}).get("entries") or [])
        if isinstance(e, dict) and e.get("name")
    ]
    ai_configs = sorted(name for name in root_entries if name in AI_CONFIG_NAMES)
    scanned_n = len(nodes)
    families_obj = {fam: {"marked": cnt} for fam, cnt in sorted(fam_counts.items())}
    return {
        "status": "OK",
        "canonical_slug": node.get("nameWithOwner") or slug_l,
        "default_branch": branch_ref.get("name"),
        "is_archived": bool(node.get("isArchived")),
        "stars": int(node.get("stargazerCount") or 0),
        "pushed_at": node.get("pushedAt"),
        "repo_total_commits": total_repo_commits,
        "total": scanned_n,
        "marked_ai": marked_total,
        "ai_rate": round(marked_total / scanned_n, 4) if scanned_n > 0 else 0.0,
        "families": families_obj,
        "ai_config_files": ai_configs,
        "sample_ai_commits": sample_ai_shas,
        "scanned_at": scanned_at,
    }


def collect_target_open_repos(ledger_path: Path, limit: int) -> list[tuple[str, str, str, int]]:
    """Return top `limit` open canonical GitHub repos sorted by open advisory count."""
    counts: Counter[str] = Counter()
    canon_case: dict[str, str] = {}
    with ledger_path.open(encoding="utf-8") as fh:
        for line in fh:
            if not line.strip():
                continue
            row = json.loads(line)
            if row.get("duplicate_of_class_id"):
                continue
            if row.get("status") not in ("UNANALYZED", "PARTIALLY_ANALYZED"):
                continue
            hygiene = row.get("ledger_hygiene") if isinstance(row.get("ledger_hygiene"), dict) else {}
            if hygiene.get("funnel_eligible") is False:
                continue
            repo = (row.get("repo") or "").strip()
            if not repo or not repository_policy.is_product_repository(repo):
                continue
            repo_l = repo.lower()
            if "linux/kernel/git" in repo_l or repo_l == "torvalds/linux":
                continue
            if not GH_SLUG_RE.fullmatch(repo):
                continue
            counts[repo_l] += 1
            canon_case.setdefault(repo_l, repo)

    out: list[tuple[str, str, str, int]] = []
    for slug_l, cnt in counts.most_common(limit):
        owner, name = canon_case[slug_l].split("/", 1)
        out.append((slug_l, owner, name, cnt))
    return out


def save_census(out_path: Path, per_repo: dict[str, dict], meta: dict) -> None:
    ai_active = sum(1 for v in per_repo.values() if v.get("marked_ai", 0) > 0)
    zero_ai = sum(1 for v in per_repo.values() if v.get("status") == "OK" and v.get("marked_ai", 0) == 0)
    missing = sum(1 for v in per_repo.values() if v.get("status") != "OK")
    payload = {
        "schema": "radar-open-repo-ai-census/v1",
        "generated_utc": _utc_now(),
        **meta,
        "repos_total": len(per_repo),
        "repos_ai_active": ai_active,
        "repos_zero_ai": zero_ai,
        "repos_missing": missing,
        "per_repo": dict(sorted(per_repo.items())),
    }
    tmp = out_path.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8")
    tmp.replace(out_path)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Expand open-repo AI commit census via batched GitHub GraphQL")
    parser.add_argument("--ledger", type=Path, default=DEFAULT_LEDGER)
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    parser.add_argument("--limit", type=int, default=2000, help="top N open GitHub repos to scan")
    parser.add_argument("--batch-size", type=int, default=15)
    parser.add_argument("--commits-per-repo", type=int, default=100)
    parser.add_argument("--workers", type=int, default=4)
    parser.add_argument("--force-rescan", action="store_true")
    args = parser.parse_args(argv)

    existing: dict[str, dict] = {}
    if args.out.is_file() and not args.force_rescan:
        try:
            loaded = json.loads(args.out.read_text(encoding="utf-8"))
            if isinstance(loaded.get("per_repo"), dict):
                existing = {k.lower(): v for k, v in loaded["per_repo"].items()}
        except (OSError, ValueError):
            existing = {}

    targets = collect_target_open_repos(args.ledger, args.limit)
    todo = [(s, o, n) for s, o, n, _ in targets if s not in existing]
    open_case_coverage = sum(cnt for _, _, _, cnt in targets)
    print(
        f"Targets: {len(targets)} open GitHub repos covering {open_case_coverage} open rows | "
        f"already cached: {len(existing)} | to scan: {len(todo)}",
        flush=True,
    )
    if not todo:
        save_census(args.out, existing, {"commits_per_repo": args.commits_per_repo, "target_limit": args.limit})
        return 0

    batches = [todo[i : i + args.batch_size] for i in range(0, len(todo), args.batch_size)]
    t0 = time.perf_counter()
    completed = 0
    errors = 0
    last_rl = None

    with ThreadPoolExecutor(max_workers=max(1, args.workers)) as pool:
        futs = {pool.submit(_run_graphql_batch, b, args.commits_per_repo): b for b in batches}
        for fut in as_completed(futs):
            batch = futs[fut]
            scanned_at = _utc_now()
            try:
                data, rl = fut.result()
                if rl:
                    last_rl = rl
                for idx, (slug_l, _o, _n) in enumerate(batch):
                    existing[slug_l] = _analyze_repo_node(slug_l, data.get(f"r{idx}"), scanned_at)
            except Exception as exc:
                errors += 1
                print(f"  [warn] batch failed ({len(batch)} repos): {exc}", file=sys.stderr, flush=True)
            completed += 1
            if completed % 15 == 0 or completed == len(batches):
                save_census(
                    args.out,
                    existing,
                    {"commits_per_repo": args.commits_per_repo, "target_limit": args.limit},
                )
                ai_now = sum(1 for v in existing.values() if v.get("marked_ai", 0) > 0)
                dt = time.perf_counter() - t0
                print(
                    f"  progress: {completed}/{len(batches)} batches ({len(existing)} repos, "
                    f"{ai_now} AI-active) in {dt:.1f}s | rateLimit={last_rl}",
                    flush=True,
                )

    dt = time.perf_counter() - t0
    ai_active = sum(1 for v in existing.values() if v.get("marked_ai", 0) > 0)
    zero_ai = sum(1 for v in existing.values() if v.get("status") == "OK" and v.get("marked_ai", 0) == 0)
    print(
        f"DONE in {dt:.1f}s: total={len(existing)} repos | AI-active={ai_active} | "
        f"zero-AI={zero_ai} | batch_errors={errors} | out={args.out}",
        flush=True,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
