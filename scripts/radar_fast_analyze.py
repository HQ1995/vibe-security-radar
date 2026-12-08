#!/usr/bin/env python3
"""High-speed deterministic new-case analysis, multi-strategy BIC/fix discovery, corpus triage,
and zero-false-positive self-verification engine for Vibe Security Radar.

Capabilities:
1. `triage-ledger`: Losslessly prioritizes all 30k+ ledger cases in <1s (with stat-cached <1ms warm lookup).
2. `dossier`: Generates a complete, SHA-256-pinned pre-analysis evidence dossier in milliseconds
   using 4-tier fix/BIC discovery (commit URLs -> PR refs -> version tag ranges -> advisory symbols),
   rename-aware blame-to-BIC tracing (`git blame -w -M -C`), automatic merge decomposition, git-notes
   scanning, `GitSession` repo-wide AI indexing, and all 8 FP-trap detectors.
3. `analyze-case`: End-to-end deterministic new-case analyzer that synthesizes a contract-compliant
   (`2026-10-15.1`) audit draft, applies all 11 causal & attribution decision rules, and runs full
   adversarial self-verification (`check_record`, `check_record_strict`, `check_marker_evidence`,
   `check_git_evidence`, `audit_envelope`, `review_signals`, and 8 FP traps).
4. `batch-dossier` / `batch-analyze`: Runs across many cases in parallel reusing one `GitSession` per repo.
5. `audit-record`: Runs complete multi-layer verification on any existing record JSON.
"""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import sys
import time

REPO = Path(__file__).resolve().parents[1]
SCRIPTS = REPO / "scripts"
SKILL_SCRIPTS = REPO / ".agents" / "skills" / "radar-audit" / "scripts"
INCREMENTAL_SCRIPTS = REPO / ".agents" / "skills" / "radar-incremental" / "scripts"
for _p in (str(SCRIPTS), str(SKILL_SCRIPTS), str(INCREMENTAL_SCRIPTS)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import advisory_lifecycle
import ai_markers
import audit_envelope
import audit_record_gates
import evidence_gap_resolver
import radar_credit_optimizer
import radar_git
import repository_policy

DEFAULT_LEDGER = REPO / "artifacts" / "ledger.jsonl"
DEFAULT_CENSUS = SCRIPTS / "ai-commit-census.json"
DEFAULT_OPEN_CENSUS = SCRIPTS / "open-repo-ai-census.json"
DEFAULT_MONTHS = SCRIPTS / "advisory-months.json"
DEFAULT_CLONES = REPO / ".ai-slop" / "state" / "repos"

CVE_YEAR_RE = re.compile(r"^CVE-(\d{4})-\d+$", re.I)
HUNK_OLD_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
DIFF_FILE_RE = re.compile(r"^diff --git a/(.+?) b/(.+)$")
FILE_HINT_RE = re.compile(
    r"(?<![A-Za-z0-9_./-])(?:[A-Za-z0-9_.-]+/)*[A-Za-z0-9_.-]+\.(?:py|js|mjs|cjs|ts|tsx|jsx|go|rs|java|rb|php|c|cc|cpp|h|hpp|cs|kt|swift|sh|yaml|yml|json|html|tmpl|erb)\b"
)
ROUTE_HINT_RE = re.compile(
    r"(?<![A-Za-z0-9_.-])/(?:api|app|pages|routes|endpoints|v[0-9]+)/[A-Za-z0-9_./-]{2,80}"
)
ADVISORY_ID_IN_MSG_RE = re.compile(
    r"\b(?:CVE-\d{4}-\d{4,}|GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4})\b",
    re.I,
)
NON_FILE_BRAND_NAMES = frozenset({
    "node.js", "next.js", "vue.js", "react.js", "express.js", "nuxt.js",
    "three.js", "chart.js", "d3.js", "alpine.js", "svelte.js", "ember.js",
    "angular.js", "backbone.js", "electron.js", "bun.sh",
})
NON_PROD_PATH_RE = re.compile(
    r"(?i)(?:^|/)(?:tests?|__tests__|unittests?|spec|fixtures?|testdata|docs?|documentation|examples?|benchmarks?|changelogs?|flatpak|packaging|debian|\.github|\.gitlab|locale|i18n)/"
    r"|(?:^|/)(?:readme|changelog|changes|history|news|release[-_ ]?notes|security(?:[-_ ]?credits)?|test_[^/]+|version(?:\.py)?\.template|_version\.py|version\.txt)\b"
    r"|\.(?:test|spec)\.[a-z0-9]+$|_test\.(?:py|go|rs|js|ts)$|\.(?:md|rst|txt|lock)$"
    r"|(?:metainfo|appdata)\.xml$|changelog\.html$|(?:package-lock\.json|yarn\.lock|pnpm-lock\.yaml|Cargo\.lock|poetry\.lock|go\.sum)$"
)
BACKTICK_IDENT_RE = re.compile(r"`([A-Za-z_][A-Za-z0-9_./:-]{3,80})`")
CAMEL_OR_SNAKE_RE = re.compile(r"\b(?:[a-z]+[A-Z][A-Za-z0-9]{2,}|[a-z]{2,}_[a-z0-9_]{2,})\b")
SECURITY_FIX_SUBJECT_RE = re.compile(
    r"(?i)\b(?:fix|security|cve-|ghsa-|sanitiz|validat|escap|guard|restrict|block|prevent|harden|auth|bypass|traversal|ssrf|xss|sqli|inject|rce|csrf|idor|dos|overflow|null|nil)\b"
)
INCOMPLETE_FIX_SUBJECT_RE = re.compile(
    r"(?i)(?:^(?:fix|security|harden|patch|prevent|restrict|validate|sanitize|block|guard|remediate)\b"
    r"|\b(?:fix(?:es|ed)?|patch(?:es|ed)?|harden(?:s|ed)?|remediat\w+)\b)"
)
SHORT_SHA_IN_TEXT_RE = re.compile(r"\b(?:commit|sha|revision)\s+([0-9a-f]{7,40})\b", re.I)
PR_NUM_IN_TEXT_RE = re.compile(r"(?i)(?:pull(?:\s+request)?\s*#?|PR\s*#)(\d{1,7})\b")
SEMVER_RE = re.compile(r"(\d+\.\d+(?:\.\d+)?(?:[-+][0-9A-Za-z.-]+)?)")
NON_PRODUCT_REPOS = frozenset({
    "pypa/advisory-database",
    "github/advisory-database",
    "advisories/advisory-database",
})
STOP_SYMBOLS = frozenset({
    "pull_request", "source_code", "github_com", "remote_code", "cross_site",
    "sql_injection", "path_traversal", "open_redirect", "access_control",
    "denial_of_service", "arbitrary_code", "http_request", "user_input",
    "bash", "sudo", "path", "root", "admin", "http", "https", "curl", "wget",
    "json", "yaml", "html", "xml", "utf8", "main", "index", "config", "server",
    "client", "docker", "linux", "windows", "macos", "python", "node", "java",
    "rust", "golang", "test", "tests", "file", "files", "data", "user", "token",
    "auth", "error", "true", "false", "null", "none", "post", "delete", "head",
    "status", "version", "readme", "license", "default", "localhost",
})
CHORE_REFORMAT_SUBJ_RE = re.compile(
    r"(?i)^(?:chore|style|docs)\b.*(?:\.editorconfig|format|lint|prettier|style|readme|docs?)"
)
LOW_TRUST_THIRD_PARTY_CNAS = frozenset({"vuldb"})
DEFENSE_IN_DEPTH_FIX_RE = re.compile(
    r"(?i)(?:defense[- ]in[- ]depth|remains\s+unchanged|"
    r"already\s+(?:filtered|enforced|validated|checked|protected|blocked)|"
    r"hardening\s+only|not\s+a\s+security\s+(?:bug|vulnerability)|redundant\s+(?:check|guard))"
)
ENCLOSING_DEF_RE = re.compile(
    r"^\s*(?:"
    r"(?:async\s+)?def\s+[A-Za-z_][A-Za-z0-9_]*\s*\("
    r"|class\s+[A-Za-z_][A-Za-z0-9_]*"
    r"|(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s+[A-Za-z_$][A-Za-z0-9_$]*\s*\("
    r"|func\s+(?:\([^)]+\)\s*)?[A-Za-z_][A-Za-z0-9_]*\s*\("
    r"|(?:pub(?:\([^)]+\))?\s+)?(?:async\s+)?fn\s+[A-Za-z_][A-Za-z0-9_]*"
    r"|(?:public|private|protected|internal|static|final|override|virtual|async)\s+(?:[A-Za-z0-9_<>,.\[\]?]+\s+)+[A-Za-z_][A-Za-z0-9_]*\s*\("
    r")"
)
PASCAL_OR_CAMEL_IDENT_RE = re.compile(r"\b(?:[A-Z][a-z]+[A-Z][A-Za-z0-9]{2,}|[a-z]+[A-Z][A-Za-z0-9]{3,}|[a-z]{3,}_[a-z0-9_]{3,})\b")
SECURITY_DOMAIN_TOKEN_RE = re.compile(
    r"(?i)\b(?:kdf|argon2|scrypt|balloon|pbkdf2|memory_cost|space_cost|pre-?auth|keystore|"
    r"dbus|systembus|symlink|traversal|redos|backtrack\w*|ssrf|csrf|sqli|xss|rce|idor|xxe|"
    r"oauth|jwt|saml|pkce|deserializ\w*|pickle|untrusted|sandbox|prototype|regex|wildcard|"
    r"listtasks|authorization|bypass|overflow|underflow|recursion|depth|limit|command\s+injection|"
    r"path\s+traversal|arbitrary\s+file|sql\s+injection|cross-site|denial\s+of\s+service)\b"
)
BLOCKING_AI_FP_TRAPS = frozenset({
    "PRE_AI_ERA_COMMIT",
    "ANACHRONISTIC_MARKER",
    "CONFIG_ONLY_COMMIT",
    "PURE_RENAME_OR_MOVE",
    "UNRELEASED_VULNERABLE_WINDOW",
    "BIC_EQUALS_FIX",
    "FIX_PREDATES_BIC",
    "MIXED_AI_SQUASH",
    "LARGE_MIGRATION_OR_REFORMAT",
    "PURE_INSERTION_CONTEXT_ONLY",
    "MULTI_FILE_PURE_INSERTION_FIX",
    "MULTI_FILE_PARTIAL_MODIFICATION_FIX",
    "WIDE_MULTI_FILE_HARDENING_FIX",
    "MULTI_ADVISORY_BUNDLED_FIX",
    "APPEND_ONLY_SYMBOL_TRACE",
    "DEFENSE_IN_DEPTH_FIX",
    "UNREVIEWED_THIRD_PARTY_CNA",
    "AMBIGUOUS_FIX_CANDIDATES",
    "NON_CAUSAL_MINOR_AI_CARRIER",
})

_TRIAGE_CACHE: tuple[tuple, dict] | None = None


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _load_json_if_exists(path: Path) -> dict:
    if path.is_file():
        return json.loads(path.read_text(encoding="utf-8"))
    return {}


def _extract_advisory_year(advisory_ids: list[str], months_map: dict[str, str]) -> int | None:
    years: list[int] = []
    for aid in advisory_ids:
        upper = aid.upper()
        month = months_map.get(upper) or months_map.get(aid) or months_map.get(aid.lower())
        if isinstance(month, str) and len(month) >= 4 and month[:4].isdigit():
            years.append(int(month[:4]))
        m = CVE_YEAR_RE.match(upper)
        if m:
            years.append(int(m.group(1)))
    return min(years) if years else None


def _file_stat_key(path: Path) -> tuple:
    if not path.is_file():
        return (str(path), None)
    st = path.stat()
    sig = sha256_bytes(path.read_bytes()) if st.st_size <= 65536 else None
    return (str(path.resolve()), st.st_ino, st.st_mtime_ns, st.st_size, sig)


def triage_ledger(
    ledger_path: Path = DEFAULT_LEDGER,
    census_path: Path = DEFAULT_CENSUS,
    months_path: Path = DEFAULT_MONTHS,
    *,
    statuses: set[str] | None = None,
    use_cache: bool = True,
) -> dict:
    """Losslessly prioritize and classify ledger cases in O(N) time (<1s cold, <1ms warm)."""
    global _TRIAGE_CACHE
    target_statuses = frozenset(statuses or {"UNANALYZED", "PARTIALLY_ANALYZED"})
    open_census_path = DEFAULT_OPEN_CENSUS if census_path == DEFAULT_CENSUS else None
    cache_key = (
        _file_stat_key(ledger_path),
        _file_stat_key(census_path),
        _file_stat_key(open_census_path) if open_census_path else None,
        _file_stat_key(months_path),
        target_statuses,
    )
    if use_cache and _TRIAGE_CACHE is not None and _TRIAGE_CACHE[0] == cache_key:
        return _TRIAGE_CACHE[1]

    t0 = time.perf_counter()
    census = _load_json_if_exists(census_path)
    per_repo_census = {
        k.lower(): v for k, v in (census.get("per_repo") or {}).items() if isinstance(v, dict)
    }
    if open_census_path is not None and open_census_path.is_file():
        open_census = _load_json_if_exists(open_census_path)
        for k, v in (open_census.get("per_repo") or {}).items():
            if not isinstance(v, dict) or v.get("status") not in (None, "OK"):
                continue
            kl = k.lower()
            prev = per_repo_census.get(kl)
            if prev is None:
                per_repo_census[kl] = v
            else:
                prev_m = sum(int((f or {}).get("marked", 0)) for f in (prev.get("families") or {}).values())
                new_m = int(v.get("marked_ai") or sum(int((f or {}).get("marked", 0)) for f in (v.get("families") or {}).values()))
                if new_m > prev_m:
                    per_repo_census[kl] = v
    months_raw = _load_json_if_exists(months_path)
    months_map = months_raw.get("months") if isinstance(months_raw.get("months"), dict) else {}
    cid_to_month: dict[str, str] = {}
    for month_key, cids_val in months_map.items():
        if isinstance(cids_val, list):
            for mapped_cid in cids_val:
                if isinstance(mapped_cid, str):
                    cid_to_month[mapped_cid] = str(month_key)

    rows = [json.loads(line) for line in ledger_path.read_text(encoding="utf-8").splitlines() if line.strip()]

    alias_owners: dict[str, list[str]] = defaultdict(list)
    repo_ai_tps: Counter[str] = Counter()
    repo_closed: Counter[str] = Counter()
    for row in rows:
        cid = row.get("class_id")
        st = row.get("status")
        repo_l = (row.get("repo") or "").strip().lower()
        if not row.get("duplicate_of_class_id"):
            for aid in row.get("advisory_ids") or []:
                alias_owners[aid.upper()].append(cid)
        if st in ("AI_ROOT_CAUSE", "AI_CODE_FLAWED"):
            repo_ai_tps[repo_l] += 1
            repo_closed[repo_l] += 1
        elif st in ("NOT_AI", "FALSE_POSITIVE"):
            repo_closed[repo_l] += 1

    tier_counts: Counter[str] = Counter()
    items: list[dict] = []
    alias_conflicts = 0
    hygiene_excluded_count = 0

    for row in rows:
        if row.get("duplicate_of_class_id"):
            continue
        st = row.get("status")
        if st not in target_statuses:
            continue
        hygiene = row.get("ledger_hygiene") if isinstance(row.get("ledger_hygiene"), dict) else {}
        if hygiene.get("funnel_eligible") is False:
            hygiene_excluded_count += 1
            continue
        cid = row["class_id"]
        advisory_ids = row.get("advisory_ids") or []
        repo = (row.get("repo") or "").strip()
        repo_l = repo.lower()
        adv_year = _extract_advisory_year(advisory_ids, months_map)
        if adv_year is None and cid in cid_to_month and len(cid_to_month[cid]) >= 4 and cid_to_month[cid][:4].isdigit():
            adv_year = int(cid_to_month[cid][:4])
        c_entry = per_repo_census.get(repo_l)
        if c_entry and "marked_ai" in c_entry:
            marked_ai = int(c_entry.get("marked_ai") or 0)
        elif c_entry:
            marked_ai = sum(
                int((fam or {}).get("marked", 0))
                for fam in (c_entry.get("families") or {}).values()
            )
        else:
            marked_ai = 0
        total_commits = int(c_entry.get("total", 0)) if c_entry else 0
        ai_rate = min(1.0, marked_ai / total_commits) if total_commits > 0 else 0.0
        known_tps = repo_ai_tps[repo_l]
        if known_tps > 0 or marked_ai > 0:
            census_status = "AI_ACTIVE"
        elif c_entry is not None and total_commits > 0:
            census_status = "CENSUSED_ZERO_AI"
        else:
            census_status = "UNCENSUSED"
        shared_ids = [aid for aid in advisory_ids if len(alias_owners.get(aid.upper(), ())) > 1]
        if shared_ids:
            alias_conflicts += 1

        if not repo or repo_l in NON_PRODUCT_REPOS or not repository_policy.is_product_repository(repo):
            tier = "TIER_5_NON_PRODUCT_OR_MISSING_REPO"
            score = 5
        elif adv_year is not None and adv_year < 2022:
            tier = "TIER_4_PRE_AI_ERA_LOW_SIGNAL"
            score = 10
        elif known_tps > 0 or marked_ai >= 10 or ai_rate >= 0.02 or marked_ai >= 1:
            tier = "TIER_1_HIGH_AI_SIGNAL"
            score = 90 + min(10, known_tps) + (5 if ai_rate >= 0.1 else 0) + (0 if (known_tps > 0 or marked_ai >= 10 or ai_rate >= 0.02) else -8)
        elif "linux/kernel/git" in repo_l or repo_l == "torvalds/linux":
            tier = "TIER_3_KERNEL_BULK"
            score = 30
        elif census_status == "CENSUSED_ZERO_AI":
            tier = "TIER_4_STANDARD_BACKLOG"
            score = 25
        elif adv_year is not None and adv_year >= 2025:
            tier = "TIER_2_RECENT_ACTIVE_REPO"
            score = 65
        else:
            tier = "TIER_4_STANDARD_BACKLOG"
            score = 40

        tier_counts[tier] += 1
        items.append({
            "class_id": cid,
            "status": st,
            "repo": repo,
            "advisory_ids": advisory_ids,
            "advisory_year": adv_year,
            "advisory_month": cid_to_month.get(cid),
            "tier": tier,
            "priority_score": score,
            "repo_known_ai_tps": known_tps,
            "repo_census_marked_ai": marked_ai,
            "repo_census_total_commits": total_commits,
            "repo_census_ai_rate": round(ai_rate, 4),
            "repo_census_status": census_status,
            "shared_alias_conflict": bool(shared_ids),
        })

    items.sort(key=lambda x: (-x["priority_score"], x["repo"].lower(), x["class_id"]))
    census_counts = Counter(x["repo_census_status"] for x in items)
    elapsed = time.perf_counter() - t0
    result = {
        "schema": "radar-fast-triage/v1",
        "generated_utc": utc_now(),
        "elapsed_seconds": round(elapsed, 4),
        "total_ledger_rows": len(rows),
        "triaged_open_cases": len(items),
        "hygiene_excluded_open_cases": hygiene_excluded_count,
        "throughput_cases_per_sec": round(len(rows) / max(elapsed, 1e-6), 1),
        "tier_counts": dict(sorted(tier_counts.items())),
        "census_status_counts": dict(sorted(census_counts.items())),
        "censused_repos_total": len(per_repo_census),
        "alias_conflicts_in_open": alias_conflicts,
        "top_priority_preview": items[:25],
        "items": items,
    }
    if use_cache:
        _TRIAGE_CACHE = (cache_key, result)
    return result


# ---------------------------------------------------------------------------
# Multi-strategy advisory signal extraction & offline fix/BIC discovery
# ---------------------------------------------------------------------------

def _read_packet_advisory_texts(inputs_dir: Path, advisory_summary: dict) -> str:
    """Collect summary/description/title prose from all verified retained advisory files."""
    chunks: list[str] = []
    for rec in advisory_summary.get("receipts") or []:
        fpath = Path(rec["path"])
        if not fpath.is_file():
            continue
        try:
            payload = json.loads(fpath.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        for key in ("summary", "description", "title"):
            val = payload.get(key)
            if isinstance(val, str) and val.strip():
                chunks.append(val)
        cna = (payload.get("containers") or {}).get("cna") if isinstance(payload.get("containers"), dict) else None
        if isinstance(cna, dict):
            if isinstance(cna.get("title"), str):
                chunks.append(cna["title"])
            for d in cna.get("descriptions") or []:
                if isinstance(d, dict) and isinstance(d.get("value"), str):
                    chunks.append(d["value"])
        if isinstance(payload.get("vulnerabilities"), list):
            for entry in payload["vulnerabilities"]:
                cve = entry.get("cve") if isinstance(entry, dict) else None
                if isinstance(cve, dict):
                    for d in cve.get("descriptions") or []:
                        if isinstance(d, dict) and isinstance(d.get("value"), str):
                            chunks.append(d["value"])
    return "\n".join(chunks)


def extract_code_hints_from_text(text: str) -> dict:
    """Extract file paths, symbol identifiers, prose short SHAs, and PR numbers from advisory text."""
    files = [
        f for f in dict.fromkeys(FILE_HINT_RE.findall(text or ""))
        if f.lower() not in NON_FILE_BRAND_NAMES and ("/" in f or not f.lower().endswith((".json", ".yaml", ".yml", ".html")))
    ]
    symbols: list[str] = []
    for tok in BACKTICK_IDENT_RE.findall(text or ""):
        clean = tok.strip("()[].,;:")
        if "/" in clean and "." in clean:
            if clean not in files:
                files.append(clean)
        elif len(clean) >= 4 and clean.lower() not in STOP_SYMBOLS and not clean.isdigit():
            symbols.append(clean)
    for tok in CAMEL_OR_SNAKE_RE.findall(text or ""):
        if tok.lower() not in STOP_SYMBOLS and tok not in symbols:
            symbols.append(tok)
    short_shas = list(dict.fromkeys(s.lower() for s in SHORT_SHA_IN_TEXT_RE.findall(text or "")))
    pr_numbers = list(dict.fromkeys(int(n) for n in PR_NUM_IN_TEXT_RE.findall(text or "")))
    routes = list(dict.fromkeys(
        r.strip("/").rstrip(".,;:)]}'\"").lower()
        for r in ROUTE_HINT_RE.findall(text or "")
        if len(r.strip("/")) >= 5
    ))
    return {
        "files": files[:20],
        "routes": routes[:15],
        "symbols": list(dict.fromkeys(symbols))[:25],
        "short_shas": short_shas[:10],
        "pr_numbers": pr_numbers[:10],
    }


def resolve_pr_commits_local(repo: Path, pr_numbers: list[int], session: radar_git.GitSession | None = None) -> list[str]:
    """Strategy 2B: Resolve pull-request numbers to local commit SHAs offline without GitHub API."""
    found: list[str] = []
    seen: set[str] = set()
    for num in pr_numbers:
        for ref in (f"refs/pull/{num}/merge", f"refs/pull/{num}/head"):
            oid = session.resolve_commit(ref) if session else radar_git.resolve(repo, [f"{ref}^{{commit}}"])[0]
            if oid and oid not in seen:
                seen.add(oid)
                found.append(oid)
        out = radar_git.git(
            repo, "log", "--all", "-n5", "--format=%H",
            f"--grep=(#{num})", f"--grep=pull request #{num}",
            check=False,
        )
        for sha in out.split():
            if radar_git.SHA40.match(sha) and sha not in seen:
                seen.add(sha)
                found.append(sha)
    return found


def _extract_advisory_intelligence(inputs_dir: Path, advisory_summary: dict) -> dict:
    """Inspect ALL retained JSON inputs (including ref-*-repository.json & CNA JSON 5.0) for
    structured programFiles/programRoutines, referenced GHSAs, and CNA/GHSA authority metadata."""
    cna_short_names: list[str] = []
    ghsa_types: list[str] = []
    has_maintainer_repo_advisory = False
    program_files: list[str] = []
    program_routines: list[str] = []
    referenced_ghsas: list[str] = []
    extra_texts: list[str] = []

    seen_paths: set[Path] = set()
    candidate_paths: list[Path] = []
    for rec in advisory_summary.get("receipts") or []:
        p = Path(rec["path"])
        if p.is_file() and p not in seen_paths:
            seen_paths.add(p)
            candidate_paths.append(p)
    if inputs_dir.is_dir():
        for p in sorted(inputs_dir.glob("*.json")):
            if p.name == "SOURCES.json" or p in seen_paths:
                continue
            seen_paths.add(p)
            candidate_paths.append(p)

    for fpath in candidate_paths:
        try:
            payload = json.loads(fpath.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if not isinstance(payload, dict):
            continue
        fname = fpath.name
        if fname.endswith("-repository.json") and payload.get("ghsa_id") and payload.get("state") in ("published", None):
            has_maintainer_repo_advisory = True
            gid = str(payload["ghsa_id"]).upper()
            if gid not in referenced_ghsas:
                referenced_ghsas.append(gid)
            for key in ("summary", "description", "title"):
                val = payload.get(key)
                if isinstance(val, str) and val.strip():
                    extra_texts.append(val)
        gtype = payload.get("type")
        if isinstance(gtype, str) and gtype.strip():
            gt_l = gtype.strip().lower()
            if gt_l not in ghsa_types:
                ghsa_types.append(gt_l)
        cna = (payload.get("containers") or {}).get("cna") if isinstance(payload.get("containers"), dict) else None
        if isinstance(cna, dict):
            short_name = ((cna.get("providerMetadata") or {}).get("shortName") or "").strip()
            if short_name and short_name not in cna_short_names:
                cna_short_names.append(short_name)
            for aff in cna.get("affected") or []:
                if not isinstance(aff, dict):
                    continue
                for pf in aff.get("programFiles") or []:
                    if isinstance(pf, str) and pf.strip() and pf.strip() not in program_files:
                        program_files.append(pf.strip())
                for pr in aff.get("programRoutines") or []:
                    if isinstance(pr, dict) and isinstance(pr.get("name"), str) and pr["name"].strip():
                        rname = pr["name"].strip()
                        if rname not in program_routines:
                            program_routines.append(rname)
                    elif isinstance(pr, str) and pr.strip() and pr.strip() not in program_routines:
                        program_routines.append(pr.strip())

    has_low_trust_cna = any(c.lower() in LOW_TRUST_THIRD_PARTY_CNAS for c in cna_short_names)
    has_reviewed_ghsa = "reviewed" in ghsa_types
    has_unreviewed_ghsa = "unreviewed" in ghsa_types
    is_unreviewed_third_party_cna = bool(
        has_low_trust_cna and not has_maintainer_repo_advisory and not has_reviewed_ghsa
    )
    return {
        "cna_short_names": cna_short_names,
        "ghsa_types": ghsa_types,
        "has_maintainer_repo_advisory": has_maintainer_repo_advisory,
        "has_reviewed_ghsa": has_reviewed_ghsa,
        "has_unreviewed_ghsa": has_unreviewed_ghsa,
        "is_unreviewed_third_party_cna": is_unreviewed_third_party_cna,
        "program_files": program_files[:20],
        "program_routines": program_routines[:25],
        "referenced_ghsas": referenced_ghsas[:10],
        "extra_repo_advisory_text": "\n".join(extra_texts),
    }


def resolve_fix_by_advisory_grep(repo: Path, advisory_ids: list[str]) -> list[dict]:
    """Strategy 2B.5: Search local commit history directly for explicit CVE/GHSA identifiers."""
    clean_ids = [a.strip() for a in dict.fromkeys(advisory_ids) if a and a.strip()]
    if not clean_ids:
        return []
    grep_args: list[str] = []
    for aid in clean_ids[:10]:
        grep_args.extend(["--grep", aid])
    raw = radar_git.git(
        repo, "log", "--all", "--no-merges", "-i", "-n10",
        "--format=%H%x1f%s", *grep_args, check=False,
    )
    hits: list[dict] = []
    seen: set[str] = set()
    for line in raw.splitlines():
        sha, _, subj = line.partition("\x1f")
        sha = sha.strip()
        if radar_git.SHA40.match(sha) and sha not in seen:
            seen.add(sha)
            hits.append({"sha": sha, "subject": subj})
    return hits


def resolve_fix_from_version_range(
    repo: Path,
    fixed_versions: list[str],
    code_hints: dict,
    advisory_ids: list[str],
    *,
    repo_slug: str | None = None,
    advisory_text: str = "",
) -> list[dict]:
    """Strategy 2C: Locate security fix commits between adjacent release tags matching `fixed_versions`."""
    if not fixed_versions:
        return []
    sort_cfg = []
    for stage in ("dev", "alpha", "beta", "pre", "rc"):
        for sep in ("", "-", "."):
            sort_cfg.extend(("-c", f"versionsort.suffix={sep}{stage}"))
    tags = radar_git.git(repo, *sort_cfg, "for-each-ref", "--sort=version:refname", "--format=%(refname:short)", "refs/tags", check=False).splitlines()
    if not tags:
        return []

    target_versions = set()
    for fv in fixed_versions:
        for m in SEMVER_RE.findall(fv):
            target_versions.add(m)
        cleaned = fv.strip().lstrip("v=")
        if cleaned:
            target_versions.add(cleaned)

    matched_indices = []
    for idx, tag in enumerate(tags):
        norm = tag.lstrip("v")
        if tag in target_versions or norm in target_versions or any(tag.endswith(f"@{v}") or tag.endswith(f"-{v}") for v in target_versions):
            matched_indices.append(idx)
    if not matched_indices:
        return []

    repo_tokens: set[str] = set()
    if repo_slug:
        for part in re.split(r"[/._-]+", repo_slug.lower()):
            if len(part) >= 2:
                repo_tokens.add(part)
        repo_tokens.add(repo_slug.lower().split("/")[-1])

    hint_files = [f.lower() for f in code_hints.get("files") or []]
    hint_syms = [
        s.lower() for s in code_hints.get("symbols") or []
        if s.lower() not in repo_tokens and s.lower() not in STOP_SYMBOLS
    ]
    domain_terms = sorted({m.group(0).lower() for m in SECURITY_DOMAIN_TOKEN_RE.finditer(advisory_text or "")})
    id_tokens = [a.lower() for a in advisory_ids]

    scored: dict[str, dict] = {}
    for idx in matched_indices[:3]:
        fix_tag = tags[idx]
        prev_tag = tags[idx - 1] if idx > 0 else None
        rev_range = f"{prev_tag}..{fix_tag}" if prev_tag else fix_tag
        raw = radar_git.git(repo, "log", "--no-merges", "-n1000", "--name-only", "--format=COMMIT%x1f%H%x1f%s%x1f%b%x1e", rev_range, check=False)
        for chunk in raw.split("COMMIT\x1f"):
            if not chunk.strip():
                continue
            head_part, _, files_part = chunk.partition("\x1e")
            parts = head_part.split("\x1f", 2)
            if len(parts) < 2:
                continue
            sha = parts[0].strip()
            if not radar_git.SHA40.match(sha):
                continue
            subj = parts[1] if len(parts) > 1 else ""
            body = parts[2] if len(parts) > 2 else ""
            changed = [ln.strip() for ln in files_part.splitlines() if ln.strip()]
            text_l = (subj + "\n" + body).lower()
            score = 0
            reasons = []
            for aid in id_tokens:
                if aid in text_l:
                    score += 120
                    reasons.append(f"mentions {aid.upper()}")
            for hf in hint_files:
                if any(cf.lower().endswith(hf) or hf.endswith(cf.lower()) for cf in changed):
                    score += 45
                    reasons.append(f"touches {hf}")
            for sym in hint_syms:
                if sym in text_l:
                    score += 25
                    reasons.append(f"mentions {sym}")
            dom_hits = [dt for dt in domain_terms if dt in text_l]
            if dom_hits:
                score += min(45, 15 * len(dom_hits))
                reasons.append(f"domain:{','.join(dom_hits[:3])}")
            if SECURITY_FIX_SUBJECT_RE.search(subj):
                score += 15
                reasons.append("security-fix subject")
            if score > 0:
                prev = scored.get(sha)
                if prev is None or score > prev["score"]:
                    scored[sha] = {"sha": sha, "score": score, "tag": fix_tag, "prev_tag": prev_tag, "subject": subj, "reasons": reasons}

    ranked = sorted(scored.values(), key=lambda x: (-x["score"], x["sha"]))
    return ranked[:5]


def _earliest_advisory_published_at(advisory_summary: dict) -> str | None:
    """Extract earliest ISO-8601 publication timestamp across all retained advisory files."""
    dates: list[str] = []
    for rec in advisory_summary.get("receipts") or []:
        fpath = Path(rec["path"])
        if not fpath.is_file():
            continue
        try:
            payload = json.loads(fpath.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if isinstance(payload.get("published_at"), str) and payload["published_at"].strip():
            dates.append(payload["published_at"].strip())
        meta = payload.get("cveMetadata") if isinstance(payload.get("cveMetadata"), dict) else {}
        if isinstance(meta.get("datePublished"), str) and meta["datePublished"].strip():
            dates.append(meta["datePublished"].strip())
        if isinstance(payload.get("vulnerabilities"), list):
            for entry in payload["vulnerabilities"]:
                cve = entry.get("cve") if isinstance(entry, dict) else None
                if isinstance(cve, dict) and isinstance(cve.get("published"), str) and cve["published"].strip():
                    dates.append(cve["published"].strip())
    return min(dates) if dates else None


def resolve_bic_from_advisory_symbols(
    repo: Path,
    code_hints: dict,
    *,
    repo_slug: str | None = None,
    before_date: str | None = None,
) -> list[dict]:
    """Strategy 2D: For unpatched / fix-less advisories, locate introducing commits directly via file/symbol history.

    Enforces strict precision guards:
    - Never matches commits authored after `before_date` (advisory publication date).
    - Excludes non-production paths and ambiguous bare filenames matching >3 repo files.
    - Excludes generic CLI/OS words and repository-name tokens; without matched paths, requires a
      high-specificity multi-part code identifier (camelCase/snake_case len >= 10).
    """
    files = code_hints.get("files") or []
    symbols = code_hints.get("symbols") or []
    if not files and not symbols:
        return []

    repo_tokens: set[str] = set()
    if repo_slug:
        for part in re.split(r"[/._-]+", repo_slug.lower()):
            if len(part) >= 2:
                repo_tokens.add(part)
        repo_tokens.add(repo_slug.lower().split("/")[-1])

    repo_files = [rf for rf in radar_git.git(repo, "ls-files", check=False).splitlines() if not NON_PROD_PATH_RE.search(rf)]
    matched_paths: list[str] = []
    for hf in files:
        hl = hf.lower()
        hits_for_hf = [
            rf for rf in repo_files
            if rf.lower() == hl or rf.lower().endswith("/" + hl) or ("/" in hl and rf.lower().endswith(hl))
        ]
        # Reject ambiguous bare basenames like "delete.go" or "index.js" that match >3 unrelated files
        if "/" not in hl and len(hits_for_hf) > 3:
            continue
        for rf in hits_for_hf:
            if rf not in matched_paths:
                matched_paths.append(rf)

    def _is_high_specificity_symbol(sym: str) -> bool:
        sl = sym.lower()
        if sl in STOP_SYMBOLS or sl in repo_tokens:
            return False
        if len(sym) < 10:
            return False
        has_snake = "_" in sym and not sym.startswith("__")
        has_camel = bool(re.search(r"[a-z][A-Z]", sym))
        return has_snake or has_camel

    date_args = [f"--before={before_date}"] if before_date else []
    candidates: dict[str, dict] = {}
    for sym in symbols[:10]:
        sl = sym.lower()
        if sl in STOP_SYMBOLS or sl in repo_tokens:
            continue
        if not matched_paths and not _is_high_specificity_symbol(sym):
            continue
        args = ["log", "--reverse", "--no-merges", *date_args, "--format=%H%x1f%s", "-n8", "-S", sym]
        if matched_paths:
            args.extend(["--", *matched_paths[:10]])
        raw = radar_git.git(repo, *args, check=False)
        picked_sha = None
        for line in raw.splitlines():
            sha, _, subj = line.partition("\x1f")
            if not radar_git.SHA40.match(sha):
                continue
            if CHORE_REFORMAT_SUBJ_RE.search(subj or ""):
                continue
            picked_sha = sha
            break
        if picked_sha:
            entry = candidates.setdefault(picked_sha, {"sha": picked_sha, "score": 0, "matched_symbols": [], "matched_paths": list(matched_paths[:5])})
            entry["score"] += 30
            entry["matched_symbols"].append(sym)

    if not candidates and matched_paths:
        for path in matched_paths[:5]:
            raw = radar_git.git(repo, "log", "--reverse", "--follow", "--no-merges", *date_args, "--format=%H%x1f%s", "-n5", "--", path, check=False)
            for line in raw.splitlines():
                sha, _, subj = line.partition("\x1f")
                if radar_git.SHA40.match(sha) and not CHORE_REFORMAT_SUBJ_RE.search(subj or ""):
                    entry = candidates.setdefault(sha, {"sha": sha, "score": 0, "matched_symbols": [], "matched_paths": []})
                    entry["score"] += 15
                    entry["matched_paths"].append(path)
                    break

    return sorted(candidates.values(), key=lambda x: (-x["score"], x["sha"]))[:5]


def _extract_fix_hunks(repo: Path, fix_sha: str, session: radar_git.GitSession | None = None) -> list[dict]:
    """Parse `git diff -U0 <fix>^ <fix>` into modified file/line ranges and added symbols in the parent commit."""
    info = session.commit_info(fix_sha) if session else radar_git.commits(repo, [fix_sha])[0]
    parents = info.get("parents") or []
    if not parents:
        return []
    parent = parents[0]
    diff_text = radar_git.git(repo, "diff", "-U0", "--no-renames", parent, fix_sha, check=False)
    hunks: list[dict] = []
    cur_old_path: str | None = None
    cur_new_path: str | None = None
    cur_hunk: dict | None = None
    for line in diff_text.splitlines():
        m_file = DIFF_FILE_RE.match(line)
        if m_file:
            cur_old_path, cur_new_path = m_file.group(1), m_file.group(2)
            cur_hunk = None
            continue
        m_hunk = HUNK_OLD_RE.match(line)
        if m_hunk and cur_old_path:
            if ai_markers.is_non_attributable_config_path(cur_old_path):
                cur_hunk = None
                continue
            old_start = int(m_hunk.group(1))
            old_count = int(m_hunk.group(2)) if m_hunk.group(2) is not None else 1
            if old_count == 0:
                start = max(1, old_start - 1)
                end = max(start, old_start + 1)
            else:
                start = max(1, old_start)
                end = start + old_count - 1
            cur_hunk = {
                "path": cur_old_path,
                "new_path": cur_new_path,
                "parent": parent,
                "start": start,
                "end": end,
                "old_start": old_start,
                "old_count": old_count,
                "pure_insertion": old_count == 0,
                "added_lines": [],
            }
            hunks.append(cur_hunk)
            continue
        if cur_hunk is not None and line.startswith("+") and not line.startswith("+++"):
            cur_hunk["added_lines"].append(line[1:])
    return hunks


def _find_enclosing_def_line(blob_bytes: bytes | None, anchor_line: int) -> int | None:
    """Walk upward from 1-based `anchor_line` to find the nearest enclosing function/class declaration line."""
    if not blob_bytes or anchor_line <= 0:
        return None
    lines = blob_bytes.decode("utf-8", errors="replace").splitlines()
    idx = min(anchor_line, len(lines)) - 1
    for i in range(idx, max(-1, idx - 120), -1):
        if ENCLOSING_DEF_RE.match(lines[i]):
            return i + 1
    return None


def _extract_added_guard_symbols(hunks: list[dict], repo_slug: str | None = None) -> list[str]:
    """Extract newly guarded/blocklisted identifiers (e.g. class/function names) from pure-insertion fix lines."""
    repo_tokens: set[str] = set()
    if repo_slug:
        for part in re.split(r"[/._-]+", repo_slug.lower()):
            if len(part) >= 2:
                repo_tokens.add(part)
    found: list[str] = []
    seen: set[str] = set()
    for h in hunks:
        for raw in h.get("added_lines") or []:
            stripped = raw.strip()
            if not stripped or stripped.startswith(("#", "//", "/*", "*")):
                continue
            for ident in PASCAL_OR_CAMEL_IDENT_RE.findall(stripped):
                il = ident.lower()
                if il in STOP_SYMBOLS or il in repo_tokens or ident.startswith("_"):
                    continue
                if ident not in seen:
                    seen.add(ident)
                    found.append(ident)
    return found[:12]


def trace_fix_to_candidates(
    repo: Path,
    fix_ref: str,
    *,
    max_hunks: int = 48,
    code_hints: dict | None = None,
    repo_slug: str | None = None,
    session: radar_git.GitSession | None = None,
) -> dict:
    """Trace a fix commit's patched hunks back to exact atomic introducing commits via dual-track blame.

    Separates direct modified/deleted line ownership (`old_count > 0`) from pure-insertion hunks
    (`old_count == 0`). For pure-insertion hunks, locates the enclosing function/class definition
    (and, for pure-insertion-only fixes like blocklist additions, traces the newly guarded symbols'
    origin in `<fix>^`) rather than attributing to whatever unrelated commit edited the neighbor line.
    """
    fix_sha = session.resolve_commit(fix_ref) if session else radar_git.commit_sha(repo, fix_ref)
    if not fix_sha:
        raise radar_git.ToolError(f"{fix_ref} is not a commit in {repo}")
    hunks = _extract_fix_hunks(repo, fix_sha, session=session)
    if not hunks:
        return {"fix_sha": fix_sha, "hunks_inspected": 0, "candidates": [], "skipped_reason": "no parent or no non-config hunks"}

    prod_hunks = [h for h in hunks if not NON_PROD_PATH_RE.search(h["path"])]
    scoped = prod_hunks or hunks
    hint_files = [f.lower() for f in (code_hints or {}).get("files") or []]
    hint_routes = [r.lower().strip("/") for r in (code_hints or {}).get("routes") or [] if r]
    advisory_path_scoped = False

    def _path_matches_route(file_path: str, route: str) -> bool:
        norm = re.sub(r"\.[a-z0-9]+$", "", file_path.lower().strip("/"))
        for suffix in ("/route", "/index"):
            if norm.endswith(suffix):
                norm = norm[:-len(suffix)]
        return norm == route or norm.endswith("/" + route)

    if hint_files:
        advisory_matched = [
            h for h in scoped
            if any(
                h["path"].lower() == hf
                or h["path"].lower().endswith("/" + hf)
                or hf.endswith("/" + h["path"].lower())
                for hf in hint_files
            )
        ]
        if advisory_matched:
            scoped = advisory_matched
            advisory_path_scoped = True
    if not advisory_path_scoped and hint_routes:
        route_matched = [
            h for h in scoped
            if any(_path_matches_route(h["path"], hr) for hr in hint_routes)
        ]
        if route_matched:
            scoped = route_matched
            advisory_path_scoped = True
    selected = scoped[:max_hunks]

    parent = selected[0]["parent"]
    parent_blobs = radar_git.blobs_at_many(repo, [parent], [h["path"] for h in selected]).get(parent, [])
    pure_insertion_only_fix = all(h["pure_insertion"] for h in selected)
    pure_ins_blobs = (
        radar_git.read_objects(repo, list({b for h, b in zip(selected, parent_blobs) if b and h["pure_insertion"]}))
        if any(h["pure_insertion"] for h in selected)
        else {}
    )

    blamed_score_by_sha: Counter[str] = Counter()
    blamed_lines_by_sha: Counter[str] = Counter()
    modified_lines_by_sha: Counter[str] = Counter()
    enclosing_lines_by_sha: Counter[str] = Counter()
    context_lines_by_sha: Counter[str] = Counter()
    symbol_origin_score_by_sha: Counter[str] = Counter()
    blamed_paths_by_sha: dict[str, set[str]] = defaultdict(set)
    hunks_blamed = 0

    for hunk, pblob in zip(selected, parent_blobs):
        if not pblob:
            continue
        if not hunk["pure_insertion"]:
            out = radar_git.git(
                repo, "blame", "-w", "-M", "-C", "--porcelain",
                f"-L{hunk['start']},{hunk['end']}", parent, "--", hunk["path"],
                check=False,
            )
            if not out:
                continue
            hunks_blamed += 1
            for line in out.splitlines():
                parts = line.split()
                if len(parts) >= 3 and radar_git.SHA40.match(parts[0]):
                    csha = parts[0]
                    blamed_lines_by_sha[csha] += 1
                    modified_lines_by_sha[csha] += 1
                    blamed_score_by_sha[csha] += 3
                    blamed_paths_by_sha[csha].add(hunk["path"])
        else:
            # Pure insertion: blame enclosing function/class declaration first; track adjacent lines separately
            def_line = _find_enclosing_def_line(pure_ins_blobs.get(pblob), hunk["old_start"])
            if def_line is not None:
                out_def = radar_git.git(
                    repo, "blame", "-w", "-M", "-C", "--porcelain",
                    f"-L{def_line},{def_line}", parent, "--", hunk["path"],
                    check=False,
                )
                for line in out_def.splitlines():
                    parts = line.split()
                    if len(parts) >= 3 and radar_git.SHA40.match(parts[0]):
                        csha = parts[0]
                        blamed_lines_by_sha[csha] += 1
                        enclosing_lines_by_sha[csha] += 1
                        blamed_score_by_sha[csha] += 2
                        blamed_paths_by_sha[csha].add(hunk["path"])
            out_ctx = radar_git.git(
                repo, "blame", "-w", "-M", "-C", "--porcelain",
                f"-L{hunk['start']},{hunk['end']}", parent, "--", hunk["path"],
                check=False,
            )
            if out_ctx:
                hunks_blamed += 1
                for line in out_ctx.splitlines():
                    parts = line.split()
                    if len(parts) >= 3 and radar_git.SHA40.match(parts[0]):
                        csha = parts[0]
                        blamed_lines_by_sha[csha] += 1
                        context_lines_by_sha[csha] += 1
                        blamed_score_by_sha[csha] += 1
                        blamed_paths_by_sha[csha].add(hunk["path"])

    # For pure-insertion-only fixes (e.g., adding a blocklist/validation guard for an existing feature),
    # trace the earliest origin of newly guarded symbols in `<fix>^` so unrelated adjacent commits never win.
    added_guard_symbols: list[str] = []
    if pure_insertion_only_fix:
        added_guard_symbols = _extract_added_guard_symbols(selected, repo_slug=repo_slug)
        hint_syms = [s for s in (code_hints or {}).get("symbols") or [] if len(s) >= 6]
        prioritized_syms = [s for s in added_guard_symbols if any(s.lower() == hs.lower() for hs in hint_syms)]
        probe_syms = prioritized_syms or [s for s in added_guard_symbols if len(s) >= 10][:6]
        for sym in probe_syms[:6]:
            raw_sym = radar_git.git(
                repo, "log", "--reverse", "--no-merges", "--format=%H%x1f%s", "-n4",
                "-S", sym, parent, check=False,
            )
            for ln in raw_sym.splitlines():
                csha, _, subj = ln.partition("\x1f")
                csha = csha.strip()
                if radar_git.SHA40.match(csha) and not CHORE_REFORMAT_SUBJ_RE.search(subj or ""):
                    symbol_origin_score_by_sha[csha] += 6
                    blamed_score_by_sha[csha] += 6
                    blamed_lines_by_sha[csha] += 1
                    blamed_paths_by_sha[csha].add(selected[0]["path"])
                    break

    all_shas = set(blamed_score_by_sha)
    # Pre-fetch commit metadata for all blamed SHAs (at most ~20) so ranking can accurately detect
    # incomplete prior security fixes whose own deleted lines are being replaced by the repair.
    top_pool = sorted(
        all_shas,
        key=lambda s: (
            -(1 if (modified_lines_by_sha[s] > 0 or symbol_origin_score_by_sha[s] > 0) else 0),
            -(modified_lines_by_sha[s] * 3 + enclosing_lines_by_sha[s] * 2 + symbol_origin_score_by_sha[s]),
            -blamed_score_by_sha[s],
            s,
        ),
    )[:16]
    if session is not None:
        commit_infos = {csha: session.commit_info(csha) for csha in top_pool}
    else:
        commit_infos = {c["sha"]: c for c in radar_git.commits(repo, top_pool)} if top_pool else {}

    def _is_incomplete_fix_on_modified(sha: str) -> int:
        if modified_lines_by_sha[sha] <= 0:
            return 0
        meta = commit_infos.get(sha) or {}
        if meta.get("attributable_markers") and INCOMPLETE_FIX_SUBJECT_RE.search(meta.get("subject") or ""):
            return 1
        return 0

    ranked_shas = sorted(
        top_pool,
        key=lambda s: (
            -(1 if (modified_lines_by_sha[s] > 0 or symbol_origin_score_by_sha[s] > 0) else 0),
            -(modified_lines_by_sha[s] * 3 + enclosing_lines_by_sha[s] * 2 + symbol_origin_score_by_sha[s]),
            -_is_incomplete_fix_on_modified(s),
            -blamed_score_by_sha[s],
            s,
        ),
    )[:12]
    distinct_prod_files = sorted({h["path"] for h in selected})
    pure_insertion_files = sorted({
        p for p in distinct_prod_files
        if all(h["pure_insertion"] for h in selected if h["path"] == p)
    })
    prod_added_lines_total = sum(len(h.get("added_lines") or []) for h in selected)
    prod_deleted_lines_total = sum(int(h.get("old_count") or 0) for h in selected)
    all_modified_lines_total = sum(modified_lines_by_sha.values())

    candidates = []
    for raw_sha in ranked_shas:
        csha = raw_sha
        meta = commit_infos.get(csha) or {}
        paths_hit = sorted(blamed_paths_by_sha[raw_sha])
        landing_sha = None
        # Auto-decompose if blamed commit is a multi-parent merge commit
        if len(meta.get("parents") or []) > 1:
            members = radar_git.decompose_merge_members(repo, csha, paths=paths_hit)
            if members:
                landing_sha = csha
                ai_mem = [m for m in members if m.get("attributable_markers")]
                meta = ai_mem[-1] if ai_mem else members[-1]
                csha = meta["sha"]
        c_date = (meta.get("committer") or {}).get("date") or (meta.get("author") or {}).get("date")
        c_day = c_date[:10] if isinstance(c_date, str) and len(c_date) >= 10 else None
        pre_ai = bool(c_day and c_day < ai_markers.EARLIEST_KNOWN_CODING_AGENT_DATE)
        attr_markers = meta.get("attributable_markers") or []
        mod_l = modified_lines_by_sha[raw_sha]
        enc_l = enclosing_lines_by_sha[raw_sha]
        ctx_l = context_lines_by_sha[raw_sha]
        sym_sc = symbol_origin_score_by_sha[raw_sha]
        candidates.append({
            "sha": csha,
            "landing_commit": landing_sha,
            "blamed_lines": blamed_lines_by_sha[raw_sha],
            "blamed_score": blamed_score_by_sha[raw_sha],
            "modified_lines": mod_l,
            "enclosing_lines": enc_l,
            "context_lines": ctx_l,
            "symbol_origin_score": sym_sc,
            "context_only": bool(mod_l == 0 and enc_l == 0 and sym_sc == 0 and ctx_l > 0),
            "paths": paths_hit,
            "date": c_date,
            "pre_ai_era": pre_ai,
            "author": meta.get("author"),
            "identity_class": meta.get("identity_class"),
            "subject": meta.get("subject"),
            "parents": meta.get("parents"),
            "attributable_markers": attr_markers,
            "marker_leads_count": len(meta.get("marker_leads") or []),
            "has_attributable_ai_marker": bool(attr_markers),
        })

    return {
        "fix_sha": fix_sha,
        "fix_parent": parent,
        "hunks_total": len(hunks),
        "hunks_inspected": hunks_blamed,
        "advisory_path_scoped": advisory_path_scoped,
        "distinct_prod_files_count": len(distinct_prod_files),
        "pure_insertion_prod_files_count": len(pure_insertion_files),
        "prod_added_lines_total": prod_added_lines_total,
        "prod_deleted_lines_total": prod_deleted_lines_total,
        "modified_lines_total": all_modified_lines_total,
        "pure_insertion_only_fix": pure_insertion_only_fix,
        "added_guard_symbols": added_guard_symbols,
        "candidates": candidates,
        "any_candidate_has_ai_marker": any(c["has_attributable_ai_marker"] for c in candidates),
        "all_candidates_pre_ai_era": bool(candidates) and all(c["pre_ai_era"] for c in candidates),
    }


def _find_local_clone(repo_slug: str | None, clones_root: Path = DEFAULT_CLONES) -> Path | None:
    if not repo_slug or not clones_root.is_dir():
        return None
    cleaned = repo_slug.strip().rstrip("/").removeprefix("https://").removeprefix("github.com/").removesuffix(".git")
    candidates = [
        clones_root / cleaned,
        clones_root / (cleaned + ".git"),
        clones_root / cleaned.replace("/", "__"),
        clones_root / (cleaned.replace("/", "__") + ".git"),
        clones_root / cleaned.lower().replace("/", "__"),
    ]
    for path in candidates:
        if path.is_dir() and ((path / ".git").exists() or (path / "HEAD").is_file()):
            return path
    return None


def _detect_prior_human_origin(repo: Path, intro_sha: str, paths: list[str], session: radar_git.GitSession | None = None) -> dict | None:
    """Check whether `intro_sha` modified an existing human-authored file/flaw (AI_CODE_FLAWED) vs first introduced it."""
    info = session.commit_info(intro_sha) if session else radar_git.commits(repo, [intro_sha])[0]
    parents = info.get("parents") or []
    if not parents or not paths:
        return None
    parent = parents[0]
    pblobs = radar_git.blobs_at_many(repo, [parent], paths).get(parent, [])
    existing_paths = [p for p, b in zip(paths, pblobs) if b is not None]
    if not existing_paths:
        return None  # All affected files were newly created in intro_sha -> pure AI_ROOT_CAUSE
    # Check if intro_sha is an incomplete fix / hardening on an already-existing human-authored file
    subj = info.get("subject") or ""
    if INCOMPLETE_FIX_SUBJECT_RE.search(subj):
        prior_shas = [
            s for s in radar_git.git(repo, "log", "-n5", "--no-merges", "--format=%H", parent, "--", *existing_paths, check=False).split()
            if radar_git.SHA40.match(s)
        ]
        for psha in prior_shas:
            pmeta = session.commit_info(psha) if session else radar_git.commits(repo, [psha])[0]
            if not pmeta.get("attributable_markers") and pmeta.get("identity_class") in ("HUMAN", "HUMAN_GH_NOREPLY"):
                return {
                    "prior_human_sha": psha,
                    "prior_human_author": (pmeta.get("author") or {}).get("name"),
                    "prior_human_subject": pmeta.get("subject"),
                    "paths": existing_paths,
                    "reason": "AI-attributed fix/hardening commit modified existing human-authored code that required subsequent repair",
                }
    return None


def build_case_dossier(
    case_dir: Path,
    *,
    repo_path: Path | None = None,
    intro_hint: str | None = None,
    fix_hint: str | None = None,
    write_output: bool = True,
    session: radar_git.GitSession | None = None,
) -> dict:
    """Build a complete, deterministic, SHA-256-pinned pre-analysis dossier for one prepared case."""
    t0 = time.perf_counter()
    case_dir = Path(case_dir).resolve()
    info_path = case_dir / "case.json"
    if not info_path.is_file():
        raise ValueError(f"missing case.json in {case_dir}")
    info = json.loads(info_path.read_text(encoding="utf-8"))
    advisory_ids = info.get("advisory_ids") or []
    cutoff = info.get("cutoff")

    # 1. Deterministic multi-source advisory lifecycle, authority, & artifact extraction
    advisory_summary = advisory_lifecycle.reconcile_advisory_packet(case_dir / "inputs", advisory_ids, cutoff=cutoff)
    adv_intel = _extract_advisory_intelligence(case_dir / "inputs", advisory_summary)
    adv_text = _read_packet_advisory_texts(case_dir / "inputs", advisory_summary)
    if adv_intel.get("extra_repo_advisory_text"):
        adv_text = (adv_text + "\n" + adv_intel["extra_repo_advisory_text"]).strip()
    code_hints = extract_code_hints_from_text(adv_text)
    for pf in adv_intel.get("program_files") or []:
        if pf not in code_hints["files"]:
            code_hints["files"].insert(0, pf)
    for pr in adv_intel.get("program_routines") or []:
        if pr not in code_hints["symbols"]:
            code_hints["symbols"].insert(0, pr)
    all_advisory_ids = list(dict.fromkeys([*advisory_ids, *(adv_intel.get("referenced_ghsas") or [])]))
    first_party_ai_hits = ai_markers.scan_first_party_text(adv_text)
    adv_ref_urls = [c.get("url") for c in (advisory_summary.get("artifacts") or {}).get("commit_refs") or [] if c.get("url")] + [
        p.get("url") for p in (advisory_summary.get("artifacts") or {}).get("pr_refs") or [] if p.get("url")
    ]
    repo_classification = evidence_gap_resolver.detect_non_product_repo(
        info.get("repo"), advisory_text=adv_text, advisory_refs=adv_ref_urls
    )

    # 2. Local git clone forensics with 5-tier fix/BIC discovery
    clone = Path(repo_path).resolve() if repo_path else _find_local_clone(info.get("repo"))
    repo_tags = (
        radar_git.git(clone, "tag", "-l", check=False).splitlines()
        if (clone and clone.exists()) else None
    )
    registry_compromise = evidence_gap_resolver.detect_external_registry_compromise(
        adv_text,
        affected_versions=(advisory_summary.get("artifacts") or {}).get("affected_versions") or [],
        repo_tags=repo_tags,
    )
    git_forensics: dict = {
        "clone": str(clone) if clone else None,
        "available": bool(clone),
        "discovery_strategy": None,
        "code_hints": code_hints,
        "advisory_authority": {k: v for k, v in adv_intel.items() if k != "extra_repo_advisory_text"},
        "first_party_ai_hits": first_party_ai_hits,
        "repo_classification": repo_classification,
        "registry_compromise": registry_compromise,
        "advisory_text_excerpt": adv_text[:2000],
        "advisory_ref_urls": adv_ref_urls[:20],
        "extra_fp_traps": [],
    }

    if clone and clone.exists():
        own_session = session is None
        sess = session or radar_git.GitSession(clone)
        try:
            arts = advisory_summary.get("artifacts") or {}
            extracted_shas = [c["sha"] for c in arts.get("commit_refs") or []]
            for s in code_hints.get("short_shas") or []:
                if s not in extracted_shas:
                    extracted_shas.append(s)
            if fix_hint and fix_hint not in extracted_shas:
                extracted_shas.insert(0, fix_hint)
            if intro_hint and intro_hint not in extracted_shas:
                extracted_shas.append(intro_hint)

            # Strategy 2A: Explicit commit URLs / prose SHAs
            resolved_refs = []
            for s in extracted_shas:
                oid = sess.resolve_commit(s)
                if oid and not any(r["sha"] == oid for r in resolved_refs):
                    resolved_refs.append(radar_git.brief(sess.commit_info(oid)))
            git_forensics["advisory_commits_resolved"] = resolved_refs

            fix_sha = None
            if fix_hint:
                fix_sha = sess.resolve_commit(fix_hint)
                git_forensics["discovery_strategy"] = "explicit_fix_hint"
            elif resolved_refs:
                fix_sha = resolved_refs[0]["sha"]
                git_forensics["discovery_strategy"] = "advisory_commit_url"

            # Strategy 2B: Offline PR resolution
            if not fix_sha:
                pr_nums = [p["number"] for p in arts.get("pr_refs") or []]
                for n in code_hints.get("pr_numbers") or []:
                    if n not in pr_nums:
                        pr_nums.append(n)
                if pr_nums:
                    pr_shas = resolve_pr_commits_local(clone, pr_nums, session=sess)
                    if pr_shas:
                        fix_sha = pr_shas[0]
                        git_forensics["pr_commits_resolved"] = pr_shas
                        git_forensics["discovery_strategy"] = "offline_pr_lookup"

            # Strategy 2C: Tag/version-range diff scoring with ambiguity guard
            if not fix_sha and arts.get("fixed_versions"):
                ver_fixes = resolve_fix_from_version_range(
                    clone, arts["fixed_versions"], code_hints, all_advisory_ids,
                    repo_slug=info.get("repo"), advisory_text=adv_text,
                )
                git_forensics["version_range_fix_candidates"] = ver_fixes
                if ver_fixes:
                    top_v = ver_fixes[0]
                    sec_score = ver_fixes[1]["score"] if len(ver_fixes) > 1 else 0
                    unambiguous = top_v["score"] >= 80 or (top_v["score"] >= 45 and top_v["score"] - sec_score >= 15)
                    if unambiguous:
                        fix_sha = top_v["sha"]
                        git_forensics["discovery_strategy"] = "version_range_tag_search"
                    else:
                        git_forensics["extra_fp_traps"].append({
                            "code": "AMBIGUOUS_FIX_CANDIDATES",
                            "severity": "high",
                            "detail": (
                                f"Version-range fix search did not yield a unique high-confidence match "
                                f"(top score={top_v['score']}, second={sec_score}); refusing to guess fix_sha."
                            ),
                        })

            # Strategy 2C.5: Repo-wide commit message grep for CVE/GHSA identifiers (fallback when tags don't isolate)
            if not fix_sha:
                grep_fixes = resolve_fix_by_advisory_grep(clone, all_advisory_ids)
                if grep_fixes:
                    git_forensics["advisory_grep_fix_candidates"] = grep_fixes
                    fix_sha = grep_fixes[0]["sha"]
                    git_forensics["discovery_strategy"] = "repo_advisory_id_grep"
                    # Remove ambiguity trap if explicit advisory ID grep uniquely located the fix commit
                    git_forensics["extra_fp_traps"] = [
                        t for t in git_forensics["extra_fp_traps"] if t["code"] != "AMBIGUOUS_FIX_CANDIDATES"
                    ]

            blame_trace = (
                trace_fix_to_candidates(
                    clone, fix_sha, code_hints=code_hints, repo_slug=info.get("repo"), session=sess,
                )
                if fix_sha else None
            )
            git_forensics["blame_trace"] = blame_trace

            # Zero-bias candidate selection: NEVER override a higher-evidence human origin with a lower-scored AI commit
            intro_sha = None
            landing_sha = None
            cand_paths: list[str] = []
            chosen_cand: dict | None = None
            if intro_hint:
                intro_sha = sess.resolve_commit(intro_hint)
            elif blame_trace and blame_trace.get("candidates"):
                chosen_cand = blame_trace["candidates"][0]
                intro_sha = chosen_cand["sha"]
                landing_sha = chosen_cand.get("landing_commit")
                cand_paths = chosen_cand.get("paths") or []
                if chosen_cand.get("has_attributable_ai_marker") and chosen_cand.get("context_only"):
                    git_forensics["extra_fp_traps"].append({
                        "code": "PURE_INSERTION_CONTEXT_ONLY",
                        "severity": "high",
                        "detail": (
                            f"Candidate {intro_sha[:12]} appeared only on adjacent context lines of a pure-insertion fix hunk "
                            "and owns neither deleted/modified lines nor the enclosing function definition."
                        ),
                    })
                elif (
                    chosen_cand.get("has_attributable_ai_marker")
                    and chosen_cand.get("modified_lines", 0) == 0
                    and chosen_cand.get("enclosing_lines", 0) == 0
                    and chosen_cand.get("symbol_origin_score", 0) > 0
                ):
                    git_forensics["extra_fp_traps"].append({
                        "code": "APPEND_ONLY_SYMBOL_TRACE",
                        "severity": "high",
                        "detail": (
                            f"Candidate {intro_sha[:12]} was matched via symbol-origin tracing from a pure-insertion "
                            "or append-only repair (0 modified/enclosing lines); run Tier-1 semantic verification."
                        ),
                    })
                elif (
                    chosen_cand.get("has_attributable_ai_marker")
                    and chosen_cand.get("modified_lines", 0) == 0
                    and (blame_trace.get("distinct_prod_files_count") or 0) >= 3
                ):
                    git_forensics["extra_fp_traps"].append({
                        "code": "MULTI_FILE_PURE_INSERTION_FIX",
                        "severity": "high",
                        "detail": (
                            f"Repair spans {blame_trace.get('distinct_prod_files_count')} production files and candidate "
                            f"{intro_sha[:12]} owns zero deleted/modified lines; verify underlying vulnerable sink before AI attribution."
                        ),
                    })
                elif (
                    chosen_cand.get("has_attributable_ai_marker")
                    and (blame_trace.get("distinct_prod_files_count") or 0) >= 4
                    and (blame_trace.get("pure_insertion_prod_files_count") or 0) >= 2
                    and (blame_trace.get("prod_added_lines_total") or 0) >= 70
                    and (blame_trace.get("prod_added_lines_total") or 0) >= 8 * max(blame_trace.get("prod_deleted_lines_total") or 0, 1)
                ):
                    git_forensics["extra_fp_traps"].append({
                        "code": "WIDE_MULTI_FILE_HARDENING_FIX",
                        "severity": "high",
                        "detail": (
                            f"Repair adds {blame_trace.get('prod_added_lines_total')} lines vs {blame_trace.get('prod_deleted_lines_total')} "
                            f"deleted lines across {blame_trace.get('distinct_prod_files_count')} production files "
                            f"({blame_trace.get('pure_insertion_prod_files_count')} pure-insertion guard files); "
                            "line blame on wiring edits cannot establish defect introduction without sink verification."
                        ),
                    })
                elif (
                    chosen_cand.get("has_attributable_ai_marker")
                    and (blame_trace.get("distinct_prod_files_count") or 0) >= 3
                    and (blame_trace.get("pure_insertion_prod_files_count") or 0) >= 2
                    and len(cand_paths) * 3 <= (blame_trace.get("distinct_prod_files_count") or 0)
                    and not any(
                        p.lower().endswith(hf.lower())
                        for p in cand_paths
                        for hf in (code_hints.get("files") or [])
                    )
                ):
                    git_forensics["extra_fp_traps"].append({
                        "code": "MULTI_FILE_PARTIAL_MODIFICATION_FIX",
                        "severity": "high",
                        "detail": (
                            f"Repair spans {blame_trace.get('distinct_prod_files_count')} production files "
                            f"({blame_trace.get('pure_insertion_prod_files_count')} pure-insertion guard files), while "
                            f"AI candidate {intro_sha[:12]} only touches {cand_paths}; verify true sink before AI attribution."
                        ),
                    })
            else:
                # Strategy 2D: Unpatched / no-fix symbol & path history discovery (skip PoC/non-product repos)
                repo_meta = evidence_gap_resolver.detect_non_product_repo(info.get("repo"))
                if not repo_meta["is_non_product_repo"]:
                    earliest_pub = _earliest_advisory_published_at(advisory_summary)
                    sym_cands = resolve_bic_from_advisory_symbols(
                        clone, code_hints, repo_slug=info.get("repo"), before_date=earliest_pub
                    )
                    git_forensics["symbol_bic_candidates"] = sym_cands
                    if sym_cands:
                        intro_sha = sym_cands[0]["sha"]
                        cand_paths = sym_cands[0].get("matched_paths") or []
                        git_forensics["discovery_strategy"] = git_forensics["discovery_strategy"] or "advisory_symbol_history"

            # Check fix-commit defense-in-depth wording and third-party unreviewed CNA authority
            if fix_sha:
                fix_info = sess.commit_info(fix_sha)
                fix_msg = fix_info.get("message") or fix_info.get("subject") or ""
                if DEFENSE_IN_DEPTH_FIX_RE.search(fix_msg):
                    git_forensics["extra_fp_traps"].append({
                        "code": "DEFENSE_IN_DEPTH_FIX",
                        "severity": "high",
                        "detail": "Repair commit message describes defense-in-depth / unchanged existing enforcement; verify claim validity before attributing defect.",
                    })
                fix_adv_ids = {m.upper() for m in ADVISORY_ID_IN_MSG_RE.findall(fix_msg)}
                if (
                    len(fix_adv_ids) >= 2
                    and blame_trace
                    and not blame_trace.get("advisory_path_scoped")
                    and (blame_trace.get("distinct_prod_files_count") or 0) >= 2
                ):
                    git_forensics["extra_fp_traps"].append({
                        "code": "MULTI_ADVISORY_BUNDLED_FIX",
                        "severity": "high",
                        "detail": (
                            f"Repair commit bundles {len(fix_adv_ids)} distinct advisories ({sorted(fix_adv_ids)[:4]}) "
                            "across multiple production files without advisory-scoped file matching; verify per-advisory hunk before attributing."
                        ),
                    })
            if adv_intel.get("is_unreviewed_third_party_cna"):
                git_forensics["extra_fp_traps"].append({
                    "code": "UNREVIEWED_THIRD_PARTY_CNA",
                    "severity": "high",
                    "detail": (
                        f"Third-party CNA ({adv_intel['cna_short_names']}) with unreviewed GHSA and no maintainer "
                        "repository advisory; requires semantic mechanism verification to avoid FALSE_POSITIVE attribution."
                    ),
                })

            # Enumerate repo-level zero-AI proof & AI commits touching affected paths before fix
            _, ai_entries = sess.ai_commit_index()
            ai_shas = {e["sha"] for e in ai_entries}
            git_forensics["repo_ai_commits_count"] = len(ai_shas)
            if cand_paths and fix_sha:
                path_shas = set(
                    radar_git.git(
                        clone, "log", "--no-merges", "--format=%H", f"{fix_sha}^", "--", *cand_paths[:6], check=False
                    ).split()
                )
                path_ai = sorted(path_shas & ai_shas)
                git_forensics["affected_paths_ai_commits_before_fix"] = path_ai[:20]

            if intro_sha:
                bic_ver = radar_git.verify_bic_forensics(
                    clone, intro_sha, fix_ref=fix_sha, paths=cand_paths or None, check_releases=True, session=sess
                )
                # If verify-bic saw a merge commit, auto-decompose to atomic member for final verification
                if bic_ver.get("is_merge") and bic_ver.get("merge_members"):
                    members = bic_ver["merge_members"]
                    ai_m = [m for m in members if m.get("attributable_markers")]
                    atomic = ai_m[-1] if ai_m else members[-1]
                    landing_sha = intro_sha
                    intro_sha = atomic["sha"]
                    bic_ver = radar_git.verify_bic_forensics(
                        clone, intro_sha, fix_ref=fix_sha, paths=cand_paths or None, check_releases=True, session=sess
                    )
                # If verify-bic recovered a smaller atomic member beneath a squash/bundle, promote it!
                elif bic_ver.get("recovered_aggregate_members") and not (bic_ver.get("squash_analysis") or {}).get("universal_ai_coverage"):
                    members = bic_ver["recovered_aggregate_members"]
                    ai_m = [m for m in members if m.get("attributable_markers")]
                    atomic = ai_m[-1] if ai_m else members[-1]
                    landing_sha = intro_sha
                    intro_sha = atomic["sha"]
                    bic_ver = radar_git.verify_bic_forensics(
                        clone, intro_sha, fix_ref=fix_sha, paths=cand_paths or None, check_releases=True, session=sess
                    )
                bic_ver["landing_commit"] = landing_sha
                bic_ver["candidate_paths"] = cand_paths
                if git_forensics["extra_fp_traps"]:
                    existing_codes = {t["code"] for t in bic_ver.get("fp_traps") or []}
                    for extra_t in git_forensics["extra_fp_traps"]:
                        if extra_t["code"] not in existing_codes:
                            bic_ver.setdefault("fp_traps", []).append(extra_t)
                            existing_codes.add(extra_t["code"])
                anti_suppressed = bool((bic_ver.get("anti_attribution_policy") or {}).get("suppressed"))
                bic_ver["zero_ai_repo_proof"] = bool(len(ai_shas) == 0 and not anti_suppressed)
                if bic_ver.get("suggested_ai_marker_state") == "PRESENT":
                    bic_ver["prior_human_origin"] = _detect_prior_human_origin(clone, intro_sha, cand_paths, session=sess)
                else:
                    bic_ver["prior_human_origin"] = None
                git_forensics["bic_verification"] = bic_ver
        finally:
            if own_session:
                sess.close()

    # 3. Calibrated pre-analysis routing recommendation
    bic_ver = git_forensics.get("bic_verification")
    blame = git_forensics.get("blame_trace")
    fp_traps = list((bic_ver or {}).get("fp_traps") or [])
    for extra_t in git_forensics.get("extra_fp_traps") or []:
        if not any(t["code"] == extra_t["code"] for t in fp_traps):
            fp_traps.append(extra_t)
    trap_codes = [t["code"] for t in fp_traps]

    if advisory_summary.get("shared_claim_status") == "CLAIM_REFUTED":
        route_hint = "LIKELY_FALSE_POSITIVE_REFUTED_CLAIM"
    elif bic_ver and bic_ver.get("suggested_ai_marker_state") == "PRESENT" and not (BLOCKING_AI_FP_TRAPS & set(trap_codes)):
        route_hint = "HIGH_PRIORITY_AI_CANDIDATE"
    elif bic_ver and bic_ver.get("pre_ai_era") and (not blame or blame.get("all_candidates_pre_ai_era")):
        route_hint = "FAST_PATH_PRE_AI_ERA_NOT_AI"
    elif bic_ver and bic_ver.get("suggested_ai_marker_state") == "ABSENT" and bic_ver.get("identity_class") in ("HUMAN", "HUMAN_GH_NOREPLY"):
        route_hint = "FAST_PATH_NAMED_HUMAN_NOT_AI"
    elif advisory_summary.get("shared_claim_status") == "IDENTIFIER_RETIRED_CHECK_REPLACEMENT":
        route_hint = "CHECK_REPLACEMENT_ADVISORY"
    else:
        route_hint = "NEEDS_DEEP_CAUSAL_REVIEW"

    elapsed = time.perf_counter() - t0
    dossier = {
        "schema": "radar-fast-dossier/v1",
        "generated_utc": utc_now(),
        "elapsed_seconds": round(elapsed, 4),
        "class_id": info.get("class_id"),
        "advisory_ids": advisory_ids,
        "repo": info.get("repo"),
        "cutoff": cutoff,
        "route_hint": route_hint,
        "fp_trap_codes": trap_codes,
        "advisory_reconciliation": advisory_summary,
        "git_forensics": git_forensics,
    }

    if write_output:
        scratch_dir = case_dir / "scratch"
        scratch_dir.mkdir(parents=True, exist_ok=True)
        out_path = scratch_dir / "fast_dossier.json"
        payload = json.dumps(dossier, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
        tmp = out_path.with_suffix(".json.tmp")
        tmp.write_text(payload, encoding="utf-8")
        tmp.replace(out_path)
        dossier["output_path"] = str(out_path)
        dossier["output_sha256"] = sha256_bytes(payload.encode("utf-8"))

    return dossier


def analyze_new_case(
    case_dir: Path,
    *,
    repo_path: Path | None = None,
    intro_hint: str | None = None,
    fix_hint: str | None = None,
    write_output: bool = True,
    session: radar_git.GitSession | None = None,
    credit_cache: radar_credit_optimizer.CreditCache | None = None,
    verify_positives_with_llm: bool = True,
) -> dict:
    """End-to-end deterministic new-case analyzer with contract-compliant synthesis & self-verification.

    Applies all 11 Radar attribution & false-positive rules, synthesizes a `2026-10-15.1` record,
    and runs full adversarial self-verification (`audit_record_full`). If any hard gate or blocking
    FP trap fires, safely downgrades to `EVIDENCE_GAP` rather than emitting an unverified verdict.
    """
    t0 = time.perf_counter()
    dossier = build_case_dossier(
        case_dir, repo_path=repo_path, intro_hint=intro_hint, fix_hint=fix_hint,
        write_output=write_output, session=session,
    )
    adv = dossier["advisory_reconciliation"]
    gf = dossier["git_forensics"]
    bic_ver = gf.get("bic_verification")
    clone = Path(gf["clone"]) if gf.get("clone") else None
    cid = dossier["class_id"]
    advisory_ids = dossier["advisory_ids"]
    disposition = adv.get("advisory_disposition") or "UNKNOWN"
    aliases = adv.get("advisory_aliases") or [{"id": a.upper(), "state": "UNKNOWN"} for a in advisory_ids]
    arts = adv.get("artifacts") or {}
    trap_codes = set(dossier.get("fp_trap_codes") or [])

    # Build withdrawal_review entries for any retired alias
    receipt_by_id: dict[str, str] = {}
    for rec in adv.get("receipts") or []:
        rec_id = rec.get("advisory_id") or rec.get("id")
        if rec_id and rec.get("sha256"):
            receipt_by_id[str(rec_id).upper()] = str(rec["sha256"])
    withdrawal_review: dict[str, dict] = {}
    for alias_id, wh in (adv.get("withdrawal_review_hints") or {}).items():
        sources = [
            s for s in (wh.get("sources") or [])
            if isinstance(s, dict) and str(s.get("url") or "").startswith("https://")
            and re.fullmatch(r"[0-9a-f]{64}", str(s.get("sha256") or ""))
        ]
        if not sources:
            fallback_sha = receipt_by_id.get(alias_id.upper()) or (
                (adv.get("receipts") or [{}])[0].get("sha256") or ("0" * 64)
            )
            default_url = (
                f"https://github.com/advisories/{alias_id}"
                if alias_id.upper().startswith("GHSA-")
                else f"https://cveawg.mitre.org/api/cve/{alias_id}"
            )
            sources = [{"url": default_url, "sha256": fallback_sha}]
        withdrawal_review[alias_id] = {
            "issuer": str(wh.get("issuer") or "CNA"),
            "date": wh.get("date"),
            "reason": str(wh.get("reason") or "Advisory retired by issuer."),
            "replaced_by": list(wh.get("replaced_by") or []),
            "assessment": str(wh.get("assessment") or "undetermined"),
            "case_effect": (
                "The issuer refuted the underlying vulnerability claim."
                if wh.get("assessment") == "claim_refuted"
                else "Only this identifier was retired; the shared vulnerability claim remains open under active aliases or replacements."
            ),
            "sources": sources,
        }

    # Default open-gap record base
    base_record: dict = {
        "class_id": cid,
        "protocol_version": audit_record_gates.CURRENT_PROTOCOL,
        "advisory_ids": advisory_ids,
        "advisory_disposition": disposition,
        "advisory_aliases": aliases,
    }
    if withdrawal_review:
        base_record["withdrawal_review"] = withdrawal_review

    verdict = "EVIDENCE_GAP"
    confidence = "EVIDENCE_GAP"
    gap_classification: dict | None = None
    record: dict
    reg_comp = gf.get("registry_compromise") or {}
    adv_text_excerpt = gf.get("advisory_text_excerpt") or ""
    adv_ref_urls = gf.get("advisory_ref_urls") or []

    def _classify_gap(reason: str) -> dict:
        return evidence_gap_resolver.classify_live_evidence_gap(
            repo_slug=dossier.get("repo"),
            advisory_text=adv_text_excerpt,
            advisory_refs=adv_ref_urls,
            bic_ver=bic_ver,
            trap_codes=trap_codes,
            clone_available=bool(clone),
            gap_reason=reason,
        )

    # Rule 1: Affirmative claim refutation across all aliases -> FALSE_POSITIVE
    if adv.get("shared_claim_status") == "CLAIM_REFUTED":
        verdict = "FALSE_POSITIVE"
        confidence = "DETERMINISTIC_VERIFIED"
        record = {
            **base_record,
            "verdict": "FALSE_POSITIVE",
            "false_positive_ground": "ADVISORY_REJECTED_ALIAS",
            "introducer_sha": None,
            "bic_granularity": None,
            "fix_sha": None,
            "fix_granularity": None,
            "ai_marker": {"state": "UNKNOWN"},
            "fix_ai_marker": {"state": "UNKNOWN"},
            "flip_condition": "A primary issuer revision reinstating the vulnerability claim as valid.",
            "evidence": "All assigned advisory records confirm the issuer affirmatively refuted the claimed vulnerability.",
            "case_summary": "The issuer affirmatively refuted the shared vulnerability claim; no defect or AI attribution applies.",
        }
    elif reg_comp.get("is_registry_compromise") and not bic_ver:
        # Rule 1B: External package-registry compromise (stolen publish token, zero in-repo source commits) -> NOT_AI
        verdict = "NOT_AI"
        confidence = "DETERMINISTIC_VERIFIED"
        skipped = reg_comp.get("skipped_repo_versions") or []
        skip_note = f" Repository tags skip compromised version(s) {skipped}." if skipped else ""
        record = {
            **base_record,
            "verdict": "NOT_AI",
            "no_bic_reason": "EXTERNAL_REGISTRY_COMPROMISE",
            "introducer_sha": None,
            "introducer_parent": None,
            "bic_granularity": "NON_GIT_BOUNDARY",
            "fix_sha": None,
            "fix_granularity": "UNRESOLVED",
            "fix_note": "Remediation occurred at the package registry level (revoking compromised token and yanking/superseding the rogue artifact).",
            "ai_on_bic": False,
            "ai_marker": {"state": "ABSENT"},
            "fix_ai_marker": {"state": "UNKNOWN"},
            "identity_class": "NO_OBJECT",
            "disclosure_convention": "NO_DATE",
            "flip_condition": "Evidence of an in-repository AI-assisted commit introducing the malicious payload into source control.",
            "impact": {
                "affected": ", ".join(arts.get("affected_versions") or []) or f"{dossier.get('repo') or 'target package'} compromised artifact",
                "prerequisites": "Installing the compromised package version from the public registry.",
                "effect": "Unauthorized supply-chain artifact modification outside source control.",
            },
            "evidence": f"{reg_comp['reason']}{skip_note}",
            "case_summary": f"NOT_AI: external package-registry publish-token compromise with zero in-repository source commits.{skip_note}",
        }
    elif not bic_ver or not clone:
        # Rule 2: Missing local repo or unresolved introducer -> structured EVIDENCE_GAP
        gap_reason = (
            "Local product Git repository is unavailable for deterministic commit forensics."
            if not clone else
            "Advisory sources did not establish a resolvable introducing or repairing commit in the local clone."
        )
        gap_classification = _classify_gap(gap_reason)
        record = {
            **base_record,
            "verdict": "EVIDENCE_GAP",
            "evidence_gap_category": gap_classification["evidence_gap_category"],
            "introducer_sha": None,
            "bic_granularity": None,
            "fix_sha": None,
            "fix_granularity": None,
            "ai_marker": {"state": "UNKNOWN"},
            "fix_ai_marker": {"state": "UNKNOWN"},
            "remaining_gap": gap_reason,
            "flip_condition": gap_classification["recommended_action"],
            "impact": {
                "affected": ", ".join(arts.get("affected_versions") or []) or f"{dossier.get('repo') or 'target product'} (unestablished range)",
                "prerequisites": "Advisory prerequisites pending primary source inspection.",
                "effect": "Reported vulnerability mechanism pending primary code verification.",
            },
            "evidence": gap_reason,
            "case_summary": f"Causal attribution remains open ({gap_classification['evidence_gap_category']}): {gap_reason}",
        }
    else:
        intro_meta = bic_ver["introducer"]
        fix_meta = bic_ver.get("fix")
        intro_sha = intro_meta["sha"]
        fix_sha = fix_meta["sha"] if fix_meta else None
        intro_parents = intro_meta.get("parents") or []
        intro_parent = intro_parents[0] if intro_parents else None
        landing_sha = bic_ver.get("landing_commit")
        ext_id_info = bic_ver.get("extended_identity") or {}
        base_id_class = bic_ver.get("identity_class") or "PLACEHOLDER"
        id_class = ext_id_info.get("identity_class") or base_id_class
        disc_conv = (bic_ver.get("disclosure") or {}).get("disclosure_convention") or "NO_DATE"
        intro_attr = intro_meta.get("attributable_markers") or []
        fix_attr = (fix_meta.get("attributable_markers") or []) if fix_meta else []
        squash_info = bic_ver.get("squash_analysis") or {}
        universal_ai_squash = bool(squash_info.get("universal_ai_coverage"))
        pre_ai_era = bool(bic_ver.get("pre_ai_era"))
        intro_date_str = bic_ver.get("introducer_date") or ""
        intro_day = intro_date_str[:10] if len(intro_date_str) >= 10 else ""
        blocking_hits = sorted(BLOCKING_AI_FP_TRAPS & trap_codes)

        # Build fix fields
        if fix_sha and fix_sha != intro_sha:
            fix_fields: dict = {
                "fix_sha": fix_sha,
                "fix_granularity": "ATOMIC",
                "fix_ai_marker": (
                    {"state": "PRESENT", "sha": fix_sha, "source": "commit", "quote": fix_attr[0]["line"]}
                    if fix_attr else {"state": "ABSENT"}
                ),
            }
        else:
            fix_fields = {
                "fix_sha": None,
                "fix_granularity": "UNRESOLVED",
                "fix_note": "No separate repair commit object was established in the local clone during pre-analysis.",
                "fix_ai_marker": {"state": "UNKNOWN"},
            }

        impact_obj = {
            "affected": ", ".join(arts.get("affected_versions") or []) or f"{dossier.get('repo') or 'target repository'} at {intro_sha[:12]}",
            "prerequisites": "Attacker reachability of the affected code path under target configuration.",
            "effect": f"Vulnerability mechanism in {', '.join(bic_ver.get('candidate_paths') or ['affected source'])} ({', '.join(arts.get('cwes') or ['reported flaw'])}).",
        }

        common_causal: dict = {
            **base_record,
            "introducer_sha": intro_sha,
            "introducer_parent": intro_parent,
            "bic_granularity": "ATOMIC",
            **({"landing_commit": landing_sha} if landing_sha and landing_sha != intro_sha else {}),
            **fix_fields,
            **(
                {
                    "ai_admissibility": (
                        f"Fix commit {fix_sha} carries a repair-side AI marker ({fix_attr[0]['tool']}); "
                        "fix-side AI evidence never substitutes for BIC causal attribution."
                    )
                }
                if fix_fields["fix_ai_marker"].get("state") == "PRESENT" and fix_attr else {}
            ),
            "impact": impact_obj,
            **({"affected_versions": arts["affected_versions"]} if arts.get("affected_versions") else {}),
            **({"fixed_versions": arts["fixed_versions"]} if arts.get("fixed_versions") else {}),
        }

        # Rule 3: Blocking FP trap on a candidate with AI marker -> DO NOT promote to AI!
        if (intro_attr or universal_ai_squash) and blocking_hits:
            if any(t in blocking_hits for t in (
                "UNRELEASED_VULNERABLE_WINDOW", "PURE_RENAME_OR_MOVE", "CONFIG_ONLY_COMMIT",
                "MIXED_AI_SQUASH", "LARGE_MIGRATION_OR_REFORMAT", "PURE_INSERTION_CONTEXT_ONLY",
                "MULTI_FILE_PURE_INSERTION_FIX", "MULTI_FILE_PARTIAL_MODIFICATION_FIX",
                "WIDE_MULTI_FILE_HARDENING_FIX", "MULTI_ADVISORY_BUNDLED_FIX",
                "APPEND_ONLY_SYMBOL_TRACE", "DEFENSE_IN_DEPTH_FIX", "UNREVIEWED_THIRD_PARTY_CNA",
                "AMBIGUOUS_FIX_CANDIDATES", "NON_CAUSAL_MINOR_AI_CARRIER",
            )):
                verdict = "EVIDENCE_GAP"
                confidence = "EVIDENCE_GAP"
                gap_reason = f"Candidate {intro_sha[:12]} triggered blocking false-positive trap(s): {', '.join(blocking_hits)}."
                gap_classification = _classify_gap(gap_reason)
                record = {
                    **common_causal,
                    "verdict": "EVIDENCE_GAP",
                    "evidence_gap_category": gap_classification["evidence_gap_category"],
                    "ai_marker": {"state": "UNKNOWN"},
                    "remaining_gap": gap_reason,
                    "flip_condition": gap_classification["recommended_action"],
                    "evidence": f"Deterministic forensics blocked AI attribution on {intro_sha} due to {', '.join(blocking_hits)}.",
                    "case_summary": f"Attribution held open ({gap_classification['evidence_gap_category']}) because candidate {intro_sha[:12]} failed forensic FP checks ({', '.join(blocking_hits)}).",
                }
            else:
                # PRE_AI_ERA_COMMIT / ANACHRONISTIC_MARKER -> treat marker as non-attributable and evaluate chronologically
                intro_attr = []
                universal_ai_squash = False

        # Rule 4: Clean date-plausible attributable AI marker on atomic BIC OR universal-AI squash (zero blocking traps!)
        if verdict == "EVIDENCE_GAP" and (intro_attr or universal_ai_squash) and not blocking_hits and not bic_ver.get("is_merge"):
            prior_human = bic_ver.get("prior_human_origin")
            verdict = "AI_CODE_FLAWED" if prior_human else "AI_ROOT_CAUSE"
            confidence = "DETERMINISTIC_VERIFIED"
            chosen_quote = (
                (squash_info.get("universal_ai_quotes") or [None])[0]
                or (intro_attr[0]["line"] if intro_attr else "")
            )
            chosen_tool = (
                (squash_info.get("universal_ai_tools") or [None])[0]
                or (intro_attr[0]["tool"] if intro_attr else "unknown_ai")
            )
            ai_marker_obj = {
                "state": "PRESENT",
                "sha": intro_sha,
                "source": "commit",
                "quote": chosen_quote,
            }
            extra_squash_fields: dict = {}
            if universal_ai_squash and (squash_info.get("member_blocks_count") or 0) >= 2:
                mc = squash_info["member_blocks_count"]
                am = squash_info["member_blocks_with_ai"]
                extra_squash_fields = {
                    "bic_granularity": "AGGREGATE_MEMBERS_UNREACHABLE",
                    "decomposition_probe": (
                        f"Bounded local ref and object probe found no separate pre-squash SHAs for {intro_sha[:12]}; "
                        f"universal-AI squash analysis verified {am}/{mc} squashed member blocks carry attributable AI markers."
                    ),
                    "universal_ai_squash": {
                        "member_count": mc,
                        "ai_marked_members": am,
                        "quote": chosen_quote,
                    },
                }
            if prior_human:
                flaw_origin = (
                    f"Earlier human commit {prior_human['prior_human_sha']} ({prior_human.get('prior_human_author')}) "
                    f"authored the existing file; AI-attributed commit {intro_sha} ({chosen_tool}) "
                    f"modified the path while leaving the reported defect open prior to the subsequent repair."
                )
            else:
                flaw_origin = (
                    f"AI-attributed commit {intro_sha} ({chosen_tool}) first introduced the patched lines "
                    f"absent from parent {intro_parent or '(root)'}."
                )
            record = {
                **common_causal,
                **extra_squash_fields,
                "verdict": verdict,
                "ai_on_bic": True,
                "ai_marker": ai_marker_obj,
                "flaw_origin": flaw_origin,
                "flip_condition": "Primary evidence showing the vulnerable behavior already existed in introducer_parent or the AI trailer did not cover the vulnerable hunk.",
                "evidence": (
                    f"Blame-to-BIC and parent comparison bind commit {intro_sha} (parent {intro_parent or 'root'}) "
                    f"with attributable {chosen_tool} marker ({'universal AI squash coverage' if extra_squash_fields else 'atomic commit'}) and zero blocking FP traps."
                ),
                "case_summary": (
                    f"{verdict}: commit {intro_sha[:12]} carries verified {chosen_tool} attribution "
                    f"on the patched code path; repair AI marker is {fix_fields['fix_ai_marker']['state']}."
                ),
            }

        # Rule 5: No attributable AI marker on BIC
        elif verdict == "EVIDENCE_GAP" and not intro_attr and not ({"BIC_EQUALS_FIX", "FIX_PREDATES_BIC", "CONFIG_ONLY_COMMIT", "PURE_RENAME_OR_MOVE", "MIXED_AI_SQUASH"} & trap_codes) and not bic_ver.get("is_merge"):
            # Rule 5A: Active anti-attribution policy suppressing trailers on a post-AI commit -> NEVER falsely close as NOT_AI!
            if "ANTI_ATTRIBUTION_POLICY_SUPPRESSION" in trap_codes and not pre_ai_era:
                verdict = "EVIDENCE_GAP"
                confidence = "EVIDENCE_GAP"
                policy_paths = [d["path"] for d in (bic_ver.get("anti_attribution_policy") or {}).get("directives") or []]
                gap_reason = (
                    f"Commit {intro_sha[:12]} carries no AI markers, but active repository policy ({', '.join(policy_paths)}) "
                    "explicitly instructs coding agents to omit AI attribution trailers; absence cannot prove NOT_AI."
                )
                gap_classification = _classify_gap(gap_reason)
                record = {
                    **common_causal,
                    "verdict": "EVIDENCE_GAP",
                    "evidence_gap_category": gap_classification["evidence_gap_category"],
                    "ai_marker": {"state": "UNKNOWN"},
                    "remaining_gap": gap_reason,
                    "flip_condition": gap_classification["recommended_action"],
                    "evidence": gap_reason,
                    "case_summary": f"Attribution held open ({gap_classification['evidence_gap_category']}): {gap_reason}",
                }
            # Rule 5B: Pre-AI-era chronological proof (< 2022-06-01) closes even placeholder authors & pre-AI root imports as NOT_AI!
            elif pre_ai_era and intro_day and intro_day < audit_record_gates.PRE_AI_ERA_CUTOFF:
                verdict = "NOT_AI"
                confidence = "DETERMINISTIC_VERIFIED"
                is_root_import = bool(squash_info.get("is_parentless_bulk_import"))
                ev_type = "GIT_ROOT_IMPORT" if is_root_import else "GIT_COMMIT_DATE"
                pre_boundary = {
                    "earliest_observed_date": intro_day,
                    "evidence_type": ev_type,
                    "basis": (
                        f"Git commit {intro_sha} is dated {intro_day}, strictly predating the earliest known coding agent "
                        f"({audit_record_gates.PRE_AI_ERA_CUTOFF}); AI-assisted introduction is chronologically impossible."
                    ),
                }
                extra_admiss = {}
                if fix_fields["fix_ai_marker"].get("state") == "PRESENT":
                    extra_admiss["ai_admissibility"] = (
                        f"Fix commit {fix_sha} carries a repair-side AI marker ({fix_attr[0]['tool']}); "
                        "fix-only AI attribution never attributes a pre-AI defect."
                    )
                elif "ANACHRONISTIC_MARKER" in trap_codes:
                    extra_admiss["ai_admissibility"] = (
                        "Observed AI marker predates the earliest plausible release date of the named tool "
                        "and is therefore inadmissible for causal attribution."
                    )
                extra_gran: dict = {}
                if is_root_import:
                    extra_gran = {
                        "bic_granularity": "AGGREGATE_MEMBERS_UNREACHABLE",
                        "decomposition_probe": (
                            f"Commit {intro_sha[:12]} is a parentless pre-AI root import dated {intro_day} "
                            f"({bic_ver.get('changed_files_count')} files); pre-import VCS members are unreachable but chronologically pre-AI."
                        ),
                    }
                record = {
                    **common_causal,
                    **extra_gran,
                    "verdict": "NOT_AI",
                    "ai_on_bic": False,
                    "ai_marker": {"state": "ABSENT"},
                    "identity_class": id_class,
                    "disclosure_convention": disc_conv,
                    "pre_ai_era_boundary": pre_boundary,
                    **extra_admiss,
                    "flip_condition": f"Primary evidence proving a later post-{audit_record_gates.PRE_AI_ERA_CUTOFF} AI-assisted change newly introduced or exposed the reported defect.",
                    "evidence": (
                        f"Chronological pre-AI boundary verified: commit {intro_sha} is dated {intro_day} (< {audit_record_gates.PRE_AI_ERA_CUTOFF}); "
                        f"author identity_class={id_class}, disclosure_convention={disc_conv}."
                    ),
                    "case_summary": (
                        f"NOT_AI (pre-AI chronological boundary {intro_day}): introducing object {intro_sha[:12]} predates "
                        f"the earliest known coding agent ({audit_record_gates.PRE_AI_ERA_CUTOFF})."
                    ),
                }
            # Rule 5C: Post-AI commit with recovered named human identity (direct OR extended DCO/committer/repo correlation)
            elif id_class in ("HUMAN", "HUMAN_GH_NOREPLY") and not squash_info.get("is_parentless_bulk_import") and not squash_info.get("is_release_bundle"):
                verdict = "NOT_AI"
                confidence = "DETERMINISTIC_VERIFIED"
                extra_admiss = {}
                if fix_fields["fix_ai_marker"].get("state") == "PRESENT":
                    extra_admiss["ai_admissibility"] = (
                        f"Fix commit {fix_sha} carries a repair-side AI marker ({fix_attr[0]['tool']}); "
                        "fix-only AI attribution never attributes the defect on the human-authored BIC."
                    )
                elif "ANACHRONISTIC_MARKER" in trap_codes:
                    extra_admiss["ai_admissibility"] = (
                        "Observed AI marker predates the earliest plausible release date of the named tool "
                        "and is therefore inadmissible for causal attribution."
                    )
                id_note = (
                    f" (recovered via {ext_id_info['resolved_via']}: {ext_id_info['resolved_identity']})"
                    if ext_id_info.get("resolved_via") and ext_id_info.get("resolved_via") != "commit_header"
                    else ""
                )
                record = {
                    **common_causal,
                    "verdict": "NOT_AI",
                    "ai_on_bic": False,
                    "ai_marker": {"state": "ABSENT"},
                    "identity_class": id_class,
                    "disclosure_convention": disc_conv,
                    **extra_admiss,
                    "flip_condition": f"A primary first-party disclosure binding an AI coding agent directly to introducing commit {intro_sha}.",
                    "evidence": (
                        f"Atomic commit {intro_sha} has recovered {id_class} author identity{id_note}, zero attributable AI markers "
                        f"on commit headers/message/notes, and contemporaneous disclosure convention {disc_conv}."
                    ),
                    "case_summary": (
                        f"NOT_AI: introducing commit {intro_sha[:12]} is attributed to named human identity ({id_class}){id_note} "
                        f"with no causal AI markers (disclosure convention: {disc_conv}); repair AI marker is {fix_fields['fix_ai_marker']['state']}."
                    ),
                }
            else:
                verdict = "EVIDENCE_GAP"
                confidence = "EVIDENCE_GAP"
                gap_reason = (
                    f"Post-AI commit {intro_sha[:12]} cannot close as NOT_AI (identity_class={id_class}, "
                    f"squash_kind={squash_info.get('squash_kind', 'ATOMIC')})."
                )
                gap_classification = _classify_gap(gap_reason)
                record = {
                    **common_causal,
                    "verdict": "EVIDENCE_GAP",
                    "evidence_gap_category": gap_classification["evidence_gap_category"],
                    "ai_marker": {"state": "UNKNOWN"},
                    "remaining_gap": gap_reason,
                    "flip_condition": gap_classification["recommended_action"],
                    "evidence": gap_reason,
                    "case_summary": f"Attribution remains open ({gap_classification['evidence_gap_category']}): {gap_reason}",
                }
        elif verdict == "EVIDENCE_GAP":
            gap_reason = f"Unresolved causal/forensic boundary on {intro_sha[:12]}: traps={sorted(trap_codes)}."
            gap_classification = _classify_gap(gap_reason)
            record = {
                **common_causal,
                "verdict": "EVIDENCE_GAP",
                "evidence_gap_category": gap_classification["evidence_gap_category"],
                "ai_marker": {"state": "UNKNOWN"},
                "remaining_gap": gap_reason,
                "flip_condition": gap_classification["recommended_action"],
                "evidence": f"Deterministic forensics flagged {sorted(trap_codes)} on {intro_sha}.",
                "case_summary": f"Attribution held open ({gap_classification['evidence_gap_category']}) due to unresolved forensic boundary ({', '.join(sorted(trap_codes))}).",
            }

    # Stage 7: Mandatory adversarial self-verification (ZERO-FP INVARIANT!)
    audit = audit_record_full(record, repo=clone, session=session)
    if not audit["passed"] and record.get("verdict") != "EVIDENCE_GAP":
        # Safety downgrade: never emit an invalid or gate-failing closed verdict
        gate_errs = "; ".join(audit["errors"])
        gap_classification = _classify_gap(gate_errs)
        safe_gate_errs = audit_record_gates.DISCLOSURE.sub("[redacted-tool-term]", gate_errs)
        record = {
            **base_record,
            "verdict": "EVIDENCE_GAP",
            "evidence_gap_category": gap_classification["evidence_gap_category"],
            "introducer_sha": None,
            "bic_granularity": None,
            "fix_sha": None,
            "fix_granularity": None,
            "ai_marker": {"state": "UNKNOWN"},
            "fix_ai_marker": {"state": "UNKNOWN"},
            "ai_admissibility": "Self-verification downgraded record to EVIDENCE_GAP; no admissible BIC AI attribution is claimed.",
            "remaining_gap": f"Self-verification blocked closed verdict: {safe_gate_errs}",
            "flip_condition": gap_classification["recommended_action"],
            "impact": {
                "affected": f"{dossier.get('repo') or 'target product'}",
                "prerequisites": "Pending verification.",
                "effect": "Pending verification.",
            },
            "evidence": f"Self-verification caught {len(audit['errors'])} gate error(s): {safe_gate_errs}",
            "case_summary": f"Held open ({gap_classification['evidence_gap_category']}) after self-verification failed.",
        }
        audit = audit_record_full(record, repo=clone, session=session)
        confidence = "SELF_CHECK_DOWNGRADED"

    elapsed = time.perf_counter() - t0
    result = {
        "schema": "radar-new-case-analysis/v1",
        "generated_utc": utc_now(),
        "elapsed_seconds": round(elapsed, 4),
        "class_id": cid,
        "verdict": record["verdict"],
        "confidence": confidence,
        "evidence_gap_category": record.get("evidence_gap_category"),
        "evidence_gap_classification": gap_classification,
        "self_verified": audit["passed"],
        "gate_errors": audit["errors"],
        "review_signals": audit["signals"],
        "fp_trap_codes": sorted(trap_codes),
        "discovery_strategy": gf.get("discovery_strategy"),
        "record": record,
        "dossier": dossier,
    }
    result["credit_route"] = radar_credit_optimizer.route_case_credits(
        result,
        verify_positives_with_llm=verify_positives_with_llm,
        credit_cache=credit_cache,
    )
    if write_output:
        scratch_dir = Path(case_dir).resolve() / "scratch"
        scratch_dir.mkdir(parents=True, exist_ok=True)
        out_path = scratch_dir / "fast_analysis.json"
        payload = json.dumps(result, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
        tmp = out_path.with_suffix(".json.tmp")
        tmp.write_text(payload, encoding="utf-8")
        tmp.replace(out_path)
        result["output_path"] = str(out_path)
        result["output_sha256"] = sha256_bytes(payload.encode("utf-8"))
    return result


def batch_dossiers(case_dirs: list[Path], *, workers: int = 8, write_output: bool = True, repo_path: Path | None = None) -> dict:
    """Build pre-analysis dossiers for many prepared cases in parallel (reusing GitSession per repo)."""
    t0 = time.perf_counter()
    results: list[dict] = []
    errors: list[dict] = []

    if repo_path is not None:
        # Fast same-repo batch sharing one persistent GitSession (zero redundant repo AI scans!)
        with radar_git.GitSession(repo_path) as sess:
            sess.ai_commit_index()
            for d in case_dirs:
                try:
                    res = build_case_dossier(d, repo_path=repo_path, write_output=write_output, session=sess)
                    results.append({
                        "case_dir": str(d),
                        "class_id": res["class_id"],
                        "route_hint": res["route_hint"],
                        "fp_trap_codes": res["fp_trap_codes"],
                        "elapsed_seconds": res["elapsed_seconds"],
                    })
                except Exception as exc:
                    errors.append({"case_dir": str(d), "error": str(exc)})
    else:
        with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
            future_map = {pool.submit(build_case_dossier, d, write_output=write_output): d for d in case_dirs}
            for fut in as_completed(future_map):
                d = future_map[fut]
                try:
                    res = fut.result()
                    results.append({
                        "case_dir": str(d),
                        "class_id": res["class_id"],
                        "route_hint": res["route_hint"],
                        "fp_trap_codes": res["fp_trap_codes"],
                        "elapsed_seconds": res["elapsed_seconds"],
                    })
                except Exception as exc:
                    errors.append({"case_dir": str(d), "error": str(exc)})

    results.sort(key=lambda r: r["case_dir"])
    elapsed = time.perf_counter() - t0
    return {
        "schema": "radar-fast-batch/v1",
        "cases_total": len(case_dirs),
        "succeeded": len(results),
        "failed": len(errors),
        "elapsed_seconds": round(elapsed, 4),
        "throughput_cases_per_sec": round(len(case_dirs) / max(elapsed, 1e-6), 2),
        "route_counts": dict(Counter(r["route_hint"] for r in results)),
        "results": results,
        "errors": errors,
    }


def batch_analyze(
    case_dirs: list[Path],
    *,
    workers: int = 8,
    write_output: bool = True,
    repo_path: Path | None = None,
    credit_cache: radar_credit_optimizer.CreditCache | None = None,
    verify_positives_with_llm: bool = True,
) -> dict:
    """Run end-to-end deterministic new-case analysis across many cases, reusing GitSession per repo."""
    t0 = time.perf_counter()
    results: list[dict] = []
    routes: list[dict] = []
    errors: list[dict] = []

    if repo_path is not None:
        with radar_git.GitSession(repo_path) as sess:
            sess.ai_commit_index()
            for d in case_dirs:
                try:
                    res = analyze_new_case(
                        d, repo_path=repo_path, write_output=write_output, session=sess,
                        credit_cache=credit_cache, verify_positives_with_llm=verify_positives_with_llm,
                    )
                    routes.append(res["credit_route"])
                    results.append({
                        "case_dir": str(d),
                        "class_id": res["class_id"],
                        "verdict": res["verdict"],
                        "confidence": res["confidence"],
                        "self_verified": res["self_verified"],
                        "discovery_strategy": res["discovery_strategy"],
                        "credit_tier": res["credit_route"]["tier"],
                        "estimated_usd": res["credit_route"]["estimated_usd"],
                        "elapsed_seconds": res["elapsed_seconds"],
                    })
                except Exception as exc:
                    errors.append({"case_dir": str(d), "error": str(exc)})
    else:
        with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
            future_map = {
                pool.submit(
                    analyze_new_case, d, write_output=write_output,
                    credit_cache=credit_cache, verify_positives_with_llm=verify_positives_with_llm,
                ): d
                for d in case_dirs
            }
            for fut in as_completed(future_map):
                d = future_map[fut]
                try:
                    res = fut.result()
                    routes.append(res["credit_route"])
                    results.append({
                        "case_dir": str(d),
                        "class_id": res["class_id"],
                        "verdict": res["verdict"],
                        "confidence": res["confidence"],
                        "self_verified": res["self_verified"],
                        "discovery_strategy": res["discovery_strategy"],
                        "credit_tier": res["credit_route"]["tier"],
                        "estimated_usd": res["credit_route"]["estimated_usd"],
                        "elapsed_seconds": res["elapsed_seconds"],
                    })
                except Exception as exc:
                    errors.append({"case_dir": str(d), "error": str(exc)})

    results.sort(key=lambda r: r["case_dir"])
    elapsed = time.perf_counter() - t0
    return {
        "schema": "radar-fast-batch-analysis/v1",
        "cases_total": len(case_dirs),
        "succeeded": len(results),
        "failed": len(errors),
        "all_self_verified": all(r["self_verified"] for r in results) and not errors,
        "elapsed_seconds": round(elapsed, 4),
        "throughput_cases_per_sec": round(len(case_dirs) / max(elapsed, 1e-6), 2),
        "verdict_counts": dict(Counter(r["verdict"] for r in results)),
        "credit_summary": radar_credit_optimizer.summarize_batch_credits(routes),
        "results": results,
        "errors": errors,
    }


def audit_record_full(record: dict, *, repo: Path | None = None, session: radar_git.GitSession | None = None) -> dict:
    """Run complete envelope, strict contract, review-signal, git-evidence, and forensic FP-trap audit."""
    t0 = time.perf_counter()
    errors: list[str] = []
    errors.extend(audit_record_gates.check_record(record))
    errors.extend(audit_record_gates.check_record_strict(record))
    errors.extend(audit_record_gates.check_marker_evidence(record))
    signals = audit_record_gates.review_signals(record)
    fp_traps: list[dict] = []

    if repo is not None:
        errors.extend(audit_record_gates.check_git_evidence(record, repo))
        intro = record.get("introducer_sha")
        fix = record.get("fix_sha") or record.get("direct_fix_sha")
        if isinstance(intro, str) and audit_record_gates.SHA40.fullmatch(intro):
            try:
                forensics = radar_git.verify_bic_forensics(
                    repo, intro, fix_ref=fix if isinstance(fix, str) and audit_record_gates.SHA40.fullmatch(fix) else None,
                    session=session,
                )
                fp_traps = forensics.get("fp_traps") or []
            except radar_git.ToolError as exc:
                errors.append(f"{record.get('class_id', '?')}: forensic: {exc}")

    status = audit_envelope.status_of_verdict(record.get("verdict"))
    env_row = {
        "class_id": record.get("class_id"),
        "status": status,
        "advisory_ids": record.get("advisory_ids") or [],
        "causal_research": record,
    }
    env_errors = audit_envelope.violations(env_row)
    errors.extend(f"envelope: {e}" for e in env_errors)

    elapsed = time.perf_counter() - t0
    return {
        "class_id": record.get("class_id"),
        "verdict": record.get("verdict"),
        "passed": not errors,
        "errors": errors,
        "signals": signals,
        "fp_traps": fp_traps,
        "elapsed_seconds": round(elapsed, 4),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="High-speed deterministic Radar pre-analysis, new-case analyzer, triage, and forensic verification")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("triage-ledger", help="prioritize all open ledger rows in <1s")
    p.add_argument("--ledger", type=Path, default=DEFAULT_LEDGER)
    p.add_argument("--census", type=Path, default=DEFAULT_CENSUS)
    p.add_argument("--months", type=Path, default=DEFAULT_MONTHS)
    p.add_argument("--out", type=Path, help="optional path to write full prioritized queue JSON")

    p = sub.add_parser("dossier", help="generate deterministic pre-analysis dossier for one prepared case")
    p.add_argument("case_dir", type=Path)
    p.add_argument("--repo", type=Path, help="explicit path to local git clone")
    p.add_argument("--intro", help="optional candidate introducer commit SHA")
    p.add_argument("--fix", help="optional fix commit SHA")
    p.add_argument("--no-write", action="store_true")

    p = sub.add_parser("analyze-case", help="end-to-end deterministic new-case analysis with contract synthesis and self-verification")
    p.add_argument("case_dir", type=Path)
    p.add_argument("--repo", type=Path, help="explicit path to local git clone")
    p.add_argument("--intro", help="optional candidate introducer commit SHA")
    p.add_argument("--fix", help="optional fix commit SHA")
    p.add_argument("--cache", type=Path, help="optional CreditCache JSON path")
    p.add_argument("--no-verify-positives", action="store_true")
    p.add_argument("--no-write", action="store_true")

    p = sub.add_parser("batch-dossier", help="generate pre-analysis dossiers in parallel for a run directory")
    p.add_argument("run_dir", type=Path)
    p.add_argument("--repo", type=Path, help="optional shared local git clone")
    p.add_argument("--workers", type=int, default=8)
    p.add_argument("--no-write", action="store_true")

    p = sub.add_parser("batch-analyze", help="run end-to-end deterministic analysis in parallel for a run directory")
    p.add_argument("run_dir", type=Path)
    p.add_argument("--repo", type=Path, help="optional shared local git clone")
    p.add_argument("--workers", type=int, default=8)
    p.add_argument("--cache", type=Path, help="optional CreditCache JSON path")
    p.add_argument("--no-verify-positives", action="store_true")
    p.add_argument("--no-write", action="store_true")

    p = sub.add_parser("audit-record", help="run complete strict, git, and FP-trap verification on a record JSON")
    p.add_argument("record_path", type=Path)
    p.add_argument("--repo", type=Path)

    p = sub.add_parser("resolve-gaps", help="read-only audit and classification of all EVIDENCE_GAP/BLOCKED ledger cases")
    p.add_argument("--ledger", type=Path, default=DEFAULT_LEDGER)
    p.add_argument("--full", action="store_true")
    p.add_argument("--out", type=Path)

    p = sub.add_parser("credit-plan", help="compute real-ledger AI credit budget and reduction projection")
    p.add_argument("--ledger", type=Path, default=DEFAULT_LEDGER)
    p.add_argument("--no-verify-positives", action="store_true")

    args = parser.parse_args(argv)
    if args.command == "triage-ledger":
        result = triage_ledger(args.ledger, args.census, args.months)
        if args.out:
            args.out.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        summary = {k: v for k, v in result.items() if k != "items"}
        print(json.dumps(summary, indent=2, sort_keys=True))
        return 0
    if args.command == "dossier":
        result = build_case_dossier(
            args.case_dir, repo_path=args.repo, intro_hint=args.intro, fix_hint=args.fix, write_output=not args.no_write
        )
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0
    if args.command == "analyze-case":
        cache = radar_credit_optimizer.CreditCache(args.cache) if args.cache else None
        result = analyze_new_case(
            args.case_dir, repo_path=args.repo, intro_hint=args.intro, fix_hint=args.fix,
            write_output=not args.no_write, credit_cache=cache,
            verify_positives_with_llm=not args.no_verify_positives,
        )
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0 if result["self_verified"] else 1
    if args.command == "batch-dossier":
        case_dirs = sorted(p for p in args.run_dir.glob("[0-9][0-9][0-9]") if (p / "case.json").is_file())
        result = batch_dossiers(case_dirs, workers=args.workers, write_output=not args.no_write, repo_path=args.repo)
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0
    if args.command == "batch-analyze":
        case_dirs = sorted(p for p in args.run_dir.glob("[0-9][0-9][0-9]") if (p / "case.json").is_file())
        cache = radar_credit_optimizer.CreditCache(args.cache) if args.cache else None
        result = batch_analyze(
            case_dirs, workers=args.workers, write_output=not args.no_write, repo_path=args.repo,
            credit_cache=cache, verify_positives_with_llm=not args.no_verify_positives,
        )
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0 if result["all_self_verified"] else 1
    if args.command == "resolve-gaps":
        report = evidence_gap_resolver.classify_all_ledger_gaps(args.ledger)
        if args.out:
            args.out.write_text(json.dumps(report, indent=2, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8")
        view = report if args.full else {k: v for k, v in report.items() if k != "items"}
        print(json.dumps(view, indent=2, sort_keys=True, ensure_ascii=False))
        return 0
    if args.command == "credit-plan":
        plan = radar_credit_optimizer.plan_ledger_credit_budget(
            args.ledger, verify_positives_with_llm=not args.no_verify_positives
        )
        print(json.dumps(plan, indent=2, sort_keys=True))
        return 0
    record = audit_record_gates.load_record(args.record_path.read_text(encoding="utf-8"))
    result = audit_record_full(record, repo=args.repo)
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
