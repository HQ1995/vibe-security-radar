#!/usr/bin/env python3
from __future__ import annotations

import argparse
import hashlib
import os
import json
import re
import subprocess
import sys
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

import ledger_store
from site_preflight import (
    AUDIT_IDENTIFIER_RE,
    comparison_hunk_role,
    complete_prose,
    display_hunks,
    is_pseudo_annotation,
    public_explanation,
    public_cjk_paths,
    project_public_case,
    reader_prose,
    strip_markdown,
    usable_hunk_annotation,
)

ROOT = Path(__file__).resolve().parents[1]
LEDGER = ROOT / "artifacts/ledger.jsonl"
OUT = ROOT / "web/src/generated/research-data.json"
OVERRIDES = ROOT / "scripts/tp_publication_overrides.json"
ADVISORY_DATES = ROOT / "scripts/first-party-advisory-dates.json"
GENERATED_EVIDENCE = ROOT / "scripts/generated-code-evidence.json"
UNPATCHED_FIXES = ROOT / "scripts/unpatched-potential-fixes.json"
SECURITY_FIX_CONTEXTS = ROOT / "scripts/security-fix-contexts.json"
RELEASE_FALLBACKS = ROOT / "scripts/release-fallbacks.json"
RELEASE_FALLBACK_REASONS = frozenset({"no_release_channel", "no_fixed_artifact", "same_version"})
CURATION = ROOT / "scripts/publication-curation.json"
AI_COMMIT_CENSUS = ROOT / "scripts/ai-commit-census.json"
ADVISORY_MONTHS = ROOT / "scripts/advisory-months.json"


@dataclass(frozen=True)
class Overlays:
    official: dict[str, dict] = field(default_factory=dict)
    by_class: dict[str, dict] = field(default_factory=dict)
    overrides: dict = field(default_factory=dict)
    dates: dict[str, str] = field(default_factory=dict)
    generated_evidence: dict[str, dict] = field(default_factory=dict)
    unpatched_fixes: dict[str, dict] = field(default_factory=dict)
    summaries: dict[str, str] = field(default_factory=dict)
    mechanisms: dict[str, str] = field(default_factory=dict)

    @classmethod
    def load(cls) -> "Overlays":
        official, by_class = index_existing(load_json(CURATION))
        dates = load_advisory_dates()
        if not dates:
            raise SystemExit(f"missing advisory date table: {ADVISORY_DATES}")
        summaries, mechanisms = _load_summary_maps()
        return cls(
            official=official,
            by_class=by_class,
            overrides=load_json(OVERRIDES),
            dates=dates,
            generated_evidence=load_generated_evidence(),
            unpatched_fixes=load_unpatched_fixes(),
            summaries=summaries,
            mechanisms=mechanisms,
        )

TP_STATUSES = ledger_store.AI_STATUSES

def _read_export_rows() -> list[dict]:
    return [row for _, row in ledger_store.read_jsonl(LEDGER)]


def export_matches_neon() -> bool:
    if not LEDGER.exists():
        return False
    ledger_store.load_env()
    digest = hashlib.sha256(LEDGER.read_bytes()).hexdigest()
    return digest == ledger_store.snapshot_sha256()


def load_ledger_rows(*, from_export: bool = False) -> list[dict]:
    if from_export:
        return _read_export_rows()
    ledger_store.load_env()
    if not os.environ.get("DATABASE_URL") and not os.environ.get(
        "DATABASE_URL_UNPOOLED"
    ):
        raise SystemExit(
            "publish reads Neon ledger_rows; set DATABASE_URL. "
            "jsonl is export-only (pass --from-export for the backup)."
        )
    with ledger_store.connect(direct=bool(os.environ.get("DATABASE_URL_UNPOOLED"))) as conn:
        fetched = conn.execute(
            """
            SELECT raw_json FROM ledger_rows
            WHERE status IN ('AI_ROOT_CAUSE', 'AI_CODE_FLAWED')
            ORDER BY ordinal
            """
        ).fetchall()
    return [json.loads(raw) for (raw,) in fetched]

LEDGER_WINDOW_START = "2025-05-01"
SOURCE_WATERMARK = ROOT / "artifacts/source-watermark.json"
GHSA_RE = re.compile(r"GHSA-[A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4}", re.I)
CVE_RE = re.compile(r"(?<![A-Z0-9])CVE-\d{4}-\d{4,}(?![A-Z0-9])", re.I)
SHA_RE = re.compile(r"^[0-9a-fA-F]{7,40}$")
COMMIT_URL_RE = re.compile(r"/commit/([0-9a-fA-F]{7,40})")
REPO_RE = re.compile(r"github\.com/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)", re.I)
CJK_RE = re.compile(r"[\u3400-\u4dbf\u4e00-\u9fff\uf900-\ufaff\u3000-\u303f]")
FAMILY_PATTERNS = [
    ("claude_flow", re.compile(r"claude[- ]?flow", re.I)),
    ("copilot", re.compile(r"copilot", re.I)),
    ("cursor", re.compile(r"cursor", re.I)),
    ("openai_gpt_codex", re.compile(r"codex|gpt-|openai", re.I)),
    ("claude", re.compile(r"claude|anthropic", re.I)),
]
SCOPE_TO_CLASS = {
    "AI_ROOT_CAUSE": "AI_DIRECT_ROOT",
    "AI_NEW_ATTACK_SURFACE": "AI_NEW_SURFACE_CONTRIBUTOR",
    "AI_INCOMPLETE_FIX": "AI_INCOMPLETE_REMEDIATION",
    "AI_INCOMPLETE_FIX_COMMIT_ONLY": "AI_INCOMPLETE_REMEDIATION",
    "AI_WEAKENED_GUARD": "AI_CAUSAL_CONTRIBUTOR",
    "AI_CODE_FLAWED": "AI_CODE_FLAWED",
}
CAUSE_PATTERNS = [
    (
        "ssrf_network",
        re.compile(
            r"\bssrf\b|server-side request|\boutbound (?:urls?|dials?|requests?|connections?)\b"
            r"|\bprivate (?:ips?|address(?:es)?|networks?)\b|\bloopback\b|\bdns\b"
            r"|\binternal (?:address(?:es)?|networks?|hosts?)\b|\bredirect(?:s|ed|ing)?\b"
            r"|\bcaller-(?:selected|supplied|controlled) (?:\w+ )?urls?\b",
            re.I,
        ),
    ),
    (
        "path_link",
        re.compile(
            r"\btravers(?:al|e|es|ed|ing)\b|\bsymlinks?\b|\bsymbolic links?\b|\blink following\b"
            r"|\bpath (?:confinement|confin\w*|guards?|bypass|escape|checks?)\b|\bparent references?\b"
            r"|\barchive extraction\b|\bzip slip\b|\bfile reads?\b|\bhost paths?\b",
            re.I,
        ),
    ),
    (
        "injection",
        re.compile(
            r"\bxss\b|cross-site scripting|\binjection\b|\binject(?:s|ed|ing)?\b|\bshell\b"
            r"|\bcommand (?:injection|execution|line)\b|\bexec\b|\bexecut(?:e|es|ed|ing|ion)\b"
            r"|\bsqli?\b|\bssti\b|\brce\b|remote code execution|\bdeserializ\w*|\bescap(?:e|es|ed|ing)\b"
            r"|\binnerhtml\b|\bhtml\b|\bmarkup\b|\btemplates?\b|\beval\b|\barbitrary code\b",
            re.I,
        ),
    ),
    (
        "auth_access",
        re.compile(
            r"\bauth(?:n|z|entication|enticated|enticate|orization|orized|orize|orizes)?\b"
            r"|\baccess control\b|\bpermissions?\b|\bprivileges?\b|\bidor\b|\btenants?\b"
            r"|\bownership\b|\bbelong(?:s|ed)? to\b|\bapi keys?\b|\bcsrf\b|\bsigned-in\b"
            r"|\badmin(?:istrator)?s?\b|\bpairing\b|\bsession cookies?\b",
            re.I,
        ),
    ),
    (
        "resource_abuse",
        re.compile(
            r"\bdos\b|denial of service|\bresource exhaustion\b|\bunbounded\b|\bquadratic\b"
            r"|\bexhaust\w*|\bmemory\b|\bcrash\w*|\binfinite loop\b|\bthrottl\w*|\bsize caps?\b",
            re.I,
        ),
    ),
    (
        "validation_fail_open",
        re.compile(
            r"\bvalidat\w*|\bfail[- ]open\b|\bsaniti\w*|\bbypass\w*|\bdenylists?\b"
            r"|\ballowlists?\b|\bschema\b|\bsignatures?\b",
            re.I,
        ),
    ),
]
CWE_CAUSES = {
    "injection": (
        74, 75, 77, 78, 79, 80, 83, 87, 88, 89, 90, 91, 93, 94, 95, 96, 97, 113,
        116, 117, 134, 150, 470, 502, 564, 643, 652, 917, 943, 1236, 1336, 1427,
    ),
    "path_link": (22, 23, 24, 25, 29, 35, 36, 41, 59, 61, 62, 64, 65, 73, 377, 379, 434),
    "ssrf_network": (350, 441, 918, 1385),
    "auth_access": (
        250, 266, 269, 276, 284, 285, 287, 288, 289, 290, 294, 302, 306, 307,
        346, 352, 425, 522, 552, 566, 639, 640, 732, 798, 862, 863, 942, 1220, 1390,
    ),
    "resource_abuse": (400, 401, 405, 407, 409, 674, 770, 772, 776, 789, 834, 835, 1050, 1333),
    "validation_fail_open": (
        20, 179, 180, 182, 183, 184, 185, 186, 345, 347, 354, 636, 1173, 1284, 1286, 1287,
        1288, 1289,
    ),
}
CWE_CAUSE = {cwe: key for key, cwes in CWE_CAUSES.items() for cwe in cwes}
DEFAULT_GATES = {
    "identity": "UNKNOWN",
    "ai_hunk": "UNKNOWN",
    "topology": "UNKNOWN",
    "but_for": "UNKNOWN",
    "fix_reversal": "UNKNOWN",
    "release": "UNKNOWN",
    "uniqueness": "UNKNOWN",
}

CAUSE_CATEGORIES = {
    "auth_access": {
        "definition": (
            "Missing, bypassed, or confused authentication, authorization, "
            "identity, ownership, tenant, or privilege boundaries."
        ),
        "label": "Authentication & access control",
    },
    "injection": {
        "definition": (
            "Untrusted data reaches command, shell, template, script, query, "
            "spreadsheet, HTML, or similar execution contexts without safe "
            "encoding or isolation."
        ),
        "label": "Injection & unsafe execution",
    },
    "other_ambiguous": {
        "definition": (
            "The canonical mechanism fields do not expose enough stable public "
            "detail for a more specific cause category."
        ),
        "label": "Other / insufficient public mechanism detail",
    },
    "path_link": {
        "definition": (
            "Unsafe path construction, filesystem scope checks, archive "
            "extraction, local file access, or symbolic-link handling."
        ),
        "label": "Path & link handling",
    },
    "resource_abuse": {
        "definition": (
            "Unbounded input, computation, memory, storage, retry, rate, or "
            "loop behavior enables denial of service or disproportionate "
            "resource use."
        ),
        "label": "Resource abuse & availability",
    },
    "ssrf_network": {
        "definition": (
            "Unsafe URL parsing, redirects, proxying, credential forwarding, or "
            "destination checks allow unintended network access or "
            "trust-boundary crossing."
        ),
        "label": "SSRF & network boundaries",
    },
    "validation_fail_open": {
        "definition": (
            "A security validator, denylist, signature, or schema check is "
            "incomplete, incorrectly ordered, or allows processing after "
            "validation cannot be established."
        ),
        "label": "Validation & fail-open logic",
    },
}
FAMILIES = {
    "claude": {"label": "Claude"},
    "claude_flow": {"label": "claude-flow"},
    "copilot": {"label": "GitHub Copilot"},
    "cursor": {"label": "Cursor"},
    "openai_gpt_codex": {"label": "ChatGPT/Codex"},
}


def unique(values: list[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for value in values:
        key = value.strip()
        if not key or key.lower() in seen:
            continue
        seen.add(key.lower())
        out.append(key)
    return out


def is_official_id(value: str | None) -> bool:
    text = str(value or "").strip()
    return bool(GHSA_RE.fullmatch(text) or CVE_RE.fullmatch(text))


def drop_original_aliases(case: dict) -> dict:
    original = {
        str(item).upper()
        for item in ((case.get("ir_chain") or {}).get("original_advisory_ids") or [])
        if item
    }
    if not original:
        return case
    this = {str(case.get("case_id") or "").upper()}
    cves = [
        item
        for item in [case.get("case_id"), *(case.get("aliases") or [])]
        if item and CVE_RE.match(str(item))
    ]
    keep_cves = [item for item in cves if str(item).upper() not in original]
    if keep_cves:
        this.update(str(item).upper() for item in keep_cves)
    elif cves:
        this.add(str(cves[0]).upper())
    case["aliases"] = [
        item
        for item in (case.get("aliases") or [])
        if str(item).upper() in this or str(item).upper() not in original
    ]
    return case


def official_ids_of(case: dict) -> list[str]:
    return unique(
        [
            str(value).upper()
            for value in [case.get("case_id"), *(case.get("aliases") or [])]
            if is_official_id(str(value or ""))
        ]
    )


def sha_overlap(left: list[str], right: list[str]) -> bool:
    tokens = [item.lower() for item in left if item] 
    others = [item.lower() for item in right if item]
    for one in tokens:
        for two in others:
            n = min(len(one), len(two), 40)
            if n >= 7 and one[:n] == two[:n]:
                return True
    return False


def sha_from_url(url: object) -> str | None:
    match = COMMIT_URL_RE.search(str(url or ""))
    return match.group(1) if match else None


def repo_matches(cached: dict, repo: str | None) -> bool:
    hit_repo = (cached.get("repository") or "").lower()
    return not (repo and hit_repo and hit_repo != repo.lower())


def detect_family(text: str | None) -> str | None:
    if not text:
        return None
    for family, pattern in FAMILY_PATTERNS:
        if pattern.search(text):
            return family
    return None


def cause_of(text: str | None) -> str:
    for key, pattern in CAUSE_PATTERNS:
        if pattern.search(text or ""):
            return key
    return "other_ambiguous"


def cause_category(cwes: list[str], frozen: str | None, text: str | None) -> str:
    numbers = [
        int(match.group(1))
        for cwe in cwes
        for match in [re.match(r"\s*CWE-(\d+)\b", str(cwe), re.I)]
        if match
    ]
    if not numbers:
        numbers = [
            int(value)
            for group in re.findall(r"\bCWE-(\d+(?:\s*/\s*\d+)*)\b", text or "", re.I)
            for value in re.split(r"\s*/\s*", group)
        ]
    candidates: list[str] = []
    for number in numbers:
        key = CWE_CAUSE.get(number)
        if key and key not in candidates:
            candidates.append(key)
    guess = cause_of(text)
    for choice in (frozen, guess):
        if choice in candidates:
            return choice
    if candidates:
        return candidates[0]
    return frozen or guess


def contribution_class(row: dict, rec: dict | None) -> str:
    scope = row.get("site_scope")
    if scope in SCOPE_TO_CLASS:
        return SCOPE_TO_CLASS[scope]
    if row.get("status") == "AI_CODE_FLAWED":
        return "AI_CODE_FLAWED"
    origin = str((rec or {}).get("flaw_origin") or "")
    if re.search(
        r"\b(?:incomplete|partial)\s+(?:fix|patch|remediation)\b"
        r"|\b(?:fix|patch|remediation)\b.{0,80}\b(?:missed|residual)\b"
        r"|\bbypass remained after\b",
        origin,
        re.I,
    ):
        return "AI_INCOMPLETE_REMEDIATION"
    if re.search(r"surface|reachable|prerequisite", origin, re.I):
        return "AI_NEW_SURFACE_CONTRIBUTOR"
    return "AI_DIRECT_ROOT"


def publishable(row: dict, drop_class_ids: set[str]) -> bool:
    return (
        row.get("status") in TP_STATUSES
        and (row.get("site_publication") or {}).get("publish") is not False
        and not row.get("duplicate_of_class_id")
        and str(row.get("class_id") or "").lower() not in drop_class_ids
    )


def published_cases(rows: list[dict], overlays: "Overlays") -> tuple[list[dict], set[str]]:
    drop_class_ids = {
        str(item).lower()
        for item in (overlays.overrides.get("drop_class_ids") or [])
    }
    canonical_evidence_classes: set[str] = set()
    cases: list[dict] = []
    for row in rows:
        if not publishable(row, drop_class_ids):
            continue
        if "code_evidence" in row:
            canonical_evidence_classes.add(str(row.get("class_id") or "").lower())
        case = build_case(row, overlays)
        unknown = set(official_ids_of(case)) - {key.upper() for key in row["advisory_ids"]}
        if unknown:
            raise ValueError(f"{row['class_id']}: public identifiers absent from the ledger row: {sorted(unknown)}")
        case["aliases"] = [
            item
            for item in case["aliases"]
            if item.upper() != case["case_id"].upper()
        ]
        cases.append(case)
    merged = merge_duplicate_identities(cases)
    if len(merged) != len(cases):
        missing = {item["class_id"] for item in cases} - {item["class_id"] for item in merged}
        raise ValueError(f"public identifiers overlap across canonical ledger rows; reconcile {sorted(missing)}")
    return merged, canonical_evidence_classes


def research_records(row: dict) -> list[dict]:
    if "causal_research" not in row:
        return []
    record = row["causal_research"]
    if not isinstance(record, dict) or not record:
        raise ValueError(f"{row.get('class_id')}: causal_research must be a nonempty object")
    if record.get("verdict") != row.get("status"):
        raise ValueError(f"{row.get('class_id')}: causal_research verdict must match status")
    return [record]


def ids_from_text(text: str) -> tuple[list[str], list[str]]:
    return unique(GHSA_RE.findall(text or "")), unique(CVE_RE.findall(text or ""))


def collect_ids(row: dict, rec: dict | None) -> tuple[list[str], list[str], list[str]]:
    ghsas: list[str] = []
    cves: list[str] = []
    weak: list[str] = []
    identity = row.get("advisory_identity") or {}
    for value in identity.get("member_ids") or []:
        g, c = ids_from_text(str(value))
        ghsas.extend(g)
        cves.extend(c)
    subject = identity.get("analysis_subject")
    if subject:
        g, c = ids_from_text(str(subject))
        ghsas.extend(g)
        cves.extend(c)
    if rec:
        for value in [rec.get("case_id"), *(rec.get("advisory_ids") or [])]:
            g, c = ids_from_text(str(value or ""))
            ghsas.extend(g)
            cves.extend(c)
        for key in ("bug_semantics", "evidence", "reasoning", "flaw_origin"):
            _, c = ids_from_text(str(rec.get(key) or ""))
            weak.extend(c)
    ghsas, cves, weak = unique(ghsas), unique(cves), unique(weak)
    if len(ghsas) > 1:
        preferred = None
        if rec:
            primary, _ = ids_from_text(str(rec.get("case_id") or ""))
            if primary:
                preferred = primary[0]
        ghsas = [preferred or ghsas[0]]
    return ghsas, cves, weak


def collect_shas(rec: dict | None, *keys: str) -> list[str]:
    if not rec:
        return []
    found: list[str] = []
    for key in keys:
        value = rec.get(key)
        if isinstance(value, str) and SHA_RE.match(value):
            found.append(value)
        elif isinstance(value, list):
            for item in value:
                if isinstance(item, str) and SHA_RE.match(item):
                    found.append(item)
                elif isinstance(item, dict):
                    sha = item.get("sha") or item.get("introducer_sha")
                    if isinstance(sha, str) and SHA_RE.match(sha):
                        found.append(sha)
    return unique(found)


def repo_of(row: dict, rec: dict | None) -> str | None:
    for value in (row.get("repo"), (rec or {}).get("repo")):
        if isinstance(value, str) and "/" in value and " " not in value:
            cleaned = value.strip().removeprefix("https://github.com/").strip("/")
            if cleaned.count("/") == 1:
                return cleaned
    blob = json.dumps({"row": row.get("repo"), "rec": rec}, ensure_ascii=False)
    match = REPO_RE.search(blob)
    return match.group(1) if match else None


def first_text(*values: object) -> str | None:
    for value in values:
        if isinstance(value, str) and value.strip():
            return value.strip()
    return None


def ai_marker_text(value: object) -> str | None:
    if isinstance(value, str):
        return value
    if not isinstance(value, dict):
        return None
    if str(value.get("state") or "").upper() not in {"PRESENT", "AI"}:
        return None
    quote = value.get("quote")
    evidence = value.get("evidence")
    if isinstance(evidence, list):
        return first_text(quote, *evidence)
    return first_text(quote, evidence)


def public_text(*values: object) -> str | None:
    for value in values:
        if not isinstance(value, str):
            continue
        text = value.strip()
        if text and not CJK_RE.search(text):
            return text
    return None


def public_prose(*values: object) -> str | None:
    for value in values:
        text = public_text(value)
        if text and reader_prose(strip_markdown(text)):
            return text
    return None


def ledger_value(row: dict, key: str, fallback, clean=None):
    if key not in row:
        return fallback
    return clean(row[key]) if clean else row[key]


def infer_hunk_file(hunk: dict) -> str | None:
    file = str(hunk.get("file") or "").strip()
    if file:
        return file
    code = str(hunk.get("code") or "")
    for pattern in (
        re.compile(r"^diff --git a/.+? b/(.+)$", re.M),
        re.compile(r"^\+\+\+ b/(.+)$", re.M),
        re.compile(r"^--- a/(.+)$", re.M),
    ):
        match = pattern.search(code)
        if match:
            return match.group(1).strip()
    return None


def trim_mid_sentence(text: str) -> str:
    stripped = text.rstrip()
    if len(stripped) < 120 or stripped[-1:] in ".!?\"')":
        return text
    boundary = stripped.rfind(". ")
    if boundary < int(len(stripped) * 0.6):
        return text
    return stripped[: boundary + 1]


_RAW_HUNK_KEYS = ("candidate_hunks", "fix_hunks", "comparison_hunks")


def _scrub_hunk(hunk: dict, context: tuple[str, ...]) -> dict:
    item = dict(hunk)
    annotation = str(item.get("annotation") or "")
    if CJK_RE.search(annotation):
        annotation = ""
    annotation = trim_mid_sentence(annotation)
    usable = usable_hunk_annotation(annotation)
    item["annotation"] = (
        "" if not usable or is_pseudo_annotation(usable, context) else usable
    )
    item["file"] = infer_hunk_file(item)
    return item


def _keep_display_hunks(evidence: dict, keep) -> None:
    evidence["display_hunks"] = [
        hunk for hunk in display_hunks(evidence) if keep(hunk)
    ]
    for key in _RAW_HUNK_KEYS:
        evidence.pop(key, None)


def scrub_evidence(
    evidence: dict | None,
    case_context: tuple[object, ...] = (),
) -> dict | None:
    if not isinstance(evidence, dict):
        return None
    cleaned = dict(evidence)
    cleaned.pop("code_evidence_source", None)
    cleaned["summary"] = public_prose(evidence.get("summary"))
    marker = evidence.get("ai_marker")
    cleaned["ai_marker"] = public_text(marker) if CJK_RE.search(str(marker or "")) else marker
    steps = []
    for step in evidence.get("steps") or []:
        title = public_text(step.get("title")) or (
            "Change" if CJK_RE.search(str(step.get("title") or "")) else step.get("title")
        )
        steps.append(
            {
                **step,
                "title": title,
                "detail": public_text(step.get("detail")) or "",
            }
        )
    cleaned["steps"] = steps
    annotation_context = tuple(
        str(value).strip()
        for value in (
            cleaned.get("summary"),
            cleaned.get("mechanism"),
            *case_context,
        )
        if str(value or "").strip()
    )
    if any(evidence.get(key) for key in _RAW_HUNK_KEYS):
        for key in _RAW_HUNK_KEYS:
            cleaned[key] = [
                _scrub_hunk(hunk, annotation_context)
                for hunk in evidence.get(key) or []
            ]
        for key in ("candidate_hunks", "fix_hunks"):
            for hunk in cleaned[key]:
                hunk["role"] = key.removesuffix("_hunks")
        for hunk in cleaned["comparison_hunks"]:
            hunk["role"] = comparison_hunk_role(cleaned, hunk)
        cleaned["display_hunks"] = display_hunks(cleaned)
    else:
        cleaned["display_hunks"] = [
            _scrub_hunk(hunk, annotation_context)
            for hunk in evidence.get("display_hunks") or []
        ]
    for key in _RAW_HUNK_KEYS:
        cleaned.pop(key, None)
    return cleaned


def finalize_evidence(evidence: dict) -> None:
    if evidence.get("display_hunks"):
        evidence.pop("unavailable_reason", None)


def apply_security_fix_context(evidence: dict, context: object) -> None:
    if not isinstance(context, dict):
        return
    raw_fix_files = context.get("fix_files")
    fix_files = unique(
        [str(path).strip() for path in raw_fix_files if str(path).strip()]
        if isinstance(raw_fix_files, list)
        else []
    )
    evidence["steps"] = [
        step
        for step in evidence.get("steps") or []
        if str(step.get("title") or "").strip().lower()
        not in {"fix", "security fix"}
    ] + [
        {
            "title": "Security fix",
            "detail": str(context.get("detail") or "").strip(),
        }
    ]
    evidence["fix_url"] = str(context.get("fix_url") or "").strip()
    evidence["fix_files"] = fix_files
    allowed = set(fix_files)
    _keep_display_hunks(
        evidence,
        lambda hunk: hunk.get("role") != "fix"
        or str(hunk.get("file") or "").strip() in allowed,
    )


def normalize_fix_authorship(value: object, fixes: list[str]) -> dict | None:
    if not isinstance(value, dict) or not fixes:
        return None
    records = [
        record
        for record in value.get("fixes") or []
        if isinstance(record, dict)
        and record.get("sha")
        and any(sha_overlap([str(record["sha"])], [sha]) for sha in fixes)
        and str((record.get("author") or {}).get("name") or "").strip()
    ]
    if len(records) != len(fixes):
        return None
    return {
        "classification": value.get("classification") or "no_ai_marker",
        "families": [
            family for family in value.get("families") or [] if str(family).strip()
        ],
        "fixes": records,
    }


_FIX_AI_FAMILY_MAP = (
    ("claude_flow", ("claude-flow", "claude flow")),
    ("copilot", ("copilot",)),
    ("cursor", ("cursor",)),
    ("google_jules", ("google_jules", "jules")),
    ("openai_gpt_codex", ("codex", "gpt", "openai")),
    ("claude", ("claude", "anthropic")),
)


def _fix_ai_families(marker_text: str) -> list[str]:
    tokens = [token.strip().lower() for token in str(marker_text or "").split(",")]
    families: list[str] = []
    for family, aliases in _FIX_AI_FAMILY_MAP:
        if any(token in aliases for token in tokens) and family not in families:
            families.append(family)
    return families


def derive_fix_authorship(rec: dict | None, fixes: list[str]) -> dict | None:
    if not isinstance(rec, dict) or not fixes:
        return None
    marker = rec.get("fix_ai_marker")
    if not isinstance(marker, dict):
        return None
    per_sha = marker.get("per_sha")
    if not isinstance(per_sha, dict):
        return None
    seen: list[dict] = []
    for sha in fixes:
        match = next(
            (
                per
                for key, per in per_sha.items()
                if isinstance(per, dict) and sha_overlap([str(key)], [sha])
            ),
            None,
        )
        if match is None:
            return None
        state = str(match.get("state") or "").upper()
        if state not in ("PRESENT", "ABSENT"):
            return None
        evidence = [str(item) for item in match.get("evidence") or []]
        blob = " ".join(evidence)
        author = re.search(r"author\s+(.*?)\s*<([^>]*)>", blob)
        name = (author.group(1) if author else "").strip()
        email = (author.group(2) if author else "").strip()
        if not name:
            return None
        marker_line = next(
            (line for line in evidence if re.search(r"AI marker\(s\)", line)),
            "",
        )
        families = _fix_ai_families(marker_line.split(":", 1)[-1])
        entry: dict = {
            "sha": sha,
            "classification": "ai_assisted" if state == "PRESENT" else "no_ai_marker",
            "author": {"name": name, "email": email},
        }
        if state == "PRESENT":
            entry["families"] = families
        seen.append(entry)
    classes = {entry["classification"] for entry in seen}
    classification = (
        "ai_assisted"
        if classes == {"ai_assisted"}
        else "no_ai_marker"
        if classes == {"no_ai_marker"}
        else "mixed"
    )
    families_out: list[str] = []
    for entry in seen:
        for family in entry.pop("families", []):
            if family not in families_out:
                families_out.append(family)
    return {"classification": classification, "families": families_out, "fixes": seen}


def advisory_url_of(case: dict) -> str | None:
    override_url = str(case.get("advisory_url") or "").strip()
    if override_url:
        return override_url
    evidence_url = str(((case.get("code_evidence") or {}).get("advisory_url")) or "").strip()
    if evidence_url:
        return evidence_url
    ids = official_ids_of(case)
    ghsa = next((item for item in ids if GHSA_RE.match(item)), None)
    if ghsa:
        return f"https://github.com/advisories/{ghsa}"
    cve = next((item for item in ids if CVE_RE.match(item)), None)
    return f"https://www.cve.org/CVERecord?id={cve}" if cve else None


def publication_issues(case: dict) -> list[str]:
    evidence = case.get("code_evidence") or {}
    issues: list[str] = []
    unpatched = _is_unpatched(case)
    checks = (
        ("missing_candidate", case.get("candidate_set")),
        (
            "missing_ai_attribution",
            (case.get("ai_provenance") or {}).get("coverage") != "unresolved",
        ),
        ("missing_fix", (case.get("minimum_fix_set") or unpatched)),
        ("missing_vulnerable_release", case.get("vulnerable_release")),
        ("missing_fixed_release", (case.get("fixed_release") or unpatched)),
        ("missing_fix_authorship", (case.get("fix_authorship") or unpatched)),
    )
    issues.extend(name for name, value in checks if not value)
    fallback = release_fallback(case)
    if fallback and (case.get("gates") or {}).get("release") != "PASS":
        issues.append(f"release_fallback:{fallback.get('reason')}")
    for role in ("candidate", "fix"):
        if role == "fix" and unpatched:
            continue
        hunks = [
            hunk for hunk in display_hunks(evidence) if hunk.get("role") == role
        ]
        if not hunks:
            issues.append(f"missing_{role}")
        elif any(not str(hunk.get("file") or "").strip() for hunk in hunks):
            issues.append(f"missing_{role}_file")
    return issues


def first_unpatched(
    case_id: str,
    aliases: list[str],
    class_id: str,
    unpatched_fixes: dict[str, dict],
) -> dict | None:
    for key in (case_id, *aliases, class_id):
        if key:
            record = unpatched_fixes.get(str(key).upper())
            if isinstance(record, dict):
                return record
    return None


def _is_unpatched(case: dict) -> bool:
    record = case.get("unpatched")
    return isinstance(record, dict) and record.get("confirmed") is True


def strip_unpatched_fix_claims(case: dict) -> None:
    record = case.get("unpatched")
    if not isinstance(record, dict) or record.get("confirmed") is not True:
        return
    case["minimum_fix_set"] = []
    case["fixed_release"] = None
    case["fix_authorship"] = None
    evidence = case.get("code_evidence")
    if not isinstance(evidence, dict):
        return
    _keep_display_hunks(evidence, lambda hunk: hunk.get("role") != "fix")
    evidence["steps"] = [
        step
        for step in evidence.get("steps") or []
        if not re.search(r"\bfix\b", str(step.get("title") or ""), re.I)
    ]
    for key in (
        "fix_files",
        "fix_marker",
        "fix_patch_files",
        "fix_patch_sha256",
        "fix_url",
    ):
        evidence.pop(key, None)


def release_fallback(case: dict) -> dict | None:
    fallbacks = _release_fallbacks()
    for key in (case.get("case_id"), *(case.get("aliases") or [])):
        hit = fallbacks.get(str(key or "").upper())
        if isinstance(hit, dict) and str(hit.get("reason") or "").strip():
            return hit
    return None


def _release_fallbacks() -> dict[str, dict]:
    if not RELEASE_FALLBACKS.exists():
        return {}
    try:
        payload = json.loads(RELEASE_FALLBACKS.read_text())
    except ValueError:
        return {}
    if not isinstance(payload, dict):
        return {}
    fallbacks = {str(k).upper(): v for k, v in payload.items() if isinstance(v, dict)}
    unknown = sorted(k for k, v in fallbacks.items() if v.get("reason") not in RELEASE_FALLBACK_REASONS)
    if unknown:
        raise ValueError(f"release fallbacks with an unknown reason: {unknown}")
    return fallbacks


def publication_status(case: dict) -> str:
    gate_values = set((case.get("gates") or {}).values())
    if not gate_values or "UNKNOWN" in gate_values or not case.get("candidate_set"):
        return "provisional"
    unresolved = {
        name
        for name, value in (case.get("gates") or {}).items()
        if value != "PASS" and not (name == "release" and release_fallback(case))
    }
    if not unresolved and not case.get("publication_issues"):
        return "confirmed"
    return "qualified"


def index_existing(existing: dict) -> tuple[dict[str, dict], dict[str, dict]]:
    official: dict[str, dict] = {}
    by_class: dict[str, dict] = {}
    for case in existing.get("cases") or []:
        class_id = str(case.get("class_id") or "").upper()
        if class_id:
            by_class.setdefault(class_id, case)
        for key in [case.get("case_id"), *(case.get("aliases") or [])]:
            if is_official_id(str(key or "")):
                official.setdefault(str(key).upper(), case)
    return official, by_class


def find_cached(
    ghsas: list[str],
    cves: list[str],
    weak: list[str],
    class_id: str,
    repo: str | None,
    official: dict[str, dict],
    by_class: dict[str, dict],
    dropped_ids: set[str] | None = None,
) -> tuple[dict | None, bool]:
    for key in unique([*ghsas, *cves]):
        hit = official.get(key.upper())
        if hit and repo_matches(hit, repo):
            return hit, True
    for key in unique(weak):
        hit = official.get(key.upper())
        if hit and repo_matches(hit, repo):
            hit_class = str(hit.get("class_id") or "").strip().lower()
            if hit_class and class_id and hit_class != str(class_id).strip().lower():
                continue
            return hit, True
    hit = by_class.get(class_id.upper())
    if hit and dropped_ids and set(official_ids_of(hit)) & dropped_ids:
        hit = None
    if hit and repo_matches(hit, repo):
        return hit, False
    return None, False


def public_shas(
    rec: dict | None,
    cached: dict | None,
    evidence: dict | None = None,
    row: dict | None = None,
) -> tuple[list[str], list[str]]:
    chain = ir_chain_of(row, (cached or {}).get("ir_chain")) or {}
    if (cached or {}).get("ir_chain") and (
        not chain or (row is not None and "ir_chain" in row)
    ):
        cached = None
        if row is None or "code_evidence" not in row:
            evidence = None
    if row is not None and "candidate_set" in row:
        candidates = list(row.get("candidate_set") or [])
    else:
        candidates = collect_shas(rec, "introducer_sha", "introducer", "introducer_shas")
    if not candidates and cached and not (row is not None and "candidate_set" in row):
        candidates = list(cached.get("candidate_set") or [])
    if row is not None and "minimum_fix_set" in row:
        fixes = list(row.get("minimum_fix_set") or [])
    else:
        fixes = collect_shas(rec, "direct_fix_sha", "fix_sha")
    if not fixes and cached and not (row is not None and "minimum_fix_set" in row):
        fixes = list(cached.get("minimum_fix_set") or [])
    if row is not None and "code_evidence" in row:
        evidence = row.get("code_evidence")
    elif evidence is None:
        evidence = (cached or {}).get("code_evidence")
    evidence = evidence or {}
    attempted = ((chain.get("attempted_remediation") or {}).get("candidate_shas") or [])
    final = ((chain.get("final_closure") or {}).get("minimum_fix_shas") or [])
    url_candidate = sha_from_url(evidence.get("candidate_url"))
    url_fix = sha_from_url(evidence.get("fix_url"))
    attempted_shas = [str(item) for item in attempted if SHA_RE.match(str(item))]
    final_shas = [str(item) for item in final if SHA_RE.match(str(item))]
    row_candidates = row is not None and "candidate_set" in row
    row_fixes = row is not None and "minimum_fix_set" in row
    if attempted_shas and not row_candidates:
        candidates = attempted_shas
    elif url_candidate and not row_candidates and not sha_overlap([url_candidate], candidates):
        candidates = [url_candidate]
    if final_shas and not row_fixes:
        fixes = final_shas
    elif url_fix and not row_fixes and not sha_overlap([url_fix], fixes):
        fixes = [url_fix]
    return unique(candidates), unique(fixes)


def case_quality(case: dict) -> tuple:
    gates = case.get("gates") or {}
    all_pass = bool(gates) and all(value == "PASS" for value in gates.values())
    public_id = str(case.get("case_id") or "")
    return (
        0 if case.get("ir_chain") else 1,
        0 if case.get("code_evidence") else 1,
        0 if all_pass else 1,
        0 if is_official_id(public_id) else 1,
        public_id.upper(),
    )


def merge_duplicate_identities(
    cases: list[dict], *, canonical_class_ids: set[str] | None = None
) -> list[dict]:
    parent = list(range(len(cases)))

    def find(index: int) -> int:
        while parent[index] != index:
            parent[index] = parent[parent[index]]
            index = parent[index]
        return index

    def union(left: int, right: int) -> None:
        root_left, root_right = find(left), find(right)
        if root_left != root_right:
            parent[root_right] = root_left

    buckets: dict[str, list[int]] = {}
    for index, case in enumerate(cases):
        for official_id in official_ids_of(case):
            buckets.setdefault(official_id, []).append(index)
    for indexes in buckets.values():
        for extra in indexes[1:]:
            union(indexes[0], extra)

    clusters: dict[int, list[dict]] = {}
    for index, case in enumerate(cases):
        clusters.setdefault(find(index), []).append(case)

    merged: list[dict] = []
    for group in clusters.values():
        if len(group) == 1:
            merged.append(group[0])
            continue
        canonical = [
            item for item in group
            if item.get("class_id") in (canonical_class_ids or set())
        ]
        sources = canonical or group
        winner = dict(min(sources, key=case_quality))
        chain = winner.get("ir_chain") if canonical else next(
            (item.get("ir_chain") for item in group if item.get("ir_chain")), None
        )
        evidence = winner.get("code_evidence") if canonical else next(
            (item.get("code_evidence") for item in group if item.get("code_evidence")),
            None,
        )
        if chain:
            winner["ir_chain"] = chain
            winner["contribution_class"] = "AI_INCOMPLETE_REMEDIATION"
        if evidence and not winner.get("code_evidence"):
            winner["code_evidence"] = evidence
        winner["candidate_set"], winner["minimum_fix_set"] = public_shas(None, winner, row=winner)
        provenance = dict(winner.get("ai_provenance") or {})
        provenance["candidate_count"] = len(winner["candidate_set"])
        provenance["named_candidate_count"] = len(winner["candidate_set"])
        winner["ai_provenance"] = provenance
        ids = unique([item for case in group for item in official_ids_of(case)])
        ghsas = [item for item in ids if GHSA_RE.match(item)]
        cves = [item for item in ids if CVE_RE.match(item)]
        if ghsas:
            winner["case_id"] = ghsas[0]
        elif cves:
            winner["case_id"] = cves[0]
        winner["aliases"] = [
            item
            for item in unique(
                [*cves, *ghsas, str(winner.get("class_id") or "")]
            )
            if item.upper() != winner["case_id"].upper()
        ]
        merged.append(drop_original_aliases(winner))
    return merged


def entity_alias_map() -> dict[str, str]:
    path = ROOT / "scripts/ghsa-cve-map.json"
    try:
        payload = json.loads(path.read_text())
    except (FileNotFoundError, ValueError):
        return {}
    out: dict[str, str] = {}
    for key, value in (payload.get("ghsa_to_cve") or {}).items():
        out[str(key).upper()] = str(value).upper()
    for key, value in (payload.get("cve_to_ghsa") or {}).items():
        out[str(key).upper()] = str(value).upper()
    return out


_ENTITY_ALIASES: dict[str, str] | None = None


def expand_entity_ids(official_ids: list[str]) -> list[str]:
    global _ENTITY_ALIASES
    if _ENTITY_ALIASES is None:
        _ENTITY_ALIASES = entity_alias_map()
    out = list(official_ids)
    for oid in official_ids:
        twin = (_ENTITY_ALIASES or {}).get(str(oid).upper())
        if twin:
            out.append(twin)
    return out


def publication_errors(
    cases: list[dict],
    dates: dict[str, str] | None = None,
    overrides: dict | None = None,
) -> list[str]:
    errors: list[str] = []
    seen: dict[str, str] = {}
    date_values = set((dates or {}).values())
    for case in cases:
        case_id = case["case_id"]
        if case.get("ir_chain") and case.get("contribution_class") != "AI_INCOMPLETE_REMEDIATION":
            errors.append(f"{case_id}: ir_chain present but class is {case.get('contribution_class')}")
        if case.get("contribution_class") == "AI_INCOMPLETE_REMEDIATION" and not case.get("ir_chain"):
            errors.append(f"{case_id}: incomplete remediation without ir_chain")
        chain = case.get("ir_chain") or {}
        if chain and not chain.get("original_sha") and not str(
            chain.get("unresolved_reason") or ""
        ).strip():
            errors.append(f"{case_id}: ir_chain without original_sha needs unresolved_reason")
        attempted = ((chain.get("attempted_remediation") or {}).get("candidate_shas") or [])
        if attempted and case.get("candidate_set") and not sha_overlap(attempted, list(case["candidate_set"])):
            errors.append(f"{case_id}: listing SHA does not match incomplete-fix SHA")
        url_candidate = sha_from_url(((case.get("code_evidence") or {}).get("candidate_url")))
        if (
            not attempted
            and url_candidate
            and case.get("candidate_set")
            and not sha_overlap([url_candidate], list(case["candidate_set"]))
        ):
            errors.append(f"{case_id}: listing SHA does not match evidence commit")
        ghsas = [item for item in official_ids_of(case) if GHSA_RE.match(item)]
        if len(ghsas) > 1:
            verified = {
                str(item).upper()
                for item in (
                    (((overrides or {}).get("cases") or {}).get(case.get("class_id")) or {}).get("aliases_extra")
                    or []
                )
            }
            unexpected = [
                item
                for item in ghsas
                if item.upper() != case_id.upper() and item.upper() not in verified
            ]
            if unexpected:
                errors.append(f"{case_id}: multiple GHSAs {ghsas}")
        for official_id in unique(expand_entity_ids(official_ids_of(case))):
            owner = seen.get(official_id)
            if owner and owner != case_id:
                errors.append(f"{official_id}: claimed by both {owner} and {case_id}")
            seen[official_id] = case_id
        if not case.get("published_at"):
            errors.append(f"{case_id}: missing published_at")
        elif dates:
            expected_date = first_party_date(
                case_id,
                list(case.get("aliases") or []),
                list(case.get("candidate_set") or []),
                dates=dates,
            )
            if expected_date != case.get("published_at"):
                errors.append(
                    f"{case_id}: published_at {case.get('published_at')} not traceable "
                    f"to the advisory date table (scripts/first-party-advisory-dates.json); "
                    f"resolve the real advisory date (web search if the APIs miss it), "
                    f"never substitute the introducer commit date"
                )
    return errors


def normalize_ir_chain(raw: dict | None) -> dict | None:
    if not isinstance(raw, dict) or not raw:
        return None
    bic = raw.get("original_introducing_commit") or {}
    original_sha = raw.get("original_sha")
    if not original_sha and isinstance(bic, dict):
        original_sha = bic.get("sha")
    original_name = raw.get("original_author_name")
    if not original_name and isinstance(bic, dict):
        original_name = bic.get("author_name")
    return {
        "original_advisory_ids": list(raw.get("original_advisory_ids") or []),
        "original_mechanism": raw.get("original_mechanism"),
        "original_sink": raw.get("original_sink"),
        "original_author_kind": raw.get("original_author_kind"),
        "original_author_name": original_name,
        "original_sha": original_sha,
        "unresolved_reason": raw.get("unresolved_reason")
        or raw.get("original_introducing_commit_reason"),
        "attempted_remediation": raw.get("attempted_remediation"),
        "residual_bypass": raw.get("residual_bypass"),
        "final_closure": raw.get("final_closure"),
    }


def ir_chain_of(row: dict | None, fallback: dict | None) -> dict | None:
    if row is not None:
        if "ir_chain" in row:
            return normalize_ir_chain(row["ir_chain"])
        if "site_scope" in row and SCOPE_TO_CLASS.get(row["site_scope"]) != "AI_INCOMPLETE_REMEDIATION":
            return None
    return normalize_ir_chain(fallback)


def load_advisory_dates() -> dict[str, str]:
    dates: dict[str, str] = {}
    payload = load_json(ADVISORY_DATES)
    if not isinstance(payload, dict):
        return dates
    for key, value in payload.items():
        text = str(value or "")[:10]
        if key and len(text) >= 10 and text[4] == "-":
            dates[str(key).upper()] = text
    return dates


def ai_summary_overlay(
    case: dict, overlays: Overlays, *, canonical: bool = False
) -> bool:
    evidence = case.get("code_evidence")
    if canonical and isinstance(evidence, dict):
        canonical = public_text(evidence.get("summary"))
        if (
            canonical
            and reader_prose(canonical)
            and complete_prose(canonical)
            and not AUDIT_IDENTIFIER_RE.search(canonical)
            and "PR #" not in canonical
        ):
            return True
    keys = [case.get("case_id"), *(case.get("aliases") or []), case.get("class_id")]
    summary = next(
        (
            overlays.summaries.get(str(key or "").upper())
            for key in keys
            if overlays.summaries.get(str(key or "").upper())
        ),
        None,
    )
    if (
        not summary
        or not public_explanation(summary)
        or AUDIT_IDENTIFIER_RE.search(summary)
        or "PR #" in summary
    ):
        return False
    if not isinstance(evidence, dict):
        evidence = {}
        case["code_evidence"] = evidence
    evidence["summary"] = summary
    mechanism = next(
        (
            overlays.mechanisms.get(str(key or "").upper())
            for key in keys
            if overlays.mechanisms.get(str(key or "").upper())
        ),
        None,
    )
    if (
        mechanism
        and not CJK_RE.search(mechanism)
        and public_explanation(mechanism)
        and not AUDIT_IDENTIFIER_RE.search(mechanism)
        and "PR #" not in mechanism
    ):
        evidence["mechanism"] = mechanism
        case["mechanism"] = mechanism
    return True


def load_generated_evidence() -> dict[str, dict]:
    payload = load_json(GENERATED_EVIDENCE)
    if not isinstance(payload, dict):
        raise SystemExit(f"publish input is not an object: {GENERATED_EVIDENCE}")
    return {
        str(key).upper(): value
        for key, value in payload.items()
        if isinstance(value, dict)
        and value.get("display_hunks")
    }


def _load_summary_maps() -> tuple[dict[str, str], dict[str, str]]:
    overlay = load_json(CURATION)
    summaries: dict[str, str] = {}
    mechanisms: dict[str, str] = {}
    for entry in overlay.get("cases") or []:
        if not isinstance(entry, dict):
            continue
        evidence = entry.get("code_evidence") or {}
        for key in (entry.get("case_id"), entry.get("class_id")):
            if not key:
                continue
            key = str(key).upper()
            if evidence.get("summary"):
                summaries[key] = str(evidence["summary"])
            if entry.get("mechanism"):
                mechanisms[key] = str(entry["mechanism"])
    return summaries, mechanisms


def load_unpatched_fixes() -> dict[str, dict]:
    payload = load_json(UNPATCHED_FIXES)
    if isinstance(payload, list):
        out: dict[str, dict] = {}
        for item in payload:
            if not isinstance(item, dict):
                continue
            record = item.get("unpatched")
            if not isinstance(record, dict):
                continue
            for cid in (item.get("case_id"), item.get("repo")):
                if cid:
                    out[str(cid).upper()] = record
        return out
    if not isinstance(payload, dict):
        return {}
    return {
        str(key).upper(): value
        for key, value in payload.items()
        if isinstance(value, dict)
    }


def first_party_date(*keys: object, dates: dict[str, str]) -> str | None:
    for key in keys:
        if isinstance(key, (list, tuple)):
            hit = first_party_date(*key, dates=dates)
            if hit:
                return hit
            continue
        text = str(key or "").strip()
        if not text:
            continue
        hit = dates.get(text.upper())
        if hit:
            return hit
        if len(text) >= 12:
            hit = dates.get(text.upper()[:12])
            if hit:
                return hit
    return None


def load_json(path: Path) -> object:
    try:
        payload = json.loads(path.read_text())
    except FileNotFoundError:
        raise SystemExit(f"missing publish input: {path}") from None
    except ValueError as exc:
        raise SystemExit(f"invalid publish input {path}: {exc}") from None
    return payload


def ledger_census(rows: list[tuple[str, str, bool, str | None]]) -> dict[str, int]:
    counts = Counter(status for _, status, duplicate, _ in rows if not duplicate)
    return {
        "total": counts.total(),
        "closed": sum(counts[status] for status in ledger_store.TERMINAL_STATUSES),
        "in_progress": counts["PARTIALLY_ANALYZED"],
        "not_started": counts["UNANALYZED"],
    }


COVERAGE_SQL = """
WITH rows AS (
    SELECT class_id, status, replace(raw_json, '\\u0000', '\\ufffd')::json AS row FROM ledger_rows
)
SELECT class_id, status, row->>'duplicate_of_class_id' IS NOT NULL,
       (SELECT min(record->>'published')
        FROM json_array_elements(CASE WHEN json_typeof(row->'source_intake'->'records') = 'array'
                                      THEN row->'source_intake'->'records' ELSE '[]'::json END) AS record)
FROM rows
"""


def coverage_rows(export_rows: list[dict] | None = None) -> list[tuple[str, str, bool, str | None]]:
    if export_rows is None:
        ledger_store.load_env()
        with ledger_store.connect() as conn:
            return [(cid, status, bool(duplicate), first) for cid, status, duplicate, first in conn.execute(COVERAGE_SQL)]
    out = []
    for row in export_rows:
        dates = [
            str(record["published"])
            for record in (row.get("source_intake") or {}).get("records") or []
            if record.get("published")
        ]
        out.append((row["class_id"], row.get("status"), bool(row.get("duplicate_of_class_id")), min(dates) if dates else None))
    return out


def research_coverage(
    rows: list[tuple[str, str, bool, str | None]],
    months: dict[str, list[str]],
    start: str,
    end: str,
) -> list[dict]:
    month_of = {class_id: month for month, ids in months.items() for class_id in ids}
    counts: dict[str, dict] = {}
    for class_id, status, duplicate, first_published in rows:
        month = month_of.get(class_id) or (first_published or "")[:7]
        if duplicate or not start <= month <= end:
            continue
        entry = counts.setdefault(month, {"month": month, "advisories": 0, "researched": 0})
        entry["advisories"] += 1
        entry["researched"] += status in ledger_store.TERMINAL_STATUSES
    return [counts[month] for month in sorted(counts)]


def apply_case_overrides(
    case: dict,
    row: dict,
    rec: dict | None,
    overrides: dict,
) -> dict:
    class_id = str(row.get("class_id") or "")
    spec = (overrides.get("cases") or {}).get(class_id) or {}
    if spec.get("case_id"):
        previous = case["case_id"]
        case["case_id"] = str(spec["case_id"]).upper()
        case["aliases"] = unique([previous, *(case.get("aliases") or [])])
        case["aliases"] = [
            item for item in case["aliases"] if item.upper() != case["case_id"].upper()
        ]
    if spec.get("repository"):
        canonical_repo = str(row.get("repo") or "")
        override_repo = str(spec["repository"])
        repository = (
            override_repo
            if not canonical_repo or canonical_repo.casefold() == override_repo.casefold()
            else canonical_repo
        )
        case["repository"] = repository
        meta = dict(case.get("repository_metadata") or {})
        meta["full_name"] = repository
        if spec.get("language"):
            meta["language"] = spec["language"]
        case["repository_metadata"] = meta
    elif spec.get("language"):
        meta = dict(case.get("repository_metadata") or {})
        meta["language"] = spec["language"]
        case["repository_metadata"] = meta
    if spec.get("advisory_url"):
        case["advisory_url"] = str(spec["advisory_url"])
    for key in (
        "severity",
        "cwes",
        "mechanism",
        "description",
        "references",
        "fix_authorship",
        "vulnerable_release",
        "fixed_release",
        "candidate_sources",
        "candidate_fix_edges",
    ):
        if key in spec and key not in row:
            case[key] = spec[key]
    if spec.get("aliases_extra"):
        case["aliases"] = unique([*(case.get("aliases") or []), *spec["aliases_extra"]])
    if spec.get("drop_aliases"):
        dropped = {str(item).upper() for item in spec["drop_aliases"]}
        case["aliases"] = [
            item for item in (case.get("aliases") or []) if item.upper() not in dropped
        ]
    class_override = (overrides.get("class_overrides") or {}).get(class_id)
    if "site_scope" in row:
        case["contribution_class"] = contribution_class(row, rec)
    elif class_override:
        case["contribution_class"] = class_override
    case["ir_chain"] = ir_chain_of(row, case.get("ir_chain"))
    chain = ir_chain_of(row, spec.get("ir_chain"))
    if chain and "ir_chain" not in row and rec and rec.get("squash_decomposed"):
        introducer = str(rec.get("introducer_sha") or "")
        evidence_sha = sha_from_url((case.get("code_evidence") or {}).get("candidate_url"))
        if introducer and evidence_sha and sha_overlap([introducer], [evidence_sha]):
            chain = json.loads(json.dumps(chain))
            attempted = dict(chain.get("attempted_remediation") or {})
            attempted["candidate_shas"] = [introducer]
            chain["attempted_remediation"] = attempted
    chain = ir_chain_of(row, chain)
    if chain and (
        "ir_chain" in row
        or spec.get("ir_chain")
        or case.get("contribution_class") == "AI_INCOMPLETE_REMEDIATION"
    ):
        case["ir_chain"] = chain
        if "site_scope" not in row:
            case["contribution_class"] = "AI_INCOMPLETE_REMEDIATION"
    if "candidate_set" in spec and "candidate_set" not in row:
        case["candidate_set"] = list(spec.get("candidate_set") or [])
    if "carrier_set" in spec and "carrier_set" not in row:
        case["carrier_set"] = list(spec.get("carrier_set") or [])
    if "minimum_fix_set" in spec and "minimum_fix_set" not in row:
        case["minimum_fix_set"] = list(spec.get("minimum_fix_set") or [])
    if case.get("ir_chain"):
        aligned_candidates, aligned_fixes = public_shas(rec, case, row=row)
        if (
            aligned_candidates
            and "candidate_set" not in row
            and "candidate_set" not in spec
        ):
            case["candidate_set"] = aligned_candidates
        if (
            aligned_fixes
            and "minimum_fix_set" not in row
            and "minimum_fix_set" not in spec
        ):
            case["minimum_fix_set"] = aligned_fixes
    provenance = dict(case.get("ai_provenance") or {})
    provenance["candidate_count"] = len(case.get("candidate_set") or [])
    provenance["named_candidate_count"] = len(case.get("candidate_set") or [])
    case["ai_provenance"] = provenance
    return drop_original_aliases(case)


def build_case(row: dict, overlays: Overlays) -> dict:
    recs = research_records(row)
    rec = recs[0] if recs else None
    ghsas, cves, weak = collect_ids(row, rec)
    case_id = (ghsas[0] if ghsas else cves[0] if cves else row["class_id"]).upper()
    aliases = unique([*ghsas, *cves, row["class_id"]])
    aliases = [item for item in aliases if item.upper() != case_id]
    repo = repo_of(row, rec)
    class_spec = (overlays.overrides.get("cases") or {}).get(str(row["class_id"])) or {}
    dropped_ids = {
        str(value).upper() for value in class_spec.get("drop_aliases") or []
    }
    cached, official_hit = find_cached(
        ghsas,
        cves,
        weak,
        row["class_id"],
        repo,
        overlays.official,
        overlays.by_class,
        dropped_ids,
    )
    if cached and official_hit:
        cached_id = str(cached.get("case_id") or "").upper()
        if GHSA_RE.match(cached_id) or (CVE_RE.match(cached_id) and not ghsas):
            case_id = cached_id
        cached_cves = [
            alias
            for alias in [cached.get("case_id"), *(cached.get("aliases") or [])]
            if alias and CVE_RE.match(str(alias))
        ]
        cves = unique([*cves, *cached_cves])
        aliases = unique([*ghsas, *cves, row["class_id"]])
        aliases = [item for item in aliases if item.upper() != case_id]
    if "code_evidence" in row:
        row_evidence = row.get("code_evidence")
        if row_evidence is not None and not isinstance(row_evidence, dict):
            raise ValueError(f"{case_id}: ledger code_evidence must be an object or null")
    marker_value = (row.get("code_evidence") or {}).get("ai_marker")
    if "causal_research" in row and isinstance(marker_value, dict):
        marker = ai_marker_text(marker_value)
        if isinstance(marker_value, dict) and str(marker_value.get("state")).upper() in {"PRESENT", "AI"}:
            marker = first_text(marker_value.get("quote"), marker)
        family = detect_family(marker)
        cached_provenance = {}
    else:
        marker = first_text(
            ai_marker_text((rec or {}).get("ai_marker")),
            ai_marker_text(((cached or {}).get("code_evidence") or {}).get("ai_marker")),
        )
        family = detect_family(marker) or detect_family(
            json.dumps(rec or {}, ensure_ascii=False)
        )
        cached_provenance = (cached or {}).get("ai_provenance") or {}
    cached_evidence = (cached or {}).get("code_evidence") or {}
    mechanism = public_prose(
        cached.get("mechanism") if cached else None,
        cached_evidence.get("summary"),
        (rec or {}).get("bug_semantics"),
        (rec or {}).get("flaw_origin"),
    )
    description = public_prose(
        cached.get("description") if cached else None,
        cached_evidence.get("summary"),
        mechanism,
    )
    language = ((cached or {}).get("repository_metadata") or {}).get("language") or ""
    if "code_evidence" in row:
        case_evidence = row.get("code_evidence")
        if case_evidence is not None and not isinstance(case_evidence, dict):
            raise ValueError(f"{case_id}: ledger code_evidence must be an object or null")
    else:
        case_evidence = next(
            (
                overlays.generated_evidence.get(str(key).upper())
                for key in [case_id, *aliases, row.get("class_id")]
                if (overlays.generated_evidence.get(str(key).upper()) or {}).get(
                    "display_hunks"
                )
            ),
            None,
        ) or (cached or {}).get("code_evidence")
    if case_evidence and (cached or {}).get("code_evidence", {}).get("steps"):
        generic = {"ai change", "ai fix", "fix", "root cause", "change"}
        has_curated = any(
            str(step.get("title") or "").strip().lower() not in generic
            for step in cached["code_evidence"]["steps"]
        )
        if has_curated:
            case_evidence = {**case_evidence, "steps": cached["code_evidence"]["steps"]}
    candidates, fixes = public_shas(rec, cached, case_evidence, row)
    ledger_gates = row.get("gates")
    if ledger_gates:
        if (
            set(ledger_gates) != set(DEFAULT_GATES)
            or not set(ledger_gates.values()) <= {"PASS", "NARROW", "NA", "UNKNOWN", "FAIL"}
            or not row.get("gates_source")
        ):
            raise ValueError(f"{case_id}: invalid or unsourced ledger gates")
        gates = dict(ledger_gates)
    else:
        gates = dict(DEFAULT_GATES)
    derived_class = contribution_class(row, rec)
    chain = ir_chain_of(row, (cached or {}).get("ir_chain"))
    contribution = (
        "AI_INCOMPLETE_REMEDIATION"
        if chain and "site_scope" not in row
        else derived_class
    )
    if "carrier_set" in row:
        carriers = unique(list(row.get("carrier_set") or []))
    elif rec and "carrier_set" in rec:
        carriers = unique(list(rec.get("carrier_set") or []))
    else:
        carriers = unique(
            [
                *([rec.get("carrier_sha")] if rec and rec.get("carrier_sha") else []),
                *((cached or {}).get("carrier_set") or []),
            ]
        )
    candidate_repo_match = REPO_RE.search(
        str((case_evidence or {}).get("candidate_url") or "")
    )
    candidate_source_repo = (
        candidate_repo_match.group(1) if candidate_repo_match else repo
    )
    candidate_sources = ledger_value(
        row,
        "candidate_sources",
        [
            {"sha": sha, "repository": candidate_source_repo}
            for sha in candidates
        ]
        if len(candidates) > 1
        else None,
    )
    candidate_fix_edges = ledger_value(
        row, "candidate_fix_edges", (rec or {}).get("candidate_fix_edges") or None
    )
    case = {
        "case_id": case_id,
        "class_id": row["class_id"],
        "aliases": aliases,
        "repository": repo,
        "repository_metadata": {
            "full_name": repo or ((cached or {}).get("repository_metadata") or {}).get("full_name") or "",
            "language": language,
            "archived": bool(((cached or {}).get("repository_metadata") or {}).get("archived")),
        },
        "contribution_class": contribution,
        "ledger_status": row["status"],
        "candidate_set": candidates,
        "carrier_set": carriers,
        "minimum_fix_set": fixes,
        "gates": gates,
        "vulnerable_release": ledger_value(
            row, "vulnerable_release", (cached or {}).get("vulnerable_release")
        ),
        "fixed_release": ledger_value(
            row, "fixed_release", (cached or {}).get("fixed_release")
        ),
        "published_at": first_party_date(
            case_id,
            aliases,
            candidates,
            dates=overlays.dates,
        )
        or (cached or {}).get("published_at"),
        "severity": (
            str((cached or {}).get("severity")).strip().upper()
            if isinstance((cached or {}).get("severity"), str)
            and str((cached or {}).get("severity")).strip()
            else None
        ),
        "cwes": list((cached or {}).get("cwes") or []),
        "description": ledger_value(row, "description", description, clean=public_prose),
        "references": list((cached or {}).get("references") or []),
        "mechanism": ledger_value(row, "mechanism", mechanism, clean=public_prose),
        "cause_category": cause_category(
            list((cached or {}).get("cwes") or []),
            (cached or {}).get("cause_category"),
            first_text(
                (rec or {}).get("bug_semantics"),
                (rec or {}).get("flaw_origin"),
                (rec or {}).get("evidence"),
                mechanism,
            ),
        ),
        "ai_provenance": {
            "family": family or cached_provenance.get("family"),
            "coverage": (
                "complete"
                if family or cached_provenance.get("coverage") == "complete"
                else "generic"
                if marker
                else "unresolved"
            ),
            "candidate_count": len(candidates),
            "named_candidate_count": len(candidates),
        },
        "fix_authorship": derive_fix_authorship(rec, list(fixes)) or (cached or {}).get("fix_authorship"),
        "code_evidence": scrub_evidence(case_evidence, (mechanism, description)),
        "ir_chain": chain,
    }
    if candidate_sources:
        case["candidate_sources"] = candidate_sources
    if candidate_fix_edges:
        case["candidate_fix_edges"] = candidate_fix_edges
    case["unpatched"] = ledger_value(
        row,
        "unpatched",
        (rec or {}).get("unpatched")
        or first_unpatched(
            case_id, aliases, row.get("class_id"), overlays.unpatched_fixes
        ),
    )
    case = apply_case_overrides(case, row, rec, overlays.overrides)
    override_spec = (
        (overlays.overrides.get("cases") or {}).get(str(row["class_id"]))
        or (overlays.overrides.get("cases") or {}).get(case["case_id"])
        or {}
    )
    if not override_spec.get("cause_category"):
        case["cause_category"] = cause_category(
            list(case.get("cwes") or []),
            (cached or {}).get("cause_category") if not override_spec.get("cwes") else None,
            first_text(
                case.get("mechanism"),
                (rec or {}).get("bug_semantics"),
                (rec or {}).get("flaw_origin"),
                (rec or {}).get("evidence"),
            ),
        )
    strip_unpatched_fix_claims(case)
    case["fix_authorship"] = normalize_fix_authorship(
        case.get("fix_authorship"), list(case.get("minimum_fix_set") or [])
    )
    case["advisory_url"] = advisory_url_of(case)
    case["publication_issues"] = publication_issues(case)
    case["publication_status"] = publication_status(case)
    if not case.get("published_at"):
        case["published_at"] = first_party_date(
            case["case_id"],
            list(case.get("aliases") or []),
            list(case.get("candidate_set") or []),
            dates=overlays.dates,
        )
    return drop_original_aliases(case)

def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(
        description="Publish TPs from Neon ledger_rows into research-data.json"
    )
    source = parser.add_mutually_exclusive_group()
    source.add_argument(
        "--from-export",
        action="store_true",
        help="Read the jsonl recovery export instead of Neon (offline/backup only)",
    )
    source.add_argument(
        "--prefer-export",
        action="store_true",
        help=(
            "Publish from the jsonl export when its sha256 matches the Neon "
            "snapshot digest (one small probe); stale exports fall back to Neon"
        ),
    )
    args = parser.parse_args(argv)
    from_export = args.from_export
    if args.prefer_export:
        from_export = export_matches_neon()
        print(
            "prefer-export: jsonl "
            + (
                "matches the Neon snapshot; publishing without row egress"
                if from_export
                else "is stale; reading Neon ledger_rows"
            ),
            file=sys.stderr,
        )
    rows = load_ledger_rows(from_export=from_export)
    overlays = Overlays.load()
    cases, canonical_evidence_classes = published_cases(rows, overlays)
    security_fix_contexts = load_json(SECURITY_FIX_CONTEXTS) or {}
    for case in cases:
        if not ai_summary_overlay(
            case,
            overlays,
            canonical=str(case.get("class_id") or "").lower()
            in canonical_evidence_classes,
        ):
            raise SystemExit(
                f"{case['case_id']}: missing reader summary in {CURATION}"
            )
        evidence = case.get("code_evidence")
        if not isinstance(evidence, dict):
            evidence = {}
            case["code_evidence"] = evidence
        fix_context = security_fix_contexts.get(
            str(case.get("case_id") or "").upper()
        )
        if not (
            isinstance(case.get("unpatched"), dict)
            and case["unpatched"].get("confirmed") is True
        ):
            apply_security_fix_context(evidence, fix_context)
            if fix_context:
                case["publication_issues"] = publication_issues(case)
                case["publication_status"] = publication_status(case)
        finalize_evidence(evidence)

    root_cause = sum(1 for item in cases if item["ledger_status"] == "AI_ROOT_CAUSE")
    code_flawed = sum(1 for item in cases if item["ledger_status"] == "AI_CODE_FLAWED")
    cases.sort(
        key=lambda item: (
            item.get("published_at") or "",
            item["case_id"],
        ),
        reverse=True,
    )
    dated = sum(1 for item in cases if item.get("published_at"))
    coverage = coverage_rows(rows if from_export else None)
    census = ledger_census(coverage)
    cutoff = datetime.fromisoformat(load_json(SOURCE_WATERMARK)["source_capture_watermark"]).date().isoformat()
    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    payload = {
        "snapshot": {
            "status": "PUBLISHED",
            "case_set": "TP_FUNNEL",
            "case_count": len(cases),
            "ai_root_cause": root_cause,
            "ai_code_flawed": code_flawed,
            "ledger_total": census["total"],
            "ledger_reviewed": census["closed"],
            "ledger_in_progress": census["in_progress"],
            "ledger_not_started": census["not_started"],
            "confirmed_cases": sum(
                item["publication_status"] == "confirmed" for item in cases
            ),
            "qualified_cases": sum(
                item["publication_status"] == "qualified" for item in cases
            ),
            "provisional_cases": sum(
                item["publication_status"] == "provisional" for item in cases
            ),
            "exact_publication_dates": dated,
            "unknown_publication_dates": len(cases) - dated,
            "date_policy": "GHSA_OR_CVE_PUBLISHED_ONLY",
            "coverage_from": LEDGER_WINDOW_START,
            "coverage_to": cutoff,
            "source_cutoff": cutoff,
            "generated_at": generated_at,
            "ledger": (
                "artifacts/ledger.jsonl"
                if from_export
                else "neon:ledger_rows"
            ),
        },
        "cause_categories": CAUSE_CATEGORIES,
        "ai_provenance_families": FAMILIES,
        "research_coverage": {
            "basis": (
                "Each month counts the ledger's advisories, duplicates folded, by first "
                "publication, and how many of them have a terminal research status."
            ),
            "months": research_coverage(
                coverage,
                load_json(ADVISORY_MONTHS).get("months") or {},
                LEDGER_WINDOW_START[:7],
                cutoff[:7],
            ),
        },
        "cases": cases,
    }

    ai_commit_census = load_json(AI_COMMIT_CENSUS)
    if ai_commit_census.get("total_commits"):
        window = ai_commit_census.get("window") or {}
        payload["ai_commit_census"] = {
            "window": {
                "since": str(window["since"]),
                "until": str(window["until"]),
            },
            "repos_scanned": ai_commit_census.get("repos_scanned") or 0,
            "repos_missing": ai_commit_census.get("repos_missing") or [],
            "total_commits": ai_commit_census.get("total_commits") or 0,
            "marked_ai_commits": ai_commit_census.get("marked_ai_commits") or 0,
            "families": {
                key: {
                    "marked": (value or {}).get("marked") or 0,
                    "trailer": (value or {}).get("trailer") or 0,
                    "author": (value or {}).get("author") or 0,
                    "text": (value or {}).get("text") or 0,
                }
                for key, value in (ai_commit_census.get("families") or {}).items()
            },
        }

    leaks = [
        f"{case['case_id']}{path}"
        for case in cases
        for path in public_cjk_paths(case)
    ]
    if leaks:
        raise SystemExit(
            "CJK leaked into public fields: "
            + ", ".join(leaks[:12])
            + (f" ({len(leaks)} total)" if len(leaks) > 12 else "")
        )
    identity_errors = publication_errors(
        cases, overlays.dates, overlays.overrides
    )
    if identity_errors:
        raise SystemExit(
            "publication invariants failed:\n" + "\n".join(identity_errors[:20])
        )

    for case in cases:
        project_public_case(case)

    staged = OUT.with_suffix(".json.staging")
    staged.write_text(json.dumps(payload, indent=1, ensure_ascii=False) + "\n")
    preflight = subprocess.run(
        [sys.executable, str(ROOT / "scripts/site_preflight.py"), str(staged)]
    )
    if preflight.returncode != 0:
        staged.unlink(missing_ok=True)
        raise SystemExit("site preflight failed; research-data.json was not updated")
    staged.replace(OUT)
    with_evidence = sum(1 for item in cases if item.get("code_evidence"))
    print(
        json.dumps(
            {
                "cases": len(cases),
                "ai_root_cause": root_cause,
                "ai_code_flawed": code_flawed,
                "dated": dated,
                "code_evidence": with_evidence,
                "out": str(OUT),
            },
            sort_keys=True,
        )
    )


if __name__ == "__main__":
    main()
