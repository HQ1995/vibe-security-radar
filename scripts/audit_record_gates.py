#!/usr/bin/env python3
from __future__ import annotations

import argparse
from datetime import date
import json
import os
import re
import subprocess
import sys
from pathlib import Path

CURRENT_PROTOCOL = "2026-10-15.1"
AI_VERDICTS = {"AI_ROOT_CAUSE", "AI_CODE_FLAWED"}
CLOSED = {"NOT_AI", "FALSE_POSITIVE"} | AI_VERDICTS
OPEN = {"EVIDENCE_GAP", "BLOCKED"}
SHA40 = re.compile(r"^[0-9a-f]{40}$")
OFFICIAL_ID = re.compile(r"^(GHSA-[0-9A-Z]{4}-[0-9A-Z]{4}-[0-9A-Z]{4}|CVE-\d{4}-\d{4,})$", re.I)

DISPOSITIONS = {"ACTIVE", "WITHDRAWN", "REJECTED", "DUPLICATE", "UNKNOWN"}
DEAD_DISPOSITIONS = {"WITHDRAWN", "REJECTED", "DUPLICATE"}
GRANULARITIES = {
    "ATOMIC",
    "SQUASH_DECOMPOSED",
    "AGGREGATE_MEMBERS_UNREACHABLE",
    "NON_GIT_BOUNDARY",
}
MARKER_STATES = {"PRESENT", "ABSENT", "UNKNOWN", "ANNOTATION_ONLY"}
FIX_MARKER_STATES = MARKER_STATES
FIX_GRANULARITIES = {"ATOMIC", "CARRIER_BUNDLE", "UNRESOLVED", "NO_FIX_OBJECT"}
LANDING_BASIS = {
    "PROSE_CARRIER_ON_DEFAULT",
    "PROSE_CARRIER_NO_CONTENT_MATCH",
    "INTRODUCER_ON_DEFAULT",
    "NO_LANDING_NAMED",
}
FP_GROUNDS = {
    "ADVISORY_REJECTED_ALIAS",
    "ADVISORY_MISATTRIBUTED",
    "EVIDENCE_INSUFFICIENT",
    "MECHANISM_REFUTED",
}
CONTRACT_VERSION = re.compile(r"^(\d{4})-(\d{2})-(\d{2})\.(\d+)$")
IMPACT_CONTRACT = (2026, 10, 14, 1)
CURRENT_CONTRACT = (2026, 10, 15, 1)
IMPACT_FIELDS = ("affected", "prerequisites", "effect")
IDENTITY_CLASSES = {
    "HUMAN",
    "HUMAN_GH_NOREPLY",
    "NAMED_NO_EMAIL",
    "AI_CODER_BOT",
    "PLACEHOLDER",
    "OBJECT_MISSING",
    "NO_OBJECT",
}
NAMED_IDENTITIES = {"HUMAN", "HUMAN_GH_NOREPLY"}
DISCLOSURE_STATES = {
    "CONVENTION_NOT_OBSERVED",
    "CONVENTION_PRESENT_UNUSED",
    "POLICY_MENTIONS_AI",
    "NO_DATE",
}
PRE_AI_ERA_CUTOFF = "2022-06-01"
PRE_AI_EVIDENCE_TYPES = {
    "GIT_COMMIT_DATE",
    "GIT_ROOT_IMPORT",
    "RELEASE_TAG",
    "EXTERNAL_VCS",
    "PUBLISHED_ARTIFACT",
}
NO_BIC_REASONS = {
    "EXTERNAL_REGISTRY_COMPROMISE",
    "NON_SOURCE_ARTIFACT_TAMPERING",
}
EVIDENCE_GAP_CATEGORIES = {
    "CLOSED_SOURCE_OR_PRIVATE_REPO",
    "UNREACHABLE_POST_AI_AGGREGATE",
    "POST_AI_PLACEHOLDER_IDENTITY",
    "SUPPRESSED_AI_DISCLOSURE_POLICY",
    "UNRELEASED_VULNERABLE_WINDOW",
    "WRONG_OR_NON_PRODUCT_REPO",
    "MISSING_POST_AI_HISTORY_OBJECT",
    "AMBIGUOUS_FIX_OR_UNRESOLVED_MECHANISM",
}
NOTE_MIN = 20

VERDICT_RULES_TEXT = """\
Decide whether an AI-assisted implementation materially contributed to the reported vulnerability.
Compare the changed behavior to its parent under matched configuration and authority, and bind AI evidence to that implementation.
- AI_ROOT_CAUSE: the vulnerable behavior first enters the tree in an AI-attributed change.
- AI_CODE_FLAWED: the earlier origin is human (the human origin is `flaw_origin`) and the AI-attributed change is itself the flawed logic, new exposure path, or incomplete remediation (its SHA is `introducer_sha`).
- NOT_AI: the causal object has a recovered named human/organization identity (human or human-gh-noreply), no AI marker on any local carrier, and a contemporaneous disclosure-convention check.
- FALSE_POSITIVE: affirmative evidence refutes the shared vulnerability claim (false_positive_ground). An identifier-only retirement leaves the shared claim open.
- EVIDENCE_GAP: a decisive fact remains unknown after the bounded probe (lands as BLOCKED with remaining_gap and flip_condition).
For a release bundling unrelated changes, a trailer credits the release as a whole; attribute only via a recovered authoring member or causal-change disclosure.
Introduction, new exposure, and incomplete remediation qualify as AI-attributed cases; fix-only AI or repo config files never establish defect attribution.\
"""

DISCLOSURE = re.compile(
    r"\b(?:generated[- ]with|generated[- ]by|co[- ]authored[- ]by|authored[- ]by"
    r"|written[- ]by|assisted[- ]by|produced[- ]by)\b[^\n.!?;]{0,60}?"
    r"\b(?:claude|copilot|cursor|codex|chatgpt|gpt-?[45]|gemini|devin|aider|windsurf)\b"
    r"|\[AI\]|\bClaude Code\b",
    re.I,
)
SEARCH_PATTERN_LITERAL = re.compile(
    r"(?i)(?:[a-z0-9_-]+\|[a-z0-9_-]+\|[a-z0-9_-]+|(?:co-authored-by|assisted-by|generated-with)/(?:anthropic|claude|copilot|cursor|codex|gpt))"
)
DENIAL = re.compile(
    r"\b(no|not|none|never|neither|nor|without|absent|missing|denies|denied|ruled out|found no"
    r"|lacks|lacking|zero|excluded|irrelevant|unknown|cannot|0)\b",
    re.I,
)
RESIDUAL_CLOSURE = re.compile(
    r"\b(closes|closed|resolved|resolves|eliminated|eliminates|remediated|mitigated|fixed)\b",
    re.I,
)
RESIDUAL = re.compile(
    r"\b(incomplete(?:ly)? (?:remediat|fix|patch)\w*|residual|remains unpatched"
    r"|still (?:ships|vulnerable|exploitable|unbounded)|not closed|unclosed"
    r"|partial(?:ly)? (?:fix|remediat|patch)\w*)\b",
    re.I,
)
UNCLOSED_SYNTAX_RE = re.compile(
    r"(?i)^unclosed\s+(?:['\"`{(\[<]|quote|tag|bracket|brace|paren|parenthes|string|comment|html|xml|json|element|block|delimiter|token)"
)
PREFIX_PARENT_VULN_RE = re.compile(r"(?i)\b(?:parent|pre-fix|before\s+fix)\s+[0-9a-f]{7,40}\s+$")
JUDGMENT_KEYS = (
    "flaw_origin",
    "bug_semantics",
    "mechanism",
    "verdict_basis",
    "bic_note",
    "fix_note",
    "ai_evidence",
    "ai_marker",
    "fix_ai_marker",
    "evidence",
    "reasoning",
    "remaining_gap",
)


def judgment_text(record: dict) -> str:
    parts = []
    for key in JUDGMENT_KEYS:
        value = record.get(key)
        if value is None:
            continue
        parts.append(json.dumps(value, ensure_ascii=False) if not isinstance(value, str) else value)
    return "\n".join(parts)


def denied_around(text: str, start: int, end: int) -> bool:
    return bool(DENIAL.search(text[max(0, start - 70) : end + 50]))


def _is_residual_fp(text: str, start: int, end: int, matched: str) -> bool:
    if denied_around(text, start, end):
        return True
    low = matched.lower()
    if low == "unclosed" and UNCLOSED_SYNTAX_RE.match(text[start : start + 40]):
        return True
    if low == "still vulnerable" and PREFIX_PARENT_VULN_RE.search(text[max(0, start - 55) : start]):
        return True
    if low == "residual" and RESIDUAL_CLOSURE.search(text[max(0, start - 35) : start]):
        return True
    return False


def claimed_disclosure(text: str) -> str:
    for match in DISCLOSURE.finditer(text):
        snippet = text[max(0, match.start() - 20) : min(len(text), match.end() + 25)]
        if SEARCH_PATTERN_LITERAL.search(snippet):
            continue
        if denied_around(text, match.start(), match.end()):
            continue
        return match.group(0)
    return ""


def residual_denied(record: dict) -> bool:
    triage = record.get("residual_triage")
    if not isinstance(triage, dict):
        return False
    return (
        str(triage.get("decision") or "").upper() == "NOT-RESIDUAL"
        and len(str(triage.get("basis") or "").strip()) >= NOTE_MIN
    )

EXTERNAL_VCS = re.compile(
    r"\b(?:svn|subversion|cvs|pijul|mercurial|hg|bazaar|bzr|darcs|fossil|perforce|p4|bitkeeper|monotone)\b"
    r".{0,400}\b(?:revision|changeset|change|patch|r\d+|[A-Z2-7]{12,})\b",
    re.I | re.S,
)


def check_pre_ai_era_boundary(record: dict) -> tuple[bool, list[str]]:
    """Validate optional `pre_ai_era_boundary` chronological proof (< 2022-06-01)."""
    boundary = record.get("pre_ai_era_boundary")
    if boundary is None:
        return False, []
    cid = str(record.get("class_id") or "?")
    if not isinstance(boundary, dict):
        return False, [f"{cid}: pre_ai_era_boundary must be a JSON object"]
    errs: list[str] = []
    obs = str(boundary.get("earliest_observed_date") or "").strip()
    try:
        parsed_day = date.fromisoformat(obs[:10])
        if parsed_day.isoformat() >= PRE_AI_ERA_CUTOFF:
            errs.append(
                f"{cid}: pre_ai_era_boundary.earliest_observed_date {obs!r} must predate {PRE_AI_ERA_CUTOFF}"
            )
    except ValueError:
        errs.append(f"{cid}: pre_ai_era_boundary.earliest_observed_date must be an ISO date")
    etype = str(boundary.get("evidence_type") or "").strip().upper()
    if etype not in PRE_AI_EVIDENCE_TYPES:
        errs.append(f"{cid}: pre_ai_era_boundary.evidence_type must be one of {sorted(PRE_AI_EVIDENCE_TYPES)}")
    basis = str(boundary.get("basis") or "").strip()
    if len(basis) < NOTE_MIN:
        errs.append(f"{cid}: pre_ai_era_boundary.basis requires at least {NOTE_MIN} characters citing primary dated evidence")
    return (not errs), errs


def is_external_registry_compromise(record: dict) -> bool:
    reason = str(record.get("no_bic_reason") or "").strip().upper()
    prose = " ".join(str(record.get(k) or "") for k in ("evidence", "reasoning", "flaw_origin")).strip()
    return (
        record.get("verdict") == "NOT_AI"
        and record.get("introducer_sha") is None
        and reason in NO_BIC_REASONS
        and len(prose) >= NOTE_MIN
    )


def official_ids(record: dict) -> list[str]:
    ids = []
    for item in record.get("advisory_ids") or []:
        text = str(item).strip()
        if OFFICIAL_ID.match(text):
            ids.append(text.upper())
    return ids


def sha_list(value) -> list[str]:
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except ValueError:
            return []
    if not isinstance(value, list):
        return []
    return [item for item in value if isinstance(item, str)]


def check_record(record: dict) -> list[str]:
    cid = str(record.get("class_id") or "?")
    verdict = record.get("verdict")
    problems: list[str] = []

    if not isinstance(verdict, str) or verdict not in CLOSED | OPEN:
        problems.append(f"{cid}: missing or unknown verdict {verdict!r}")
        return problems

    if verdict in OPEN:
        if str(record.get("remaining_gap") or "").strip().lower() in {"", "none", "null", "n/a"}:
            problems.append(f"{cid}: {verdict} requires remaining_gap")
        if record.get("ai_marker") is None:
            problems.append(f"{cid}: {verdict} requires an ai_marker; use {{\"state\": \"UNKNOWN\"}} when no causal object is established")
        return problems
    if verdict == "FALSE_POSITIVE":
        if record.get("false_positive_ground") in FP_GROUNDS:
            if not (record.get("evidence") or record.get("reasoning")):
                problems.append(f"{cid}: FALSE_POSITIVE requires evidence for its ground")
            return problems
        gap = " ".join(
            str(record.get(k) or "")
            for k in ("evidence", "reasoning", "remaining_gap")
        )
        if not re.search(r"\b(withdrawn|rejected|not a security issue|false positive)\b", gap, re.I):
            problems.append(f"{cid}: FALSE_POSITIVE requires withdrawn/rejected evidence")
        return problems

    if not official_ids(record):
        problems.append(f"{cid}: closed {verdict} requires a real GHSA/CVE in advisory_ids")

    intro = record.get("introducer_sha")
    provenance = " ".join(
        str(record.get(k) or "") for k in ("flaw_origin", "evidence", "reasoning")
    )
    pre_ai_ok, pre_ai_errs = check_pre_ai_era_boundary(record)
    problems.extend(pre_ai_errs)
    external_vcs_bic = (
        verdict == "NOT_AI"
        and intro is None
        and record.get("introducer_parent") is None
        and record.get("introducer_parent_absent") is True
        and EXTERNAL_VCS.search(provenance)
    )
    pre_ai_non_git_bic = verdict == "NOT_AI" and intro is None and pre_ai_ok
    registry_compromise = is_external_registry_compromise(record)
    if not (isinstance(intro, str) and SHA40.match(intro)) and not external_vcs_bic and not pre_ai_non_git_bic and not registry_compromise:
        problems.append(
            f"{cid}: closed {verdict} requires a 40-hex introducer_sha "
            "or a verified non-Git VCS / pre-AI chronological / external-registry boundary"
        )

    fix = record.get("fix_sha") or record.get("direct_fix_sha")
    qualified_fix = (fix is None and record.get("fix_granularity") == "UNRESOLVED"
                     and isinstance(record.get("fix_note"), str) and bool(record["fix_note"].strip())
                     and isinstance(record.get("fix_ai_marker"), dict) and record["fix_ai_marker"].get("state") == "UNKNOWN"
                     and not any(record.get(k) for k in ("fix_sha", "direct_fix_sha", "atomic_repair_sha", "fix_shas", "unpatched")))
    if not qualified_fix and not registry_compromise and not (isinstance(fix, str) and SHA40.match(fix)):
        unpatched_record = record.get("unpatched")
        potential_fix = (
            (unpatched_record or {}).get("potential_fix")
            if isinstance(unpatched_record, dict)
            else None
        )
        if not (
            isinstance(unpatched_record, dict)
            and unpatched_record.get("confirmed") is True
            and isinstance(potential_fix, dict)
            and str(potential_fix.get("approach") or "").strip()
            and str(potential_fix.get("rationale") or "").strip()
        ):
            problems.append(
                f"{cid}: closed {verdict} requires fix_sha, or an explicit "
                "unpatched record with potential_fix approach+rationale, or a documented unresolved repair"
            )
    return problems


def check_withdrawal_review(record: dict) -> list[str]:
    """Check the issuer decision and its effect on the shared claim for each retired ID."""
    items = record.get("advisory_aliases")
    states = {str(a.get("id")).upper(): str(a.get("state")).upper()
              for a in (items if isinstance(items, list) else []) if isinstance(a, dict)}
    retired = {alias for alias, state in states.items() if state in DEAD_DISPOSITIONS}
    if retired or str(record.get("advisory_disposition")).upper() in DEAD_DISPOSITIONS:
        ids = official_ids(record)
        if not ids or not set(ids) <= states.keys() or states.get(ids[0]) != str(record.get("advisory_disposition") or "").strip().upper():
            return ["withdrawal review needs the source state of every confirmed case identifier"]
    reviews = record.get("withdrawal_review", {})
    if not isinstance(reviews, dict) or set(reviews) != retired:
        return ["withdrawal_review must cover each rejected, withdrawn or duplicate identifier"]
    assessments = set()
    for alias, entry in reviews.items():
        if not isinstance(entry, dict) or any(not isinstance(entry.get(k), str) or not entry[k].strip()
                                              for k in ("issuer", "reason", "case_effect", "assessment")):
            return [f"{alias}: withdrawal_review needs the issuer, reason, assessment and case_effect"]
        assessment = entry["assessment"]
        if assessment not in {"claim_refuted", "identifier_only", "undetermined"}:
            return [f"{alias}: invalid withdrawal assessment"]
        assessments.add(assessment)
        if entry.get("date", "") is not None:
            try:
                date.fromisoformat(entry.get("date", ""))
            except (ValueError, TypeError):
                return [f"{alias}: withdrawal date must be an ISO date or explicit null"]
        replacements = entry.get("replaced_by")
        if not isinstance(replacements, list) or any(not isinstance(i, str) or not OFFICIAL_ID.fullmatch(i)
                                                     or i.upper() == alias for i in replacements):
            return [f"{alias}: replaced_by must list the official replacement IDs"]
        pins = entry.get("sources")
        if not isinstance(pins, list) or not pins or not all(
            isinstance(pin, dict) and isinstance(pin.get("url"), str) and pin["url"].startswith("https://")
            and re.fullmatch(r"[0-9a-f]{64}", str(pin.get("sha256", ""))) for pin in pins
        ):
            return [f"{alias}: withdrawal review needs primary source URLs and SHA-256 receipts"]
    if (record.get("verdict") == "FALSE_POSITIVE"
            and str(record.get("false_positive_ground") or "").strip().upper() == "ADVISORY_REJECTED_ALIAS"
            and "claim_refuted" not in assessments):
        return ["identifier retirement alone cannot refute the shared case"]
    return []


def check_record_strict(record: dict) -> list[str]:
    cid = str(record.get("class_id") or "?")
    verdict = record.get("verdict")
    if verdict is None:
        return [f"{cid}: strict: missing verdict"]
    if not isinstance(verdict, str):
        return [f"{cid}: strict: verdict must be a string"]
    problems: list[str] = []

    def need(key: str) -> str:
        value = record.get(key)
        return value.strip() if isinstance(value, str) else ""

    disposition = need("advisory_disposition").upper()
    if disposition not in DISPOSITIONS:
        problems.append(
            f"{cid}: strict: advisory_disposition must be one of "
            f"{sorted(DISPOSITIONS)} (Step 0 check)"
        )

    granularity = need("bic_granularity").upper()
    open_gap = (
        verdict in OPEN
        and need("remaining_gap").lower() not in {"", "none", "null", "n/a"}
        and bool(need("flip_condition"))
    )
    if verdict != "FALSE_POSITIVE":
        unknown_bic = (
            open_gap and record.get("introducer_sha") is None
            and "bic_granularity" in record and record["bic_granularity"] is None
        )
        if granularity not in GRANULARITIES and not unknown_bic:
            problems.append(
                f"{cid}: strict: bic_granularity must be one of "
                f"{sorted(GRANULARITIES)}"
            )
        elif granularity == "SQUASH_DECOMPOSED":
            members = sha_list(record.get("decomposed_shas"))
            if not members or not all(
                isinstance(sha, str) and SHA40.match(sha) for sha in members
            ):
                problems.append(
                    f"{cid}: strict: SQUASH_DECOMPOSED requires 40-hex decomposed_shas"
                )
        elif granularity == "AGGREGATE_MEMBERS_UNREACHABLE":
            if len(need("decomposition_probe")) < 20:
                problems.append(
                    f"{cid}: strict: AGGREGATE_MEMBERS_UNREACHABLE requires "
                    "decomposition_probe with the command run and what it returned"
                )
        elif granularity == "NON_GIT_BOUNDARY":
            if record.get("introducer_sha") is not None:
                problems.append(
                    f"{cid}: strict: NON_GIT_BOUNDARY requires introducer_sha null"
                )
        elif granularity == "ATOMIC":
            landing = need("landing_commit").lower()
            intro = need("introducer_sha").lower()
            if landing and landing == intro:
                problems.append(
                    f"{cid}: strict: introducer_sha is its own landing commit, "
                    "so the BIC was not decomposed to an atomic change"
                )

    if verdict != "FALSE_POSITIVE" and granularity in GRANULARITIES:
        landing = need("landing_commit").lower()
        basis = need("landing_basis").upper()
        note = need("landing_note")
        if basis and basis not in LANDING_BASIS:
            problems.append(
                f"{cid}: strict: landing_basis must be one of {sorted(LANDING_BASIS)}"
            )
        if granularity == "SQUASH_DECOMPOSED":
            if not SHA40.match(landing) and len(note) < NOTE_MIN:
                problems.append(
                    f"{cid}: strict: SQUASH_DECOMPOSED requires landing_commit (the "
                    "carrier) or landing_note saying why no carrier is resolvable"
                )
            elif basis == "PROSE_CARRIER_NO_CONTENT_MATCH" and len(note) < NOTE_MIN:
                problems.append(
                    f"{cid}: strict: the carrier is asserted, not content-matched - "
                    "landing_note must say what the carrier read showed"
                )
            elif landing in [sha.lower() for sha in sha_list(record.get("decomposed_shas"))] and len(note) < NOTE_MIN:
                problems.append(
                    f"{cid}: strict: the object that landed this content is listed as "
                    "its own member - landing_note must say why the sha is listed"
                )

    if verdict != "FALSE_POSITIVE":
        fix_granularity = need("fix_granularity").upper()
        unknown_fix = (
            open_gap and "fix_granularity" in record and record["fix_granularity"] is None
            and not any(record.get(k) for k in ("fix_sha", "direct_fix_sha", "atomic_repair_sha", "fix_shas"))
        )
        if fix_granularity not in FIX_GRANULARITIES and not unknown_fix:
            problems.append(
                f"{cid}: strict: fix_granularity must be one of "
                f"{sorted(FIX_GRANULARITIES)}"
            )
        repair_raw = need("atomic_repair_sha")
        if repair_raw and not SHA40.match(repair_raw):
            problems.append(f"{cid}: strict: atomic_repair_sha must be a lowercase 40-hex sha")
        if fix_granularity == "CARRIER_BUNDLE" and not SHA40.match(repair_raw):
            problems.append(f"{cid}: strict: CARRIER_BUNDLE requires a 40-hex atomic_repair_sha")
        if fix_granularity == "NO_FIX_OBJECT" and any(
            record.get(k) for k in ("fix_sha", "direct_fix_sha", "atomic_repair_sha", "fix_shas", "minimum_fix_set")
        ):
            problems.append(f"{cid}: strict: NO_FIX_OBJECT cannot claim a fix commit SHA or minimum_fix_set")
        others = record.get("fix_shas")
        if others is not None and (
            not isinstance(others, list)
            or not all(isinstance(sha, str) and SHA40.match(sha) for sha in others)
        ):
            problems.append(
                f"{cid}: strict: fix_shas must list the other 40-hex landings of the "
                "same repair"
            )
        min_fix = record.get("minimum_fix_set")
        if min_fix is not None and (
            not isinstance(min_fix, list)
            or not all(isinstance(sha, str) and SHA40.match(sha) for sha in min_fix)
        ):
            problems.append(f"{cid}: strict: minimum_fix_set must be a list of 40-hex SHAs")
        for version_key in ("affected_versions", "fixed_versions"):
            vval = record.get(version_key)
            if vval is not None and (
                not isinstance(vval, list)
                or not all(isinstance(item, str) and item.strip() for item in vval)
            ):
                problems.append(f"{cid}: strict: {version_key} must be a list of nonempty version strings")

    if verdict in CLOSED and not need("flip_condition"):
        problems.append(
            f"{cid}: strict: closed {verdict} requires flip_condition"
        )

    fix_marker = record.get("fix_ai_marker")
    state = (fix_marker or {}).get("state") if isinstance(fix_marker, dict) else None
    state = str(state or "").upper()
    if state not in FIX_MARKER_STATES:
        problems.append(
            f"{cid}: strict: fix_ai_marker.state must be one of "
            f"{sorted(FIX_MARKER_STATES)}"
        )
    if state == "PRESENT" and verdict not in AI_VERDICTS and not need("ai_admissibility"):
        problems.append(
            f"{cid}: strict: a PRESENT fix-side AI marker needs ai_admissibility "
            "(step 4: fix-side evidence never substitutes for BIC attribution)"
        )

    ai_on_bic = record.get("ai_on_bic")
    if ai_on_bic is not None and not isinstance(ai_on_bic, bool):
        problems.append(
            f"{cid}: strict: ai_on_bic must be a JSON boolean, got {ai_on_bic!r}"
        )
    marker = record.get("ai_marker")
    bic_marker = (
        str((marker or {}).get("state") or "").upper()
        if isinstance(marker, dict)
        else ""
    )
    if verdict in AI_VERDICTS and ai_on_bic is not True and bic_marker != "PRESENT":
        problems.append(
            f"{cid}: strict: {verdict} needs ai_on_bic true or ai_marker PRESENT on "
            "introducer_sha (the AI-attributed change is the BIC; record the human "
            "origin in flaw_origin, not as introducer_sha)"
        )
    if verdict == "NOT_AI" and ai_on_bic is True:
        problems.append(f"{cid}: strict: NOT_AI contradicts ai_on_bic true")

    if verdict == "NOT_AI":
        if contract_version(record) >= CURRENT_CONTRACT and bic_marker not in {"ABSENT", "ANNOTATION_ONLY"}:
            problems.append(f"{cid}: strict: NOT_AI needs an examined causal marker with no attributable AI activity")
        pre_ai_ok, _ = check_pre_ai_era_boundary(record)
        reg_comp = is_external_registry_compromise(record)
        identity = need("identity_class").upper().replace("-", "_")
        if identity not in IDENTITY_CLASSES:
            problems.append(
                f"{cid}: strict: NOT_AI requires identity_class one of "
                f"{sorted(IDENTITY_CLASSES)}"
            )
        elif identity not in NAMED_IDENTITIES and not pre_ai_ok and not reg_comp:
            problems.append(
                f"{cid}: strict: NOT_AI needs a recovered named identity on the BIC "
                f"object; {identity} is EVIDENCE_GAP (step 4)"
            )
        convention = need("disclosure_convention").upper()
        if convention not in DISCLOSURE_STATES:
            problems.append(
                f"{cid}: strict: NOT_AI requires the repo's disclosure convention at "
                f"the BIC date, one of {sorted(DISCLOSURE_STATES)}"
            )

    if "universal_ai_squash" in record and record["universal_ai_squash"] is not None:
        uas = record["universal_ai_squash"]
        if not isinstance(uas, dict):
            problems.append(f"{cid}: strict: universal_ai_squash must be a JSON object")
        else:
            mc = uas.get("member_count")
            am = uas.get("ai_marked_members")
            if not isinstance(mc, int) or not isinstance(am, int) or mc < 2 or am != mc:
                problems.append(f"{cid}: strict: universal_ai_squash requires member_count >= 2 with ai_marked_members == member_count")
            if verdict not in AI_VERDICTS:
                problems.append(f"{cid}: strict: universal_ai_squash applies only to AI verdicts")

    if "evidence_gap_category" in record and record["evidence_gap_category"] is not None:
        egc = need("evidence_gap_category").upper()
        if verdict not in OPEN:
            problems.append(f"{cid}: strict: evidence_gap_category is valid only on open EVIDENCE_GAP/BLOCKED verdicts")
        elif egc not in EVIDENCE_GAP_CATEGORIES:
            problems.append(f"{cid}: strict: evidence_gap_category must be one of {sorted(EVIDENCE_GAP_CATEGORIES)}")

    if verdict == "FALSE_POSITIVE" and need("false_positive_ground").upper() not in FP_GROUNDS:
        problems.append(
            f"{cid}: strict: FALSE_POSITIVE requires false_positive_ground one of "
            f"{sorted(FP_GROUNDS)}"
        )
    if verdict == "FALSE_POSITIVE":
        for field, marker_state in (("ai_marker", bic_marker), ("fix_ai_marker", state)):
            if marker_state == "PRESENT":
                problems.append(
                    f"{cid}: strict: FALSE_POSITIVE cannot bind PRESENT {field} to a null causal role; "
                    "retain observed markers in evidence"
                )
        if need("false_positive_ground").upper() == "EVIDENCE_INSUFFICIENT":
            problems.append(
                f"{cid}: strict: EVIDENCE_INSUFFICIENT is a legacy false-positive label; "
                "new records need affirmative MECHANISM_REFUTED evidence or an open verdict"
            )
        for key in ("introducer_sha", "bic_granularity", "fix_sha", "fix_granularity"):
            if key not in record or record[key] is not None:
                problems.append(f"{cid}: strict: FALSE_POSITIVE requires explicit {key}: null (not applicable)")
        for key in ("introducer_parent", "landing_commit", "decomposed_shas", "direct_fix_sha", "atomic_repair_sha", "fix_shas", "minimum_fix_set"):
            if record.get(key):
                problems.append(f"{cid}: strict: FALSE_POSITIVE cannot claim causal {key}; retain observed objects in evidence")
        if isinstance(record.get("unpatched"), dict) and record["unpatched"].get("confirmed") is True:
            problems.append(f"{cid}: strict: FALSE_POSITIVE cannot claim a confirmed unpatched defect")
        if record.get("ai_on_bic") is not None:
            problems.append(f"{cid}: strict: FALSE_POSITIVE has no BIC to attribute; omit ai_on_bic")
        ids = record.get("advisory_ids")
        keyed = ids[0] if isinstance(ids, list) and ids else None
        aliases = record.get("advisory_aliases")
        if not isinstance(keyed, str) or not OFFICIAL_ID.fullmatch(keyed):
            problems.append(f"{cid}: strict: FALSE_POSITIVE requires a keyed official advisory_ids entry")
        elif not any(
            isinstance(alias, dict)
            and str(alias.get("id") or "").upper() == keyed.upper()
            and str(alias.get("state") or "").upper() == disposition
            for alias in (aliases if isinstance(aliases, list) else [])
        ):
            problems.append(f"{cid}: strict: keyed advisory disposition must agree with advisory_aliases")
    aliases = record.get("advisory_aliases")
    if not isinstance(aliases, list) or not aliases:
        problems.append(
            f"{cid}: strict: advisory_aliases must list the consulted advisories "
            "with their state"
        )
    else:
        alias_states = {}
        for item in aliases:
            item = item if isinstance(item, dict) else {}
            if not OFFICIAL_ID.fullmatch(str(item.get("id") or "")) or str(
                item.get("state") or ""
            ).upper() not in DISPOSITIONS:
                problems.append(
                    f"{cid}: strict: every advisory_aliases entry needs an official id "
                    f"and a state in {sorted(DISPOSITIONS)}"
                )
                break
            alias_id, alias_state = item["id"].upper(), item["state"].upper()
            if alias_id in alias_states and alias_states[alias_id] != alias_state:
                problems.append(f"{cid}: strict: advisory_aliases has conflicting states for {alias_id}")
            alias_states[alias_id] = alias_state

        if (verdict == "FALSE_POSITIVE" and need("false_positive_ground").upper() == "ADVISORY_REJECTED_ALIAS"
                and not DEAD_DISPOSITIONS.intersection(alias_states.values())):
            problems.append(f"{cid}: strict: exclusion requires a withdrawn, rejected or duplicate source")

    has_dead_alias = disposition in DEAD_DISPOSITIONS or (
        isinstance(aliases, list)
        and any(
            isinstance(item, dict) and str(item.get("state") or "").upper() in DEAD_DISPOSITIONS
            for item in aliases
        )
    )
    if "withdrawal_review" in record or (contract_version(record) >= CURRENT_CONTRACT and has_dead_alias):
        problems.extend(check_withdrawal_review(record))
    if contract_version(record) >= CURRENT_CONTRACT and verdict in AI_VERDICTS:
        problems.extend(check_marker_evidence(record))

    if verdict in CLOSED and not need("remaining_gap") and not residual_denied(record):
        text = judgment_text(record)
        for match in RESIDUAL.finditer(text):
            if _is_residual_fp(text, match.start(), match.end(), match.group(0)):
                continue
            problems.append(
                f"{cid}: strict: evidence names a residual or incomplete surface "
                f"({match.group(0)!r}) while remaining_gap is empty"
            )
            break

    if verdict not in AI_VERDICTS and not need("ai_admissibility"):
        disclosed = claimed_disclosure(judgment_text(record))
        if disclosed:
            problems.append(
                f"{cid}: strict: evidence claims {disclosed!r} outside the BIC object "
                "and the record never says whether that evidence was admissible"
            )

    if verdict != "FALSE_POSITIVE" and contract_version(record) >= IMPACT_CONTRACT:
        impact = record.get("impact")
        missing = [
            key for key in IMPACT_FIELDS
            if not (isinstance(impact, dict) and isinstance(impact.get(key), str) and impact[key].strip())
        ]
        if missing:
            problems.append(
                f"{cid}: strict: contract records need a substantive "
                + ", ".join(f"impact.{key}" for key in missing) + " (step 2)"
            )

    return problems


def contract_version(record: dict) -> tuple[int, ...]:
    match = CONTRACT_VERSION.match(str(record.get("protocol_version") or "").strip())
    return tuple(int(part) for part in match.groups()) if match else (0,)


def review_signals(record: dict) -> list[str]:
    cid = str(record.get("class_id") or "?")
    verdict = record.get("verdict")
    if not isinstance(verdict, str):
        return []
    text = judgment_text(record)
    signals = []
    disclosed = claimed_disclosure(text)
    if (
        disclosed
        and verdict not in AI_VERDICTS
        and not str(record.get("ai_admissibility") or "").strip()
    ):
        signals.append(
            f"{cid}: signal: evidence claims {disclosed!r} outside the BIC object "
            "and the record never says whether that evidence was admissible"
        )
    if (
        verdict in CLOSED
        and not str(record.get("remaining_gap") or "").strip()
        and not residual_denied(record)
    ):
        for match in RESIDUAL.finditer(text):
            if _is_residual_fp(text, match.start(), match.end(), match.group(0)):
                continue
            signals.append(
                f"{cid}: signal: evidence names a residual or incomplete surface "
                f"({match.group(0)!r}) while remaining_gap is empty"
            )
            break
    return signals


def load_record(text: str) -> dict:
    def unique_pairs(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError(f"duplicate JSON key {key!r}")
            result[key] = value
        return result

    record = json.loads(text, object_pairs_hook=unique_pairs)
    if not isinstance(record, dict):
        raise ValueError("audit record must be a JSON object")
    return record


def _load_ai_markers_module():
    skills_scripts = Path(__file__).resolve().parents[1] / ".agents" / "skills" / "radar-audit" / "scripts"
    if str(skills_scripts) not in sys.path and skills_scripts.is_dir():
        sys.path.insert(0, str(skills_scripts))
    try:
        import ai_markers
        return ai_markers
    except ImportError:
        return None


def _parse_commit_date_iso(headers: str) -> str | None:
    from datetime import datetime, timedelta, timezone
    for prefix in ("author ", "committer "):
        for line in headers.splitlines():
            if line.startswith(prefix):
                m = re.search(r"> (\d+) ([+-]\d{4})$", line)
                if m:
                    epoch, tz = int(m.group(1)), m.group(2)
                    offset = (1 if tz[0] == "+" else -1) * (int(tz[1:3]) * 60 + int(tz[3:]))
                    return datetime.fromtimestamp(epoch, timezone(timedelta(minutes=offset))).isoformat()
    return None


def _parse_header_value(headers: str, key: str) -> str:
    prefix = key + " "
    for line in headers.splitlines():
        if line.startswith(prefix):
            return line[len(prefix):]
    return ""


def check_git_evidence(record: dict, repo: Path) -> list[str]:
    cid = record.get("class_id", "?")
    problems = []
    objects: dict[str, str | None] = {}
    env = {**os.environ, "GIT_NO_LAZY_FETCH": "1", "GIT_NO_REPLACE_OBJECTS": "1"}

    # Collect all referenced SHAs and prefetch them in ONE single `git cat-file --batch` call.
    prefetch: list[str] = []
    for field in ("introducer_sha", "fix_sha", "direct_fix_sha", "atomic_repair_sha"):
        val = record.get(field)
        if isinstance(val, str) and SHA40.fullmatch(val) and val not in prefetch:
            prefetch.append(val)
    for mfield in ("ai_marker", "fix_ai_marker"):
        marker = record.get(mfield)
        if isinstance(marker, dict) and str(marker.get("state", "")).upper() == "PRESENT":
            msha = marker.get("sha")
            if isinstance(msha, str) and SHA40.fullmatch(msha) and msha not in prefetch:
                prefetch.append(msha)

    if prefetch:
        try:
            proc = subprocess.run(
                ["git", "--no-replace-objects", "-C", str(repo), "cat-file", "--batch"],
                input=("\n".join(prefetch) + "\n").encode(), capture_output=True, timeout=30, env=env,
            )
            if proc.returncode == 0:
                data = proc.stdout
                pos = 0
                for sha in prefetch:
                    nl = data.find(b"\n", pos)
                    if nl == -1:
                        break
                    header = data[pos:nl].decode("utf-8", errors="replace")
                    pos = nl + 1
                    fields = header.split()
                    if len(fields) != 3:
                        problems.append(f"{cid}: git: commit {sha} unavailable in {repo}; recover evidence or record the gap")
                        objects[sha] = None
                    elif fields[:2] != [sha, "commit"]:
                        size = int(fields[2])
                        pos += size + 1
                        problems.append(f"{cid}: git: {sha} is not the named commit object")
                        objects[sha] = None
                    else:
                        size = int(fields[2])
                        body = data[pos:pos + size].decode("utf-8", errors="replace")
                        pos += size + 1
                        objects[sha] = body.removesuffix("\n")
        except (OSError, UnicodeError, subprocess.SubprocessError) as exc:
            for sha in prefetch:
                problems.append(f"{cid}: git: cannot read {sha}: {exc}")
                objects[sha] = None

    def read_commit(sha):
        if not isinstance(sha, str) or not SHA40.fullmatch(sha):
            problems.append(f"{cid}: git: expected a full commit SHA, got {sha!r}")
            return None
        if sha in objects:
            return objects[sha]
        try:
            proc = subprocess.run(
                ["git", "--no-replace-objects", "-C", str(repo), "cat-file", "--batch"],
                input=sha + "\n", capture_output=True, text=True, timeout=30, env=env,
            )
        except (OSError, UnicodeError, subprocess.SubprocessError) as exc:
            problems.append(f"{cid}: git: cannot read {sha}: {exc}")
            objects[sha] = None
            return None
        header, _, body = proc.stdout.partition("\n")
        fields = header.split()
        if proc.returncode or len(fields) != 3:
            problems.append(f"{cid}: git: commit {sha} unavailable in {repo}; recover evidence or record the gap")
            objects[sha] = None
        elif fields[:2] != [sha, "commit"]:
            problems.append(f"{cid}: git: {sha} is not the named commit object")
            objects[sha] = None
        else:
            objects[sha] = body.removesuffix("\n")
        return objects[sha]

    intro = record.get("introducer_sha")
    intro_raw = None
    if intro:
        intro_raw = read_commit(intro)
        if intro_raw is not None:
            headers, _, message = intro_raw.partition("\n\n")
            parents = re.findall(r"^parent ([0-9a-f]{40})$", headers, re.M)
            parent = record.get("introducer_parent")
            if parent and parent not in parents:
                problems.append(f"{cid}: git: introducer_parent is not a parent of {intro}")
            if str(record.get("bic_granularity") or "").upper() == "ATOMIC" and len(parents) > 1:
                problems.append(f"{cid}: git: bic_granularity ATOMIC contradicts multi-parent merge commit {intro}")

            # Deterministic causal & identity accuracy checks
            ai_mod = _load_ai_markers_module()
            if ai_mod is not None:
                author_hdr = _parse_header_value(headers, "author")
                committer_hdr = _parse_header_value(headers, "committer")
                commit_date = _parse_commit_date_iso(headers)
                verdict = str(record.get("verdict") or "")

                if verdict == "NOT_AI":
                    pre_ai_ok, _ = check_pre_ai_era_boundary(record)
                    if pre_ai_ok and commit_date and commit_date[:10] >= PRE_AI_ERA_CUTOFF:
                        problems.append(
                            f"{cid}: git: pre_ai_era_boundary contradicts commit {intro} date {commit_date[:10]} (>= {PRE_AI_ERA_CUTOFF})"
                        )
                    claimed_id = str(record.get("identity_class") or "").strip().upper().replace("-", "_")
                    if claimed_id in NAMED_IDENTITIES:
                        actual_id = ai_mod.classify_author_identity(author_hdr, commit_date=commit_date)
                        if actual_id["identity_class"] == "AI_CODER_BOT":
                            problems.append(
                                f"{cid}: git: NOT_AI identity_class {claimed_id} contradicts AI coding agent author on {intro} ({actual_id.get('tool')})"
                            )
                        elif actual_id["identity_class"] == "PLACEHOLDER" and not (actual_id.get("email") or "").endswith(".test"):
                            # Allow verified pre-AI boundary or extended identity recovery (Signed-off-by / committer / same-repo author)
                            recovered_ok = pre_ai_ok and bool(commit_date and commit_date[:10] < PRE_AI_ERA_CUTOFF)
                            if not recovered_ok:
                                try:
                                    import radar_git as _rg
                                    ext_id = _rg.resolve_author_identity_extended(
                                        repo,
                                        {
                                            "identity_class": actual_id["identity_class"],
                                            "author": {"name": actual_id.get("name"), "email": actual_id.get("email"), "date": commit_date},
                                            "committer": {"name": ai_mod._parse_identity_parts(committer_hdr)[0], "email": ai_mod._parse_identity_parts(committer_hdr)[1], "date": commit_date},
                                            "message": message,
                                        },
                                    )
                                    recovered_ok = ext_id["identity_class"] in NAMED_IDENTITIES
                                except Exception:
                                    recovered_ok = False
                            if not recovered_ok:
                                problems.append(
                                    f"{cid}: git: placeholder author on {intro} cannot close as NOT_AI ({actual_id.get('reason')})"
                                )
                        elif claimed_id == "HUMAN_GH_NOREPLY" and "noreply" not in (actual_id.get("email") or "").lower():
                            # Allow if extended identity recovered a GitHub noreply identity
                            recovered_noreply = False
                            try:
                                import radar_git as _rg
                                ext_id = _rg.resolve_author_identity_extended(
                                    repo,
                                    {
                                        "identity_class": actual_id["identity_class"],
                                        "author": {"name": actual_id.get("name"), "email": actual_id.get("email"), "date": commit_date},
                                        "committer": {"name": ai_mod._parse_identity_parts(committer_hdr)[0], "email": ai_mod._parse_identity_parts(committer_hdr)[1], "date": commit_date},
                                        "message": message,
                                    },
                                )
                                recovered_noreply = ext_id["identity_class"] == "HUMAN_GH_NOREPLY"
                            except Exception:
                                recovered_noreply = False
                            if not recovered_noreply:
                                problems.append(
                                    f"{cid}: git: identity_class HUMAN_GH_NOREPLY does not match author email on {intro}"
                                )

                if verdict in AI_VERDICTS:
                    marker = record.get("ai_marker")
                    if isinstance(marker, dict) and str(marker.get("state", "")).upper() == "PRESENT" and marker.get("source", "commit") == "commit":
                        scanned = ai_mod.scan_commit(author=author_hdr, committer=committer_hdr, message=message, commit_date=commit_date)
                        anachronistic = [h for h in scanned if h.get("date_plausible") is False]
                        plausible_attr = [h for h in scanned if h.get("attributable")]
                        if anachronistic and not plausible_attr:
                            problems.append(
                                f"{cid}: git: ai_marker on {intro} is anachronistic ({anachronistic[0].get('warning')})"
                            )
                    if isinstance(record.get("universal_ai_squash"), dict):
                        try:
                            import radar_git as _rg
                            a_name, a_email = ai_mod._parse_identity_parts(author_hdr)
                            c_name, c_email = ai_mod._parse_identity_parts(committer_hdr)
                            scanned_u = ai_mod.scan_commit(author=author_hdr, committer=committer_hdr, message=message, commit_date=commit_date)
                            sq = _rg.analyze_squash_commit({
                                "parents": parents,
                                "subject": message.splitlines()[0] if message else "",
                                "message": message,
                                "author": {"name": a_name, "email": a_email, "date": commit_date},
                                "committer": {"name": c_name, "email": c_email, "date": commit_date},
                                "identity_class": ai_mod.classify_author_identity(author_hdr, commit_date=commit_date)["identity_class"],
                                "attributable_markers": [h for h in scanned_u if h.get("attributable")],
                                "trailers": [],
                            })
                            if not sq["universal_ai_coverage"]:
                                problems.append(
                                    f"{cid}: git: universal_ai_squash on {intro} is not supported by universal member AI coverage ({sq['member_blocks_with_ai']}/{sq['member_blocks_count']})"
                                )
                        except Exception:
                            pass
                    # Reject commits that exclusively touch non-attributable repo AI config files (e.g. CLAUDE.md, .cursorrules)
                    try:
                        dt_proc = subprocess.run(
                            ["git", "--no-replace-objects", "-C", str(repo), "diff-tree", "-r", "--root",
                             "--no-commit-id", "--name-only", intro],
                            capture_output=True, text=True, timeout=15, env=env,
                        )
                        if dt_proc.returncode == 0:
                            changed_files = [ln.strip() for ln in dt_proc.stdout.splitlines() if ln.strip()]
                            if changed_files and all(ai_mod.is_non_attributable_config_path(p) for p in changed_files):
                                problems.append(
                                    f"{cid}: git: introducer_sha {intro} only modifies non-attributable repo AI config files ({changed_files})"
                                )
                    except (OSError, subprocess.SubprocessError):
                        pass

    for fix_field in ("fix_sha", "direct_fix_sha", "atomic_repair_sha"):
        fix_sha = record.get(fix_field)
        if fix_sha:
            read_commit(fix_sha)
            if intro and fix_sha == intro:
                problems.append(f"{cid}: git: introducer_sha equals {fix_field} ({intro})")

    def read_notes(sha: str) -> str:
        try:
            refs_proc = subprocess.run(
                ["git", "--no-replace-objects", "-C", str(repo), "for-each-ref", "--format=%(refname)", "refs/notes"],
                capture_output=True, text=True, timeout=10, env=env,
            )
            if refs_proc.returncode != 0:
                return ""
            chunks: list[str] = []
            for ref in refs_proc.stdout.splitlines():
                ref = ref.strip()
                if not ref:
                    continue
                n_proc = subprocess.run(
                    ["git", "--no-replace-objects", "-C", str(repo), "notes", f"--ref={ref}", "show", sha],
                    capture_output=True, text=True, timeout=10, env=env,
                )
                if n_proc.returncode == 0 and n_proc.stdout.strip():
                    chunks.append(n_proc.stdout)
            return "\n".join(chunks)
        except (OSError, subprocess.SubprocessError):
            return ""

    return problems + check_marker_evidence(record, read_commit, read_notes=read_notes)


def check_marker_evidence(record: dict, read_commit=None, *, read_notes=None) -> list[str]:
    """Check marker bindings and, when a checkout is supplied, the quoted commit text."""
    cid = str(record.get("class_id") or "?")
    intro = record.get("introducer_sha")
    problems = []
    if contract_version(record) >= CURRENT_CONTRACT and record.get("verdict") in AI_VERDICTS and record.get("ai_on_bic") is not True:
        problems.append(f"{cid}: ai_on_bic must be true for a current AI attribution")
    for field in ("ai_marker", "fix_ai_marker"):
        marker = record.get(field)
        required = field == "ai_marker" and record.get("ai_on_bic") is True
        if not isinstance(marker, dict):
            if required:
                problems.append(f"{cid}: git: ai_on_bic requires an ai_marker with sha and quote")
            continue
        if str(marker.get("state", "")).upper() != "PRESENT":
            if required:
                problems.append(f"{cid}: git: ai_on_bic requires a PRESENT ai_marker")
            continue
        sha = marker.get("sha")
        targets = [intro] if field == "ai_marker" else [
            record.get(k) for k in ("fix_sha", "direct_fix_sha", "atomic_repair_sha")
        ] + sha_list(record.get("fix_shas"))
        if not sha or sha not in targets:
            problems.append(f"{cid}: git: {field}.sha must name its {'BIC' if field == 'ai_marker' else 'fix'} object")
            continue
        quote = marker.get("quote")
        if not isinstance(quote, str) or not quote.strip():
            problems.append(f"{cid}: git: {field} requires an exact quote")
            continue
        source = marker.get("source", "commit")
        if source == "first_party":
            if not re.match(r"^https?://", str(marker.get("url") or "")) or not record.get("ai_admissibility"):
                problems.append(f"{cid}: git: first_party marker needs url and ai_admissibility; verify the saved source separately")
            continue
        if source != "commit":
            problems.append(f"{cid}: git: {field}.source must be commit or first_party")
            continue
        if read_commit is None:
            continue
        raw = read_commit(sha)
        if raw is not None:
            headers, _, message = raw.partition("\n\n")
            identity = "\n".join(line for line in headers.splitlines() if line.startswith(("author ", "committer ")))
            if quote not in identity and quote not in message:
                note_text = read_notes(sha) if read_notes is not None else ""
                if not note_text or quote not in note_text:
                    problems.append(f"{cid}: git: {field} quote is absent from commit {sha}")
    return problems


def check_text(text: str, strict: bool = False, repo: Path | None = None) -> list[str]:
    try:
        record = load_record(text)
    except ValueError as exc:
        return [str(exc)]
    problems = check_record(record)
    if strict:
        problems += check_record_strict(record)
    if repo is not None:
        problems += check_git_evidence(record, repo)
    return problems


def check_path(path: Path, strict: bool = False, repo: Path | None = None) -> list[str]:
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        return [f"{path}: {exc}"]
    return [f"{path}: {item}" for item in check_text(text, strict, repo)]


def schema_spec() -> dict:
    """Machine-readable audit record contract generated directly from the live gate constants."""
    return {
        "protocol_version": CURRENT_PROTOCOL,
        "verdicts": {
            "closed": sorted(CLOSED),
            "ai": sorted(AI_VERDICTS),
            "open": sorted(OPEN),
        },
        "vocabularies": {
            "advisory_disposition": sorted(DISPOSITIONS),
            "dead_dispositions": sorted(DEAD_DISPOSITIONS),
            "bic_granularity": sorted(GRANULARITIES),
            "landing_basis": sorted(LANDING_BASIS),
            "fix_granularity": sorted(FIX_GRANULARITIES),
            "ai_marker.state": sorted(MARKER_STATES),
            "fix_ai_marker.state": sorted(FIX_MARKER_STATES),
            "false_positive_ground": sorted(FP_GROUNDS),
            "false_positive_ground_legacy_rejected": ["EVIDENCE_INSUFFICIENT"],
            "identity_class": sorted(IDENTITY_CLASSES),
            "identity_class_named_threshold": sorted(NAMED_IDENTITIES),
            "disclosure_convention": sorted(DISCLOSURE_STATES),
            "pre_ai_era_boundary.evidence_type": sorted(PRE_AI_EVIDENCE_TYPES),
            "no_bic_reason": sorted(NO_BIC_REASONS),
            "evidence_gap_category": sorted(EVIDENCE_GAP_CATEGORIES),
            "withdrawal_review.assessment": ["claim_refuted", "identifier_only", "undetermined"],
            "marker.source": ["commit", "first_party"],
        },
        "required_fields": {
            "all_strict": [
                "class_id", "protocol_version", "verdict", "advisory_ids",
                "advisory_disposition", "advisory_aliases", "fix_ai_marker",
            ],
            "non_false_positive": [
                "impact.affected", "impact.prerequisites", "impact.effect",
                "bic_granularity", "fix_granularity",
                "prose (one of reasoning, bug_semantics, evidence, flaw_origin)",
            ],
            "closed": ["flip_condition"],
            "ai_verdicts": ["introducer_sha (40-hex)", "ai_on_bic (true)", "ai_marker (PRESENT, sha == introducer_sha, exact quote)"],
            "not_ai": ["identity_class (HUMAN or HUMAN_GH_NOREPLY)", "disclosure_convention", "ai_marker (ABSENT or ANNOTATION_ONLY)"],
            "false_positive": [
                "false_positive_ground", "introducer_sha=null", "bic_granularity=null",
                "fix_sha=null", "fix_granularity=null", "ai_on_bic omitted/null",
                "no PRESENT ai_marker or fix_ai_marker",
            ],
            "open_gap": ["remaining_gap", "ai_marker (non-null, e.g. {\"state\": \"UNKNOWN\"})"],
            "dead_alias": ["withdrawal_review[UPPER_ID] with issuer, date (ISO or null), reason, replaced_by, assessment, case_effect, sources[{url, sha256}]"],
            "conditional": {
                "SQUASH_DECOMPOSED": ["decomposed_shas (40-hex list)", "landing_commit (40-hex) or landing_note (>=20 chars)"],
                "AGGREGATE_MEMBERS_UNREACHABLE": ["decomposition_probe (>=20 chars)"],
                "NON_GIT_BOUNDARY": ["introducer_sha=null"],
                "ATOMIC": ["landing_commit != introducer_sha (use null when on default branch)"],
                "CARRIER_BUNDLE": ["atomic_repair_sha (40-hex)"],
                "NO_FIX_OBJECT": ["unpatched.confirmed=true", "unpatched.potential_fix.approach", "unpatched.potential_fix.rationale", "fix_sha=null"],
                "present_fix_ai_marker_on_non_ai": ["ai_admissibility"],
                "first_party_marker": ["url (https://...)", "ai_admissibility"],
            },
        },
        "typed_optional_fields": {
            "affected_versions": "list[str]",
            "fixed_versions": "list[str]",
            "minimum_fix_set": "list[40-hex sha]",
            "fix_shas": "list[40-hex sha]",
            "residual_triage": {"decision": "NOT-RESIDUAL", "basis": "str (>=20 chars)"},
            "pre_ai_era_boundary": {"earliest_observed_date": "ISO date < 2022-06-01", "evidence_type": "PRE_AI_EVIDENCE_TYPES", "basis": "str (>=20 chars)"},
            "universal_ai_squash": {"member_count": "int (>=2)", "ai_marked_members": "int (== member_count)", "quote": "str"},
            "no_bic_reason": "EXTERNAL_REGISTRY_COMPROMISE | NON_SOURCE_ARTIFACT_TAMPERING",
            "evidence_gap_category": "one of EVIDENCE_GAP_CATEGORIES (open verdicts only)",
        },
        "verdict_rules": VERDICT_RULES_TEXT,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description='Fact gates for a causal-research record')
    parser.add_argument("paths", nargs="*", type=Path)
    parser.add_argument("--stdin", action="store_true")
    parser.add_argument("--schema", action="store_true", help="print the machine-readable record contract and exit")
    parser.add_argument("--repo", type=Path, help="verify commit marker quotes and parent links in this local clone (no fetch)")
    parser.add_argument(
        "--strict",
        action="store_true",
        help="also check the current audit-contract fields",
    )
    args = parser.parse_args()
    if args.schema:
        print(json.dumps(schema_spec(), indent=2, sort_keys=True))
        return 0
    if not args.stdin and not args.paths:
        parser.error("supply record paths, --stdin, or --schema")
    problems: list[str] = []
    if args.stdin:
        problems.extend(check_text(sys.stdin.read(), args.strict, args.repo))
    for path in args.paths:
        problems.extend(check_path(path, args.strict, args.repo))
    for line in problems:
        print(line, file=sys.stderr)
    if problems:
        print(f"{len(problems)} gate failure(s)", file=sys.stderr)
        return 1
    print("ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
