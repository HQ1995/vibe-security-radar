"""Property-based regression tests for preflight, code evidence, link check, cache, and repo lint.

Covers historical bug fixes PB-33 through PB-42 and PB-50 through PB-74 across:
- scripts/site_preflight.py (and coupled publish_tp_ledger prose helpers)
- scripts/build_missing_code_evidence.py
- scripts/check_advisory_links.py
- scripts/verify_cache.py
- scripts/repo_lint.py
"""
from __future__ import annotations

import copy
import hashlib
import io
import json
import subprocess
import sys
import tempfile
from pathlib import Path
from unittest.mock import patch
from urllib.error import HTTPError, URLError

from hypothesis import assume, given, settings, strategies as st

ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import audit_record_gates
import build_missing_code_evidence as bme
import check_advisory_links as cal
import publish_tp_ledger as ptl
import repo_lint
import site_preflight as sp
import verify_cache


# ---------------------------------------------------------------------------
# Shared Hypothesis strategies & helpers
# ---------------------------------------------------------------------------

HEX_LOWER = "0123456789abcdef"
HEX_ALL = "0123456789abcdefABCDEF"
GHSA_ALPHABET = "23456789cfghjmpqrvwx"
CJK_CHARS = "中文测试代码安全漏洞修复验证示例"

st_sha40 = st.text(alphabet=HEX_LOWER, min_size=40, max_size=40)
st_sha40_anycase = st.text(alphabet=HEX_ALL, min_size=40, max_size=40)

# Clean English vocabulary that never collides with AUDIT_IDENTIFIER_RE,
# INTERNAL_PROSE_RE, AUDIT_SHORTHAND_RE, FORBIDDEN_READER_COPY_RE, or CJK_RE.
CLEAN_WORDS = (
    "handler",
    "parser",
    "request",
    "boundary",
    "validation",
    "rejects",
    "untrusted",
    "input",
    "before",
    "running",
    "network",
    "command",
    "router",
    "checks",
    "header",
    "policy",
    "strictly",
    "blocks",
    "traversal",
    "payload",
    "service",
    "module",
    "strips",
    "invalid",
    "entries",
    "safely",
    "limits",
    "output",
    "token",
    "session",
    "server",
    "client",
    "schema",
    "verifies",
    "query",
    "parameter",
    "buffer",
    "length",
    "properly",
    "enforces",
)

st_clean_word = st.sampled_from(CLEAN_WORDS)
st_cjk_str = st.text(alphabet=CJK_CHARS, min_size=1, max_size=8)


def _perturb_case(text: str, mask: int) -> str:
    out: list[str] = []
    for i, ch in enumerate(text):
        if ch.isalpha():
            out.append(ch.upper() if (mask >> (i % 30)) & 1 else ch.lower())
        else:
            out.append(ch)
    return "".join(out)


@st.composite
def st_cve_id(draw) -> str:
    year = draw(st.integers(min_value=2020, max_value=2026))
    serial = draw(st.integers(min_value=1000, max_value=999999))
    return f"CVE-{year}-{serial}"


@st.composite
def st_ghsa_id(draw) -> str:
    g1 = draw(st.text(alphabet=GHSA_ALPHABET, min_size=4, max_size=4))
    g2 = draw(st.text(alphabet=GHSA_ALPHABET, min_size=4, max_size=4))
    g3 = draw(st.text(alphabet=GHSA_ALPHABET, min_size=4, max_size=4))
    return f"GHSA-{g1}-{g2}-{g3}"


st_official_id = st.one_of(st_cve_id(), st_ghsa_id())


@st.composite
def st_repo(draw) -> str:
    slug = st.text(alphabet="abcdefghijklmnopqrstuvwxyz0123456789", min_size=2, max_size=10)
    return f"{draw(slug)}/{draw(slug)}"


@st.composite
def st_clean_sentence(draw, min_words: int = 6, max_words: int = 12) -> str:
    words = draw(st.lists(st_clean_word, min_size=min_words, max_size=max_words))
    ending = draw(st.sampled_from((".", "!", "?")))
    text = " ".join(words).capitalize() + ending
    assume(len(text) >= 24)
    return text


@st.composite
def st_rel_src_path(draw) -> str:
    seg = st.text(alphabet="abcdefghijklmnopqrstuvwxyz0123456789_", min_size=2, max_size=8)
    parts = draw(st.lists(seg, min_size=1, max_size=2))
    name = draw(seg)
    ext = draw(st.sampled_from((".py", ".ts", ".js", ".go", ".rs")))
    return "/".join([*parts, name + ext])


def _make_valid_case(
    case_id: str = "GHSA-2222-3333-4444",
    repo: str = "acme/widget",
    cand_sha: str = "a" * 40,
    fix_sha: str = "b" * 40,
    *,
    aliases: list[str] | None = None,
    publication_status: str = "confirmed",
) -> dict:
    gates = {key: "PASS" for key in ptl.DEFAULT_GATES}
    if publication_status == "provisional":
        gates["release"] = "UNKNOWN"
    elif publication_status == "qualified":
        gates["release"] = "NARROW"
    return {
        "case_id": case_id,
        "aliases": list(aliases or []),
        "repository": repo,
        "repository_metadata": {"full_name": repo, "language": "Python"},
        "contribution_class": "AI_DIRECT_ROOT",
        "candidate_set": [cand_sha],
        "minimum_fix_set": [fix_sha],
        "publication_status": publication_status,
        "publication_issues": [],
        "advisory_url": (
            f"https://github.com/advisories/{case_id}"
            if case_id.upper().startswith("GHSA-")
            else f"https://www.cve.org/CVERecord?id={case_id}"
        ),
        "gates": gates,
        "vulnerable_release": {"version": "1.0.0"},
        "fixed_release": {"version": "1.0.1"},
        "published_at": "2026-06-15",
        "description": "The server handler failed to validate incoming request paths properly.",
        "mechanism": "Untrusted path input crossed the validation boundary without sanitization.",
        "fix_authorship": {
            "classification": "no_ai_marker",
            "families": [],
            "fixes": [
                {
                    "sha": fix_sha,
                    "classification": "no_ai_marker",
                    "author": {"name": "Jane Maintainer", "email": "jane@example.com"},
                }
            ],
        },
        "code_evidence": {
            "summary": "The AI-assisted change omitted path validation before opening files.",
            "candidate_url": f"https://github.com/{repo}/commit/{cand_sha}",
            "fix_url": f"https://github.com/{repo}/commit/{fix_sha}",
            "steps": [
                {
                    "title": "AI change",
                    "detail": "The AI-assisted change added a route without checking path segments.",
                },
                {
                    "title": "Fix",
                    "detail": "The later security patch validates normalized paths before reading.",
                },
            ],
            "display_hunks": [
                {
                    "file": "src/handler.py",
                    "role": "candidate",
                    "code": "@@ -1,1 +1,1 @@\n-safe_open(path)\n+raw_open(path)",
                    "annotation": "The AI-assisted change replaced safe loading with unchecked file access.",
                },
                {
                    "file": "src/handler.py",
                    "role": "fix",
                    "code": "@@ -1,1 +1,1 @@\n-raw_open(path)\n+safe_open(normalize(path))",
                    "annotation": "The AI-assisted fix restores normalized path checks before file access.",
                },
            ],
        },
    }


def _make_witness(cases: list[dict]) -> dict:
    objects = sorted(
        [
            {
                "case_id": str(case["case_id"]).upper(),
                "sha": str(sha).lower(),
                "repository": case["repository"],
                "object_type": "commit",
            }
            for case in cases
            for sha in (case.get("minimum_fix_set") or [])
        ],
        key=lambda r: (r["case_id"], r["sha"]),
    )
    # Deduplicate in case a single case had duplicate SHAs in tests
    unique_objs: list[dict] = []
    seen: set[tuple[str, str]] = set()
    for obj in objects:
        k = (obj["case_id"], obj["sha"])
        if k not in seen:
            seen.add(k)
            unique_objs.append(obj)
    digest = hashlib.sha256(
        json.dumps(unique_objs, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()
    return {
        "schema_version": 1,
        "verified_at": "2026-10-01",
        "verification_method": sp.OFFLINE_WITNESS_VERIFICATION_METHOD,
        "live_verification_method": sp.LIVE_WITNESS_VERIFICATION_METHOD,
        "objects": unique_objs,
        "objects_sha256": digest,
    }


def _make_empty_roles_manifest() -> dict:
    return {
        "schema_version": 1,
        "artifact_kind": "code_evidence_required_roles",
        "roles": [],
        "role_count": 0,
        "roles_sha256": hashlib.sha256(b"").hexdigest(),
    }


def _make_valid_adjudications() -> dict:
    return {
        "schema_version": 1,
        "adjudications": [
            {"cve_id": "CVE-2026-9999999", "label": "AI_CAUSAL", "aliases": []}
        ],
    }


def _make_valid_eval_bundle(cases: list[dict]) -> tuple[dict, dict]:
    counts = {s: 0 for s in sp.PUBLICATION_STATUSES}
    for case in cases:
        st_val = case.get("publication_status")
        if st_val in counts:
            counts[st_val] += 1
    payload = {
        "cases": cases,
        "snapshot": {
            "case_count": len(cases),
            "unknown_publication_dates": 0,
            "confirmed_cases": counts["confirmed"],
            "qualified_cases": counts["qualified"],
            "provisional_cases": counts["provisional"],
            "ledger_reviewed": len(cases),
            "ledger_in_progress": 0,
            "ledger_not_started": 0,
            "ledger_total": len(cases),
        },
    }
    kwargs = {
        "allowlist": {},
        "fix_object_witness": _make_witness(cases),
        "publication_adjudications": _make_valid_adjudications(),
        "evidence_fetch_overrides": {},
        "evidence_required_roles": _make_empty_roles_manifest(),
        "publication_overrides": {},
    }
    return payload, kwargs


def _eval_isolated(payload: dict, kwargs: dict) -> tuple[list[str], list[str], dict]:
    with patch.object(sp, "GENERATED_CODE_EVIDENCE", Path("/nonexistent/generated-code-evidence.json")):
        return sp.evaluate(payload, **kwargs)


class _FakeHTTPResponse:
    def __init__(self, url: str, body: bytes = b"", status: int = 200):
        self._url = url
        self._body = body
        self.status = status

    def geturl(self) -> str:
        return self._url

    def read(self, n: int = -1) -> bytes:
        return self._body[:n] if n >= 0 else self._body

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False


def _make_http_error(code: int, url: str = "https://example.com", headers: dict | None = None) -> HTTPError:
    return HTTPError(url, code, f"HTTP {code}", hdrs=headers or {}, fp=io.BytesIO(b""))


# ===========================================================================
# Section C & D: site_preflight (+ coupled publish_tp_ledger prose) PB-33..PB-42
# ===========================================================================


@settings(deadline=None, max_examples=50)
@given(
    file_path=st_rel_src_path(),
    other_file=st_rel_src_path(),
    cand_lines=st.lists(
        st.text(alphabet="abcdefghijklmnopqrstuvwxyz0123456789_()", min_size=4, max_size=20),
        min_size=1,
        max_size=4,
    ),
    fix_lines=st.lists(
        st.text(alphabet="abcdefghijklmnopqrstuvwxyz0123456789_()", min_size=4, max_size=20),
        min_size=1,
        max_size=4,
    ),
    extra_header=st.booleans(),
    slice_sub=st.booleans(),
    mode=st.sampled_from(("cand_only", "fix_only", "ambiguous", "before_after", "neither_add_only", "neither_headers_only")),
)
def test_pb33_comparison_hunk_role_matching_and_ambiguity(
    file_path: str,
    other_file: str,
    cand_lines: list[str],
    fix_lines: list[str],
    extra_header: bool,
    slice_sub: bool,
    mode: str,
) -> None:
    """PB-33 (a8f62f440db): comparison_hunk_role ignores diff headers, rejects ambiguity, and detects before_after."""
    # Guarantee disjoint non-substring bodies between candidate and fix
    cand_body = [f"CAND_TOK_{i}_{ln}" for i, ln in enumerate(cand_lines)]
    fix_body = [f"FIX_TOK_{i}_{ln}" for i, ln in enumerate(fix_lines)]

    def _fmt(lines: list[str], prefix: str, with_git_headers: bool) -> str:
        hdr = (
            [f"diff --git a/{file_path} b/{file_path}", "index 1111111..2222222 100644", f"--- a/{file_path}", f"+++ b/{file_path}"]
            if with_git_headers
            else []
        )
        hdr.append("@@ -1,2 +1,2 @@")
        return "\n".join(hdr + [prefix + ln for ln in lines])

    cand_hunk = {"file": file_path, "code": _fmt(cand_body, "+", extra_header)}
    fix_hunk = {"file": file_path, "code": _fmt(fix_body, "+", not extra_header)}

    if mode == "cand_only":
        chosen = cand_body[:1] if slice_sub else cand_body
        comp = {"file": file_path, "code": _fmt(chosen, "-", not extra_header)}
        evidence = {"candidate_hunks": [cand_hunk], "fix_hunks": [fix_hunk]}
        assert sp.comparison_hunk_role(evidence, comp) == "candidate"

    elif mode == "fix_only":
        chosen = fix_body[:1] if slice_sub else fix_body
        comp = {"file": file_path, "code": _fmt(chosen, " ", extra_header)}
        evidence = {"candidate_hunks": [cand_hunk], "fix_hunks": [fix_hunk]}
        assert sp.comparison_hunk_role(evidence, comp) == "fix"

    elif mode == "ambiguous":
        shared_code = "\n".join(["@@ -1,2 +1,2 @@", f"-{cand_body[0]}", f"+{cand_body[0]}"])
        evidence = {
            "candidate_hunks": [{"file": file_path, "code": shared_code}],
            "fix_hunks": [{"file": file_path, "code": shared_code}],
        }
        assert sp.comparison_hunk_role(evidence, {"file": file_path, "code": shared_code}) is None

    elif mode == "before_after":
        assume(other_file != file_path)
        comp = {
            "file": other_file,
            "code": "@@ -1,1 +1,1 @@\n-OTHER_BEFORE_LINE\n+OTHER_AFTER_LINE",
        }
        evidence = {"candidate_hunks": [cand_hunk], "fix_hunks": [fix_hunk]}
        assert sp.comparison_hunk_role(evidence, comp) == "before_after"

    elif mode == "neither_add_only":
        comp = {
            "file": file_path,
            "code": "--- a/file\n+++ b/file\n@@ -1,1 +1,1 @@\n+UNRELATED_ADD_ONLY",
        }
        evidence = {"candidate_hunks": [cand_hunk], "fix_hunks": [fix_hunk]}
        assert sp.comparison_hunk_role(evidence, comp) is None

    else:
        comp = {
            "file": file_path,
            "code": f"--- a/{file_path}\n+++ b/{file_path}\n@@ -1,1 +1,1 @@",
        }
        evidence = {"candidate_hunks": [cand_hunk], "fix_hunks": [fix_hunk]}
        assert sp.comparison_hunk_role(evidence, comp) is None


@settings(deadline=None, max_examples=50)
@given(
    prefix=st_clean_sentence(min_words=4, max_words=6),
    decimal_tok=st.text(alphabet="0123456789", min_size=7, max_size=39),
    hex_word=st.text(alphabet="abcdefABCDEF", min_size=7, max_size=39),
    short_digits=st.text(alphabet="0123456789", min_size=1, max_size=15),
    short_letters=st.text(alphabet="abcdefABCDEF", min_size=1, max_size=15),
    full_sha=st_sha40_anycase,
    alias_suffix=st.text(alphabet="abcdefghijklmnopqrstuvwxyz0123456789", min_size=1, max_size=12),
    enum_prefix=st.sampled_from(("AI", "CAUSAL", "EVIDENCE", "PARTIALLY", "UNANALYZED", "NOT", "FALSE")),
    enum_tail=st.text(alphabet="ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_", min_size=1, max_size=10),
    pr_num=st.integers(min_value=1, max_value=99999),
    case_mask=st.integers(min_value=0, max_value=(1 << 20) - 1),
)
def test_pb34_audit_identifier_re_and_reader_copy_no_false_positives(
    prefix: str,
    decimal_tok: str,
    hex_word: str,
    short_digits: str,
    short_letters: str,
    full_sha: str,
    alias_suffix: str,
    enum_prefix: str,
    enum_tail: str,
    pr_num: int,
    case_mask: int,
) -> None:
    """PB-34 (uncommitted site_preflight.py): AUDIT_IDENTIFIER_RE spares pure decimals & hex words, catches SHAs/enums/PRs."""
    stem = prefix[:-1]  # strip ending punctuation

    # (a) Pure 7..39 digit decimal & (b) Pure 7..39 hex-letter word -> NO match, NO reader_copy_errors
    dec_sentence = f"{stem} code {decimal_tok}."
    word_sentence = f"{stem} value {hex_word}."
    assert sp.AUDIT_IDENTIFIER_RE.search(dec_sentence) is None
    assert sp.AUDIT_IDENTIFIER_RE.search(word_sentence) is None
    assert sp.reader_copy_errors(dec_sentence) == []
    assert sp.reader_copy_errors(word_sentence) == []

    # (c) Mixed digit+letter 7..39 short SHA -> MUST match
    mixed_sha = short_digits + short_letters
    if len(mixed_sha) < 7:
        mixed_sha = mixed_sha + "a1b2c3"[: 7 - len(mixed_sha)]
    mixed_sha = mixed_sha[:39]
    mixed_sentence = f"{stem} commit {mixed_sha}."
    assert sp.AUDIT_IDENTIFIER_RE.search(mixed_sentence) is not None
    assert any("internal identifiers" in e for e in sp.reader_copy_errors(mixed_sentence))

    # (d) Exact 40-char hex SHA -> MUST match
    sha40_sentence = f"{stem} commit {full_sha}."
    assert sp.AUDIT_IDENTIFIER_RE.search(sha40_sentence) is not None
    assert any("internal identifiers" in e for e in sp.reader_copy_errors(sha40_sentence))

    # (e) alias-*, BIC, carrier, status enums -> MUST match
    for ident in (
        _perturb_case(f"alias-{alias_suffix}", case_mask),
        _perturb_case("BIC", case_mask),
        _perturb_case("carrier", case_mask),
        _perturb_case(f"{enum_prefix}_{enum_tail}", case_mask),
    ):
        bad = f"{stem} tag {ident}."
        assert sp.AUDIT_IDENTIFIER_RE.search(bad) is not None
        assert any("internal identifiers" in e for e in sp.reader_copy_errors(bad))

    # (f) PR #N -> flagged by reader_copy_errors
    pr_sentence = f"{stem} in PR #{pr_num}."
    assert any("internal identifiers" in e for e in sp.reader_copy_errors(pr_sentence))


@settings(deadline=None, max_examples=40)
@given(
    base_sentence=st_clean_sentence(min_words=5, max_words=9),
    forbidden_term=st.sampled_from((
        "ai candidate",
        "ai-candidate",
        "candidate change",
        "candidate-change",
        "candidate commit",
        "candidate-commit",
        "candidate fix",
        "candidate-fix",
        "candidate hunk",
        "candidate-hunk",
        "ai-assisted vulnerable code",
    )),
    noncanonical_term=st.sampled_from((
        "ai authored change",
        "ai-authored change",
        "ai authored fix",
        "ai-authored fix",
    )),
    canonical_term=st.sampled_from(("AI-assisted change", "AI-assisted fix")),
    case_mask=st.integers(min_value=0, max_value=(1 << 25) - 1),
    target_slot=st.sampled_from(("mechanism", "summary", "annotation")),
)
def test_pb35_forbidden_and_noncanonical_reader_copy(
    base_sentence: str,
    forbidden_term: str,
    noncanonical_term: str,
    canonical_term: str,
    case_mask: int,
    target_slot: str,
) -> None:
    """PB-35 (uncommitted, d7b5500fa89): Forbidden candidate copy fails everywhere; non-canonical labels gated by strict_labels."""
    stem = base_sentence[:-1]
    bad_phrase = _perturb_case(forbidden_term, case_mask)
    noncanon_phrase = _perturb_case(noncanonical_term, case_mask)

    bad_text = f"The {bad_phrase} {stem.lower()}."
    noncanon_text = f"The {noncanon_phrase} {stem.lower()}."
    good_text = f"The {canonical_term} {stem.lower()}."

    # Forbidden term fails regardless of strict_labels
    assert any("forbidden reader term" in e for e in sp.reader_copy_errors(bad_text, strict_labels=True))
    assert any("forbidden reader term" in e for e in sp.reader_copy_errors(bad_text, strict_labels=False))

    # Non-canonical AI-authored label fails iff strict_labels=True
    assert any("forbidden reader term" in e for e in sp.reader_copy_errors(noncanon_text, strict_labels=True))
    assert sp.reader_copy_errors(noncanon_text, strict_labels=False) == []

    # Canonical labels always pass
    assert sp.reader_copy_errors(good_text, strict_labels=True) == []

    # evaluate() catches forbidden copy in mechanism, code_evidence.summary, and display_hunks[i].annotation
    case = _make_valid_case()
    if target_slot == "mechanism":
        case["mechanism"] = bad_text
    elif target_slot == "summary":
        case["code_evidence"]["summary"] = bad_text
    else:
        case["code_evidence"]["display_hunks"][0]["annotation"] = bad_text
    payload, kwargs = _make_valid_eval_bundle([case])
    errors, _, _ = _eval_isolated(payload, kwargs)
    assert any("forbidden reader copy" in e for e in errors)


@settings(deadline=None, max_examples=50)
@given(
    sentences=st.lists(st_clean_sentence(min_words=4, max_words=8), min_size=2, max_size=5),
    limit=st.integers(min_value=1, max_value=260),
    shorthand_keys=st.lists(
        st.sampled_from(("sink", "source", "guard", "cand", "fix", "first_write", "guard_added", "introduced_at")),
        min_size=0,
        max_size=3,
    ),
    sep=st.sampled_from((":", "=")),
    terminal=st.sampled_from((".", "!", "?", '."', ".)", ".]")),
)
def test_pb36_clip_sentence_complete_prose_shorthand_and_summary_overlay(
    sentences: list[str],
    limit: int,
    shorthand_keys: list[str],
    sep: str,
    terminal: str,
) -> None:
    """PB-36 (034675360dd): clip_sentence never cuts mid-word; audit shorthand >=2 & incomplete copy are rejected."""
    joined = "   ".join(sentences)
    normalized = " ".join(joined.split())
    clipped = sp.clip_sentence(joined, limit)

    # clip_sentence invariants
    assert len(clipped) <= limit
    assert normalized.startswith(clipped)
    if len(normalized) <= limit:
        assert clipped == normalized
    else:
        assert clipped == "" or clipped[-1] in ".!?"
    # Idempotence
    assert sp.clip_sentence(clipped, limit) == clipped

    # has_audit_shorthand exact threshold (>= 2)
    shorthand_line = " ".join(f"{k}{sep} val" for k in shorthand_keys)
    prose_with_shorthand = f"The parser checked {shorthand_line} safely."
    assert sp.has_audit_shorthand(prose_with_shorthand) is (len(shorthand_keys) >= 2)

    # complete_prose: single-line punctuated vs unpunctuated vs multiline
    stem = sentences[0][:-1]
    assert sp.complete_prose(stem + terminal) is True
    assert sp.complete_prose(stem) is False
    assert sp.complete_prose(f"{stem}\n{sentences[1][:-1]}") is True
    if len(shorthand_keys) >= 2:
        assert sp.complete_prose(prose_with_shorthand) is False

    # ai_summary_overlay(canonical=True) rejects incomplete canonical summary & falls back to overlay
    curated = "The AI-assisted change omitted input validation on request headers."
    case = {
        "case_id": "CVE-2026-11111",
        "aliases": [],
        "class_id": "alias-pb36",
        "code_evidence": {"summary": stem},  # incomplete (no terminal punctuation)
    }
    overlays = ptl.Overlays(summaries={"CVE-2026-11111": curated})
    assert ptl.ai_summary_overlay(case, overlays, canonical=True) is True
    assert case["code_evidence"]["summary"] == curated


@settings(deadline=None, max_examples=50)
@given(
    base=st_clean_sentence(min_words=5, max_words=9),
    lead_char=st.sampled_from("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_"),
    kw=st.sampled_from(("cand", "fix", "sink", "source", "guard")),
    internal_marker=st.sampled_from((
        "cand=abc",
        "fix=abc",
        "sink=abc",
        "source=abc",
        "guard=abc",
        "ai=['claude']",
        "/tmp/work/file.py",
        "class_id",
        "decomposed_shas",
        "bug_semantics",
        "introduced_with_feature",
        "alias-abcdef12",
        "phantom sha",
        "fetch_error",
        "Traceback (most recent call last)",
    )),
    case_mask=st.integers(min_value=0, max_value=(1 << 25) - 1),
)
def test_pb37_internal_prose_re_compounds_and_tracebacks(
    base: str,
    lead_char: str,
    kw: str,
    internal_marker: str,
    case_mask: int,
) -> None:
    """PB-37 (19f988a2194, d7b5500fa89): Compound words like suffix=/resource= pass while standalone markers & tracebacks fail."""
    stem = base[:-1]
    compound_word = f"{lead_char}{kw}=ok"
    ok_text = f"{stem} with {compound_word}."
    assert sp.INTERNAL_PROSE_RE.search(ok_text) is None
    assert sp.reader_prose(ok_text) is True

    perturbed_marker = _perturb_case(internal_marker, case_mask)
    bad_text = f"{stem} {perturbed_marker}."
    assert sp.INTERNAL_PROSE_RE.search(bad_text) is not None
    assert sp.reader_prose(bad_text) is False


@settings(deadline=None, max_examples=50)
@given(
    base=st_clean_sentence(min_words=5, max_words=9),
    link_label=st.lists(st_clean_word, min_size=1, max_size=3).map(" ".join),
    url_seg=st.text(alphabet="abcdefghijklmnopqrstuvwxyz0123456789_-", min_size=2, max_size=8),
    cjk=st_cjk_str,
)
def test_pb38_strip_markdown_and_public_prose_link_urls(
    base: str,
    link_label: str,
    url_seg: str,
    cjk: str,
) -> None:
    """PB-38 (19f988a2194): Markdown link targets with /tmp/ or >=4 slashes do not poison public_prose, but visible leaks & CJK fail."""
    stem = base[:-1]
    url = f"https://example.com/{url_seg}/a/b/tmp/{url_seg}"
    md_sentence = f"{stem} see [{link_label}]({url})."

    stripped = sp.strip_markdown(md_sentence)
    assert url not in stripped
    assert link_label in stripped
    assert ptl.public_prose(md_sentence) == md_sentence.strip()

    # Visible /tmp/ outside URL target still rejected
    leaked_visible = f"{stem} under /tmp/{url_seg} see [{link_label}](https://example.com/ok)."
    assert ptl.public_prose(leaked_visible) is None

    # CJK anywhere (even inside the URL target) is rejected by public_text
    cjk_in_url = f"{stem} see [{link_label}](https://example.com/{cjk})."
    assert ptl.public_prose(cjk_in_url) is None


@settings(deadline=None, max_examples=35)
@given(
    sentences=st.lists(st_clean_sentence(min_words=8, max_words=12), min_size=8, max_size=14),
)
def test_pb39_long_canonical_summaries_above_360_chars(sentences: list[str]) -> None:
    """PB-39 (f857e3fef12): Valid canonical reader summaries > 360 chars are accepted by overlay, fallback, and evaluate."""
    long_summary = " ".join(sentences)
    assume(len(long_summary) > 360)

    assert sp.reader_prose(long_summary) is True
    assert sp.public_explanation(long_summary) is False

    # ai_summary_overlay(canonical=True) accepts >360-char canonical summary verbatim
    overlay_case = {
        "case_id": "CVE-2026-39393",
        "aliases": [],
        "class_id": "alias-pb39",
        "code_evidence": {"summary": long_summary},
    }
    assert ptl.ai_summary_overlay(overlay_case, ptl.Overlays(), canonical=True) is True
    assert overlay_case["code_evidence"]["summary"] == long_summary

    # has_reader_fallback accepts >360-char text for candidate and before_after
    fallback_case = {"code_evidence": {"summary": long_summary}}
    assert sp.has_reader_fallback(fallback_case, "candidate") is True
    assert sp.has_reader_fallback(fallback_case, "before_after") is True

    # evaluate() does not report "missing public reader summary"
    case = _make_valid_case()
    case["code_evidence"]["summary"] = long_summary
    payload, kwargs = _make_valid_eval_bundle([case])
    errors, _, _ = _eval_isolated(payload, kwargs)
    assert not any("missing public reader summary" in e for e in errors)


@settings(deadline=None, max_examples=40)
@given(
    bp_prefix=st.sampled_from((
        "AI introduced this behavior:",
        "AI removed a constraint:",
        "The fix adds:",
    )),
    case_mask=st.integers(min_value=0, max_value=(1 << 24) - 1),
    good_prose=st_clean_sentence(min_words=5, max_words=8),
    bare_words=st.lists(st.text(alphabet="abcdefghijklmnopqrstuvwxyz", min_size=3, max_size=8), min_size=1, max_size=3),
    wrap_backticks=st.booleans(),
    comment_prefix=st.sampled_from(("// ", "# ", "/* ", "* ", "-- ", "<!-- ")),
    comment_body=st.text(alphabet="abcdefghijklmnopqrstuvwxyz0123456789 _", min_size=6, max_size=16),
    blank_ws=st.text(alphabet=" \t\n", min_size=0, max_size=6),
)
def test_pb40_hunk_annotations_prefixes_bare_code_and_blanks(
    bp_prefix: str,
    case_mask: int,
    good_prose: str,
    bare_words: list[str],
    wrap_backticks: bool,
    comment_prefix: str,
    comment_body: str,
    blank_ws: str,
) -> None:
    """PB-40 (6abf65f717a, 06182f6c24b, a89274215ee): Boilerplate prefixes stripped, bare code rejected, blank notes flagged."""
    pref = _perturb_case(bp_prefix, case_mask)

    # Prefix + real prose is usable and not pseudo (unless verbatim in context)
    prefixed_good = f"{pref} {good_prose}"
    assert sp.strip_annotation_prefix(prefixed_good) == good_prose
    assert sp.usable_hunk_annotation(prefixed_good) == good_prose
    assert sp.is_pseudo_annotation(prefixed_good, ("Unrelated context sentence.",)) is False
    assert sp.is_pseudo_annotation(prefixed_good, (prefixed_good,)) is True

    # Prefix-only is pseudo and unusable
    prefix_only = f"{pref}{blank_ws}"
    assert sp.strip_annotation_prefix(prefix_only) == ""
    assert sp.is_pseudo_annotation(prefix_only, ()) is True
    assert sp.usable_hunk_annotation(prefix_only) == ""

    # Bare code tokens (<4 prose words, no comment marker) are unusable
    bare = " ".join(bare_words)
    bare_val = f"`{bare}`" if wrap_backticks else bare
    assert sp.usable_hunk_annotation(bare_val) == ""

    # Code comments >= 8 chars without internal prose are usable even with <4 words
    comment = f"{comment_prefix}{comment_body}".strip()
    if len(comment) >= 8 and not sp.INTERNAL_PROSE_RE.search(comment):
        comment_val = f"`{comment}`" if wrap_backticks else comment
        assert sp.usable_hunk_annotation(comment_val) == comment_val

    # Empty/whitespace annotation in evaluate ALWAYS produces "has no reader-facing annotation"
    case = _make_valid_case()
    case["code_evidence"]["display_hunks"][0]["annotation"] = blank_ws
    payload, kwargs = _make_valid_eval_bundle([case])
    errors, _, _ = _eval_isolated(payload, kwargs)
    assert any("has no reader-facing annotation" in e for e in errors)


@settings(deadline=None, max_examples=40)
@given(
    extra_case_keys=st.lists(
        st.text(alphabet="abcdefghijklmnopqrstuvwxyz_", min_size=2, max_size=14).filter(
            lambda k: k not in sp.PUBLIC_CASE_KEYS
        ),
        min_size=1,
        max_size=4,
        unique=True,
    ),
    extra_ev_keys=st.lists(
        st.text(alphabet="abcdefghijklmnopqrstuvwxyz_", min_size=2, max_size=14).filter(
            lambda k: k not in sp.PUBLIC_EVIDENCE_KEYS
        ),
        min_size=1,
        max_size=4,
        unique=True,
    ),
    official_alias=st_cve_id(),
    bad_alias=st.one_of(
        st.text(alphabet="0123456789abcdef", min_size=6, max_size=12).map(lambda h: f"alias-{h}"),
        st.text(alphabet="abcdefghijklmnopqrstuvwxyz0123456789_-", min_size=2, max_size=12).filter(
            lambda s: not sp.GHSA_RE.match(s) and not sp.CVE_RE.match(s)
        ),
    ),
    leak_kind=st.sampled_from(("case_key", "evidence_key", "bad_alias")),
)
def test_pb41_project_public_case_and_internal_payload_gate(
    extra_case_keys: list[str],
    extra_ev_keys: list[str],
    official_alias: str,
    bad_alias: str,
    leak_kind: str,
) -> None:
    """PB-41 (859ddb910d7, a89274215ee): project_public_case strips internal keys/aliases idempotently; evaluate catches any leak."""
    raw = _make_valid_case(aliases=[official_alias, bad_alias])
    for k in extra_case_keys:
        raw[k] = "internal-value"
    for k in extra_ev_keys:
        raw["code_evidence"][k] = "internal-ev"

    projected = sp.project_public_case(copy.deepcopy(raw))
    assert set(projected) <= sp.PUBLIC_CASE_KEYS
    assert set(projected["code_evidence"]) <= sp.PUBLIC_EVIDENCE_KEYS
    assert projected["aliases"] == [official_alias]

    # Idempotence
    assert sp.project_public_case(copy.deepcopy(projected)) == projected

    # Projected case produces zero internal-identifier payload errors
    payload, kwargs = _make_valid_eval_bundle([copy.deepcopy(projected)])
    errors, _, _ = _eval_isolated(payload, kwargs)
    assert not any("internal identifiers in public payload" in e for e in errors)

    # Re-injecting ANY single disallowed key or non-official alias MUST trigger the gate
    leaked = copy.deepcopy(projected)
    if leak_kind == "case_key":
        leaked[extra_case_keys[0]] = "leaked"
    elif leak_kind == "evidence_key":
        leaked["code_evidence"][extra_ev_keys[0]] = "leaked"
    else:
        leaked["aliases"].append(bad_alias)
    payload2, kwargs2 = _make_valid_eval_bundle([leaked])
    errors2, _, _ = _eval_isolated(payload2, kwargs2)
    assert any("internal identifiers in public payload" in e for e in errors2)


@st.composite
def st_cjk_tree(draw, depth: int = 0):
    """Build nested JSON-like values tracking exact expected CJK count outside 'code' subtrees."""
    if depth >= 3:
        kind = draw(st.sampled_from(("ascii", "cjk", "int", "none")))
        if kind == "ascii":
            return "clean ascii text", 0
        if kind == "cjk":
            return f"note {draw(st_cjk_str)}", 1
        if kind == "int":
            return draw(st.integers(-10, 10)), 0
        return None, 0

    container = draw(st.sampled_from(("dict", "list", "leaf")))
    if container == "leaf":
        return draw(st_cjk_tree(depth=3))
    if container == "list":
        items = draw(st.lists(st_cjk_tree(depth=depth + 1), min_size=0, max_size=3))
        return [v for v, _ in items], sum(c for _, c in items)

    keys = draw(
        st.lists(
            st.sampled_from(("code", "code_evidence", "summary", "annotation", "steps", "meta")),
            min_size=1,
            max_size=4,
            unique=True,
        )
    )
    out = {}
    expected = 0
    for k in keys:
        val, cnt = draw(st_cjk_tree(depth=depth + 1))
        out[k] = val
        if k != "code":
            expected += cnt
    return out, expected


@settings(deadline=None, max_examples=60)
@given(tree_and_count=st_cjk_tree())
def test_pb42_public_cjk_paths_excludes_only_code_subtrees(tree_and_count) -> None:
    """PB-42 (19f988a2194): public_cjk_paths reports every CJK leaf outside 'code' keys and ignores everything inside 'code'."""
    tree, expected_count = tree_and_count
    paths = sp.public_cjk_paths(tree)
    assert len(paths) == expected_count
    for p in paths:
        assert p
        segments = p.replace("[", ".[").split(".")
        assert "code" not in segments


# ===========================================================================
# Section F: build_missing_code_evidence.py — PB-50..PB-56
# ===========================================================================


@settings(deadline=None, max_examples=50)
@given(
    skip_prefix=st.sampled_from(("", "sub/", "a/b/")),
    skip_file=st.sampled_from((
        "package-lock.json",
        "yarn.lock",
        "pnpm-lock.yaml",
        "go.sum",
        "Cargo.lock",
        "poetry.lock",
        "bundle.min.js",
        "styles.min.css",
        "app.js.map",
        "logo.png",
        "photo.jpg",
        "icon.svg",
        "font.woff2",
        "custom.lock",
    )),
    mech_words=st.lists(
        st.sampled_from(("quasar", "zephyr", "cobalt", "velvet", "marble", "quartz", "walnut", "ginger")),
        min_size=2,
        max_size=5,
        unique=True,
    ),
    test_dir=st.sampled_from(("test", "tests", "spec", "__tests__", "fixtures")),
    digits=st.text(alphabet="0123456789", min_size=6, max_size=10),
)
def test_pb50_score_file_skip_keywords_path_boost_and_test_penalty(
    skip_prefix: str,
    skip_file: str,
    mech_words: list[str],
    test_dir: str,
    digits: str,
) -> None:
    """PB-50 (a8f62f440db, a6b2fe6b9a0): SKIP=-100, non-vacuous mechanism keywords, +50 path boost, -5 test penalty."""
    # (1) Any SKIP path ALWAYS returns -100 even when named in mechanism & containing SECURITY keywords
    skip_path = f"{skip_prefix}{skip_file}"
    assert bme.score_file(skip_path, "+exec(user_input)", f"flaw in {skip_path} {' '.join(mech_words)}") == -100

    # (2) Mechanism keywords in patch strictly increase score (fails on old vacuous blob=path+patch+mechanism)
    src_path = f"pkg/m{digits}.py"
    mechanism = " ".join(mech_words)
    unrelated_patch = "+x = 1"
    relevant_patch = "+x = " + " ".join(mech_words)
    score_unrelated = bme.score_file(src_path, unrelated_patch, mechanism)
    score_relevant = bme.score_file(src_path, relevant_patch, mechanism)
    assert score_relevant - score_unrelated == len(mech_words)

    # (3) Naming a non-SKIP path (len >= 8, no 4-letter alpha runs) space-delimited in mechanism gives exact +50
    assert len(src_path) >= 8
    score_without_mention = bme.score_file(src_path, unrelated_patch, mechanism)
    score_with_mention = bme.score_file(src_path, unrelated_patch, f"{mechanism} {src_path} bug")
    assert score_with_mention - score_without_mention == 50

    # (4) Moving a non-SKIP source file into a test directory subtracts exactly 5
    test_path = f"{test_dir}/{src_path}"
    assert bme.score_file(test_path, unrelated_patch, mechanism) == score_without_mention - 5


@settings(deadline=None, max_examples=50)
@given(
    cid=st_cve_id(),
    other_cid=st_cve_id(),
    hunk_roles=st.lists(st.sampled_from(("candidate", "fix", "before_after")), min_size=0, max_size=3),
    fix_url=st.sampled_from(("", "https://github.com/a/b/commit/" + "c" * 40)),
    entry_present=st.booleans(),
    force_mode=st.sampled_from(("empty", "contains_cid", "only_other")),
)
def test_pb51_needs_evidence_force_and_fix_gap_logic(
    cid: str,
    other_cid: str,
    hunk_roles: list[str],
    fix_url: str,
    entry_present: bool,
    force_mode: str,
) -> None:
    """PB-51 (a8f62f440db, 5985b7a2954, 19f988a2194): Non-empty force is exact filter; empty force checks hunks & fix presence."""
    assume(cid != other_cid)
    existing = (
        {
            cid: {
                "display_hunks": [{"role": r, "file": "a.py", "code": "+x"} for r in hunk_roles],
                "fix_url": fix_url,
            }
        }
        if entry_present
        else {}
    )
    if force_mode == "empty":
        force: set[str] = set()
        expected = (not entry_present) or (not hunk_roles) or ("fix" not in hunk_roles and not fix_url)
    elif force_mode == "contains_cid":
        force = {cid, other_cid}
        expected = True
    else:
        force = {other_cid}
        expected = False

    assert bme.needs_evidence(cid, existing, force) is expected


@settings(deadline=None, max_examples=40)
@given(
    repo=st_repo(),
    sha=st_sha40,
    page_files=st.lists(
        st.lists(
            st.sampled_from(("", "src/a.py", "src/b.py", "src/c.py", "lib/d.ts", "pkg/e.go")),
            min_size=0,
            max_size=4,
        ),
        min_size=1,
        max_size=4,
    ),
    malformed=st.sampled_from((
        "none",
        "empty_repo",
        "empty_sha",
        "nonzero_rc",
        "bad_json",
        "not_list",
        "empty_list",
        "not_found",
        "no_commit_msg",
        "missing_sha",
        "mismatched_page_sha",
        "files_not_list",
        "file_not_dict",
    )),
)
def test_pb52_gh_commit_pagination_dedup_and_malformed_rejection(
    repo: str,
    sha: str,
    page_files: list[list[str]],
    malformed: str,
) -> None:
    """PB-52 (a8f62f440db): gh_commit paginates & deduplicates files in first-seen order and rejects all malformed responses."""
    pages = [
        {
            "sha": sha,
            "commit": {"message": "Fix issue"},
            "files": [{"filename": fn, "patch": f"+p{pi}_{fi}"} for fi, fn in enumerate(fnames)],
        }
        for pi, fnames in enumerate(page_files)
    ]

    seen_calls: list[list[str]] = []

    def _run_ok(stdout: str, rc: int = 0):
        def _fake(cmd, capture_output=True, text=True):
            seen_calls.append(list(cmd))
            return subprocess.CompletedProcess(cmd, rc, stdout=stdout, stderr="")
        return _fake

    if malformed == "none":
        with patch.object(bme.subprocess, "run", side_effect=_run_ok(json.dumps(pages))):
            res = bme.gh_commit(repo, sha)
        assert res is not None
        assert len(seen_calls) == 1
        assert "--paginate" in seen_calls[0] and "--slurp" in seen_calls[0]
        assert f"repos/{repo}/commits/{sha}?per_page=100" in seen_calls[0]
        expected_order: list[str] = []
        for fnames in page_files:
            for fn in fnames:
                if fn and fn not in expected_order:
                    expected_order.append(fn)
        assert [f["filename"] for f in res["files"]] == expected_order
        return

    if malformed == "empty_repo":
        with patch.object(bme.subprocess, "run", side_effect=AssertionError("should not run")):
            assert bme.gh_commit("", sha) is None
        return
    if malformed == "empty_sha":
        with patch.object(bme.subprocess, "run", side_effect=AssertionError("should not run")):
            assert bme.gh_commit(repo, "") is None
        return

    rc = 0
    if malformed == "nonzero_rc":
        rc, out = 1, json.dumps(pages)
    elif malformed == "bad_json":
        out = "{broken json"
    elif malformed == "not_list":
        out = json.dumps({"sha": sha, "files": []})
    elif malformed == "empty_list":
        out = "[]"
    elif malformed == "not_found":
        out = json.dumps([{"message": "Not Found"}])
    elif malformed == "no_commit_msg":
        out = json.dumps([{"message": "No commit found for SHA: " + sha}])
    elif malformed == "missing_sha":
        out = json.dumps([{"files": []}])
    elif malformed == "mismatched_page_sha":
        other = ("0" if sha[0] != "0" else "1") + sha[1:]
        out = json.dumps([pages[0], {"sha": other, "files": []}])
    elif malformed == "files_not_list":
        out = json.dumps([{"sha": sha, "files": "not-a-list"}])
    else:
        out = json.dumps([{"sha": sha, "files": ["not-a-dict"]}])

    with patch.object(bme.subprocess, "run", side_effect=_run_ok(out, rc=rc)):
        assert bme.gh_commit(repo, sha) is None


@settings(deadline=None, max_examples=40)
@given(
    repo=st_repo(),
    has_parents=st.booleans(),
    blob_sha_ok=st_sha40,
    blob_sha_other=st_sha40,
    blob_lines=st.lists(st.text(alphabet="abcdefghijklmnopqrstuvwxyz0123456789 =()", min_size=1, max_size=24), min_size=1, max_size=5),
    anchors_present=st.booleans(),
    allowed_is_list=st.booleans(),
)
def test_pb53_hydrate_allowed_patches_and_patch_file_witness(
    repo: str,
    has_parents: bool,
    blob_sha_ok: str,
    blob_sha_other: str,
    blob_lines: list[str],
    anchors_present: bool,
    allowed_is_list: bool,
) -> None:
    """PB-53 (a8f62f440db): hydrate_allowed_patches fetches only allowlisted empty patches without mutating input; patch_file_witness exact."""
    existing_patch = "@@ -1 +1 @@\n+existing()"
    commit = {
        "sha": "1" * 40,
        "parents": [{"sha": "0" * 40}] if has_parents else [],
        "files": [
            {"filename": "src/omitted.py", "sha": blob_sha_ok, "patch": ""},
            {"filename": "src/already.py", "sha": blob_sha_other, "patch": existing_patch},
            {"filename": "src/other.py", "sha": blob_sha_other, "patch": ""},
        ],
    }
    snapshot = copy.deepcopy(commit)
    allowed_files = ["src/omitted.py", "src/already.py", "src/absent.py", "   "] if allowed_is_list else None
    anchors = ["needle"] if anchors_present else []
    blob_text = "\n".join(blob_lines)

    fetched: list[tuple[str, str]] = []

    def _fake_blob(r: str, s: str) -> str | None:
        fetched.append((r, s))
        return blob_text

    with patch.object(bme, "gh_blob", side_effect=_fake_blob):
        result = bme.hydrate_allowed_patches(repo, commit, allowed_files, anchors)

    # Input commit is never mutated
    assert commit == snapshot

    if not allowed_is_list or not anchors_present:
        assert fetched == []
        assert result == commit
    else:
        assert fetched == [(repo, blob_sha_ok)]
        by_name = {f["filename"]: f for f in result["files"]}
        expected_prefix = " " if has_parents else "+"
        expected_patch = "\n".join(
            ["@@ GitHub omitted this source patch; showing file context @@"]
            + [expected_prefix + ln for ln in blob_text.splitlines()]
        )
        assert by_name["src/omitted.py"]["patch"] == expected_patch
        assert by_name["src/already.py"]["patch"] == existing_patch
        assert by_name["src/other.py"]["patch"] == ""

        # patch_file_witness returns exact ordered sublist of non-blank allowed_files with non-blank patch
        assert bme.patch_file_witness(result, allowed_files) == ["src/omitted.py", "src/already.py"]

    # Non-dict commit or non-list allowed_files returns [] in patch_file_witness
    assert bme.patch_file_witness(None, ["src/a.py"]) == []
    assert bme.patch_file_witness(commit, "src/a.py") == []

    # gh_blob rejects non-40-hex SHA without running subprocess
    with patch.object(bme.subprocess, "run", side_effect=AssertionError("should not run")):
        assert bme.gh_blob(repo, "shortsha") is None
        assert bme.gh_blob("", blob_sha_ok) is None


@settings(deadline=None, max_examples=50)
@given(
    before_count=st.integers(min_value=0, max_value=120),
    after_count=st.integers(min_value=0, max_value=40),
    limit=st.integers(min_value=1, max_value=80),
    anchor_word=st.text(alphabet="abcdefghijklmnopqrstuvwxyz", min_size=5, max_size=10),
    case_mask=st.integers(min_value=0, max_value=(1 << 10) - 1),
    anchor_present=st.booleans(),
    anchor_as_list=st.booleans(),
    hunk_limit=st.integers(min_value=1, max_value=3),
)
def test_pb54_trim_patch_anchor_windowing_and_hunks_from_commit(
    before_count: int,
    after_count: int,
    limit: int,
    anchor_word: str,
    case_mask: int,
    anchor_present: bool,
    anchor_as_list: bool,
    hunk_limit: int,
) -> None:
    """PB-54 (a8f62f440db): trim_patch windows around anchors case-insensitively; hunks_from_commit enforces allowlist/SKIP/limit."""
    marker = f"ANC_{anchor_word}_TOK"
    lines = ["non-diff metadata header"]
    lines.extend(f"+line_{i}" for i in range(before_count))
    if anchor_present:
        lines.append(f"+check({marker})")
    lines.extend(f" ctx_{i}" for i in range(after_count))
    patch_text = "\n".join(lines)

    query_anchor = _perturb_case(marker, case_mask)
    anchors = ["UNMATCHED_FIRST_XYZ", query_anchor] if anchor_as_list else query_anchor

    trimmed = bme.trim_patch(patch_text, limit=limit, anchors=anchors)
    if not anchor_present:
        assert trimmed == ""
    else:
        out_lines = trimmed.splitlines()
        assert 1 <= len(out_lines) <= limit
        assert all(ln.startswith(("+", "-", " ", "@")) for ln in out_lines)
        assert marker.casefold() in trimmed.casefold()

    # Without anchors, trim_patch keeps diff-only lines capped at limit
    no_anchor_out = bme.trim_patch(patch_text, limit=limit, anchors=None)
    if no_anchor_out:
        out_lines = no_anchor_out.splitlines()
        assert len(out_lines) <= limit
        assert all(ln.startswith(("+", "-", " ", "@")) for ln in out_lines)

    # hunks_from_commit enforces allowed_files, SKIP exclusion, non-negative score, and limit
    commit = {
        "files": [
            {"filename": "package-lock.json", "patch": f"+{marker}"},
            {"filename": "src/one.py", "patch": f"+exec({marker})"},
            {"filename": "src/two.py", "patch": f"+eval({marker})"},
            {"filename": "src/three.py", "patch": f"+spawn({marker})"},
            {"filename": "src/disallowed.py", "patch": f"+fetch({marker})"},
            {"filename": "tests/neg_only.txt", "patch": f"+plain({marker})"},
        ]
    }
    allowed = ["src/one.py", "src/two.py", "src/three.py", "package-lock.json", "tests/neg_only.txt"]
    hunks = bme.hunks_from_commit(
        commit,
        mechanism="command execution flaw",
        limit=hunk_limit,
        allowed_files=allowed,
        anchors=anchors if anchor_present else None,
    )
    assert len(hunks) <= hunk_limit
    for h in hunks:
        assert h["file"] in allowed
        assert not bme.SKIP.search(h["file"])
        assert h["file"] != "src/disallowed.py"
        assert h["file"] != "tests/neg_only.txt"  # score -5 < 0


@settings(deadline=None, max_examples=30)
@given(
    status=st.sampled_from((*sorted(ptl.TP_STATUSES), "NOT_AI", "UNANALYZED", "PARTIALLY_ANALYZED")),
    is_dup=st.booleans(),
    publish_false=st.booleans(),
    dropped=st.booleans(),
    cve=st_cve_id(),
    repo=st_repo(),
    intro_sha=st_sha40,
    fix_sha=st_sha40,
)
def test_pb55_ledger_case_and_ledger_cases_match_publisher(
    status: str,
    is_dup: bool,
    publish_false: bool,
    dropped: bool,
    cve: str,
    repo: str,
    intro_sha: str,
    fix_sha: str,
) -> None:
    """PB-55 (351611416d0, b92882773a6, a8f62f440db): ledger_case & ledger_cases delegate directly to publish_tp_ledger."""
    cid = f"alias-{intro_sha[:12]}"
    row = {
        "class_id": cid,
        "status": status,
        "repo": repo,
        "advisory_ids": [cve],
        "causal_research": {
            "case_id": cve,
            "verdict": status,
            "introducer_shas": [intro_sha],
            "fix_sha": fix_sha,
            "ai_marker": {"state": "PRESENT", "evidence": ["Co-Authored-By: Claude"]},
            "bug_semantics": "The server handler allowed untrusted user input into command execution.",
        },
    }
    if is_dup:
        row["duplicate_of_class_id"] = "alias-canonical"
    if publish_false:
        row["site_publication"] = {"publish": False}

    overlays = ptl.Overlays(
        dates={cve: "2026-07-01"},
        overrides={"drop_class_ids": [cid]} if dropped else {},
    )

    with (
        patch.object(ptl, "RELEASE_FALLBACKS", Path("/nonexistent/release-fallbacks.json")),
        patch.object(ptl, "SECURITY_FIX_CONTEXTS", Path("/nonexistent/security-fix-contexts.json")),
    ):
        lc = bme.ledger_case(row, overlays)
        if status not in ptl.TP_STATUSES:
            assert lc is None
        else:
            assert lc == ptl.build_case(row, overlays)

        # ledger_cases(path) must match publish_tp_ledger.published_cases identically
        with tempfile.TemporaryDirectory() as td:
            jl = Path(td) / "ledger.jsonl"
            jl.write_text(json.dumps(row) + "\n", encoding="utf-8")
            with patch.object(ptl.Overlays, "load", return_value=overlays):
                got = bme.ledger_cases(jl)
                expected, _ = ptl.published_cases([row], overlays)
                assert got == expected


@settings(deadline=None, max_examples=40)
@given(
    case_id=st_official_id,
    alias_id=st_official_id,
    case_repo=st_repo(),
    cand_repo=st_repo(),
    fix_repo=st_repo(),
    cand_sha=st_sha40,
    fix_sha=st_sha40,
    sentences=st.lists(st_clean_sentence(min_words=6, max_words=10), min_size=4, max_size=8),
    use_cand_files=st.booleans(),
    use_fix_files=st.booleans(),
    case_mask=st.integers(min_value=0, max_value=(1 << 16) - 1),
)
def test_pb56_build_case_role_repos_clipped_summary_and_witnesses(
    case_id: str,
    alias_id: str,
    case_repo: str,
    cand_repo: str,
    fix_repo: str,
    cand_sha: str,
    fix_sha: str,
    sentences: list[str],
    use_cand_files: bool,
    use_fix_files: bool,
    case_mask: int,
) -> None:
    """PB-56 (a8f62f440db, 034675360dd): Role-specific repos, case-insensitive alias override lookup, clipped summary, sha256 witnesses."""
    assume(case_id.upper() != alias_id.upper())
    mechanism = " ".join(sentences)
    case = {
        "case_id": case_id,
        "aliases": [_perturb_case(alias_id, case_mask)],
        "repository": case_repo,
        "candidate_set": [cand_sha],
        "minimum_fix_set": [fix_sha],
        "mechanism": mechanism,
    }

    # fetch_override_for matches case_id first, then aliases case-insensitively
    ov_alias = {"fetch_repo": fix_repo}
    ov_cid = {"fetch_repo": cand_repo}
    assert bme.fetch_override_for(case, {alias_id.upper(): ov_alias}) == ov_alias
    assert bme.fetch_override_for(case, {alias_id.upper(): ov_alias, case_id.upper(): ov_cid}) == ov_cid
    assert bme.fetch_override_for(case, {}) == {}

    override: dict = {
        "candidate_repo": cand_repo,
        "fix_repo": fix_repo,
    }
    if use_cand_files:
        override["candidate_files"] = ["src/cand.py"]
    if use_fix_files:
        override["fix_files"] = ["src/fix.py"]

    fetched: list[tuple[str, str]] = []

    def _fake_commit(repo: str, sha: str) -> dict:
        fetched.append((repo, sha))
        if sha == cand_sha:
            return {
                "sha": cand_sha,
                "commit": {"message": "Introduce feature\n\nCo-Authored-By: Claude"},
                "files": [{"filename": "src/cand.py", "patch": "@@ -1 +1 @@\n+eval(user_input)"}],
            }
        return {
            "sha": fix_sha,
            "commit": {"message": "Validate input"},
            "files": [{"filename": "src/fix.py", "patch": "@@ -1 +1 @@\n-eval(user_input)\n+validate(user_input)"}],
        }

    with patch.object(bme, "gh_commit", side_effect=_fake_commit):
        ev = bme.build_case(case, override)

    assert ev is not None
    assert fetched == [(cand_repo, cand_sha), (fix_repo, fix_sha)]
    assert ev["candidate_url"] == f"https://github.com/{cand_repo}/commit/{cand_sha}"
    assert ev["fix_url"] == f"https://github.com/{fix_repo}/commit/{fix_sha}"
    assert ev["summary"] == sp.clip_sentence(mechanism, 280)
    assert len(ev["summary"]) <= 280
    assert ev["candidate_patch_sha256"] == hashlib.sha256(
        "\n".join(h["code"] for h in ev["candidate_hunks"]).encode()
    ).hexdigest()
    assert ev["fix_patch_sha256"] == hashlib.sha256(
        "\n".join(h["code"] for h in ev["fix_hunks"]).encode()
    ).hexdigest()
    assert ("candidate_patch_files" in ev) is use_cand_files
    assert ("fix_patch_files" in ev) is use_fix_files
    if use_cand_files:
        assert ev["candidate_patch_files"] == ["src/cand.py"]
    if use_fix_files:
        assert ev["fix_patch_files"] == ["src/fix.py"]

    # Empty commits produce None
    with patch.object(bme, "gh_commit", return_value=None):
        assert bme.build_case(case, override) is None


# ===========================================================================
# Section G: Preflight Gates, Witnesses, Link Checker & Cache — PB-57..PB-67
# ===========================================================================


@settings(deadline=None, max_examples=50)
@given(
    blocks=st.lists(
        st.tuples(
            st.integers(min_value=0, max_value=5),  # context lines
            st.integers(min_value=0, max_value=5),  # deleted lines
            st.integers(min_value=0, max_value=5),  # added lines
            st.integers(min_value=0, max_value=6),  # extra header old slack (for truncation)
            st.integers(min_value=0, max_value=6),  # extra header new slack (for truncation)
            st.booleans(),  # omit ',1' when expected == 1
        ),
        min_size=1,
        max_size=3,
    ),
    corrupt_old=st.booleans(),
    plain_lines=st.lists(
        st.text(alphabet="abcdefghijklmnopqrstuvwxyz0123456789_", min_size=1, max_size=16),
        min_size=1,
        max_size=4,
    ),
)
def test_pb57_valid_unified_hunks_truncation_overcount_and_headerless(
    blocks,
    corrupt_old: bool,
    plain_lines: list[str],
) -> None:
    """PB-57 (f998c98e0e3, 6abf65f717a): valid_unified_hunks accepts truncated & headerless diffs, rejects over-counted blocks."""
    valid_parts: list[str] = []
    corrupt_parts: list[str] = []
    for idx, (ctx, dels, adds, slack_o, slack_n, omit_one) in enumerate(blocks):
        exp_old = ctx + dels + slack_o
        exp_new = ctx + adds + slack_n
        old_spec = "" if (omit_one and exp_old == 1) else f",{exp_old}"
        new_spec = "" if (omit_one and exp_new == 1) else f",{exp_new}"
        body = (
            [f" ctx{i}" for i in range(ctx)]
            + [f"-del{i}" for i in range(dels)]
            + [f"+add{i}" for i in range(adds)]
        )
        valid_parts.append("\n".join([f"@@ -1{old_spec} +1{new_spec} @@", *body]))
        if idx == 0:
            # Exceed declared count by 1 in block 0
            extra = [f"-overflow{i}" for i in range(slack_o + 1)] if corrupt_old else [f"+overflow{i}" for i in range(slack_n + 1)]
            corrupt_parts.append("\n".join([f"@@ -1{old_spec} +1{new_spec} @@", *body, *extra]))
        else:
            corrupt_parts.append(valid_parts[-1])

    assert sp.valid_unified_hunks("\n".join(valid_parts)) is True
    assert sp.valid_unified_hunks("\n".join(corrupt_parts)) is False

    # Headerless diffs with +/- lines pass; plain text without diff markers or empty string fails
    assert sp.valid_unified_hunks("\n".join("+" + ln for ln in plain_lines)) is True
    assert sp.valid_unified_hunks("\n".join("-" + ln for ln in plain_lines)) is True
    assert sp.valid_unified_hunks("\n".join(plain_lines)) is False
    assert sp.valid_unified_hunks("   \n  ") is False


@settings(deadline=None, max_examples=40)
@given(
    repo=st_repo(),
    sha=st_sha40,
    case_mask=st.integers(min_value=0, max_value=(1 << 20) - 1),
    scenario=st.sampled_from((
        "valid",
        "bad_scheme",
        "bad_host",
        "redirect_login",
        "missing_og",
        "wrong_og_sha",
    )),
)
def test_pb58_github_commit_sha_redirect_and_og_url(
    repo: str,
    sha: str,
    case_mask: int,
    scenario: str,
) -> None:
    """PB-58 (7b2a630b255, f998c98e0e3, b92882773a6, a8f62f440db): github_commit_sha verifies exact scheme, host, path, and og:url."""
    path = f"/{repo}/commit/{sha}"
    c_path = _perturb_case(path, case_mask)
    if scenario == "valid":
        url = f"https://github.com{c_path}"
        body = f'<html><head><meta property="og:url" content="{c_path}"></head></html>'.encode()
        expected = sha.lower()
    elif scenario == "bad_scheme":
        url = f"http://github.com{path}"
        body = f'<meta property="og:url" content="{path}">'.encode()
        expected = None
    elif scenario == "bad_host":
        url = f"https://evil.example{path}"
        body = f'<meta property="og:url" content="{path}">'.encode()
        expected = None
    elif scenario == "redirect_login":
        url = "https://github.com/login"
        body = f'<meta property="og:url" content="{path}">'.encode()
        expected = None
    elif scenario == "missing_og":
        url = f"https://github.com{path}"
        body = b"<html><head><title>Commit</title></head></html>"
        expected = None
    else:
        other = ("0" if sha[0] != "0" else "1") + sha[1:]
        url = f"https://github.com{path}"
        body = f'<meta property="og:url" content="/{repo}/commit/{other}">'.encode()
        expected = None

    with patch.object(sp, "urlopen", return_value=_FakeHTTPResponse(url, body)):
        assert sp.github_commit_sha(repo, sha) == expected


@settings(deadline=None, max_examples=40)
@given(
    repo=st_repo(),
    sha=st_sha40,
    transient_seq=st.lists(
        st.one_of(
            st.tuples(
                st.sampled_from((429, 500, 502, 503, 504)),
                st.one_of(st.none(), st.integers(min_value=1, max_value=90)),
            ),
            st.just(("oserror", None)),
            st.just(("timeout", None)),
        ),
        min_size=0,
        max_size=6,
    ),
    nonretry_kind=st.sampled_from((404, 403, 401, "unicode", "value", "none")),
)
def test_pb58_live_fix_object_witness_retry_backoff_and_fast_fail(
    repo: str,
    sha: str,
    transient_seq: list[tuple],
    nonretry_kind,
) -> None:
    """PB-58 (7b2a630b255, b92882773a6, a8f62f440db): Retries up to 5 transient errors honoring Retry-After; fails fast on non-retryable."""
    witness = {"objects": [{"case_id": "CVE-2026-58000", "repository": repo, "sha": sha, "object_type": "commit"}]}

    # Part 1: Transient failures sequence
    events: list[object] = []
    expected_sleeps: list[float] = []
    for attempt, (kind, retry_after) in enumerate(transient_seq):
        if isinstance(kind, int):
            hdrs = {"Retry-After": str(retry_after)} if retry_after is not None else {}
            events.append(_make_http_error(kind, headers=hdrs))
            if attempt < 5:
                delay = 2.0 * (2**attempt)
                if retry_after is not None:
                    delay = max(delay, float(retry_after))
                expected_sleeps.append(min(60.0, delay))
        elif kind == "oserror":
            events.append(OSError("reset"))
            if attempt < 5:
                expected_sleeps.append(min(60.0, 2.0 * (2**attempt)))
        else:
            events.append(TimeoutError("timed out"))
            if attempt < 5:
                expected_sleeps.append(min(60.0, 2.0 * (2**attempt)))

    if len(transient_seq) < 6:
        events.append(sha.lower())

    idx = 0
    sleeps: list[float] = []
    saved_caches: list[dict] = []

    def _fake_gh(r: str, s: str):
        nonlocal idx
        ev = events[idx]
        idx += 1
        if isinstance(ev, BaseException):
            raise ev
        return ev

    with (
        patch.object(sp, "VERIFY_CACHE_ACTIVE", False),
        patch.object(sp, "github_commit_sha", side_effect=_fake_gh),
        patch.object(sp.time, "sleep", side_effect=sleeps.append),
        patch.object(sp, "cache_load", return_value={}),
        patch.object(sp, "cache_save", side_effect=saved_caches.append),
    ):
        errs = sp.live_fix_object_witness_errors(witness)

    if len(transient_seq) < 6:
        assert errs == []
        assert idx == len(transient_seq) + 1
    else:
        assert len(errs) == 1 and sha in errs[0]
        assert idx == 6
    assert sleeps == expected_sleeps

    # Part 2: Non-retryable error fails on attempt 0 (1 call, 0 sleeps)
    calls = 0
    nr_sleeps: list[float] = []

    def _fake_nonretry(r: str, s: str):
        nonlocal calls
        calls += 1
        if isinstance(nonretry_kind, int):
            raise _make_http_error(nonretry_kind)
        if nonretry_kind == "unicode":
            raise UnicodeDecodeError("utf-8", b"\xff", 0, 1, "bad")
        if nonretry_kind == "value":
            raise ValueError("bad value")
        return None

    with (
        patch.object(sp, "VERIFY_CACHE_ACTIVE", False),
        patch.object(sp, "github_commit_sha", side_effect=_fake_nonretry),
        patch.object(sp.time, "sleep", side_effect=nr_sleeps.append),
        patch.object(sp, "cache_load", return_value={}),
        patch.object(sp, "cache_save", side_effect=lambda c: None),
    ):
        nr_errs = sp.live_fix_object_witness_errors(witness)

    assert calls == 1
    assert nr_sleeps == []
    assert len(nr_errs) == 1


@settings(deadline=None, max_examples=40)
@given(
    case_specs=st.lists(
        st.tuples(st_official_id, st_repo(), st.lists(st_sha40, min_size=1, max_size=2, unique=True)),
        min_size=2,
        max_size=4,
        unique_by=lambda t: t[0].upper(),
    ),
    mutation=st.sampled_from((
        "drop_one",
        "add_stale",
        "duplicate_one",
        "unsort",
        "bad_digest",
        "bad_verified_at",
        "bad_method",
        "bad_live_method",
        "bad_object_type",
        "bad_sha",
        "empty_repo",
        "bad_schema_version",
    )),
    stale_sha=st_sha40,
)
def test_pb59_fix_object_witness_errors_integrity_and_mutations(
    case_specs,
    mutation: str,
    stale_sha: str,
) -> None:
    """PB-59 (a8f62f440db): Clean offline fix witness passes; every schema/digest/order/coverage mutation fails."""
    cases = [
        {"case_id": cid, "repository": repo, "minimum_fix_set": shas}
        for cid, repo, shas in case_specs
    ]
    clean = _make_witness(cases)
    assert sp.fix_object_witness_errors(cases, clean) == []

    mutated = copy.deepcopy(clean)

    def _redigest(w: dict) -> None:
        w["objects_sha256"] = hashlib.sha256(
            json.dumps(w["objects"], sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest()

    if mutation == "drop_one":
        mutated["objects"].pop(0)
        _redigest(mutated)
    elif mutation == "add_stale":
        mutated["objects"].append({
            "case_id": "CVE-2099-999999",
            "sha": stale_sha,
            "repository": "acme/stale",
            "object_type": "commit",
        })
        mutated["objects"].sort(key=lambda r: (r["case_id"], r["sha"]))
        _redigest(mutated)
    elif mutation == "duplicate_one":
        mutated["objects"].insert(0, copy.deepcopy(mutated["objects"][0]))
        _redigest(mutated)
    elif mutation == "unsort":
        mutated["objects"][0], mutated["objects"][-1] = mutated["objects"][-1], mutated["objects"][0]
        _redigest(mutated)
    elif mutation == "bad_digest":
        mutated["objects_sha256"] = ("0" if clean["objects_sha256"][0] != "0" else "1") + clean["objects_sha256"][1:]
    elif mutation == "bad_verified_at":
        mutated["verified_at"] = "2026/10/01"
    elif mutation == "bad_method":
        mutated["verification_method"] = "manual"
    elif mutation == "bad_live_method":
        mutated["live_verification_method"] = "manual"
    elif mutation == "bad_object_type":
        mutated["objects"][0]["object_type"] = "blob"
        _redigest(mutated)
    elif mutation == "bad_sha":
        mutated["objects"][0]["sha"] = "deadbeef"
        _redigest(mutated)
    elif mutation == "empty_repo":
        mutated["objects"][0]["repository"] = "   "
        _redigest(mutated)
    else:
        mutated["schema_version"] = 2

    assert len(sp.fix_object_witness_errors(cases, mutated)) >= 1


@settings(deadline=None, max_examples=50)
@given(
    pub_cid=st_ghsa_id(),
    pub_alias=st_cve_id(),
    other_cve=st_cve_id(),
    case_mask=st.integers(min_value=0, max_value=(1 << 16) - 1),
    scenario=st.sampled_from((
        "bad_schema_ver",
        "empty_records",
        "non_dict_row",
        "missing_cve_id",
        "bad_label",
        "overlap_direct",
        "overlap_via_alias",
        "disjoint_not_ai",
        "overlap_ai_causal",
        "overlap_inconclusive",
    )),
)
def test_pb60_not_ai_publication_errors_malformed_and_alias_blocking(
    pub_cid: str,
    pub_alias: str,
    other_cve: str,
    case_mask: int,
    scenario: str,
) -> None:
    """PB-60 (c7179b5478b, a8f62f440db): Rejects empty/malformed adjudication tables and blocks NOT_AI_CAUSAL via any alias."""
    assume(other_cve.upper() != pub_alias.upper())
    cases = [{"case_id": pub_cid, "aliases": [pub_alias]}]

    if scenario == "bad_schema_ver":
        adj = {"schema_version": 2, "adjudications": [{"cve_id": other_cve, "label": "AI_CAUSAL"}]}
        assert sp.not_ai_publication_errors(cases, adj)
    elif scenario == "empty_records":
        adj = {"schema_version": 1, "adjudications": []}
        assert sp.not_ai_publication_errors(cases, adj)
    elif scenario == "non_dict_row":
        adj = {"schema_version": 1, "adjudications": ["not-a-dict"]}
        assert sp.not_ai_publication_errors(cases, adj)
    elif scenario == "missing_cve_id":
        adj = {"schema_version": 1, "adjudications": [{"label": "NOT_AI_CAUSAL"}]}
        assert sp.not_ai_publication_errors(cases, adj)
    elif scenario == "bad_label":
        adj = {"schema_version": 1, "adjudications": [{"cve_id": other_cve, "label": "UNKNOWN_LABEL"}]}
        assert sp.not_ai_publication_errors(cases, adj)
    elif scenario == "overlap_direct":
        adj = {"schema_version": 1, "adjudications": [{"cve_id": _perturb_case(pub_cid, case_mask), "label": "NOT_AI_CAUSAL"}]}
        assert any("NOT_AI" in e for e in sp.not_ai_publication_errors(cases, adj))
    elif scenario == "overlap_via_alias":
        adj = {
            "schema_version": 1,
            "adjudications": [
                {"cve_id": other_cve, "aliases": [_perturb_case(pub_alias, case_mask)], "label": "NOT_AI_CAUSAL"}
            ],
        }
        assert any("NOT_AI" in e for e in sp.not_ai_publication_errors(cases, adj))
    elif scenario == "disjoint_not_ai":
        adj = {"schema_version": 1, "adjudications": [{"cve_id": other_cve, "label": "NOT_AI_CAUSAL"}]}
        assert sp.not_ai_publication_errors(cases, adj) == []
    elif scenario == "overlap_ai_causal":
        adj = {"schema_version": 1, "adjudications": [{"cve_id": pub_cid, "aliases": [pub_alias], "label": "AI_CAUSAL"}]}
        assert sp.not_ai_publication_errors(cases, adj) == []
    else:
        adj = {"schema_version": 1, "adjudications": [{"cve_id": pub_cid, "aliases": [pub_alias], "label": "INCONCLUSIVE"}]}
        assert sp.not_ai_publication_errors(cases, adj) == []


@settings(deadline=None, max_examples=40)
@given(
    cid=st_ghsa_id(),
    other_cid=st_ghsa_id(),
    repo=st_repo(),
    cand_sha=st_sha40,
    fix_sha=st_sha40,
    other_sha=st_sha40,
    role=st.sampled_from(("candidate", "fix")),
    anchor=st.text(alphabet="abcdefghijklmnopqrstuvwxyz_", min_size=5, max_size=12),
    mutation=st.sampled_from((
        "unsorted_roles",
        "dup_roles",
        "bad_role_count",
        "bad_roles_sha",
        "dangling_role",
        "ambiguous_id",
        "missing_allowlist",
        "wrong_url_sha",
        "wrong_url_repo",
        "fix_outside_mfs",
        "exceeds_allowlist",
        "bad_patch_files",
        "missing_anchor",
    )),
)
def test_pb61_evidence_role_allowlist_errors_manifest_and_mutations(
    cid: str,
    other_cid: str,
    repo: str,
    cand_sha: str,
    fix_sha: str,
    other_sha: str,
    role: str,
    anchor: str,
    mutation: str,
) -> None:
    """PB-61 (a8f62f440db, 7af5505b6b9): Valid required-role manifest passes; every integrity/allowlist/anchor mutation fails."""
    assume(cid.upper() != other_cid.upper())
    assume(len({cand_sha, fix_sha, other_sha}) == 3)
    target_file = "src/handler.py"
    case = _make_valid_case(case_id=cid, repo=repo, cand_sha=cand_sha, fix_sha=fix_sha)
    case["code_evidence"][f"{role}_patch_files"] = [target_file]
    for h in case["code_evidence"]["display_hunks"]:
        if h["role"] == role:
            h["file"] = target_file
            h["code"] = f"@@ -1,1 +1,1 @@\n-old()\n+{anchor.upper()}()"

    overrides = {
        cid.upper(): {
            f"{role}_files": [target_file],
            f"{role}_anchors": [anchor],
        }
    }
    roles = [f"{cid.upper()}:{role}"]
    manifest = {
        "schema_version": 1,
        "artifact_kind": "code_evidence_required_roles",
        "roles": roles,
        "role_count": len(roles),
        "roles_sha256": hashlib.sha256("\n".join(roles).encode()).hexdigest(),
    }

    assert sp.evidence_role_allowlist_errors([case], overrides, manifest) == []

    # Apply targeted mutation
    cases_m = [copy.deepcopy(case)]
    overrides_m = copy.deepcopy(overrides)
    manifest_m = copy.deepcopy(manifest)

    def _rebuild_manifest(new_roles: list[str]) -> None:
        manifest_m["roles"] = new_roles
        manifest_m["role_count"] = len(new_roles)
        manifest_m["roles_sha256"] = hashlib.sha256("\n".join(new_roles).encode()).hexdigest()

    if mutation == "unsorted_roles":
        pair = sorted([f"{cid.upper()}:candidate", f"{cid.upper()}:fix"], reverse=True)
        _rebuild_manifest(pair)
    elif mutation == "dup_roles":
        _rebuild_manifest([roles[0], roles[0]])
    elif mutation == "bad_role_count":
        manifest_m["role_count"] = 99
    elif mutation == "bad_roles_sha":
        manifest_m["roles_sha256"] = "0" * 64
    elif mutation == "dangling_role":
        _rebuild_manifest([f"{other_cid.upper()}:{role}"])
    elif mutation == "ambiguous_id":
        dup_case = copy.deepcopy(case)
        cases_m.append(dup_case)
    elif mutation == "missing_allowlist":
        overrides_m[cid.upper()][f"{role}_files"] = []
    elif mutation == "wrong_url_sha":
        cases_m[0]["code_evidence"][f"{role}_url"] = f"https://github.com/{repo}/commit/{other_sha}"
    elif mutation == "wrong_url_repo":
        cases_m[0]["code_evidence"][f"{role}_url"] = f"https://github.com/wrong/repo/commit/{cand_sha if role == 'candidate' else fix_sha}"
    elif mutation == "fix_outside_mfs":
        # Override specifies a fix SHA outside minimum_fix_set while matching fix_url
        overrides_m[cid.upper()]["fix_files"] = [target_file]
        overrides_m[cid.upper()]["fix"] = other_sha
        cases_m[0]["code_evidence"]["fix_url"] = f"https://github.com/{repo}/commit/{other_sha}"
        cases_m[0]["code_evidence"]["fix_patch_files"] = [target_file]
        _rebuild_manifest([f"{cid.upper()}:fix"])
    elif mutation == "exceeds_allowlist":
        cases_m[0]["code_evidence"]["display_hunks"].append({
            "file": "src/extra_unlisted.py",
            "role": role,
            "code": "+extra()",
            "annotation": "Extra change outside the allowlisted file set.",
        })
    elif mutation == "bad_patch_files":
        cases_m[0]["code_evidence"][f"{role}_patch_files"] = ["src/other.py"]
    else:
        for h in cases_m[0]["code_evidence"]["display_hunks"]:
            if h["role"] == role:
                h["code"] = "@@ -1,1 +1,1 @@\n-a()\n+b()"

    assert len(sp.evidence_role_allowlist_errors(cases_m, overrides_m, manifest_m)) >= 1


@settings(deadline=None, max_examples=40)
@given(
    orig_sha=st_sha40,
    cand_shas=st.lists(st_sha40, min_size=1, max_size=2, unique=True),
    fix_shas=st.lists(st_sha40, min_size=1, max_size=2, unique=True),
    other_sha=st_sha40,
    author_kind=st.sampled_from(("AI", "HUMAN")),
    case_mask=st.integers(min_value=0, max_value=(1 << 20) - 1),
    short_len=st.integers(min_value=4, max_value=39),
    mutation=st.sampled_from((
        "short_original_sha_with_reason",
        "empty_orig_advisories",
        "bad_resolved_author_kind",
        "blank_resolved_author_name",
        "bad_unresolved_author_kind",
        "bad_unresolved_reason",
        "blank_residual_bypass",
        "cand_sha_drift",
        "fix_sha_drift",
        "missing_closure_when_patched",
    )),
)
def test_pb62_ir_chain_errors_resolved_unresolved_and_mutations(
    orig_sha: str,
    cand_shas: list[str],
    fix_shas: list[str],
    other_sha: str,
    author_kind: str,
    case_mask: int,
    short_len: int,
    mutation: str,
) -> None:
    """PB-62 (3bb66ce1119, a8f62f440db): Valid resolved/unresolved/unpatched IR chains pass; every origin/SHA/closure mutation fails."""
    assume(other_sha not in cand_shas and other_sha not in fix_shas)
    reason = "The upstream repository squashed earlier history before the first public release tag."

    def _base_case(resolved: bool, unpatched: bool = False) -> dict:
        chain: dict = {
            "original_advisory_ids": ["GHSA-1111-2222-3333"],
            "original_sha": _perturb_case(orig_sha, case_mask) if resolved else None,
            "unresolved_reason": None if resolved else reason,
            "original_author_kind": author_kind if resolved else "UNKNOWN",
            "original_author_name": "Original Dev" if resolved else None,
            "original_mechanism": "Original handler failed to escape shell metacharacters.",
            "original_sink": "Command runner passed user input to shell.",
            "residual_bypass": "Alternate encoding bypassed the attempted filter.",
            "attempted_remediation": {
                "candidate_shas": [_perturb_case(s, case_mask) for s in cand_shas],
                "changed": "Added a narrow denylist for one character.",
                "missed": "Alternate separator remained unfiltered.",
            },
        }
        if not unpatched:
            chain["final_closure"] = {
                "minimum_fix_shas": [_perturb_case(s, case_mask) for s in fix_shas],
                "closed": "Replaced shell invocation with parameterized argument list.",
            }
        case: dict = {
            "candidate_set": list(cand_shas),
            "minimum_fix_set": [] if unpatched else list(fix_shas),
            "ir_chain": chain,
        }
        if unpatched:
            case["unpatched"] = {"confirmed": True}
        return case

    # All three valid variants pass cleanly
    assert sp.ir_chain_errors("CVE-2026-62001", _base_case(resolved=True)) == []
    assert sp.ir_chain_errors("CVE-2026-62002", _base_case(resolved=False)) == []
    assert sp.ir_chain_errors("CVE-2026-62003", _base_case(resolved=True, unpatched=True)) == []

    # Targeted mutations MUST produce >= 1 error
    if mutation == "short_original_sha_with_reason":
        c = _base_case(resolved=True)
        c["ir_chain"]["original_sha"] = orig_sha[:short_len]
        c["ir_chain"]["unresolved_reason"] = reason
    elif mutation == "empty_orig_advisories":
        c = _base_case(resolved=True)
        c["ir_chain"]["original_advisory_ids"] = []
    elif mutation == "bad_resolved_author_kind":
        c = _base_case(resolved=True)
        c["ir_chain"]["original_author_kind"] = "UNKNOWN"
    elif mutation == "blank_resolved_author_name":
        c = _base_case(resolved=True)
        c["ir_chain"]["original_author_name"] = "   "
    elif mutation == "bad_unresolved_author_kind":
        c = _base_case(resolved=False)
        c["ir_chain"]["original_author_kind"] = author_kind
    elif mutation == "bad_unresolved_reason":
        c = _base_case(resolved=False)
        c["ir_chain"]["unresolved_reason"] = "too short"
    elif mutation == "blank_residual_bypass":
        c = _base_case(resolved=True)
        c["ir_chain"]["residual_bypass"] = ""
    elif mutation == "cand_sha_drift":
        c = _base_case(resolved=True)
        c["ir_chain"]["attempted_remediation"]["candidate_shas"] = [other_sha]
    elif mutation == "fix_sha_drift":
        c = _base_case(resolved=True)
        c["ir_chain"]["final_closure"]["minimum_fix_shas"] = [other_sha]
    else:
        c = _base_case(resolved=True)
        del c["ir_chain"]["final_closure"]

    assert len(sp.ir_chain_errors("CVE-2026-62999", c)) >= 1


@settings(deadline=None, max_examples=40)
@given(
    bad_key=st.one_of(
        st.sampled_from(("missing_diff", "skip_cases", "ignore_errors")),
        st.text(alphabet="abcdefghijklmnopqrstuvwxyz_", min_size=2, max_size=16).filter(
            lambda k: k not in sp.ALLOWED_ALLOWLIST_KEYS
        ),
    ),
    short_reason=st.one_of(
        st.text(alphabet="abcdefghijklmnopqrstuvwxyz ", min_size=0, max_size=19),
        st.just(12345),
        st.just(None),
    ),
    stale_cid=st_ghsa_id(),
)
def test_pb63_allowlist_abuse_prevention(
    bad_key: str,
    short_reason,
    stale_cid: str,
) -> None:
    """PB-63 (uncommitted, 0e4d2e71da2): Rejects unsupported allowlist keys, trivial justifications, stale entries, and zero hunks."""
    case = _make_valid_case()
    assume(stale_cid.upper() != case["case_id"].upper())

    # (1) Unsupported top-level allowlist key
    payload, kwargs = _make_valid_eval_bundle([copy.deepcopy(case)])
    kwargs["allowlist"] = {bad_key: [case["case_id"]]}
    errors, _, _ = _eval_isolated(payload, kwargs)
    assert any("unsupported filter keys" in e for e in errors)

    # (2) Trivial / non-string missing_release justification
    c_norel = _make_valid_case(publication_status="confirmed")
    c_norel["vulnerable_release"] = None
    c_norel["fixed_release"] = None
    payload2, kwargs2 = _make_valid_eval_bundle([c_norel])
    kwargs2["allowlist"] = {"missing_release": {c_norel["case_id"]: short_reason}}
    errors2, _, _ = _eval_isolated(payload2, kwargs2)
    assert any("substantive justification" in e for e in errors2)

    # (3) Stale missing_release entry never consumed
    payload3, kwargs3 = _make_valid_eval_bundle([copy.deepcopy(case)])
    kwargs3["allowlist"] = {
        "missing_release": {stale_cid: "Upstream project ships commits only without versioned release tags."}
    }
    errors3, _, _ = _eval_isolated(payload3, kwargs3)
    assert any("stale missing_release allowlist" in e for e in errors3)

    # (4) Zero display_hunks ALWAYS fails with "no code comparison" even with allowlist keys
    c_nohunk = _make_valid_case()
    c_nohunk["code_evidence"]["display_hunks"] = []
    payload4, kwargs4 = _make_valid_eval_bundle([c_nohunk])
    kwargs4["allowlist"] = {"missing_diff": [c_nohunk["case_id"]]}
    errors4, _, _ = _eval_isolated(payload4, kwargs4)
    assert any("no code comparison" in e for e in errors4)


@settings(deadline=None, max_examples=35)
@given(
    cid=st_ghsa_id(),
    repo=st_repo(),
    cand_sha=st_sha40,
    fix_sha=st_sha40,
    fail_gate=st.sampled_from(tuple(ptl.DEFAULT_GATES)),
    nonpass_rel_gate=st.sampled_from(("NARROW", "UNKNOWN")),
    anchor=st.text(alphabet="abcdefghijklmnopqrstuvwxyz_", min_size=5, max_size=12),
    case_mask=st.integers(min_value=0, max_value=(1 << 12) - 1),
    snapshot_field=st.sampled_from((
        "case_count",
        "unknown_publication_dates",
        "confirmed_cases",
        "ledger_total",
    )),
)
def test_pb64_evaluate_gates_releases_anchors_and_snapshot(
    cid: str,
    repo: str,
    cand_sha: str,
    fix_sha: str,
    fail_gate: str,
    nonpass_rel_gate: str,
    anchor: str,
    case_mask: int,
    snapshot_field: str,
) -> None:
    """PB-64 (9fff16698eb, a8f62f440db, f998c98e0e3, 6abf65f717a, 9767b95dbf8): Gates, release rules, hunk_specific anchors, language & snapshot counters."""
    # Baseline passes with zero errors
    base = _make_valid_case(case_id=cid, repo=repo, cand_sha=cand_sha, fix_sha=fix_sha)
    payload, kwargs = _make_valid_eval_bundle([copy.deepcopy(base)])
    errors, _, _ = _eval_isolated(payload, kwargs)
    assert errors == []

    # (1) Any FAIL gate triggers "FAIL gates"
    c_fail = copy.deepcopy(base)
    c_fail["gates"][fail_gate] = "FAIL"
    p1, k1 = _make_valid_eval_bundle([c_fail])
    e1, _, _ = _eval_isolated(p1, k1)
    assert any("FAIL gates" in e for e in e1)

    # (2) Non-PASS release gate (NARROW / UNKNOWN) allows omitted releases
    c_rel = copy.deepcopy(base)
    c_rel["gates"]["release"] = nonpass_rel_gate
    c_rel["publication_status"] = "provisional" if nonpass_rel_gate == "UNKNOWN" else "qualified"
    c_rel["vulnerable_release"] = None
    c_rel["fixed_release"] = None
    p2, k2 = _make_valid_eval_bundle([c_rel])
    e2, _, _ = _eval_isolated(p2, k2)
    assert not any("no vulnerable/fixed release" in e for e in e2)

    # (3) hunk_specific anchors: present (case-insensitive) passes; missing fails; undisplayed role skipped
    c_anc = copy.deepcopy(base)
    c_anc["code_evidence"]["annotation_mode"] = "hunk_specific"
    c_anc["code_evidence"]["required_anchors"] = {"candidate": [_perturb_case(anchor, case_mask)]}
    c_anc["code_evidence"]["display_hunks"][0]["code"] = f"@@ -1,1 +1,1 @@\n-old()\n+{anchor.lower()}()"
    p3_ok, k3_ok = _make_valid_eval_bundle([c_anc])
    assert _eval_isolated(p3_ok, k3_ok)[0] == []

    c_anc_bad = copy.deepcopy(c_anc)
    c_anc_bad["code_evidence"]["display_hunks"][0]["code"] = "@@ -1,1 +1,1 @@\n-old()\n+unrelated()"
    p3_bad, k3_bad = _make_valid_eval_bundle([c_anc_bad])
    assert any("missing candidate anchors" in e for e in _eval_isolated(p3_bad, k3_bad)[0])

    # Undisplayed role anchor (e.g. "fix" anchor on confirmed unpatched case) is skipped
    c_unp = copy.deepcopy(base)
    c_unp["unpatched"] = {
        "confirmed": True,
        "reason": "Upstream has not yet released a fix commit.",
        "potential_fix": {
            "approach": "Validate normalized path segments.",
            "rationale": "Rejecting traversal segments closes the sink.",
        },
    }
    c_unp["minimum_fix_set"] = []
    c_unp["fixed_release"] = None
    c_unp["fix_authorship"] = None
    c_unp["code_evidence"]["fix_url"] = ""
    c_unp["code_evidence"]["steps"] = [c_unp["code_evidence"]["steps"][0]]
    c_unp["code_evidence"]["display_hunks"] = [c_unp["code_evidence"]["display_hunks"][0]]
    c_unp["code_evidence"]["annotation_mode"] = "hunk_specific"
    c_unp["code_evidence"]["required_anchors"] = {"fix": ["NEVER_DISPLAYED_ANCHOR"]}
    p3_unp, k3_unp = _make_valid_eval_bundle([c_unp])
    assert _eval_isolated(p3_unp, k3_unp)[0] == []

    # (4) Missing repository_metadata.language fails
    c_nolang = copy.deepcopy(base)
    c_nolang["repository_metadata"]["language"] = ""
    p4, k4 = _make_valid_eval_bundle([c_nolang])
    assert any("missing repository language" in e for e in _eval_isolated(p4, k4)[0])

    # (5) Perturbing any snapshot counter fails
    p5, k5 = _make_valid_eval_bundle([copy.deepcopy(base)])
    p5["snapshot"][snapshot_field] = p5["snapshot"][snapshot_field] + 1
    assert len(_eval_isolated(p5, k5)[0]) >= 1

    # (6) Confirmed non-unpatched case missing fix_authorship fails
    c_noauth = copy.deepcopy(base)
    c_noauth["fix_authorship"] = None
    p6, k6 = _make_valid_eval_bundle([c_noauth])
    assert any("confirmed case has no fix_authorship" in e for e in _eval_isolated(p6, k6)[0])


@settings(deadline=None, max_examples=35)
@given(
    cid=st_ghsa_id(),
    repo=st_repo(),
    upstream_repo=st_repo(),
    shas=st.lists(st_sha40, min_size=5, max_size=5, unique=True),
    mutation=st.sampled_from((
        "missing_sources",
        "dup_source",
        "incomplete_sources",
        "unbound_repo",
        "missing_edges",
        "edge_bad_cand",
        "edge_bad_carrier",
        "edge_bad_fix",
        "edge_bad_origin",
        "fix_url_mismatch",
        "cand_url_mismatch",
    )),
)
def test_pb64_evaluate_multi_candidate_topology_invariants(
    cid: str,
    repo: str,
    upstream_repo: str,
    shas: list[str],
    mutation: str,
) -> None:
    """PB-64 (a8f62f440db, f998c98e0e3): Multi-candidate candidate_sources, candidate_fix_edges, and commit URL consistency."""
    assume(repo.lower() != upstream_repo.lower())
    cand1, cand2, carrier1, fix1, extra_sha = shas

    case = _make_valid_case(case_id=cid, repo=repo, cand_sha=cand1, fix_sha=fix1)
    case["candidate_set"] = [cand1, cand2]
    case["carrier_set"] = [carrier1]
    case["candidate_sources"] = [
        {"sha": cand1, "repository": repo},
        {"sha": cand2, "repository": repo},
    ]
    case["candidate_fix_edges"] = [
        {"candidate_sha": cand1, "carrier_sha": None, "fix_sha": fix1, "origin_kind": "direct_commit"},
        {"candidate_sha": cand2, "carrier_sha": carrier1, "fix_sha": fix1, "origin_kind": "upstream_import"},
    ]

    p_ok, k_ok = _make_valid_eval_bundle([copy.deepcopy(case)])
    assert _eval_isolated(p_ok, k_ok)[0] == []

    m = copy.deepcopy(case)
    if mutation == "missing_sources":
        del m["candidate_sources"]
    elif mutation == "dup_source":
        m["candidate_sources"].append({"sha": cand1, "repository": repo})
    elif mutation == "incomplete_sources":
        m["candidate_sources"] = [{"sha": cand1, "repository": repo}]
    elif mutation == "unbound_repo":
        m["candidate_sources"][1]["repository"] = upstream_repo
    elif mutation == "missing_edges":
        del m["candidate_fix_edges"]
    elif mutation == "edge_bad_cand":
        m["candidate_fix_edges"][0]["candidate_sha"] = extra_sha
    elif mutation == "edge_bad_carrier":
        m["candidate_fix_edges"][1]["carrier_sha"] = extra_sha
    elif mutation == "edge_bad_fix":
        m["candidate_fix_edges"][0]["fix_sha"] = extra_sha
    elif mutation == "edge_bad_origin":
        m["candidate_fix_edges"][0]["origin_kind"] = "BAD-ORIGIN!"
    elif mutation == "fix_url_mismatch":
        m["code_evidence"]["fix_url"] = f"https://github.com/{repo}/commit/{extra_sha}"
    else:
        m["code_evidence"]["candidate_url"] = f"https://github.com/{repo}/commit/{extra_sha}"

    p_bad, k_bad = _make_valid_eval_bundle([m])
    assert len(_eval_isolated(p_bad, k_bad)[0]) >= 1


@settings(deadline=None, max_examples=35)
@given(
    flag_first=st.booleans(),
    include_path=st.booleans(),
    include_flag=st.booleans(),
    extra_flags=st.lists(st.sampled_from(("--verbose", "--quiet", "--noop")), max_size=2),
)
def test_pb65_cli_flag_parsing_independent_of_order(
    flag_first: bool,
    include_path: bool,
    include_flag: bool,
    extra_flags: list[str],
) -> None:
    """PB-65 (c7179b5478b, a8f62f440db): CLI flags before or without positional path are never opened as JSON file paths."""
    with tempfile.TemporaryDirectory() as td:
        default_json = Path(td) / "default.json"
        custom_json = Path(td) / "custom.json"
        default_json.write_text(
            json.dumps({"cases": [{"case_id": "CVE-2026-65001", "advisory_url": "https://example.com/default"}]}),
            encoding="utf-8",
        )
        custom_json.write_text(
            json.dumps({"cases": [{"case_id": "CVE-2026-65002", "advisory_url": "https://example.com/custom"}]}),
            encoding="utf-8",
        )

        # (1) check_advisory_links.main(argv)
        flags = [*extra_flags, *(["--force-online"] if include_flag else [])]
        if include_path:
            cal_argv = [*flags, str(custom_json)] if flag_first else [str(custom_json), *flags]
        else:
            cal_argv = list(flags)

        checked_urls: list[str] = []
        cache_loaded: list[bool] = []

        def _fake_load():
            cache_loaded.append(True)
            return {}

        def _fake_check(u: str):
            checked_urls.append(u)
            return (200, u)

        with (
            patch.object(cal, "DEFAULT_DATA", default_json),
            patch.object(cal, "cache_load", side_effect=_fake_load),
            patch.object(cal, "cache_save", side_effect=lambda c: None),
            patch.object(cal, "check_url", side_effect=_fake_check),
        ):
            rc = cal.main(cal_argv)

        assert rc == 0
        expected_url = "https://example.com/custom" if include_path else "https://example.com/default"
        assert checked_urls == [expected_url]
        assert (len(cache_loaded) == 0) is include_flag

        # (2) site_preflight.main(argv)
        sp_flags = [*extra_flags, *(["--verify-fix-objects-live"] if include_flag else [])]
        if include_path:
            sp_argv = ["site_preflight.py", *sp_flags, str(custom_json)] if flag_first else ["site_preflight.py", str(custom_json), *sp_flags]
        else:
            sp_argv = ["site_preflight.py", *sp_flags]

        seen_payloads: list[dict] = []
        live_called: list[bool] = []

        def _fake_eval(payload, allowlist, fix_object_witness=None):
            seen_payloads.append(payload)
            return (
                [],
                [],
                {
                    "cases": len(payload.get("cases") or []),
                    "dated": 0,
                    "diffs": 0,
                    "releases": 0,
                    "languages": 0,
                    "warnings": 0,
                    "errors": 0,
                    "publication_statuses": {"confirmed": 0, "qualified": 0, "provisional": 0},
                },
            )

        with (
            patch.object(sp, "DEFAULT_DATA", default_json),
            patch.object(sp, "ALLOWLIST", Path(td) / "no_allowlist.json"),
            patch.object(sp, "FIX_OBJECT_WITNESS", Path(td) / "no_witness.json"),
            patch.object(sp, "evaluate", side_effect=_fake_eval),
            patch.object(sp, "live_fix_object_witness_errors", side_effect=lambda w: (live_called.append(True), [])[1]),
        ):
            sp_rc = sp.main(sp_argv)

        assert sp_rc == 0
        expected_cid = "CVE-2026-65002" if include_path else "CVE-2026-65001"
        assert seen_payloads[0]["cases"][0]["case_id"] == expected_cid
        assert bool(live_called) is include_flag


@settings(deadline=None, max_examples=45)
@given(
    head_fallback_code=st.sampled_from((403, 405)),
    get_ok_status=st.integers(min_value=200, max_value=399),
    perm_4xx=st.integers(min_value=400, max_value=499).filter(lambda c: c not in (403, 405, 429)),
    transient_errs=st.lists(
        st.sampled_from((429, 500, 502, 503, 504, "timeout", "urlerror")),
        min_size=0,
        max_size=5,
    ),
)
def test_pb66_check_url_head_get_fallback_fast_fail_and_backoff(
    head_fallback_code: int,
    get_ok_status: int,
    perm_4xx: int,
    transient_errs: list,
) -> None:
    """PB-66 (9fff16698eb, b92882773a6): check_url falls back HEAD->GET on 403/405, fast-fails 4xx, backs off on 429/5xx."""
    url = "https://advisories.example/CVE-2026-66000"

    # (1) HEAD 403/405 -> immediate GET with 0 sleeps
    methods: list[str] = []
    sleeps: list[float] = []

    def _fallback_open(req, timeout=10):
        methods.append(req.get_method())
        if req.get_method() == "HEAD":
            raise _make_http_error(head_fallback_code, url)
        return _FakeHTTPResponse(url + "/final", status=get_ok_status)

    with (
        patch.object(cal, "urlopen", side_effect=_fallback_open),
        patch.object(cal.time, "sleep", side_effect=sleeps.append),
    ):
        st_code, final = cal.check_url(url, attempts=6)

    assert methods == ["HEAD", "GET"]
    assert sleeps == []
    assert (st_code, final) == (get_ok_status, url + "/final")

    # (2) Permanent 4xx (not 403/405/429) fails immediately on attempt 0 with 0 sleeps and no GET
    methods.clear()
    sleeps.clear()

    def _perm_open(req, timeout=10):
        methods.append(req.get_method())
        raise _make_http_error(perm_4xx, url)

    with (
        patch.object(cal, "urlopen", side_effect=_perm_open),
        patch.object(cal.time, "sleep", side_effect=sleeps.append),
    ):
        st_code, final = cal.check_url(url, attempts=6)

    assert methods == ["HEAD"]
    assert sleeps == []
    assert (st_code, final) == (perm_4xx, url)

    # (3) k < attempts transient errors followed by 200 -> retries HEAD with exact backoff
    methods.clear()
    sleeps.clear()
    step = 0

    def _transient_open(req, timeout=10):
        nonlocal step
        methods.append(req.get_method())
        if step < len(transient_errs):
            err = transient_errs[step]
            step += 1
            if isinstance(err, int):
                raise _make_http_error(err, url)
            if err == "timeout":
                raise TimeoutError("timeout")
            raise URLError("network down")
        return _FakeHTTPResponse(url, status=200)

    with (
        patch.object(cal, "urlopen", side_effect=_transient_open),
        patch.object(cal.time, "sleep", side_effect=sleeps.append),
    ):
        st_code, final = cal.check_url(url, attempts=6)

    assert st_code == 200
    assert methods == ["HEAD"] * (len(transient_errs) + 1)
    assert sleeps == [min(30.0, 2.0 * (2**i)) for i in range(len(transient_errs))]


@settings(deadline=None, max_examples=35)
@given(
    case_outcomes=st.lists(
        st.tuples(
            st_cve_id(),
            st.one_of(
                st.none(),  # missing advisory_url
                st.integers(min_value=200, max_value=399),
                st.sampled_from((0, 199, 400, 404, 500)),
            ),
        ),
        min_size=1,
        max_size=6,
        unique_by=lambda t: t[0],
    )
)
def test_pb66_check_advisory_links_main_caches_only_2xx_3xx(case_outcomes) -> None:
    """PB-66 (9fff16698eb, b92882773a6): check_advisory_links.main caches ONLY 200..399 statuses and returns 1 on any missing/broken."""
    cases = []
    status_by_url: dict[str, int] = {}
    for cid, outcome in case_outcomes:
        if outcome is None:
            cases.append({"case_id": cid, "advisory_url": ""})
        else:
            url = f"https://advisories.example/{cid}"
            cases.append({"case_id": cid, "advisory_url": url})
            status_by_url[url] = outcome

    saved: list[dict] = []
    with tempfile.TemporaryDirectory() as td:
        data_path = Path(td) / "data.json"
        data_path.write_text(json.dumps({"cases": cases}), encoding="utf-8")
        with (
            patch.object(cal, "cache_load", return_value={}),
            patch.object(cal, "cache_save", side_effect=lambda c: saved.append(copy.deepcopy(c))),
            patch.object(cal, "check_url", side_effect=lambda u: (status_by_url[u], u)),
        ):
            rc = cal.main([str(data_path)])

    expected_ok_urls = {u for u, s in status_by_url.items() if 200 <= s < 400}
    has_missing = any(outcome is None for _, outcome in case_outcomes)
    has_broken = any(s < 200 or s >= 400 for s in status_by_url.values())
    assert rc == (1 if (has_missing or has_broken) else 0)
    if status_by_url:
        assert len(saved) == 1
        assert set(saved[0]["advisory_links"].keys()) == expected_ok_urls


@settings(deadline=None, max_examples=50)
@given(
    cache_dict=st.dictionaries(
        keys=st.text(alphabet="abcdefghijklmnopqrstuvwxyz0123456789_:/-", min_size=1, max_size=16),
        values=st.one_of(
            st.none(),
            st.booleans(),
            st.integers(min_value=-1000, max_value=1000),
            st.text(min_size=0, max_size=12),
            st.dictionaries(
                st.text(alphabet="abcde_", min_size=1, max_size=8),
                st.integers(min_value=0, max_value=10000),
                max_size=3,
            ),
        ),
        max_size=5,
    ),
    corrupt_text=st.sampled_from(("{", "[1,2", "not json", "", "null\x00bad", "[]", "null", '"str"', "123")),
    now_ts=st.floats(min_value=1_000_000.0, max_value=2_000_000_000.0, allow_nan=False, allow_infinity=False),
    ttl=st.integers(min_value=1, max_value=10_000_000),
    delta=st.floats(min_value=-10_000.0, max_value=20_000_000.0, allow_nan=False, allow_infinity=False),
    non_dict=st.one_of(st.none(), st.integers(), st.text(max_size=8), st.lists(st.integers(), max_size=3)),
    bad_verified=st.one_of(
        st.none(),
        st.booleans(),
        st.just(float("inf")),
        st.just(float("-inf")),
        st.just(float("nan")),
        st.text(max_size=8),
        st.lists(st.integers(), max_size=2),
        st.dictionaries(st.text(max_size=4), st.integers(), max_size=2),
    ),
)
def test_pb67_verify_cache_roundtrip_resilience_and_freshness(
    cache_dict: dict,
    corrupt_text: str,
    now_ts: float,
    ttl: int,
    delta: float,
    non_dict,
    bad_verified,
) -> None:
    """PB-67 (b92882773a6): verify_cache roundtrips JSON dicts, survives missing/corrupt/non-dict files, and enforces TTL freshness."""
    with tempfile.TemporaryDirectory() as td:
        cpath = Path(td) / ".verify-cache.json"
        with patch.object(verify_cache, "CACHE_PATH", cpath):
            # Missing file returns {}
            assert verify_cache.load() == {}

            # Corrupt or non-dict JSON file returns {}
            cpath.write_text(corrupt_text, encoding="utf-8")
            assert verify_cache.load() == {}

            # save() -> load() roundtrip preserves dict and writes sorted JSON
            verify_cache.save(cache_dict)
            raw = cpath.read_text(encoding="utf-8")
            assert json.loads(raw) == cache_dict
            assert verify_cache.load() == cache_dict

    # fresh() semantics with mocked time.time(), rejecting bools and non-finite floats.
    with patch.object(verify_cache.time, "time", return_value=now_ts):
        assert verify_cache.fresh(non_dict, ttl=ttl) is False
        assert verify_cache.fresh({}, ttl=ttl) is False
        assert verify_cache.fresh({"verified_at": bad_verified}, ttl=ttl) is False

        verified_at = now_ts - delta
        expected_fresh = (now_ts - verified_at) < ttl
        assert verify_cache.fresh({"verified_at": verified_at}, ttl=ttl) is expected_fresh


# ===========================================================================
# Section H: repo_lint.py — PB-68..PB-74
# ===========================================================================


@settings(deadline=None, max_examples=50)
@given(
    forbidden_paths=st.lists(
        st.tuples(
            st.sampled_from(repo_lint.FORBIDDEN_TRACKED_PREFIXES),
            st.text(alphabet="abcdefghijklmnopqrstuvwxyz0123456789_/-.", min_size=1, max_size=20),
        ).map(lambda t: t[0] + t[1]),
        min_size=0,
        max_size=5,
    ),
    safe_paths=st.lists(
        st.one_of(
            st.sampled_from(("docs/research/note.md", "scripts/.ai-slop/x.py", "web/artifacts/claims/a.json")),
            st_rel_src_path().map(lambda p: f"scripts/{p}"),
        ),
        min_size=0,
        max_size=5,
    ),
)
def test_pb68_check_no_forbidden_tracked_dirs(
    forbidden_paths: list[str],
    safe_paths: list[str],
) -> None:
    """PB-68 (uncommitted repo_lint.py): Flags exactly paths starting with FORBIDDEN_TRACKED_PREFIXES, sparing nested occurrences."""
    all_files = forbidden_paths + safe_paths
    problems = repo_lint.check_no_forbidden_tracked_dirs(all_files)
    assert len(problems) == len(forbidden_paths)
    for fp in forbidden_paths:
        assert any(fp in p for p in problems)
    for spath in safe_paths:
        assert not any(p.endswith(f": {spath}") for p in problems)


@settings(deadline=None, max_examples=35)
@given(
    ext=st.sampled_from((".py", ".ts", ".tsx", ".js", ".mjs", ".css", ".md", ".yml", ".yaml", ".sql", ".txt")),
    non_text_ext=st.sampled_from((".json", ".png", ".bin")),
    exempt_rel=st.sampled_from(("scripts/site_preflight.py", "scripts/repo_lint.py", "scripts/tests/test_cjk_fixture.py")),
    cjk=st_cjk_str,
    inject_file_cjk=st.booleans(),
    curation_is_list=st.booleans(),
    curation_cjk_field=st.sampled_from(("none", "mechanism", "description", "summary", "code_only")),
)
def test_pb69_check_english_committed_content(
    ext: str,
    non_text_ext: str,
    exempt_rel: str,
    cjk: str,
    inject_file_cjk: bool,
    curation_is_list: bool,
    curation_cjk_field: str,
) -> None:
    """PB-69 (uncommitted repo_lint.py): Flags CJK in non-exempt text files & curation prose; ignores exempt/non-text/bad-UTF8/code."""
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        tracked: list[str] = []

        # Regular tracked text file
        rel_text = f"docs/sample{ext}"
        (root / rel_text).parent.mkdir(parents=True, exist_ok=True)
        (root / rel_text).write_text(f"English text {cjk if inject_file_cjk else 'only'}.\n", encoding="utf-8")
        tracked.append(rel_text)

        # Non-text extension with CJK -> must NOT be flagged
        rel_nontext = f"data/sample{non_text_ext}"
        (root / rel_nontext).parent.mkdir(parents=True, exist_ok=True)
        (root / rel_nontext).write_text(f"raw {cjk}", encoding="utf-8")
        tracked.append(rel_nontext)

        # Exempt path with CJK -> must NOT be flagged
        (root / exempt_rel).parent.mkdir(parents=True, exist_ok=True)
        (root / exempt_rel).write_text(f"# test fixture {cjk}\n", encoding="utf-8")
        tracked.append(exempt_rel)

        # Invalid UTF-8 bytes in a .txt file -> must NOT crash
        rel_badutf8 = "docs/broken.txt"
        (root / rel_badutf8).write_bytes(b"\xff\xfe\x00\x80")
        tracked.append(rel_badutf8)

        # publication-curation.json (dict or list shape)
        entry = {
            "case_id": "CVE-2026-69000",
            "mechanism": f"mech {cjk}" if curation_cjk_field == "mechanism" else "Clean English mechanism.",
            "description": f"desc {cjk}" if curation_cjk_field == "description" else "Clean English description.",
            "code_evidence": {
                "summary": f"sum {cjk}" if curation_cjk_field == "summary" else "Clean English summary.",
                "display_hunks": [{"code": f"+// {cjk}" if curation_cjk_field == "code_only" else "+// clean"}],
            },
        }
        curation_payload = [entry] if curation_is_list else {"cases": {"CVE-2026-69000": entry}}
        curation_path = root / "scripts/publication-curation.json"
        curation_path.parent.mkdir(parents=True, exist_ok=True)
        curation_path.write_text(json.dumps(curation_payload), encoding="utf-8")

        problems = repo_lint.check_english_committed_content(root, tracked)

    expected_count = int(inject_file_cjk) + int(curation_cjk_field in ("mechanism", "description", "summary"))
    assert len(problems) == expected_count
    assert not any(exempt_rel in p or rel_nontext in p for p in problems)


@settings(deadline=None, max_examples=35)
@given(
    ui_dir=st.sampled_from(("web/src/app/", "web/src/components/")),
    ui_ext=st.sampled_from((".ts", ".tsx")),
    bad_term=st.sampled_from((
        "AI candidate",
        "candidate-change",
        "candidate commit",
        "candidate fix",
        "candidate hunk",
        "AI-assisted vulnerable code",
    )),
    case_mask=st.integers(min_value=0, max_value=(1 << 20) - 1),
    inject_ui=st.booleans(),
    curation_slot=st.sampled_from(("none", "mechanism", "summary")),
    curation_is_list=st.booleans(),
)
def test_pb70_check_reader_copy_terminology(
    ui_dir: str,
    ui_ext: str,
    bad_term: str,
    case_mask: int,
    inject_ui: bool,
    curation_slot: str,
    curation_is_list: bool,
) -> None:
    """PB-70 (uncommitted repo_lint.py): Flags forbidden candidate terms in UI .ts/.tsx & curation; ignores __tests__, other dirs, canonical copy."""
    phrase = _perturb_case(bad_term, case_mask)
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        tracked: list[str] = []

        # UI component file
        rel_ui = f"{ui_dir}Panel{ui_ext}"
        (root / rel_ui).parent.mkdir(parents=True, exist_ok=True)
        ui_copy = phrase if inject_ui else "AI-assisted change and AI-assisted fix"
        (root / rel_ui).write_text(f'export const label = "{ui_copy}";\n', encoding="utf-8")
        tracked.append(rel_ui)

        # __tests__ file with forbidden phrase -> must be ignored
        rel_test = f"{ui_dir}__tests__/Panel.test{ui_ext}"
        (root / rel_test).parent.mkdir(parents=True, exist_ok=True)
        (root / rel_test).write_text(f'const sample = "{phrase}";\n', encoding="utf-8")
        tracked.append(rel_test)

        # Non-UI path with forbidden phrase -> must be ignored
        rel_other = f"web/src/lib/internal{ui_ext}"
        (root / rel_other).parent.mkdir(parents=True, exist_ok=True)
        (root / rel_other).write_text(f'const internal = "{phrase}";\n', encoding="utf-8")
        tracked.append(rel_other)

        # Curation JSON
        entry = {
            "case_id": "CVE-2026-70000",
            "mechanism": f"The {phrase} skipped checks." if curation_slot == "mechanism" else "The AI-assisted change skipped checks.",
            "code_evidence": {
                "summary": f"The {phrase} left a gap." if curation_slot == "summary" else "The AI-assisted fix closed the gap.",
            },
        }
        curation_payload = [entry] if curation_is_list else {"cases": {"CVE-2026-70000": entry}}
        curation_path = root / "scripts/publication-curation.json"
        curation_path.parent.mkdir(parents=True, exist_ok=True)
        curation_path.write_text(json.dumps(curation_payload), encoding="utf-8")

        problems = repo_lint.check_reader_copy_terminology(root, tracked)

    expected = int(inject_ui) + int(curation_slot != "none")
    assert len(problems) == expected
    assert not any("__tests__" in p or rel_other in p for p in problems)


@settings(deadline=None, max_examples=40)
@given(
    wf_ext=st.sampled_from((".yml", ".yaml")),
    marker=st.sampled_from(repo_lint.NEON_WORKFLOW_MARKERS),
    has_neon=st.booleans(),
    auto_trigger=st.sampled_from(("push", "pull_request", "pull_request_target", "schedule")),
    trigger_mode=st.sampled_from(("uncommented", "commented", "manual_only")),
)
def test_pb71_check_ci_off_neon(
    wf_ext: str,
    marker: str,
    has_neon: bool,
    auto_trigger: str,
    trigger_mode: str,
) -> None:
    """PB-71 (uncommitted repo_lint.py): Flags workflow iff it has a Neon marker AND an uncommented automatic trigger."""
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        rel = f".github/workflows/job{wf_ext}"
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)

        if trigger_mode == "uncommented":
            on_block = f"on:\n  {auto_trigger}:\n    branches: [main]\n"
        elif trigger_mode == "commented":
            on_block = f"on:\n  workflow_dispatch:\n  # {auto_trigger}:\n"
        else:
            on_block = "on:\n  workflow_dispatch:\n"

        body = f"jobs:\n  run:\n    steps:\n      - run: echo {marker if has_neon else 'offline'}\n"
        path.write_text(on_block + body, encoding="utf-8")

        # Non-workflow YAML with Neon + push should always be ignored
        other_rel = f"docs/example{wf_ext}"
        (root / other_rel).parent.mkdir(parents=True, exist_ok=True)
        (root / other_rel).write_text(f"on:\n  {auto_trigger}:\nenv:\n  {marker}: 1\n", encoding="utf-8")

        problems = repo_lint.check_ci_off_neon(root, [rel, other_rel])

    should_flag = has_neon and trigger_mode == "uncommented"
    assert len(problems) == int(should_flag)
    if should_flag:
        assert rel in problems[0]


@settings(deadline=None, max_examples=40)
@given(
    conftest_mode=st.sampled_from(("missing", "no_guard", "guarded")),
    test_body_mode=st.sampled_from(("ast_call", "string_only", "comment_only", "other_call")),
    include_non_test_call=st.booleans(),
    dsn_arg=st.text(alphabet="abcdefghijklmnopqrstuvwxyz0123456789", min_size=1, max_size=10),
)
def test_pb72_check_tests_off_neon(
    conftest_mode: str,
    test_body_mode: str,
    include_non_test_call: bool,
    dsn_arg: str,
) -> None:
    """PB-72 (uncommitted repo_lint.py): Enforces conftest ledger_store guard and AST-scans test_*.py for direct DB connects."""
    # Dynamically assemble source strings so THIS test file contains zero direct DB connect AST calls.
    mod_name = "psy" + "copg"
    fn_name = "con" + "nect"
    call_expr = f"{mod_name}.{fn_name}({dsn_arg!r})"

    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        tracked: list[str] = []

        conftest = root / "scripts/tests/conftest.py"
        if conftest_mode != "missing":
            conftest.parent.mkdir(parents=True, exist_ok=True)
            conftest.write_text(
                "import ledger_store\n" if conftest_mode == "guarded" else "import pytest\n",
                encoding="utf-8",
            )
            tracked.append("scripts/tests/conftest.py")

        test_rel = "scripts/tests/test_sample_case.py"
        (root / test_rel).parent.mkdir(parents=True, exist_ok=True)
        if test_body_mode == "ast_call":
            src = f"def test_x():\n    return {call_expr}\n"
        elif test_body_mode == "string_only":
            src = f"def test_x():\n    return {call_expr!r}\n"
        elif test_body_mode == "comment_only":
            src = f"def test_x():\n    # {call_expr}\n    return 1\n"
        else:
            src = f"def test_x():\n    return other_mod.{fn_name}({dsn_arg!r})\n"
        (root / test_rel).write_text(src, encoding="utf-8")
        tracked.append(test_rel)

        if include_non_test_call:
            helper_rel = "scripts/helper_tool.py"
            (root / helper_rel).parent.mkdir(parents=True, exist_ok=True)
            (root / helper_rel).write_text(f"def helper():\n    return {call_expr}\n", encoding="utf-8")
            tracked.append(helper_rel)

        problems = repo_lint.check_tests_off_neon(root, tracked)

    expect_conftest_err = conftest_mode != "guarded"
    expect_ast_err = test_body_mode == "ast_call"
    assert len(problems) == int(expect_conftest_err) + int(expect_ast_err)
    assert any("conftest.py" in p for p in problems) is expect_conftest_err
    assert any(test_rel in p for p in problems) is expect_ast_err


@settings(deadline=None, max_examples=40)
@given(
    existing_name=st.text(alphabet="abcdefghijklmnopqrstuvwxyz0123456789_-", min_size=2, max_size=10).map(lambda s: s + ".md"),
    missing_name=st.text(alphabet="abcdefghijklmnopqrstuvwxyz0123456789_-", min_size=2, max_size=10).map(lambda s: s + ".md"),
    anchor=st.text(alphabet="abcdefghijklmnopqrstuvwxyz0123456789-", min_size=1, max_size=10),
    add_anchor=st.booleans(),
    include_broken=st.booleans(),
    ext_scheme=st.sampled_from(("http://", "https://", "mailto:", "file://")),
)
def test_pb73_check_markdown_links(
    existing_name: str,
    missing_name: str,
    anchor: str,
    add_anchor: bool,
    include_broken: bool,
    ext_scheme: str,
) -> None:
    """PB-73 (uncommitted repo_lint.py): Flags only broken non-image relative markdown links outside fenced code blocks."""
    assume(existing_name != missing_name and existing_name != "index.md" and missing_name != "index.md")
    frag = f"#{anchor}" if add_anchor else ""
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        docs = root / "docs"
        docs.mkdir()
        (docs / existing_name).write_text("# Target\n", encoding="utf-8")

        lines = [
            f"Valid relative: [ok]({existing_name}{frag})",
            f"External: [ext]({ext_scheme}example.com/nonexistent)",
            f"Anchor only: [sec](#{anchor})",
            "Template: [tpl]({placeholder}/missing.md)",
            f"Image ignored: ![img]({missing_name})",
            "```md",
            f"Fenced broken ignored: [fenced]({missing_name}{frag})",
            "```",
        ]
        if include_broken:
            lines.append(f"Broken relative: [bad]({missing_name}{frag})")

        (docs / "index.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
        problems = repo_lint.check_markdown_links(root, ["docs/index.md"])

    if include_broken:
        assert problems == [f"broken markdown link in docs/index.md: {missing_name}"]
    else:
        assert problems == []


@settings(deadline=None, max_examples=35)
@given(
    vocab_attr=st.sampled_from((
        "DISPOSITIONS",
        "GRANULARITIES",
        "FIX_GRANULARITIES",
        "LANDING_BASIS",
        "FP_GROUNDS",
        "IDENTITY_CLASSES",
        "DISCLOSURE_STATES",
    )),
    fresh_tokens=st.lists(
        st.text(alphabet="ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789", min_size=4, max_size=10).map(
            lambda s: f"ZXQ_SYNTH_{s}"
        ),
        min_size=1,
        max_size=3,
        unique=True,
    ),
)
def test_pb74_check_schema_vocabulary_coverage(
    vocab_attr: str,
    fresh_tokens: list[str],
) -> None:
    """PB-74 (uncommitted repo_lint.py): Real schema covers all 7 vocabularies; any omitted enum token triggers a violation."""
    assert repo_lint.check_schema_vocabulary_coverage() == []

    # Freeze baseline schema_spec() so adding fresh tokens to the live vocabulary constant simulates schema drift.
    frozen_spec = audit_record_gates.schema_spec()
    orig = getattr(audit_record_gates, vocab_attr)
    extended = type(orig)(set(orig) | set(fresh_tokens))
    try:
        setattr(audit_record_gates, vocab_attr, extended)
        with patch.object(audit_record_gates, "schema_spec", return_value=frozen_spec):
            problems = repo_lint.check_schema_vocabulary_coverage()
    finally:
        setattr(audit_record_gates, vocab_attr, orig)

    assert len(problems) == len(fresh_tokens)
    for tok in fresh_tokens:
        assert any(tok in p for p in problems)
