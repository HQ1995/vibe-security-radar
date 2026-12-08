"""Property-based regression tests for core Radar workflow modules.

Covers historical bug fixes WF-01 through WF-26 across:
- scripts/radar_focus.py (WF-01 .. WF-10)
- scripts/radar_dossier.py (WF-11 .. WF-13)
- scripts/radar_submission.py (WF-14 .. WF-15)
- scripts/compare_slots.py (WF-16)
- .agents/skills/radar-lead/scripts/recover_partials.py (WF-17)
- scripts/radar_pass.py (WF-18 .. WF-26)
"""
from __future__ import annotations

import base64
import copy
import hashlib
import json
import math
import os
import re
import sqlite3
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from json import JSONDecodeError
from pathlib import Path

import pytest
from hypothesis import assume, given, settings, strategies as st

ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = ROOT / "scripts"
LEAD_SCRIPTS = ROOT / ".agents/skills/radar-lead/scripts"
for _p in (SCRIPTS, LEAD_SCRIPTS):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import audit_record_gates as gates
import claims
import compare_slots
import ledger_store
import radar_case
import radar_dossier
import radar_focus
import radar_pass
import radar_submission
import recover_partials
from audit_reduction_gate import CAUSAL_DIMENSIONS, RESEARCH_CONTRACT, WORK_DIMENSIONS


# ---------------------------------------------------------------------------
# Shared strategies & pure fixture helpers
# ---------------------------------------------------------------------------

HEX_LOWER = "0123456789abcdef"
GHSA_CHARS = "23456789cfghjmpqrvwx"

st_sha40 = st.text(alphabet=HEX_LOWER, min_size=40, max_size=40)
st_sha64 = st.text(alphabet=HEX_LOWER, min_size=64, max_size=64)
st_ws = st.text(alphabet=" \t\r\n", min_size=0, max_size=4)
st_inline_ws = st.text(alphabet=" \t", min_size=0, max_size=4)
st_safe_token = st.text(alphabet="abcdefghijklmnopqrstuvwxyz0123456789", min_size=3, max_size=14)
st_safe_slug = st.from_regex(r"[a-z][a-z0-9-]{1,10}", fullmatch=True)
st_version_str = st.from_regex(r"(?:<|<=|>=)? ?[0-9]{1,2}\.[0-9]{1,2}\.[0-9]{1,2}", fullmatch=True)


@st.composite
def st_cve(draw) -> str:
    year = draw(st.integers(min_value=2021, max_value=2026))
    num = draw(st.integers(min_value=1000, max_value=999999))
    return f"CVE-{year}-{num}"


@st.composite
def st_ghsa(draw) -> str:
    parts = [draw(st.text(alphabet=GHSA_CHARS, min_size=4, max_size=4)) for _ in range(3)]
    return f"GHSA-{parts[0]}-{parts[1]}-{parts[2]}"


st_official_id = st.one_of(st_cve(), st_ghsa())


@st.composite
def st_repo_slug(draw) -> str:
    owner = draw(st.from_regex(r"[a-z][a-z0-9-]{1,8}", fullmatch=True))
    repo = draw(st.from_regex(r"[a-z][a-z0-9_.-]{1,10}", fullmatch=True).filter(lambda s: s not in {".", ".."}))
    return f"{owner}/{repo}"


def _perturb_case(text: str, mask: int) -> str:
    out = []
    for i, ch in enumerate(text):
        if ch.isalpha():
            out.append(ch.upper() if (mask >> (i % 30)) & 1 else ch.lower())
        else:
            out.append(ch)
    return "".join(out)


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _non_holdout_cid(seed: str) -> str:
    """Return a deterministic class_id whose SHA-256 mod 10 != 0."""
    cid = f"case-{seed}"
    suffix = 0
    while int(hashlib.sha256(cid.encode()).hexdigest(), 16) % 10 == 0:
        suffix += 1
        cid = f"case-{seed}-{suffix}"
    return cid


def _holdout_cid(seed: str) -> str:
    """Return a deterministic class_id whose SHA-256 mod 10 == 0."""
    suffix = 0
    while True:
        cid = f"holdout-{seed}-{suffix}"
        if int(hashlib.sha256(cid.encode()).hexdigest(), 16) % 10 == 0:
            return cid
        suffix += 1


def _make_receipt(case_dir: Path, role: str, rel: str = "evidence/source.txt", content: bytes = b"primary evidence\n") -> dict:
    target = case_dir / role / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(content)
    return {"path": rel, "sha256": _sha256_bytes(content)}


def _make_bound_work(receipt: dict, dims=WORK_DIMENSIONS) -> dict:
    return {
        dim: {
            "evidence_grade": "BOUND",
            "work_state": "COMPLETE",
            "finding": f"Documented {dim} finding from primary record.",
            "source_locator": f"section-{dim}",
            "missing_fact": None,
            "next_permitted_route": None,
            "routes": [],
            "evidence": [receipt],
        }
        for dim in dims
    }


def _make_not_ai_bundle(
    case_dir: Path,
    *,
    class_id: str,
    advisory_ids: list[str] | None = None,
    attribution_first: bool = False,
    case_dossier: bool = True,
    intro_sha: str = "1" * 40,
    fix_sha: str = "2" * 40,
    identity_class: str = "HUMAN",
    disclosure_convention: str = "CONVENTION_NOT_OBSERVED",
) -> tuple[dict, dict, dict, dict]:
    """Create a strictly valid, agreeing NOT_AI (info, record, work, facts) quadruple."""
    advisories = advisory_ids or ["CVE-2025-12345"]
    (case_dir / "inputs").mkdir(parents=True, exist_ok=True)
    primary_receipt = _make_receipt(case_dir, "auditor1")
    blind_receipt = _make_receipt(case_dir, "factcheck")
    info = {
        "class_id": class_id,
        "advisory_ids": list(advisories),
        "cutoff": "2026-10-15T00:00:00Z",
        "contract": {
            "version": gates.CURRENT_PROTOCOL,
            "attribution_first": attribution_first,
            "case_dossier": case_dossier,
        },
    }
    alias_entries = [{"id": aid, "state": "ACTIVE"} for aid in advisories]
    record = {
        "class_id": class_id,
        "protocol_version": gates.CURRENT_PROTOCOL,
        "verdict": "NOT_AI",
        "advisory_ids": list(advisories),
        "advisory_disposition": "ACTIVE",
        "advisory_aliases": alias_entries,
        "introducer_sha": intro_sha,
        "bic_granularity": "ATOMIC",
        "fix_sha": fix_sha,
        "fix_granularity": "ATOMIC",
        "ai_on_bic": False,
        "ai_marker": {"state": "ABSENT"},
        "fix_ai_marker": {"state": "ABSENT"},
        "identity_class": identity_class,
        "disclosure_convention": disclosure_convention,
        "impact": {
            "affected": "release branch 1.x parser module",
            "prerequisites": "untrusted input passed to parser",
            "effect": "memory exhaustion on crafted header",
        },
        "case_summary": "The vulnerability was introduced by a named human maintainer without AI involvement.",
        "reasoning": "Direct git inspection shows a named human author introduced the bounds bug before repair.",
        "flip_condition": "A primary disclosure linking an AI tool to the introducing commit.",
    }
    work = _make_bound_work(primary_receipt, CAUSAL_DIMENSIONS if attribution_first else WORK_DIMENSIONS)
    facts = {
        "class_id": class_id,
        "verdict": "NOT_AI",
        "advisory_disposition": "ACTIVE",
        "advisory_aliases": copy.deepcopy(alias_entries),
        "introducer_sha": intro_sha,
        "fix_sha": fix_sha,
        "false_positive_ground": None,
        "ai_marker_state": "ABSENT",
        "fix_ai_marker_state": "ABSENT",
        "missing_fact": None,
        "basis": "Independent reading confirms the human-authored introducing commit and clean repair.",
        "evidence": [blind_receipt],
        "details": {
            "identity_class": identity_class,
            "disclosure_convention": disclosure_convention,
        },
    }
    return info, record, work, facts


def _make_evidence_gap_bundle(
    case_dir: Path,
    *,
    class_id: str,
    advisory_ids: list[str] | None = None,
    attribution_first: bool = False,
    case_dossier: bool = True,
) -> tuple[dict, dict, dict, dict]:
    advisories = advisory_ids or ["CVE-2025-54321"]
    (case_dir / "inputs").mkdir(parents=True, exist_ok=True)
    primary_receipt = _make_receipt(case_dir, "auditor1")
    blind_receipt = _make_receipt(case_dir, "factcheck")
    info = {
        "class_id": class_id,
        "advisory_ids": list(advisories),
        "cutoff": "2026-10-15T00:00:00Z",
        "contract": {
            "version": gates.CURRENT_PROTOCOL,
            "attribution_first": attribution_first,
            "case_dossier": case_dossier,
        },
    }
    alias_entries = [{"id": aid, "state": "ACTIVE"} for aid in advisories]
    record = {
        "class_id": class_id,
        "protocol_version": gates.CURRENT_PROTOCOL,
        "verdict": "EVIDENCE_GAP",
        "advisory_ids": list(advisories),
        "advisory_disposition": "ACTIVE",
        "advisory_aliases": alias_entries,
        "introducer_sha": None,
        "bic_granularity": None,
        "fix_sha": None,
        "fix_granularity": None,
        "ai_marker": {"state": "UNKNOWN"},
        "fix_ai_marker": {"state": "UNKNOWN"},
        "impact": {
            "affected": "closed vendor binary package 2.0",
            "prerequisites": "default service listener enabled",
            "effect": "unauthenticated request bypass",
        },
        "case_summary": "The source history is private so causal attribution remains unresolved.",
        "reasoning": "Upstream ships binaries only and no public source repository exists for inspection.",
        "remaining_gap": "The upstream commit history is private and inaccessible.",
        "flip_condition": "Upstream publishes the repository history for the affected release.",
    }
    work = _make_bound_work(primary_receipt, WORK_DIMENSIONS)
    facts = {
        "class_id": class_id,
        "verdict": "EVIDENCE_GAP",
        "advisory_disposition": "ACTIVE",
        "advisory_aliases": copy.deepcopy(alias_entries),
        "introducer_sha": None,
        "fix_sha": None,
        "false_positive_ground": None,
        "ai_marker_state": "UNKNOWN",
        "fix_ai_marker_state": "UNKNOWN",
        "missing_fact": "The upstream commit history is private and inaccessible.",
        "missing_dimensions": [],
        "basis": "No public repository exists to inspect the introducing or repairing commit.",
        "evidence": [blind_receipt],
        "details": {},
    }
    return info, record, work, facts


def _make_false_positive_bundle(
    case_dir: Path,
    *,
    class_id: str,
    advisory_ids: list[str] | None = None,
) -> tuple[dict, dict, dict, dict]:
    advisories = advisory_ids or ["CVE-2025-77777"]
    (case_dir / "inputs").mkdir(parents=True, exist_ok=True)
    primary_receipt = _make_receipt(case_dir, "auditor1")
    blind_receipt = _make_receipt(case_dir, "factcheck")
    info = {
        "class_id": class_id,
        "advisory_ids": list(advisories),
        "cutoff": "2026-10-15T00:00:00Z",
        "contract": {
            "version": gates.CURRENT_PROTOCOL,
            "attribution_first": False,
            "case_dossier": True,
        },
    }
    alias_entries = [{"id": aid, "state": "ACTIVE"} for aid in advisories]
    record = {
        "class_id": class_id,
        "protocol_version": gates.CURRENT_PROTOCOL,
        "verdict": "FALSE_POSITIVE",
        "false_positive_ground": "MECHANISM_REFUTED",
        "advisory_ids": list(advisories),
        "advisory_disposition": "ACTIVE",
        "advisory_aliases": alias_entries,
        "introducer_sha": None,
        "bic_granularity": None,
        "fix_sha": None,
        "fix_granularity": None,
        "ai_marker": {"state": "UNKNOWN"},
        "fix_ai_marker": {"state": "UNKNOWN"},
        "case_summary": "The claimed code path does not serialize user-controlled fields.",
        "evidence": "Primary source inspection shows the handler returns an integer count only.",
        "flip_condition": "A proof demonstrating the claimed field is returned in the response.",
    }
    work = _make_bound_work(primary_receipt, WORK_DIMENSIONS)
    facts = {
        "class_id": class_id,
        "verdict": "FALSE_POSITIVE",
        "advisory_disposition": "ACTIVE",
        "advisory_aliases": copy.deepcopy(alias_entries),
        "introducer_sha": None,
        "fix_sha": None,
        "false_positive_ground": "MECHANISM_REFUTED",
        "ai_marker_state": "UNKNOWN",
        "fix_ai_marker_state": "UNKNOWN",
        "missing_fact": None,
        "basis": "Handler returns only a count and never exposes the claimed payload.",
        "evidence": [blind_receipt],
        "details": {},
    }
    return info, record, work, facts


class _InMemoryArchive:
    """In-memory SQLite stub implementing the subset of Postgres SQL used by radar_dossier."""

    def __init__(self):
        self.db = sqlite3.connect(":memory:")
        self.db.executescript(
            """
            CREATE TABLE ledger_source_blobs(sha256 TEXT PRIMARY KEY, body BLOB NOT NULL);
            CREATE TABLE ledger_source_manifests(
                class_id TEXT, revision INTEGER, record_sha256 TEXT, manifest TEXT,
                PRIMARY KEY(class_id, revision)
            );
            """
        )

    def execute(self, sql, params):
        if "ANY(%s)" in sql:
            (values,) = params
            placeholders = ",".join("?" for _ in values)
            sql = sql.replace("ANY(%s)", f"({placeholders})").replace(" = (", " IN (")
            params = values
        return self.db.execute(sql.replace("%s", "?"), params)


def _find_nonempty_container_close_positions(raw_json: str) -> list[int]:
    """Scan serialized JSON and return indices of `}`/`]` closing non-empty objects/arrays."""
    in_string = False
    escape = False
    stack: list[tuple[str, bool]] = []  # (open_char, has_content)
    closes: list[int] = []
    for i, ch in enumerate(raw_json):
        if in_string:
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_string = False
            continue
        if ch in " \t\r\n":
            continue
        if ch == '"':
            if stack:
                stack[-1] = (stack[-1][0], True)
            in_string = True
        elif ch in "{[":
            if stack:
                stack[-1] = (stack[-1][0], True)
            stack.append((ch, False))
        elif ch in "}]":
            _, has_content = stack.pop()
            if has_content:
                closes.append(i)
        else:
            if stack:
                stack[-1] = (stack[-1][0], True)
    return closes


def _write_jsonl(path: Path, rows: list[dict]) -> None:
    path.write_text(
        "".join(json.dumps(r, ensure_ascii=False) + "\n" for r in rows),
        encoding="utf-8",
    )


# ===========================================================================
# 1. scripts/radar_focus.py  (WF-01 .. WF-10)
# ===========================================================================


@settings(deadline=None, max_examples=60)
@given(
    affected=st.lists(st_version_str, min_size=1, max_size=4),
    fixed=st.lists(st_version_str, min_size=1, max_size=4),
    min_fixes=st.lists(st_sha40, min_size=0, max_size=4),
    clone_sha=st_sha40,
    id_class=st.sampled_from(sorted(gates.IDENTITY_CLASSES)),
    disc_conv=st.sampled_from(sorted(gates.DISCLOSURE_STATES)),
    ws_l=st_inline_ws,
    ws_r=st_inline_ws,
    mask=st.integers(min_value=0, max_value=(1 << 30) - 1),
    use_hyphen=st.booleans(),
    null_keys=st.sets(st.sampled_from(radar_focus.DETAIL_FIELDS), max_size=4),
    data=st.data(),
)
def test_wf01_comparable_details_idempotence_and_normalization(
    affected, fixed, min_fixes, clone_sha, id_class, disc_conv, ws_l, ws_r, mask, use_hyphen, null_keys, data
):
    """WF-01 (7e3a1762b74, 27ebb0c6eda, uncommitted): comparable_details is idempotent,
    strips None values, equates singleton strings and lists, and normalizes order/whitespace/case/hyphens."""
    aff_perm = data.draw(st.permutations(affected))
    aff_noisy = [f"{ws_l}{v}{ws_r}" for v in aff_perm] + [affected[0], "   ", ""]
    fix_perm = data.draw(st.permutations(fixed))
    fix_noisy = [f"{ws_l}{v}{ws_r}" for v in fix_perm] + [fixed[0], "\t "]
    mfs_perm = data.draw(st.permutations(min_fixes))
    mfs_noisy = [f"{ws_l}{_perturb_case(s, mask)}{ws_r}" for s in mfs_perm] + (
        [min_fixes[0].upper(), "  "] if min_fixes else ["  "]
    )
    id_noisy = f"{ws_l}{_perturb_case(id_class.replace('_', '-' if use_hyphen else '_'), mask)}{ws_r}"
    disc_noisy = f"{ws_l}{_perturb_case(disc_conv, mask)}{ws_r}"
    clone_noisy = f"{ws_l}{_perturb_case(clone_sha, mask)}{ws_r}"

    clean = {
        "affected_versions": affected,
        "fixed_versions": fixed,
        "minimum_fix_set": min_fixes,
        "clone_head_sha": clone_sha,
        "identity_class": id_class,
        "disclosure_convention": disc_conv,
    }
    noisy = {
        "affected_versions": aff_noisy,
        "fixed_versions": fix_noisy,
        "minimum_fix_set": mfs_noisy,
        "clone_head_sha": clone_noisy,
        "identity_class": id_noisy,
        "disclosure_convention": disc_noisy,
    }

    norm_clean = radar_focus.comparable_details(clean)
    norm_noisy = radar_focus.comparable_details(noisy)

    # Normalization equivalence & idempotence
    assert norm_clean == norm_noisy
    assert radar_focus.comparable_details(norm_noisy) == norm_noisy
    assert all(v is not None for v in norm_noisy.values())

    # Null-stripping invariance for absent keys
    absent = {k: None for k in null_keys if k not in norm_clean}
    assert radar_focus.comparable_details({**norm_clean, **absent}) == norm_clean

    # Singleton string vs single-element/duplicated/blank-padded list equivalence
    s_aff = affected[0]
    s_fix = fixed[0]
    assert radar_focus.comparable_details({"affected_versions": f"{ws_l}{s_aff}{ws_r}"}) == (
        radar_focus.comparable_details({"affected_versions": [s_aff, s_aff, "   "]})
    )
    assert radar_focus.comparable_details({"fixed_versions": f"{ws_l}{s_fix}{ws_r}"}) == (
        radar_focus.comparable_details({"fixed_versions": [s_fix, f"{ws_l}{s_fix}{ws_r}", "\t"]})
    )

    # Canonical lowercase/uppercase/underscore output forms
    assert norm_noisy["clone_head_sha"] == clone_sha.lower()
    assert norm_noisy["minimum_fix_set"] == sorted({s.lower() for s in min_fixes})
    assert norm_noisy["identity_class"] == id_class
    assert norm_noisy["disclosure_convention"] == disc_conv


@settings(deadline=None, max_examples=35)
@given(
    unknown_keys=st.sets(
        st_safe_token.filter(lambda k: k not in {*radar_focus.DETAIL_FIELDS, "withdrawal_review"}),
        min_size=1,
        max_size=4,
    ),
    id_class=st.sampled_from(sorted(gates.IDENTITY_CLASSES)),
    disc_conv=st.sampled_from(sorted(gates.DISCLOSURE_STATES)),
    bad_enum=st_safe_token.filter(
        lambda s: s.upper().replace("-", "_") not in gates.IDENTITY_CLASSES
        and s.upper() not in gates.DISCLOSURE_STATES
    ),
    mask=st.integers(min_value=0, max_value=(1 << 20) - 1),
)
def test_wf01_validate_facts_unknown_fields_and_enum_checks(unknown_keys, id_class, disc_conv, bad_enum, mask):
    """WF-01 (7e3a1762b74, 27ebb0c6eda, uncommitted): validate_facts reports every unknown
    detail key sorted, enforces normalized enums, and accepts valid mixed-case/hyphen enums."""
    with tempfile.TemporaryDirectory() as tmp:
        # Resolve tmpdir because radar_focus.source_receipt resolves `path` without resolving `case`.
        case_dir = Path(tmp).resolve() / "001"
        info, _, _, facts = _make_not_ai_bundle(case_dir, class_id="case-wf01")

        # Valid normalized enums (with case/hyphen/whitespace perturbations) are accepted
        valid_facts = copy.deepcopy(facts)
        valid_facts["details"] = {
            "identity_class": f"  {_perturb_case(id_class.replace('_', '-'), mask)} ",
            "disclosure_convention": f" {_perturb_case(disc_conv, mask)}  ",
        }
        radar_focus.validate_facts(case_dir, info, valid_facts)

        # Unknown fields must ALL be named in the ValueError
        bad_unknown = copy.deepcopy(facts)
        bad_unknown["details"] = {**facts["details"], **{k: "val" for k in unknown_keys}}
        with pytest.raises(ValueError) as exc_info:
            radar_focus.validate_facts(case_dir, info, bad_unknown)
        msg = str(exc_info.value)
        assert ", ".join(sorted(unknown_keys)) in msg

        # Invalid identity_class and disclosure_convention must raise ValueError
        bad_id = copy.deepcopy(facts)
        bad_id["details"] = {"identity_class": bad_enum}
        with pytest.raises(ValueError, match="identity_class"):
            radar_focus.validate_facts(case_dir, info, bad_id)

        bad_disc = copy.deepcopy(facts)
        bad_disc["details"] = {"disclosure_convention": bad_enum}
        with pytest.raises(ValueError, match="disclosure_convention"):
            radar_focus.validate_facts(case_dir, info, bad_disc)


@settings(deadline=None, max_examples=60)
@given(
    valid_ids=st.lists(st_official_id, min_size=1, max_size=5, unique_by=str.upper),
    states=st.lists(st.sampled_from(sorted(radar_focus.STATES)), min_size=5, max_size=5),
    mask=st.integers(min_value=0, max_value=(1 << 30) - 1),
    bad_kind=st.sampled_from([
        "non_list_none",
        "non_list_dict",
        "non_list_str",
        "empty_list",
        "non_dict_item",
        "missing_id",
        "non_str_id",
        "empty_id",
        "non_str_state",
        "invalid_state",
        "case_collision",
    ]),
    data=st.data(),
)
def test_wf02_aliases_type_safety_and_normalization(valid_ids, states, mask, bad_kind, data):
    """WF-02 (461f1d3cc77, 8be4482147f): aliases() normalizes valid alias lists invariant
    to case and permutation, and always raises ValueError (never TypeError/KeyError/AttributeError) on malformed input."""
    items = [{"id": aid, "state": states[i]} for i, aid in enumerate(valid_ids)]
    perturbed = [
        {"id": _perturb_case(item["id"], mask + i), "state": item["state"]}
        for i, item in enumerate(items)
    ]
    permuted = list(data.draw(st.permutations(perturbed)))

    res_base = radar_focus.aliases(items)
    res_perm = radar_focus.aliases(permuted)
    assert res_base == res_perm
    assert len(res_base) == len(valid_ids)
    assert all(k == k.upper() and v in radar_focus.STATES for k, v in res_base.items())

    bad_payloads = {
        "non_list_none": None,
        "non_list_dict": {"id": valid_ids[0], "state": "ACTIVE"},
        "non_list_str": valid_ids[0],
        "empty_list": [],
        "non_dict_item": [valid_ids[0]],
        "missing_id": [{"state": "ACTIVE"}],
        "non_str_id": [{"id": 12345, "state": "ACTIVE"}],
        "empty_id": [{"id": "", "state": "ACTIVE"}],
        "non_str_state": [{"id": valid_ids[0], "state": None}],
        "invalid_state": [{"id": valid_ids[0], "state": "BOGUS_STATE"}],
        "case_collision": [
            {"id": valid_ids[0].lower(), "state": "ACTIVE"},
            {"id": valid_ids[0].upper(), "state": "WITHDRAWN"},
        ],
    }
    with pytest.raises(ValueError):
        radar_focus.aliases(bad_payloads[bad_kind])


_tricky_strings = st.one_of(
    st.text(alphabet='abc123 ,}]:[{"\\\n\t', min_size=0, max_size=25),
    st.sampled_from([
        'code: [1, 2,], {"k": "v",}',
        'tricky ,} and ,] and ,, inside quotes',
        'line1\n"quoted,}"\nline2',
        "unicode café — naïve ,]",
    ]),
)
_json_leaf = st.one_of(st.none(), st.booleans(), st.integers(-1000, 1000), _tricky_strings)
_json_val = st.recursive(
    _json_leaf,
    lambda children: st.one_of(
        st.lists(children, max_size=4),
        st.dictionaries(st.text(alphabet="abcdefghij_", min_size=1, max_size=8), children, max_size=4),
    ),
    max_leaves=12,
)
_nonempty_json_dict = st.dictionaries(
    st.text(alphabet="abcdefghij_", min_size=1, max_size=8), _json_val, min_size=1, max_size=5
)


@settings(deadline=None, max_examples=60)
@given(obj=_nonempty_json_dict, ws=st_ws, data=st.data())
def test_wf03_load_message_single_trailing_comma_recovery(obj, ws, data):
    """WF-03 (f2ac47bdba3): _load_message recovers a single stray trailing comma before
    any non-empty container's closing `}` or `]` without corrupting quoted strings."""
    raw = json.dumps(obj, ensure_ascii=False)
    assert radar_focus._load_message(raw) == obj
    positions = _find_nonempty_container_close_positions(raw)
    assert positions
    pos = data.draw(st.sampled_from(positions))
    mutated = raw[:pos] + "," + ws + raw[pos:]
    recovered = radar_focus._load_message(mutated)
    assert recovered == obj


@settings(deadline=None, max_examples=50)
@given(
    ws1=st_ws,
    ws2=st_ws,
    pattern=st.sampled_from([
        "empty_obj_comma",
        "empty_arr_comma",
        "double_comma_arr",
        "double_comma_obj",
        "colon_comma",
        "two_trailing_commas",
    ]),
)
def test_wf03_load_message_rejects_malformed_commas(ws1, ws2, pattern):
    """WF-03 (f2ac47bdba3): _load_message must reject empty-container commas, double commas,
    colon-commas, and multiple trailing commas."""
    payloads = {
        "empty_obj_comma": f"{{{ws1},{ws2}}}",
        "empty_arr_comma": f'{{"a": [{ws1},{ws2}]}}',
        "double_comma_arr": f'{{"a": [1,{ws1},{ws2}]}}',
        "double_comma_obj": f'{{"a": 1,{ws1},{ws2}}}',
        "colon_comma": f'{{"a": {ws1},{ws2}}}',
        "two_trailing_commas": f'{{"a": [1,{ws1}], "b": 2,{ws2}}}',
    }
    with pytest.raises((JSONDecodeError, ValueError)):
        radar_focus._load_message(payloads[pattern])


@settings(deadline=None, max_examples=50)
@given(
    payload=st.dictionaries(
        st_safe_token.filter(lambda k: k != "stop"),
        st.one_of(st.integers(-50, 50), st_safe_token, st.booleans()),
        min_size=1,
        max_size=4,
    ),
    commentary_texts=st.lists(
        st.text(alphabet="abcdefghijklmnopqrstuvwxyz0123456789 .:,;[]{}()", min_size=1, max_size=40).filter(
            lambda t: "operating stop" not in t.lower() and "safety refusal" not in t.lower()
        ),
        min_size=0,
        max_size=4,
    ),
    fence=st.sampled_from(["none", "bare", "json"]),
    use_phase=st.booleans(),
    ws=st_ws,
    data=st.data(),
)
def test_wf04_reply_object_phase_isolation_and_fence_stripping(payload, commentary_texts, fence, use_phase, ws, data):
    """WF-04 (461f1d3cc77, 96412123ce3, d73e483e3cd): reply_object isolates final_answer from
    commentary prose and non-message items and strips markdown code fences cleanly."""
    encoded = json.dumps(payload)
    if fence == "json":
        final_text = f"{ws}```json\n{encoded}\n```{ws}"
    elif fence == "bare":
        final_text = f"{ws}```\n{encoded}\n```{ws}"
    else:
        final_text = f"{ws}{encoded}{ws}"

    if use_phase:
        items = [{"type": "reasoning", "summary": ["ignored"]}]
        for prose in commentary_texts:
            items.append({
                "type": "message",
                "phase": "commentary",
                "content": [{"type": "output_text", "text": prose}],
            })
        items.append({
            "type": "message",
            "phase": "final_answer",
            "content": [{"type": "output_text", "text": final_text}],
        })
        items = list(data.draw(st.permutations(items)))
    else:
        items = [
            {"type": "function_call", "name": "noop"},
            {"type": "message", "content": [{"type": "output_text", "text": final_text}]},
        ]

    resp = {"status": "completed", "output": items}
    assert radar_focus.reply_object(resp) == payload


@settings(deadline=None, max_examples=50)
@given(
    stop_kind=st.sampled_from(["refusal_part", "json_stop", "prose_operating_stop", "prose_safety_refusal"]),
    stop_phase=st.sampled_from(["commentary", "final_answer", None]),
    status=st.sampled_from(["completed", "incomplete", "failed"]),
    reason=st_safe_token,
    bad_count=st.sampled_from([0, 2, 3]),
    bad_json=st.sampled_from(["{not json", '{"a": [1, 2', '{"a": 1, "a": 2}', "[1, 2, 3]"]),
)
def test_wf04_reply_object_stop_precedence_cardinality_and_error_propagation(
    stop_kind, stop_phase, status, reason, bad_count, bad_json
):
    """WF-04 (461f1d3cc77, 96412123ce3, d73e483e3cd): stops/refusals win across every phase and status,
    final_answer cardinality is strictly 1 when phased, invalid final JSON preserves __cause__, and
    non-completed non-stop replies are rejected."""
    # 1. Stop/refusal precedence in ANY phase and ANY status
    if stop_kind == "refusal_part":
        stop_msg = {"type": "message", "content": [{"type": "refusal", "refusal": reason}]}
    elif stop_kind == "json_stop":
        stop_msg = {"type": "message", "content": [{"type": "output_text", "text": json.dumps({"stop": reason})}]}
    elif stop_kind == "prose_operating_stop":
        stop_msg = {"type": "message", "content": [{"type": "output_text", "text": f"Notice: operating stop ({reason})"}]}
    else:
        stop_msg = {"type": "message", "content": [{"type": "output_text", "text": f"SAFETY REFUSAL: {reason}"}]}
    if stop_phase is not None:
        stop_msg["phase"] = stop_phase

    normal_final = {
        "type": "message",
        "phase": "final_answer",
        "content": [{"type": "output_text", "text": json.dumps({"ok": True})}],
    }
    res = radar_focus.reply_object({"status": status, "output": [stop_msg, normal_final]})
    assert isinstance(res, dict) and res.get("stop")

    # 2. Final-answer cardinality != 1 when phased
    phased_msgs = [
        {"type": "message", "phase": "commentary", "content": [{"type": "output_text", "text": "thinking..."}]}
    ] + [
        {"type": "message", "phase": "final_answer", "content": [{"type": "output_text", "text": '{"ok": true}'}]}
        for _ in range(bad_count)
    ]
    with pytest.raises(ValueError, match="expected one final answer"):
        radar_focus.reply_object({"status": "completed", "output": phased_msgs})

    # 3. Specific JSON error propagation with __cause__
    err_resp = {
        "status": "completed",
        "output": [
            {"type": "message", "phase": "final_answer", "content": [{"type": "output_text", "text": bad_json}]}
        ],
    }
    with pytest.raises(ValueError) as exc_info:
        radar_focus.reply_object(err_resp)
    assert str(exc_info.value).startswith("invalid document reply: ")
    assert isinstance(exc_info.value.__cause__, ValueError)
    assert str(exc_info.value.__cause__) in str(exc_info.value)

    # 4. Incomplete status without stop raises ValueError
    if status != "completed":
        with pytest.raises(ValueError, match="incomplete provider reply"):
            radar_focus.reply_object({"status": status, "output": [normal_final]})


@settings(deadline=None, max_examples=40)
@given(
    role=st.sampled_from(["auditor1", "factcheck", "adjudicator"]),
    filename=st.from_regex(r"[a-z0-9_-]{3,12}\.txt", fullmatch=True),
    payload=st.binary(min_size=1, max_size=256),
    scenario=st.sampled_from([
        "allowed_inputs",
        "allowed_evidence",
        "allowed_checks",
        "other_role_evidence",
        "outside_case",
        "symlink_escape",
        "inputs_readme",
        "inputs_sources",
        "zero_bytes",
        "bad_sha",
        "missing_file",
    ]),
)
def test_wf05_source_receipt_confinement_index_and_digest(role, filename, payload, scenario):
    """WF-05 (461f1d3cc77): source_receipt confines paths to (inputs, <role>/evidence, <role>/checks) even under symlinked ancestors,
    excludes index files (README.md, SOURCES.json), and enforces regular non-empty matching-SHA files."""
    with tempfile.TemporaryDirectory() as tmp:
        real_root = Path(tmp).resolve()
        real_case = real_root / "real" / "case001"
        sym_parent = real_root / "link-parent"
        sym_parent.symlink_to(real_root / "real")
        case_dir = sym_parent / "case001"
        other_role = "auditor2" if role != "auditor2" else "auditor1"
        for sub in ("inputs", f"{role}/evidence", f"{role}/checks", f"{other_role}/evidence"):
            (real_case / sub).mkdir(parents=True, exist_ok=True)
        outside_file = real_root / "outside.txt"
        outside_file.write_bytes(payload)

        sha = _sha256_bytes(payload)
        expected_ok = False
        expected_path = None

        if scenario == "allowed_inputs":
            target = case_dir / "inputs" / filename
            target.write_bytes(payload)
            item = {"path": f"../inputs/{filename}", "sha256": sha}
            expected_ok, expected_path = True, target.resolve()
        elif scenario == "allowed_evidence":
            target = case_dir / role / "evidence" / filename
            target.write_bytes(payload)
            item = {"path": f"evidence/{filename}", "sha256": sha}
            expected_ok, expected_path = True, target.resolve()
        elif scenario == "allowed_checks":
            target = case_dir / role / "checks" / filename
            target.write_bytes(payload)
            item = {"path": f"checks/{filename}", "sha256": sha}
            expected_ok, expected_path = True, target.resolve()
        elif scenario == "other_role_evidence":
            target = case_dir / other_role / "evidence" / filename
            target.write_bytes(payload)
            item = {"path": f"../{other_role}/evidence/{filename}", "sha256": sha}
        elif scenario == "outside_case":
            item = {"path": "../../outside.txt", "sha256": sha}
        elif scenario == "symlink_escape":
            link = case_dir / role / "evidence" / filename
            link.symlink_to(outside_file)
            item = {"path": f"evidence/{filename}", "sha256": sha}
        elif scenario == "inputs_readme":
            target = case_dir / "inputs" / "README.md"
            target.write_bytes(payload)
            item = {"path": "../inputs/README.md", "sha256": sha}
        elif scenario == "inputs_sources":
            target = case_dir / "inputs" / "SOURCES.json"
            target.write_bytes(payload)
            item = {"path": "../inputs/SOURCES.json", "sha256": sha}
        elif scenario == "zero_bytes":
            target = case_dir / role / "evidence" / filename
            target.write_bytes(b"")
            item = {"path": f"evidence/{filename}", "sha256": _sha256_bytes(b"")}
        elif scenario == "bad_sha":
            target = case_dir / role / "evidence" / filename
            target.write_bytes(payload)
            wrong = ("0" if sha[0] != "0" else "1") + sha[1:]
            item = {"path": f"evidence/{filename}", "sha256": wrong}
        else:  # missing_file
            item = {"path": f"evidence/missing-{filename}", "sha256": sha}

        if expected_ok:
            assert radar_focus.source_receipt(case_dir, role, item) == expected_path
        else:
            with pytest.raises((ValueError, FileNotFoundError)):
                radar_focus.source_receipt(case_dir, role, item)


@settings(deadline=None, max_examples=35)
@given(
    p_versions=st.one_of(st.none(), st.sampled_from(["1.0.0 - 1.2.0", "2.0.0 - 2.1.0"])),
    b_versions=st.one_of(st.none(), st.sampled_from(["1.0.0 - 1.2.0", "2.0.0 - 2.1.0"])),
    p_aff=st.one_of(st.none(), st.lists(st_version_str, min_size=1, max_size=2)),
    b_aff=st.one_of(st.none(), st.lists(st_version_str, min_size=1, max_size=2)),
    p_fix_ver=st.one_of(st.none(), st.lists(st_version_str, min_size=1, max_size=2)),
    b_fix_ver=st.one_of(st.none(), st.lists(st_version_str, min_size=1, max_size=2)),
    p_rel=st.one_of(st.none(), st.sampled_from(["v1.2.1", "v2.1.1"])),
    b_rel=st.one_of(st.none(), st.sampled_from(["v1.2.1", "v2.1.1"])),
    p_head=st.one_of(st.none(), st.sampled_from(["a" * 40, "b" * 40])),
    b_head=st.one_of(st.none(), st.sampled_from(["a" * 40, "b" * 40])),
    p_mfs=st.one_of(st.none(), st.lists(st.sampled_from(["c" * 40, "d" * 40]), min_size=1, max_size=2)),
    b_mfs=st.one_of(st.none(), st.lists(st.sampled_from(["c" * 40, "d" * 40]), min_size=1, max_size=2)),
    p_id=st.sampled_from(["HUMAN", "HUMAN_GH_NOREPLY"]),
    b_id=st.one_of(st.none(), st.sampled_from(["HUMAN", "HUMAN_GH_NOREPLY"])),
    p_disc=st.sampled_from(sorted(gates.DISCLOSURE_STATES)),
    b_disc=st.one_of(st.none(), st.sampled_from(sorted(gates.DISCLOSURE_STATES))),
)
def test_wf06_route_per_field_detail_mismatch_diagnostics(
    p_versions, b_versions, p_aff, b_aff, p_fix_ver, b_fix_ver, p_rel, b_rel,
    p_head, b_head, p_mfs, b_mfs, p_id, b_id, p_disc, b_disc
):
    """WF-06 (a4bf7e336d1): route() reports exact per-field sorted diagnostics
    (`only in blind facts`, `only in primary record`, `differs`) instead of an opaque bucket."""
    with tempfile.TemporaryDirectory() as tmp:
        case_dir = Path(tmp).resolve() / "001"
        cid = _non_holdout_cid("wf06")
        info, record, work, facts = _make_not_ai_bundle(
            case_dir,
            class_id=cid,
            attribution_first=False,
            identity_class=p_id,
            disclosure_convention=p_disc,
        )
        p_optional = {
            "versions": p_versions,
            "affected_versions": p_aff,
            "fixed_versions": p_fix_ver,
            "fixed_release": p_rel,
            "clone_head_sha": p_head,
            "minimum_fix_set": p_mfs,
        }
        for k, v in p_optional.items():
            if v is not None:
                record[k] = v

        b_details = {
            "versions": b_versions,
            "affected_versions": b_aff,
            "fixed_versions": b_fix_ver,
            "fixed_release": b_rel,
            "clone_head_sha": b_head,
            "minimum_fix_set": b_mfs,
            "identity_class": b_id,
            "disclosure_convention": b_disc,
        }
        facts["details"] = {k: v for k, v in b_details.items() if v is not None}

        res = radar_focus.route(case_dir, info, record, work, facts)

        D = radar_focus.comparable_details({k: record[k] for k in radar_focus.DETAIL_FIELDS if record.get(k)})
        B = radar_focus.comparable_details(dict(facts.get("details") or {}))
        expected = []
        for k in sorted(D.keys() | B.keys()):
            if k not in D:
                expected.append(f"{k} only in blind facts")
            elif k not in B:
                expected.append(f"{k} only in primary record")
            elif D[k] != B[k]:
                expected.append(f"{k} differs")

        assert res["reasons"] == expected
        assert res["path"] == ("expanded" if expected else "direct")
        assert "identity, repair set or version boundary" not in res["reasons"]


@settings(deadline=None, max_examples=35)
@given(
    diff_fix_sha=st.booleans(),
    diff_fix_marker=st.booleans(),
    diff_version_details=st.booleans(),
    diff_min_fix_set=st.booleans(),
    noncausal_work_mode=st.sampled_from(["clean", "unfinished_fix", "boundary_versions"]),
    blind_noncausal_gap=st.booleans(),
    causal_fault=st.sampled_from(["introducer_sha", "ai_marker_state", "unfinished_bic", "boundary_ai"]),
)
def test_wf07_route_attribution_first_independence(
    diff_fix_sha, diff_fix_marker, diff_version_details, diff_min_fix_set,
    noncausal_work_mode, blind_noncausal_gap, causal_fault
):
    """WF-07 (565eb10cb95): attribution_first=True isolates settled causal attribution from repair/version
    disagreements and non-causal work states, while attribution_first=False escalates them and causal faults
    still escalate in BOTH modes."""
    assume(
        diff_fix_sha or diff_fix_marker or diff_version_details or diff_min_fix_set
        or noncausal_work_mode != "clean" or blind_noncausal_gap
    )
    with tempfile.TemporaryDirectory() as tmp:
        case_dir = Path(tmp).resolve() / "001"
        cid = _non_holdout_cid("wf07")
        info_full, record, work, facts = _make_not_ai_bundle(
            case_dir, class_id=cid, attribution_first=False, case_dossier=True
        )
        primary_receipt = work["advisory"]["evidence"][0]

        if diff_fix_sha:
            facts["fix_sha"] = "f" * 40
        if diff_fix_marker:
            facts["fix_ai_marker_state"] = "UNKNOWN"
        if diff_version_details:
            record["affected_versions"] = ["< 1.2.3"]
            record["fixed_versions"] = ["1.2.3"]
            record["fixed_release"] = "v1.2.3"
            record["clone_head_sha"] = "e" * 40
            facts["details"]["affected_versions"] = ["< 9.9.9"]
            facts["details"]["fixed_release"] = "v9.9.9"
        if diff_min_fix_set:
            record["minimum_fix_set"] = ["2" * 40]
            facts["details"]["minimum_fix_set"] = ["9" * 40]

        if noncausal_work_mode == "unfinished_fix":
            work["fix"] = {
                "evidence_grade": "UNRESOLVED",
                "work_state": "UNFINISHED",
                "finding": "Repair commit check pending.",
                "source_locator": "pending",
                "missing_fact": "Backport commit hash on release branch.",
                "next_permitted_route": "r-fix",
                "routes": [{
                    "id": "r-fix",
                    "question": "Which commit patched branch 1.x?",
                    "source": "upstream git history",
                    "evidence_type": "commit",
                    "status": "PENDING",
                }],
                "evidence": [primary_receipt],
            }
        elif noncausal_work_mode == "boundary_versions":
            work["versions"] = {
                "evidence_grade": "QUALIFIED_BOUNDARY",
                "work_state": "COMPLETE",
                "finding": "Release tags are incomplete for older branches.",
                "source_locator": "tags",
                "missing_fact": "First published affected package tag.",
                "next_permitted_route": None,
                "routes": [{
                    "id": "r-ver",
                    "question": "Which tag first shipped the defect?",
                    "source": "upstream tags",
                    "evidence_type": "tag",
                    "status": "UNAVAILABLE",
                    "observation": "Tags prior to 2.0 were removed by upstream.",
                    "evidence": [primary_receipt],
                }],
                "evidence": [primary_receipt],
            }

        if blind_noncausal_gap:
            facts["missing_fact"] = "Release tag for fix was not listed in advisory."
            facts["missing_dimensions"] = ["fix", "versions"]

        # 1. Under attribution_first=True, ALL non-causal diffs/states stay direct with zero reasons
        info_af = copy.deepcopy(info_full)
        info_af["contract"]["attribution_first"] = True
        res_af = radar_focus.route(case_dir, info_af, record, work, facts)
        assert res_af == {"path": "direct", "reasons": []}

        # 2. Under attribution_first=False, ANY non-causal diff/state MUST leave direct
        res_full = radar_focus.route(case_dir, info_full, record, work, facts)
        assert res_full["path"] in {"sources", "expanded"}
        assert len(res_full["reasons"]) > 0

        # 3. Any causal fault MUST escalate under BOTH attribution_first=True and False
        rec_c, work_c, facts_c = copy.deepcopy(record), copy.deepcopy(work), copy.deepcopy(facts)
        if causal_fault == "introducer_sha":
            facts_c["introducer_sha"] = "9" * 40
        elif causal_fault == "ai_marker_state":
            facts_c["ai_marker_state"] = "UNKNOWN"
        elif causal_fault == "unfinished_bic":
            work_c["bic"] = {
                "evidence_grade": "UNRESOLVED",
                "work_state": "UNFINISHED",
                "finding": "BIC search unfinished.",
                "source_locator": "pending",
                "missing_fact": "Original introducing commit.",
                "next_permitted_route": "r-bic",
                "routes": [{
                    "id": "r-bic",
                    "question": "Which commit introduced the bug?",
                    "source": "git log",
                    "evidence_type": "commit",
                    "status": "PENDING",
                }],
                "evidence": [primary_receipt],
            }
        else:  # boundary_ai
            work_c["ai"] = {
                "evidence_grade": "QUALIFIED_BOUNDARY",
                "work_state": "COMPLETE",
                "finding": "AI check reached boundary.",
                "source_locator": "boundary",
                "missing_fact": "Author metadata absent from mirror.",
                "next_permitted_route": None,
                "routes": [{
                    "id": "r-ai",
                    "question": "Did the commit carry AI markers?",
                    "source": "mirror",
                    "evidence_type": "commit",
                    "status": "UNAVAILABLE",
                    "observation": "Mirror stripped trailers.",
                    "evidence": [primary_receipt],
                }],
                "evidence": [primary_receipt],
            }

        assert radar_focus.route(case_dir, info_af, rec_c, work_c, facts_c)["path"] != "direct"
        assert radar_focus.route(case_dir, info_full, rec_c, work_c, facts_c)["path"] != "direct"


@settings(deadline=None, max_examples=45)
@given(
    attribution_first=st.booleans(),
    bp_set=st.lists(st.sampled_from(WORK_DIMENSIONS), min_size=1, max_size=4, unique=True),
    bb_mode=st.sampled_from([
        "exact_perm",
        "different_subset",
        "add_noncausal",
        "none",
        "not_a_list",
        "non_str_elem",
    ]),
    missing_fact=st.sampled_from([
        None,
        "",
        "   \t\n ",
        123,
        "The upstream private commit history is unavailable.",
    ]),
    data=st.data(),
)
def test_wf08_route_agreed_gap_exact_dimensions_and_nonblank_missing_fact(
    attribution_first, bp_set, bb_mode, missing_fact, data
):
    """WF-08 (4307903fbef, 244f5f430dc, 565eb10cb95): agreed_gap routes direct IFF missing_fact is
    non-blank str, blind missing_dimensions is list[str], and effective unresolved dimensions match exactly."""
    with tempfile.TemporaryDirectory() as tmp:
        case_dir = Path(tmp).resolve() / "001"
        cid = _non_holdout_cid("wf08")
        info, record, work, facts = _make_evidence_gap_bundle(
            case_dir, class_id=cid, attribution_first=attribution_first, case_dossier=True
        )
        primary_receipt = work["advisory"]["evidence"][0]

        for dim in bp_set:
            work[dim] = {
                "evidence_grade": "QUALIFIED_BOUNDARY",
                "work_state": "COMPLETE",
                "finding": f"Bounded probe exhausted for {dim}.",
                "source_locator": f"probe-{dim}",
                "missing_fact": f"Missing private {dim} source.",
                "next_permitted_route": None,
                "routes": [{
                    "id": f"r-{dim}",
                    "question": f"Can primary source settle {dim}?",
                    "source": "upstream repo",
                    "evidence_type": "source",
                    "status": "UNAVAILABLE",
                    "observation": f"Private {dim} history is not publicly accessible.",
                    "evidence": [primary_receipt],
                }],
                "evidence": [primary_receipt],
            }

        if bb_mode == "exact_perm":
            bb = list(data.draw(st.permutations(bp_set)))
        elif bb_mode == "different_subset":
            other = [d for d in WORK_DIMENSIONS if d not in bp_set]
            bb = other[:1] if other else bp_set[:-1]
        elif bb_mode == "add_noncausal":
            bb = list(dict.fromkeys([*bp_set, "fix", "versions"]))
        elif bb_mode == "none":
            bb = None
        elif bb_mode == "not_a_list":
            bb = "bic"
        else:
            bb = [*bp_set, 42]

        facts["missing_fact"] = missing_fact
        facts["missing_dimensions"] = bb

        res = radar_focus.route(case_dir, info, record, work, facts)

        bp_eff = [d for d in bp_set if d in CAUSAL_DIMENSIONS] if attribution_first else list(bp_set)
        bb_eff = [d for d in bb if d in CAUSAL_DIMENSIONS] if (attribution_first and isinstance(bb, list)) else bb
        expected_agreed = (
            bool(bp_eff)
            and isinstance(missing_fact, str)
            and bool(missing_fact.strip())
            and isinstance(bb_eff, list)
            and all(isinstance(d, str) for d in bb_eff)
            and sorted(bp_eff) == sorted(bb_eff)
        )

        if expected_agreed:
            assert res == {"path": "direct", "reasons": []}
        else:
            assert res["path"] == "expanded"
            assert len(res["reasons"]) > 0


@settings(deadline=None, max_examples=45)
@given(
    seed=st_safe_token,
    force_holdout=st.booleans(),
    mode=st.sampled_from(["clean_not_ai", "clean_false_positive", "disagreeing_not_ai", "agreed_gap"]),
)
def test_wf09_route_qc_holdout_exclusivity_and_determinism(seed, force_holdout, mode):
    """WF-09 (461f1d3cc77, ef2b1963c2b, 4307903fbef): the 1-in-10 negative QC holdout is deterministic,
    never pollutes existing disagreement reasons, and never applies to agreed_gap cases."""
    cid = _holdout_cid(seed) if force_holdout else _non_holdout_cid(seed)
    is_holdout = int(hashlib.sha256(cid.encode()).hexdigest(), 16) % 10 == 0
    assert is_holdout == force_holdout

    with tempfile.TemporaryDirectory() as tmp:
        case_dir = Path(tmp).resolve() / "001"
        if mode == "clean_not_ai":
            info, record, work, facts = _make_not_ai_bundle(case_dir, class_id=cid)
        elif mode == "clean_false_positive":
            info, record, work, facts = _make_false_positive_bundle(case_dir, class_id=cid)
        elif mode == "disagreeing_not_ai":
            info, record, work, facts = _make_not_ai_bundle(case_dir, class_id=cid)
            facts["introducer_sha"] = "9" * 40
        else:  # agreed_gap
            info, record, work, facts = _make_evidence_gap_bundle(case_dir, class_id=cid)
            primary_receipt = work["advisory"]["evidence"][0]
            work["bic"] = {
                "evidence_grade": "QUALIFIED_BOUNDARY",
                "work_state": "COMPLETE",
                "finding": "BIC private.",
                "source_locator": "private",
                "missing_fact": "Private history.",
                "next_permitted_route": None,
                "routes": [{
                    "id": "r-bic",
                    "question": "Is BIC public?",
                    "source": "vendor",
                    "evidence_type": "repo",
                    "status": "UNAVAILABLE",
                    "observation": "Vendor does not publish git history.",
                    "evidence": [primary_receipt],
                }],
                "evidence": [primary_receipt],
            }
            facts["missing_dimensions"] = ["bic"]

        res1 = radar_focus.route(case_dir, info, record, work, facts)
        res2 = radar_focus.route(case_dir, info, record, work, facts)
        assert res1 == res2

        if mode in {"clean_not_ai", "clean_false_positive"}:
            if is_holdout:
                assert res1 == {"path": "expanded", "reasons": ["negative quality-control sample"]}
            else:
                assert res1 == {"path": "direct", "reasons": []}
        elif mode == "disagreeing_not_ai":
            assert "negative quality-control sample" not in res1["reasons"]
            assert res1["path"] == "expanded"
        else:  # agreed_gap
            assert "negative quality-control sample" not in res1["reasons"]
            assert res1 == {"path": "direct", "reasons": []}


@settings(deadline=None, max_examples=40)
@given(
    active_id=st_cve(),
    retired_id=st_ghsa(),
    replacements=st.lists(st_official_id, min_size=1, max_size=3, unique_by=str.upper),
    assessment=st.sampled_from(["claim_refuted", "identifier_only", "undetermined"]),
    mask=st.integers(min_value=0, max_value=(1 << 30) - 1),
    mutation=st.sampled_from(["none", "assessment", "replaced_by", "missing_alias", "extra_alias"]),
    data=st.data(),
)
def test_wf10_route_normalized_withdrawal_review_comparison(
    active_id, retired_id, replacements, assessment, mask, mutation, data
):
    """WF-10 (cd007ff3f48): route() compares withdrawal_review normalized by sorted uppercase
    replaced_by, so permuting/re-casing primary replaced_by never mismatches while any real diff does."""
    assume(retired_id.upper() != active_id.upper())
    replacements = [r for r in replacements if r.upper() != retired_id.upper()]
    assume(len(replacements) >= 1)

    with tempfile.TemporaryDirectory() as tmp:
        case_dir = Path(tmp).resolve() / "001"
        cid = _non_holdout_cid("wf10")
        advisories = [active_id, retired_id]
        info, record, work, facts = _make_not_ai_bundle(case_dir, class_id=cid, advisory_ids=advisories)

        aliases = [{"id": active_id, "state": "ACTIVE"}, {"id": retired_id, "state": "WITHDRAWN"}]
        record["advisory_aliases"] = aliases
        facts["advisory_aliases"] = copy.deepcopy(aliases)

        perm_repl = [_perturb_case(r, mask + i) for i, r in enumerate(data.draw(st.permutations(replacements)))]
        canonical_repl = sorted(r.upper() for r in replacements)
        key = retired_id.upper()

        record["withdrawal_review"] = {
            key: {
                "issuer": "GitHub",
                "date": "2026-01-15",
                "reason": "Duplicate identifier consolidated under CVE.",
                "assessment": assessment,
                "case_effect": "Shared claim remains active under the keyed CVE.",
                "replaced_by": perm_repl,
                "sources": [{"url": "https://github.com/advisories/" + retired_id, "sha256": "a" * 64}],
            }
        }
        blind_wr = {key: {"assessment": assessment, "replaced_by": list(canonical_repl)}}

        if mutation == "assessment":
            other = next(a for a in ("claim_refuted", "identifier_only", "undetermined") if a != assessment)
            blind_wr[key]["assessment"] = other
        elif mutation == "replaced_by":
            blind_wr[key]["replaced_by"] = canonical_repl[:-1]
        elif mutation == "missing_alias":
            blind_wr = {}
        elif mutation == "extra_alias":
            blind_wr["CVE-2099-99999"] = {"assessment": "undetermined", "replaced_by": []}

        facts["details"]["withdrawal_review"] = blind_wr
        res = radar_focus.route(case_dir, info, record, work, facts)

        if mutation == "none":
            assert "withdrawal rationale or replacement" not in res["reasons"]
            assert res["path"] == "direct"
        else:
            assert "withdrawal rationale or replacement" in res["reasons"]
            assert res["path"] == "expanded"


# ===========================================================================
# 2. scripts/radar_dossier.py  (WF-11 .. WF-13)
# ===========================================================================


@settings(deadline=None, max_examples=60)
@given(
    verdict=st.sampled_from([*sorted(radar_focus.VERDICTS), None, "", "LEGACY_OTHER"]),
    protocol_version=st.one_of(st.sampled_from([None, "", gates.CURRENT_PROTOCOL]), st_safe_token),
    case_summary=st.one_of(
        st.sampled_from([None, "", "   \t  "]),
        st_safe_token.map(lambda s: f"  Summary about {s}.  "),
    ),
    fix_marker=st.one_of(
        st.none(),
        st.just({}),
        st.sampled_from(["PRESENT", "ABSENT", "ANNOTATION_ONLY", "UNKNOWN", None]).map(lambda s: {"state": s}),
    ),
)
def test_wf11_conclusion_legacy_verdict_qualification(verdict, protocol_version, case_summary, fix_marker):
    """WF-11 (784dfb58be9): conclusion() qualifies legacy verdicts missing protocol_version without
    modern affirmative wording, while preserving protocol-versioned summaries verbatim."""
    rec = {
        "verdict": verdict,
        "protocol_version": protocol_version,
        "case_summary": case_summary,
        "fix_ai_marker": fix_marker,
    }
    out = radar_dossier.conclusion(rec)
    has_summary = isinstance(case_summary, str) and bool(case_summary.strip())
    repair_map = {
        "PRESENT": "The repair carries an AI attribution marker.",
        "ABSENT": "No AI marker was found on the examined repair.",
        "ANNOTATION_ONLY": "The repair has an annotation of limited attribution scope.",
    }
    fix_state = fix_marker.get("state") if isinstance(fix_marker, dict) else None

    if verdict and not protocol_version:
        prefix = f"An earlier review recorded {verdict} without a protocol version."
        assert out.startswith(prefix)
        if has_summary:
            assert out == f"{prefix} {case_summary.strip()}"
        else:
            for modern in ("The accepted evidence", "The review identifies", "The reviewed evidence"):
                assert modern not in out
            expected_repair = repair_map.get(fix_state)
            if expected_repair:
                assert out == f"{prefix} {expected_repair}"
            else:
                assert out == prefix
    elif protocol_version:
        assert "without a protocol version" not in out
        if has_summary:
            assert out == case_summary.strip()


@settings(deadline=None, max_examples=35)
@given(
    dims=st.lists(st.sampled_from(WORK_DIMENSIONS), min_size=1, max_size=3, unique=True),
    blob_payloads=st.lists(st.binary(min_size=1, max_size=80), min_size=1, max_size=3, unique=True),
    claim_specs=st.lists(
        st.tuples(
            st.integers(min_value=0, max_value=2),  # dim index
            st.integers(min_value=0, max_value=2),  # finding index within dim
            st_safe_token,  # locator
            st.one_of(st.none(), st_safe_token.map(lambda s: f"https://example.test/{s}")),  # url
            st.integers(min_value=0, max_value=2),  # blob index
        ),
        min_size=1,
        max_size=10,
    ),
    remaining_gap=st.one_of(st.none(), st.just(""), st_safe_token.map(lambda s: f"Open gap {s}.")),
)
def test_wf12_dossier_restore_groups_citations_by_dimension_and_finding(
    dims, blob_payloads, claim_specs, remaining_gap
):
    """WF-12 (ae5eb00df5d): restore() groups citations under each distinct (dimension, finding)
    preserving first-seen order without duplicating dimension headings or finding prose."""
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        archive = _InMemoryArchive()
        files = []
        for idx, data in enumerate(blob_payloads):
            p = root / f"src-{idx}.bin"
            p.write_bytes(data)
            files.append((p, _sha256_bytes(data), data))

        findings_input = []
        for d_i, f_i, locator, url, b_i in claim_specs:
            dim = dims[d_i % len(dims)]
            finding_text = f"Finding {f_i} for {dim}."
            src_path, sha, _ = files[b_i % len(files)]
            findings_input.append((dim, finding_text, f"loc-{locator}", url, src_path, sha))

        record = {
            "protocol_version": gates.CURRENT_PROTOCOL,
            "verdict": "NOT_AI",
            "case_summary": "Verified fixture dossier.",
            **({"remaining_gap": remaining_gap} if remaining_gap is not None else {}),
        }
        bundle = radar_dossier.pack(record, findings_input)
        radar_dossier.store(archive, "case-wf12", 1, record, bundle)

        # Remove original source files to prove restore reads purely from archive
        for p, _, _ in files:
            p.unlink()

        saved = {
            "row": {"class_id": "case-wf12", "advisory_ids": ["CVE-2025-11111"], "causal_research": record},
            "revision": 1,
        }
        out = root / "restored"
        summary = radar_dossier.restore(archive, saved, out)

        used_shas = sorted({c["sha256"] for c in bundle["claims"]})
        assert summary["sources_verified"] == len(used_shas)

        # Verify restored files and SHA256SUMS
        sha_to_bytes = {sha: data for _, sha, data in files}
        for sha in used_shas:
            assert (out / "sources" / sha).read_bytes() == sha_to_bytes[sha]
        assert (out / "SHA256SUMS").read_text() == "".join(f"{sha}  sources/{sha}\n" for sha in used_shas)

        # Parse CASE.md and verify exact grouping & ordering
        blocks = (out / "CASE.md").read_text().rstrip("\n").split("\n\n")
        assert blocks[0] == "# CVE-2025-11111"
        assert blocks[1] == radar_dossier.conclusion(record)

        body = blocks[2:]
        if remaining_gap:
            assert body[-2:] == ["## Open question", remaining_gap]
            body = body[:-2]
        else:
            assert "## Open question" not in body

        expected_sections: dict[str, dict[str, list[str]]] = {}
        for claim in bundle["claims"]:
            fmap = expected_sections.setdefault(claim["dimension"], {})
            bullet = f"- [{claim['locator']}](sources/{claim['sha256']})"
            if claim.get("url"):
                bullet += f" · {claim['url']}"
            fmap.setdefault(claim["finding"], []).append(bullet)

        expected_blocks = []
        for dim, fmap in expected_sections.items():
            expected_blocks.append(f"## {dim}")
            for finding_text, bullets in fmap.items():
                expected_blocks.append(finding_text)
                expected_blocks.append("\n".join(bullets))

        assert body == expected_blocks
        # Every distinct dimension heading appears exactly once
        heading_blocks = [b for b in body if b.startswith("## ")]
        assert heading_blocks == [f"## {d}" for d in expected_sections]


@settings(deadline=None, max_examples=40)
@given(
    rec_extra=st.dictionaries(st_safe_token, st.one_of(st.integers(0, 100), st_safe_token), min_size=1, max_size=4),
    blobs=st.lists(st.binary(min_size=1, max_size=64), min_size=1, max_size=3, unique=True),
    include_withdrawal=st.booleans(),
    tamper=st.sampled_from([
        "mutate_record",
        "orphan_blob",
        "drop_blob",
        "corrupt_base64",
        "flip_blob_byte",
        "blank_dimension",
        "blank_finding",
        "blank_locator",
        "blank_sha256",
        "empty_file",
    ]),
    data=st.data(),
)
def test_wf13_fingerprint_pack_unpack_roundtrip_and_tamper_rejection(
    rec_extra, blobs, include_withdrawal, tamper, data
):
    """WF-13 (4307903fbef): fingerprint is key-order invariant, pack/unpack round-trips and deduplicates
    claims, enforces withdrawal_review source completeness, and rejects every tamper mutation."""
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        file_entries = []
        for i, raw in enumerate(blobs):
            p = root / f"f{i}.dat"
            p.write_bytes(raw)
            file_entries.append((p, _sha256_bytes(raw), raw))

        record = {"verdict": "NOT_AI", "nested": rec_extra}
        if include_withdrawal:
            record["withdrawal_review"] = {
                "GHSA-2222-3333-4444": {"sources": [{"url": "https://example.test/w", "sha256": file_entries[0][1]}]}
            }

        # Key-order invariance at top-level and nested depths
        nested_perm = {k: rec_extra[k] for k in data.draw(st.permutations(list(rec_extra.keys())))}
        top_keys = list(data.draw(st.permutations(list(record.keys()))))
        reordered = {k: (nested_perm if k == "nested" else record[k]) for k in top_keys}
        assert radar_dossier.fingerprint(record) == radar_dossier.fingerprint(reordered)

        # Build findings with an explicit duplicate to verify first-seen deduplication
        findings = [
            ("advisory", f"Finding {i}", f"loc-{i}", None, p, sha)
            for i, (p, sha, _) in enumerate(file_entries)
        ]
        findings_with_dup = [*findings, findings[0]]
        bundle = radar_dossier.pack(record, findings_with_dup)
        assert len(bundle["claims"]) == len(file_entries)
        assert [c["locator"] for c in bundle["claims"]] == [f"loc-{i}" for i in range(len(file_entries))]

        unpacked = radar_dossier.unpack(record, bundle)
        assert unpacked == {sha: raw for _, sha, raw in file_entries}

        # Omitting a withdrawal source must fail unpack/pack
        if include_withdrawal:
            missing_wr_rec = copy.deepcopy(record)
            missing_wr_rec["withdrawal_review"]["GHSA-2222-3333-4444"]["sources"].append(
                {"url": "https://example.test/missing", "sha256": "0" * 64}
            )
            with pytest.raises(ValueError, match="withdrawal source"):
                radar_dossier.pack(missing_wr_rec, findings)

        # Single-fault tamper rejection
        tampered = copy.deepcopy(bundle)
        if tamper == "mutate_record":
            with pytest.raises(ValueError):
                radar_dossier.unpack({**record, "extra_tamper": True}, tampered)
        elif tamper == "orphan_blob":
            orphan_bytes = b"orphan-blob-data"
            orphan_sha = _sha256_bytes(orphan_bytes)
            assume(orphan_sha not in tampered["blobs"])
            tampered["blobs"][orphan_sha] = base64.b64encode(orphan_bytes).decode("ascii")
            with pytest.raises(ValueError):
                radar_dossier.unpack(record, tampered)
        elif tamper == "drop_blob":
            tampered["blobs"].pop(file_entries[0][1])
            with pytest.raises(ValueError):
                radar_dossier.unpack(record, tampered)
        elif tamper == "corrupt_base64":
            tampered["blobs"][file_entries[0][1]] = "!!!not-valid-base64!!!"
            with pytest.raises(ValueError):
                radar_dossier.unpack(record, tampered)
        elif tamper == "flip_blob_byte":
            orig = file_entries[0][2]
            flipped = bytes([orig[0] ^ 0xFF]) + orig[1:]
            tampered["blobs"][file_entries[0][1]] = base64.b64encode(flipped).decode("ascii")
            with pytest.raises(ValueError, match="checksum mismatch"):
                radar_dossier.unpack(record, tampered)
        elif tamper.startswith("blank_"):
            field = tamper.removeprefix("blank_")
            tampered["claims"][0][field] = "   "
            with pytest.raises(ValueError):
                radar_dossier.unpack(record, tampered)
        else:  # empty_file
            empty_p = root / "empty.dat"
            empty_p.write_bytes(b"")
            with pytest.raises(ValueError):
                radar_dossier.pack(record, [("advisory", "Empty", "loc", None, empty_p, _sha256_bytes(b""))])


@settings(deadline=None, max_examples=30)
@given(
    cid=st_safe_token,
    revision=st.integers(min_value=1, max_value=20),
    payload=st.binary(min_size=1, max_size=64),
    finding_a=st_safe_token,
    finding_b=st_safe_token,
)
def test_wf13_store_idempotent_and_rejects_conflicting_manifest(cid, revision, payload, finding_a, finding_b):
    """WF-13 (4307903fbef): store() is idempotent for identical bundles and raises ValueError on
    conflicting manifests for the same (class_id, revision)."""
    assume(finding_a != finding_b)
    with tempfile.TemporaryDirectory() as tmp:
        src = Path(tmp) / "src.bin"
        src.write_bytes(payload)
        sha = _sha256_bytes(payload)
        record = {"class_id": cid, "verdict": "NOT_AI"}
        archive = _InMemoryArchive()

        bundle_a = radar_dossier.pack(record, [("bic", f"Finding {finding_a}", "loc-a", None, src, sha)])
        bundle_b = radar_dossier.pack(record, [("bic", f"Finding {finding_b}", "loc-b", None, src, sha)])

        radar_dossier.store(archive, cid, revision, record, bundle_a)
        radar_dossier.store(archive, cid, revision, record, bundle_a)  # Idempotent repeat
        assert archive.db.execute("SELECT count(*) FROM ledger_source_blobs").fetchone() == (1,)

        with pytest.raises(ValueError, match="different evidence archive"):
            radar_dossier.store(archive, cid, revision, record, bundle_b)


# ===========================================================================
# 3. scripts/radar_submission.py  (WF-14 .. WF-15)
# ===========================================================================


def _make_submission_draft(
    *,
    class_id: str,
    adjudicator: bool,
    dims=WORK_DIMENSIONS,
    execution_notes: str | None = None,
    with_impact: bool = True,
) -> dict:
    receipt = {"path": "evidence/source.txt", "sha256": "a" * 64}
    work = _make_bound_work(receipt, dims=dims)
    record = {
        "class_id": class_id,
        "protocol_version": gates.CURRENT_PROTOCOL,
        "verdict": "NOT_AI",
        "case_summary": f"Summary for {class_id}.",
        **({"impact": {"affected": "pkg 1.0", "effect": "crash"}} if with_impact else {}),
    }
    draft = {"record": record, "research": work}
    if adjudicator:
        draft["decision"] = {
            "status": "ACCEPTED",
            "basis": "Both lanes agree on the primary commit evidence.",
            "reviewed_dimensions": list(dims),
            "resolutions": {
                "bic": {
                    "claims": {"auditor1": "commit a", "auditor2": "commit a"},
                    "observation": "Both cite commit a.",
                    "reasoning": "Primary diff matches.",
                    "conclusion": "Commit a introduced the bug.",
                    "evidence": [receipt],
                }
            },
            "evidence": [receipt],
        }
    if execution_notes is not None:
        draft["execution_notes"] = execution_notes
    return draft


@settings(deadline=None, max_examples=50)
@given(
    cid=st_safe_token,
    adjudicator=st.booleans(),
    attribution_first=st.booleans(),
    omit_optional=st.sets(st.sampled_from(["fix", "versions"]), max_size=2),
    exec_notes=st.one_of(st.none(), st_safe_token.map(lambda s: f"note {s}")),
    with_impact=st.booleans(),
    missing_subset=st.lists(st.sampled_from(WORK_DIMENSIONS), min_size=1, max_size=4, unique=True),
    bad_wrap_field=st.sampled_from(["class_id", "protocol_version", "contract"]),
)
def test_wf14_documents_schema_wrapping_missing_evidence_and_attribution_first(
    cid, adjudicator, attribution_first, omit_optional, exec_notes, with_impact, missing_subset, bad_wrap_field
):
    """WF-14 (2f974348824, 461f1d3cc77, 4307903fbef, 96412123ce3, 565eb10cb95): documents() tolerates
    top-level contract and matching wrapped research sidecars, omits optional fix/versions under
    attribution_first, rejects mismatches, and lists ALL dimensions missing evidence upfront."""
    present_dims = [d for d in WORK_DIMENSIONS if d not in omit_optional]
    draft = _make_submission_draft(
        class_id=cid,
        adjudicator=adjudicator,
        dims=present_dims,
        execution_notes=exec_notes,
        with_impact=with_impact,
    )

    if omit_optional and not attribution_first:
        # Without attribution_first, omitting fix/versions MUST raise ValueError listing them
        with pytest.raises(ValueError) as exc_info:
            radar_submission.documents(draft, adjudicator, attribution_first=False)
        for dim in sorted(omit_optional):
            assert dim in str(exc_info.value)
        return

    out = radar_submission.documents(draft, adjudicator, attribution_first=attribution_first)
    expected_keys = {"record.json", "research.json", "REPORT.md", "SUMMARY.md"} | (
        {"decision.json"} if adjudicator else set()
    )
    assert set(out.keys()) == expected_keys
    for dim in omit_optional:
        assert f"**{dim}**" not in out["REPORT.md"]
    for dim in present_dims:
        assert f"**{dim}**" in out["REPORT.md"]

    # 1. Top-level contract == RESEARCH_CONTRACT renders byte-identically; any other contract fails
    with_contract = {**draft, "contract": RESEARCH_CONTRACT}
    assert radar_submission.documents(with_contract, adjudicator, attribution_first=attribution_first) == out
    with pytest.raises(ValueError):
        radar_submission.documents(
            {**draft, "contract": "wrong-contract-v99"}, adjudicator, attribution_first=attribution_first
        )

    # 2. Wrapped research sidecar renders byte-identically; mismatched metadata fails
    wrapped = copy.deepcopy(draft)
    wrapped["research"] = {
        "class_id": cid,
        "protocol_version": gates.CURRENT_PROTOCOL,
        "contract": RESEARCH_CONTRACT,
        "research": copy.deepcopy(draft["research"]),
    }
    assert radar_submission.documents(wrapped, adjudicator, attribution_first=attribution_first) == out

    bad_wrapped = copy.deepcopy(wrapped)
    bad_wrapped["research"][bad_wrap_field] = "MISMATCHED-VALUE"
    with pytest.raises(ValueError, match="does not match"):
        radar_submission.documents(bad_wrapped, adjudicator, attribution_first=attribution_first)

    # 3. Removing "evidence" from ANY non-empty subset M of present+required dims lists EVERY dim in sorted(M)
    bad_ev = copy.deepcopy(draft)
    expected_missing = set()
    for dim in missing_subset:
        if dim in bad_ev["research"]:
            del bad_ev["research"][dim]["evidence"]
            expected_missing.add(dim)
        elif not attribution_first or dim in CAUSAL_DIMENSIONS:
            expected_missing.add(dim)
    if expected_missing:
        with pytest.raises(ValueError) as exc_info:
            radar_submission.documents(bad_ev, adjudicator, attribution_first=attribution_first)
        assert ", ".join(sorted(expected_missing)) in str(exc_info.value)


@settings(deadline=None, max_examples=30)
@given(
    cid=st_safe_token,
    role=st.sampled_from(["auditor1", "adjudicator"]),
    attribution_first=st.booleans(),
    note1=st_safe_token,
    note2=st_safe_token,
    guard=st.sampled_from([
        "hand_edit",
        "symlink_output",
        "symlink_submission",
        "stop_file",
        "sealed_role",
        "wrong_class_id",
        "not_single_draft",
        "inplace_submission",
    ]),
    data=st.data(),
)
def test_wf15_render_idempotence_hand_edit_protection_and_guards(
    cid, role, attribution_first, note1, note2, guard, data
):
    """WF-15 (2f974348824, 565eb10cb95): render() cleanly updates and is idempotent for untouched
    generated files, while protecting hand-edited files and enforcing symlink/STOP/SEAL/class_id guards."""
    assume(note1 != note2)
    adjudicator = role == "adjudicator"
    dims = CAUSAL_DIMENSIONS if attribution_first else WORK_DIMENSIONS
    d1 = _make_submission_draft(class_id=cid, adjudicator=adjudicator, dims=dims, execution_notes=f"first {note1}")
    d2 = _make_submission_draft(class_id=cid, adjudicator=adjudicator, dims=dims, execution_notes=f"second {note2}")

    with tempfile.TemporaryDirectory() as tmp:
        run_dir = Path(tmp) / "run-1"
        case_dir = run_dir / "001"
        role_dir = case_dir / role
        scratch_dir = case_dir / "scratch" / role
        role_dir.mkdir(parents=True)
        scratch_dir.mkdir(parents=True)

        info = {
            "class_id": cid,
            "single_draft": True,
            "lanes": ["auditor1", "auditor2"],
            "contract": {"attribution_first": attribution_first},
        }
        (case_dir / "case.json").write_text(json.dumps(info))

        draft1_path = scratch_dir / "draft1.json"
        draft2_path = scratch_dir / "draft2.json"
        raw1 = json.dumps(d1, indent=2) + "\n"
        raw2 = json.dumps(d2, indent=2) + "\n"
        draft1_path.write_text(raw1)
        draft2_path.write_text(raw2)

        # Clean render + idempotent repeat
        res1 = radar_submission.render(role_dir, draft1_path)
        assert res1["role"] == role
        snap1 = {p.name: p.read_bytes() for p in role_dir.iterdir() if p.is_file()}
        radar_submission.render(role_dir, draft1_path)
        assert {p.name: p.read_bytes() for p in role_dir.iterdir() if p.is_file()} == snap1

        # Clean update from D1 -> D2 matches documents(D2) byte-for-byte
        expected2 = radar_submission.documents(d2, adjudicator, attribution_first=attribution_first)
        radar_submission.render(role_dir, draft2_path)
        for name, content in expected2.items():
            assert (role_dir / name).read_bytes() == content.encode()
        assert (role_dir / "submission.json").read_bytes() == raw2.encode()

        # Re-render back to D1 so D2 is a distinct next draft, then test the chosen guard
        radar_submission.render(role_dir, draft1_path)
        target_draft = draft2_path
        before_files = {p.name: p.read_bytes() for p in role_dir.iterdir() if not p.is_symlink()}

        if guard == "hand_edit":
            victim = data.draw(st.sampled_from(list(expected2.keys())))
            edited_bytes = b"HAND-EDITED-CONTENT\n"
            (role_dir / victim).write_bytes(edited_bytes)
            before_files[victim] = edited_bytes
        elif guard == "symlink_output":
            outside = Path(tmp) / "outside.txt"
            outside.write_text("external\n")
            victim = data.draw(st.sampled_from(list(expected2.keys())))
            (role_dir / victim).unlink()
            (role_dir / victim).symlink_to(outside)
            before_files.pop(victim, None)
        elif guard == "symlink_submission":
            outside = Path(tmp) / "outside-sub.json"
            outside.write_text(raw1)
            (role_dir / "submission.json").unlink()
            (role_dir / "submission.json").symlink_to(outside)
            before_files.pop("submission.json", None)
        elif guard == "stop_file":
            (run_dir / "STOP").write_text("halted\n")
        elif guard == "sealed_role":
            (case_dir / "SEAL.json").write_text(json.dumps({role: {"files": {}}}))
        elif guard == "wrong_class_id":
            wrong_d = copy.deepcopy(d2)
            wrong_d["record"]["class_id"] = cid + "-other"
            target_draft = scratch_dir / "wrong.json"
            target_draft.write_text(json.dumps(wrong_d))
        elif guard == "not_single_draft":
            info["single_draft"] = False
            (case_dir / "case.json").write_text(json.dumps(info))
        else:  # inplace_submission
            target_draft = role_dir / "submission.json"

        with pytest.raises(ValueError):
            radar_submission.render(role_dir, target_draft)

        # Verify zero mutations on all non-symlink files in role_dir
        after_files = {p.name: p.read_bytes() for p in role_dir.iterdir() if not p.is_symlink()}
        assert after_files == before_files


# ===========================================================================
# 4. scripts/compare_slots.py  (WF-16)
# ===========================================================================


_ALL_RESEARCH_FIELD_NAMES = [f for fields in compare_slots.RESEARCH_FIELDS.values() for f in fields]


@settings(deadline=None, max_examples=60)
@given(
    lanes=st.lists(st.from_regex(r"lane[0-9a-z]{1,6}", fullmatch=True), min_size=2, max_size=5, unique=True),
    active_fields=st.lists(st.sampled_from(_ALL_RESEARCH_FIELD_NAMES), min_size=0, max_size=10, unique=True),
    same_all=st.booleans(),
    data=st.data(),
)
def test_wf16_research_differences_many_symmetry_and_exactness(lanes, active_fields, same_all, data):
    """WF-16 (f85270adae8, 1998ec3a6d0, c7179b5478b): research_differences_many is symmetric under
    lane permutation and reports exact field-level disagreements across N >= 2 lanes."""
    val_strat = st.one_of(st.none(), st.integers(0, 3), st.sampled_from(["alpha", "beta", "gamma"]), st.booleans())
    records = {lane: {} for lane in lanes}
    for field in active_fields:
        if same_all:
            v = data.draw(val_strat)
            for lane in lanes:
                records[lane][field] = v
        else:
            for lane in lanes:
                if data.draw(st.booleans()):
                    records[lane][field] = data.draw(val_strat)

    perm_lanes = list(data.draw(st.permutations(lanes)))
    permuted_records = {lane: records[lane] for lane in perm_lanes}

    diff_a = compare_slots.research_differences_many(records)
    diff_b = compare_slots.research_differences_many(permuted_records)

    assert diff_a == diff_b
    if same_all:
        assert diff_a == {}

    # Exact oracle verification
    expected = {}
    for dim, fields in compare_slots.RESEARCH_FIELDS.items():
        dim_diffs = {}
        for field in fields:
            vals = [records[lane].get(field) for lane in lanes]
            if any(v != vals[0] for v in vals[1:]):
                dim_diffs[field] = {lane: records[lane].get(field) for lane in lanes}
        if dim_diffs:
            expected[dim] = dim_diffs
    assert diff_a == expected


@settings(deadline=None, max_examples=35)
@given(
    lane_names=st.lists(
        st.from_regex(r"[A-Za-z][A-Za-z0-9_-]{1,8}", fullmatch=True).filter(lambda n: n != "accepted"),
        min_size=2,
        max_size=4,
        unique=True,
    ),
    case_ids=st.lists(st_safe_token, min_size=1, max_size=4, unique=True),
    skip_name=st.sampled_from(["INDEX.json", "manifest.json", "selection.json", "summary.json", "excluded.json"]),
    bad_lane_kind=st.sampled_from(["empty", "no_eq", "bad_name", "reserved_accepted", "duplicate_name", "aliased_path"]),
)
def test_wf16_lane_paths_and_load_snapshot_invariants(lane_names, case_ids, skip_name, bad_lane_kind):
    """WF-16 (f85270adae8, 1998ec3a6d0, c7179b5478b): lane_paths enforces unique non-reserved lane
    names and distinct resolved paths; load_snapshot ignores SKIP/non-verdict files, verifies SHA-256,
    and rejects duplicate class_ids."""
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        dirs = []
        for name in lane_names:
            d = root / f"dir-{name}"
            d.mkdir()
            dirs.append(d)

        # Valid lane_paths succeeds
        valid_spec = [f"{name}={d}" for name, d in zip(lane_names, dirs)]
        parsed = compare_slots.lane_paths(valid_spec)
        assert parsed == dict(zip(lane_names, dirs))

        # Invalid lane_paths cases ALWAYS raise ValueError
        alias_link = root / "symlink-to-first"
        alias_link.symlink_to(dirs[0])
        bad_specs = {
            "empty": [],
            "no_eq": [f"{lane_names[0]}:{dirs[0]}"],
            "bad_name": [f"-invalid={dirs[0]}"],
            "reserved_accepted": [f"accepted={dirs[0]}"],
            "duplicate_name": [f"{lane_names[0]}={dirs[0]}", f"{lane_names[0]}={dirs[1]}"],
            "aliased_path": [f"{lane_names[0]}={dirs[0]}", f"{lane_names[1]}={alias_link}"],
        }
        with pytest.raises(ValueError):
            compare_slots.lane_paths(bad_specs[bad_lane_kind])

        # load_snapshot: ignores SKIP and non-verdict JSON, tracks exact digests, rejects duplicate class_id
        snap_dir = dirs[0]
        expected_digests = {}
        for i, cid in enumerate(case_ids):
            f = snap_dir / f"case-{i}.json"
            raw = json.dumps({"class_id": cid, "verdict": "NOT_AI"}).encode()
            f.write_bytes(raw)
            expected_digests[cid] = _sha256_bytes(raw)

        # SKIP file with a verdict must be ignored
        (snap_dir / skip_name).write_text(json.dumps({"class_id": "should-skip", "verdict": "NOT_AI"}))
        # Non-verdict JSON must be ignored
        (snap_dir / "metadata.json").write_text(json.dumps({"class_id": "no-verdict", "note": "ignored"}))

        recs, digs = compare_slots.load_snapshot(snap_dir)
        assert set(recs.keys()) == set(case_ids)
        assert digs == expected_digests

        # Duplicate class_id raises ValueError
        (snap_dir / "dup.json").write_text(json.dumps({"class_id": case_ids[0], "verdict": "FALSE_POSITIVE"}))
        with pytest.raises(ValueError, match="duplicate class_id"):
            compare_slots.load_snapshot(snap_dir)


# ===========================================================================
# 5. .agents/skills/radar-lead/scripts/recover_partials.py  (WF-17)
# ===========================================================================


_PLACEHOLDER_GAPS = ["", "   ", "none", "None", "NULL", "n/a", "N/A", "Unknown", "  unknown  "]
_PRIOR_WORK_KEYS = ("partial_wave", "round6_research", "notai_causal_review", "blocked106", "blocked535")


@settings(deadline=None, max_examples=40)
@given(
    pending_cids=st.lists(st_safe_token, min_size=1, max_size=5, unique=True),
    extra_cids=st.lists(st_safe_token, min_size=0, max_size=3, unique=True),
    mask=st.integers(min_value=0, max_value=(1 << 30) - 1),
    data=st.data(),
)
def test_wf17_recover_partials_routing_pointers_and_duplicates(pending_cids, extra_cids, mask, data):
    """WF-17 (09a5bb7b5f5): recover() indexes only canonical PARTIALLY_ANALYZED rows, enforces exact
    route precedence and placeholder-gap filtering, computes exact 1-based line pointers/hashes across
    blank lines, and rejects duplicate archive entries."""
    extra_cids = [c for c in extra_cids if c not in pending_cids]

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        ledger_path = root / "ledger.jsonl"
        archive_path = root / "archive.jsonl"

        ledger_rows = []
        pending_meta = {}
        for cid in pending_cids:
            repo = data.draw(st_repo_slug())
            adv = data.draw(st_official_id)
            row = {"class_id": cid, "status": "PARTIALLY_ANALYZED", "repo": repo, "advisory_ids": [adv]}
            ledger_rows.append(row)
            pending_meta[cid] = row

        # Add folded PARTIALLY_ANALYZED and non-partial rows that MUST be excluded
        for i, ecid in enumerate(extra_cids):
            if i % 2 == 0:
                ledger_rows.append({
                    "class_id": ecid,
                    "status": "PARTIALLY_ANALYZED",
                    "duplicate_of_class_id": pending_cids[0],
                    "repo": "org/folded",
                    "advisory_ids": ["CVE-2025-99999"],
                })
            else:
                status = data.draw(st.sampled_from(["NOT_AI", "UNANALYZED", "BLOCKED", "FALSE_POSITIVE"]))
                ledger_rows.append({
                    "class_id": ecid,
                    "status": status,
                    "repo": "org/other",
                    "advisory_ids": ["CVE-2025-88888"],
                })

        _write_jsonl(ledger_path, list(data.draw(st.permutations(ledger_rows))))

        expected = {}
        archive_lines: list[bytes] = []

        # Optionally insert non-pending archive line and blank lines
        if extra_cids:
            archive_lines.append((json.dumps({"class_id": extra_cids[0], "repo": "org/other"}) + "\n").encode())
        archive_lines.append(b"\n")

        first_archived_line: bytes | None = None
        for cid in data.draw(st.permutations(pending_cids)):
            cur = pending_meta[cid]
            scenario = data.draw(st.sampled_from([
                "missing",
                "bad_alias",
                "bad_repo",
                "real_gap",
                "prior_work",
                "clean_primary",
            ]))
            # Interleave 0..2 blank lines before each archive entry
            for _ in range(data.draw(st.integers(0, 2))):
                archive_lines.append(b"   \n")

            if scenario == "missing":
                expected[cid] = {"route": "LOCATE_ARCHIVE", "archive": None}
                continue

            entry: dict = {
                "class_id": cid,
                "repo": _perturb_case(cur["repo"], mask),
                "advisory_ids": [_perturb_case(cur["advisory_ids"][0], mask)],
            }
            if scenario == "bad_alias":
                entry["advisory_ids"] = ["CVE-2099-00000"]
                expected_route = "VERIFY_IDENTITY"
                expected_gaps = None
                expected_fields = None
            elif scenario == "bad_repo":
                entry["repo"] = cur["repo"] + "-different"
                expected_route = "VERIFY_IDENTITY"
                expected_gaps = None
                expected_fields = None
            else:
                # Always include a placeholder gap dict to verify filtering
                placeholder = data.draw(st.sampled_from(_PLACEHOLDER_GAPS))
                entry["placeholder_block"] = {"remaining_gap": placeholder}
                if scenario == "real_gap":
                    real_text = "Missing upstream tag for release 1.4."
                    entry["gap_block"] = {"remaining_gap": real_text}
                    if data.draw(st.booleans()):
                        entry["partial_wave"] = True  # real_gap takes precedence over prior_work
                    expected_route = "RECHECK_RECORDED_GAP"
                    expected_gaps = {"gap_block": real_text}
                    expected_fields = [k for k in _PRIOR_WORK_KEYS if entry.get(k)]
                elif scenario == "prior_work":
                    pw_keys = data.draw(st.lists(st.sampled_from(_PRIOR_WORK_KEYS), min_size=1, max_size=3, unique=True))
                    for k in pw_keys:
                        entry[k] = {"checked": True}
                    expected_route = "CHECK_PRIOR_WORK"
                    expected_gaps = {}
                    expected_fields = [k for k in _PRIOR_WORK_KEYS if entry.get(k)]
                else:  # clean_primary
                    expected_route = "LOCATE_PRIMARY_EVIDENCE"
                    expected_gaps = {}
                    expected_fields = []

            raw_line = (json.dumps(entry) + "\n").encode("utf-8")
            line_no = len(archive_lines) + 1
            archive_lines.append(raw_line)
            if first_archived_line is None:
                first_archived_line = raw_line
            expected[cid] = {
                "route": expected_route,
                "archive": {"path": str(archive_path), "line": line_no, "line_sha256": _sha256_bytes(raw_line)},
                **({"historical_gaps": expected_gaps, "prior_work_fields": expected_fields}
                   if expected_gaps is not None else {}),
            }

        archive_path.write_bytes(b"".join(archive_lines))

        results = list(recover_partials.recover(ledger_path, archive_path))
        assert [r["class_id"] for r in results] == sorted(pending_cids)
        for item in results:
            cid = item["class_id"]
            exp = expected[cid]
            assert item["route"] == exp["route"]
            assert item["archive"] == exp["archive"]
            if "historical_gaps" in exp:
                assert item["historical_gaps"] == exp["historical_gaps"]
                assert item["prior_work_fields"] == exp["prior_work_fields"]

        # Duplicate archive entry for any pending class_id raises ValueError
        if first_archived_line is not None:
            archive_path.write_bytes(b"".join(archive_lines) + first_archived_line)
            with pytest.raises(ValueError, match="ambiguous archive entry"):
                list(recover_partials.recover(ledger_path, archive_path))


# ===========================================================================
# 6. scripts/radar_pass.py  (WF-18 .. WF-26)
# ===========================================================================


def _write_json(path: Path, obj: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, indent=2, sort_keys=True) + "\n", encoding="utf-8")


@settings(deadline=None, max_examples=30)
@given(
    chain_len=st.integers(min_value=1, max_value=4),
    start_rev=st.integers(min_value=1, max_value=10),
    terminal_blocked=st.booleans(),
    fault=st.sampled_from([
        "none",
        "fork",
        "rev_gap",
        "wrong_cutoff",
        "unverified_link",
        "non_landed_link",
        "mutated_final_row",
    ]),
)
def test_wf18_successor_chain_reconciliation_and_fault_detection(chain_len, start_rev, terminal_blocked, fault):
    """WF-18 (e73caacd79b): landed_successors + successor_state + pass_cases follow a unique contiguous
    verified successor chain to VERIFIED_AND_LANDED/VERIFIED_BLOCKED, and return NEEDS_RECHECK on any fault."""
    if fault in {"fork", "rev_gap", "wrong_cutoff", "non_landed_link"}:
        assume(chain_len >= 2)

    cid = "case-wf18"
    cutoff = "2026-10-15T00:00:00Z"

    with tempfile.TemporaryDirectory() as tmp, pytest.MonkeyPatch.context() as mp:
        root = Path(tmp)
        research_dir = root / "research"
        research_dir.mkdir()
        mp.setattr(radar_case, "RESEARCH", research_dir)

        # Build contiguous chain of landed directories run-0/001 .. run-(k-1)/001
        rows = []
        dirs = []
        base_rev = start_rev - 1
        base_csid = "cs-init"
        base_row = {"advisory_ids": ["CVE-2025-18181"], "class_id": cid, "status": "UNANALYZED", "step": 0}
        for i in range(chain_len):
            run_name = f"pass1-{i + 1:04d}"
            cdir = research_dir / run_name / "001"
            cdir.mkdir(parents=True)
            _write_json(research_dir / run_name / "run.json", {"cutoff": cutoff, "leader": "lead"})
            row_status = ("BLOCKED" if terminal_blocked else "NOT_AI") if i == chain_len - 1 else "NOT_AI"
            # Keep keys alphabetically sorted so raw_row(base_row) matches sorted patch.jsonl readback.
            next_row = {
                "advisory_ids": ["CVE-2025-18181"],
                "class_id": cid,
                "status": row_status,
                "step": i + 1,
            }
            link_cutoff = cutoff
            link_rev = start_rev + i
            link_phase = "LANDED"

            if i == chain_len - 1:
                if fault == "rev_gap":
                    link_rev += 1
                elif fault == "wrong_cutoff":
                    link_cutoff = "2026-11-01T00:00:00Z"
                elif fault == "non_landed_link":
                    link_phase = "CHECKED"

            info = {
                "class_id": cid,
                "cutoff": link_cutoff,
                "advisory_ids": ["CVE-2025-18181"],
                "base": {
                    "revision": base_rev,
                    "change_set_id": base_csid,
                    "row_sha256": ledger_store.sha256(ledger_store.raw_row(base_row)),
                },
            }
            state = {
                "phase": link_phase,
                "revision": link_rev,
                "change_set_id": f"cs-{i + 1}",
                "status": row_status,
            }
            _write_json(cdir / "case.json", info)
            _write_json(cdir / "state.json", state)
            _write_json(cdir / "land/patch.jsonl", {"expected_revision": base_rev, "row": next_row})

            if fault == "fork" and i == chain_len - 1:
                fork_dir = research_dir / "fork-run/001"
                fork_dir.mkdir(parents=True)
                _write_json(fork_dir / "case.json", info)
                _write_json(fork_dir / "state.json", state)
                _write_json(fork_dir / "land/patch.jsonl", {"expected_revision": base_rev, "row": next_row})

            dirs.append(cdir)
            rows.append(next_row)
            base_rev = link_rev
            base_csid = f"cs-{i + 1}"
            base_row = next_row

        final_current = copy.deepcopy(rows[-1])
        if fault == "mutated_final_row":
            final_current["step"] = 999

        bad_dir = dirs[chain_len // 2] if fault == "unverified_link" else None

        def fake_review_state(directory, info, state, current):
            if bad_dir is not None and directory == bad_dir:
                return "NEEDS_RECHECK"
            patch_row = radar_case.read(directory / "land/patch.jsonl")["row"]
            if current != patch_row:
                return "NEEDS_RECHECK"
            return "VERIFIED_BLOCKED" if state["status"] == "BLOCKED" else "VERIFIED_AND_LANDED"

        mp.setattr(radar_pass, "review_state", fake_review_state)

        # Direct test of landed_successors + successor_state
        by_base = radar_pass.landed_successors()
        first_info = radar_case.read(dirs[0] / "case.json")
        first_state = radar_case.state_of(dirs[0])
        got = radar_pass.successor_state(dirs[0], first_info, first_state, final_current, by_base)

        expected = (
            ("VERIFIED_BLOCKED" if terminal_blocked else "VERIFIED_AND_LANDED")
            if fault == "none"
            else "NEEDS_RECHECK"
        )
        assert got == expected

        # End-to-end verification through pass_cases on pass1-0001
        pass_dir = root / "pass1"
        pass_dir.mkdir()
        batch_file = pass_dir / "pass1-0001.txt"
        batch_file.write_text(cid + "\n")
        _write_json(
            pass_dir / "pass.json",
            {
                "name": "pass1",
                "cutoff": cutoff,
                "canonical": 1,
                "batches": {"pass1-0001": radar_case.digest(batch_file)},
            },
        )
        ledger_path = root / "ledger.jsonl"
        _write_jsonl(ledger_path, [final_current])
        pass_rows = list(radar_pass.pass_cases(pass_dir, ledger_path, current={cid: final_current}))
        assert len(pass_rows) == 1
        assert pass_rows[0][2] == expected


@settings(deadline=None, max_examples=25)
@given(
    n_cases=st.integers(min_value=3, max_value=7),
    mask=st.integers(min_value=0, max_value=(1 << 20) - 1),
    data=st.data(),
)
def test_wf19_pass_cases_deleted_folded_and_next_case_public_tiebreak(n_cases, mask, data):
    """WF-19 (d5f24b2c120): pass_cases overrides local phase with MISSING_FROM_LEDGER/FOLDED for
    post-freeze deleted/folded rows; next_case never picks them and prioritizes published cases."""
    cids = [f"cid-{i:02d}" for i in range(n_cases)]
    advisories = {cid: f"CVE-2025-{10000 + i}" for i, cid in enumerate(cids)}
    cutoff = "2026-10-15T00:00:00Z"

    deleted = set(data.draw(st.sets(st.sampled_from(cids), max_size=max(1, n_cases // 3))))
    remaining = [c for c in cids if c not in deleted]
    folded = set(data.draw(st.sets(st.sampled_from(remaining), max_size=max(1, len(remaining) // 3))))
    eligible = [c for c in remaining if c not in folded]
    published = set(data.draw(st.sets(st.sampled_from(eligible), max_size=len(eligible)))) if eligible else set()

    with tempfile.TemporaryDirectory() as tmp, pytest.MonkeyPatch.context() as mp:
        root = Path(tmp)
        research_dir = root / "research"
        research_dir.mkdir()
        mp.setattr(radar_case, "RESEARCH", research_dir)
        mp.setattr(claims, "DEFAULT_CLAIMS", root / "claims.jsonl")
        mp.setattr(radar_pass, "_LEDGER_MAP_CACHE", None)

        # Freeze initial pass with all canonical cases
        ledger_path = root / "ledger.jsonl"
        initial_rows = [
            {"class_id": cid, "status": "UNANALYZED", "advisory_ids": [advisories[cid]], "repo": "org/repo"}
            for cid in cids
        ]
        _write_jsonl(ledger_path, initial_rows)
        pass_dir = root / "pass19"
        radar_pass.freeze(pass_dir, ledger_path, cutoff, batch_size=2)

        # Create local PREPARED dirs for some deleted/folded cases to prove ledger status overrides local phase
        meta = radar_case.read(pass_dir / "pass.json")
        batch_of = {}
        for run in meta["batches"]:
            for cid in (pass_dir / f"{run}.txt").read_text().splitlines():
                batch_of[cid] = run

        for idx, cid in enumerate(sorted(deleted | folded)):
            run = batch_of[cid]
            _write_json(research_dir / run / "run.json", {"cutoff": cutoff, "leader": "lead"})
            cdir = research_dir / run / f"{idx + 1:03d}"
            _write_json(cdir / "case.json", {"class_id": cid, "advisory_ids": [advisories[cid]], "repo": "org/repo"})
            _write_json(cdir / "state.json", {"phase": "PREPARED", "at": "2026-10-15T01:00:00Z"})

        # Mutate ledger post-freeze: remove deleted, fold folded
        target_cid = eligible[0] if eligible else "cid-canonical-other"
        mutated_rows = []
        for row in initial_rows:
            cid = row["class_id"]
            if cid in deleted:
                continue
            if cid in folded:
                row = {**row, "duplicate_of_class_id": target_cid}
            mutated_rows.append(row)
        _write_jsonl(ledger_path, mutated_rows)

        # Write PUBLIC_DATA with case-perturbed published IDs
        pub_path = root / "public.json"
        _write_json(
            pub_path,
            {
                "snapshot": {"generated_at": "2026-11-01T00:00:00Z", "ledger_reviewed": 0},
                "cases": [{"case_id": _perturb_case(advisories[cid], mask)} for cid in sorted(published)],
            },
        )
        mp.setattr(radar_pass, "PUBLIC_DATA", pub_path)

        # 1. Verify pass_cases phases for deleted/folded
        observed = {cid: (phase, row) for _, cid, phase, _, row in radar_pass.pass_cases(pass_dir, ledger_path)}
        for cid in deleted:
            assert observed[cid] == ("MISSING_FROM_LEDGER", None)
        for cid in folded:
            assert observed[cid][0] == "FOLDED"

        # 2. Verify next_case never selects deleted/folded and prefers published over non-published
        def fake_prepare(run, manifest, leader, cutoff_arg, fetch=False):
            cid_to_prep = manifest.read_text().strip()
            rdir = radar_case.run_dir(run)
            _write_json(rdir / "run.json", {"cutoff": cutoff_arg, "leader": leader})
            slot = len(radar_case.cases(run)) + 1
            cdir = rdir / f"{slot:03d}"
            _write_json(cdir / "case.json", {"class_id": cid_to_prep, "advisory_ids": [advisories[cid_to_prep]], "repo": "org/repo"})
            _write_json(cdir / "state.json", {"phase": "PREPARED", "at": "2026-10-15T02:00:00Z"})
            _write_json(cdir / "inputs/SOURCES.json", {"cutoff": cutoff_arg, "sources": []})
            return []

        mp.setattr(radar_case, "prepare", fake_prepare)
        picked = radar_pass.next_case(pass_dir, ledger_path, "lead", fetch=False)
        if not eligible:
            assert "class_id" not in picked
            assert "No available" in picked["next"]
        else:
            assert picked["class_id"] not in deleted
            assert picked["class_id"] not in folded
            if published:
                assert picked["class_id"] in published


@settings(deadline=None, max_examples=60)
@given(
    n_canon=st.integers(min_value=1, max_value=6),
    n_folded=st.integers(min_value=0, max_value=4),
    n_pages=st.integers(min_value=0, max_value=6),
    data=st.data(),
)
def test_wf20_reconcile_accounting_folds_and_identity_uniqueness(n_canon, n_folded, n_pages, data):
    """WF-20 (d5f24b2c120): reconcile() preserves exact row/canonical/folded counts, published-page
    conservation, invalid-fold detection, unique-page resolution, and positive coverage accounting."""
    adv_pool = [f"CVE-2025-{20000 + i}" for i in range(10)]
    all_statuses = sorted(ledger_store.ALL_STATUSES)

    current: dict[str, dict] = {}
    canon_ids = [f"canon-{i}" for i in range(n_canon)]
    for cid in canon_ids:
        status = data.draw(st.sampled_from(all_statuses))
        ids = data.draw(st.lists(st.sampled_from(adv_pool[:7]), min_size=1, max_size=2, unique=True))
        current[cid] = {"class_id": cid, "status": status, "advisory_ids": ids}

    fold_ids = [f"fold-{i}" for i in range(n_folded)]
    for fcid in fold_ids:
        target_pool = [*canon_ids, *fold_ids, "nonexistent-target"]
        target = data.draw(st.sampled_from(target_pool))
        ids = data.draw(st.lists(st.sampled_from(adv_pool), min_size=1, max_size=2, unique=True))
        current[fcid] = {
            "class_id": fcid,
            "status": "UNANALYZED",
            "advisory_ids": ids,
            "duplicate_of_class_id": target,
        }

    pages = []
    for i in range(n_pages):
        primary_id = data.draw(st.sampled_from(adv_pool))
        aliases = data.draw(st.lists(st.sampled_from(adv_pool), min_size=0, max_size=2, unique=True))
        pages.append({"case_id": f"{primary_id}" if i == 0 else primary_id, "aliases": aliases})
        # Ensure unique page case_id strings so missing/ambiguous dicts keyed by page['case_id'] don't collide
    # Deduplicate page['case_id'] so every page has a distinct case_id
    seen_page_ids = set()
    unique_pages_input = []
    for p in pages:
        if p["case_id"] not in seen_page_ids:
            seen_page_ids.add(p["case_id"])
            unique_pages_input.append(p)

    public = {
        "snapshot": {"generated_at": "2026-12-01T00:00:00Z", "ledger_reviewed": 42},
        "cases": unique_pages_input,
    }
    phase_choices = ["UNSTARTED", "PREPARED", "VERIFIED_AND_LANDED", "VERIFIED_BLOCKED", "NEEDS_RECHECK"]
    phases = {
        cid: data.draw(st.sampled_from(phase_choices))
        for cid in canon_ids
        if data.draw(st.booleans())
    }

    res = radar_pass.reconcile(current, public, phases)

    # Independent oracle
    canonical = {cid: row for cid, row in current.items() if not row.get("duplicate_of_class_id")}
    owners: dict[str, set[str]] = {}
    for cid, row in canonical.items():
        for k in row["advisory_ids"]:
            owners.setdefault(k.upper(), set()).add(cid)

    expected_invalid_folds = {}
    for cid, row in current.items():
        t = row.get("duplicate_of_class_id")
        if t and (t not in canonical or any(t not in owners.get(k.upper(), set()) for k in row["advisory_ids"])):
            expected_invalid_folds[cid] = t

    expected_by_owner: dict[str, list[str]] = {}
    expected_missing = {}
    expected_ambiguous = {}
    for page in public["cases"]:
        pid = page["case_id"]
        pids = radar_pass.published_ids(page)
        assert pids == {k.upper() for k in [page["case_id"], *page.get("aliases", [])]}
        absent = sorted(k for k in pids if k not in owners)
        if absent:
            expected_missing[pid] = absent
        matches = {cid for k in pids for cid in owners.get(k, set())}
        if len(matches) == 1:
            owner_cid = next(iter(matches))
            expected_by_owner.setdefault(owner_cid, []).append(pid)
        else:
            expected_ambiguous[pid] = sorted(matches)

    expected_positives = {cid for cid, row in canonical.items() if row["status"] in ledger_store.AI_STATUSES}
    expected_unique = {
        cid for cid, plist in expected_by_owner.items() if len(plist) == 1 and plist[0] not in expected_missing
    }

    # Verify all 7 invariants
    assert res["ledger"]["rows"] == res["ledger"]["canonical"] + res["ledger"]["folded"] == len(current)
    assert res["ledger"]["canonical_outside_pass"] == len(set(canonical) - set(phases))
    assert sum(res["publication"]["by_pass_state"].values()) == res["publication"]["cases"] == len(public["cases"])
    assert res["identity"]["invalid_folds"] == expected_invalid_folds
    assert res["identity"]["missing_public_ids"] == expected_missing
    assert res["identity"]["unresolved_public_pages"] == expected_ambiguous
    assert res["identity"]["multiple_pages_per_case"] == {
        cid: plist for cid, plist in expected_by_owner.items() if len(plist) > 1
    }
    assert res["publication"]["positive_without_unique_page"] == sorted(expected_positives - expected_unique)
    assert res["identity"]["public_cases_no_longer_positive"] == sorted(set(expected_by_owner) - expected_positives)
    by_state = res["publication"]["by_pass_state"]
    assert res["publication"]["reviewed_and_landed_this_pass"] == (
        by_state.get("VERIFIED_AND_LANDED", 0) + by_state.get("VERIFIED_BLOCKED", 0)
    )


@settings(deadline=None, max_examples=40)
@given(
    cve_id=st_cve(),
    ghsa_id=st_ghsa(),
    linked_ghsa=st_ghsa(),
    ref_ghsa=st_ghsa(),
    repo_slug=st_repo_slug(),
    other_slug=st_repo_slug(),
    repo_format=st.sampled_from(["bare", "https", "git_suffix", "trailing_slash", "malformed", "none"]),
    cutoff_tz=st.sampled_from(["Z", "+02:00", "naive"]),
    cna_delta_days=st.sampled_from([-2, 0, 2, None]),  # None => naive timestamp
    ghsa_delta_days=st.sampled_from([-2, 0, 2, None]),
    ref_delta_days=st.sampled_from([-2, 0, 2]),
    scl_mode=st.sampled_from(["same", "different", "dotdot", "non_github"]),
    link_already_known=st.booleans(),
    fault=st.sampled_from(["none", "tamper_cna", "symlink_ghsa", "unretained_ref", "mismatch_id_ghsa"]),
    mask=st.integers(min_value=0, max_value=(1 << 20) - 1),
)
def test_wf21_source_hints_cutoff_revisions_linked_advisories_and_repo_diff(
    cve_id, ghsa_id, linked_ghsa, ref_ghsa, repo_slug, other_slug, repo_format, cutoff_tz,
    cna_delta_days, ghsa_delta_days, ref_delta_days, scl_mode, link_already_known, fault, mask
):
    """WF-21 (186798fc89e, d9465ee6904, 7928ab5b2c7): source_hints detects tz-aware post-cutoff
    revisions (even when row['repo'] is malformed), surfaces unknown CNA-linked GHSAs, normalizes
    GHSA source_code_location differences, and rejects tampered/symlinked/mismatched files."""
    assume(linked_ghsa.upper() != ghsa_id.upper())
    assume(ref_ghsa.upper() not in {ghsa_id.upper(), linked_ghsa.upper()})
    assume(repo_slug.casefold() != other_slug.casefold())

    base_dt = datetime(2026, 10, 15, 12, 0, 0, tzinfo=timezone.utc)
    if cutoff_tz == "Z":
        cutoff_str = "2026-10-15T12:00:00Z"
        cutoff_aware = True
    elif cutoff_tz == "+02:00":
        cutoff_str = "2026-10-15T14:00:00+02:00"  # Same instant as 12:00Z
        cutoff_aware = True
    else:
        cutoff_str = "2026-10-15T12:00:00"
        cutoff_aware = False

    def fmt_ts(delta):
        if delta is None:
            return "2026-10-20T00:00:00"  # naive -> must never crash and never trigger
        return (base_dt + timedelta(days=delta)).strftime("%Y-%m-%dT%H:%M:%SZ")

    if repo_format == "bare":
        row_repo = _perturb_case(repo_slug, mask)
    elif repo_format == "https":
        row_repo = f"https://github.com/{_perturb_case(repo_slug, mask)}"
    elif repo_format == "git_suffix":
        row_repo = f"https://github.com/{repo_slug}.git"
    elif repo_format == "trailing_slash":
        row_repo = f"https://github.com/{repo_slug}/"
    elif repo_format == "malformed":
        row_repo = "not a github repo!!!"
    else:
        row_repo = None

    advisory_ids = [cve_id, ghsa_id] + ([linked_ghsa] if link_already_known else [])
    row = {"class_id": "case-wf21", "advisory_ids": advisory_ids, "repo": row_repo}

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        inputs = root / "inputs"
        inputs.mkdir()

        cna_name = f"00-{cve_id}-CNA.json"
        ghsa_name = f"01-{ghsa_id}.json"
        ghsa_repo_name = f"01-{ghsa_id}-repository.json"
        ref_name = f"ref-00-{ref_ghsa}-repository.json"

        linked_url_valid = f"https://github.com/{other_slug}/security/advisories/{linked_ghsa}"
        linked_url_dotdot = f"https://github.com/org/../security/advisories/{ref_ghsa}"
        cna_doc = {
            "cveMetadata": {"cveId": cve_id.upper(), "dateUpdated": fmt_ts(cna_delta_days)},
            "containers": {"cna": {"references": [{"url": linked_url_valid}, {"url": linked_url_dotdot}]}},
        }

        if scl_mode == "same":
            scl = f"https://github.com/{_perturb_case(repo_slug, mask)}/"
        elif scl_mode == "different":
            scl = f"https://github.com/{other_slug}"
        elif scl_mode == "dotdot":
            scl = "https://github.com/org/.."
        else:
            scl = "https://gitlab.com/org/repo"

        ghsa_doc = {
            "ghsa_id": "GHSA-xxxx-xxxx-xxxx" if fault == "mismatch_id_ghsa" else _perturb_case(ghsa_id, mask),
            "updated_at": fmt_ts(ghsa_delta_days),
            "source_code_location": scl,
        }
        ghsa_repo_doc = {
            "ghsa_id": ghsa_id,
            "updated_at": fmt_ts(-1),
        }
        ref_doc = {
            "ghsa_id": ref_ghsa,
            "updated_at": fmt_ts(ref_delta_days),
        }

        sources = []
        for name, doc, ident, retained in (
            (cna_name, cna_doc, cve_id, True),
            (ghsa_name, ghsa_doc, ghsa_id, True),
            (ghsa_repo_name, ghsa_repo_doc, ghsa_id, True),
            (ref_name, ref_doc, ref_ghsa, fault != "unretained_ref"),
        ):
            p = inputs / name
            if name == ghsa_name and fault == "symlink_ghsa":
                ext = root / "ext-ghsa.json"
                ext.write_text(json.dumps(doc))
                p.symlink_to(ext)
                sha = radar_case.digest(ext)
            else:
                p.write_text(json.dumps(doc))
                sha = radar_case.digest(p)
            sources.append({"id": ident, "file": name, "retained": retained, "sha256": sha})

        if fault == "tamper_cna":
            (inputs / cna_name).write_text(json.dumps(cna_doc) + " ")

        _write_json(inputs / "SOURCES.json", {"cutoff": cutoff_str, "sources": sources})

        hints = radar_pass.source_hints(inputs, row)

        # 1. Expected revisions_after_cutoff
        expected_later = {}
        cna_intact = fault != "tamper_cna"
        ghsa_intact = fault not in {"symlink_ghsa", "mismatch_id_ghsa"}
        ref_intact = fault != "unretained_ref"

        if cna_intact and cutoff_aware and cna_delta_days is not None and cna_delta_days > 0:
            expected_later[cna_name] = fmt_ts(cna_delta_days)
        if ghsa_intact and cutoff_aware and ghsa_delta_days is not None and ghsa_delta_days > 0:
            expected_later[ghsa_name] = fmt_ts(ghsa_delta_days)
        if ref_intact and cutoff_aware and ref_delta_days > 0:
            expected_later[ref_name] = fmt_ts(ref_delta_days)

        assert hints.get("revisions_after_cutoff", {}) == expected_later

        # 2. Expected issuer_linked_advisories
        if cna_intact and not link_already_known:
            norm_url = f"https://github.com/{other_slug.lower()}/security/advisories/GHSA-{linked_ghsa[5:].lower()}"
            assert hints.get("issuer_linked_advisories") == {cve_id: [norm_url]}
        else:
            assert "issuer_linked_advisories" not in hints

        # 3. Expected ghsa_source_code_locations
        expect_scl = (
            ghsa_intact
            and repo_format != "malformed"
            and scl_mode in {"same", "different"}
            and (repo_format == "none" or scl_mode == "different")
        )
        if expect_scl:
            assert hints.get("ghsa_source_code_locations") == {ghsa_id: scl}
        else:
            assert "ghsa_source_code_locations" not in hints


@settings(deadline=None, max_examples=30)
@given(
    n_cases=st.integers(min_value=4, max_value=6),
    new_only=st.booleans(),
    data=st.data(),
)
def test_wf22_next_case_scheduling_order_new_only_and_priority_validation(n_cases, new_only, data):
    """WF-22 (4307903fbef, f57ae5ac2f1, 027baee4545, 09bb49d08cc, d5f24b2c120): next_case strictly
    orders eligible cases by (unstarted, ready_tier, priority_rank, not published), honors new_only
    and exclusions, and rejects unknown priority.txt entries."""
    cids = [f"c-{i:02d}" for i in range(n_cases)]
    cutoff = "2026-10-15T00:00:00Z"
    leader = "our-leader"
    ready_tiers = {"REVIEW_ACCEPTED": 0, "RESEARCH_BLOCKED": 0, "CHECKED": 1, "SEALED": 1}

    with tempfile.TemporaryDirectory() as tmp, pytest.MonkeyPatch.context() as mp:
        root = Path(tmp)
        research_dir = root / "research"
        research_dir.mkdir()
        mp.setattr(radar_case, "RESEARCH", research_dir)
        claims_path = root / "claims.jsonl"
        mp.setattr(claims, "DEFAULT_CLAIMS", claims_path)
        mp.setattr(radar_pass, "_LEDGER_MAP_CACHE", None)

        pass_dir = root / "pass22"
        pass_dir.mkdir()
        _write_json(pass_dir / "pass.json", {"name": "pass22", "cutoff": cutoff, "canonical": n_cases, "batches": {}})

        # Random priority list over a subset of cids
        prio_subset = data.draw(st.lists(st.sampled_from(cids), min_size=0, max_size=n_cases, unique=True))
        (pass_dir / "priority.txt").write_text("".join(c + "\n" for c in prio_subset))
        rank_map = {c: i for i, c in enumerate(prio_subset)}

        pub_cids = set()
        pass_records = []
        claim_lines = []
        meta_by_cid = {}

        for i, cid in enumerate(cids):
            run = f"pass22-{i + 1:04d}"
            aid = f"CVE-2025-{30000 + i}"
            prepared = data.draw(st.booleans())
            if prepared:
                phase = data.draw(st.sampled_from([
                    "REVIEW_ACCEPTED", "RESEARCH_BLOCKED", "CHECKED", "SEALED", "PREPARED",
                    "HOLD", "STOPPED", "VERIFIED_AND_LANDED", "VERIFIED_BLOCKED", "FOLDED", "MISSING_FROM_LEDGER",
                ]))
            else:
                phase = data.draw(st.sampled_from(["UNSTARTED", "FOLDED", "MISSING_FROM_LEDGER"]))

            is_pub = data.draw(st.booleans())
            wrong_leader = data.draw(st.booleans()) if prepared else False
            foreign_claimed = data.draw(st.booleans())
            run_stopped = data.draw(st.booleans()) if prepared else False

            if is_pub:
                pub_cids.add(cid)

            row = None if phase == "MISSING_FROM_LEDGER" else {
                "class_id": cid, "status": "UNANALYZED", "advisory_ids": [aid], "repo": "org/repo"
            }

            cdir = None
            if prepared:
                rdir = research_dir / run
                _write_json(rdir / "run.json", {"cutoff": cutoff, "leader": "other-lead" if wrong_leader else leader})
                if run_stopped:
                    (rdir / "STOP").write_text("stopped\n")
                cdir = rdir / "001"
                _write_json(cdir / "case.json", {"class_id": cid, "advisory_ids": [aid], "repo": "org/repo"})
                _write_json(cdir / "state.json", {"phase": phase, "at": "2026-10-15T01:00:00Z"})
                _write_json(cdir / "inputs/SOURCES.json", {"cutoff": cutoff, "sources": []})

            if foreign_claimed:
                claim_lines.append(json.dumps({
                    "action": "CLAIM", "class_id": cid, "slot": "main", "scope": "all",
                    "owner": "foreign-agent", "claim_id": f"foreign-{i}",
                    "ts": "2026-10-15T01:00:00Z", "lease_until": "2099-01-01T00:00:00Z",
                }))

            pass_records.append((run, cid, phase, cdir, row))
            meta_by_cid[cid] = {
                "run": run, "aid": aid, "phase": phase, "cdir": cdir, "row": row,
                "is_pub": is_pub, "wrong_leader": wrong_leader,
                "foreign_claimed": foreign_claimed, "run_stopped": run_stopped,
            }

        if claim_lines:
            claims_path.write_text("\n".join(claim_lines) + "\n")

        pub_path = root / "public.json"
        _write_json(
            pub_path,
            {
                "snapshot": {"generated_at": "2026-12-01T00:00:00Z", "ledger_reviewed": 0},
                "cases": [{"case_id": meta_by_cid[c]["aid"]} for c in sorted(pub_cids)],
            },
        )
        mp.setattr(radar_pass, "PUBLIC_DATA", pub_path)
        mp.setattr(radar_pass, "pass_cases", lambda out, ledger, current=None: iter(pass_records))

        def fake_prepare(run, manifest, ldr, cutoff_arg, fetch=False):
            cid_p = manifest.read_text().strip()
            rdir = radar_case.run_dir(run)
            _write_json(rdir / "run.json", {"cutoff": cutoff_arg, "leader": ldr})
            cdir_p = rdir / "001"
            _write_json(cdir_p / "case.json", {"class_id": cid_p, "advisory_ids": [meta_by_cid[cid_p]["aid"]], "repo": "org/repo"})
            _write_json(cdir_p / "state.json", {"phase": "PREPARED", "at": "2026-10-15T02:00:00Z"})
            _write_json(cdir_p / "inputs/SOURCES.json", {"cutoff": cutoff_arg, "sources": []})
            return []

        mp.setattr(radar_case, "prepare", fake_prepare)
        ledger_path = root / "ledger.jsonl"
        _write_jsonl(ledger_path, [m["row"] for m in meta_by_cid.values() if m["row"] is not None])

        # Compute exact expected winner
        ordered = sorted(
            pass_records,
            key=lambda item: (
                item[3] is None,
                ready_tiers.get(item[2], 2),
                rank_map.get(item[1], len(rank_map)),
                not meta_by_cid[item[1]]["is_pub"],
            ),
        )
        expected_winner = None
        for run, cid, phase, cdir, row in ordered:
            m = meta_by_cid[cid]
            if new_only and cdir is not None:
                continue
            if not row or phase in {"FOLDED", "VERIFIED_AND_LANDED", "VERIFIED_BLOCKED", "STOPPED"} or m["run_stopped"]:
                continue
            if m["wrong_leader"] or m["foreign_claimed"]:
                continue
            expected_winner = cid
            break

        res = radar_pass.next_case(pass_dir, ledger_path, leader, fetch=False, new_only=new_only)
        if expected_winner is None:
            assert "class_id" not in res
            assert res["next"] == ("No available unstarted case for this leader." if new_only else "No available case for this leader.")
        else:
            assert res["class_id"] == expected_winner
            if meta_by_cid[expected_winner]["phase"] in {"REVIEW_ACCEPTED", "RESEARCH_BLOCKED"}:
                assert res["next"] == "Land the existing source-reviewed record and verify its ledger readback."

        # Unknown class_id in priority.txt MUST raise ValueError
        (pass_dir / "priority.txt").write_text("nonexistent-outside-pass\n")
        with pytest.raises(ValueError, match="outside this pass"):
            radar_pass.next_case(pass_dir, ledger_path, leader, fetch=False, new_only=new_only)


@settings(deadline=None, max_examples=40)
@given(
    subset=st.lists(st.sampled_from(WORK_DIMENSIONS), min_size=1, max_size=len(WORK_DIMENSIONS), unique=True),
    explicit_question=st.one_of(st.none(), st_safe_token.map(lambda s: f"Explicit question {s}?")),
    data=st.data(),
)
def test_wf22_next_case_evidence_routes_ordered_by_work_dimensions(subset, explicit_question, data):
    """WF-22 (09bb49d08cc): next_case orders pending evidence routes strictly by WORK_DIMENSIONS
    regardless of state['problems'] ordering, and derives open_question from next_sources[0]."""
    permuted = list(data.draw(st.permutations(subset)))
    cid = "case-wf22-ev"
    cutoff = "2026-10-15T00:00:00Z"

    with tempfile.TemporaryDirectory() as tmp, pytest.MonkeyPatch.context() as mp:
        root = Path(tmp)
        research_dir = root / "research"
        mp.setattr(radar_case, "RESEARCH", research_dir)
        mp.setattr(claims, "DEFAULT_CLAIMS", root / "claims.jsonl")

        run = "pass22ev-0001"
        cdir = research_dir / run / "001"
        _write_json(research_dir / run / "run.json", {"cutoff": cutoff, "leader": "lead"})
        _write_json(cdir / "case.json", {"class_id": cid, "advisory_ids": ["CVE-2025-22222"], "repo": "org/repo"})
        _write_json(
            cdir / "state.json",
            {
                "phase": "HOLD",
                "stage": "evidence",
                "problems": permuted,
                "next_question": explicit_question,
                "at": "2026-10-15T01:00:00Z",
            },
        )
        work = {}
        for dim in WORK_DIMENSIONS:
            work[dim] = {
                "next_permitted_route": f"route-{dim}",
                "routes": [
                    {"id": f"route-{dim}", "question": f"Question for {dim}?", "source": f"source-{dim}"}
                ],
            }
        _write_json(cdir / "auditor1/research.json", {"research": work})

        pass_dir = root / "pass22ev"
        _write_json(pass_dir / "pass.json", {"name": "pass22ev", "cutoff": cutoff, "canonical": 1, "batches": {}})
        pub_path = root / "public.json"
        _write_json(pub_path, {"snapshot": {"generated_at": cutoff, "ledger_reviewed": 0}, "cases": []})
        mp.setattr(radar_pass, "PUBLIC_DATA", pub_path)

        row = {"class_id": cid, "status": "UNANALYZED", "advisory_ids": ["CVE-2025-22222"], "repo": "org/repo"}
        mp.setattr(radar_pass, "pass_cases", lambda out, ledger, current=None: iter([(run, cid, "HOLD", cdir, row)]))

        res = radar_pass.next_case(pass_dir, root / "ledger.jsonl", "lead", fetch=False)
        expected_order = sorted(subset, key=WORK_DIMENSIONS.index)
        assert [item["dimension"] for item in res["next_sources"]] == expected_order
        assert res["open_question"] == (explicit_question or f"Question for {expected_order[0]}?")


@settings(deadline=None, max_examples=35)
@given(
    local_phase=st.sampled_from(["PREPARED", "HOLD", "SEALED", "EXPANDED"]),
    assigned=st.booleans(),
    drift=st.sampled_from(["none", "advisory_ids_only", "repo_only", "both"]),
)
def test_wf23_assigned_identity_and_repo_drift_in_pass_cases_and_next_case(local_phase, assigned, drift):
    """WF-23 (41e67cbf2b9, fa67275493e, 9803eeb33bf, 186798fc89e): pass_cases flags assigned cases
    whose advisory_ids or repo drifted as NEEDS_RECHECK consistently with same_sources, and next_case
    returns last_accepted_conclusion, open_question, and exact drift-specific reconciliation text."""
    cid = "case-wf23"
    cutoff = "2026-10-15T00:00:00Z"
    orig_ids = ["CVE-2025-23001"]
    orig_repo = "org/original"

    cur_ids = [*orig_ids, "GHSA-2222-3333-4444"] if drift in {"advisory_ids_only", "both"} else list(orig_ids)
    cur_repo = "org/corrected" if drift in {"repo_only", "both"} else orig_repo

    with tempfile.TemporaryDirectory() as tmp, pytest.MonkeyPatch.context() as mp:
        root = Path(tmp)
        research_dir = root / "research"
        mp.setattr(radar_case, "RESEARCH", research_dir)
        mp.setattr(claims, "DEFAULT_CLAIMS", root / "claims.jsonl")
        mp.setattr(radar_pass, "_LEDGER_MAP_CACHE", None)

        ledger_path = root / "ledger.jsonl"
        row = {
            "class_id": cid,
            "status": "UNANALYZED",
            "advisory_ids": cur_ids,
            "repo": cur_repo,
            "causal_research": {"verdict": "EVIDENCE_GAP", "remaining_gap": "Pending upstream tag."},
        }
        _write_jsonl(ledger_path, [row])

        pass_dir = root / "pass23"
        radar_pass.freeze(pass_dir, ledger_path, cutoff, batch_size=5)
        run = "pass23-0001"
        _write_json(research_dir / run / "run.json", {"cutoff": cutoff, "leader": "lead"})

        cdir = research_dir / run / "001"
        info = {
            "class_id": cid,
            "advisory_ids": orig_ids,
            "repo": orig_repo,
            "roles": {"auditor1": {"model": "model-a", "at": "2026-10-15T01:00:00Z"}} if assigned else {},
        }
        _write_json(cdir / "case.json", info)
        _write_json(cdir / "state.json", {"phase": local_phase, "at": "2026-10-15T00:30:00Z"})
        _write_json(cdir / "inputs/SOURCES.json", {"cutoff": cutoff, "sources": []})

        pub_path = root / "public.json"
        _write_json(pub_path, {"snapshot": {"generated_at": cutoff, "ledger_reviewed": 0}, "cases": []})
        mp.setattr(radar_pass, "PUBLIC_DATA", pub_path)

        rows_out = list(radar_pass.pass_cases(pass_dir, ledger_path))
        assert len(rows_out) == 1
        got_phase = rows_out[0][2]

        expected_recheck = assigned and (not radar_case.same_sources(info, row))
        assert (got_phase == "NEEDS_RECHECK") == expected_recheck
        if not expected_recheck:
            assert got_phase == local_phase

        if expected_recheck:
            nxt = radar_pass.next_case(pass_dir, ledger_path, "lead", fetch=False)
            assert nxt["phase"] == "NEEDS_RECHECK"
            assert "last_accepted_conclusion" in nxt and isinstance(nxt["last_accepted_conclusion"], str)
            assert "open_question" in nxt
            if drift in {"advisory_ids_only", "both"}:
                assert nxt["next"] == "Reconcile the changed advisory identity with the assigned review."
            else:
                assert nxt["next"] == "Reconcile the changed product repository with the assigned review."


@settings(deadline=None, max_examples=80)
@given(
    direct=st.booleans(),
    phase=st.sampled_from(["CHECKED", "LANDED"]),
    outcome=st.sampled_from(["ACCEPTED", "BLOCKED"]),
    delivery_valid=st.booleans(),
    frontier_complete=st.booleans(),
    case_dossier=st.booleans(),
    attribution_first=st.booleans(),
    review_decision=st.sampled_from(["ACCEPT", "RETURN"]),
    row_status_matches_blocked=st.booleans(),
)
def test_wf24_review_state_blocked_outcomes_direct_and_full_adjudication(
    direct, phase, outcome, delivery_valid, frontier_complete, case_dossier,
    attribution_first, review_decision, row_status_matches_blocked
):
    """WF-24 (4307903fbef, 8be4482147f): review_state properly accepts full-adjudication BLOCKED
    outcomes even when delivery_valid=False (subject to frontier completeness when case_dossier=True),
    rejects mismatched LANDED status vs gate outcome, and returns RETURNED on RETURN decisions."""
    cid = "case-wf24"
    base_row = {"class_id": cid, "status": "UNANALYZED", "advisory_ids": ["CVE-2025-24001"]}
    landed_status = (
        ("BLOCKED" if outcome == "BLOCKED" else "NOT_AI")
        if row_status_matches_blocked
        else ("NOT_AI" if outcome == "BLOCKED" else "BLOCKED")
    )
    landed_row = {"class_id": cid, "status": landed_status, "advisory_ids": ["CVE-2025-24001"]}

    with tempfile.TemporaryDirectory() as tmp, pytest.MonkeyPatch.context() as mp:
        cdir = Path(tmp) / "001"
        cdir.mkdir()
        info = {
            "class_id": cid,
            "focused": True,
            "lanes": ["auditor1", "auditor2"],
            "roles": {
                "auditor1": {"model": "model-a"},
                "auditor2": {"model": "model-b"},
                "factcheck": {"model": "model-c"},
                "reviewer": {"model": "model-c"},
            },
            "contract": {"case_dossier": case_dossier, "attribution_first": attribution_first},
            "base": {"row_sha256": ledger_store.sha256(ledger_store.raw_row(base_row))},
        }
        seal = {
            "auditor1": {"files": {}},
            "auditor2": {"files": {}},
            "factcheck": {"files": {}},
            "adjudicator": {"files": {}},
            "inputs": {"files": {}},
            "reviewer": {"files": {}},
        }
        _write_json(cdir / "SEAL.json", seal)
        _write_json(cdir / "route.json", {"path": "direct" if direct else "expanded"})

        req_dims = CAUSAL_DIMENSIONS if attribution_first else WORK_DIMENSIONS
        research_work = {
            "checked": True,
            "attribution_first": attribution_first,
            "worklist": [] if frontier_complete else [{"class_id": cid, "dimension": req_dims[0], "next_permitted_route": "r1"}],
            "evidence_boundaries": [{"class_id": cid, "dimension": req_dims[0]}] if frontier_complete else [],
            "dimension_counts": {"COMPLETE": len(req_dims) if frontier_complete else len(req_dims) - 1},
        }
        gate = {
            "outcome": outcome,
            "delivery_valid": delivery_valid,
            "research_status": {outcome: 1},
            "problems": [f"{cid}: research remains BLOCKED"] if outcome == "BLOCKED" else [],
            "research_work": research_work,
        }
        _write_json(cdir / "gate.json", gate)
        _write_json(cdir / "land/patch.jsonl", {"expected_revision": 1, "row": landed_row})

        state = {
            "phase": phase,
            "revision": 2,
            "change_set_id": "cs-24",
            "status": landed_status,
        }
        current = base_row if phase == "CHECKED" else landed_row

        mp.setattr(radar_case, "review_of", lambda d: {"decision": review_decision})
        mp.setattr(radar_case, "verify_direct", lambda d, i: None)
        mp.setattr(radar_case, "changes", lambda d: [])

        got = radar_pass.review_state(cdir, info, state, current)

        # Exact oracle
        if review_decision == "RETURN":
            expected = "RETURNED"
        else:
            if direct:
                valid = delivery_valid
            else:
                if outcome == "ACCEPTED":
                    valid = delivery_valid
                else:  # BLOCKED (notice delivery_valid may legitimately be False!)
                    valid = (not case_dossier) or frontier_complete

            if not valid:
                expected = "NEEDS_RECHECK"
            elif phase == "CHECKED":
                expected = "RESEARCH_BLOCKED" if outcome == "BLOCKED" else "REVIEW_ACCEPTED"
            else:  # LANDED
                if not row_status_matches_blocked:
                    expected = "NEEDS_RECHECK"
                else:
                    expected = "VERIFIED_BLOCKED" if outcome == "BLOCKED" else "VERIFIED_AND_LANDED"

        assert got == expected


@settings(deadline=None, max_examples=50)
@given(
    cid=st_safe_token,
    status=st.sampled_from(sorted(ledger_store.TERMINAL_STATUSES)),
    base_rev=st.integers(min_value=1, max_value=20),
    owner_role=st.sampled_from(["reviewer", "adjudicator"]),
    model_pair=st.sampled_from([
        ("group/auto-deepseek-v4-1-flash", "auto/deepseek-v4.1-flash"),
        ("auto/deepseek-v4.1-flash", "group/auto-deepseek-v4-1-flash"),
        ("group/auto-claude-haiku-5-5", "auto/claude-haiku-5-5"),
        ("model-strong", "model-strong"),
    ]),
    fault=st.sampled_from([
        "none",
        "missing_file",
        "changed_status",
        "wrong_class_id",
        "missing_withdrawal_review",
        "too_few_versions",
        "wrong_before_revision",
        "wrong_before_row",
        "wrong_before_csid",
        "wrong_after_revision",
        "wrong_after_row",
        "wrong_after_checksum",
        "assessment_not_in_sources",
        "wrong_base_revision",
        "wrong_base_checksum",
        "wrong_metadata_kind",
        "unauthorized_model",
        "response_model_mismatch",
        "decision_not_accept",
        "wrong_row_sha256",
    ]),
)
def test_wf25_reviewed_followup_cryptographic_and_authorization_checks(
    cid, status, base_rev, owner_role, model_pair, fault
):
    """WF-25 (cd007ff3f48): reviewed_followup accepts valid +1 withdrawal_review transitions authored
    by the original reviewer/adjudicator (across auditor_model aliases) and rejects any single fault."""
    role_model, assess_model = model_pair
    previous = {
        "class_id": cid,
        "status": status,
        "advisory_ids": ["CVE-2025-25001"],
        "causal_research": {"verdict": "NOT_AI"},
    }
    current = {
        **previous,
        "causal_research": {
            "verdict": "NOT_AI",
            "withdrawal_review": {"GHSA-2222-3333-4444": {"assessment": "identifier_only", "replaced_by": ["CVE-2025-25001"]}},
        },
    }
    if fault == "changed_status":
        other_status = next(s for s in sorted(ledger_store.TERMINAL_STATUSES) if s != status)
        current["status"] = other_status
    elif fault == "missing_withdrawal_review":
        current["causal_research"] = {"verdict": "NOT_AI"}

    prev_cs = ledger_store.sha256(ledger_store.raw_row(previous))
    curr_cs = ledger_store.sha256(ledger_store.raw_row(current))
    landed = {"revision": base_rev, "change_set_id": "cs-landed"}
    info = {
        "class_id": cid,
        "roles": {
            "auditor1": {"model": "auditor-only-model"},
            owner_role: {"model": role_model},
        },
    }

    before_entry = {
        "revision": base_rev + (1 if fault == "wrong_before_revision" else 0),
        "row": ({**previous, "tampered": True} if fault == "wrong_before_row" else previous),
        "change_set_id": ("cs-wrong" if fault == "wrong_before_csid" else "cs-landed"),
        "checksum": prev_cs,
    }
    after_entry = {
        "revision": base_rev + (2 if fault == "wrong_after_revision" else 1),
        "row": ({**current, "tampered": True} if fault == "wrong_after_row" else current),
        "checksum": ("0" * 64 if fault == "wrong_after_checksum" else curr_cs),
        "source_assessment_ids": ([] if fault == "assessment_not_in_sources" else ["assess-1"]),
    }

    reply_payload = {
        "decision": "RETURN" if fault == "decision_not_accept" else "ACCEPT",
        "row_sha256": "f" * 64 if fault == "wrong_row_sha256" else curr_cs,
    }
    response_obj = {
        "status": "completed",
        "model": "other-model" if fault == "response_model_mismatch" else assess_model,
        "output": [
            {
                "type": "message",
                "phase": "final_answer",
                "content": [{"type": "output_text", "text": json.dumps(reply_payload)}],
            }
        ],
    }
    assessment = {
        "assessment_id": "assess-1",
        "base_ledger_revision": base_rev + (99 if fault == "wrong_base_revision" else 0),
        "base_row_checksum": "1" * 64 if fault == "wrong_base_checksum" else prev_cs,
        "metadata": {"kind": "other_kind" if fault == "wrong_metadata_kind" else "withdrawal_review"},
        "model_name": "auditor-only-model" if fault == "unauthorized_model" else assess_model,
        "raw_output": json.dumps(response_obj),
    }
    history = {
        "class_id": (cid + "-wrong" if fault == "wrong_class_id" else cid),
        "versions": [after_entry] if fault == "too_few_versions" else [before_entry, after_entry],
        "assessments": [assessment],
    }

    with tempfile.TemporaryDirectory() as tmp:
        cdir = Path(tmp) / "001"
        cdir.mkdir()
        if fault != "missing_file":
            _write_json(cdir / "land/followup-history.json", history)

        got = radar_pass.reviewed_followup(cdir, info, landed, previous, current)
        assert got is (fault == "none")


@settings(deadline=None, max_examples=35)
@given(
    canon_ids=st.lists(st_safe_token, min_size=1, max_size=12, unique=True),
    folded_ids=st.lists(st_safe_token, min_size=0, max_size=5, unique=True),
    batch_size=st.integers(min_value=1, max_value=12),
    bad_batch_size=st.one_of(st.integers(min_value=-5, max_value=0), st.integers(min_value=1000, max_value=1050)),
)
def test_wf26_freeze_canonical_partitioning_and_validation(canon_ids, folded_ids, batch_size, bad_batch_size):
    """WF-26 (2f974348824): freeze() validates batch_size/population/uniqueness/fresh directory,
    partitions exact sorted canonical IDs into ceil(N/batch_size) disjoint batches, and passes pass_cases."""
    folded_ids = [f for f in folded_ids if f not in canon_ids]
    cutoff = "2026-10-15T00:00:00Z"

    with tempfile.TemporaryDirectory() as tmp, pytest.MonkeyPatch.context() as mp:
        root = Path(tmp)
        mp.setattr(radar_case, "RESEARCH", root / "research")
        mp.setattr(radar_pass, "_LEDGER_MAP_CACHE", None)

        rows = [
            {"class_id": cid, "status": "UNANALYZED", "advisory_ids": ["CVE-2025-26001"]}
            for cid in canon_ids
        ] + [
            {
                "class_id": fcid,
                "status": "UNANALYZED",
                "advisory_ids": ["CVE-2025-26001"],
                "duplicate_of_class_id": canon_ids[0],
            }
            for fcid in folded_ids
        ]
        ledger_path = root / "ledger.jsonl"
        _write_jsonl(ledger_path, rows)

        # Bad batch size rejected
        with pytest.raises(ValueError):
            radar_pass.freeze(root / "bad-bs", ledger_path, cutoff, bad_batch_size)

        # Empty canonical population rejected
        empty_ledger = root / "empty.jsonl"
        _write_jsonl(empty_ledger, [{"class_id": "only-fold", "status": "UNANALYZED", "duplicate_of_class_id": "x"}])
        with pytest.raises(ValueError):
            radar_pass.freeze(root / "empty-pass", empty_ledger, cutoff, 5)

        # Duplicate canonical ID rejected
        dup_ledger = root / "dup.jsonl"
        _write_jsonl(dup_ledger, [rows[0], rows[0]])
        with pytest.raises(ValueError):
            radar_pass.freeze(root / "dup-pass", dup_ledger, cutoff, 5)

        # Valid freeze partitions sorted canonical IDs cleanly
        out = root / "pass26"
        summary = radar_pass.freeze(out, ledger_path, cutoff, batch_size)
        expected_batches = math.ceil(len(canon_ids) / batch_size)
        assert summary["canonical"] == len(canon_ids)
        assert summary["raw"] == len(rows)
        assert summary["batches"] == expected_batches

        meta = radar_case.read(out / "pass.json")
        partitioned = []
        for run in meta["batches"]:
            chunk = (out / f"{run}.txt").read_text().splitlines()
            assert 1 <= len(chunk) <= batch_size
            partitioned.extend(chunk)
        assert partitioned == sorted(canon_ids)

        # Existing out directory rejected
        with pytest.raises(ValueError):
            radar_pass.freeze(out, ledger_path, cutoff, batch_size)

        # pass_cases reads all N canonical rows as UNSTARTED
        yielded = list(radar_pass.pass_cases(out, ledger_path))
        assert [cid for _, cid, *_ in yielded] == sorted(canon_ids)
        assert all(phase == "UNSTARTED" for _, _, phase, _, _ in yielded)


@settings(deadline=None, max_examples=35)
@given(
    n_cases=st.integers(min_value=2, max_value=6),
    batch_size=st.integers(min_value=1, max_value=3),
    tamper=st.sampled_from([
        "edit_batch_byte",
        "duplicate_across_batches",
        "wrong_canonical_count",
        "mismatched_cutoff",
        "unexpected_case_dir",
        "duplicate_case_dir",
        "invalid_workflow_phase",
    ]),
)
def test_wf26_pass_cases_tamper_detection(n_cases, batch_size, tamper):
    """WF-26 (2f974348824): pass_cases() raises ValueError on any manifest edit, cross-batch
    duplicate, canonical denominator drift, cutoff mismatch, unexpected/duplicate case dir, or derived phase."""
    cids = [f"t-{i:02d}" for i in range(n_cases)]
    cutoff = "2026-10-15T00:00:00Z"

    with tempfile.TemporaryDirectory() as tmp, pytest.MonkeyPatch.context() as mp:
        root = Path(tmp)
        research_dir = root / "research"
        mp.setattr(radar_case, "RESEARCH", research_dir)
        mp.setattr(radar_pass, "_LEDGER_MAP_CACHE", None)

        ledger_path = root / "ledger.jsonl"
        _write_jsonl(
            ledger_path,
            [{"class_id": cid, "status": "UNANALYZED", "advisory_ids": ["CVE-2025-26999"]} for cid in cids],
        )
        out = root / "pass26t"
        radar_pass.freeze(out, ledger_path, cutoff, batch_size)

        meta = radar_case.read(out / "pass.json")
        runs = list(meta["batches"].keys())
        first_run = runs[0]
        first_batch_path = out / f"{first_run}.txt"
        first_ids = first_batch_path.read_text().splitlines()

        if tamper == "edit_batch_byte":
            first_batch_path.write_text(first_batch_path.read_text() + "extra\n")
        elif tamper == "duplicate_across_batches":
            # Duplicate first_ids[0] inside first batch (or across batches if >=2) and update digest
            if len(runs) >= 2:
                second_path = out / f"{runs[1]}.txt"
                second_path.write_text(first_ids[0] + "\n" + second_path.read_text())
                meta["batches"][runs[1]] = radar_case.digest(second_path)
            else:
                first_batch_path.write_text(first_batch_path.read_text() + first_ids[0] + "\n")
                meta["batches"][first_run] = radar_case.digest(first_batch_path)
            _write_json(out / "pass.json", meta)
        elif tamper == "wrong_canonical_count":
            meta["canonical"] = n_cases + 1
            _write_json(out / "pass.json", meta)
        elif tamper == "mismatched_cutoff":
            _write_json(research_dir / first_run / "run.json", {"cutoff": "2099-01-01T00:00:00Z", "leader": "lead"})
        elif tamper == "unexpected_case_dir":
            _write_json(research_dir / first_run / "run.json", {"cutoff": cutoff, "leader": "lead"})
            _write_json(research_dir / first_run / "001/case.json", {"class_id": "intruder-cid"})
            _write_json(research_dir / first_run / "001/state.json", {"phase": "PREPARED"})
        elif tamper == "duplicate_case_dir":
            _write_json(research_dir / first_run / "run.json", {"cutoff": cutoff, "leader": "lead"})
            for slot in ("001", "002"):
                _write_json(research_dir / first_run / slot / "case.json", {"class_id": first_ids[0]})
                _write_json(research_dir / first_run / slot / "state.json", {"phase": "PREPARED"})
        else:  # invalid_workflow_phase
            _write_json(research_dir / first_run / "run.json", {"cutoff": cutoff, "leader": "lead"})
            _write_json(research_dir / first_run / "001/case.json", {"class_id": first_ids[0]})
            _write_json(research_dir / first_run / "001/state.json", {"phase": "VERIFIED_AND_LANDED"})

        with pytest.raises(ValueError):
            list(radar_pass.pass_cases(out, ledger_path))
