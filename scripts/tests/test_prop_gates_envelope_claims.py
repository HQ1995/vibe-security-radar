"""Property-based regression tests for audit envelope, record gates, reduction gate, claims, and ledger store.

Covers historical bug fixes GG-01 through GG-26 across:
- scripts/audit_envelope.py
- scripts/audit_record_gates.py
- scripts/audit_reduction_gate.py
- scripts/claims.py
- scripts/ledger_store.py
"""
from __future__ import annotations

import hashlib
import importlib
import json
import math
import os
import subprocess
import sys
import tempfile
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

import pytest
from hypothesis import HealthCheck, assume, given, settings, strategies as st
from hypothesis.stateful import RuleBasedStateMachine, initialize, invariant, rule

ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = ROOT / "scripts"
AUDIT_SCRIPTS = ROOT / ".agents/skills/radar-audit/scripts"
INC_SCRIPTS = ROOT / ".agents/skills/radar-incremental/scripts"
for _p in (SCRIPTS, AUDIT_SCRIPTS, INC_SCRIPTS):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import ai_markers
import audit_envelope
import audit_record_gates as gates
import audit_reduction_gate as reduction
import build_delta
import claims
import ledger_store


# ---------------------------------------------------------------------------
# Shared Hypothesis strategies
# ---------------------------------------------------------------------------

HEX_LOWER = "0123456789abcdef"
GHSA_ALPHABET = "23456789cfghjmpqrvwx"

st_sha40 = st.text(alphabet=HEX_LOWER, min_size=40, max_size=40)
st_sha64 = st.text(alphabet=HEX_LOWER, min_size=64, max_size=64)
st_ws = st.text(alphabet=" \t\r\n", min_size=0, max_size=6)
st_nonempty_prose = st.text(
    alphabet=st.characters(whitelist_categories=("Ll", "Lu", "Nd"), whitelist_characters=" ,.;:-_"),
    min_size=24,
    max_size=80,
).filter(lambda s: len(s.strip()) >= 20)

st_safe_word = st.text(alphabet="abcdefghijklmnpqrstuvwxyz", min_size=3, max_size=12).filter(
    lambda w: w not in {
        "no", "not", "none", "never", "neither", "nor", "without", "absent", "missing",
        "denies", "denied", "lacks", "lacking", "zero", "excluded", "irrelevant",
        "unknown", "cannot", "claude", "copilot", "cursor", "codex", "chatgpt", "gemini",
        "devin", "aider", "windsurf", "residual", "unclosed", "partial", "incomplete",
        "closes", "closed", "resolved", "resolves", "eliminated", "eliminates",
        "remediated", "mitigated", "fixed",
    }
)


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


def _perturb_case(s: str, mask: int) -> str:
    out = []
    for i, ch in enumerate(s):
        if ch.isalpha():
            out.append(ch.upper() if (mask >> (i % 30)) & 1 else ch.lower())
        else:
            out.append(ch)
    return "".join(out)


def _valid_not_ai_record(
    *,
    class_id: str = "alias-" + "a" * 24,
    advisory_id: str = "CVE-2025-12345",
    intro_sha: str = "1" * 40,
    fix_sha: str = "2" * 40,
    protocol: str = gates.CURRENT_PROTOCOL,
) -> dict:
    return {
        "class_id": class_id,
        "protocol_version": protocol,
        "verdict": "NOT_AI",
        "advisory_ids": [advisory_id],
        "advisory_disposition": "ACTIVE",
        "advisory_aliases": [{"id": advisory_id, "state": "ACTIVE"}],
        "introducer_sha": intro_sha,
        "bic_granularity": "ATOMIC",
        "fix_sha": fix_sha,
        "fix_granularity": "ATOMIC",
        "ai_on_bic": False,
        "ai_marker": {"state": "ABSENT"},
        "fix_ai_marker": {"state": "ABSENT"},
        "identity_class": "HUMAN",
        "disclosure_convention": "CONVENTION_NOT_OBSERVED",
        "flip_condition": "A primary AI disclosure on the introducer commit.",
        "impact": {
            "affected": "Library parser in versions before 1.2.0.",
            "prerequisites": "Attacker supplies a crafted input buffer.",
            "effect": "Out-of-bounds read during header decoding.",
        },
        "reasoning": "The introducer commit was written by a human maintainer with no AI evidence.",
    }


def _valid_fp_record(
    *,
    class_id: str = "alias-" + "b" * 24,
    advisory_id: str = "CVE-2025-54321",
    ground: str = "MECHANISM_REFUTED",
    disposition: str = "ACTIVE",
    protocol: str = gates.CURRENT_PROTOCOL,
) -> dict:
    return {
        "class_id": class_id,
        "protocol_version": protocol,
        "verdict": "FALSE_POSITIVE",
        "false_positive_ground": ground,
        "advisory_ids": [advisory_id],
        "advisory_disposition": disposition,
        "advisory_aliases": [{"id": advisory_id, "state": disposition}],
        "introducer_sha": None,
        "bic_granularity": None,
        "fix_sha": None,
        "fix_granularity": None,
        "ai_marker": {"state": "ABSENT"},
        "fix_ai_marker": {"state": "ABSENT"},
        "flip_condition": "A reproducible proof showing reachable behavior.",
        "evidence": "The cited code path is dead and unreachable in all builds.",
    }


def _git(repo: Path, *args: str, env_extra: dict[str, str] | None = None) -> str:
    env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "Alice Human",
        "GIT_AUTHOR_EMAIL": "alice@example.org",
        "GIT_COMMITTER_NAME": "Alice Human",
        "GIT_COMMITTER_EMAIL": "alice@example.org",
        "GIT_AUTHOR_DATE": "2025-05-01T12:00:00Z",
        "GIT_COMMITTER_DATE": "2025-05-01T12:00:00Z",
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_CONFIG_NOSYSTEM": "1",
    }
    if env_extra:
        env.update(env_extra)
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        check=True,
        env=env,
    )
    return proc.stdout.strip()


def _init_repo(repo: Path) -> None:
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init", "-b", "main")


# ===========================================================================
# GG-01 — NOT_AI rows leaking site_scope / site_tier (a8f62f440db)
# ===========================================================================

@settings(max_examples=60, deadline=None)
@given(
    scope=st.one_of(st.none(), st.text(min_size=0, max_size=24), st.integers(), st.booleans()),
    tier=st.one_of(st.none(), st.text(min_size=0, max_size=24), st.integers(), st.booleans()),
    sha=st_sha40,
    cid=st_official_id,
)
def test_gg01_not_ai_forbids_site_scope_and_tier(scope, tier, sha, cid):
    """GG-01 (a8f62f440db): NOT_AI ledger rows must never carry site_scope or site_tier."""
    row = {
        "class_id": "alias-" + "1" * 24,
        "status": "NOT_AI",
        "advisory_ids": [cid],
        "site_scope": scope,
        "site_tier": tier,
        "causal_research": {
            "verdict": "NOT_AI",
            "introducer_sha": sha,
            "ai_marker": {"state": "ABSENT"},
            "reasoning": "Human-authored change verified in git history.",
        },
    }
    bad = audit_envelope.violations(row)
    expected_msg = "NOT_AI must not carry site_scope/site_tier"
    if scope is not None or tier is not None:
        assert expected_msg in bad
    else:
        assert expected_msg not in bad
        assert bad == []


# ===========================================================================
# GG-02 — Envelope reads causal_research alone (b92882773a6, b6a1ad6b6b6)
# ===========================================================================

@settings(max_examples=60, deadline=None)
@given(
    status=st.sampled_from(["NOT_AI", "AI_ROOT_CAUSE", "AI_CODE_FLAWED", "BLOCKED"]),
    legacy_key=st.sampled_from(["round6_research", "round11_research", "squash_audit", "partial_wave", "blocked535"]),
    bad_cr=st.one_of(st.none(), st.just({}), st.lists(st.integers(), max_size=2), st.text(max_size=10)),
    sha=st_sha40,
    cid=st_official_id,
)
def test_gg02_envelope_ignores_legacy_research_containers(status, legacy_key, bad_cr, sha, cid):
    """GG-02 (b92882773a6, b6a1ad6b6b6): Envelope reads causal_research alone and rejects empty/mismatched."""
    legacy_blob = {
        "verdict": status,
        "introducer_sha": sha,
        "ai_marker": {"state": "ABSENT"},
        "reasoning": "Legacy research prose that must not satisfy envelope.",
        "remaining_gap": "Legacy gap description.",
    }
    legacy_val = [legacy_blob] if legacy_key in {"squash_audit", "partial_wave", "blocked535"} else legacy_blob

    # Missing causal_research entirely: legacy fields cannot rescue envelope.
    row_missing = {"class_id": "alias-" + "2" * 24, "status": status, "advisory_ids": [cid], legacy_key: legacy_val}
    assert audit_envelope.payloads(row_missing) == []
    assert audit_envelope.violations(row_missing) != []

    # Empty or non-dict causal_research must be rejected explicitly.
    row_empty = {**row_missing, "causal_research": bad_cr}
    assert audit_envelope.payloads(row_empty) == []
    assert "causal_research must be a nonempty object" in audit_envelope.violations(row_empty)

    # Mismatched verdict in causal_research must always be rejected.
    other_status = "AI_ROOT_CAUSE" if status != "AI_ROOT_CAUSE" else "NOT_AI"
    row_mismatch = {
        **row_missing,
        "causal_research": {**legacy_blob, "verdict": other_status},
    }
    assert "causal_research verdict must match status" in audit_envelope.violations(row_mismatch)

    # Valid causal_research: adding/mutating legacy keys never alters payloads(row).
    valid_cr = {**legacy_blob, "verdict": status}
    row_valid_a = {"class_id": "alias-" + "2" * 24, "status": status, "advisory_ids": [cid], "causal_research": valid_cr}
    row_valid_b = {**row_valid_a, legacy_key: legacy_val}
    assert audit_envelope.payloads(row_valid_a) == [valid_cr]
    assert audit_envelope.payloads(row_valid_b) == [valid_cr]


# ===========================================================================
# GG-03 — EVIDENCE_GAP -> BLOCKED mapping, remaining_gap, no AI_CAUSAL_CONTRIBUTOR (da16d80342b)
# ===========================================================================

@settings(max_examples=50, deadline=None)
@given(
    verdict=st.sampled_from(["EVIDENCE_GAP", "BLOCKED"]),
    gap=st_nonempty_prose,
    prose_key=st.sampled_from(audit_envelope.PROSE_KEYS),
    prose=st_nonempty_prose,
    cid=st_official_id,
)
def test_gg03_evidence_gap_lands_as_blocked_and_rejects_orphaned_verdict(verdict, gap, prose_key, prose, cid):
    """GG-03 (da16d80342b): EVIDENCE_GAP maps to BLOCKED, remaining_gap suffices, AI_CAUSAL_CONTRIBUTOR rejected."""
    assert audit_envelope.status_of_verdict(verdict) == "BLOCKED"
    row = {
        "class_id": "alias-" + "3" * 24,
        "status": "BLOCKED",
        "advisory_ids": [cid],
        "causal_research": {
            "verdict": verdict,
            "remaining_gap": gap,
            "ai_marker": {"state": "UNKNOWN"},
            prose_key: prose,
        },
    }
    assert audit_envelope.violations(row) == []

    # AI_CAUSAL_CONTRIBUTOR has no ledger status and must always be rejected by check_record.
    orphan = _valid_not_ai_record(advisory_id=cid)
    orphan["verdict"] = "AI_CAUSAL_CONTRIBUTOR"
    assert any("unknown verdict" in p for p in gates.check_record(orphan))


# ===========================================================================
# GG-04 — Prose-key parity & sealed-lane vs accepted-landing prose rule (17e423c286b, bed999d79a5)
# ===========================================================================

@settings(max_examples=60, deadline=None)
@given(
    values=st.fixed_dictionaries({
        k: st.one_of(st.none(), st_ws, st_nonempty_prose)
        for k in audit_envelope.PROSE_KEYS
    }),
    sha=st_sha40,
    cid=st_official_id,
)
def test_gg04_prose_key_parity_and_sealed_vs_accepted_boundary(values, sha, cid):
    """GG-04 (17e423c286b, bed999d79a5): has_prose checks stripped PROSE_KEYS; strict allows empty prose on sealed lanes."""
    expected = any(isinstance(v, str) and bool(v.strip()) for v in values.values())
    assert audit_envelope.has_prose(values) is expected

    # Envelope enforces has_prose for non-FALSE_POSITIVE terminal rows.
    row = {
        "class_id": "alias-" + "4" * 24,
        "status": "NOT_AI",
        "advisory_ids": [cid],
        "causal_research": {
            "verdict": "NOT_AI",
            "introducer_sha": sha,
            "ai_marker": {"state": "ABSENT"},
            **values,
        },
    }
    prose_err = "/".join(audit_envelope.PROSE_KEYS) + " missing"
    if expected:
        assert prose_err not in audit_envelope.violations(row)
    else:
        assert prose_err in audit_envelope.violations(row)

    # Strict record gate (sealed auditor lanes) MUST pass even when all PROSE_KEYS are whitespace/None.
    rec = _valid_not_ai_record(advisory_id=cid, intro_sha=sha)
    for k in audit_envelope.PROSE_KEYS:
        rec[k] = "" if values[k] is None else (values[k] if not values[k].strip() else "")
    assert gates.check_record_strict(rec) == []


# ===========================================================================
# GG-05 — audit_envelope.main CLI flag order invariance (c7179b5478b)
# ===========================================================================

@settings(max_examples=30, deadline=None)
@given(
    cid=st.text(alphabet="abcdefghijklmnopqrstuvwxyz0123456789_-", min_size=4, max_size=24).filter(lambda s: not s.startswith("-")),
    flag_first=st.booleans(),
    sha=st_sha40,
    adv=st_official_id,
)
def test_gg05_audit_envelope_cli_flag_order(cid, flag_first, sha, adv):
    """GG-05 (c7179b5478b): --class-id argument must never be mistaken for the ledger path."""
    with tempfile.TemporaryDirectory() as tmp:
        ledger = Path(tmp) / "ledger.jsonl"
        good_row = {
            "class_id": cid,
            "status": "NOT_AI",
            "advisory_ids": [adv],
            "causal_research": {
                "verdict": "NOT_AI",
                "introducer_sha": sha,
                "ai_marker": {"state": "ABSENT"},
                "reasoning": "Verified human commit in local clone.",
            },
        }
        # Second row intentionally invalid to prove --class-id filters strictly to cid.
        bad_row = {"class_id": cid + "-other", "status": "NOT_AI", "advisory_ids": []}
        ledger.write_text(json.dumps(good_row) + "\n" + json.dumps(bad_row) + "\n", encoding="utf-8")

        argv = (
            ["audit_envelope.py", "--class-id", cid, str(ledger)]
            if flag_first
            else ["audit_envelope.py", str(ledger), "--class-id", cid]
        )
        old_argv = sys.argv
        try:
            sys.argv = argv
            assert audit_envelope.main() == 0
        finally:
            sys.argv = old_argv


# ===========================================================================
# GG-06 — Duplicate JSON keys & missing/non-string verdict (1998ec3a6d0)
# ===========================================================================

@settings(max_examples=60, deadline=None)
@given(
    key=st.text(alphabet="abcdefghijklmnopqrstuvwxyz_", min_size=1, max_size=16),
    depth=st.integers(min_value=0, max_value=4),
    v1=st.one_of(st.integers(-10, 10), st.text(max_size=10), st.booleans(), st.none()),
    v2=st.one_of(st.integers(-10, 10), st.text(max_size=10), st.booleans(), st.none()),
)
def test_gg06_duplicate_json_keys_rejected_at_any_depth(key, depth, v1, v2):
    """GG-06 (1998ec3a6d0): load_record and check_text reject duplicate JSON keys at any depth."""
    inner = f"{{{json.dumps(key)}: {json.dumps(v1)}, {json.dumps(key)}: {json.dumps(v2)}}}"
    text = inner
    for i in range(depth):
        text = f'{{"level_{i}": {text}}}'
    with pytest.raises(ValueError, match="duplicate JSON key"):
        gates.load_record(text)
    assert any("duplicate JSON key" in p for p in gates.check_text(text))


@settings(max_examples=50, deadline=None)
@given(
    bad_root=st.one_of(st.lists(st.integers(), max_size=3), st.integers(), st.text(max_size=12), st.booleans(), st.none()),
    bad_verdict=st.one_of(
        st.none(),
        st.integers(),
        st.booleans(),
        st.lists(st.text(max_size=5), max_size=2),
        st.dictionaries(st.text(max_size=4), st.integers(), max_size=2),
        st.text(max_size=20).filter(lambda s: s not in (gates.CLOSED | gates.OPEN)),
    ),
)
def test_gg06_non_object_root_and_invalid_verdict_safe(bad_root, bad_verdict):
    """GG-06 (1998ec3a6d0): Non-object roots fail load_record; invalid/non-string verdicts fail cleanly."""
    with pytest.raises(ValueError, match="JSON object"):
        gates.load_record(json.dumps(bad_root))

    rec = {"class_id": "alias-" + "6" * 24, "verdict": bad_verdict}
    assert gates.check_record(rec) != []
    # Must never crash on non-string verdicts.
    strict_res = gates.check_record_strict(rec)
    sig_res = gates.review_signals(rec)
    assert isinstance(strict_res, list)
    assert isinstance(sig_res, list)
    if bad_verdict is not None and not isinstance(bad_verdict, str):
        assert any("verdict must be a string" in p for p in strict_res)
        assert sig_res == []


# ===========================================================================
# GG-07 — ATOMIC self-landing & SQUASH_DECOMPOSED proofs (f85270adae8, 1998ec3a6d0)
# ===========================================================================

@settings(max_examples=60, deadline=None)
@given(
    sha=st_sha40,
    mask=st.integers(min_value=0, max_value=2**30 - 1),
    members=st.lists(st_sha40, min_size=1, max_size=4),
    landing=st_sha40,
    short_note=st.text(alphabet="abcdefghij ", min_size=0, max_size=19),
    long_note=st_nonempty_prose,
)
def test_gg07_atomic_self_landing_and_squash_decomposed(sha, mask, members, landing, short_note, long_note):
    """GG-07 (f85270adae8, 1998ec3a6d0): ATOMIC cannot equal landing_commit; SQUASH_DECOMPOSED enforces member/carrier proofs."""
    # Case-insensitive self-landing check under ATOMIC.
    rec_atomic = _valid_not_ai_record(intro_sha=sha)
    rec_atomic["landing_commit"] = _perturb_case(sha, mask)
    assert any("own landing commit" in p for p in gates.check_record_strict(rec_atomic))

    # sha_list handles JSON-stringified lists identically to raw lists and never crashes on bad JSON.
    assert gates.sha_list(json.dumps(members)) == members
    assert gates.sha_list("{not-valid-json") == []

    # SQUASH_DECOMPOSED with valid members + distinct landing_commit passes.
    assume(landing not in members)
    rec_sq = _valid_not_ai_record(intro_sha=members[0])
    rec_sq["bic_granularity"] = "SQUASH_DECOMPOSED"
    rec_sq["decomposed_shas"] = json.dumps(members)
    rec_sq["landing_commit"] = landing
    assert gates.check_record_strict(rec_sq) == []

    # Missing both landing_commit and >=20 char landing_note fails.
    rec_no_carrier = {**rec_sq, "landing_commit": None, "landing_note": short_note}
    assert any("landing_commit" in p for p in gates.check_record_strict(rec_no_carrier))

    # landing_commit listed inside decomposed_shas without >=20 char note fails; with >=20 char note passes.
    rec_self_member = {**rec_sq, "landing_commit": members[0], "landing_note": short_note}
    assert any("own member" in p for p in gates.check_record_strict(rec_self_member))
    rec_self_member_explained = {**rec_self_member, "landing_note": long_note}
    assert gates.check_record_strict(rec_self_member_explained) == []


# ===========================================================================
# GG-08 — FALSE_POSITIVE causal smuggling, PRESENT markers, conflicting aliases, legacy ground (1998ec3a6d0)
# ===========================================================================

@settings(max_examples=60, deadline=None)
@given(
    null_key=st.sampled_from(["introducer_sha", "bic_granularity", "fix_sha", "fix_granularity"]),
    smuggle_key=st.sampled_from([
        "introducer_parent", "landing_commit", "decomposed_shas",
        "direct_fix_sha", "atomic_repair_sha", "fix_shas", "minimum_fix_set",
    ]),
    marker_key=st.sampled_from(["ai_marker", "fix_ai_marker"]),
    sha=st_sha40,
    adv=st_official_id,
    mask=st.integers(min_value=0, max_value=2**20 - 1),
    d1=st.sampled_from(sorted(gates.DISPOSITIONS)),
    d2=st.sampled_from(sorted(gates.DISPOSITIONS)),
)
def test_gg08_false_positive_forbids_causal_smuggling_and_conflicts(
    null_key, smuggle_key, marker_key, sha, adv, mask, d1, d2
):
    """GG-08 (1998ec3a6d0): FALSE_POSITIVE rejects causal claims, PRESENT markers, conflicting aliases, and EVIDENCE_INSUFFICIENT."""
    base = _valid_fp_record(advisory_id=adv)
    assert gates.check_record_strict(base) == []

    # Setting required-null causal keys to non-None or omitting them must fail.
    bad_non_null = {**base, null_key: sha if "sha" in null_key else "ATOMIC"}
    assert gates.check_record_strict(bad_non_null) != []
    bad_missing = {k: v for k, v in base.items() if k != null_key}
    assert gates.check_record_strict(bad_missing) != []

    # Smuggling any secondary causal field, confirmed unpatched, ai_on_bic, or PRESENT marker must fail.
    smuggled_val = [sha] if "shas" in smuggle_key or "set" in smuggle_key else sha
    assert gates.check_record_strict({**base, smuggle_key: smuggled_val}) != []
    assert gates.check_record_strict({**base, "unpatched": {"confirmed": True}}) != []
    assert gates.check_record_strict({**base, "ai_on_bic": False}) != []
    assert gates.check_record_strict({**base, marker_key: {"state": _perturb_case("PRESENT", mask)}}) != []

    # EVIDENCE_INSUFFICIENT passes base check_record with evidence, but fails strict.
    legacy_fp = {**base, "false_positive_ground": "EVIDENCE_INSUFFICIENT"}
    assert gates.check_record(legacy_fp) == []
    assert any("EVIDENCE_INSUFFICIENT" in p for p in gates.check_record_strict(legacy_fp))

    # Conflicting alias states across case variations must fail.
    if d1 != d2:
        conflict = {
            **base,
            "advisory_disposition": d1,
            "advisory_aliases": [
                {"id": adv, "state": d1},
                {"id": _perturb_case(adv, mask), "state": d2},
            ],
        }
        assert any("conflicting states" in p for p in gates.check_record_strict(conflict))


# ===========================================================================
# GG-09 — Residual triage adjudication (f85270adae8, 1998ec3a6d0)
# ===========================================================================

@settings(max_examples=50, deadline=None)
@given(
    phrase=st.sampled_from(["still ships the vulnerable parser", "incomplete fix on branch", "remains unpatched in v1"]),
    key=st.sampled_from(["reasoning", "evidence", "bug_semantics", "flaw_origin"]),
    basis=st.text(alphabet="abcdefghijklmnopqrstuvwxyz ", min_size=0, max_size=45),
    decision=st.sampled_from(["NOT-RESIDUAL", "not-residual", "RESIDUAL", "OPEN", ""]),
)
def test_gg09_residual_triage_controls_strict_and_signals(phrase, key, basis, decision):
    """GG-09 (f85270adae8, 1998ec3a6d0): Valid NOT-RESIDUAL triage (>=20 char basis) suppresses residual errors & signals."""
    rec = _valid_not_ai_record()
    # Pad beyond 70 chars so preceding JSON keys (e.g. {"state": "ABSENT"}) do not trigger denied_around.
    rec[key] = (
        "Release history verification across every maintained tag branch confirmed that "
        f"release v2.9 {phrase} before the upstream patch landed."
    )
    rec["residual_triage"] = {"decision": decision, "basis": basis}
    expected_denied = decision.upper() == "NOT-RESIDUAL" and len(basis.strip()) >= gates.NOTE_MIN
    assert gates.residual_denied(rec) is expected_denied

    strict_errs = gates.check_record_strict(rec)
    sigs = gates.review_signals(rec)
    has_strict_res = any("residual or incomplete surface" in p for p in strict_errs)
    has_sig_res = any("residual or incomplete surface" in p for p in sigs)
    assert has_strict_res is (not expected_denied)
    assert has_sig_res is (not expected_denied)


# ===========================================================================
# GG-10 — NOT_AI named human identity & examined marker (f85270adae8, 1998ec3a6d0, 4307903fbef)
# ===========================================================================

@settings(max_examples=60, deadline=None)
@given(
    identity=st.sampled_from(sorted(gates.IDENTITY_CLASSES)),
    use_hyphen=st.booleans(),
    mask=st.integers(min_value=0, max_value=2**20 - 1),
    marker_state=st.sampled_from(["ABSENT", "ANNOTATION_ONLY", "UNKNOWN", "PRESENT", "INVALID"]),
    ai_on_bic=st.booleans(),
)
def test_gg10_not_ai_requires_named_identity_and_examined_marker(identity, use_hyphen, mask, marker_state, ai_on_bic):
    """GG-10 (f85270adae8, 1998ec3a6d0, 4307903fbef): NOT_AI requires named identity, ai_on_bic!=True, and examined marker."""
    rec = _valid_not_ai_record()
    raw_id = identity.replace("_", "-") if use_hyphen else identity
    rec["identity_class"] = _perturb_case(raw_id, mask)
    rec["ai_marker"] = {"state": _perturb_case(marker_state, mask)}
    rec["ai_on_bic"] = ai_on_bic

    errs = gates.check_record_strict(rec)
    if identity not in gates.NAMED_IDENTITIES:
        assert any("recovered named identity" in p for p in errs)
    else:
        assert not any("recovered named identity" in p for p in errs)
    if ai_on_bic:
        assert any("contradicts ai_on_bic true" in p for p in errs)
    if marker_state not in {"ABSENT", "ANNOTATION_ONLY"}:
        assert any("examined causal marker" in p for p in errs)
    else:
        assert not any("examined causal marker" in p for p in errs)


# ===========================================================================
# GG-11 — contract_version numeric ordering & conditional impact (49739e93a75)
# ===========================================================================

@settings(max_examples=60, deadline=None)
@given(
    y=st.integers(min_value=2024, max_value=2027),
    m=st.integers(min_value=1, max_value=12),
    d=st.integers(min_value=1, max_value=28),
    r1=st.integers(min_value=1, max_value=20),
    r2=st.integers(min_value=1, max_value=20),
    missing_subset=st.sets(st.sampled_from(gates.IMPACT_FIELDS)),
)
def test_gg11_contract_version_tuple_order_and_impact_requirement(y, m, d, r1, r2, missing_subset):
    """GG-11 (49739e93a75): contract_version compares numerically (.10 > .2) and gates impact.* from 2026-10-14.1."""
    v1 = f"{y:04d}-{m:02d}-{d:02d}.{r1}"
    v2 = f"{y:04d}-{m:02d}-{d:02d}.{r2}"
    t1 = gates.contract_version({"protocol_version": v1})
    t2 = gates.contract_version({"protocol_version": v2})
    assert t1 == (y, m, d, r1)
    assert (t1 < t2) == (r1 < r2)
    assert gates.contract_version({"protocol_version": "legacy-v1"}) == (0,)

    rec = _valid_not_ai_record(protocol=v1)
    for k in missing_subset:
        rec["impact"][k] = "   "
    errs = gates.check_record_strict(rec)
    impact_errs = [p for p in errs if "impact." in p]
    if t1 >= gates.IMPACT_CONTRACT and missing_subset:
        assert len(impact_errs) == 1
        for k in missing_subset:
            assert f"impact.{k}" in impact_errs[0]
        for k in set(gates.IMPACT_FIELDS) - missing_subset:
            assert f"impact.{k}" not in impact_errs[0]
    else:
        assert impact_errs == []


# ===========================================================================
# GG-12 — Open verdicts reject null/missing ai_marker (694d607d4a1)
# ===========================================================================

@settings(max_examples=40, deadline=None)
@given(
    verdict=st.sampled_from(sorted(gates.OPEN)),
    gap=st_nonempty_prose,
    include_key=st.booleans(),
)
def test_gg12_open_verdict_requires_non_null_ai_marker(verdict, gap, include_key):
    """GG-12 (694d607d4a1): Open verdicts (EVIDENCE_GAP/BLOCKED) with null/missing ai_marker fail check_record."""
    rec = {"class_id": "alias-" + "c" * 24, "verdict": verdict, "remaining_gap": gap}
    if include_key:
        rec["ai_marker"] = None
    assert any("requires an ai_marker" in p for p in gates.check_record(rec))

    rec_ok = {**rec, "ai_marker": {"state": "UNKNOWN"}}
    assert gates.check_record(rec_ok) == []


# ===========================================================================
# GG-13 — check_marker_evidence standalone enforcement (09a5bb7b5f5)
# ===========================================================================

@settings(max_examples=60, deadline=None)
@given(
    verdict=st.sampled_from(sorted(gates.AI_VERDICTS)),
    intro=st_sha40,
    fix=st_sha40,
    other_sha=st_sha40,
    bad_state=st.sampled_from(["ABSENT", "UNKNOWN", "ANNOTATION_ONLY"]),
    quote=st_nonempty_prose,
)
def test_gg13_check_marker_evidence_without_repo(verdict, intro, fix, other_sha, bad_state, quote):
    """GG-13 (09a5bb7b5f5): check_marker_evidence validates ai_on_bic, PRESENT state, SHA binding, and source offline."""
    assume(len({intro, fix, other_sha}) == 3)
    base = {
        "class_id": "alias-" + "d" * 24,
        "protocol_version": gates.CURRENT_PROTOCOL,
        "verdict": verdict,
        "introducer_sha": intro,
        "fix_sha": fix,
        "ai_on_bic": True,
        "ai_marker": {"state": "PRESENT", "sha": intro, "quote": quote, "source": "commit"},
        "fix_ai_marker": {"state": "ABSENT"},
    }
    assert gates.check_marker_evidence(base) == []

    # Current AI verdict with ai_on_bic != True fails.
    assert any("ai_on_bic must be true" in p for p in gates.check_marker_evidence({**base, "ai_on_bic": False}))
    # ai_on_bic=True with non-PRESENT state or non-dict ai_marker fails.
    assert any("PRESENT ai_marker" in p for p in gates.check_marker_evidence({**base, "ai_marker": {"state": bad_state}}))
    assert any("requires an ai_marker" in p for p in gates.check_marker_evidence({**base, "ai_marker": None}))
    # Wrong SHA binding fails for both ai_marker and fix_ai_marker.
    assert any("ai_marker.sha" in p for p in gates.check_marker_evidence({**base, "ai_marker": {**base["ai_marker"], "sha": other_sha}}))
    assert any("fix_ai_marker.sha" in p for p in gates.check_marker_evidence({
        **base,
        "fix_ai_marker": {"state": "PRESENT", "sha": other_sha, "quote": quote, "source": "commit"},
    }))
    # first_party requires https?:// url + ai_admissibility.
    fp_missing_url = {**base, "ai_marker": {"state": "PRESENT", "sha": intro, "quote": quote, "source": "first_party", "url": "ftp://x"}}
    assert any("first_party marker" in p for p in gates.check_marker_evidence(fp_missing_url))
    fp_ok = {
        **base,
        "ai_admissibility": "Primary maintainer disclosure on GitHub PR.",
        "ai_marker": {"state": "PRESENT", "sha": intro, "quote": quote, "source": "first_party", "url": "https://github.com/o/r/pull/1"},
    }
    assert gates.check_marker_evidence(fp_ok) == []


# ===========================================================================
# GG-14 — Advisory withdrawal review: order invariance, refutation rule & mandatory check (cd007ff3f48 + uncommitted)
# ===========================================================================

@settings(max_examples=50, deadline=None)
@given(
    id_a=st_cve_id(),
    id_b=st_ghsa_id(),
    dead_disp=st.sampled_from(sorted(gates.DEAD_DISPOSITIONS)),
    assessment=st.sampled_from(["claim_refuted", "identifier_only", "undetermined"]),
    swap_order=st.booleans(),
    receipt_sha=st_sha64,
)
def test_gg14_withdrawal_review_order_invariance_and_mandatory_enforcement(
    id_a, id_b, dead_disp, assessment, swap_order, receipt_sha
):
    """GG-14 (cd007ff3f48 + uncommitted): Withdrawal review is alias-order invariant, enforced on dead aliases, and requires claim_refuted for FP."""
    ids = [id_a.upper(), id_b.upper()]
    if swap_order:
        ids = list(reversed(ids))
    states = {id_a.upper(): dead_disp, id_b.upper(): "ACTIVE"}
    review_entry = {
        "issuer": "GitHub",
        "date": "2026-01-15",
        "reason": "Duplicate identifier retired in favor of canonical advisory.",
        "replaced_by": [id_b.upper()],
        "assessment": assessment,
        "case_effect": "Shared claim remains active under surviving identifier.",
        "sources": [{"url": "https://api.github.com/advisories/GHSA-1", "sha256": receipt_sha}],
    }

    # (1) FALSE_POSITIVE with ADVISORY_REJECTED_ALIAS: valid iff assessment == "claim_refuted", independent of alias order.
    fp = _valid_fp_record(
        advisory_id=ids[0],
        ground="ADVISORY_REJECTED_ALIAS",
        disposition=states[ids[0]],
    )
    fp["advisory_ids"] = ids
    fp["advisory_aliases"] = [{"id": i, "state": states[i]} for i in ids]
    fp["withdrawal_review"] = {id_a.upper(): review_entry}
    errs_fp = gates.check_record_strict(fp)
    if assessment == "claim_refuted":
        assert errs_fp == []
    else:
        assert any("cannot refute the shared case" in p for p in errs_fp)

    # (2) Non-FALSE_POSITIVE (NOT_AI) with an identifier_only retired alias MUST NOT be forced into FALSE_POSITIVE.
    not_ai = _valid_not_ai_record(advisory_id=ids[0])
    not_ai["advisory_ids"] = ids
    not_ai["advisory_disposition"] = states[ids[0]]
    not_ai["advisory_aliases"] = [{"id": i, "state": states[i]} for i in ids]
    not_ai["withdrawal_review"] = {id_a.upper(): {**review_entry, "assessment": "identifier_only"}}
    assert gates.check_record_strict(not_ai) == []

    # (3) Omitting withdrawal_review on CURRENT_PROTOCOL with a dead alias MUST fail strict.
    not_ai_missing = {k: v for k, v in not_ai.items() if k != "withdrawal_review"}
    assert any("withdrawal_review" in p for p in gates.check_record_strict(not_ai_missing))

    # (4) Self-referential replaced_by, non-https source, or non-64-hex sha256 always fail check_withdrawal_review.
    bad_self = {**not_ai, "withdrawal_review": {id_a.upper(): {**review_entry, "replaced_by": [id_a.upper()]}}}
    assert gates.check_withdrawal_review(bad_self) != []
    bad_url = {**not_ai, "withdrawal_review": {id_a.upper(): {**review_entry, "sources": [{"url": "http://example.com", "sha256": receipt_sha}]}}}
    assert gates.check_withdrawal_review(bad_url) != []
    bad_hash = {**not_ai, "withdrawal_review": {id_a.upper(): {**review_entry, "sources": [{"url": "https://example.com", "sha256": "deadbeef"}]}}}
    assert gates.check_withdrawal_review(bad_hash) != []


# ===========================================================================
# GG-15 — Empty fix_shas: [] accepted (270d2776009)
# ===========================================================================

@settings(max_examples=50, deadline=None)
@given(
    shas=st.lists(st_sha40, min_size=0, max_size=5),
    bad_item=st.one_of(st.text(alphabet="xyz", min_size=1, max_size=10), st.integers()),
)
def test_gg15_empty_and_valid_fix_shas_accepted_invalid_rejected(shas, bad_item):
    """GG-15 (270d2776009): fix_shas accepts [] and any list of 40-hex SHAs; rejects invalid elements/types."""
    rec = _valid_not_ai_record()
    rec["fix_shas"] = shas
    assert gates.check_record_strict(rec) == []

    rec_bad = {**rec, "fix_shas": [*shas, bad_item]}
    assert any("fix_shas" in p for p in gates.check_record_strict(rec_bad))


# ===========================================================================
# GG-16 — Attribution-first decoupling of unresolved repair/release history (565eb10cb95)
# ===========================================================================

@settings(max_examples=40, deadline=None)
@given(
    fix_note=st_nonempty_prose,
    extra_dims=st.sets(st.sampled_from(("fix", "versions"))),
    fix_unfinished=st.booleans(),
)
def test_gg16_attribution_first_record_and_reduction_gates(fix_note, extra_dims, fix_unfinished):
    """GG-16 (565eb10cb95): Qualified UNRESOLVED repair passes check_record; attribution_first decouples fix/versions."""
    rec = _valid_not_ai_record()
    rec["fix_sha"] = None
    rec["fix_granularity"] = "UNRESOLVED"
    rec["fix_note"] = fix_note
    rec["fix_ai_marker"] = {"state": "UNKNOWN"}
    assert gates.check_record(rec) == []

    # Violating any single condition of qualified unresolved repair must fail check_record.
    assert gates.check_record({**rec, "fix_note": "   "}) != []
    assert gates.check_record({**rec, "fix_ai_marker": {"state": "ABSENT"}}) != []
    assert gates.check_record({**rec, "fix_granularity": "ATOMIC"}) != []
    assert gates.check_record({**rec, "fix_shas": ["3" * 40]}) != []

    # check_research_work with attribution_first=True accepts CAUSAL_DIMENSIONS | extra_dims.
    def _ok_receipt(val, where):
        return None

    research = {}
    for dim in set(reduction.CAUSAL_DIMENSIONS) | extra_dims:
        is_unfin = fix_unfinished and dim in {"fix", "versions"}
        research[dim] = {
            "evidence_grade": "UNRESOLVED" if is_unfin else "BOUND",
            "work_state": "UNFINISHED" if is_unfin else "COMPLETE",
            "finding": f"Verified primary evidence for {dim} dimension in local checkout.",
            "evidence": [{"path": "receipt.json", "sha256": "a" * 64}],
            "missing_fact": "Upstream release tag pending verification." if is_unfin else None,
            "routes": (
                [{
                    "id": "r1",
                    "question": "Check release tag",
                    "source": "git tags",
                    "evidence_type": "tag_lookup",
                    "status": "PENDING",
                }]
                if is_unfin
                else []
            ),
            "next_permitted_route": "r1" if is_unfin else None,
        }
    probs, _counts, worklist, _bounds = reduction.check_research_work(
        research, "case-1", _ok_receipt, attribution_first=True
    )
    assert probs == []
    # Unfinished non-causal dims are NOT causal blockers.
    assert not any(item["dimension"] in reduction.CAUSAL_DIMENSIONS for item in worklist)

    # Dropping any causal dimension must fail even with attribution_first=True.
    dropped = {k: v for k, v in research.items() if k != "ai"}
    probs_drop, _, _, _ = reduction.check_research_work(dropped, "case-1", _ok_receipt, attribution_first=True)
    assert probs_drop != []


# ===========================================================================
# GG-17 — Prose cue false positives: sentence boundaries, search literals, residual FPs (uncommitted)
# ===========================================================================

@settings(max_examples=60, deadline=None)
@given(
    verb=st.sampled_from(["written by", "authored by", "generated by", "assisted by", "co-authored-by"]),
    punct=st.sampled_from([".", "!", "?", ";"]),
    tool=st.sampled_from(["claude", "copilot", "cursor", "codex", "gemini", "devin", "aider", "windsurf"]),
    denial=st.sampled_from(["neither", "nor", "no", "not", "without", "never"]),
    syntax_noun=st.sampled_from(["quote", "tag", "bracket", "brace", "paren", "string", "comment", "html", "xml", "json"]),
    closure_verb=st.sampled_from(["closes", "closed", "resolved", "eliminated", "remediated", "mitigated", "fixed"]),
    short_sha=st.text(alphabet=HEX_LOWER, min_size=7, max_size=40),
    w1=st_safe_word,
    w2=st_safe_word,
)
def test_gg17_disclosure_and_residual_false_positive_guards(
    verb, punct, tool, denial, syntax_noun, closure_verb, short_sha, w1, w2
):
    """GG-17 (uncommitted): Sentence boundaries, search literals, neither/nor denials, and syntax/parent/closure residual FPs."""
    # Sentence boundary separates verb from tool name -> never matches.
    cross_sentence = f"The module was {verb} {w1}{punct} Later {w2} discussed {tool} docs."
    assert gates.claimed_disclosure(cross_sentence) == ""

    # Pipe-separated search literal never matches.
    search_lit = f"Ran grep for {verb} {tool}|other|pattern in commit history."
    assert gates.claimed_disclosure(search_lit) == ""

    # Neither/nor denial suppresses disclosure match.
    denied_text = f"The patch had {denial} any change {verb} {tool} in the tree."
    assert gates.claimed_disclosure(denied_text) == ""

    # Residual FPs: syntax noun, parent-state prose, closure prose all suppressed.
    for sample in (
        f"Parser failed on an unclosed {syntax_noun} in user input.",
        f"The parent {short_sha} still vulnerable before the patch landed.",
        f"The commit {closure_verb} residual buffer state cleanly.",
    ):
        matches = list(gates.RESIDUAL.finditer(sample))
        assert matches, f"expected RESIDUAL regex to match {sample!r}"
        assert all(gates._is_residual_fp(sample, m.start(), m.end(), m.group(0)) for m in matches)


# ===========================================================================
# GG-18 — Extended non-Git VCS, Pre-AI boundary, Registry Compromise & typed strict fields (uncommitted)
# ===========================================================================

@settings(max_examples=60, deadline=None)
@given(
    vcs=st.sampled_from(["svn", "cvs", "mercurial", "hg", "pijul", "bazaar", "bzr", "darcs", "fossil", "perforce", "p4", "bitkeeper", "monotone"]),
    rev_num=st.integers(min_value=1, max_value=99999),
    day=st.dates(min_value=date(2010, 1, 1), max_value=date(2026, 12, 31)),
    etype=st.sampled_from(sorted(gates.PRE_AI_EVIDENCE_TYPES)),
    basis=st_nonempty_prose,
    mc=st.integers(min_value=0, max_value=6),
    am=st.integers(min_value=0, max_value=6),
    egc=st.sampled_from(sorted(gates.EVIDENCE_GAP_CATEGORIES)),
)
def test_gg18_vcs_pre_ai_boundary_and_typed_strict_fields(vcs, rev_num, day, etype, basis, mc, am, egc):
    """GG-18 (uncommitted): Extended VCS, pre-AI boundary parity, registry compromise, and strict typed fields."""
    # Extended non-Git VCS accepted in both audit_envelope and check_record.
    vcs_rec = _valid_not_ai_record()
    vcs_rec["introducer_sha"] = None
    vcs_rec["introducer_parent"] = None
    vcs_rec["introducer_parent_absent"] = True
    vcs_rec["bic_granularity"] = "NON_GIT_BOUNDARY"
    vcs_rec["flaw_origin"] = f"Imported from {vcs} revision r{rev_num} before Git migration."
    assert audit_envelope.external_vcs_bic(vcs_rec) is True
    assert gates.check_record(vcs_rec) == []

    # Pre-AI boundary date cutoff parity between audit_record_gates and audit_envelope.
    iso = day.isoformat()
    boundary = {"earliest_observed_date": iso, "evidence_type": etype, "basis": basis}
    pre_rec = {**_valid_not_ai_record(), "introducer_sha": None, "pre_ai_era_boundary": boundary}
    ok, errs = gates.check_pre_ai_era_boundary(pre_rec)
    env_ok = audit_envelope.pre_ai_era_not_ai(pre_rec)
    expected_ok = iso < gates.PRE_AI_ERA_CUTOFF
    assert ok is expected_ok
    assert env_ok is expected_ok
    assert bool(errs) is (not expected_ok)

    # CARRIER_BUNDLE requires 40-hex atomic_repair_sha; NO_FIX_OBJECT forbids fix SHAs.
    cb = _valid_not_ai_record()
    cb["fix_granularity"] = "CARRIER_BUNDLE"
    assert any("CARRIER_BUNDLE requires" in p for p in gates.check_record_strict(cb))
    cb["atomic_repair_sha"] = "9" * 40
    assert gates.check_record_strict(cb) == []

    nfo = _valid_not_ai_record()
    nfo["fix_granularity"] = "NO_FIX_OBJECT"
    assert any("NO_FIX_OBJECT cannot claim" in p for p in gates.check_record_strict(nfo))

    # universal_ai_squash requires AI verdict, mc >= 2, and am == mc.
    uas_rec = _valid_not_ai_record()
    uas_rec["verdict"] = "AI_ROOT_CAUSE"
    uas_rec["ai_on_bic"] = True
    uas_rec["ai_marker"] = {"state": "PRESENT", "sha": uas_rec["introducer_sha"], "quote": "Co-authored-by: Claude"}
    uas_rec["universal_ai_squash"] = {"member_count": mc, "ai_marked_members": am}
    uas_errs = [p for p in gates.check_record_strict(uas_rec) if "universal_ai_squash" in p]
    if mc >= 2 and am == mc:
        assert uas_errs == []
    else:
        assert uas_errs != []

    # evidence_gap_category invalid on closed verdicts.
    closed_egc = {**_valid_not_ai_record(), "evidence_gap_category": egc}
    assert any("evidence_gap_category is valid only on open" in p for p in gates.check_record_strict(closed_egc))


# ===========================================================================
# GG-19 — Git-backed forensic verification in check_git_evidence (1998ec3a6d0 + uncommitted)
# ===========================================================================

@settings(max_examples=12, deadline=None)
@given(
    cfg_subset=st.lists(
        st.sampled_from(["CLAUDE.md", ".cursorrules", "AGENTS.md", ".github/copilot-instructions.md"]),
        min_size=1,
        max_size=3,
        unique=True,
    ),
    note_ref=st.sampled_from(["refs/notes/ai-attribution", "refs/notes/commits"]),
    tool_and_date=st.sampled_from([
        ("claude_code", "Co-Authored-By: Claude <noreply@anthropic.com>", "2023-01-15T12:00:00Z"),
        ("cursor", "Co-authored-by: Cursor <cursoragent@cursor.com>", "2022-09-01T12:00:00Z"),
        ("devin", "Co-authored-by: Devin AI <devin@devin.ai>", "2023-06-01T12:00:00Z"),
    ]),
)
def test_gg19_git_forensic_checks(cfg_subset, note_ref, tool_and_date):
    """GG-19 (1998ec3a6d0 + uncommitted): Merge ATOMIC, fix==intro, config-only AI, refs/notes quotes, anachronistic markers, bot authors."""
    _tool, trailer, old_date = tool_and_date
    with tempfile.TemporaryDirectory() as tmp:
        repo = Path(tmp) / "repo"
        _init_repo(repo)

        # Base commit
        (repo / "app.py").write_text("x = 1\n", encoding="utf-8")
        _git(repo, "add", "app.py")
        _git(repo, "commit", "-m", "initial")
        base_sha = _git(repo, "rev-parse", "HEAD")

        # Feature branch + merge commit (2 parents)
        _git(repo, "checkout", "-b", "feat")
        (repo / "feat.py").write_text("y = 2\n", encoding="utf-8")
        _git(repo, "add", "feat.py")
        _git(repo, "commit", "-m", "feature")
        _git(repo, "checkout", "main")
        (repo / "main.py").write_text("z = 3\n", encoding="utf-8")
        _git(repo, "add", "main.py")
        _git(repo, "commit", "-m", "main change")
        _git(repo, "merge", "--no-ff", "feat", "-m", "merge feat")
        merge_sha = _git(repo, "rev-parse", "HEAD")

        # (a) Multi-parent merge with ATOMIC fails.
        rec_merge = _valid_not_ai_record(intro_sha=merge_sha, fix_sha=base_sha)
        assert any("multi-parent merge" in p for p in gates.check_git_evidence(rec_merge, repo))

        # (b) fix_sha == introducer_sha fails.
        rec_same = _valid_not_ai_record(intro_sha=base_sha, fix_sha=base_sha)
        assert any("introducer_sha equals fix_sha" in p for p in gates.check_git_evidence(rec_same, repo))

        # (c) Commit touching ONLY non-attributable AI config files fails AI verdict.
        for rel in cfg_subset:
            p = repo / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text("instructions\n", encoding="utf-8")
        _git(repo, "add", ".")
        _git(repo, "commit", "-m", "Update AI instructions\n\nCo-Authored-By: Claude <noreply@anthropic.com>")
        cfg_sha = _git(repo, "rev-parse", "HEAD")
        rec_cfg = {
            **_valid_not_ai_record(intro_sha=cfg_sha, fix_sha=base_sha),
            "verdict": "AI_ROOT_CAUSE",
            "ai_on_bic": True,
            "ai_marker": {"state": "PRESENT", "sha": cfg_sha, "quote": "Co-Authored-By: Claude", "source": "commit"},
        }
        assert any("non-attributable repo AI config" in p for p in gates.check_git_evidence(rec_cfg, repo))

        # (d) Commit with quote ONLY in git refs/notes passes marker quote check.
        (repo / "app.py").write_text("x = 2\n", encoding="utf-8")
        _git(repo, "add", "app.py")
        _git(repo, "commit", "-m", "Normal commit message")
        noted_sha = _git(repo, "rev-parse", "HEAD")
        note_quote = "Qwen-Code-Attribution: agent-session-42"
        _git(repo, "notes", f"--ref={note_ref}", "add", "-m", note_quote, noted_sha)
        rec_note = {
            **_valid_not_ai_record(intro_sha=noted_sha, fix_sha=base_sha),
            "verdict": "AI_ROOT_CAUSE",
            "ai_on_bic": True,
            "ai_marker": {"state": "PRESENT", "sha": noted_sha, "quote": note_quote, "source": "commit"},
        }
        assert not any("quote is absent" in p for p in gates.check_git_evidence(rec_note, repo))

        # (e) Anachronistic marker dated before tool's earliest plausible date fails.
        (repo / "app.py").write_text("x = 3\n", encoding="utf-8")
        _git(repo, "add", "app.py")
        _git(
            repo, "commit", "-m", f"Old commit\n\n{trailer}",
            env_extra={"GIT_AUTHOR_DATE": old_date, "GIT_COMMITTER_DATE": old_date},
        )
        old_sha = _git(repo, "rev-parse", "HEAD")
        rec_old = {
            **_valid_not_ai_record(intro_sha=old_sha, fix_sha=base_sha),
            "verdict": "AI_ROOT_CAUSE",
            "ai_on_bic": True,
            "ai_marker": {"state": "PRESENT", "sha": old_sha, "quote": trailer, "source": "commit"},
        }
        assert any("anachronistic" in p for p in gates.check_git_evidence(rec_old, repo))

        # (f) NOT_AI claiming HUMAN on AI_CODER_BOT author fails.
        (repo / "app.py").write_text("x = 4\n", encoding="utf-8")
        _git(repo, "add", "app.py")
        _git(
            repo, "commit", "-m", "Bot commit",
            env_extra={
                "GIT_AUTHOR_NAME": "devin-ai-integration[bot]",
                "GIT_AUTHOR_EMAIL": "158243242+devin-ai-integration[bot]@users.noreply.github.com",
            },
        )
        bot_sha = _git(repo, "rev-parse", "HEAD")
        rec_bot = _valid_not_ai_record(intro_sha=bot_sha, fix_sha=base_sha)
        assert any("contradicts AI coding agent author" in p for p in gates.check_git_evidence(rec_bot, repo))


# ===========================================================================
# GG-20 — Verbatim finding-to-observation copy-paste detection (uncommitted)
# ===========================================================================

@settings(max_examples=50, deadline=None)
@given(
    finding=st.text(alphabet="abcdefghijklmnopqrstuvwxyz0123456789 .,-", min_size=5, max_size=90).filter(lambda s: bool(s.strip())),
    same_obs=st.booleans(),
    status=st.sampled_from(["ANSWERED", "UNAVAILABLE", "EXHAUSTED", "PROHIBITED", "FAILED"]),
)
def test_gg20_verbatim_observation_duplicate_detection(finding, same_obs, status):
    """GG-20 (uncommitted): Non-PENDING route observation duplicating >=40-char finding verbatim is rejected."""
    obs = finding if same_obs else finding + " (checked via git log receipt)"
    research = {}
    for dim in reduction.CAUSAL_DIMENSIONS:
        research[dim] = {
            "evidence_grade": "BOUND",
            "work_state": "COMPLETE",
            "finding": finding if dim == "bic" else f"Finding for {dim} verified from local clone.",
            "evidence": [{"path": "r.json", "sha256": "a" * 64}],
            "missing_fact": None,
            "routes": (
                [{
                    "id": "r1",
                    "question": "Check bic",
                    "source": "git log",
                    "evidence_type": "commit_read",
                    "status": status if status != "FAILED" else "ANSWERED",
                    "observation": obs,
                    "evidence": [{"path": "r.json", "sha256": "a" * 64}],
                }]
                if dim == "bic"
                else []
            ),
            "next_permitted_route": None,
        }
    probs, _, _, _ = reduction.check_research_work(research, "c1", lambda v, w: None, attribution_first=True)
    dup_errs = [p for p in probs if "duplicates dimension finding verbatim" in p]
    if same_obs and len(finding.strip()) >= 40:
        assert len(dup_errs) == 1
    else:
        assert dup_errs == []


# ===========================================================================
# GG-21 — Stateful claims state machine: mutual exclusion, claimed_at preservation, fencing (0909a8b4655, 1998ec3a6d0)
# ===========================================================================

class ClaimsModel(RuleBasedStateMachine):
    """GG-21 (0909a8b4655, 1998ec3a6d0): Stateful model verifying mutual exclusion, claimed_at monotonicity, and fencing."""

    def __init__(self):
        super().__init__()
        self._tmp = tempfile.TemporaryDirectory()
        self.path = Path(self._tmp.name) / "claims.jsonl"
        self.case_id = "alias-" + "9" * 24
        self.holder: dict | None = None
        self.stale_tokens: list[tuple[str, str]] = []  # (owner, claim_id)

    def teardown(self):
        self._tmp.cleanup()

    @rule(
        owner=st.sampled_from(["alice", "bob", "carol"]),
        scope=st.sampled_from(["audit", "review"]),
        hours=st.floats(min_value=0.01, max_value=48.0, allow_nan=False, allow_infinity=False),
    )
    def acquire(self, owner, scope, hours):
        if self.holder is None:
            ev = claims.claim(self.path, self.case_id, owner, scope=scope, hours=hours)
            self.holder = {
                "owner": owner,
                "scope": scope,
                "claim_id": ev["claim_id"],
                "claimed_at": ev["claimed_at"],
                "lease_until": ev["lease_until"],
            }
        else:
            before = self.path.read_bytes()
            with pytest.raises(claims.ClaimsError):
                claims.claim(self.path, self.case_id, owner, scope=scope, hours=hours)
            assert self.path.read_bytes() == before

    @rule(hours=st.floats(min_value=0.01, max_value=48.0, allow_nan=False, allow_infinity=False))
    def renew_current(self, hours):
        if self.holder is None:
            return
        ev = claims.claim(
            self.path,
            self.case_id,
            self.holder["owner"],
            scope=self.holder["scope"],
            claim_id=self.holder["claim_id"],
            hours=hours,
        )
        # claimed_at MUST remain identical to original acquisition timestamp.
        assert ev["claimed_at"] == self.holder["claimed_at"]
        self.holder["lease_until"] = ev["lease_until"]

    @rule(owner=st.sampled_from(["alice", "bob", "carol"]))
    def release_with_stale_or_missing_token(self, owner):
        if not self.path.exists():
            return
        before = self.path.read_bytes()
        # Missing claim_id on non-legacy claim must fail.
        if self.holder is not None:
            with pytest.raises(claims.ClaimsError):
                claims.release(self.path, self.case_id, self.holder["owner"], claim_id=None)
            assert self.path.read_bytes() == before
        # Old superseded claim_id cannot release a newer holder.
        if self.holder is not None and self.stale_tokens:
            old_owner, old_tok = self.stale_tokens[-1]
            if old_tok != self.holder["claim_id"]:
                with pytest.raises(claims.ClaimsError):
                    claims.release(self.path, self.case_id, old_owner, claim_id=old_tok)
                assert self.path.read_bytes() == before

    @rule()
    def release_current_and_retry_idempotent(self):
        if self.holder is None:
            return
        owner = self.holder["owner"]
        tok = self.holder["claim_id"]
        ev = claims.release(self.path, self.case_id, owner, claim_id=tok)
        assert ev is not None
        size_after = self.path.stat().st_size
        # Second release with same claim_id is idempotent (returns None, appends 0 bytes).
        assert claims.release(self.path, self.case_id, owner, claim_id=tok) is None
        assert self.path.stat().st_size == size_after
        self.stale_tokens.append((owner, tok))
        self.holder = None

    @invariant()
    def check_occupancy_and_expiry_invariants(self):
        events = claims.load(self.path)
        # Even far in the future (expired=True), occupancy remains held until explicit release.
        far_future = "2099-01-01T00:00:00Z"
        cur = claims.state(events, at=far_future)
        occ = claims.occupancy(cur, self.case_id)
        assert len(occ["holders"]) <= 1
        if self.holder is None:
            assert occ["claimed"] is False
        else:
            assert occ["claimed"] is True
            h = occ["holders"][0]
            assert h["owner"] == self.holder["owner"]
            assert h["claim_id"] == self.holder["claim_id"]
            assert h["claimed_at"] == self.holder["claimed_at"]
            assert h["expired"] is True
            # Foreign actor is still blocked even after expiry.
            foreign = ledger_store.foreign_active_claims({self.case_id}, actor="__other__", path=self.path)
            assert len(foreign) == 1


TestGG21ClaimsStateMachine = ClaimsModel.TestCase
TestGG21ClaimsStateMachine.settings = settings(max_examples=25, stateful_step_count=15, deadline=None)


# ===========================================================================
# GG-22 — Claims invalid lease bounds, non-main slot, corrupted log fail-closed (1998ec3a6d0)
# ===========================================================================

@settings(max_examples=50, deadline=None)
@given(
    bad_hours=st.one_of(
        st.floats(max_value=0.0),
        st.just(float("nan")),
        st.just(float("inf")),
        st.just(float("-inf")),
        st.just(1e300),
    ),
    bad_slot=st.text(alphabet="abcdefghijklmnopqrstuvwxyz", min_size=1, max_size=12).filter(lambda s: s != "main"),
    blank=st_ws,
)
def test_gg22_claims_rejects_bad_bounds_slots_and_corrupt_logs(bad_hours, bad_slot, blank):
    """GG-22 (1998ec3a6d0): Invalid hours/slot/empty strings and corrupted logs fail closed without writing."""
    with tempfile.TemporaryDirectory() as tmp:
        p = Path(tmp) / "claims.jsonl"
        with pytest.raises(claims.ClaimsError):
            claims.claim(p, "alias-1", "alice", scope="audit", hours=bad_hours)
        with pytest.raises(claims.ClaimsError):
            claims.claim(p, "alias-1", "alice", scope="audit", slot=bad_slot)
        with pytest.raises(claims.ClaimsError):
            claims.claim(p, blank, "alice", scope="audit")
        with pytest.raises(claims.ClaimsError):
            claims.claim(p, "alias-1", blank, scope="audit")
        with pytest.raises(claims.ClaimsError):
            claims.claim(p, "alias-1", "alice", scope=blank)
        assert not p.exists() or p.read_bytes() == b""

        # Unknown action / release-without-claim fail closed.
        with pytest.raises(claims.ClaimsError):
            claims.state([{"action": "BOGUS", "class_id": "c1", "owner": "a", "ts": "2026-01-01T00:00:00Z"}])
        with pytest.raises(claims.ClaimsError):
            claims.state([{"action": "RELEASED", "class_id": "c1", "owner": "a", "ts": "2026-01-01T00:00:00Z"}])


# ===========================================================================
# GG-23 — ledger_store.connect role isolation (30e83a41519)
# ===========================================================================

@settings(max_examples=64, deadline=None)
@given(
    direct=st.booleans(),
    write=st.booleans(),
    has_ro=st.booleans(),
    has_ro_u=st.booleans(),
    has_ow=st.booleans(),
    has_ow_u=st.booleans(),
)
def test_gg23_ledger_store_connect_role_isolation(direct, write, has_ro, has_ro_u, has_ow, has_ow_u):
    """GG-23 (30e83a41519): Read-only connect never uses owner URLs; write connect never uses read-only URLs."""
    # Reload a fresh reference to the real connect (conftest patches ledger_store.connect per test).
    import psycopg

    real_connect = importlib.reload(ledger_store).connect
    seen_urls: list[str] = []

    def _fake_pg_connect(url, connect_timeout=20):
        seen_urls.append(url)
        return ("CONN", url)

    mp = pytest.MonkeyPatch()
    try:
        mp.setattr(ledger_store, "load_env", lambda: None)
        mp.setattr(psycopg, "connect", _fake_pg_connect)
        env_map = {
            "DATABASE_URL": "postgres://ro-pooled" if has_ro else None,
            "DATABASE_URL_UNPOOLED": "postgres://ro-unpooled" if has_ro_u else None,
            "DATABASE_URL_OWNER": "postgres://owner-pooled" if has_ow else None,
            "DATABASE_URL_OWNER_UNPOOLED": "postgres://owner-unpooled" if has_ow_u else None,
        }
        for k, v in env_map.items():
            if v is None:
                mp.delenv(k, raising=False)
            else:
                mp.setenv(k, v)

        expected = (
            (env_map["DATABASE_URL_OWNER_UNPOOLED"] if direct else (env_map["DATABASE_URL_OWNER"] or env_map["DATABASE_URL_OWNER_UNPOOLED"]))
            if write
            else (env_map["DATABASE_URL_UNPOOLED"] if direct else (env_map["DATABASE_URL"] or env_map["DATABASE_URL_UNPOOLED"]))
        )
        if expected is None:
            with pytest.raises(SystemExit):
                real_connect(direct=direct, write=write)
            assert seen_urls == []
        else:
            res = real_connect(direct=direct, write=write)
            assert res == ("CONN", expected)
            if write:
                assert "owner" in expected
            else:
                assert "owner" not in expected
    finally:
        mp.undo()


# ===========================================================================
# GG-24 — Incremental ledger export hard-link safety, cursor-before-snapshot & byte equivalence (03dd38a543c, e14177e89ce, 834b77f656a)
# ===========================================================================

@settings(max_examples=25, deadline=None)
@given(
    initial_n=st.integers(min_value=1, max_value=6),
    updates=st.lists(
        st.tuples(st.integers(min_value=0, max_value=8), st.sampled_from(["UNANALYZED", "NOT_AI", "BLOCKED"])),
        min_size=1,
        max_size=6,
    ),
)
def test_gg24_incremental_export_hardlink_safety_and_equivalence(initial_n, updates):
    """GG-24 (03dd38a543c, e14177e89ce, 834b77f656a): _write_marker preserves hardlinks; incremental matches full export and reads cursor before snapshot."""
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)

        # (a) Hard-link safety of _write_marker.
        marker = tmp_path / ledger_store.EXPORT_MARKER_NAME
        archive = tmp_path / "archived-marker.json"
        orig_text = '{"updated_at": "2026-01-01T00:00:00+00:00"}\n'
        marker.write_text(orig_text, encoding="utf-8")
        os.link(marker, archive)
        ledger_store._write_marker(marker, "2026-06-01T00:00:00+00:00")
        assert archive.read_text(encoding="utf-8") == orig_text
        assert os.stat(marker).st_ino != os.stat(archive).st_ino

        # (b) Incremental export matches full export & queries max(updated_at) BEFORE snapshot_sha256.
        base_dt = datetime(2026, 1, 1, tzinfo=timezone.utc)
        # Rows stored as list of (ordinal, class_id, row_dict, revision, updated_at)
        db_rows: list[list] = []
        for i in range(initial_n):
            cid = f"alias-{i:024d}"
            row = {"class_id": cid, "status": "UNANALYZED", "advisory_ids": [f"CVE-2026-{1000 + i}"]}
            db_rows.append([i + 1, cid, row, 1, base_dt + timedelta(seconds=i)])

        call_log: list[str] = []

        class _FakeCursor:
            def __init__(self, res):
                self._res = res
            def fetchone(self):
                return self._res[0] if self._res else None
            def fetchall(self):
                return self._res

        class _FakeConn:
            def __enter__(self): return self
            def __exit__(self, *a): return False
            def execute(self, sql, params=None):
                if "max(updated_at)" in sql:
                    call_log.append("max_updated_at")
                    return _FakeCursor([(max(r[4] for r in db_rows),)])
                if "WHERE updated_at >" in sql:
                    call_log.append("incremental_rows")
                    cur_dt = datetime.fromisoformat(params[0])
                    out = [
                        (r[1], json.dumps(r[2], ensure_ascii=False), r[3], r[4])
                        for r in sorted(db_rows, key=lambda x: x[0])
                        if r[4] > cur_dt
                    ]
                    return _FakeCursor(out)
                if "SELECT raw_json, revision FROM ledger_rows ORDER BY ordinal" in sql:
                    call_log.append("full_export")
                    return _FakeCursor([(json.dumps(r[2], ensure_ascii=False), r[3]) for r in sorted(db_rows, key=lambda x: x[0])])
                raise AssertionError(f"unexpected SQL: {sql}")

        def _fake_snapshot_sha256():
            call_log.append("snapshot_sha256")
            payload = "".join(json.dumps(r[2], ensure_ascii=False) + "\n" for r in sorted(db_rows, key=lambda x: x[0]))
            return ledger_store.sha256(payload.encode("utf-8"))

        mp = pytest.MonkeyPatch()
        try:
            mp.setattr(ledger_store, "connect", lambda **kw: _FakeConn())
            mp.setattr(ledger_store, "snapshot_sha256", _fake_snapshot_sha256)

            inc_path = tmp_path / "inc.jsonl"
            full_path = tmp_path / "full.jsonl"

            # Initial export via incremental (no marker yet): must query max_updated_at BEFORE snapshot_sha256.
            call_log.clear()
            assert ledger_store.export_jsonl_incremental(inc_path) is True
            assert call_log.index("max_updated_at") < call_log.index("snapshot_sha256")

            # Apply updates/inserts with strictly increasing updated_at.
            step = initial_n + 1
            for idx, new_status in updates:
                cid = f"alias-{idx:024d}"
                now_dt = base_dt + timedelta(seconds=step)
                step += 1
                existing = next((r for r in db_rows if r[1] == cid), None)
                if existing is not None:
                    existing[2] = {**existing[2], "status": new_status}
                    existing[3] += 1
                    existing[4] = now_dt
                else:
                    row = {"class_id": cid, "status": new_status, "advisory_ids": [f"CVE-2026-{2000 + idx}"]}
                    db_rows.append([len(db_rows) + 1, cid, row, 1, now_dt])

            assert ledger_store.export_jsonl_incremental(inc_path) is True
            ledger_store.export_jsonl(full_path, force=True)
            assert inc_path.read_bytes() == full_path.read_bytes()
        finally:
            mp.undo()


# ===========================================================================
# GG-25 — Maintenance apply guard, validate_update, and ambiguous lookup (834b77f656a, 09a5bb7b5f5, cd007ff3f48, 4307903fbef)
# ===========================================================================

@settings(max_examples=50, deadline=None)
@given(
    status=st.sampled_from(sorted(ledger_store.TERMINAL_STATUSES)),
    old_status=st.sampled_from(sorted(ledger_store.ALL_STATUSES)),
    adv1=st_cve_id(),
    adv2=st_ghsa_id(),
    sha=st_sha40,
)
def test_gg25_validate_update_maintenance_and_ambiguous_lookup(status, old_status, adv1, adv2, sha):
    """GG-25 (834b77f656a..4307903fbef): validate_update blocks maintenance terminal transitions, class_id change, alias loss; lookup rejects ambiguity."""
    cid = "alias-" + "5" * 24
    cr = {
        "verdict": status if status != "BLOCKED" else "EVIDENCE_GAP",
        "introducer_sha": sha,
        "ai_marker": {"state": "ABSENT"},
        "reasoning": "Verified evidence in local git checkout.",
        "remaining_gap": "Upstream history unavailable.",
    }
    old_row = {"class_id": cid, "status": old_status, "advisory_ids": [adv1, adv2]}
    if old_status in ledger_store.TERMINAL_STATUSES:
        old_row["causal_research"] = {**cr, "verdict": old_status if old_status != "BLOCKED" else "EVIDENCE_GAP"}

    new_row = {"class_id": cid, "status": status, "advisory_ids": [adv1, adv2], "causal_research": cr}

    # Changing class_id always raises.
    with pytest.raises(ValueError, match="class_id cannot change"):
        ledger_store.validate_update(old_row, {**new_row, "class_id": cid + "x"})

    # Dropping any advisory_id always raises.
    with pytest.raises(ValueError, match="advisory_ids cannot be removed"):
        ledger_store.validate_update(old_row, {**new_row, "advisory_ids": [adv1]})

    # Maintenance update cannot land a new terminal status or mutate causal_research on terminal row.
    if old_status != status or old_row.get("causal_research") != new_row.get("causal_research"):
        with pytest.raises(ValueError, match="use finalize"):
            ledger_store.validate_update(old_row, new_row, maintenance=True)
    else:
        ledger_store.validate_update(old_row, new_row, maintenance=True)

    # Ambiguous lookup across >1 canonical rows raises SystemExit; duplicate_of_class_id row is excluded.
    raw_a = json.dumps({"class_id": "alias-" + "a" * 24, "advisory_ids": [adv1]})
    raw_b = json.dumps({"class_id": "alias-" + "b" * 24, "advisory_ids": [adv1]})
    raw_dup = json.dumps({"class_id": "alias-" + "c" * 24, "advisory_ids": [adv1], "duplicate_of_class_id": "alias-" + "a" * 24})

    class _Conn:
        def __init__(self, rows):
            self._rows = rows
        def execute(self, sql, params=None):
            class _R:
                def __init__(self, r): self._r = r
                def fetchall(self): return self._r
            return _R(self._rows)

    with pytest.raises(SystemExit, match="ambiguous advisory"):
        ledger_store.lookup(_Conn([(1, "cs1", raw_a), (2, "cs2", raw_b)]), adv1)
    # One canonical + one duplicate_of_class_id resolves unambiguously to the canonical row.
    res = ledger_store.lookup(_Conn([(1, "cs1", raw_a), (2, "cs2", raw_dup)]), adv1)
    assert res["row"]["class_id"] == "alias-" + "a" * 24


# ===========================================================================
# GG-26 — Intake class_id invariance, RFC 6901 pointer, timestamp precision (1998ec3a6d0)
# ===========================================================================

@settings(max_examples=50, deadline=None)
@given(
    ids=st.lists(st_official_id, min_size=1, max_size=5, unique_by=str.upper),
    mask=st.integers(min_value=0, max_value=2**28 - 1),
    bad_pointer=st.sampled_from(["no-leading-slash", "/bad~2escape", "/~", "/01", "/-1", "/items/00"]),
    bad_ts_frac=st.text(alphabet="123456789", min_size=7, max_size=10),
    trailing_zeros=st.integers(min_value=0, max_value=6),
)
def test_gg26_intake_class_id_invariance_and_validation_boundaries(ids, mask, bad_pointer, bad_ts_frac, trailing_zeros):
    """GG-26 (1998ec3a6d0): intake_class_id is case/order invariant & matches build_delta.class_id; pointers/timestamps fail closed."""
    perturbed = [_perturb_case(i, mask + idx) for idx, i in enumerate(ids)]
    row_a = {"advisory_ids": list(ids)}
    row_b = {"advisory_ids": list(reversed(perturbed))}
    pub_a = ledger_store.intake_public_ids(row_a)
    pub_b = ledger_store.intake_public_ids(row_b)
    assert pub_a == pub_b
    cid = ledger_store.intake_class_id(pub_a)
    assert cid == ledger_store.intake_class_id(pub_b)
    assert cid == build_delta.class_id(pub_a)

    # Validate intake row with valid source object vs invalid RFC 6901 pointer and >6 non-zero fractional digits.
    with tempfile.TemporaryDirectory() as tmp:
        src = Path(tmp) / "src.json"
        first_id = ids[0].upper()
        adv_obj = (
            {"ghsa_id": first_id, "cve_id": None, "identifiers": [{"type": "GHSA", "value": first_id}]}
            if first_id.startswith("GHSA-")
            else {"id": first_id, "identifiers": [{"type": "CVE", "value": first_id}]}
        )
        doc = {"items": [adv_obj]}
        src.write_text(json.dumps(doc), encoding="utf-8")
        obj_hash = ledger_store.sha256(json.dumps(adv_obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False))
        single_cid = ledger_store.intake_class_id({first_id})

        def _make_row(pointer="/items/0", end_ts=f"2026-01-02T00:00:00.123456{'0' * trailing_zeros}Z"):
            return {
                "class_id": single_cid,
                "status": "UNANALYZED",
                "advisory_ids": [first_id],
                "repo": "owner/repo",
                "source_intake": {
                    "window": {"start": "2026-01-01T00:00:00Z", "end": end_ts},
                    "delta_sha256": "a" * 64,
                    "repository_mapping": {"repository": "owner/repo", "basis": "upstream advisory repo link"},
                    "records": [{"path": str(src), "pointer": pointer, "sha256": obj_hash}],
                },
            }

        # Trailing zero padding past 6 digits is accepted.
        ledger_store.validate_intake_row(_make_row(), {})

        # Invalid RFC 6901 pointer is rejected.
        with pytest.raises(ValueError):
            ledger_store.validate_intake_row(_make_row(pointer=bad_pointer), {})

        # Non-zero sub-microsecond precision (>6 significant fractional digits) is rejected.
        with pytest.raises(ValueError):
            ledger_store.validate_intake_row(_make_row(end_ts=f"2026-01-02T00:00:00.{bad_ts_frac}Z"), {})

        # Inverted window (start >= end) is rejected.
        with pytest.raises(ValueError):
            ledger_store.validate_intake_row(_make_row(end_ts="2026-01-01T00:00:00Z"), {})
