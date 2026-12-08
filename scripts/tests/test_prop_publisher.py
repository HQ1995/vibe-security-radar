"""Property-based regression tests for scripts/publish_tp_ledger.py.

Covers historical bug fixes PB-01 through PB-32 and PB-43 through PB-49 across:
- Identity, alias resolution, deduplication, and ledger ownership (PB-01..PB-15)
- Classification, AI attribution, fix authorship, and release/gate status (PB-16..PB-24)
- Code evidence scrubbing, display hunks, security fix context, and unpatched stripping (PB-25..PB-32)
- Coverage windows, ledger census, dates, and overlay/export loading (PB-43..PB-49)
"""
from __future__ import annotations

import ast
import hashlib
import importlib.util
import itertools
import json
import os
import re
import sys
import tempfile
from copy import deepcopy
from pathlib import Path
from unittest.mock import patch

import pytest
from hypothesis import assume, given, settings, strategies as st

ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import build_missing_code_evidence
import check_advisory_links
import ledger_store
import publish_tp_ledger
import repo_lint
import site_preflight
import verify_cache


# ---------------------------------------------------------------------------
# Module-level isolation so property tests never depend on repo JSON files
# ---------------------------------------------------------------------------


_ORIG_RELEASE_FALLBACKS = publish_tp_ledger._release_fallbacks


@pytest.fixture(autouse=True, scope="module")
def _isolate_disk_overlays():
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(publish_tp_ledger, "_release_fallbacks", lambda: {})
        mp.setattr(publish_tp_ledger, "_ENTITY_ALIASES", {})
        mp.setattr(
            site_preflight,
            "GENERATED_CODE_EVIDENCE",
            Path("/nonexistent/generated-code-evidence.json"),
        )
        yield


# ---------------------------------------------------------------------------
# Shared Hypothesis strategies and builders
# ---------------------------------------------------------------------------

HEX_LOWER = "0123456789abcdef"
GHSA_ALPHABET = "23456789cfghjmpqrvwx"
GATE_KEYS = tuple(publish_tp_ledger.DEFAULT_GATES.keys())
VALID_GATE_VALUES = ("PASS", "NARROW", "NA", "UNKNOWN", "FAIL")
GENERIC_STEP_TITLES = ("ai change", "ai fix", "fix", "root cause", "change")

st_sha40 = st.text(alphabet=HEX_LOWER, min_size=40, max_size=40)
st_sha64 = st.text(alphabet=HEX_LOWER, min_size=64, max_size=64)
st_class_id = st.text(alphabet=HEX_LOWER, min_size=8, max_size=16).map(
    lambda s: f"alias-{s}"
)
st_slug = st.text(alphabet="abcdefghijklmnopqrstuvwxyz0123456789-", min_size=3, max_size=12).filter(
    lambda s: s[0].isalnum() and s[-1].isalnum()
)
st_repo = st.tuples(st_slug, st_slug).map(lambda pair: f"{pair[0]}/{pair[1]}")
st_rel_path = st.lists(
    st.text(alphabet="abcdefghijklmnopqrstuvwxyz0123456789_-", min_size=2, max_size=10),
    min_size=1,
    max_size=3,
).map(lambda parts: "/".join(parts) + ".py")
st_cjk_text = st.text(
    alphabet="\u4e2d\u6587\u6d4b\u8bd5\u6ce8\u91ca\u5b89\u5168\u4fee\u590d\u6f0f\u6d1e",
    min_size=2,
    max_size=10,
)
st_date = st.tuples(
    st.integers(min_value=2025, max_value=2026),
    st.integers(min_value=1, max_value=12),
    st.integers(min_value=1, max_value=28),
).map(lambda ymd: f"{ymd[0]:04d}-{ymd[1]:02d}-{ymd[2]:02d}")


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


def _perturb_case(text: str, mask: int) -> str:
    chars = []
    for idx, ch in enumerate(text):
        if ch.isalpha():
            chars.append(ch.upper() if (mask >> (idx % 30)) & 1 else ch.lower())
        else:
            chars.append(ch)
    return "".join(chars)


@st.composite
def st_distinct_shas(draw, min_size: int = 1, max_size: int = 4) -> list[str]:
    """Generate 40-hex SHAs whose 7-char prefixes are guaranteed pairwise distinct."""
    count = draw(st.integers(min_value=min_size, max_value=max_size))
    prefixes = draw(
        st.lists(
            st.text(alphabet=HEX_LOWER, min_size=7, max_size=7),
            min_size=count,
            max_size=count,
            unique=True,
        )
    )
    tails = draw(
        st.lists(
            st.text(alphabet=HEX_LOWER, min_size=33, max_size=33),
            min_size=count,
            max_size=count,
        )
    )
    return [p + t for p, t in zip(prefixes, tails)]


def _make_ir_chain(
    *,
    original_advisory_ids: list[str] | None = None,
    original_sha: str | None = None,
    candidate_shas: list[str] | None = None,
    fix_shas: list[str] | None = None,
    unresolved_reason: str | None = None,
) -> dict:
    return {
        "original_advisory_ids": list(original_advisory_ids or []),
        "original_mechanism": "Untrusted input reached an unchecked privileged operation.",
        "original_sink": "The request handler forwarded the raw parameter directly.",
        "original_author_kind": "HUMAN",
        "original_author_name": "Example Maintainer",
        "original_sha": original_sha,
        "unresolved_reason": unresolved_reason,
        "attempted_remediation": {
            "candidate_shas": list(candidate_shas or ["a" * 40]),
            "changed": "The attempted patch filtered one spelling of the input.",
            "missed": "An equivalent spelling bypassed the filter and reached the sink.",
        },
        "residual_bypass": "The equivalent spelling preserved the vulnerable path.",
        "final_closure": {
            "minimum_fix_shas": list(fix_shas or ["b" * 40]),
            "closed": "The final patch validates all normalized spellings before dispatch.",
        },
    }


def _make_ledger_row(
    *,
    class_id: str,
    advisory_ids: list[str],
    status: str = "AI_ROOT_CAUSE",
    repo: str = "acme/app",
    intro_sha: str | None = None,
    fix_sha: str | None = None,
    extra_rec: dict | None = None,
    extra_row: dict | None = None,
) -> dict:
    rec: dict = {
        "case_id": advisory_ids[0] if advisory_ids else class_id,
        "advisory_ids": list(advisory_ids),
        "repo": repo,
        "verdict": status,
        "ai_marker": "Co-Authored-By: Claude",
        "bug_semantics": "Untrusted input reached a privileged handler without validation.",
    }
    if intro_sha is not None:
        rec["introducer_sha"] = intro_sha
    if fix_sha is not None:
        rec["fix_sha"] = fix_sha
    if extra_rec:
        rec.update(extra_rec)
    row: dict = {
        "class_id": class_id,
        "status": status,
        "advisory_ids": list(advisory_ids),
        "advisory_identity": {"member_ids": list(advisory_ids)},
        "repo": repo,
        "causal_research": rec,
    }
    if extra_row:
        row.update(extra_row)
    return row


def _make_public_case(
    *,
    case_id: str,
    class_id: str = "alias-11112222",
    aliases: list[str] | None = None,
    repo: str = "acme/app",
    cand_shas: list[str] | None = None,
    fix_shas: list[str] | None = None,
    published_at: str | None = "2026-06-01",
    gates: dict[str, str] | None = None,
    ir_chain: dict | None = None,
    contribution_class: str = "AI_DIRECT_ROOT",
    unpatched: dict | None = None,
) -> dict:
    c_shas = list(cand_shas) if cand_shas is not None else ["a" * 40]
    f_shas = list(fix_shas) if fix_shas is not None else ["b" * 40]
    case: dict = {
        "case_id": case_id,
        "class_id": class_id,
        "aliases": list(aliases or []),
        "repository": repo,
        "repository_metadata": {"full_name": repo, "language": "Python", "archived": False},
        "contribution_class": contribution_class,
        "ledger_status": "AI_ROOT_CAUSE",
        "candidate_set": c_shas,
        "carrier_set": [],
        "minimum_fix_set": f_shas,
        "gates": dict(gates) if gates is not None else {k: "PASS" for k in GATE_KEYS},
        "vulnerable_release": {"version": "1.0.0"},
        "fixed_release": {"version": "1.0.1"},
        "published_at": published_at,
        "advisory_url": f"https://github.com/advisories/{case_id}"
        if publish_tp_ledger.GHSA_RE.match(case_id)
        else f"https://www.cve.org/CVERecord?id={case_id}",
        "mechanism": "An AI-assisted change omitted input validation before invoking the handler.",
        "description": "Untrusted caller input bypassed validation and reached the handler.",
        "cause_category": "validation_fail_open",
        "ai_provenance": {
            "family": "claude",
            "coverage": "complete",
            "candidate_count": len(c_shas),
            "named_candidate_count": len(c_shas),
        },
        "fix_authorship": (
            {
                "classification": "no_ai_marker",
                "families": [],
                "fixes": [
                    {
                        "sha": sha,
                        "classification": "no_ai_marker",
                        "author": {"name": "Maintainer", "email": "m@example.com"},
                    }
                    for sha in f_shas
                ],
            }
            if f_shas
            else None
        ),
        "code_evidence": {
            "summary": "An AI-assisted change omitted validation on caller input before processing.",
            "candidate_url": f"https://github.com/{repo}/commit/{c_shas[0]}" if c_shas else "",
            "fix_url": f"https://github.com/{repo}/commit/{f_shas[0]}" if f_shas else "",
            "steps": [{"title": "Fix", "detail": "The patch restores validation before execution."}],
            "display_hunks": [
                {
                    "role": "candidate",
                    "file": "src/app.py",
                    "code": "@@ -1 +1 @@\n-old()\n+unsafe(x)",
                    "annotation": "The AI-assisted change calls the unsafe handler without validation.",
                },
                {
                    "role": "fix",
                    "file": "src/app.py",
                    "code": "@@ -1 +1 @@\n-unsafe(x)\n+safe(x)",
                    "annotation": "The fix routes the same input through the validating wrapper.",
                },
            ],
        },
        "ir_chain": ir_chain,
        "unpatched": unpatched,
        "publication_issues": [],
        "publication_status": "confirmed",
    }
    return case


def _eval_preflight_offline(
    cases: list[dict],
    *,
    snapshot_extra: dict | None = None,
    publication_overrides: dict | None = None,
) -> tuple[list[str], list[str], dict]:
    snap = {
        "case_count": len(cases),
        "unknown_publication_dates": 0,
        "confirmed_cases": sum(c.get("publication_status") == "confirmed" for c in cases),
        "qualified_cases": sum(c.get("publication_status") == "qualified" for c in cases),
        "provisional_cases": sum(c.get("publication_status") == "provisional" for c in cases),
        "ledger_total": len(cases),
        "ledger_reviewed": len(cases),
        "ledger_in_progress": 0,
        "ledger_not_started": 0,
    }
    if snapshot_extra:
        snap.update(snapshot_extra)
    return site_preflight.evaluate(
        {"cases": cases, "snapshot": snap},
        allowlist={},
        fix_object_witness={},
        publication_adjudications={},
        evidence_fetch_overrides={},
        evidence_required_roles={},
        publication_overrides=publication_overrides if publication_overrides is not None else {},
    )


# ===========================================================================
# Section A: Identity, Alias Resolution, Deduplication & Ledger Ownership
# (PB-01 through PB-15)
# ===========================================================================


@settings(deadline=None, max_examples=50)
@given(
    class_id=st_class_id,
    ids=st.lists(st_official_id, min_size=2, max_size=2, unique_by=str.upper),
    injection_source=st.sampled_from([
        "override_alias",
        "override_case_id",
        "cached_alias",
        "rec_case_id",
    ]),
    case_mask=st.integers(min_value=0, max_value=(1 << 20) - 1),
    repo=st_repo,
)
def test_pb01_published_cases_rejects_foreign_official_ids(
    class_id: str,
    ids: list[str],
    injection_source: str,
    case_mask: int,
    repo: str,
) -> None:
    """PB-01 (d5f24b2c120): published_cases raises ValueError whenever build_case emits an official ID absent from row['advisory_ids']."""
    owned_id, foreign_id = ids[0].upper(), _perturb_case(ids[1], case_mask)
    row = _make_ledger_row(class_id=class_id, advisory_ids=[owned_id], repo=repo)
    overlays = publish_tp_ledger.Overlays()

    if injection_source == "override_alias":
        overlays = publish_tp_ledger.Overlays(
            overrides={"cases": {class_id: {"aliases_extra": [foreign_id]}}}
        )
    elif injection_source == "override_case_id":
        overlays = publish_tp_ledger.Overlays(
            overrides={"cases": {class_id: {"case_id": foreign_id}}}
        )
    elif injection_source == "cached_alias":
        cached = {
            "case_id": foreign_id.upper() if publish_tp_ledger.GHSA_RE.match(foreign_id) else owned_id,
            "class_id": class_id,
            "aliases": [foreign_id],
            "repository": repo,
        }
        overlays = publish_tp_ledger.Overlays(official={owned_id: cached})
    else:
        row["causal_research"]["case_id"] = foreign_id
        row["causal_research"]["advisory_ids"] = [foreign_id, owned_id]

    built_ids = set(publish_tp_ledger.official_ids_of(publish_tp_ledger.build_case(row, overlays)))
    assert foreign_id.upper() in built_ids

    with pytest.raises(ValueError, match="absent from the ledger row"):
        publish_tp_ledger.published_cases([row], overlays)


@settings(deadline=None, max_examples=50)
@given(
    class_ids=st.lists(st_class_id, min_size=2, max_size=4, unique_by=str.lower),
    shared_id=st_official_id,
    extra_ids=st.lists(st_official_id, min_size=2, max_size=4, unique_by=str.upper),
    case_mask=st.integers(min_value=0, max_value=(1 << 20) - 1),
    repo=st_repo,
)
def test_pb01_published_cases_rejects_overlapping_canonical_rows(
    class_ids: list[str],
    shared_id: str,
    extra_ids: list[str],
    case_mask: int,
    repo: str,
) -> None:
    """PB-01 (d5f24b2c120): published_cases raises ValueError instead of silently merging distinct canonical rows sharing an official ID."""
    assume(shared_id.upper() not in {x.upper() for x in extra_ids})
    rows = [
        _make_ledger_row(class_id=class_ids[0], advisory_ids=[shared_id], repo=repo),
        _make_ledger_row(
            class_id=class_ids[1],
            advisory_ids=[_perturb_case(shared_id, case_mask)],
            repo=repo,
        ),
    ]
    for cid, oid in zip(class_ids[2:], extra_ids):
        rows.append(_make_ledger_row(class_id=cid, advisory_ids=[oid], repo=repo))

    with pytest.raises(ValueError, match="overlap across canonical ledger rows"):
        publish_tp_ledger.published_cases(rows, publish_tp_ledger.Overlays())


@settings(deadline=None, max_examples=50)
@given(
    n_pub=st.integers(min_value=1, max_value=4),
    n_nonpub=st.integers(min_value=0, max_value=3),
    data=st.data(),
)
def test_pb01_published_cases_disjoint_valid_rows(
    n_pub: int, n_nonpub: int, data: st.DataObject
) -> None:
    """PB-01 (d5f24b2c120): Disjoint valid rows publish 1:1 with official IDs subset of advisory_ids and no self-alias."""
    total = n_pub + n_nonpub
    class_ids = data.draw(st.lists(st_class_id, min_size=total, max_size=total, unique_by=str.lower))
    oid_pool = data.draw(st.lists(st_official_id, min_size=n_pub * 2 + n_nonpub, max_size=n_pub * 2 + n_nonpub, unique_by=str.upper))
    rows: list[dict] = []
    expected_canonical_ev: set[str] = set()
    oid_idx = 0
    for i in range(n_pub):
        row_oids = [oid_pool[oid_idx]]
        oid_idx += 1
        # Optionally add a second official ID of the other type (CVE if first was GHSA)
        if data.draw(st.booleans()) and publish_tp_ledger.CVE_RE.match(oid_pool[oid_idx]):
            row_oids.append(oid_pool[oid_idx])
            oid_idx += 1
        status = data.draw(st.sampled_from(sorted(publish_tp_ledger.TP_STATUSES)))
        has_ev = data.draw(st.booleans())
        extra_row = {"code_evidence": {"summary": "An AI-assisted change introduced the flaw."}} if has_ev else {}
        if has_ev:
            expected_canonical_ev.add(class_ids[i].lower())
        rows.append(_make_ledger_row(class_id=class_ids[i], advisory_ids=row_oids, status=status, extra_row=extra_row))

    drop_ids: list[str] = []
    for j in range(n_nonpub):
        cid = class_ids[n_pub + j]
        oid = oid_pool[oid_idx]
        oid_idx += 1
        reason = data.draw(st.sampled_from(["not_ai", "duplicate", "unpub", "dropped"]))
        if reason == "not_ai":
            rows.append(_make_ledger_row(class_id=cid, advisory_ids=[oid], status="NOT_AI"))
        elif reason == "duplicate":
            rows.append(
                _make_ledger_row(
                    class_id=cid,
                    advisory_ids=[oid],
                    extra_row={"duplicate_of_class_id": class_ids[0]},
                )
            )
        elif reason == "unpub":
            rows.append(
                _make_ledger_row(
                    class_id=cid,
                    advisory_ids=[oid],
                    extra_row={"site_publication": {"publish": False}},
                )
            )
        else:
            drop_ids.append(cid)
            rows.append(_make_ledger_row(class_id=cid, advisory_ids=[oid]))

    overlays = publish_tp_ledger.Overlays(overrides={"drop_class_ids": drop_ids})
    cases, canonical_ev = publish_tp_ledger.published_cases(rows, overlays)

    assert len(cases) == n_pub
    assert canonical_ev == expected_canonical_ev
    row_by_class = {r["class_id"]: r for r in rows}
    for case in cases:
        row = row_by_class[case["class_id"]]
        assert set(publish_tp_ledger.official_ids_of(case)) <= {k.upper() for k in row["advisory_ids"]}
        assert case["case_id"].upper() not in {a.upper() for a in case["aliases"]}


@settings(deadline=None, max_examples=60)
@given(
    status=st.one_of(
        st.sampled_from(sorted(ledger_store.ALL_STATUSES)),
        st.text(alphabet="ABCDEFGHIJKLMNOPQRSTUVWXYZ_", min_size=1, max_size=12),
        st.none(),
    ),
    site_pub=st.one_of(
        st.none(),
        st.just({}),
        st.just({"publish": True}),
        st.just({"publish": False}),
        st.just({"publish": None}),
    ),
    duplicate_of=st.one_of(st.none(), st.just(""), st_class_id),
    class_id=st_class_id,
    case_mask=st.integers(min_value=0, max_value=(1 << 20) - 1),
    drop_others=st.sets(st_class_id.map(str.lower), max_size=4),
    drop_self=st.booleans(),
)
def test_pb02_publishable_predicate_and_duplicate_exclusion(
    status: str | None,
    site_pub: dict | None,
    duplicate_of: str | None,
    class_id: str,
    case_mask: int,
    drop_others: set[str],
    drop_self: bool,
) -> None:
    """PB-02 (24d9b6ae2cc): publishable() enforces exact 4-way gate and always rejects any truthy duplicate_of_class_id."""
    cased_cid = _perturb_case(class_id, case_mask)
    drop_set = set(drop_others)
    if drop_self:
        drop_set.add(cased_cid.lower())
    row = {
        "class_id": cased_cid,
        "status": status,
        "site_publication": site_pub,
        "duplicate_of_class_id": duplicate_of,
    }
    expected = (
        status in publish_tp_ledger.TP_STATUSES
        and (site_pub or {}).get("publish") is not False
        and not duplicate_of
        and cased_cid.lower() not in drop_set
    )
    actual = publish_tp_ledger.publishable(row, drop_set)
    assert actual is expected
    if duplicate_of:
        assert actual is False
    # Explicitly guarantee every example exercises a publishable TP row turned non-publishable by duplicate_of_class_id.
    tp_dup_row = {
        "class_id": cased_cid,
        "status": "AI_ROOT_CAUSE",
        "site_publication": {"publish": True},
        "duplicate_of_class_id": class_id,
    }
    assert publish_tp_ledger.publishable(tp_dup_row, set()) is False


@settings(deadline=None, max_examples=50)
@given(
    explicit_ghsas=st.lists(st_ghsa_id(), min_size=0, max_size=3, unique_by=str.upper),
    explicit_cves=st.lists(st_cve_id(), min_size=0, max_size=2, unique_by=str.upper),
    prose_cves=st.lists(st_cve_id(), min_size=1, max_size=3, unique_by=str.upper),
    use_rec_case_id_ghsa=st.booleans(),
    prose_field=st.sampled_from(["bug_semantics", "evidence", "reasoning", "flaw_origin"]),
    class_id=st_class_id,
    repo=st_repo,
)
def test_pb03_collect_ids_isolates_prose_cves_and_caps_ghsas(
    explicit_ghsas: list[str],
    explicit_cves: list[str],
    prose_cves: list[str],
    use_rec_case_id_ghsa: bool,
    prose_field: str,
    class_id: str,
    repo: str,
) -> None:
    """PB-03 (2f19f0a70dd): Prose-only CVEs stay in weak (never cves/aliases), and ghsas is capped at <=1 preferring rec.case_id."""
    explicit_upper = {x.upper() for x in [*explicit_ghsas, *explicit_cves]}
    sibling_cves = [c for c in prose_cves if c.upper() not in explicit_upper]
    assume(len(sibling_cves) >= 1)

    preferred_ghsa = explicit_ghsas[-1] if (use_rec_case_id_ghsa and explicit_ghsas) else None
    rec: dict = {
        "case_id": preferred_ghsa or (explicit_cves[0] if explicit_cves else class_id),
        "advisory_ids": list(explicit_cves),
        "verdict": "AI_ROOT_CAUSE",
        "repo": repo,
        prose_field: "Related sibling advisories include " + " and ".join(sibling_cves) + " in another handler.",
    }
    row = {
        "class_id": class_id,
        "status": "AI_ROOT_CAUSE",
        "repo": repo,
        "advisory_identity": {"member_ids": list(explicit_ghsas)},
        "causal_research": rec,
    }
    ghsas, cves, weak = publish_tp_ledger.collect_ids(row, rec)

    assert len(ghsas) <= 1
    if preferred_ghsa:
        assert ghsas == [preferred_ghsa]
    elif explicit_ghsas:
        assert ghsas == [explicit_ghsas[0]]
    else:
        assert ghsas == []

    cves_upper = {c.upper() for c in cves}
    weak_upper = {w.upper() for w in weak}
    for sib in sibling_cves:
        assert sib.upper() in weak_upper
        assert sib.upper() not in cves_upper

    built = publish_tp_ledger.build_case(row, publish_tp_ledger.Overlays())
    built_ids = {built["case_id"].upper()} | {a.upper() for a in built["aliases"]}
    for sib in sibling_cves:
        assert sib.upper() not in built_ids


@settings(deadline=None, max_examples=50)
@given(
    official_cve=st_cve_id(),
    weak_cve=st_cve_id(),
    class_id=st_class_id,
    repo=st_repo,
    other_repo=st_repo,
    weak_same_repo=st.booleans(),
    has_official_hit=st.booleans(),
)
def test_pb03_find_cached_official_precedence_and_weak_repo_guard(
    official_cve: str,
    weak_cve: str,
    class_id: str,
    repo: str,
    other_repo: str,
    weak_same_repo: bool,
    has_official_hit: bool,
) -> None:
    """PB-03 (2f19f0a70dd): find_cached prefers official IDs over weak prose CVEs, guards weak hits by repo, and build_case adopts cached CVE."""
    assume(official_cve.upper() != weak_cve.upper())
    assume(repo.lower() != other_repo.lower())

    official_entry = {"case_id": official_cve.upper(), "aliases": [], "repository": repo}
    weak_entry = {
        "case_id": weak_cve.upper(),
        "aliases": [],
        "repository": repo if weak_same_repo else other_repo,
    }
    official_index = {weak_cve.upper(): weak_entry}
    if has_official_hit:
        official_index[official_cve.upper()] = official_entry

    hit, is_official = publish_tp_ledger.find_cached(
        [], [official_cve], [weak_cve], class_id, repo, official_index, {}
    )
    if has_official_hit:
        assert hit is official_entry and is_official is True
    elif weak_same_repo:
        assert hit is weak_entry and is_official is True
    else:
        assert hit is None and is_official is False

    # Also verify build_case adopts cached CVE as case_id when row has no GHSA and matches via CVE
    row = _make_ledger_row(class_id=class_id, advisory_ids=[], repo=repo)
    row["advisory_identity"] = {"member_ids": []}
    row["causal_research"]["case_id"] = class_id
    row["causal_research"]["advisory_ids"] = []
    row["causal_research"]["evidence"] = f"See {weak_cve} for details."
    built = publish_tp_ledger.build_case(
        row, publish_tp_ledger.Overlays(official={weak_cve.upper(): weak_entry})
    )
    if weak_same_repo:
        assert built["case_id"] == weak_cve.upper()
    else:
        assert built["case_id"] == class_id.upper()
        assert weak_cve.upper() not in {a.upper() for a in built["aliases"]}


@settings(deadline=None, max_examples=50)
@given(
    ghsas=st.lists(st_ghsa_id(), min_size=2, max_size=4, unique_by=str.upper),
    cves=st.lists(st_cve_id(), min_size=1, max_size=3, unique_by=str.upper),
    singleton_ids=st.lists(st_official_id, min_size=0, max_size=2, unique_by=str.upper),
    class_ids=st.lists(st_class_id, min_size=6, max_size=6, unique_by=str.lower),
)
def test_pb04_merge_duplicate_identities_preserves_all_ghsas_and_cves(
    ghsas: list[str],
    cves: list[str],
    singleton_ids: list[str],
    class_ids: list[str],
) -> None:
    """PB-04 (2f19f0a70dd): merge_duplicate_identities preserves every GHSA (including ghsas[1:]) and CVE across a transitive cluster."""
    cluster_union = {x.upper() for x in [*ghsas, *cves]}
    assume(cluster_union.isdisjoint({x.upper() for x in singleton_ids}))

    # Build a transitive chain of cases linking all GHSAs and CVEs via shared bridge IDs
    bridge = cves[0]
    members = []
    for idx, ghsa in enumerate(ghsas):
        extra = [cves[idx]] if idx < len(cves) else []
        members.append(
            _make_public_case(
                case_id=ghsa.upper(),
                class_id=class_ids[idx],
                aliases=[bridge, *extra],
                ir_chain=None,
            )
        )
    if len(cves) > len(ghsas):
        members.append(
            _make_public_case(
                case_id=cves[-1].upper(),
                class_id=class_ids[len(ghsas)],
                aliases=[bridge],
                ir_chain=None,
            )
        )
    singletons = [
        _make_public_case(case_id=sid.upper(), class_id=f"single-{i}", ir_chain=None)
        for i, sid in enumerate(singleton_ids)
    ]

    merged = publish_tp_ledger.merge_duplicate_identities([*members, *singletons])
    assert len(merged) == 1 + len(singletons)

    merged_cluster = next(
        c for c in merged if c["case_id"].upper() in cluster_union
    )
    preserved = {merged_cluster["case_id"].upper()} | {
        a.upper()
        for a in merged_cluster["aliases"]
        if publish_tp_ledger.is_official_id(a)
    }
    assert preserved == cluster_union
    assert merged_cluster["case_id"].upper() not in {
        a.upper() for a in merged_cluster["aliases"]
    }
    assert publish_tp_ledger.GHSA_RE.match(merged_cluster["case_id"])


@settings(deadline=None, max_examples=40)
@given(
    shared_cve=st_cve_id(),
    canon_shas=st_distinct_shas(min_size=2, max_size=3),
    canon_fix_shas=st_distinct_shas(min_size=1, max_size=2),
    legacy_shas=st_distinct_shas(min_size=1, max_size=2),
    legacy_fix_shas=st_distinct_shas(min_size=1, max_size=2),
    url_only_sha=st_sha40,
    canon_has_chain=st.booleans(),
    class_ids=st.lists(st_class_id, min_size=3, max_size=3, unique_by=str.lower),
    repo=st_repo,
)
def test_pb05_merge_canonical_dominance_permutation_invariance_and_sha_preservation(
    shared_cve: str,
    canon_shas: list[str],
    canon_fix_shas: list[str],
    legacy_shas: list[str],
    legacy_fix_shas: list[str],
    url_only_sha: str,
    canon_has_chain: bool,
    class_ids: list[str],
    repo: str,
) -> None:
    """PB-05 (2f35aadcf3c, b92882773a6): Canonical subset dominates ir_chain/code_evidence/SHAs regardless of permutation, and URLs never clobber SHA sets."""
    assume(not publish_tp_ledger.sha_overlap([url_only_sha], canon_shas))
    assume(not publish_tp_ledger.sha_overlap([url_only_sha], canon_fix_shas))

    canon_chain = (
        _make_ir_chain(candidate_shas=canon_shas, fix_shas=canon_fix_shas, original_sha="c" * 40)
        if canon_has_chain
        else None
    )
    legacy_chain = _make_ir_chain(
        candidate_shas=legacy_shas, fix_shas=legacy_fix_shas, original_sha="d" * 40
    )

    canonical_case = _make_public_case(
        case_id=shared_cve.upper(),
        class_id=class_ids[0],
        repo=repo,
        cand_shas=canon_shas,
        fix_shas=canon_fix_shas,
        gates={k: "UNKNOWN" for k in GATE_KEYS},
        ir_chain=canon_chain,
        contribution_class="AI_INCOMPLETE_REMEDIATION" if canon_has_chain else "AI_DIRECT_ROOT",
    )
    # Give canonical code_evidence URLs pointing at a completely different SHA to test SHA-set preservation
    canonical_case["code_evidence"]["candidate_url"] = f"https://github.com/{repo}/commit/{url_only_sha}"
    canonical_case["code_evidence"]["fix_url"] = f"https://github.com/{repo}/commit/{url_only_sha}"

    legacy_1 = _make_public_case(
        case_id=shared_cve.upper(),
        class_id=class_ids[1],
        repo=repo,
        cand_shas=legacy_shas,
        fix_shas=legacy_fix_shas,
        gates={k: "PASS" for k in GATE_KEYS},
        ir_chain=legacy_chain,
        contribution_class="AI_INCOMPLETE_REMEDIATION",
    )
    legacy_2 = _make_public_case(
        case_id=shared_cve.upper(),
        class_id=class_ids[2],
        repo=repo,
        cand_shas=legacy_shas,
        fix_shas=legacy_fix_shas,
        gates={k: "PASS" for k in GATE_KEYS},
        ir_chain=None,
    )

    results = []
    for perm in itertools.permutations([canonical_case, legacy_1, legacy_2]):
        merged = publish_tp_ledger.merge_duplicate_identities(
            [deepcopy(x) for x in perm], canonical_class_ids={class_ids[0]}
        )
        assert len(merged) == 1
        out = merged[0]
        assert out["class_id"] == class_ids[0]
        assert out["ir_chain"] == canon_chain
        assert out["code_evidence"] == canonical_case["code_evidence"]
        assert out["candidate_set"] == publish_tp_ledger.unique(canon_shas)
        assert out["minimum_fix_set"] == publish_tp_ledger.unique(canon_fix_shas)
        assert out["ai_provenance"]["candidate_count"] == len(out["candidate_set"])
        assert out["ai_provenance"]["named_candidate_count"] == len(out["candidate_set"])
        results.append(out)

    # All permutations yield identical output
    for other in results[1:]:
        assert other == results[0]

    # Without canonical_class_ids, winner's SHA sets are still preserved verbatim (not overwritten by URL)
    legacy_1_stale_url = deepcopy(legacy_1)
    legacy_1_stale_url["code_evidence"]["candidate_url"] = f"https://github.com/{repo}/commit/{url_only_sha}"
    legacy_1_stale_url["code_evidence"]["fix_url"] = f"https://github.com/{repo}/commit/{url_only_sha}"
    merged_nc = publish_tp_ledger.merge_duplicate_identities([legacy_1_stale_url, deepcopy(legacy_2)])
    assert len(merged_nc) == 1
    assert merged_nc[0]["candidate_set"] == publish_tp_ledger.unique(legacy_shas)
    assert merged_nc[0]["minimum_fix_set"] == publish_tp_ledger.unique(legacy_fix_shas)
    assert merged_nc[0]["ai_provenance"]["candidate_count"] == len(merged_nc[0]["candidate_set"])
    assert merged_nc[0]["ai_provenance"]["named_candidate_count"] == len(merged_nc[0]["candidate_set"])


@settings(deadline=None, max_examples=50)
@given(
    ghsas=st.lists(st_ghsa_id(), min_size=2, max_size=4, unique_by=str.upper),
    cves=st.lists(st_cve_id(), min_size=2, max_size=4, unique_by=str.upper),
    shared_cand=st_sha40,
    shared_fix=st_sha40,
    pub_date=st_date,
)
def test_pb06_cross_type_ghsa_cve_duplicate_and_shared_sha_independence(
    ghsas: list[str],
    cves: list[str],
    shared_cand: str,
    shared_fix: str,
    pub_date: str,
) -> None:
    """PB-06 (320d041a317): Mapped GHSA<->CVE duplicates trigger 'claimed by both', while distinct unmapped IDs sharing SHAs do not."""
    mapped_ghsa, unmapped_ghsa = ghsas[0].upper(), ghsas[1].upper()
    mapped_cve, unmapped_cve = cves[0].upper(), cves[1].upper()
    alias_map = {mapped_ghsa: mapped_cve, mapped_cve: mapped_ghsa}

    with patch.object(publish_tp_ledger, "_ENTITY_ALIASES", alias_map):
        assert mapped_cve in publish_tp_ledger.expand_entity_ids([mapped_ghsa])
        assert mapped_ghsa in publish_tp_ledger.expand_entity_ids([mapped_cve])

        dates = {
            mapped_ghsa: pub_date,
            mapped_cve: pub_date,
            unmapped_ghsa: pub_date,
            unmapped_cve: pub_date,
        }
        # Opposite sides of mapped GHSA<->CVE with completely different SHAs must fail
        case_a = _make_public_case(
            case_id=mapped_ghsa, class_id="alias-a", cand_shas=["1" * 40], fix_shas=["2" * 40], published_at=pub_date
        )
        case_b = _make_public_case(
            case_id=mapped_cve, class_id="alias-b", cand_shas=["3" * 40], fix_shas=["4" * 40], published_at=pub_date
        )
        errs_dup = publish_tp_ledger.publication_errors([case_a, case_b], dates=dates)
        assert any("claimed by both" in err for err in errs_dup)

        # Distinct unmapped IDs sharing exact same candidate & fix SHAs must NOT trigger duplicate claim
        case_c = _make_public_case(
            case_id=unmapped_ghsa,
            class_id="alias-c",
            cand_shas=[shared_cand],
            fix_shas=[shared_fix],
            published_at=pub_date,
        )
        case_d = _make_public_case(
            case_id=unmapped_cve,
            class_id="alias-d",
            cand_shas=[shared_cand],
            fix_shas=[shared_fix],
            published_at=pub_date,
        )
        errs_shared_sha = publish_tp_ledger.publication_errors([case_c, case_d], dates=dates)
        assert not any("claimed by both" in err for err in errs_shared_sha)


@settings(deadline=None, max_examples=50)
@given(
    ghsas=st.lists(st_ghsa_id(), min_size=2, max_size=5, unique_by=str.upper),
    verified_flags=st.lists(st.booleans(), min_size=4, max_size=4),
    case_mask=st.integers(min_value=0, max_value=(1 << 20) - 1),
    class_id=st_class_id,
    pub_date=st_date,
)
def test_pb07_adjudicated_multi_ghsa_aliases_and_cross_case_uniqueness(
    ghsas: list[str],
    verified_flags: list[bool],
    case_mask: int,
    class_id: str,
    pub_date: str,
) -> None:
    """PB-07 (f23509c17dd, 859ddb910d7): Extra GHSAs are permitted iff declared in overrides aliases_extra, while cross-case duplicates still fail."""
    primary = ghsas[0].upper()
    extras = [g.upper() for g in ghsas[1:]]
    verified = [
        _perturb_case(g, case_mask)
        for g, flag in zip(extras, verified_flags)
        if flag
    ]
    verified_upper = {v.upper() for v in verified}
    has_unverified = any(g not in verified_upper for g in extras)

    overrides = {"cases": {class_id: {"aliases_extra": verified}}}
    case = _make_public_case(
        case_id=primary,
        class_id=class_id,
        aliases=[_perturb_case(g, case_mask >> 2) for g in extras],
        published_at=pub_date,
    )
    dates = {primary: pub_date}

    pub_errs = publish_tp_ledger.publication_errors([case], dates=dates, overrides=overrides)
    assert any("multiple GHSAs" in e for e in pub_errs) is has_unverified

    projected = site_preflight.project_public_case(deepcopy(case))
    preflight_errs, _, _ = _eval_preflight_offline([projected], publication_overrides=overrides)
    assert any("multiple GHSAs" in e for e in preflight_errs) is has_unverified

    # Cross-case collision on an explicitly verified extra GHSA must STILL fail both gates
    if verified:
        shared_extra = verified[0].upper()
        other = _make_public_case(
            case_id=shared_extra,
            class_id="alias-other999",
            published_at=pub_date,
        )
        pub_errs_dup = publish_tp_ledger.publication_errors(
            [case, other], dates=dates, overrides=overrides
        )
        assert any("claimed by both" in e for e in pub_errs_dup)

        projected_other = site_preflight.project_public_case(deepcopy(other))
        pre_errs_dup, _, _ = _eval_preflight_offline(
            [projected, projected_other], publication_overrides=overrides
        )
        assert any("claimed by both" in e for e in pre_errs_dup)


@settings(deadline=None, max_examples=50)
@given(
    new_ids=st.lists(st_official_id, min_size=1, max_size=3, unique_by=str.upper),
    stale_ids=st.lists(st_official_id, min_size=1, max_size=3, unique_by=str.upper),
    drop_stale=st.booleans(),
    same_repo=st.booleans(),
    class_id=st_class_id,
    repo=st_repo,
    other_repo=st_repo,
)
def test_pb08_find_cached_blocks_dropped_by_class_resurrection(
    new_ids: list[str],
    stale_ids: list[str],
    drop_stale: bool,
    same_repo: bool,
    class_id: str,
    repo: str,
    other_repo: str,
) -> None:
    """PB-08 (a8f62f440db): find_cached refuses by_class fallback whenever stale cached official IDs intersect dropped_ids."""
    assume({x.upper() for x in new_ids}.isdisjoint({x.upper() for x in stale_ids}))
    assume(repo.lower() != other_repo.lower())

    stale_entry = {
        "case_id": stale_ids[0].upper(),
        "aliases": [s.upper() for s in stale_ids[1:]],
        "repository": repo if same_repo else other_repo,
    }
    by_class = {class_id.upper(): stale_entry}
    new_ghsas = [x for x in new_ids if publish_tp_ledger.GHSA_RE.match(x)]
    new_cves = [x for x in new_ids if publish_tp_ledger.CVE_RE.match(x)]
    dropped_ids = {stale_ids[-1].upper()} if drop_stale else set()

    hit, is_official = publish_tp_ledger.find_cached(
        new_ghsas, new_cves, [], class_id, repo, {}, by_class, dropped_ids=dropped_ids
    )
    assert is_official is False
    if drop_stale or not same_repo:
        assert hit is None
    else:
        assert hit is stale_entry


@settings(deadline=None, max_examples=60)
@given(
    case_id=st_official_id,
    alias_ids=st.lists(st.one_of(st_ghsa_id(), st_cve_id(), st_class_id), min_size=0, max_size=6),
    extra_originals=st.lists(st_official_id, min_size=0, max_size=3),
    orig_flags=st.lists(st.booleans(), min_size=7, max_size=7),
    case_mask=st.integers(min_value=0, max_value=(1 << 20) - 1),
)
def test_pb09_drop_original_aliases_strips_originals_preserves_own_cve_and_idempotent(
    case_id: str,
    alias_ids: list[str],
    extra_originals: list[str],
    orig_flags: list[bool],
    case_mask: int,
) -> None:
    """PB-09 (df3bc95598c): drop_original_aliases removes original_advisory_ids while keeping case_id, non-original CVEs (or cves[0]), and is idempotent."""
    all_ids = [case_id, *alias_ids]
    originals = [
        _perturb_case(item, case_mask)
        for item, take in zip(all_ids, orig_flags)
        if take
    ] + [_perturb_case(item, case_mask >> 3) for item in extra_originals]
    orig_upper = {o.upper() for o in originals}

    case = {
        "case_id": case_id,
        "aliases": list(alias_ids),
        "ir_chain": {"original_advisory_ids": originals},
    }
    first = publish_tp_ledger.drop_original_aliases(deepcopy(case))
    second = publish_tp_ledger.drop_original_aliases(deepcopy(first))
    assert second["aliases"] == first["aliases"]

    if not orig_upper:
        assert first["aliases"] == alias_ids
        return

    cves_in_case = [x for x in all_ids if publish_tp_ledger.CVE_RE.match(str(x))]
    non_orig_cves = [x for x in cves_in_case if x.upper() not in orig_upper]
    remaining_upper = [x.upper() for x in first["aliases"]]

    # (1) Every non-CVE alias in original (and != case_id) is removed
    for item in first["aliases"]:
        if not publish_tp_ledger.CVE_RE.match(str(item)) and item.upper() != case_id.upper():
            assert item.upper() not in orig_upper

    # (2) & (3) CVE retention rule
    if non_orig_cves:
        for cve in alias_ids:
            if publish_tp_ledger.CVE_RE.match(str(cve)):
                if cve.upper() not in orig_upper:
                    assert cve.upper() in remaining_upper
                elif cve.upper() != case_id.upper():
                    assert cve.upper() not in remaining_upper
    elif cves_in_case:
        first_cve = cves_in_case[0]
        if first_cve in alias_ids:
            assert first_cve.upper() in remaining_upper


@settings(deadline=None, max_examples=60)
@given(
    status=st.sampled_from(sorted(ledger_store.ALL_STATUSES)),
    legacy_keys=st.lists(
        st.sampled_from(["round6_research", "round11_research", "squash_audit", "partial_wave", "blocked535"]),
        max_size=4,
        unique=True,
    ),
    mode=st.sampled_from(["absent", "invalid", "mismatch", "valid"]),
    bad_val=st.sampled_from([None, {}, [], "", "stale", 0, 42, True]),
    other_status=st.sampled_from(sorted(ledger_store.ALL_STATUSES)),
    class_id=st_class_id,
)
def test_pb10_research_records_strict_causal_research_only(
    status: str,
    legacy_keys: list[str],
    mode: str,
    bad_val: object,
    other_status: str,
    class_id: str,
) -> None:
    """PB-10 (b6a1ad6b6b6, b92882773a6, 488835c5253): research_records reads only causal_research, ignores legacy containers, and raises on invalid/mismatched records."""
    row: dict = {"class_id": class_id, "status": status}
    for key in legacy_keys:
        row[key] = {"verdict": status, "case_id": "GHSA-9999-9999-9999"}

    if mode == "absent":
        assert publish_tp_ledger.research_records(row) == []
    elif mode == "invalid":
        row["causal_research"] = bad_val
        with pytest.raises(ValueError, match="causal_research"):
            publish_tp_ledger.research_records(row)
    elif mode == "mismatch":
        assume(other_status != status)
        row["causal_research"] = {"verdict": other_status, "case_id": "CVE-2026-10001"}
        with pytest.raises(ValueError, match="verdict must match status"):
            publish_tp_ledger.research_records(row)
    else:
        canonical = {"verdict": status, "case_id": "CVE-2026-10002"}
        row["causal_research"] = canonical
        assert publish_tp_ledger.research_records(row) == [canonical]


@settings(deadline=None, max_examples=50)
@given(
    key=st.text(alphabet="abcdefghijklmnopqrstuvwxyz_", min_size=1, max_size=12),
    falsy_val=st.sampled_from([None, "", [], {}, 0, False]),
    fallback=st.text(alphabet="abcdefghijklmnopqrstuvwxyz", min_size=3, max_size=15),
    present=st.booleans(),
    use_clean=st.booleans(),
)
def test_pb11_ledger_value_presence_over_truthiness(
    key: str, falsy_val: object, fallback: str, present: bool, use_clean: bool
) -> None:
    """PB-11 (8f09a64e295, b92882773a6, f998c98e0e3): ledger_value keys on membership, never falling back when a canonical key holds a falsy value."""
    row = {key: falsy_val} if present else {}
    clean = (lambda v: f"cleaned:{v!r}") if use_clean else None
    result = publish_tp_ledger.ledger_value(row, key, fallback, clean=clean)
    if present:
        expected = clean(falsy_val) if clean else falsy_val
        assert result == expected
        assert result != fallback
    else:
        assert result == fallback


@settings(deadline=None, max_examples=50)
@given(
    cleared_fields=st.sets(
        st.sampled_from([
            "description",
            "mechanism",
            "vulnerable_release",
            "fixed_release",
            "unpatched",
            "candidate_sources",
            "candidate_fix_edges",
            "candidate_set",
            "carrier_set",
            "minimum_fix_set",
            "code_evidence",
        ]),
        min_size=1,
    ),
    use_empty_container=st.booleans(),
    oid=st_cve_id(),
    class_id=st_class_id,
    repo=st_repo,
)
def test_pb11_build_case_empty_canonical_fields_never_resurrect_stale_overlays(
    cleared_fields: set[str],
    use_empty_container: bool,
    oid: str,
    class_id: str,
    repo: str,
) -> None:
    """PB-11 (8f09a64e295, b92882773a6, f998c98e0e3): Explicitly cleared canonical ledger fields never resurrect stale cached or override values."""
    stale_sha_c = "1" * 40
    stale_sha_f = "2" * 40
    stale_sha_k = "3" * 40
    stale_prose = "Stale cached prose describes a withdrawn vulnerability mechanism."
    stale_override_prose = "Stale override prose describes a superseded vulnerability mechanism."
    stale_evidence = {
        "summary": "Stale generated evidence summary must not reappear.",
        "display_hunks": [
            {"role": "candidate", "file": "stale.py", "code": "+stale()", "annotation": "Stale hunk note."}
        ],
    }
    stale_unpatched = {
        "confirmed": True,
        "reason": "Stale unpatched reason.",
        "potential_fix": {"approach": "Stale approach", "rationale": "Stale rationale"},
    }
    cached = _make_public_case(
        case_id=oid,
        class_id=class_id,
        repo=repo,
        cand_shas=[stale_sha_c],
        fix_shas=[stale_sha_f],
    )
    cached.update({
        "description": stale_prose,
        "mechanism": stale_prose,
        "carrier_set": [stale_sha_k],
        "vulnerable_release": {"version": "0.1.0-stale"},
        "fixed_release": {"version": "0.1.1-stale"},
        "code_evidence": stale_evidence,
    })
    override_spec = {
        "description": stale_override_prose,
        "mechanism": stale_override_prose,
        "vulnerable_release": {"version": "0.2.0-override"},
        "fixed_release": {"version": "0.2.1-override"},
        "candidate_sources": [{"sha": stale_sha_c, "repository": repo}],
        "candidate_fix_edges": [{"from": stale_sha_c, "to": stale_sha_f}],
        "candidate_set": [stale_sha_c],
        "carrier_set": [stale_sha_k],
        "minimum_fix_set": [stale_sha_f],
    }

    row = _make_ledger_row(
        class_id=class_id,
        advisory_ids=[oid],
        repo=repo,
        intro_sha="a" * 40,
        fix_sha="b" * 40,
        extra_rec={
            "carrier_sha": "c" * 40,
            "candidate_fix_edges": [{"from": "a" * 40, "to": "b" * 40}],
            "unpatched": stale_unpatched,
        },
    )
    for field_name in cleared_fields:
        if field_name in ("description", "mechanism"):
            row[field_name] = "" if use_empty_container else None
        elif field_name in ("candidate_set", "carrier_set", "minimum_fix_set", "candidate_sources", "candidate_fix_edges"):
            row[field_name] = [] if use_empty_container else None
        else:
            row[field_name] = None

    overlays = publish_tp_ledger.Overlays(
        official={oid: cached},
        overrides={"cases": {class_id: override_spec}},
        generated_evidence={oid: stale_evidence},
        unpatched_fixes={oid: stale_unpatched},
    )
    case = publish_tp_ledger.build_case(row, overlays)

    for field_name in cleared_fields:
        if field_name in ("description", "mechanism", "vulnerable_release", "fixed_release", "unpatched", "code_evidence"):
            assert case.get(field_name) is None, f"{field_name} resurrected {case.get(field_name)!r}"
        elif field_name in ("candidate_set", "carrier_set", "minimum_fix_set"):
            assert case.get(field_name) == [], f"{field_name} resurrected {case.get(field_name)!r}"
        elif field_name in ("candidate_sources", "candidate_fix_edges"):
            assert field_name not in case, f"{field_name} resurrected {case.get(field_name)!r}"


@settings(deadline=None, max_examples=40)
@given(
    bad_ev=st.sampled_from([[], "", 0, False]),
    oid=st_cve_id(),
    class_id=st_class_id,
)
def test_pb11_build_case_rejects_falsy_non_dict_code_evidence(
    bad_ev: object, oid: str, class_id: str
) -> None:
    """PB-11 (8f09a64e295): build_case raises ValueError when canonical row['code_evidence'] is a falsy non-dict non-None value."""
    row = _make_ledger_row(
        class_id=class_id,
        advisory_ids=[oid],
        extra_row={"code_evidence": bad_ev},
    )
    with pytest.raises(ValueError, match="code_evidence must be an object or null"):
        publish_tp_ledger.build_case(row, publish_tp_ledger.Overlays())


@pytest.mark.xfail(
    strict=True,
    raises=AttributeError,
    reason=(
        "Latent bug in scripts/publish_tp_ledger.py:1601: "
        "(row.get('code_evidence') or {}).get('ai_marker') raises AttributeError on "
        "truthy non-dict code_evidence before reaching the ValueError guard at line 1632."
    ),
)
@settings(deadline=None, max_examples=40)
@given(
    bad_ev=st.one_of(
        st.lists(st.integers(), min_size=1, max_size=3),
        st.text(min_size=1, max_size=20),
        st.integers().filter(lambda x: x != 0),
        st.just(True),
    ),
    oid=st_cve_id(),
    class_id=st_class_id,
)
def test_pb11_build_case_rejects_truthy_non_dict_code_evidence(
    bad_ev: object, oid: str, class_id: str
) -> None:
    """PB-11 (8f09a64e295): build_case should raise ValueError (not AttributeError) for truthy non-dict row['code_evidence']."""
    row = _make_ledger_row(
        class_id=class_id,
        advisory_ids=[oid],
        extra_row={"code_evidence": bad_ev},
    )
    with pytest.raises(ValueError, match="code_evidence must be an object or null"):
        publish_tp_ledger.build_case(row, publish_tp_ledger.Overlays())


@settings(deadline=None, max_examples=50)
@given(
    canonical_repo=st.one_of(st.none(), st.just(""), st_repo),
    override_repo=st_repo,
    same_casefold=st.booleans(),
    case_mask=st.integers(min_value=0, max_value=(1 << 20) - 1),
    language=st.one_of(st.none(), st.sampled_from(["Python", "TypeScript", "Go", "Rust"])),
    class_id=st_class_id,
)
def test_pb12_apply_case_overrides_canonical_repo_precedence(
    canonical_repo: str | None,
    override_repo: str,
    same_casefold: bool,
    case_mask: int,
    language: str | None,
    class_id: str,
) -> None:
    """PB-12 (f998c98e0e3): apply_case_overrides keeps canonical row['repo'] when non-empty and distinct from override repository."""
    if same_casefold and canonical_repo:
        override_repo = _perturb_case(canonical_repo, case_mask)

    case = _make_public_case(case_id="CVE-2026-10001", class_id=class_id, repo="initial/repo")
    row = {"class_id": class_id}
    if canonical_repo is not None:
        row["repo"] = canonical_repo
    spec: dict = {"repository": override_repo}
    if language:
        spec["language"] = language

    updated = publish_tp_ledger.apply_case_overrides(
        case, row, None, {"cases": {class_id: spec}}
    )
    if canonical_repo and canonical_repo.casefold() != override_repo.casefold():
        expected_repo = canonical_repo
    else:
        expected_repo = override_repo

    assert updated["repository"] == expected_repo
    assert updated["repository_metadata"]["full_name"] == expected_repo
    if language:
        assert updated["repository_metadata"]["language"] == language


@settings(deadline=None, max_examples=50)
@given(
    shas=st_distinct_shas(min_size=8, max_size=8),
    mode=st.sampled_from(["explicit_none", "explicit_empty", "explicit_new_chain", "scope_non_ir", "scope_ir"]),
    non_ir_scope=st.sampled_from([
        k for k, v in publish_tp_ledger.SCOPE_TO_CLASS.items() if v != "AI_INCOMPLETE_REMEDIATION"
    ]),
    ir_scope=st.sampled_from([
        k for k, v in publish_tp_ledger.SCOPE_TO_CLASS.items() if v == "AI_INCOMPLETE_REMEDIATION"
    ]),
    oid=st_cve_id(),
    class_id=st_class_id,
    repo=st_repo,
)
def test_pb13_rejected_or_replaced_ir_chain_blocks_cached_chain_and_shas(
    shas: list[str],
    mode: str,
    non_ir_scope: str,
    ir_scope: str,
    oid: str,
    class_id: str,
    repo: str,
) -> None:
    """PB-13 (b92882773a6, f998c98e0e3): Rejected or replaced ir_chain blocks cached legacy chains, SHAs, and evidence URLs."""
    rec_c, rec_f, leg_c, leg_f, leg_url_c, leg_url_f, new_c, new_f = shas
    legacy_chain = _make_ir_chain(candidate_shas=[leg_c], fix_shas=[leg_f], original_sha="0" * 40)
    new_chain = _make_ir_chain(candidate_shas=[new_c], fix_shas=[new_f], original_sha="f" * 40)
    legacy_evidence = {
        "candidate_url": f"https://github.com/{repo}/commit/{leg_url_c}",
        "fix_url": f"https://github.com/{repo}/commit/{leg_url_f}",
    }
    cached = _make_public_case(
        case_id=oid,
        class_id=class_id,
        repo=repo,
        cand_shas=[leg_c],
        fix_shas=[leg_f],
        ir_chain=legacy_chain,
        contribution_class="AI_INCOMPLETE_REMEDIATION",
    )
    cached["code_evidence"] = legacy_evidence

    extra_row: dict = {}
    if mode == "explicit_none":
        extra_row["ir_chain"] = None
    elif mode == "explicit_empty":
        extra_row["ir_chain"] = {}
    elif mode == "explicit_new_chain":
        extra_row["ir_chain"] = new_chain
    elif mode == "scope_non_ir":
        extra_row["site_scope"] = non_ir_scope
    else:
        extra_row["site_scope"] = ir_scope

    row = _make_ledger_row(
        class_id=class_id,
        advisory_ids=[oid],
        repo=repo,
        intro_sha=rec_c,
        fix_sha=rec_f,
        extra_row=extra_row,
    )
    chain_res = publish_tp_ledger.ir_chain_of(row, legacy_chain)
    cands, fixes = publish_tp_ledger.public_shas(row["causal_research"], cached, legacy_evidence, row)
    legacy_sha_bag = {leg_c, leg_f, leg_url_c, leg_url_f}

    if mode in ("explicit_none", "explicit_empty", "scope_non_ir"):
        assert chain_res is None
        assert set(cands).isdisjoint(legacy_sha_bag)
        assert set(fixes).isdisjoint(legacy_sha_bag)
        assert cands == [rec_c] and fixes == [rec_f]
    elif mode == "explicit_new_chain":
        assert chain_res == publish_tp_ledger.normalize_ir_chain(new_chain)
        assert set(cands).isdisjoint(legacy_sha_bag)
        assert set(fixes).isdisjoint(legacy_sha_bag)
        assert cands == [new_c] and fixes == [new_f]
    else:
        assert chain_res == publish_tp_ledger.normalize_ir_chain(legacy_chain)
        assert cands == [leg_c] and fixes == [leg_f]


@settings(deadline=None, max_examples=50)
@given(
    shas=st_distinct_shas(min_size=10, max_size=10),
    n_row_c=st.integers(min_value=0, max_value=3),
    n_row_f=st.integers(min_value=0, max_value=2),
    set_row_c=st.booleans(),
    set_row_f=st.booleans(),
    clear_row_ev=st.sampled_from(["omit", "none", "empty_dict"]),
    repo=st_repo,
)
def test_pb14_public_shas_explicit_row_sets_and_code_evidence_precedence(
    shas: list[str],
    n_row_c: int,
    n_row_f: int,
    set_row_c: bool,
    set_row_f: bool,
    clear_row_ev: str,
    repo: str,
) -> None:
    """PB-14 (0df0582f871, a8f62f440db, f998c98e0e3, b92882773a6): Explicit row SHA sets and explicit empty row['code_evidence'] override cached/evidence/IR SHAs."""
    row_c = shas[0:n_row_c]
    row_f = shas[3:3 + n_row_f]
    rec_c, rec_f, cached_c, cached_f, url_c = shas[5:10]

    rec = {"introducer_sha": rec_c, "fix_sha": rec_f}
    cached = {
        "candidate_set": [cached_c],
        "minimum_fix_set": [cached_f],
        "code_evidence": {
            "candidate_url": f"https://github.com/{repo}/commit/{url_c}",
            "fix_url": f"https://github.com/{repo}/commit/{cached_f}",
        },
    }
    row: dict = {}
    if set_row_c:
        row["candidate_set"] = row_c
    if set_row_f:
        row["minimum_fix_set"] = row_f
    if clear_row_ev == "none":
        row["code_evidence"] = None
    elif clear_row_ev == "empty_dict":
        row["code_evidence"] = {}

    cands, fixes = publish_tp_ledger.public_shas(rec, cached, None, row)
    if set_row_c:
        assert cands == publish_tp_ledger.unique(row_c)
    elif clear_row_ev != "omit":
        # Cached code_evidence URL must never be consulted when "code_evidence" in row
        assert cands == [rec_c]
    if set_row_f:
        assert fixes == publish_tp_ledger.unique(row_f)
    elif clear_row_ev != "omit":
        assert fixes == [rec_f]


@settings(deadline=None, max_examples=50)
@given(
    shas=st_distinct_shas(min_size=7, max_size=7),
    overlap_cand_idx=st.one_of(st.none(), st.integers(min_value=0, max_value=2)),
    overlap_fix_idx=st.one_of(st.none(), st.integers(min_value=0, max_value=1)),
    prefix_len=st.integers(min_value=7, max_value=40),
    repo=st_repo,
)
def test_pb14_public_shas_evidence_url_overlap_preserves_multicommit_sets(
    shas: list[str],
    overlap_cand_idx: int | None,
    overlap_fix_idx: int | None,
    prefix_len: int,
    repo: str,
) -> None:
    """PB-14 (0df0582f871, a8f62f440db, f998c98e0e3, b92882773a6): Overlapping evidence URL preserves multi-commit SHA sets; non-overlapping new evidence URL replaces them."""
    rec_cands = shas[0:3]
    rec_fixes = shas[3:5]
    new_url_c, new_url_f = shas[5], shas[6]

    ev_c_sha = rec_cands[overlap_cand_idx][:prefix_len] if overlap_cand_idx is not None else new_url_c
    ev_f_sha = rec_fixes[overlap_fix_idx][:prefix_len] if overlap_fix_idx is not None else new_url_f

    rec = {"introducer_shas": rec_cands, "fix_sha": rec_fixes[0], "direct_fix_sha": rec_fixes[1]}
    # Stale cached evidence uses different URLs that must be ignored because new evidence is passed
    cached = {
        "code_evidence": {
            "candidate_url": f"https://github.com/{repo}/commit/{'0' * 40}",
            "fix_url": f"https://github.com/{repo}/commit/{'f' * 40}",
        }
    }
    evidence = {
        "candidate_url": f"https://github.com/{repo}/commit/{ev_c_sha}",
        "fix_url": f"https://github.com/{repo}/commit/{ev_f_sha}",
    }

    cands, fixes = publish_tp_ledger.public_shas(rec, cached, evidence, row={})
    if overlap_cand_idx is not None:
        assert cands == rec_cands
    else:
        assert cands == [new_url_c]
    if overlap_fix_idx is not None:
        assert set(fixes) == set(rec_fixes) and len(fixes) == len(rec_fixes)
    else:
        assert fixes == [new_url_f]


@settings(deadline=None, max_examples=50)
@given(
    top_sha=st.one_of(st.none(), st.just(""), st_sha40),
    nested_sha=st.one_of(st.none(), st_sha40),
    top_author=st.one_of(st.none(), st.just(""), st.text(alphabet="abcde ", min_size=3, max_size=12)),
    nested_author=st.one_of(st.none(), st.text(alphabet="fghij ", min_size=3, max_size=12)),
    unresolved_reason=st.one_of(st.none(), st.just(""), st.text(alphabet="xyz ", min_size=5, max_size=20)),
    orig_commit_reason=st.one_of(st.none(), st.text(alphabet="uvw ", min_size=5, max_size=20)),
    orig_ids=st.lists(st_official_id, max_size=3),
)
def test_pb15_normalize_ir_chain_nested_bic_and_reason_fallback(
    top_sha: str | None,
    nested_sha: str | None,
    top_author: str | None,
    nested_author: str | None,
    unresolved_reason: str | None,
    orig_commit_reason: str | None,
    orig_ids: list[str],
) -> None:
    """PB-15 (3bb66ce1119, 58fa2618269): normalize_ir_chain handles non-dict/empty input and falls back to nested original_introducing_commit and original_introducing_commit_reason."""
    for empty in (None, {}, [], "text", 123):
        assert publish_tp_ledger.normalize_ir_chain(empty) is None

    raw = {
        "original_advisory_ids": list(orig_ids),
        "original_sha": top_sha,
        "original_author_name": top_author,
        "original_introducing_commit": {"sha": nested_sha, "author_name": nested_author},
        "unresolved_reason": unresolved_reason,
        "original_introducing_commit_reason": orig_commit_reason,
    }
    norm = publish_tp_ledger.normalize_ir_chain(raw)
    assert norm is not None
    assert norm["original_sha"] == (top_sha if top_sha else nested_sha)
    assert norm["original_author_name"] == (top_author if top_author else nested_author)
    assert norm["unresolved_reason"] == (unresolved_reason or orig_commit_reason)
    assert norm["original_advisory_ids"] == orig_ids
    raw["original_advisory_ids"].append("CVE-2099-9999")
    assert norm["original_advisory_ids"] == orig_ids


@settings(deadline=None, max_examples=50)
@given(
    shas=st_distinct_shas(min_size=3, max_size=3),
    squash_decomposed=st.booleans(),
    url_matches_introducer=st.booleans(),
    prefix_len=st.integers(min_value=7, max_value=40),
    class_id=st_class_id,
    repo=st_repo,
)
def test_pb15_squash_decomposed_ir_chain_updates_shas_without_mutating_overrides(
    shas: list[str],
    squash_decomposed: bool,
    url_matches_introducer: bool,
    prefix_len: int,
    class_id: str,
    repo: str,
) -> None:
    """PB-15 (3bb66ce1119, 58fa2618269): Squash-decomposed IR chains replace stale squash SHAs with atomic introducer_sha without mutating overrides in place."""
    squash_sha, atomic_sha, unrelated_sha = shas
    ev_sha = atomic_sha[:prefix_len] if url_matches_introducer else unrelated_sha
    chain = _make_ir_chain(candidate_shas=[squash_sha], fix_shas=["b" * 40], original_sha="c" * 40)
    overrides = {"cases": {class_id: {"ir_chain": chain}}}
    overrides_snapshot = deepcopy(overrides)

    case = _make_public_case(case_id="CVE-2026-10001", class_id=class_id, repo=repo, cand_shas=[squash_sha])
    case["code_evidence"]["candidate_url"] = f"https://github.com/{repo}/commit/{ev_sha}"
    row = {"class_id": class_id, "repo": repo}
    rec = {"squash_decomposed": squash_decomposed, "introducer_sha": atomic_sha}

    updated = publish_tp_ledger.apply_case_overrides(case, row, rec, overrides)
    assert overrides == overrides_snapshot
    if squash_decomposed and url_matches_introducer:
        assert updated["ir_chain"]["attempted_remediation"]["candidate_shas"] == [atomic_sha]
    else:
        assert updated["ir_chain"]["attempted_remediation"]["candidate_shas"] == [squash_sha]


# ===========================================================================
# Section B: Classification, AI Attribution, Fix Authorship & Release/Gate Status
# (PB-16 through PB-24)
# ===========================================================================

DECOY_WORDS = (
    "co-authored",
    "author",
    "authored",
    "source",
    "resource",
    "enforce",
    "enforcing",
    "enforced",
    "windows",
    "shadow",
    "dosing",
    "parser",
    "repair",
    "router",
    "module",
    "client",
    "server",
    "handler",
    "format",
    "widget",
    "lookup",
    "buffer",
)


@settings(deadline=None, max_examples=60)
@given(
    words=st.lists(st.sampled_from(DECOY_WORDS), min_size=1, max_size=12),
    sep=st.sampled_from([" ", ", ", "; ", " - ", ". "]),
    case_mask=st.integers(min_value=0, max_value=(1 << 20) - 1),
)
def test_pb16_cause_of_rejects_unanchored_substring_decoys(
    words: list[str], sep: str, case_mask: int
) -> None:
    """PB-16 (db2abfe31f1): cause_of uses word-bounded patterns and returns other_ambiguous on substring decoys like co-authored/source/enforcing/windows."""
    text = _perturb_case(sep.join(words), case_mask)
    assert publish_tp_ledger.cause_of(text) == "other_ambiguous"


@settings(deadline=None, max_examples=60)
@given(
    mapped_cwes=st.lists(st.sampled_from(sorted(publish_tp_ledger.CWE_CAUSE.keys())), min_size=0, max_size=3),
    unmapped_cwes=st.lists(st.sampled_from([915, 999, 1234, 9999]), min_size=0, max_size=2),
    inline_cwes=st.lists(st.sampled_from(sorted(publish_tp_ledger.CWE_CAUSE.keys())), min_size=0, max_size=2),
    frozen=st.one_of(st.none(), st.sampled_from(sorted(publish_tp_ledger.CAUSE_CATEGORIES.keys()))),
    prose_hint=st.sampled_from([
        "benign parser module",
        "SSRF to private networks",
        "path traversal symlink escape",
        "SQL injection via shell exec",
        "missing authentication for admin",
        "denial of service quadratic loop",
        "fail-open schema validation bypass",
    ]),
)
def test_pb16_cause_category_cwe_dominance_and_valid_vocabulary(
    mapped_cwes: list[int],
    unmapped_cwes: list[int],
    inline_cwes: list[int],
    frozen: str | None,
    prose_hint: str,
) -> None:
    """PB-16 (db2abfe31f1): cause_category enforces CWE-derived candidates over contradicting frozen labels and always outputs a valid CAUSE_CATEGORIES key."""
    cwes = [f"CWE-{n}" for n in [*mapped_cwes, *unmapped_cwes]]
    text = prose_hint
    if inline_cwes:
        text += " (CWE-" + "/".join(str(n) for n in inline_cwes) + ")"

    result = publish_tp_ledger.cause_category(cwes, frozen, text)
    assert result in publish_tp_ledger.CAUSE_CATEGORIES

    active_numbers = [*mapped_cwes, *unmapped_cwes] if cwes else inline_cwes
    candidates: list[str] = []
    for num in active_numbers:
        key = publish_tp_ledger.CWE_CAUSE.get(num)
        if key and key not in candidates:
            candidates.append(key)

    guess = publish_tp_ledger.cause_of(text)
    if candidates:
        assert result in candidates
        if frozen in candidates:
            assert result == frozen
        elif guess in candidates:
            assert result == guess
        else:
            assert result == candidates[0]
    else:
        assert result == (frozen or guess)


@settings(deadline=None, max_examples=60)
@given(
    mode=st.sampled_from([
        "direct_incomplete_noun",
        "direct_missed_noun",
        "ir_adj_noun",
        "ir_noun_gap_missed",
        "ir_bypass_remained",
        "explicit_scope",
        "code_flawed",
    ]),
    noun=st.sampled_from(["boundary", "validation", "enforcement", "check", "guard", "parsing", "sanitization"]),
    ir_adj=st.sampled_from(["incomplete", "partial"]),
    ir_noun=st.sampled_from(["fix", "patch", "remediation"]),
    ir_tail=st.sampled_from(["missed", "residual"]),
    gap_len=st.integers(min_value=1, max_value=60),
    scope=st.sampled_from(sorted(publish_tp_ledger.SCOPE_TO_CLASS.keys())),
    status=st.sampled_from(sorted(publish_tp_ledger.TP_STATUSES)),
    case_mask=st.integers(min_value=0, max_value=(1 << 20) - 1),
)
def test_pb17_contribution_class_flaw_origin_and_scope_precedence(
    mode: str,
    noun: str,
    ir_adj: str,
    ir_noun: str,
    ir_tail: str,
    gap_len: int,
    scope: str,
    status: str,
    case_mask: int,
) -> None:
    """PB-17 (9fff16698eb, 488835c5253): Direct flaws mentioning 'incomplete'/'missed' without fix/patch/remediation stay AI_DIRECT_ROOT; genuine IR phrasing and explicit site_scope classify accurately."""
    if mode == "direct_incomplete_noun":
        origin = _perturb_case(f"An incomplete {noun} allowed untrusted input through.", case_mask)
        row = {"status": "AI_ROOT_CAUSE"}
        assert publish_tp_ledger.contribution_class(row, {"flaw_origin": origin}) == "AI_DIRECT_ROOT"
    elif mode == "direct_missed_noun":
        origin = _perturb_case(f"The handler missed {noun} on user parameters.", case_mask)
        row = {"status": "AI_ROOT_CAUSE"}
        assert publish_tp_ledger.contribution_class(row, {"flaw_origin": origin}) == "AI_DIRECT_ROOT"
    elif mode == "ir_adj_noun":
        origin = _perturb_case(f"An {ir_adj} {ir_noun} left the check bypassable.", case_mask)
        row = {"status": "AI_ROOT_CAUSE"}
        assert publish_tp_ledger.contribution_class(row, {"flaw_origin": origin}) == "AI_INCOMPLETE_REMEDIATION"
    elif mode == "ir_noun_gap_missed":
        filler = ("x" * gap_len)
        origin = _perturb_case(f"The {ir_noun} {filler} {ir_tail} edge case.", case_mask)
        row = {"status": "AI_ROOT_CAUSE"}
        assert publish_tp_ledger.contribution_class(row, {"flaw_origin": origin}) == "AI_INCOMPLETE_REMEDIATION"
    elif mode == "ir_bypass_remained":
        origin = _perturb_case("A bypass remained after the earlier commit.", case_mask)
        row = {"status": "AI_ROOT_CAUSE"}
        assert publish_tp_ledger.contribution_class(row, {"flaw_origin": origin}) == "AI_INCOMPLETE_REMEDIATION"
    elif mode == "explicit_scope":
        row = {"status": status, "site_scope": scope}
        rec = {"flaw_origin": "An incomplete fix left a reachable surface."}
        assert publish_tp_ledger.contribution_class(row, rec) == publish_tp_ledger.SCOPE_TO_CLASS[scope]
    else:
        row = {"status": "AI_CODE_FLAWED"}
        rec = {"flaw_origin": "An incomplete fix left a reachable surface."}
        assert publish_tp_ledger.contribution_class(row, rec) == "AI_CODE_FLAWED"


FAMILY_TRIGGER_SAMPLES = (
    ("claude_flow", "Co-Authored-By: claude-flow"),
    ("copilot", "Co-Authored-By: GitHub Copilot"),
    ("cursor", "Generated by Cursor"),
    ("openai_gpt_codex", "Co-Authored-By: Codex"),
    ("claude", "Co-Authored-By: Claude"),
)


@settings(deadline=None, max_examples=60)
@given(
    state=st.sampled_from(["PRESENT", "AI", "ABSENT", "UNKNOWN", "NONE", "", "LIKELY"]),
    case_mask=st.integers(min_value=0, max_value=(1 << 12) - 1),
    ev_as_list=st.booleans(),
    ev_text=st.one_of(
        st.just(""),
        st.just("   "),
        st.sampled_from([sample for _, sample in FAMILY_TRIGGER_SAMPLES]),
    ),
)
def test_pb18_ai_marker_text_tristate_gating(
    state: str, case_mask: int, ev_as_list: bool, ev_text: str
) -> None:
    """PB-18 (dd884632b09, 2f35aadcf3c): ai_marker_text returns None for any dict whose state is not PRESENT/AI even if evidence names an AI tool."""
    cased_state = _perturb_case(state, case_mask)
    marker = {
        "state": cased_state,
        "evidence": ["", ev_text] if ev_as_list else ev_text,
    }
    res = publish_tp_ledger.ai_marker_text(marker)
    if state.upper() not in {"PRESENT", "AI"}:
        assert res is None
    else:
        assert res == (ev_text.strip() or None)


@settings(deadline=None, max_examples=50)
@given(
    marker_mode=st.sampled_from(["absent", "unknown", "generic_present", "family_present"]),
    state_present=st.sampled_from(["PRESENT", "AI", "present", "ai"]),
    target_pair=st.sampled_from(FAMILY_TRIGGER_SAMPLES),
    fix_pair=st.sampled_from(FAMILY_TRIGGER_SAMPLES),
    note_pair=st.sampled_from(FAMILY_TRIGGER_SAMPLES),
    cached_family=st.sampled_from([f for f, _ in FAMILY_TRIGGER_SAMPLES]),
    oid=st_cve_id(),
    class_id=st_class_id,
    repo=st_repo,
)
def test_pb18_canonical_row_provenance_isolated_from_fix_trailers_and_cache(
    marker_mode: str,
    state_present: str,
    target_pair: tuple[str, str],
    fix_pair: tuple[str, str],
    note_pair: tuple[str, str],
    cached_family: str,
    oid: str,
    class_id: str,
    repo: str,
) -> None:
    """PB-18 (dd884632b09, 2f35aadcf3c): Canonical rows derive ai_provenance strictly from row.code_evidence.ai_marker, isolated from fix_ai_marker, notes, and cached provenance."""
    target_family, target_quote = target_pair
    _, fix_quote = fix_pair
    _, note_quote = note_pair

    if marker_mode == "absent":
        marker_dict = {"state": "ABSENT", "quote": f"No {target_quote}", "evidence": [target_quote]}
        expected = (None, "unresolved")
    elif marker_mode == "unknown":
        marker_dict = {"state": "UNKNOWN", "quote": target_quote, "evidence": [target_quote]}
        expected = (None, "unresolved")
    elif marker_mode == "generic_present":
        marker_dict = {"state": state_present, "quote": "Written with an automated coding assistant."}
        expected = (None, "generic")
    else:
        marker_dict = {"state": state_present, "quote": target_quote}
        expected = (target_family, "complete")

    cached = _make_public_case(case_id=oid, class_id=class_id, repo=repo)
    cached["ai_provenance"] = {"family": cached_family, "coverage": "complete"}
    row = _make_ledger_row(
        class_id=class_id,
        advisory_ids=[oid],
        repo=repo,
        extra_rec={
            "ai_marker": {"state": "ABSENT"},
            "fix_ai_marker": {"state": "PRESENT", "quote": fix_quote},
            "disclosure_convention_note": f"Another PR disclosed {note_quote}.",
        },
        extra_row={"code_evidence": {"ai_marker": marker_dict}},
    )
    built = publish_tp_ledger.build_case(
        row, publish_tp_ledger.Overlays(official={oid: cached})
    )
    prov = built["ai_provenance"]
    assert (prov["family"], prov["coverage"]) == expected


@settings(deadline=None, max_examples=60)
@given(
    prefix=st.text(alphabet="abcdefghijklmnopqrstuvwxyz0123456789 :-", max_size=25),
    suffix=st.text(alphabet="abcdefghijklmnopqrstuvwxyz0123456789 :-", max_size=25),
    other_tool=st.sampled_from(["", "claude", "anthropic", "copilot", "cursor", "codex"]),
    variant=st.sampled_from(["claude-flow", "claude flow", "claudeflow"]),
    case_mask=st.integers(min_value=0, max_value=(1 << 16) - 1),
)
def test_pb19_detect_family_claude_flow_precedence(
    prefix: str, suffix: str, other_tool: str, variant: str, case_mask: int
) -> None:
    """PB-19 (9767b95dbf8, a6b2fe6b9a0, df3bc95598c): detect_family always resolves claude-flow/claude flow to claude_flow, never claude."""
    token = _perturb_case(variant, case_mask)
    text = f"{prefix} {other_tool} {token} {suffix}"
    assert publish_tp_ledger.detect_family(text) == "claude_flow"


@settings(deadline=None, max_examples=60)
@given(
    tokens=st.lists(
        st.sampled_from([
            "jules",
            "google_jules",
            "claude-flow",
            "claude flow",
            "claude",
            "anthropic",
            "copilot",
            "cursor",
            "codex",
            "gpt",
            "openai",
            "unknown_ai",
            "agent",
            "devin",
            "",
        ]),
        min_size=0,
        max_size=12,
    ),
    case_mask=st.integers(min_value=0, max_value=(1 << 20) - 1),
    pad_spaces=st.integers(min_value=0, max_value=3),
)
def test_pb19_fix_ai_families_ordering_jules_dedup_and_permutation_invariance(
    tokens: list[str], case_mask: int, pad_spaces: int
) -> None:
    """PB-19 (9767b95dbf8, a6b2fe6b9a0): _fix_ai_families maps jules/google_jules, preserves canonical map order, deduplicates, and ignores unknown tokens."""
    pad = " " * pad_spaces
    raw = ",".join(f"{pad}{_perturb_case(t, case_mask >> (i % 10))}{pad}" for i, t in enumerate(tokens))
    out = publish_tp_ledger._fix_ai_families(raw)

    canonical_order = [fam for fam, _ in publish_tp_ledger._FIX_AI_FAMILY_MAP]
    # No duplicates, strictly follows canonical order
    assert len(out) == len(set(out))
    assert out == [f for f in canonical_order if f in out]
    assert "unknown_ai" not in out and "agent" not in out and "devin" not in out

    norm_tokens = {t.strip().lower() for t in tokens}
    if norm_tokens & {"jules", "google_jules"}:
        assert "google_jules" in out
    if (norm_tokens & {"claude-flow", "claude flow"}) and not (norm_tokens & {"claude", "anthropic"}):
        assert "claude_flow" in out and "claude" not in out

    # Order-invariant and idempotent under duplication of marker text
    reversed_raw = ",".join(reversed(raw.split(","))) if raw else ""
    assert publish_tp_ledger._fix_ai_families(reversed_raw) == out
    assert publish_tp_ledger._fix_ai_families(f"{raw}, {raw}" if raw else "") == out


@settings(deadline=None, max_examples=50)
@given(
    fixes=st_distinct_shas(min_size=1, max_size=4),
    data=st.data(),
)
def test_pb20_derive_fix_authorship_completeness_classification_and_shape(
    fixes: list[str], data: st.DataObject
) -> None:
    """PB-20 (9fff16698eb, a6b2fe6b9a0, 9767b95dbf8): derive_fix_authorship enforces complete per-SHA coverage, valid state, non-blank author, deduped families, and strips per-fix families."""
    per_sha: dict[str, dict] = {}
    all_valid = True
    states_seen: set[str] = set()
    expected_families: list[str] = []

    for sha in fixes:
        include_sha = data.draw(st.booleans())
        if not include_sha:
            all_valid = False
            continue
        key_len = data.draw(st.integers(min_value=7, max_value=40))
        state = data.draw(st.sampled_from(["PRESENT", "ABSENT", "PRESENT", "ABSENT", "UNKNOWN", ""]))
        name = data.draw(st.sampled_from(["Alice Dev", "Bob Maintainer", "   ", ""]))
        marker_tokens = data.draw(
            st.lists(st.sampled_from(["claude", "copilot", "cursor", "jules", "codex"]), max_size=3)
        )
        if state not in ("PRESENT", "ABSENT") or not name.strip():
            all_valid = False
        else:
            states_seen.add(state)
            if state == "PRESENT":
                for fam in publish_tp_ledger._fix_ai_families(", ".join(marker_tokens)):
                    if fam not in expected_families:
                        expected_families.append(fam)
        evidence = [f"fix commit {sha}: author {name} <dev@example.com> 1770000000 +0000"]
        if marker_tokens:
            evidence.append(f"AI marker(s) on fix commit object: {', '.join(marker_tokens)}")
        per_sha[sha[:key_len]] = {"state": state, "evidence": evidence}

    rec = {"fix_ai_marker": {"per_sha": per_sha}}
    res = publish_tp_ledger.derive_fix_authorship(rec, fixes)

    if not all_valid:
        assert res is None
    else:
        assert res is not None
        assert len(res["fixes"]) == len(fixes)
        assert [f["sha"] for f in res["fixes"]] == fixes
        assert all("families" not in f for f in res["fixes"])
        expected_class = (
            "ai_assisted"
            if states_seen == {"PRESENT"}
            else "no_ai_marker"
            if states_seen == {"ABSENT"}
            else "mixed"
        )
        assert res["classification"] == expected_class
        assert res["families"] == expected_families
        assert len(res["families"]) == len(set(res["families"]))


@settings(deadline=None, max_examples=50)
@given(
    fixes=st_distinct_shas(min_size=1, max_size=4),
    extra_sha=st_sha40,
    data=st.data(),
)
def test_pb20_normalize_fix_authorship_rejects_partial_or_empty_authors(
    fixes: list[str], extra_sha: str, data: st.DataObject
) -> None:
    """PB-20 (9fff16698eb, a6b2fe6b9a0, 9767b95dbf8): normalize_fix_authorship returns None whenever valid matched fix records with non-blank authors do not match len(fixes)."""
    assume(not publish_tp_ledger.sha_overlap([extra_sha], fixes))
    records = []
    valid_count = 0
    for sha in fixes:
        keep = data.draw(st.booleans())
        if not keep:
            continue
        has_author = data.draw(st.booleans())
        prefix_len = data.draw(st.integers(min_value=7, max_value=40))
        records.append({
            "sha": sha[:prefix_len],
            "classification": "no_ai_marker",
            "author": {"name": "Maintainer" if has_author else "   ", "email": "m@example.com"},
        })
        if has_author:
            valid_count += 1
    if data.draw(st.booleans()):
        records.append({
            "sha": extra_sha,
            "classification": "no_ai_marker",
            "author": {"name": "Unrelated", "email": "u@example.com"},
        })

    value = {"classification": "no_ai_marker", "families": ["claude", "  "], "fixes": records}
    res = publish_tp_ledger.normalize_fix_authorship(value, fixes)
    if valid_count != len(fixes):
        assert res is None
    else:
        assert res is not None
        assert len(res["fixes"]) == len(fixes)
        assert res["families"] == ["claude"]


@settings(deadline=None, max_examples=40)
@given(
    fix_shas=st_distinct_shas(min_size=1, max_size=2),
    ledger_state=st.sampled_from(["PRESENT", "ABSENT"]),
    oid=st_cve_id(),
    class_id=st_class_id,
    repo=st_repo,
)
def test_pb20_build_case_ledger_fix_authorship_overrides_stale_cache(
    fix_shas: list[str],
    ledger_state: str,
    oid: str,
    class_id: str,
    repo: str,
) -> None:
    """PB-20 (9767b95dbf8): In build_case, valid ledger-derived fix_authorship always overrides stale cached['fix_authorship']."""
    per_sha = {
        sha: {
            "state": ledger_state,
            "evidence": [
                f"fix commit {sha}: author Ledger Author <ledger@example.com> 1770000000 +0000",
                *(["AI marker(s) on fix commit object: jules"] if ledger_state == "PRESENT" else []),
            ],
        }
        for sha in fix_shas
    }
    stale_class = "no_ai_marker" if ledger_state == "PRESENT" else "ai_assisted"
    cached = _make_public_case(case_id=oid, class_id=class_id, repo=repo, fix_shas=fix_shas)
    cached["fix_authorship"] = {
        "classification": stale_class,
        "families": ["cursor"] if stale_class == "ai_assisted" else [],
        "fixes": [
            {
                "sha": sha,
                "classification": stale_class,
                "author": {"name": "Stale Cached Author", "email": "stale@example.com"},
            }
            for sha in fix_shas
        ],
    }
    row = _make_ledger_row(
        class_id=class_id,
        advisory_ids=[oid],
        repo=repo,
        extra_row={"minimum_fix_set": fix_shas},
        extra_rec={"fix_ai_marker": {"per_sha": per_sha}},
    )
    built = publish_tp_ledger.build_case(
        row, publish_tp_ledger.Overlays(official={oid: cached})
    )
    fa = built["fix_authorship"]
    assert fa is not None
    assert fa["classification"] == ("ai_assisted" if ledger_state == "PRESENT" else "no_ai_marker")
    assert all(f["author"]["name"] == "Ledger Author" for f in fa["fixes"])


@settings(deadline=None, max_examples=50)
@given(
    mode=st.sampled_from(["absent", "empty", "missing_key", "extra_key", "bad_val", "unsourced", "valid"]),
    site_tier=st.sampled_from([None, "ALL_GATES_PASS", "TIER_1"]),
    gate_vals=st.lists(st.sampled_from(VALID_GATE_VALUES), min_size=len(GATE_KEYS), max_size=len(GATE_KEYS)),
    bad_gate_val=st.sampled_from(["OK", "TRUE", "SKIP", "pass", ""]),
    drop_key=st.sampled_from(GATE_KEYS),
    oid=st_cve_id(),
    class_id=st_class_id,
    repo=st_repo,
)
def test_pb21_build_case_sourced_gates_validation_and_no_fabrication(
    mode: str,
    site_tier: str | None,
    gate_vals: list[str],
    bad_gate_val: str,
    drop_key: str,
    oid: str,
    class_id: str,
    repo: str,
) -> None:
    """PB-21 (f998c98e0e3, 82f15b0c948): build_case never fabricates PASS gates from site_tier/cache and validates keys, values, and gates_source."""
    cached = _make_public_case(
        case_id=oid, class_id=class_id, repo=repo, gates={k: "PASS" for k in GATE_KEYS}
    )
    overlays = publish_tp_ledger.Overlays(official={oid: cached}, by_class={class_id.upper(): cached})
    valid_gates = dict(zip(GATE_KEYS, gate_vals))

    extra_row: dict = {}
    if site_tier is not None:
        extra_row["site_tier"] = site_tier

    if mode == "absent":
        pass
    elif mode == "empty":
        extra_row["gates"] = {}
    elif mode == "missing_key":
        g = dict(valid_gates)
        del g[drop_key]
        extra_row.update({"gates": g, "gates_source": "audit-pass"})
    elif mode == "extra_key":
        extra_row.update({"gates": {**valid_gates, "invented_gate": "PASS"}, "gates_source": "audit-pass"})
    elif mode == "bad_val":
        extra_row.update({"gates": {**valid_gates, drop_key: bad_gate_val}, "gates_source": "audit-pass"})
    elif mode == "unsourced":
        extra_row.update({"gates": valid_gates, "gates_source": ""})
    else:
        extra_row.update({"gates": valid_gates, "gates_source": "round18-audit"})

    row = _make_ledger_row(class_id=class_id, advisory_ids=[oid], repo=repo, extra_row=extra_row)

    if mode in ("absent", "empty"):
        built = publish_tp_ledger.build_case(row, overlays)
        assert built["gates"] == publish_tp_ledger.DEFAULT_GATES
    elif mode in ("missing_key", "extra_key", "bad_val", "unsourced"):
        with pytest.raises(ValueError, match="invalid or unsourced ledger gates"):
            publish_tp_ledger.build_case(row, overlays)
    else:
        built = publish_tp_ledger.build_case(row, overlays)
        assert built["gates"] == valid_gates
        assert built["gates"] is not row["gates"]


@settings(deadline=None, max_examples=50)
@given(
    valid_entries=st.dictionaries(
        st_official_id,
        st.sampled_from(sorted(publish_tp_ledger.RELEASE_FALLBACK_REASONS)),
        min_size=0,
        max_size=4,
    ),
    inject_bad=st.booleans(),
    bad_id=st_official_id,
    bad_reason=st.text(alphabet="abcdefghijklmnopqrstuvwxyz_", min_size=1, max_size=18).filter(
        lambda s: s not in publish_tp_ledger.RELEASE_FALLBACK_REASONS
    ),
    case_mask=st.integers(min_value=0, max_value=(1 << 20) - 1),
)
def test_pb22_release_fallbacks_validates_reason_vocabulary(
    valid_entries: dict[str, str],
    inject_bad: bool,
    bad_id: str,
    bad_reason: str,
    case_mask: int,
) -> None:
    """PB-22 (a7cdc785fce): _release_fallbacks accepts only RELEASE_FALLBACK_REASONS and raises ValueError on any unknown reason."""
    payload = {
        _perturb_case(k, case_mask): {"reason": r}
        for k, r in valid_entries.items()
    }
    if inject_bad:
        payload[_perturb_case(bad_id, case_mask)] = {"reason": bad_reason}

    with tempfile.TemporaryDirectory() as tmp:
        fb_path = Path(tmp) / "release-fallbacks.json"
        fb_path.write_text(json.dumps(payload), encoding="utf-8")
        with (
            patch.object(publish_tp_ledger, "_release_fallbacks", _ORIG_RELEASE_FALLBACKS),
            patch.object(publish_tp_ledger, "RELEASE_FALLBACKS", fb_path),
        ):
            if inject_bad:
                with pytest.raises(ValueError, match="unknown reason"):
                    publish_tp_ledger._release_fallbacks()
            else:
                loaded = publish_tp_ledger._release_fallbacks()
                assert loaded == {k.upper(): {"reason": r} for k, r in valid_entries.items()}


@settings(deadline=None, max_examples=60)
@given(
    empty_gates=st.booleans(),
    gate_vals=st.lists(st.sampled_from(VALID_GATE_VALUES), min_size=len(GATE_KEYS), max_size=len(GATE_KEYS)),
    has_cand=st.booleans(),
    has_fix=st.booleans(),
    has_vuln_rel=st.booleans(),
    has_fixed_rel=st.booleans(),
    has_fix_auth=st.booleans(),
    ai_cov=st.sampled_from(["complete", "generic", "unresolved"]),
    has_cand_hunk=st.booleans(),
    has_fix_hunk=st.booleans(),
    unpatched_confirmed=st.booleans(),
    fallback_reason=st.one_of(st.none(), st.sampled_from(sorted(publish_tp_ledger.RELEASE_FALLBACK_REASONS))),
    oid=st_cve_id(),
)
def test_pb22_publication_issues_and_status_fail_closed_state_machine(
    empty_gates: bool,
    gate_vals: list[str],
    has_cand: bool,
    has_fix: bool,
    has_vuln_rel: bool,
    has_fixed_rel: bool,
    has_fix_auth: bool,
    ai_cov: str,
    has_cand_hunk: bool,
    has_fix_hunk: bool,
    unpatched_confirmed: bool,
    fallback_reason: str | None,
    oid: str,
) -> None:
    """PB-22 (a7cdc785fce, c7179b5478b, 9767b95dbf8, 9fff16698eb): publication_issues and publication_status implement the exact fail-closed state machine."""
    gates = {} if empty_gates else dict(zip(GATE_KEYS, gate_vals))
    hunks = []
    if has_cand_hunk:
        hunks.append({"role": "candidate", "file": "src/a.py", "code": "+a", "annotation": "Note."})
    if has_fix_hunk:
        hunks.append({"role": "fix", "file": "src/a.py", "code": "+b", "annotation": "Fix note."})

    case = {
        "case_id": oid,
        "aliases": [],
        "gates": gates,
        "candidate_set": ["a" * 40] if has_cand else [],
        "minimum_fix_set": ["b" * 40] if has_fix else [],
        "vulnerable_release": {"version": "1.0.0"} if has_vuln_rel else None,
        "fixed_release": {"version": "1.0.1"} if has_fixed_rel else None,
        "fix_authorship": {"classification": "no_ai_marker", "families": [], "fixes": []} if has_fix_auth else None,
        "ai_provenance": {"coverage": ai_cov},
        "unpatched": {"confirmed": True} if unpatched_confirmed else None,
        "code_evidence": {"display_hunks": hunks},
    }
    fb_map = {oid.upper(): {"reason": fallback_reason}} if fallback_reason else {}

    with patch.object(publish_tp_ledger, "_release_fallbacks", lambda: fb_map):
        issues = publish_tp_ledger.publication_issues(case)
        case["publication_issues"] = issues
        status = publish_tp_ledger.publication_status(case)

        if not unpatched_confirmed and not has_fix_auth:
            assert "missing_fix_authorship" in issues
        else:
            assert "missing_fix_authorship" not in issues

        if fallback_reason and gates.get("release") != "PASS":
            assert f"release_fallback:{fallback_reason}" in issues
            assert status != "confirmed"

        is_provisional = (not gates) or ("UNKNOWN" in gates.values()) or (not has_cand)
        if is_provisional:
            assert status == "provisional"
        elif (not issues) and all(v == "PASS" for v in gates.values()):
            assert status == "confirmed"
        else:
            assert status == "qualified"


@settings(deadline=None, max_examples=60)
@given(
    prose_phrases=st.lists(
        st.sampled_from(["unpatched", "no fix", "no fix released", "never fixed", "vulnerability remains"]),
        min_size=1,
        max_size=4,
    ),
    unpatched_val=st.sampled_from([
        None,
        {},
        {"confirmed": False},
        {"confirmed": "true"},
        {"confirmed": 1},
        {"confirmed": "yes"},
        True,
        "unpatched",
        [],
        {"confirmed": True},
    ]),
)
def test_pb23_is_unpatched_strict_boolean_record_never_prose(
    prose_phrases: list[str], unpatched_val: object
) -> None:
    """PB-23 (859ddb910d7): Both publisher _is_unpatched and preflight is_unpatched require unpatched.confirmed is True, ignoring prose keywords."""
    prose = "The report notes " + " and ".join(prose_phrases) + " in upstream branches."
    case = {
        "case_id": "CVE-2026-10001",
        "aliases": [],
        "mechanism": prose,
        "description": prose,
        "references": [f"https://example.com/{prose_phrases[0]}"],
        "unpatched": unpatched_val,
        "candidate_set": ["a" * 40],
        "minimum_fix_set": [],
        "vulnerable_release": {"version": "1.0.0"},
        "fixed_release": None,
        "fix_authorship": None,
        "ai_provenance": {"coverage": "complete"},
        "code_evidence": {"display_hunks": [{"role": "candidate", "file": "a.py", "code": "+x"}]},
    }
    expected = isinstance(unpatched_val, dict) and unpatched_val.get("confirmed") is True
    assert publish_tp_ledger._is_unpatched(case) is expected
    assert site_preflight.is_unpatched(case) is expected

    issues = publish_tp_ledger.publication_issues(case)
    if expected:
        assert "missing_fix" not in issues
        assert "missing_fixed_release" not in issues
        assert "missing_fix_authorship" not in issues
    else:
        assert "missing_fix" in issues
        assert "missing_fixed_release" in issues
        assert "missing_fix_authorship" in issues


@settings(deadline=None, max_examples=60)
@given(
    case_url=st.one_of(st.none(), st.just(""), st.just("   "), st.just("  https://vendor.example/adv/1  ")),
    ev_url=st.one_of(st.none(), st.just(""), st.just(" \t "), st.just("  https://ev.example/adv/2  ")),
    case_id=st.one_of(st_ghsa_id(), st_cve_id(), st_class_id),
    aliases=st.lists(st.one_of(st_ghsa_id(), st_cve_id(), st_class_id), max_size=4),
)
def test_pb24_advisory_url_of_priority_and_synthesis(
    case_url: str | None,
    ev_url: str | None,
    case_id: str,
    aliases: list[str],
) -> None:
    """PB-24 (9fff16698eb): advisory_url_of follows strict priority: case.advisory_url > code_evidence.advisory_url > first GHSA > first CVE > None."""
    case = {
        "case_id": case_id,
        "aliases": aliases,
        "advisory_url": case_url,
        "code_evidence": {"advisory_url": ev_url},
    }
    ids = publish_tp_ledger.official_ids_of(case)
    first_ghsa = next((x for x in ids if publish_tp_ledger.GHSA_RE.match(x)), None)
    first_cve = next((x for x in ids if publish_tp_ledger.CVE_RE.match(x)), None)

    if (case_url or "").strip():
        expected = case_url.strip()
    elif (ev_url or "").strip():
        expected = ev_url.strip()
    elif first_ghsa:
        expected = f"https://github.com/advisories/{first_ghsa}"
    elif first_cve:
        expected = f"https://www.cve.org/CVERecord?id={first_cve}"
    else:
        expected = None

    assert publish_tp_ledger.advisory_url_of(case) == expected


# ===========================================================================
# Section C: Code Evidence Scrubbing, Display Hunks, Security Fix Context &
# Unpatched Stripping (PB-25 through PB-32)
# ===========================================================================


@settings(deadline=None, max_examples=60)
@given(
    indent=st.sampled_from(["  ", "    ", "        ", "\t  "]),
    cjk_comment=st_cjk_text,
    trailing_ws=st.sampled_from(["", " ", "   ", "\t"]),
    annotation=st.one_of(
        st.just(""),
        st_cjk_text,
        st.just("The AI-assisted change omitted validation on the caller input."),
    ),
    use_raw_hunks=st.booleans(),
    file_path=st_rel_path,
)
def test_pb25_scrub_hunk_and_evidence_preserve_code_verbatim(
    indent: str,
    cjk_comment: str,
    trailing_ws: str,
    annotation: str,
    use_raw_hunks: bool,
    file_path: str,
) -> None:
    """PB-25 (f998c98e0e3, 19f988a2194, db2abfe31f1): _scrub_hunk and scrub_evidence preserve diff code byte-for-byte including indentation, empty parens, trailing spaces, and CJK comments."""
    code = (
        "@@ -1,4 +1,5 @@\n"
        f' describe("x", () => {{{trailing_ws}\n'
        f'+{indent}msg = "{cjk_comment}\u3002";{trailing_ws}\n'
        f"+{indent}fn () => run();{trailing_ws}\n"
        " });"
    )
    hunk = {"role": "candidate", "file": file_path, "code": code, "annotation": annotation}
    scrubbed = publish_tp_ledger._scrub_hunk(hunk, ())
    assert scrubbed["code"] == code

    if use_raw_hunks:
        ev = {
            "summary": "An AI-assisted change left caller input unvalidated.",
            "candidate_hunks": [deepcopy(hunk)],
            "fix_hunks": [],
            "comparison_hunks": [],
        }
    else:
        ev = {
            "summary": "An AI-assisted change left caller input unvalidated.",
            "display_hunks": [deepcopy(hunk)],
        }
    cleaned = publish_tp_ledger.scrub_evidence(ev)
    assert cleaned is not None
    assert len(cleaned["display_hunks"]) == 1
    assert cleaned["display_hunks"][0]["code"] == code


@settings(deadline=None, max_examples=50)
@given(
    use_raw=st.booleans(),
    cand_files=st.lists(st_rel_path, min_size=0, max_size=2, unique=True),
    fix_files_all=st.lists(st_rel_path, min_size=1, max_size=3, unique=True),
    allow_mask=st.lists(st.booleans(), min_size=3, max_size=3),
    has_before_after=st.booleans(),
)
def test_pb26_evidence_pipeline_drops_raw_hunks_and_filters_display_hunks(
    use_raw: bool,
    cand_files: list[str],
    fix_files_all: list[str],
    allow_mask: list[bool],
    has_before_after: bool,
) -> None:
    """PB-26 (7af5505b6b9, 19f988a2194): scrub_evidence drops raw hunk keys; unpatched/fix-context filters prune display_hunks; finalize_evidence strips unavailable_reason iff hunks exist."""
    cand_hunks = [
        {
            "role": "candidate",
            "file": f,
            "code": f"@@ -1 +1 @@\n+unsafe_{i}()",
            "annotation": f"The AI-assisted change introduces unsafe call {i} without validation.",
        }
        for i, f in enumerate(cand_files)
    ]
    fix_hunks = [
        {
            "role": "fix",
            "file": f,
            "code": f"@@ -1 +1 @@\n-unsafe_{i}()\n+safe_{i}()",
            "annotation": f"The patch validates input before invoking safe call {i}.",
        }
        for i, f in enumerate(fix_files_all)
    ]
    ba_hunks = (
        [
            {
                "role": "before_after",
                "file": "src/shared.py",
                "code": "@@ -1 +1 @@\n-old_guard()\n+new_guard()",
                "annotation": "Before and after comparison showing the strengthened boundary guard.",
            }
        ]
        if has_before_after
        else []
    )

    if use_raw:
        ev = {
            "summary": "An AI-assisted change left caller input unvalidated.",
            "unavailable_reason": "temporary fallback note",
            "candidate_hunks": cand_hunks,
            "fix_hunks": fix_hunks,
            "comparison_hunks": ba_hunks,
        }
    else:
        ev = {
            "summary": "An AI-assisted change left caller input unvalidated.",
            "unavailable_reason": "temporary fallback note",
            "display_hunks": [*cand_hunks, *fix_hunks, *ba_hunks],
        }

    cleaned = publish_tp_ledger.scrub_evidence(ev)
    assert cleaned is not None
    for raw_key in publish_tp_ledger._RAW_HUNK_KEYS:
        assert raw_key not in cleaned

    # Branch A: confirmed unpatched strips all fix hunks from display_hunks
    unpatched_case = {
        "unpatched": {"confirmed": True, "reason": "No fix yet."},
        "minimum_fix_set": ["b" * 40],
        "fixed_release": {"version": "1.0.1"},
        "fix_authorship": {"classification": "no_ai_marker", "families": [], "fixes": []},
        "code_evidence": deepcopy(cleaned),
    }
    publish_tp_ledger.strip_unpatched_fix_claims(unpatched_case)
    publish_tp_ledger.finalize_evidence(unpatched_case["code_evidence"])
    ev_u = unpatched_case["code_evidence"]
    assert all(h.get("role") != "fix" for h in ev_u["display_hunks"])
    for raw_key in publish_tp_ledger._RAW_HUNK_KEYS:
        assert raw_key not in ev_u
    if ev_u["display_hunks"]:
        assert "unavailable_reason" not in ev_u
    else:
        assert "unavailable_reason" in ev_u

    # Branch B: security fix context filters only fix hunks to allowed fix_files
    allowed_files = [f for f, keep in zip(fix_files_all, allow_mask) if keep]
    ev_ctx = deepcopy(cleaned)
    non_fix_before = [h for h in ev_ctx["display_hunks"] if h.get("role") != "fix"]
    publish_tp_ledger.apply_security_fix_context(
        ev_ctx,
        {"detail": "Validated caller input.", "fix_url": "https://github.com/a/b/commit/" + "b" * 40, "fix_files": allowed_files},
    )
    publish_tp_ledger.finalize_evidence(ev_ctx)
    for raw_key in publish_tp_ledger._RAW_HUNK_KEYS:
        assert raw_key not in ev_ctx
    assert [h for h in ev_ctx["display_hunks"] if h.get("role") != "fix"] == non_fix_before
    assert all(
        h["file"] in set(allowed_files)
        for h in ev_ctx["display_hunks"]
        if h.get("role") == "fix"
    )
    if ev_ctx["display_hunks"]:
        assert "unavailable_reason" not in ev_ctx
    else:
        assert "unavailable_reason" in ev_ctx


@settings(deadline=None, max_examples=50)
@given(
    n_cand=st.integers(min_value=0, max_value=2),
    n_fix=st.integers(min_value=0, max_value=2),
    comp_mode=st.sampled_from(["none", "ba_only", "cand_only", "fix_only", "dup_both"]),
    dup_annotations=st.booleans(),
    ship_explicit=st.booleans(),
)
def test_pb27_display_hunks_supplementation_dedup_and_idempotence(
    n_cand: int,
    n_fix: int,
    comp_mode: str,
    dup_annotations: bool,
    ship_explicit: bool,
) -> None:
    """PB-27 (48f7243ad06, 7af5505b6b9, 19f988a2194): site_preflight.display_hunks supplements omitted roles, deduplicates (file, code) and annotations, preserves immutability, and is idempotent."""
    shared_note = "Repeated annotation describing the vulnerable check."
    cand = [
        {
            "file": f"src/cand_{i}.py",
            "code": f"@@ -1 +1 @@\n+cand_line_{i}()",
            "annotation": shared_note if dup_annotations else f"Candidate explanation number {i}.",
        }
        for i in range(n_cand)
    ]
    fix = [
        {
            "file": f"src/fix_{i}.py",
            "code": f"@@ -1 +1 @@\n-bad_{i}()\n+fix_line_{i}()",
            "annotation": shared_note if dup_annotations else f"Fix explanation number {i}.",
        }
        for i in range(n_fix)
    ]
    ba = {
        "file": "src/comp.py",
        "code": "@@ -1 +1 @@\n-old_call()\n+new_call()",
        "annotation": shared_note if dup_annotations else "Before and after comparison note.",
    }
    if comp_mode == "none":
        comp: list[dict] = []
    elif comp_mode == "ba_only":
        comp = [ba]
    elif comp_mode == "cand_only":
        comp = [deepcopy(cand[0])] if cand else [ba]
    elif comp_mode == "fix_only":
        comp = [deepcopy(fix[0])] if fix else [ba]
    else:
        comp = [*(deepcopy(cand[:1])), *(deepcopy(fix[:1])), ba]

    if ship_explicit and (cand or fix):
        explicit = [
            {"role": "candidate", "file": "src/shipped.py", "code": "+shipped()", "annotation": "Shipped note."}
        ]
        ev = {"display_hunks": explicit, "candidate_hunks": cand, "fix_hunks": fix, "comparison_hunks": comp}
        before = deepcopy(ev)
        res = site_preflight.display_hunks(ev)
        assert res == explicit
        assert res[0] is not explicit[0]
        assert ev == before
        return

    ev = {"candidate_hunks": cand, "fix_hunks": fix, "comparison_hunks": comp}
    before = deepcopy(ev)
    res = site_preflight.display_hunks(ev)
    assert ev == before

    # Every returned hunk has a valid role
    assert all(h["role"] in {"candidate", "fix", "before_after"} for h in res)

    # Role supplementation: non-empty distinct candidate/fix collections must be represented
    if cand:
        assert any(h["role"] == "candidate" for h in res)
    if fix:
        assert any(h["role"] == "fix" for h in res)

    # No duplicate (file, code) pairs added during supplementation
    pairs = [(h.get("file"), h.get("code")) for h in res]
    assert len(pairs) == len(set(pairs))

    # Non-empty annotations are strictly unique
    non_empty_notes = [h["annotation"] for h in res if h.get("annotation")]
    assert len(non_empty_notes) == len(set(non_empty_notes))

    # Idempotent once shipped as display_hunks
    assert site_preflight.display_hunks({"display_hunks": res}) == res

    # hunks_for_role returns raw role list when present, else filtered display_hunks
    for role, raw_list in (("candidate", cand), ("fix", fix)):
        if raw_list:
            assert site_preflight.hunks_for_role(ev, role) == raw_list
        else:
            assert site_preflight.hunks_for_role(ev, role) == [h for h in res if h["role"] == role]


@settings(deadline=None, max_examples=60)
@given(
    explicit=st.one_of(st.none(), st.just(""), st.just("   "), st_rel_path),
    git_a=st_rel_path,
    git_b=st_rel_path,
    plus_path=st_rel_path,
    minus_path=st_rel_path,
    has_git=st.booleans(),
    has_plus=st.booleans(),
    has_minus=st.booleans(),
)
def test_pb28_infer_hunk_file_priority_from_explicit_or_diff_headers(
    explicit: str | None,
    git_a: str,
    git_b: str,
    plus_path: str,
    minus_path: str,
    has_git: bool,
    has_plus: bool,
    has_minus: bool,
) -> None:
    """PB-28 (82f15b0c948): infer_hunk_file resolves file in strict priority: explicit > diff --git b/ > +++ b/ > --- a/ > None."""
    lines = []
    if has_git:
        lines.append(f"diff --git a/{git_a} b/{git_b}")
    if has_minus:
        lines.append(f"--- a/{minus_path}")
    if has_plus:
        lines.append(f"+++ b/{plus_path}")
    lines.append("@@ -1 +1 @@\n-old()\n+new()")
    hunk = {"file": explicit, "code": "\n".join(lines)}

    result = publish_tp_ledger.infer_hunk_file(hunk)
    if (explicit or "").strip():
        expected = explicit.strip()
    elif has_git:
        expected = git_b
    elif has_plus:
        expected = plus_path
    elif has_minus:
        expected = minus_path
    else:
        expected = None
    assert result == expected


@settings(deadline=None, max_examples=50)
@given(
    cjk=st_cjk_text,
    inferred_path=st_rel_path,
    n_hunks=st.integers(min_value=1, max_value=4),
    cjk_step_title=st.booleans(),
    source_tag=st.text(alphabet="abcdefghijklmnopqrstuvwxyz0123456789_-", min_size=3, max_size=15),
)
def test_pb28_scrub_evidence_drops_source_preserves_hunks_and_scrubs_cjk(
    cjk: str,
    inferred_path: str,
    n_hunks: int,
    cjk_step_title: bool,
    source_tag: str,
) -> None:
    """PB-28 (9fff16698eb, 82f15b0c948, 06182f6c24b): scrub_evidence removes code_evidence_source, recovers missing hunk files, keeps all hunks, and eliminates CJK in reader fields."""
    hunks = [
        {
            "role": "candidate" if i % 2 == 0 else "fix",
            "file": "" if i == 0 else f"src/f{i}.py",
            "code": f"+++ b/{inferred_path}\n@@ -1 +1 @@\n+call_{i}()" if i == 0 else f"@@ -1 +1 @@\n+call_{i}()",
            "annotation": f"Note with {cjk} text." if i % 2 == 0 else f"Valid English annotation explaining change {i}.",
        }
        for i in range(n_hunks)
    ]
    ev = {
        "code_evidence_source": source_tag,
        "summary": f"Summary containing {cjk} characters.",
        "ai_marker": f"Co-Authored-By: Claude ({cjk})",
        "steps": [
            {
                "title": f"Step {cjk}" if cjk_step_title else "AI change",
                "detail": f"Detail with {cjk} text.",
            }
        ],
        "display_hunks": hunks,
    }
    cleaned = publish_tp_ledger.scrub_evidence(ev)
    assert cleaned is not None
    assert "code_evidence_source" not in cleaned
    assert len(cleaned["display_hunks"]) == n_hunks
    assert cleaned["display_hunks"][0]["file"] == inferred_path
    assert cleaned["summary"] is None
    assert cleaned["ai_marker"] is None
    assert cleaned["steps"][0]["detail"] == ""
    assert cleaned["steps"][0]["title"] == ("Change" if cjk_step_title else "AI change")
    for idx, h in enumerate(cleaned["display_hunks"]):
        assert not publish_tp_ledger.CJK_RE.search(str(h.get("annotation") or ""))
        if idx % 2 == 0:
            assert h["annotation"] == ""
        else:
            assert h["annotation"] == f"Valid English annotation explaining change {idx}."


@settings(deadline=None, max_examples=60)
@given(
    before_len=st.integers(min_value=10, max_value=260),
    after_len=st.integers(min_value=0, max_value=140),
    has_dot_space=st.booleans(),
    end_char=st.sampled_from(["", "a", "z", ".", "!", "?", '"', "'", ")"]),
    trailing_ws=st.sampled_from(["", " ", "  \t"]),
)
def test_pb29_trim_mid_sentence_boundary_and_idempotence(
    before_len: int,
    after_len: int,
    has_dot_space: bool,
    end_char: str,
    trailing_ws: str,
) -> None:
    """PB-29 (82f15b0c948): trim_mid_sentence cuts at last '. ' iff stripped len >=120, lacks terminal punctuation, and boundary >= 60% of stripped len; always idempotent."""
    first_part = "a" * before_len
    second_part = ("b" * after_len) + end_char
    text = (f"{first_part}. {second_part}" if has_dot_space else (first_part + second_part)) + trailing_ws

    res = publish_tp_ledger.trim_mid_sentence(text)
    stripped = text.rstrip()
    boundary = stripped.rfind(". ")
    should_trim = (
        len(stripped) >= 120
        and stripped[-1:] not in ".!?\"')"
        and boundary >= int(len(stripped) * 0.6)
    )
    if should_trim:
        assert res == stripped[: boundary + 1]
        assert res.endswith(".")
        assert len(res) < len(stripped)
        assert len(res) >= int(len(stripped) * 0.6) + 1
    else:
        assert res == text

    assert publish_tp_ledger.trim_mid_sentence(res) == res


@settings(deadline=None, max_examples=50)
@given(
    has_curated=st.booleans(),
    gen_title=st.sampled_from(GENERIC_STEP_TITLES),
    curated_title=st.sampled_from([
        "Unvalidated redirect target",
        "Missing path confinement check",
        "Shell argument injection",
    ]),
    case_mask=st.integers(min_value=0, max_value=(1 << 12) - 1),
    oid=st_cve_id(),
    class_id=st_class_id,
    repo=st_repo,
)
def test_pb30_build_case_preserves_curated_steps_without_mutating_generated(
    has_curated: bool,
    gen_title: str,
    curated_title: str,
    case_mask: int,
    oid: str,
    class_id: str,
    repo: str,
) -> None:
    """PB-30 (5985b7a2954): build_case preserves curated steps from cached evidence over generic generated steps without mutating generated_evidence."""
    gen_steps = [{"title": _perturb_case(gen_title, case_mask), "detail": "Generic commit subject."}]
    gen_ev = {
        "summary": "Generated summary describing the vulnerable path.",
        "steps": gen_steps,
        "display_hunks": [{"role": "candidate", "file": "src/app.py", "code": "+bad()", "annotation": "Calls bad helper without validation."}],
    }
    gen_map = {oid: deepcopy(gen_ev)}
    gen_before = deepcopy(gen_map)

    cached_steps = (
        [{"title": curated_title, "detail": "Curated step detail explaining the exact bug."}]
        if has_curated
        else [{"title": _perturb_case(gen_title, case_mask >> 2), "detail": "Old generic detail."}]
    )
    cached = _make_public_case(case_id=oid, class_id=class_id, repo=repo)
    cached["code_evidence"]["steps"] = cached_steps

    row = _make_ledger_row(class_id=class_id, advisory_ids=[oid], repo=repo)
    built = publish_tp_ledger.build_case(
        row, publish_tp_ledger.Overlays(official={oid: cached}, generated_evidence=gen_map)
    )
    assert gen_map == gen_before
    if has_curated:
        assert built["code_evidence"]["steps"][0]["title"] == curated_title
    else:
        assert built["code_evidence"]["steps"][0]["detail"] == "Generic commit subject."


@settings(deadline=None, max_examples=50)
@given(
    case_specs=st.lists(
        st.tuples(
            st_cve_id(),
            st.sampled_from(["empty", "generic", "curated"]),
            st.sampled_from(["missing", "generic", "curated"]),
        ),
        min_size=1,
        max_size=4,
        unique_by=lambda t: t[0],
    )
)
def test_pb30_curated_steps_source_errors_checks_generated_evidence_mirror(
    case_specs: list[tuple[str, str, str]],
) -> None:
    """PB-30 (f3a86915aa9): site_preflight.curated_steps_source_errors flags curated site steps missing or generic in generated-code-evidence.json."""
    cases = []
    generated: dict[str, dict] = {}
    expected_bad: set[str] = set()

    for cid, site_kind, gen_kind in case_specs:
        if site_kind == "empty":
            steps = []
        elif site_kind == "generic":
            steps = [{"title": "AI change", "detail": "Generic."}]
        else:
            steps = [{"title": "Bypassed authorization check", "detail": "Curated explanation."}]
        cases.append({"case_id": cid, "code_evidence": {"steps": steps}})

        if gen_kind == "generic":
            generated[cid] = {"steps": [{"title": "Fix", "detail": "Generic fix."}]}
        elif gen_kind == "curated":
            generated[cid] = {"steps": [{"title": "Bypassed authorization check", "detail": "Mirrored."}]}

        if site_kind == "curated" and gen_kind != "curated":
            expected_bad.add(cid)

    with tempfile.TemporaryDirectory() as tmp:
        gen_path = Path(tmp) / "generated-code-evidence.json"
        gen_path.write_text(json.dumps(generated), encoding="utf-8")
        with patch.object(site_preflight, "GENERATED_CODE_EVIDENCE", gen_path):
            errors = site_preflight.curated_steps_source_errors(cases)

    reported_cids = {err.split(":", 1)[0] for err in errors}
    assert reported_cids == expected_bad


@settings(deadline=None, max_examples=50)
@given(
    confirmed=st.booleans(),
    fix_shas=st_distinct_shas(min_size=1, max_size=2),
    non_fix_step_titles=st.lists(st.sampled_from(["AI change", "Root cause", "Trigger path"]), max_size=2),
    fix_step_titles=st.lists(st.sampled_from(["Fix", "Security fix", "Upstream FIX"]), min_size=1, max_size=2),
    non_fix_files=st.lists(st_rel_path, max_size=2),
    fix_files=st.lists(st_rel_path, min_size=1, max_size=2),
    oid=st_cve_id(),
)
def test_pb31_strip_unpatched_fix_claims_satisfies_preflight_and_preserves_non_fix(
    confirmed: bool,
    fix_shas: list[str],
    non_fix_step_titles: list[str],
    fix_step_titles: list[str],
    non_fix_files: list[str],
    fix_files: list[str],
    oid: str,
) -> None:
    """PB-31 (a8f62f440db, 9fff16698eb): strip_unpatched_fix_claims strips every fix claim so site_preflight.unpatched_errors passes while preserving non-fix hunks/steps."""
    non_fix_hunks = [
        {"role": "candidate", "file": f, "code": f"+cand_{i}()", "annotation": "Vulnerable path."}
        for i, f in enumerate(non_fix_files)
    ]
    fix_hunks = [
        {"role": "fix", "file": f, "code": f"+fix_{i}()", "annotation": "Stale fix."}
        for i, f in enumerate(fix_files)
    ]
    non_fix_steps = [{"title": t, "detail": "Non-fix detail."} for t in non_fix_step_titles]
    fix_steps = [{"title": t, "detail": "Stale fix step."} for t in fix_step_titles]

    case = _make_public_case(
        case_id=oid,
        fix_shas=fix_shas,
        unpatched={
            "confirmed": confirmed,
            "reason": "Upstream has not published a fix.",
            "potential_fix": {
                "approach": "Validate caller input before use.",
                "rationale": "Blocks the unchecked execution path.",
            },
        },
    )
    case["code_evidence"].update({
        "fix_url": f"https://github.com/acme/app/commit/{fix_shas[0]}",
        "fix_marker": "Co-Authored-By: Claude",
        "fix_files": fix_files,
        "fix_patch_files": fix_files,
        "fix_patch_sha256": "0" * 64,
        "display_hunks": [*non_fix_hunks, *fix_hunks],
        "steps": [*non_fix_steps, *fix_steps],
    })
    before = deepcopy(case)

    publish_tp_ledger.strip_unpatched_fix_claims(case)
    if not confirmed:
        assert case == before
        return

    assert site_preflight.unpatched_errors(oid, case) == []
    assert case["minimum_fix_set"] == []
    assert case["fixed_release"] is None
    assert case["fix_authorship"] is None
    ev = case["code_evidence"]
    for key in ("fix_files", "fix_marker", "fix_patch_files", "fix_patch_sha256", "fix_url"):
        assert key not in ev
    assert ev["display_hunks"] == non_fix_hunks
    assert ev["steps"] == non_fix_steps


@settings(deadline=None, max_examples=50)
@given(
    defect=st.sampled_from([
        "unconfirmed_false",
        "unconfirmed_str",
        "blank_reason",
        "blank_approach",
        "blank_rationale",
        "minimum_fix_set",
        "fixed_release",
        "fix_url",
        "fix_marker",
        "fix_files",
        "fix_patch_sha256",
        "fix_hunk",
        "fix_step",
    ]),
    oid=st_cve_id(),
)
def test_pb31_unpatched_errors_detects_every_fix_leak_and_invalid_record(
    defect: str, oid: str
) -> None:
    """PB-31 (a8f62f440db, 9fff16698eb): Mutating any single fix field back onto an unpatched case or breaking its record triggers site_preflight.unpatched_errors."""
    case = _make_public_case(
        case_id=oid,
        unpatched={
            "confirmed": True,
            "reason": "No upstream fix released.",
            "potential_fix": {
                "approach": "Add strict validation before invoking the sink.",
                "rationale": "Prevents untrusted input from reaching the sink.",
            },
        },
    )
    publish_tp_ledger.strip_unpatched_fix_claims(case)
    assert site_preflight.unpatched_errors(oid, case) == []

    if defect == "unconfirmed_false":
        case["unpatched"]["confirmed"] = False
    elif defect == "unconfirmed_str":
        case["unpatched"]["confirmed"] = "true"
    elif defect == "blank_reason":
        case["unpatched"]["reason"] = "   "
    elif defect == "blank_approach":
        case["unpatched"]["potential_fix"]["approach"] = ""
    elif defect == "blank_rationale":
        case["unpatched"]["potential_fix"]["rationale"] = ""
    elif defect == "minimum_fix_set":
        case["minimum_fix_set"] = ["b" * 40]
    elif defect == "fixed_release":
        case["fixed_release"] = {"version": "1.0.1"}
    elif defect == "fix_url":
        case["code_evidence"]["fix_url"] = "https://github.com/acme/app/commit/" + "b" * 40
    elif defect == "fix_marker":
        case["code_evidence"]["fix_marker"] = "Co-Authored-By: Claude"
    elif defect == "fix_files":
        case["code_evidence"]["fix_files"] = ["src/app.py"]
    elif defect == "fix_patch_sha256":
        case["code_evidence"]["fix_patch_sha256"] = "1" * 64
    elif defect == "fix_hunk":
        case["code_evidence"]["display_hunks"].append(
            {"role": "fix", "file": "src/app.py", "code": "+fixed()", "annotation": "Fix."}
        )
    elif defect == "fix_step":
        case["code_evidence"]["steps"].append({"title": "Security Fix", "detail": "Leaked."})

    errors = site_preflight.unpatched_errors(oid, case)
    assert len(errors) >= 1


@settings(deadline=None, max_examples=50)
@given(
    non_fix_titles=st.lists(st.sampled_from(["AI change", "Root cause", "Exploit path"]), max_size=3),
    old_fix_titles=st.lists(st.sampled_from(["Fix", "fix", "Security fix", "SECURITY FIX"]), max_size=2),
    cand_file=st_rel_path,
    ba_file=st_rel_path,
    fix_file_pool=st.lists(st_rel_path, min_size=1, max_size=4, unique=True),
    allow_flags=st.lists(st.booleans(), min_size=4, max_size=4),
    detail=st.text(alphabet="abcdefghijklmnopqrstuvwxyz .", min_size=5, max_size=40),
    fix_url=st.just("  https://github.com/acme/app/commit/" + "b" * 40 + "  "),
    bad_context=st.sampled_from([None, [], "string", 0]),
)
def test_pb32_apply_security_fix_context_steps_and_role_scoped_hunk_filtering(
    non_fix_titles: list[str],
    old_fix_titles: list[str],
    cand_file: str,
    ba_file: str,
    fix_file_pool: list[str],
    allow_flags: list[bool],
    detail: str,
    fix_url: str,
    bad_context: object,
) -> None:
    """PB-32 (a8f62f440db, 19f988a2194): apply_security_fix_context replaces only Fix/Security fix steps, filters only fix-role hunks to fix_files, deduplicates fix_files, and ignores non-dict context."""
    non_fix_steps = [{"title": t, "detail": f"Detail for {t}."} for t in non_fix_titles]
    old_fix_steps = [{"title": t, "detail": "Old fix detail."} for t in old_fix_titles]
    cand_hunk = {"role": "candidate", "file": cand_file, "code": "+cand()", "annotation": "Cand."}
    ba_hunk = {"role": "before_after", "file": ba_file, "code": "-a\n+b", "annotation": "BA."}
    fix_hunks = [
        {"role": "fix", "file": f, "code": f"+fix_{i}()", "annotation": f"Fix {i}."}
        for i, f in enumerate(fix_file_pool)
    ]

    ev = {
        "steps": [*non_fix_steps, *old_fix_steps],
        "display_hunks": [cand_hunk, ba_hunk, *fix_hunks],
    }

    # Non-dict context must be a complete no-op
    ev_noop = deepcopy(ev)
    publish_tp_ledger.apply_security_fix_context(ev_noop, bad_context)
    assert ev_noop == ev

    allowed = [f for f, keep in zip(fix_file_pool, allow_flags) if keep]
    # Add duplicates (including case-folded) and blank entries to verify deduplication
    raw_fix_files = [
        *allowed,
        *[f.upper() for f in allowed[:1]],
        "",
        "   ",
    ]
    ctx = {"detail": f"  {detail}  ", "fix_url": fix_url, "fix_files": raw_fix_files}
    publish_tp_ledger.apply_security_fix_context(ev, ctx)

    # (1) Steps: non-fix preserved in order + single appended Security fix
    assert ev["steps"][:-1] == non_fix_steps
    assert ev["steps"][-1] == {"title": "Security fix", "detail": detail.strip()}

    # (2) Candidate and before_after hunks always preserved regardless of file path
    non_fix_out = [h for h in ev["display_hunks"] if h["role"] != "fix"]
    assert non_fix_out == [cand_hunk, ba_hunk]

    # (3) Surviving fix hunks match exact allowed set
    fix_out = [h for h in ev["display_hunks"] if h["role"] == "fix"]
    assert [h["file"] for h in fix_out] == allowed

    # (4) fix_files deduplicated case-insensitively with no blanks
    assert all(p.strip() for p in ev["fix_files"])
    assert len(ev["fix_files"]) == len({p.lower() for p in ev["fix_files"]})
    assert ev["fix_url"] == fix_url.strip()
    for raw_key in publish_tp_ledger._RAW_HUNK_KEYS:
        assert raw_key not in ev


# ===========================================================================
# Section E: Coverage Windows, Ledger Census, Dates & Overlay/Export Loading
# (PB-43 through PB-49)
# ===========================================================================


@settings(deadline=None, max_examples=60)
@given(
    canonical_statuses=st.lists(st.sampled_from(sorted(ledger_store.ALL_STATUSES)), min_size=0, max_size=15),
    dup_statuses=st.lists(st.sampled_from(sorted(ledger_store.ALL_STATUSES)), min_size=0, max_size=10),
)
def test_pb43_ledger_census_ignores_duplicates_and_balances_totals(
    canonical_statuses: list[str], dup_statuses: list[str]
) -> None:
    """PB-43 (834b77f656a, 9fff16698eb): ledger_census excludes duplicate rows and balances closed + in_progress + not_started == total to match site_preflight."""
    canon_rows = [(f"alias-c{i}", st_val, False, None) for i, st_val in enumerate(canonical_statuses)]
    dup_rows = [(f"alias-d{i}", st_val, True, None) for i, st_val in enumerate(dup_statuses)]

    census_canon = publish_tp_ledger.ledger_census(canon_rows)
    census_mixed = publish_tp_ledger.ledger_census([*canon_rows, *dup_rows])
    assert census_mixed == census_canon
    assert census_mixed["total"] == len(canonical_statuses)
    assert (
        census_mixed["closed"] + census_mixed["in_progress"] + census_mixed["not_started"]
        == census_mixed["total"]
    )

    errs, _, _ = _eval_preflight_offline(
        [],
        snapshot_extra={
            "ledger_total": census_mixed["total"],
            "ledger_reviewed": census_mixed["closed"],
            "ledger_in_progress": census_mixed["in_progress"],
            "ledger_not_started": census_mixed["not_started"],
        },
    )
    assert not any("ledger census totals" in e for e in errs)


@settings(deadline=None, max_examples=50)
@given(
    rows_spec=st.lists(
        st.tuples(
            st_class_id,
            st.sampled_from(sorted(ledger_store.ALL_STATUSES)),
            st.one_of(st.none(), st.just(""), st_class_id),
            st.lists(
                st.one_of(st.none(), st.just(""), st_date.map(lambda d: f"{d}T12:00:00Z")),
                max_size=5,
            ),
        ),
        min_size=1,
        max_size=6,
    )
)
def test_pb43_coverage_rows_picks_earliest_source_intake_timestamp(
    rows_spec: list[tuple[str, str, str | None, list[str | None]]],
) -> None:
    """PB-43 (834b77f656a): coverage_rows marks duplicate_of_class_id and picks min(published) across source_intake.records (or None)."""
    export_rows = [
        {
            "class_id": cid,
            "status": status,
            "duplicate_of_class_id": dup_of,
            "source_intake": {"records": [{"published": ts} for ts in timestamps]},
        }
        for cid, status, dup_of, timestamps in rows_spec
    ]
    cov = publish_tp_ledger.coverage_rows(export_rows)
    assert len(cov) == len(rows_spec)
    for (cid, status, is_dup, first_pub), (exp_cid, exp_st, dup_of, timestamps) in zip(cov, rows_spec):
        assert cid == exp_cid
        assert status == exp_st
        assert is_dup is bool(dup_of)
        valid_ts = [t for t in timestamps if t]
        assert first_pub == (min(valid_ts) if valid_ts else None)


@settings(deadline=None, max_examples=60)
@given(
    bound_months=st.lists(
        st.tuples(st.integers(2024, 2027), st.integers(1, 12)).map(lambda ym: f"{ym[0]:04d}-{ym[1]:02d}"),
        min_size=2,
        max_size=2,
    ),
    row_specs=st.lists(
        st.tuples(
            st_class_id,
            st.sampled_from(sorted(ledger_store.ALL_STATUSES)),
            st.booleans(),
            st.one_of(
                st.none(),
                st.tuples(st.integers(2024, 2027), st.integers(1, 12)).map(
                    lambda ym: f"{ym[0]:04d}-{ym[1]:02d}-15T00:00:00Z"
                ),
            ),
            st.one_of(
                st.none(),
                st.tuples(st.integers(2024, 2027), st.integers(1, 12)).map(
                    lambda ym: f"{ym[0]:04d}-{ym[1]:02d}"
                ),
            ),
        ),
        min_size=0,
        max_size=15,
        unique_by=lambda t: t[0],
    ),
)
def test_pb44_research_coverage_window_bounds_months_override_and_dedup(
    bound_months: list[str],
    row_specs: list[tuple[str, str, bool, str | None, str | None]],
) -> None:
    """PB-44 (35896c8a5c9, 834b77f656a): research_coverage sorts months within [start, end], folds duplicates, overrides months via map, and counts terminal statuses."""
    start, end = sorted(bound_months)
    rows = [(cid, status, dup, first_pub) for cid, status, dup, first_pub, _ in row_specs]
    months_map: dict[str, list[str]] = {}
    override_of: dict[str, str] = {}
    for cid, _, _, _, ov_month in row_specs:
        if ov_month is not None:
            months_map.setdefault(ov_month, []).append(cid)
            override_of[cid] = ov_month

    result = publish_tp_ledger.research_coverage(rows, months_map, start, end)
    out_months = [entry["month"] for entry in result]

    # (1) Strictly sorted ascending and within [start, end]
    assert out_months == sorted(set(out_months))
    assert all(start <= m <= end for m in out_months)

    # (2) Valid bucket counts
    for entry in result:
        assert entry["advisories"] >= 1
        assert 0 <= entry["researched"] <= entry["advisories"]

    # (3) & (4) Exact per-month reference aggregation
    expected_adv: dict[str, int] = {}
    expected_res: dict[str, int] = {}
    for cid, status, dup, first_pub, _ in row_specs:
        resolved = override_of.get(cid) or (first_pub or "")[:7]
        if dup or not (start <= resolved <= end):
            continue
        expected_adv[resolved] = expected_adv.get(resolved, 0) + 1
        expected_res[resolved] = expected_res.get(resolved, 0) + int(
            status in ledger_store.TERMINAL_STATUSES
        )

    assert {e["month"]: e["advisories"] for e in result} == expected_adv
    assert {e["month"]: e["researched"] for e in result} == expected_res
    assert sum(e["advisories"] for e in result) == sum(expected_adv.values())
    assert sum(e["researched"] for e in result) == sum(expected_res.values())


@settings(deadline=None, max_examples=60)
@given(
    oid=st_official_id,
    sha=st_sha40,
    table_date_oid=st_date,
    table_date_sha=st_date,
    raw_dates=st.lists(
        st.one_of(st_date, st_date.map(lambda d: f"{d}T09:30:00Z")),
        min_size=1,
        max_size=3,
    ),
    case_mask=st.integers(min_value=0, max_value=(1 << 20) - 1),
    nest_keys=st.booleans(),
)
def test_pb45_first_party_date_table_only_never_raw_dates(
    oid: str,
    sha: str,
    table_date_oid: str,
    table_date_sha: str,
    raw_dates: list[str],
    case_mask: int,
    nest_keys: bool,
) -> None:
    """PB-45 (320d041a317, 9fec61647ad, a89274215ee): first_party_date returns only values present in dates table, never trusting raw YYYY-MM-DD strings."""
    dates = {oid.upper(): table_date_oid, sha[:12].upper(): table_date_sha}

    # Passing raw date strings not in dates table must ALWAYS return None
    assert publish_tp_ledger.first_party_date(*raw_dates, dates=dates) is None
    assert publish_tp_ledger.first_party_date(raw_dates, dates=dates) is None

    # Mixed-case official ID lookup (flat or nested) resolves to table_date_oid
    cased_oid = _perturb_case(oid, case_mask)
    arg_oid = [[*raw_dates, cased_oid]] if nest_keys else (*raw_dates, cased_oid)
    hit_oid = publish_tp_ledger.first_party_date(*arg_oid, dates=dates)
    assert hit_oid == table_date_oid
    assert hit_oid in set(dates.values())

    # 40-hex SHA lookup via 12-char prefix resolves to table_date_sha
    hit_sha = publish_tp_ledger.first_party_date(raw_dates, _perturb_case(sha, case_mask), dates=dates)
    assert hit_sha == table_date_sha
    assert hit_sha in set(dates.values())


@settings(deadline=None, max_examples=40)
@given(
    table_date=st_date,
    other_date=st_date,
    pub_mode=st.sampled_from(["missing", "untraceable", "traceable"]),
    empty_table_payload=st.sampled_from([{}, {"CVE-2026-10001": "unknown"}, {"CVE-2026-10001": None}]),
    oid=st_cve_id(),
)
def test_pb45_publication_errors_date_traceability_and_overlays_load_fails_closed(
    table_date: str,
    other_date: str,
    pub_mode: str,
    empty_table_payload: dict,
    oid: str,
) -> None:
    """PB-45 (320d041a317, 9fec61647ad): publication_errors enforces advisory date traceability and Overlays.load() fails closed on empty date tables."""
    dates = {oid.upper(): table_date}
    if pub_mode == "missing":
        pub_at = None
    elif pub_mode == "untraceable":
        assume(other_date != table_date)
        pub_at = other_date
    else:
        pub_at = table_date

    case = _make_public_case(case_id=oid, published_at=pub_at)
    errs = publish_tp_ledger.publication_errors([case], dates=dates)
    if pub_mode == "missing":
        assert any("missing published_at" in e for e in errs)
    elif pub_mode == "untraceable":
        assert any("not traceable" in e for e in errs)
    else:
        assert not any("published_at" in e for e in errs)

    # Overlays.load() must raise SystemExit when ADVISORY_DATES parses to an empty table
    with tempfile.TemporaryDirectory() as tmp:
        curation_path = Path(tmp) / "publication-curation.json"
        dates_path = Path(tmp) / "first-party-advisory-dates.json"
        curation_path.write_text(json.dumps({"cases": []}), encoding="utf-8")
        dates_path.write_text(json.dumps(empty_table_payload), encoding="utf-8")
        with (
            patch.object(publish_tp_ledger, "CURATION", curation_path),
            patch.object(publish_tp_ledger, "ADVISORY_DATES", dates_path),
        ):
            with pytest.raises(SystemExit, match="missing advisory date table"):
                publish_tp_ledger.Overlays.load()


@settings(deadline=None, max_examples=50)
@given(
    missing_name=st.text(alphabet="abcdefghijklmnopqrstuvwxyz0123456789_-", min_size=3, max_size=14),
    corrupt_text=st.sampled_from(["", "{", "{bad}", "[1, 2,", '{"a": }', "not-json", "{1: 2}"]),
)
def test_pb46_load_json_fails_closed_on_missing_or_corrupt(
    missing_name: str, corrupt_text: str
) -> None:
    """PB-46 (06182f6c24b): load_json raises SystemExit on any missing file or malformed JSON instead of returning {}."""
    with tempfile.TemporaryDirectory() as tmp:
        missing = Path(tmp) / f"{missing_name}.json"
        with pytest.raises(SystemExit, match="missing publish input"):
            publish_tp_ledger.load_json(missing)

        corrupt = Path(tmp) / "corrupt.json"
        corrupt.write_text(corrupt_text, encoding="utf-8")
        with pytest.raises(SystemExit, match="invalid publish input"):
            publish_tp_ledger.load_json(corrupt)


@settings(deadline=None, max_examples=50)
@given(
    non_dict=st.one_of(
        st.lists(st.integers(), max_size=4),
        st.integers(),
        st.text(max_size=20),
        st.booleans(),
        st.none(),
    ),
    entries=st.dictionaries(
        st_official_id,
        st.sampled_from(["non_dict", "empty_hunks", "no_hunks", "valid_hunks"]),
        min_size=0,
        max_size=5,
    ),
    case_mask=st.integers(min_value=0, max_value=(1 << 20) - 1),
)
def test_pb46_load_generated_evidence_rejects_non_dict_and_filters_display_hunks(
    non_dict: object,
    entries: dict[str, str],
    case_mask: int,
) -> None:
    """PB-46 (06182f6c24b): load_generated_evidence raises SystemExit on non-dict JSON and keeps only uppercased dict entries with truthy display_hunks."""
    with tempfile.TemporaryDirectory() as tmp:
        ev_path = Path(tmp) / "generated-code-evidence.json"
        with patch.object(publish_tp_ledger, "GENERATED_EVIDENCE", ev_path):
            ev_path.write_text(json.dumps(non_dict), encoding="utf-8")
            with pytest.raises(SystemExit, match="not an object"):
                publish_tp_ledger.load_generated_evidence()

            payload: dict[str, object] = {}
            expected_keys: set[str] = set()
            for key, kind in entries.items():
                cased_key = _perturb_case(key, case_mask)
                if kind == "non_dict":
                    payload[cased_key] = ["not", "a", "dict"]
                elif kind == "empty_hunks":
                    payload[cased_key] = {"display_hunks": []}
                elif kind == "no_hunks":
                    payload[cased_key] = {"summary": "Missing hunks."}
                else:
                    payload[cased_key] = {"display_hunks": [{"role": "candidate", "file": "a.py", "code": "+x"}]}
                    expected_keys.add(key.upper())

            ev_path.write_text(json.dumps(payload), encoding="utf-8")
            loaded = publish_tp_ledger.load_generated_evidence()
            assert set(loaded.keys()) == expected_keys
            assert all(v.get("display_hunks") for v in loaded.values())


@settings(deadline=None, max_examples=50)
@given(
    content=st.binary(min_size=0, max_size=512),
    file_exists=st.booleans(),
    use_matching_sha=st.booleans(),
    other_sha=st_sha64,
)
def test_pb47_export_matches_neon_exact_sha256_or_absent(
    content: bytes,
    file_exists: bool,
    use_matching_sha: bool,
    other_sha: str,
) -> None:
    """PB-47 (9767b95dbf8, 09731fe1410): export_matches_neon returns False when LEDGER is absent and True iff sha256(LEDGER) == snapshot_sha256()."""
    actual_sha = hashlib.sha256(content).hexdigest()
    remote_sha = actual_sha if use_matching_sha else other_sha

    with tempfile.TemporaryDirectory() as tmp:
        ledger_path = Path(tmp) / "ledger.jsonl"
        if file_exists:
            ledger_path.write_bytes(content)
        with (
            patch.object(publish_tp_ledger, "LEDGER", ledger_path),
            patch.object(ledger_store, "load_env", lambda: None),
            patch.object(ledger_store, "snapshot_sha256", lambda: remote_sha),
        ):
            expected = file_exists and (actual_sha == remote_sha)
            assert publish_tp_ledger.export_matches_neon() is expected


@settings(deadline=None, max_examples=40)
@given(
    db_url_mode=st.sampled_from(["unset", "empty"]),
    unpooled_mode=st.sampled_from(["unset", "empty"]),
    class_ids=st.lists(st_class_id, min_size=1, max_size=3, unique=True),
)
def test_pb47_load_ledger_rows_requires_database_url_without_from_export(
    db_url_mode: str,
    unpooled_mode: str,
    class_ids: list[str],
) -> None:
    """PB-47 (9767b95dbf8, 09731fe1410): load_ledger_rows(from_export=False) raises SystemExit when DATABASE_URL and DATABASE_URL_UNPOOLED are unset/empty, never silently reading LEDGER."""
    rows = [{"class_id": cid, "status": "AI_ROOT_CAUSE"} for cid in class_ids]
    with tempfile.TemporaryDirectory() as tmp:
        ledger_path = Path(tmp) / "ledger.jsonl"
        ledger_path.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
        with (
            patch.object(publish_tp_ledger, "LEDGER", ledger_path),
            patch.object(ledger_store, "load_env", lambda: None),
            pytest.MonkeyPatch.context() as mp,
        ):
            if db_url_mode == "unset":
                mp.delenv("DATABASE_URL", raising=False)
            else:
                mp.setenv("DATABASE_URL", "")
            if unpooled_mode == "unset":
                mp.delenv("DATABASE_URL_UNPOOLED", raising=False)
            else:
                mp.setenv("DATABASE_URL_UNPOOLED", "")

            with pytest.raises(SystemExit, match="DATABASE_URL"):
                publish_tp_ledger.load_ledger_rows(from_export=False)

            assert publish_tp_ledger.load_ledger_rows(from_export=True) == rows


PB48_MODULES = (
    publish_tp_ledger,
    site_preflight,
    build_missing_code_evidence,
    check_advisory_links,
    repo_lint,
    verify_cache,
)


@settings(deadline=None, max_examples=40)
@given(
    subdirs=st.lists(
        st.text(alphabet="abcdefghijklmnopqrstuvwxyz0123456789", min_size=2, max_size=8),
        min_size=1,
        max_size=3,
    ),
    mod=st.sampled_from(PB48_MODULES),
)
def test_pb48_module_roots_cwd_independent_and_no_hardcoded_home_paths(
    subdirs: list[str], mod
) -> None:
    """PB-48 (0526ac24553): Publisher/preflight/tool module ROOT and CACHE_PATH resolve from __file__ independent of cwd, with zero hardcoded /home/ paths in AST."""
    mod_file = Path(mod.__file__).resolve()
    orig_cwd = os.getcwd()
    isolated_name = f"_pb48_isolated_{mod.__name__}"
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp).joinpath(*subdirs)
        work.mkdir(parents=True, exist_ok=True)
        try:
            os.chdir(work)
            spec = importlib.util.spec_from_file_location(isolated_name, mod_file)
            assert spec is not None and spec.loader is not None
            fresh = importlib.util.module_from_spec(spec)
            sys.modules[isolated_name] = fresh
            spec.loader.exec_module(fresh)
        finally:
            sys.modules.pop(isolated_name, None)
            os.chdir(orig_cwd)

    if mod is verify_cache:
        assert fresh.CACHE_PATH.parent == mod_file.parent
        assert mod.CACHE_PATH.parent == mod_file.parent
    else:
        assert fresh.ROOT == mod_file.parents[1]
        assert mod.ROOT == mod_file.parents[1]

    tree = ast.parse(mod_file.read_text(encoding="utf-8"), filename=str(mod_file))
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            assert not node.value.startswith(("/home/", "/Users/")), (
                f"hardcoded machine-local path {node.value!r} in {mod_file.name}:{node.lineno}"
            )


@settings(deadline=None, max_examples=40)
@given(
    n_rows=st.integers(min_value=1, max_value=3),
    poison_mode=st.sampled_from(["missing", "corrupt", "poisoned_json"]),
    data=st.data(),
)
def test_pb49_publisher_pure_deterministic_and_independent_of_previous_output(
    n_rows: int, poison_mode: str, data: st.DataObject
) -> None:
    """PB-49 (6885d9f0d6e, ba8c8b86e22): published_cases and build_case are pure, deterministic, mutation-free, independent of OUT, and always emit valid CAUSE_CATEGORIES."""
    class_ids = data.draw(st.lists(st_class_id, min_size=n_rows, max_size=n_rows, unique_by=str.lower))
    oids = data.draw(st.lists(st_official_id, min_size=n_rows, max_size=n_rows, unique_by=str.upper))
    shas = data.draw(st_distinct_shas(min_size=n_rows * 2, max_size=n_rows * 2))
    repo = data.draw(st_repo)
    pub_date = data.draw(st_date)

    rows = [
        _make_ledger_row(
            class_id=class_ids[i],
            advisory_ids=[oids[i]],
            repo=repo,
            intro_sha=shas[2 * i],
            fix_sha=shas[2 * i + 1],
        )
        for i in range(n_rows)
    ]
    overlays = publish_tp_ledger.Overlays(
        dates={oid.upper(): pub_date for oid in oids},
        summaries={oid.upper(): "Curated summary describing the AI-assisted security flaw." for oid in oids},
    )
    rows_before = deepcopy(rows)
    overlays_before = deepcopy(overlays)

    with tempfile.TemporaryDirectory() as tmp:
        out_path = Path(tmp) / "research-data.json"
        if poison_mode == "corrupt":
            out_path.write_text("{corrupt json!!!", encoding="utf-8")
        elif poison_mode == "poisoned_json":
            poisoned = {
                "cause_categories": {"poisoned_cat": {"label": "Poison"}},
                "cases": [
                    {
                        "case_id": oids[0].upper(),
                        "class_id": class_ids[0],
                        "repository": "poison/repo",
                        "mechanism": "Poisoned mechanism from previous output.",
                        "cause_category": "poisoned_cat",
                        "candidate_set": ["0" * 40],
                    }
                ],
            }
            out_path.write_text(json.dumps(poisoned), encoding="utf-8")

        with patch.object(publish_tp_ledger, "OUT", out_path):
            cases1, canon1 = publish_tp_ledger.published_cases(rows, overlays)

        out_path.unlink(missing_ok=True)
        with patch.object(publish_tp_ledger, "OUT", out_path):
            cases2, canon2 = publish_tp_ledger.published_cases(rows, overlays)

    assert cases1 == cases2
    assert canon1 == canon2
    assert rows == rows_before
    assert overlays == overlays_before
    for case in cases1:
        assert case["cause_category"] in publish_tp_ledger.CAUSE_CATEGORIES
        assert case["repository"] == repo
