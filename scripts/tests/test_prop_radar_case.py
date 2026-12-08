"""Property-based regression tests for radar_case.py (and radar_pass._load_ledger_map).

Covers historical bug fixes WF-27 through WF-54 across:
- scripts/radar_pass.py (_load_ledger_map cache equivalence & invalidation: WF-27)
- scripts/radar_case.py (prompts, document intake, pin resolution, routing/sealing,
  reopening, linting, bundling, duplicate TP indexing, landing, status: WF-28..WF-54)
"""
from __future__ import annotations

import copy
import hashlib
import io
import json
import os
import stat
import sys
import tempfile
import threading
import time
import urllib.error
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

import pytest
from hypothesis import assume, given, settings, strategies as st

ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import audit_record_gates as gates
import claims
import ledger_store
import radar_case
import radar_dossier
import radar_focus
import radar_pass
import radar_submission
from audit_envelope import status_of_verdict
from audit_reduction_gate import CAUSAL_DIMENSIONS, RESEARCH_CONTRACT, WORK_DIMENSIONS, digest
from compare_slots import RESEARCH_FIELDS, research_differences_many

# ---------------------------------------------------------------------------
# Shared Hypothesis strategies and isolated fixture builders
# ---------------------------------------------------------------------------

HEX_LOWER = "0123456789abcdef"
GHSA_ALPHABET = "23456789cfghjmpqrvwx"
SAFE_ALPHA = "abcdefghijklmnpqrstuvwxyz"
SAFE_IDENT = "abcdefghijklmnopqrstuvwxyz0123456789"

st_sha40 = st.text(alphabet=HEX_LOWER, min_size=40, max_size=40)
st_sha64 = st.text(alphabet=HEX_LOWER, min_size=64, max_size=64)
st_ws = st.text(alphabet=" \t\r\n", min_size=0, max_size=4)

st_class_id = st.builds(
    lambda suffix: f"case-{suffix}",
    st.text(alphabet=SAFE_IDENT, min_size=4, max_size=14),
)

st_non_holdout_class_id = st_class_id.filter(
    lambda cid: int(hashlib.sha256(cid.encode()).hexdigest(), 16) % 10 != 0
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


@st.composite
def st_github_repo(draw) -> str:
    owner = draw(st.text(alphabet="abcdefghijklmnopqrstuvwxyz0123456789-", min_size=2, max_size=10).filter(lambda s: s[0].isalnum()))
    repo = draw(st.text(alphabet="abcdefghijklmnopqrstuvwxyz0123456789._-", min_size=2, max_size=12).filter(
        lambda s: s not in {".", ".."} and s[0].isalnum()
    ))
    return f"{owner}/{repo}"


st_safe_filename = st.builds(
    lambda stem, ext: f"{stem}.{ext}",
    st.text(alphabet="abcdefghijklmnopqrstuvwxyz0123456789_-", min_size=2, max_size=12).filter(lambda s: s[0].isalnum()),
    st.sampled_from(["json", "txt", "md"]),
)

st_safe_prose = st.builds(
    lambda a, b: f"Observed behavior in {a} component affecting {b} handling.",
    st.text(alphabet=SAFE_ALPHA, min_size=3, max_size=10),
    st.text(alphabet=SAFE_ALPHA, min_size=3, max_size=10),
)

st_nonempty_bytes = st.binary(min_size=1, max_size=128)


def _perturb_case(text: str, mask: int) -> str:
    out = []
    for idx, ch in enumerate(text):
        if ch.isalpha():
            out.append(ch.upper() if (mask >> (idx % 30)) & 1 else ch.lower())
        else:
            out.append(ch)
    return "".join(out)


def _static_contract(attribution_first: bool = True, case_dossier: bool = True, withdrawal_review: bool = True) -> dict:
    return {
        "version": radar_case.CONTRACT_VERSION,
        "withdrawal_review": withdrawal_review,
        "case_dossier": case_dossier,
        "attribution_first": attribution_first,
        "commit": "a" * 40,
        "uncommitted_changes": False,
    }


def _default_models(tmp: Path) -> Path:
    path = tmp / "models.json"
    radar_case.write(
        path,
        {
            "primary": ["primary-model", "auto/deepseek-v4.1-flash"],
            "auditor": ["model-a", "model-b", "model-c", "auto/deepseek-v4.1-flash", "auto/claude-haiku-5-5"],
            "adjudicator": ["model-strong"],
            "reviewer": ["model-strong"],
        },
    )
    return path


class _FakeLedger:
    """In-memory stub for radar_case.ledger keeping all tests completely off Neon."""

    def __init__(self, rows: dict[str, dict]):
        self.rows = {
            cid: {"revision": 1, "change_set_id": "initial", "row": copy.deepcopy(row)}
            for cid, row in rows.items()
        }
        self.assessments: dict[str, dict] = {}
        self.runs: dict[str, str] = {}
        self.sources: dict[str, list[str]] = {}
        self.actors: dict[str, str] = {}
        self.calls: list[str] = []

    def __call__(self, root, *args, structured: bool = True):
        cmd = args[0]
        self.calls.append(cmd)
        if cmd == "get":
            return copy.deepcopy(self.rows[args[1]])
        if cmd == "history":
            cid = args[1]
            cur = self.rows[cid]
            return {
                "class_id": cid,
                "assessments": [
                    {k: copy.deepcopy(v) for k, v in item.items() if k != "class_id"}
                    for item in self.assessments.values()
                    if item["class_id"] == cid
                ],
                "versions": [
                    {
                        **copy.deepcopy(cur),
                        "actor": self.actors.get(cid, "importer"),
                        "checksum": ledger_store.sha256(ledger_store.raw_row(cur["row"])),
                        "source_assessment_ids": self.sources.get(cid, []),
                    }
                ],
            }
        if cmd == "run-start":
            run_id = args[args.index("--run-id") + 1]
            self.runs[run_id] = "active"
            return {"run_id": run_id}
        if cmd == "run-complete":
            self.runs[args[1]] = "complete"
            return "completed"
        if cmd == "assessment-add":
            for line in Path(args[1]).read_text().splitlines():
                if line.strip():
                    item = json.loads(line)
                    self.assessments.setdefault(item["assessment_id"], item)
            return {"inserted": list(self.assessments), "skipped": []}
        if cmd == "finalize":
            actor = args[args.index("--actor") + 1]
            patch = json.loads(Path(args[1]).read_text())
            cid = patch["row"]["class_id"]
            assert self.rows[cid]["revision"] == patch["expected_revision"]
            self.rows[cid] = {
                "revision": patch["expected_revision"] + 1,
                "change_set_id": "committed",
                "row": copy.deepcopy(patch["row"]),
            }
            self.sources[cid] = sorted(set(patch["assessment_ids"]))
            self.actors[cid] = actor
            return "applied"
        if cmd in ("check", "export"):
            return {"jsonl_byte_identical": True, "sha256": "f" * 64}
        raise AssertionError(f"unexpected ledger command: {args}")


def _fp_record(class_id: str, advisory_ids: list[str], **overrides) -> dict:
    rec = {
        "class_id": class_id,
        "protocol_version": radar_case.CONTRACT_VERSION,
        "verdict": "FALSE_POSITIVE",
        "false_positive_ground": "MECHANISM_REFUTED",
        "advisory_ids": list(advisory_ids),
        "advisory_disposition": "ACTIVE",
        "advisory_aliases": [{"id": aid, "state": "ACTIVE"} for aid in advisory_ids],
        "introducer_sha": None,
        "bic_granularity": None,
        "fix_sha": None,
        "fix_granularity": None,
        "ai_on_bic": None,
        "ai_marker": {"state": "UNKNOWN"},
        "fix_ai_marker": {"state": "UNKNOWN"},
        "flip_condition": "A primary proof establishing reachable behavior.",
        "evidence": "The reported execution path is absent in the published tree.",
        "case_summary": "The published claim was refuted; AI attribution does not apply.",
    }
    rec.update(overrides)
    return rec


def _not_ai_record(class_id: str, advisory_ids: list[str], intro: str = "1" * 40, fix: str = "2" * 40, **overrides) -> dict:
    rec = {
        "class_id": class_id,
        "protocol_version": radar_case.CONTRACT_VERSION,
        "verdict": "NOT_AI",
        "advisory_ids": list(advisory_ids),
        "advisory_disposition": "ACTIVE",
        "advisory_aliases": [{"id": aid, "state": "ACTIVE"} for aid in advisory_ids],
        "introducer_sha": intro,
        "bic_granularity": "ATOMIC",
        "fix_sha": fix,
        "fix_granularity": "ATOMIC",
        "ai_on_bic": False,
        "ai_marker": {"state": "ABSENT"},
        "fix_ai_marker": {"state": "ABSENT"},
        "identity_class": "HUMAN",
        "disclosure_convention": "CONVENTION_NOT_OBSERVED",
        "flip_condition": "A primary disclosure linking the introducing commit to an AI tool.",
        "impact": {
            "affected": "Parser module prior to the maintenance release.",
            "prerequisites": "Caller passes a malformed frame.",
            "effect": "Out-of-bounds read during decoding.",
        },
        "reasoning": "The introducing change was authored by a human maintainer with standard history.",
        "case_summary": "The introducing commit has human authorship with no AI markers on introduction or repair.",
    }
    rec.update(overrides)
    return rec


def _gap_record(class_id: str, advisory_ids: list[str], **overrides) -> dict:
    rec = {
        "class_id": class_id,
        "protocol_version": radar_case.CONTRACT_VERSION,
        "verdict": "EVIDENCE_GAP",
        "advisory_ids": list(advisory_ids),
        "advisory_disposition": "ACTIVE",
        "advisory_aliases": [{"id": aid, "state": "ACTIVE"} for aid in advisory_ids],
        "introducer_sha": None,
        "bic_granularity": None,
        "fix_sha": None,
        "fix_granularity": None,
        "fix_shas": [],
        "ai_on_bic": None,
        "ai_marker": {"state": "UNKNOWN"},
        "fix_ai_marker": {"state": "UNKNOWN"},
        "impact": {
            "affected": "Package release prior to upstream repair.",
            "prerequisites": "Untrusted input processed by the parser.",
            "effect": "Memory corruption during parsing.",
        },
        "evidence": "The upstream advisory references a commit not published in any repository.",
        "remaining_gap": "The introducing commit is unavailable in public history.",
        "flip_condition": "The upstream repository publishes the missing commit object.",
        "case_summary": "Decisive causal attribution evidence is unavailable in public sources.",
    }
    rec.update(overrides)
    return rec


def _work_complete(pin: dict, dims=WORK_DIMENSIONS, locator: str = "official_fixture") -> dict:
    return {
        d: {
            "evidence_grade": "BOUND",
            "work_state": "COMPLETE",
            "finding": f"Documented observation for {d}.",
            "source_locator": locator,
            "missing_fact": None,
            "next_permitted_route": None,
            "routes": [],
            "evidence": [dict(pin)],
        }
        for d in dims
    }


def _matching_facts(rec: dict, pin: dict, **overrides) -> dict:
    facts = {k: rec.get(k) for k in radar_focus.KEYS}
    facts["ai_marker_state"] = (rec.get("ai_marker") or {}).get("state", "UNKNOWN")
    facts["fix_ai_marker_state"] = (rec.get("fix_ai_marker") or {}).get("state", "UNKNOWN")
    facts["missing_fact"] = None
    facts["basis"] = "Independently checked primary advisory record."
    facts["evidence"] = [dict(pin)]
    details = {}
    for key in ("identity_class", "disclosure_convention"):
        if rec.get(key):
            details[key] = rec[key]
    if details:
        facts["details"] = details
    facts.update(overrides)
    return facts


def _make_case_tree(
    tmp: Path,
    *,
    run: str = "run1",
    key: str = "001",
    class_id: str = "case-alpha",
    advisory_ids: list[str] | None = None,
    repo: str | None = "example/project",
    focused: bool = True,
    single_draft: bool = True,
    attribution_first: bool = True,
    case_dossier: bool = True,
    withdrawal_review: bool = True,
    lanes: list[str] | None = None,
) -> tuple[Path, dict, dict]:
    """Create a minimal prepared case directory with one retained primary input pin."""
    advisory_ids = advisory_ids or ["GHSA-2345-6789-cfgh"]
    lanes = lanes or ["auditor1", "auditor2"]
    root = tmp / "research" / run
    case = root / key
    (case / "inputs").mkdir(parents=True)
    (case / "assignments").mkdir(parents=True)
    for role in (*lanes, *(["factcheck"] if focused else []), "adjudicator", "reviewer"):
        (case / role).mkdir(parents=True, exist_ok=True)
        (case / "scratch" / role).mkdir(parents=True, exist_ok=True)
    src = case / "inputs" / "source.json"
    src.write_text('{"official_fixture": true}\n')
    pin = {"path": str(src), "sha256": digest(src)}
    radar_case.write(
        case / "inputs" / "SOURCES.json",
        {
            "cutoff": "2026-10-14T00:00:00Z",
            "sources": [
                {
                    "id": advisory_ids[0],
                    "retained": True,
                    "file": src.name,
                    "sha256": pin["sha256"],
                    "url": "https://example.org/advisory",
                }
            ],
        },
    )
    (case / "inputs" / "README.md").write_text(f"# Case {class_id}\n")
    (case / "manifest.txt").write_text(class_id + "\n")
    radar_case.write(
        root / "run.json",
        {
            "run": run,
            "leader": "leader",
            "cutoff": "2026-10-14T00:00:00Z",
            "created_at": "2026-10-14T00:00:00Z",
            "single_draft": single_draft,
            "focused": focused,
        },
    )
    info = {
        "run": run,
        "key": key,
        "class_id": class_id,
        "advisory_ids": list(advisory_ids),
        "repo": repo,
        "leader": "leader",
        "cutoff": "2026-10-14T00:00:00Z",
        "contract": _static_contract(
            attribution_first=attribution_first,
            case_dossier=case_dossier,
            withdrawal_review=withdrawal_review,
        ),
        "single_draft": single_draft,
        "focused": focused,
        "base": {"revision": 1, "change_set_id": "initial", "row_sha256": "0" * 64},
        "lanes": list(lanes),
        "prepared_at": "2026-10-14T00:00:00Z",
        "claim": {"claim_id": "claim-1", "class_id": class_id, "owner": "leader", "scope": f"{run}-{key}"},
        "roles": {},
    }
    radar_case.write(case / "case.json", info)
    radar_case.set_state(case, "PREPARED", class_id=class_id, next="Prompt roles.")
    return case, info, pin


def _render_role_draft(case: Path, role: str, draft: dict) -> None:
    src = case / "scratch" / role / "submission.json"
    radar_case.write(src, draft)
    radar_submission.render(case / role, src)


def _write_lane_files(directory: Path, rec: dict, work: dict, summary: str = "Fixture summary.\n") -> None:
    (directory / "REPORT.md").write_text("Fixture report.\n")
    radar_case.write(directory / "record.json", rec)
    radar_case.write(directory / "research.json", {"research": work})
    (directory / "SUMMARY.md").write_text(summary)


def _make_writable_tree(root: Path) -> None:
    """Restore write permissions so TemporaryDirectory cleanup never fails."""
    for p in [root, *root.rglob("*")]:
        try:
            st_mode = p.lstat().st_mode
            if stat.S_ISDIR(st_mode):
                p.chmod(st_mode | stat.S_IWUSR | stat.S_IXUSR)
            elif stat.S_ISREG(st_mode):
                p.chmod(st_mode | stat.S_IWUSR)
        except OSError:
            pass


# ===========================================================================
# WF-27: radar_pass._load_ledger_map cache equivalence & invalidation
# ===========================================================================


@settings(deadline=None, max_examples=30)
@given(
    snapshots=st.lists(
        st.lists(
            st.tuples(
                st_class_id,
                st.sampled_from(sorted(ledger_store.ALL_STATUSES)),
                st.text(alphabet=SAFE_ALPHA, min_size=4, max_size=4),
            ),
            min_size=1,
            max_size=6,
            unique_by=lambda t: t[0],
        ),
        min_size=2,
        max_size=4,
    ),
    pin_same_size_mtime=st.booleans(),
)
def test_wf27_load_ledger_map_cache_equivalence_and_invalidation(snapshots, pin_same_size_mtime):
    """WF-27 (uncommitted scripts/radar_pass.py): _load_ledger_map stays exact across overwrites and pinned mtime."""
    with tempfile.TemporaryDirectory() as td, pytest.MonkeyPatch.context() as mp:
        root = Path(td).resolve()
        mp.setattr(radar_pass, "_LEDGER_MAP_CACHE", None)
        p1 = root / "ledger-a.jsonl"
        p2 = root / "ledger-b.jsonl"

        for idx, entries in enumerate(snapshots):
            rows = [{"class_id": cid, "status": st_val, "tag": tag} for cid, st_val, tag in entries]
            text = "".join(json.dumps(r, sort_keys=True) + "\n" for r in rows)
            p1.write_text(text, encoding="utf-8")
            expected = {r["class_id"]: r for _, r in ledger_store.read_jsonl(p1)}
            assert radar_pass._load_ledger_map(p1) == expected

            # Force same-byte-length, identical-mtime_ns in-place mutation (small file <= 64 KiB)
            if pin_same_size_mtime:
                st_before = p1.stat()
                mutated = [
                    {**r, "tag": ("zzzz" if r["tag"] != "zzzz" else "aaaa")}
                    for r in rows
                ]
                mutated_text = "".join(json.dumps(r, sort_keys=True) + "\n" for r in mutated)
                assert len(mutated_text.encode()) == len(text.encode())
                p1.write_text(mutated_text, encoding="utf-8")
                os.utime(p1, ns=(st_before.st_atime_ns, st_before.st_mtime_ns))
                expected_mut = {r["class_id"]: r for _, r in ledger_store.read_jsonl(p1)}
                assert radar_pass._load_ledger_map(p1) == expected_mut

            # Switching paths must never return the other path's cached map
            other_row = {"class_id": f"other-{idx}", "status": "UNANALYZED", "tag": "othr"}
            p2.write_text(json.dumps(other_row) + "\n", encoding="utf-8")
            assert radar_pass._load_ledger_map(p2) == {other_row["class_id"]: other_row}


# ===========================================================================
# WF-28: assign_prompt keeps blind factcheck detail instructions separate
# ===========================================================================


@settings(deadline=None, max_examples=30)
@given(
    role=st.sampled_from(["auditor1", "auditor2", "factcheck", "adjudicator", "reviewer"]),
    host=st.sampled_from(["magpie-documents", "codex-exec", None]),
    class_id=st_class_id,
    advisory_id=st_ghsa_id(),
    repo=st_github_repo(),
)
def test_wf28_assign_prompt_separates_blind_detail_instructions_from_full_record(
    role, host, class_id, advisory_id, repo
):
    """WF-28 (215a9a90838): under attribution_first=True, factcheck never gets fix_granularity/fix_note instructions."""
    with tempfile.TemporaryDirectory() as td, pytest.MonkeyPatch.context() as mp:
        tmp = Path(td).resolve()
        mp.setattr(radar_case, "RESEARCH", tmp / "research")
        mp.setattr(radar_case, "MODELS", _default_models(tmp))

        case, info, pin = _make_case_tree(
            tmp,
            class_id=class_id,
            advisory_ids=[advisory_id],
            repo=repo,
            focused=True,
            attribution_first=True,
        )
        rec = _fp_record(class_id, [advisory_id])
        work = _work_complete(pin)

        # Satisfy role preconditions cleanly
        if role in ("auditor2", "adjudicator", "reviewer"):
            radar_case.write(case / "route.json", {"path": "expanded", "reasons": ["disagreement"]})
        if role in ("adjudicator", "reviewer"):
            for lane in ("auditor1", "auditor2"):
                _write_lane_files(case / lane, rec, work)
            radar_case.write(
                case / "SEAL.json",
                {
                    "at": "2026-10-14T00:00:00Z",
                    "auditor1": {"record_gate": [], "files": {}},
                    "auditor2": {"record_gate": [], "files": {}},
                },
            )
        if role == "reviewer":
            radar_case.write(case / "gate.json", {"outcome": "ACCEPTED"})

        model = {
            "auditor1": "primary-model",
            "auditor2": "model-b",
            "factcheck": "model-a",
            "adjudicator": "model-strong",
            "reviewer": "model-strong",
        }[role]

        text = radar_case.assign_prompt(case, role, model, host)

        assert "Decide whether AI-assisted implementation materially introduced or exposed the reported flaw." in text
        if role == "factcheck":
            assert "fix_granularity" not in text
            assert "fix_note" not in text
            assert f"Limit details to {list(radar_focus.DETAIL_FIELDS)} and withdrawal_review" in text
        elif role in ("auditor1", "auditor2", "adjudicator"):
            assert "fix_granularity UNRESOLVED" in text
            assert "fix_note" in text
            assert "Limit details to" not in text
        else:
            assert "fix_granularity UNRESOLVED" not in text
            assert "Limit details to" not in text


# ===========================================================================
# WF-29: assign_prompt adjudicator sealed differences, coverage & input_quality
# ===========================================================================


@settings(deadline=None, max_examples=25)
@given(
    diff_dims=st.sets(st.sampled_from(list(RESEARCH_FIELDS.keys())), min_size=0, max_size=len(RESEARCH_FIELDS)),
    gate_err1=st.lists(st.text(alphabet=SAFE_ALPHA, min_size=4, max_size=12), max_size=2),
    gate_err2=st.lists(st.text(alphabet=SAFE_ALPHA, min_size=4, max_size=12), max_size=2),
    attribution_first=st.booleans(),
    focused=st.booleans(),
    host=st.sampled_from(["magpie-documents", "codex-exec"]),
)
def test_wf29_assign_prompt_adjudicator_differences_coverage_and_input_quality(
    diff_dims, gate_err1, gate_err2, attribution_first, focused, host
):
    """WF-29 (b06a3b5bdd6, 70551fa1763, bd564cf2343, 565eb10cb95): adjudicator prompt lists exact diffs, coverage, errors."""
    with tempfile.TemporaryDirectory() as td, pytest.MonkeyPatch.context() as mp:
        tmp = Path(td).resolve()
        mp.setattr(radar_case, "RESEARCH", tmp / "research")
        mp.setattr(radar_case, "MODELS", _default_models(tmp))

        aid = "GHSA-2345-6789-cfgh"
        case, _, pin = _make_case_tree(
            tmp,
            class_id="case-wf29",
            advisory_ids=[aid],
            focused=focused,
            attribution_first=attribution_first,
        )
        rec1 = _not_ai_record("case-wf29", [aid])
        rec2 = copy.deepcopy(rec1)
        # Mutate the first field of each chosen dimension in rec2
        for dim in diff_dims:
            field = RESEARCH_FIELDS[dim][0]
            rec2[field] = f"altered-{dim}"

        work = _work_complete(pin)
        _write_lane_files(case / "auditor1", rec1, work)
        _write_lane_files(case / "auditor2", rec2, work)
        if focused:
            radar_case.write(case / "route.json", {"path": "expanded", "reasons": ["disagreement"]})
        radar_case.write(
            case / "SEAL.json",
            {
                "at": "2026-10-14T00:00:00Z",
                "auditor1": {"record_gate": gate_err1, "files": {}},
                "auditor2": {"record_gate": gate_err2, "files": {}},
            },
        )

        text = radar_case.assign_prompt(case, "adjudicator", "model-strong", host)

        expected_reviewed = [*CAUSAL_DIMENSIONS, "residual"] if attribution_first else list(RESEARCH_FIELDS)
        raw_diffs = {
            dim: list(fields)
            for dim, fields in research_differences_many({"auditor1": rec1, "auditor2": rec2}).items()
        }
        expected_diffs = (
            {dim: fields for dim, fields in raw_diffs.items() if dim in expected_reviewed}
            if attribution_first
            else raw_diffs
        )
        assert f"Sealed auditor differences by resolution dimension: {json.dumps(expected_diffs)}" in text
        assert f"record {json.dumps(expected_reviewed)} in decision.reviewed_dimensions" in text
        assert "An input_quality finding belongs only in decision.resolutions." in text

        expected_errors = {}
        if gate_err1:
            expected_errors["auditor1"] = gate_err1
        if gate_err2:
            expected_errors["auditor2"] = gate_err2
        marker = "Include a structured input_quality resolution for these sealed input errors: "
        if focused and host == "magpie-documents" and expected_errors:
            assert marker + json.dumps(expected_errors) in text
        else:
            assert marker not in text


# ===========================================================================
# WF-30: assign_prompt carries numeric max reviewer-v{N} across all hosts
# ===========================================================================


@settings(deadline=None, max_examples=30)
@given(
    versions=st.sets(st.one_of(st.integers(min_value=1, max_value=9), st.integers(min_value=10, max_value=25)), min_size=0, max_size=5),
    role=st.sampled_from(["adjudicator", "reviewer"]),
    host=st.sampled_from(["magpie-documents", "codex-exec"]),
    route_return_q=st.one_of(st.none(), st.just("Which commit introduced the check?")),
)
def test_wf30_assign_prompt_carries_numeric_max_reviewer_version_across_hosts(
    versions, role, host, route_return_q
):
    """WF-30 (408e07187fd): focused adjudicator/reviewer gets numeric max reviewer-v{N} basis & question on every host."""
    with tempfile.TemporaryDirectory() as td, pytest.MonkeyPatch.context() as mp:
        tmp = Path(td).resolve()
        mp.setattr(radar_case, "RESEARCH", tmp / "research")
        mp.setattr(radar_case, "MODELS", _default_models(tmp))

        aid = "GHSA-2345-6789-cfgh"
        case, _, pin = _make_case_tree(tmp, class_id="case-wf30", advisory_ids=[aid], focused=True)
        rec = _fp_record("case-wf30", [aid])
        work = _work_complete(pin)
        for lane in ("auditor1", "auditor2"):
            _write_lane_files(case / lane, rec, work)
        route_doc = {"path": "expanded", "reasons": ["disagreement"]}
        if route_return_q is not None:
            route_doc["return_question"] = route_return_q
        radar_case.write(case / "route.json", route_doc)
        radar_case.write(
            case / "SEAL.json",
            {
                "at": "2026-10-14T00:00:00Z",
                "auditor1": {"record_gate": [], "files": {}},
                "auditor2": {"record_gate": [], "files": {}},
            },
        )
        radar_case.write(case / "gate.json", {"outcome": "ACCEPTED"})

        # Add non-numeric distractors that must be ignored
        for distractor in ("reviewer-vfoo", "reviewer-v", "reviewer-v1a"):
            dpath = case / distractor
            dpath.mkdir()
            radar_case.write(dpath / "review.json", {"basis": f"DISTRACTOR_{distractor}", "next_question": f"DQ_{distractor}"})

        for v in versions:
            vdir = case / f"reviewer-v{v}"
            vdir.mkdir()
            radar_case.write(
                vdir / "review.json",
                {"basis": f"BASIS_TOKEN_{v}_END", "next_question": f"QUESTION_TOKEN_{v}_END"},
            )

        text = radar_case.assign_prompt(case, role, "model-strong", host)

        assert "DISTRACTOR_" not in text
        if versions:
            latest = max(versions)
            assert f"Prior source review basis: BASIS_TOKEN_{latest}_END" in text
            assert f"Resolve the prior source review question: QUESTION_TOKEN_{latest}_END" in text
            for v in versions:
                if v != latest:
                    assert f"BASIS_TOKEN_{v}_END" not in text
                    assert f"QUESTION_TOKEN_{v}_END" not in text
        elif route_return_q:
            assert f"Resolve the prior source review question: {route_return_q}" in text
        else:
            assert "Resolve the prior source review question:" not in text


# ===========================================================================
# WF-31: assign_prompt & decisions fallbacks when skill templates/docs absent
# ===========================================================================


@settings(deadline=None, max_examples=25)
@given(
    role=st.sampled_from(["auditor1", "auditor2", "factcheck", "adjudicator", "reviewer"]),
    host=st.sampled_from(["magpie-documents", "codex-exec", None]),
    focused=st.booleans(),
    single_draft=st.booleans(),
    attribution_first=st.booleans(),
    skills_mode=st.sampled_from(["empty", "skill_md_only", "real"]),
)
def test_wf31_assign_prompt_and_decisions_fallback_when_skill_docs_absent(
    role, host, focused, single_draft, attribution_first, skills_mode
):
    """WF-31 (4fa38f735ab, uncommitted scripts/radar_case.py): assign_prompt and decisions survive absent skill docs."""
    if not focused and role == "factcheck":
        role = "auditor1"

    with tempfile.TemporaryDirectory() as td, pytest.MonkeyPatch.context() as mp:
        tmp = Path(td).resolve()
        mp.setattr(radar_case, "RESEARCH", tmp / "research")
        mp.setattr(radar_case, "MODELS", _default_models(tmp))

        if skills_mode == "empty":
            empty_skills = tmp / "empty_skills"
            empty_skills.mkdir()
            mp.setattr(radar_case, "SKILLS", empty_skills)
            mp.setattr(radar_case, "ASSIGNMENTS", empty_skills / "radar-lead" / "assignments")
        elif skills_mode == "skill_md_only":
            partial = tmp / "partial_skills"
            (partial / "radar-audit").mkdir(parents=True)
            (partial / "radar-audit" / "SKILL.md").write_text("# Audit skill\n")
            (partial / "radar-adjudicate").mkdir(parents=True)
            (partial / "radar-adjudicate" / "SKILL.md").write_text("# Adjudicate skill\n")
            mp.setattr(radar_case, "SKILLS", partial)
            mp.setattr(radar_case, "ASSIGNMENTS", partial / "radar-lead" / "assignments")

        aid = "GHSA-2345-6789-cfgh"
        case, info, pin = _make_case_tree(
            tmp,
            class_id="case-wf31",
            advisory_ids=[aid],
            focused=focused,
            single_draft=single_draft,
            attribution_first=attribution_first,
        )
        rec = _fp_record("case-wf31", [aid])
        work = _work_complete(pin)
        for lane in ("auditor1", "auditor2", "adjudicator"):
            _write_lane_files(case / lane, rec, work)
        radar_case.write(
            case / "adjudicator" / "decision.json",
            {
                "status": "ACCEPTED",
                "basis": "Fixture basis.",
                "reviewed_dimensions": list(RESEARCH_FIELDS),
                "resolutions": {},
                "evidence": [pin],
            },
        )
        if focused and role in ("auditor2", "adjudicator", "reviewer"):
            radar_case.write(case / "route.json", {"path": "expanded", "reasons": ["disagreement"]})
        if role in ("adjudicator", "reviewer"):
            radar_case.write(
                case / "SEAL.json",
                {
                    "at": "2026-10-14T00:00:00Z",
                    "auditor1": {"record_gate": [], "files": {}},
                    "auditor2": {"record_gate": [], "files": {}},
                },
            )
        if role == "reviewer":
            radar_case.write(case / "gate.json", {"outcome": "ACCEPTED"})

        model = {
            "auditor1": "primary-model" if focused else "model-a",
            "auditor2": "model-b",
            "factcheck": "model-a",
            "adjudicator": "model-strong",
            "reviewer": "model-strong",
        }[role]

        text = radar_case.assign_prompt(case, role, model, host)
        assert isinstance(text, str) and len(text) > 40
        if focused and host == "magpie-documents":
            assert "\n\n## Verdict rules\n" in text
            rules_part = text.split("\n\n## Verdict rules\n", 1)[1].strip()
            assert len(rules_part) > 20

        # Ensure adjudicator assignment exists before calling decisions()
        if not (case / "assignments" / "adjudicator.md").is_file():
            if focused and not (case / "route.json").exists():
                radar_case.write(case / "route.json", {"path": "expanded", "reasons": ["disagreement"]})
            if not (case / "SEAL.json").exists():
                radar_case.write(
                    case / "SEAL.json",
                    {
                        "at": "2026-10-14T00:00:00Z",
                        "auditor1": {"record_gate": [], "files": {}},
                        "auditor2": {"record_gate": [], "files": {}},
                    },
                )
            radar_case.assign_prompt(case, "adjudicator", "model-strong", host)
        dec = radar_case.decisions(case, radar_case.read(case / "case.json"))
        pins = dec["reduction"]["pins"]
        assert set(pins) == {
            "manifest",
            "audit_protocol",
            "reducer_protocol",
            "schema",
            "brief",
            "record_gate",
            "comparison",
            "reduction_gate",
        }
        for pin_entry in pins.values():
            target = Path(pin_entry["path"])
            assert target.is_file()
            assert digest(target) == pin_entry["sha256"]


# ===========================================================================
# WF-32: auditor_model, prepare_locked bounds, assign_prompt guards & roster
# ===========================================================================


@settings(deadline=None, max_examples=50)
@given(
    model=st.one_of(
        st.sampled_from(
            [
                "group/auto-deepseek-v4-1-flash",
                "auto/deepseek-v4.1-flash",
                "group/auto-claude-haiku-5-5",
                "auto/claude-haiku-5-5",
            ]
        ),
        st.text(alphabet=SAFE_IDENT + "/-._", min_size=1, max_size=30),
    )
)
def test_wf32_auditor_model_idempotence_and_alias_collapse(model):
    """WF-32 (d48caf60c81, 027baee4545): auditor_model is idempotent and collapses gateway alias pairs."""
    canon = radar_case.auditor_model(model)
    assert radar_case.auditor_model(canon) == canon
    assert radar_case.auditor_model("group/auto-deepseek-v4-1-flash") == radar_case.auditor_model(
        "auto/deepseek-v4.1-flash"
    )
    assert radar_case.auditor_model("group/auto-claude-haiku-5-5") == radar_case.auditor_model(
        "auto/claude-haiku-5-5"
    )


@settings(deadline=None, max_examples=30)
@given(
    roster_size=st.integers(min_value=2, max_value=5),
    requested_auditors=st.integers(min_value=-2, max_value=8),
)
def test_wf32_prepare_locked_auditor_count_bounds(roster_size, requested_auditors):
    """WF-32 (d48caf60c81, 2f974348824): prepare_locked enforces 2 <= auditors <= len(roster['auditor'])."""
    with tempfile.TemporaryDirectory() as td, pytest.MonkeyPatch.context() as mp:
        tmp = Path(td).resolve()
        mp.setattr(radar_case, "RESEARCH", tmp / "research")
        mp.setattr(radar_case, "contract", lambda: _static_contract())
        mp.setattr(claims, "DEFAULT_CLAIMS", tmp / "claims.jsonl")
        models = tmp / "models.json"
        radar_case.write(
            models,
            {
                "primary": ["p0"],
                "auditor": [f"m{i}" for i in range(roster_size)],
                "adjudicator": ["adj"],
                "reviewer": ["rev"],
            },
        )
        mp.setattr(radar_case, "MODELS", models)
        fake = _FakeLedger({"case-a": {"class_id": "case-a", "status": "UNANALYZED", "advisory_ids": ["GHSA-2345-6789-cfgh"], "repo": "a/b"}})
        mp.setattr(radar_case, "ledger", fake)
        manifest = tmp / "manifest.txt"
        manifest.write_text("case-a\n")

        if 2 <= requested_auditors <= roster_size:
            res = radar_case.prepare("r1", manifest, "leader", "2026-10-14T00:00:00Z", fetch=False, auditors=requested_auditors)
            assert len(res) == 1 and res[0]["phase"] == "PREPARED"
        else:
            with pytest.raises(ValueError):
                radar_case.prepare("r1", manifest, "leader", "2026-10-14T00:00:00Z", fetch=False, auditors=requested_auditors)


@settings(deadline=None, max_examples=25)
@given(
    guard=st.sampled_from(
        [
            "stop_file",
            "missing_claim",
            "preparing_phase",
            "claude_code_host",
            "unknown_role",
            "sealed_role",
            "frozen_auditor1",
            "frozen_factcheck",
            "auditor2_not_expanded",
            "adjudicator_not_expanded",
            "adjudicator_no_seal",
            "reviewer_no_gate",
            "reviewer_no_seal",
            "disallowed_model",
            "primary_factcheck_alias_collision",
            "factcheck_primary_alias_collision",
            "auditor_lane_alias_taken",
            "direct_return_reviewer_allowed",
            "direct_return_reviewer_without_v1_rejected",
        ]
    ),
    alias_pair=st.sampled_from(
        [
            ("group/auto-deepseek-v4-1-flash", "auto/deepseek-v4.1-flash"),
            ("group/auto-claude-haiku-5-5", "auto/claude-haiku-5-5"),
        ]
    ),
)
def test_wf32_assign_prompt_guards_model_independence_and_direct_return(guard, alias_pair):
    """WF-32 (d48caf60c81, 834b77f656a, 461f1d3cc77, ef2b1963c2b, 7438bc4eecc): assign_prompt enforces all guards & roster rules."""
    gw_name, canon_name = alias_pair
    with tempfile.TemporaryDirectory() as td, pytest.MonkeyPatch.context() as mp:
        tmp = Path(td).resolve()
        mp.setattr(radar_case, "RESEARCH", tmp / "research")
        models = tmp / "models.json"
        radar_case.write(
            models,
            {
                "primary": ["primary-model", gw_name, canon_name],
                "auditor": ["model-a", "model-b", canon_name],
                "adjudicator": ["model-strong"],
                "reviewer": ["model-strong"],
            },
        )
        mp.setattr(radar_case, "MODELS", models)

        aid = "GHSA-2345-6789-cfgh"
        case, info, pin = _make_case_tree(tmp, class_id="case-wf32", advisory_ids=[aid], focused=True)
        rec = _fp_record("case-wf32", [aid])
        work = _work_complete(pin)

        if guard == "stop_file":
            (case.parent / "STOP").write_text("stopped")
            with pytest.raises(ValueError, match="stopped"):
                radar_case.assign_prompt(case, "auditor1", "primary-model", "codex-exec")
        elif guard == "missing_claim":
            del info["claim"]
            radar_case.write(case / "case.json", info)
            with pytest.raises(ValueError, match="not claimed"):
                radar_case.assign_prompt(case, "auditor1", "primary-model", "codex-exec")
        elif guard == "preparing_phase":
            radar_case.set_state(case, "PREPARING")
            with pytest.raises(ValueError, match="finish preparing"):
                radar_case.assign_prompt(case, "auditor1", "primary-model", "codex-exec")
        elif guard == "claude_code_host":
            with pytest.raises(ValueError, match="filesystem isolation"):
                radar_case.assign_prompt(case, "auditor1", "primary-model", "claude-code")
        elif guard == "unknown_role":
            with pytest.raises(ValueError, match="role must be one of"):
                radar_case.assign_prompt(case, "ghost-role", "primary-model", "codex-exec")
        elif guard == "sealed_role":
            radar_case.write(case / "SEAL.json", {"at": "2026-10-14T00:00:00Z", "auditor1": {"files": {}}})
            with pytest.raises(ValueError, match="already sealed"):
                radar_case.assign_prompt(case, "auditor1", "primary-model", "codex-exec")
        elif guard == "frozen_auditor1":
            radar_case.write(case / "route.json", {"path": "expanded", "reasons": ["x"]})
            with pytest.raises(ValueError, match="primary report already frozen"):
                radar_case.assign_prompt(case, "auditor1", "primary-model", "codex-exec")
        elif guard == "frozen_factcheck":
            radar_case.write(case / "blind.json", {"model": "model-a"})
            with pytest.raises(ValueError, match="blind answer is frozen"):
                radar_case.assign_prompt(case, "factcheck", "model-a", "codex-exec")
        elif guard == "auditor2_not_expanded":
            radar_case.write(case / "route.json", {"path": "direct", "reasons": []})
            with pytest.raises(ValueError, match="expanded review"):
                radar_case.assign_prompt(case, "auditor2", "model-b", "codex-exec")
        elif guard == "adjudicator_not_expanded":
            radar_case.write(case / "route.json", {"path": "direct", "reasons": []})
            with pytest.raises(ValueError, match="expanded review"):
                radar_case.assign_prompt(case, "adjudicator", "model-strong", "codex-exec")
        elif guard == "adjudicator_no_seal":
            radar_case.write(case / "route.json", {"path": "expanded", "reasons": ["x"]})
            with pytest.raises(ValueError, match="seal both auditor lanes"):
                radar_case.assign_prompt(case, "adjudicator", "model-strong", "codex-exec")
        elif guard == "reviewer_no_gate":
            radar_case.write(case / "route.json", {"path": "expanded", "reasons": ["x"]})
            radar_case.write(case / "SEAL.json", {"at": "2026-10-14T00:00:00Z"})
            with pytest.raises(ValueError, match="check the adjudication"):
                radar_case.assign_prompt(case, "reviewer", "model-strong", "codex-exec")
        elif guard == "reviewer_no_seal":
            radar_case.write(case / "route.json", {"path": "expanded", "reasons": ["x"]})
            radar_case.write(case / "gate.json", {"outcome": "ACCEPTED"})
            with pytest.raises(ValueError, match="check the adjudication"):
                radar_case.assign_prompt(case, "reviewer", "model-strong", "codex-exec")
        elif guard == "disallowed_model":
            with pytest.raises(ValueError, match="models.json"):
                radar_case.assign_prompt(case, "auditor1", "not-in-roster", "codex-exec")
        elif guard == "primary_factcheck_alias_collision":
            # Gateway spelling on auditor1 collides with canonical spelling on factcheck
            radar_case.assign_prompt(case, "auditor1", gw_name, "codex-exec")
            with pytest.raises(ValueError, match="different models"):
                radar_case.assign_prompt(case, "factcheck", canon_name, "codex-exec")
        elif guard == "factcheck_primary_alias_collision":
            # Canonical spelling on factcheck collides with gateway spelling on auditor1
            radar_case.assign_prompt(case, "factcheck", canon_name, "codex-exec")
            with pytest.raises(ValueError, match="different models"):
                radar_case.assign_prompt(case, "auditor1", gw_name, "codex-exec")
        elif guard == "auditor_lane_alias_taken":
            # In-flight case recorded gateway alias spelling in auditor1; canonical spelling in auditor2 is blocked
            info["roles"]["auditor1"] = {"model": gw_name, "host": "codex-exec", "assignment_sha256": "0" * 64, "at": "2026-10-14T00:00:00Z"}
            radar_case.write(case / "case.json", info)
            radar_case.write(case / "route.json", {"path": "expanded", "reasons": ["x"]})
            with pytest.raises(ValueError, match="already uses"):
                radar_case.assign_prompt(case, "auditor2", canon_name, "codex-exec")
        elif guard == "direct_return_reviewer_allowed":
            info["roles"]["factcheck"] = {"model": "model-a", "host": "codex-exec", "assignment_sha256": "0" * 64, "at": "2026-10-14T00:00:00Z"}
            radar_case.write(case / "case.json", info)
            radar_case.write(case / "route.json", {"path": "expanded", "reasons": ["source reviewer returned the primary report"]})
            radar_case.write(case / "SEAL.json", {"at": "2026-10-14T00:00:00Z"})
            radar_case.write(case / "gate.json", {"outcome": "ACCEPTED"})
            (case / "reviewer-v1").mkdir()
            radar_case.write(case / "reviewer-v1" / "review.json", {"basis": "Prior return.", "next_question": "Check?"})
            text = radar_case.assign_prompt(case, "reviewer", "model-a", "codex-exec")
            assert "Prior return." in text
        elif guard == "direct_return_reviewer_without_v1_rejected":
            info["roles"]["factcheck"] = {"model": "model-a", "host": "codex-exec", "assignment_sha256": "0" * 64, "at": "2026-10-14T00:00:00Z"}
            radar_case.write(case / "case.json", info)
            radar_case.write(case / "route.json", {"path": "expanded", "reasons": ["source reviewer returned the primary report"]})
            radar_case.write(case / "SEAL.json", {"at": "2026-10-14T00:00:00Z"})
            radar_case.write(case / "gate.json", {"outcome": "ACCEPTED"})
            with pytest.raises(ValueError, match="models.json"):
                radar_case.assign_prompt(case, "reviewer", "model-a", "codex-exec")


# ===========================================================================
# WF-33: receive_document atomic validation preserves prior files & archives
# ===========================================================================


@settings(deadline=None, max_examples=25)
@given(
    role=st.sampled_from(["auditor1", "reviewer"]),
    fault=st.sampled_from(
        [
            "bad_json",
            "wrong_model",
            "bad_protocol_or_decision",
            "missing_locator_or_basis",
            "bad_sha_or_unsealed",
            "extra_key_or_bad_followups",
            "wrong_assignment_hash",
            "run_stopped",
            "redirected_scratch",
        ]
    ),
    noise=st.text(alphabet=SAFE_ALPHA, min_size=3, max_size=12),
)
def test_wf33_receive_document_preserves_prior_artifacts_and_archives_rejected_reply(role, fault, noise):
    """WF-33 (d77d8f81c73, 0335dbc3c5a): invalid incoming reply is archived without clobbering prior audit or review."""
    with tempfile.TemporaryDirectory() as td, pytest.MonkeyPatch.context() as mp:
        tmp = Path(td).resolve()
        mp.setattr(radar_case, "RESEARCH", tmp / "research")
        mp.setattr(radar_case, "MODELS", _default_models(tmp))

        aid = "GHSA-2345-6789-cfgh"
        case, _, pin = _make_case_tree(tmp, class_id="case-wf33", advisory_ids=[aid], focused=True)
        rec = _fp_record("case-wf33", [aid])
        work = _work_complete(pin)
        good_draft = {"record": rec, "research": work}

        if role == "auditor1":
            radar_case.assign_prompt(case, "auditor1", "primary-model", "magpie-documents")
            _render_role_draft(case, "auditor1", good_draft)
            key_hash = digest(case / "assignments" / "auditor1.md")
            saved_paths = [*(case / "auditor1").glob("*.*"), case / "scratch/auditor1/submission.json"]
            saved = {p: p.read_bytes() for p in saved_paths}

            bad_draft = copy.deepcopy(good_draft)
            reply_model = "primary-model"
            if fault == "bad_json":
                text = f"{{broken json {noise}"
            else:
                if fault == "wrong_model":
                    reply_model = "model-b"
                elif fault == "bad_protocol_or_decision":
                    bad_draft["record"]["protocol_version"] = "1999-01-01.0"
                elif fault == "missing_locator_or_basis":
                    del bad_draft["research"]["ai"]["source_locator"]
                elif fault == "bad_sha_or_unsealed":
                    bad_draft["research"]["ai"]["evidence"] = [{**pin, "sha256": "0" * 64}]
                elif fault == "extra_key_or_bad_followups":
                    bad_draft["unexpected_field"] = noise
                text = json.dumps(bad_draft)
        else:
            # Prepare sealed case ready for reviewer
            radar_case.assign_prompt(case, "auditor1", "primary-model", "magpie-documents")
            _render_role_draft(case, "auditor1", good_draft)
            radar_case.assign_prompt(case, "factcheck", "model-a", "magpie-documents")
            radar_case.write(case / "factcheck" / "facts.json", _matching_facts(rec, pin))
            assert radar_case.seal("run1", "001")["phase"] == "CHECKED"
            radar_case.assign_prompt(case, "reviewer", "model-a", "magpie-documents")
            key_hash = digest(case / "assignments" / "reviewer.md")

            good_review = {
                "decision": "ACCEPT",
                "basis": f"Original accepted review {noise}.",
                "evidence": [pin],
                "reviewed_dimensions": [*CAUSAL_DIMENSIONS, "residual"],
                "follow_ups": [],
            }
            radar_case.write(case / "reviewer" / "review.json", good_review)
            saved = {case / "reviewer" / "review.json": (case / "reviewer" / "review.json").read_bytes()}

            bad_review = copy.deepcopy(good_review)
            reply_model = "model-a"
            if fault == "bad_json":
                text = f"{{broken review {noise}"
            else:
                if fault == "wrong_model":
                    reply_model = "model-b"
                elif fault == "bad_protocol_or_decision":
                    bad_review["decision"] = "MAYBE"
                elif fault == "missing_locator_or_basis":
                    bad_review["basis"] = "   "
                elif fault == "bad_sha_or_unsealed":
                    bad_review["evidence"] = [{"path": str(case / "inputs/source.json"), "sha256": "0" * 64}]
                elif fault == "extra_key_or_bad_followups":
                    bad_review["follow_ups"] = [""]
                text = json.dumps(bad_review)

        reply = tmp / "incoming_reply.json"
        radar_case.write(
            reply,
            {
                "model": reply_model,
                "status": "completed",
                "output": [{"type": "message", "content": [{"type": "output_text", "text": text}]}],
            },
        )
        raw_bytes = reply.read_bytes()
        pre_archive_guard = fault in ("wrong_assignment_hash", "run_stopped", "redirected_scratch")
        if fault == "wrong_assignment_hash":
            key_hash = "0" * 64
        elif fault == "run_stopped":
            (case.parent / "STOP").write_text("stopped")
        elif fault == "redirected_scratch":
            scratch_dir = case / "scratch" / role
            real_target = tmp / f"elsewhere-{role}"
            scratch_dir.rename(real_target)
            scratch_dir.symlink_to(real_target)

        with pytest.raises(ValueError):
            radar_case.receive_document(case, role, reply, key_hash)

        if not pre_archive_guard:
            # Rejected raw bytes MUST be archived in scratch/<role>/response-<sha256>.json
            archived = case / "scratch" / role / f"response-{ledger_store.sha256(raw_bytes)}.json"
            assert archived.is_file() and archived.read_bytes() == raw_bytes
        # Every pre-existing artifact MUST be byte-for-byte unchanged
        for path, old_bytes in saved.items():
            assert path.read_bytes() == old_bytes


# ===========================================================================
# WF-34: receive_document preserves legacy details['case_summary'] in factcheck
# ===========================================================================


@settings(deadline=None, max_examples=30)
@given(
    basis_mode=st.sampled_from(["valid", "blank"]),
    basis_text=st_safe_prose,
    summary_mode=st.sampled_from(["empty", "whitespace", "duplicate_of_basis", "distinct", "non_string"]),
    distinct_summary=st_safe_prose,
    extra_fix_set=st.lists(st_sha40, max_size=2),
    extra_release=st.one_of(st.none(), st.text(alphabet="0123456789.", min_size=3, max_size=8)),
)
def test_wf34_receive_document_preserves_legacy_factcheck_case_summary(
    basis_mode, basis_text, summary_mode, distinct_summary, extra_fix_set, extra_release
):
    """WF-34 (07aba12b4cd): factcheck details.case_summary is folded into basis or rejected if invalid."""
    assume(distinct_summary != basis_text)
    with tempfile.TemporaryDirectory() as td, pytest.MonkeyPatch.context() as mp:
        tmp = Path(td).resolve()
        mp.setattr(radar_case, "RESEARCH", tmp / "research")
        mp.setattr(radar_case, "MODELS", _default_models(tmp))

        aid = "GHSA-2345-6789-cfgh"
        case, _, pin = _make_case_tree(tmp, class_id="case-wf34", advisory_ids=[aid], focused=True)
        radar_case.assign_prompt(case, "factcheck", "model-a", "magpie-documents")
        key_hash = digest(case / "assignments" / "factcheck.md")

        rec = _fp_record("case-wf34", [aid])
        basis = basis_text if basis_mode == "valid" else "   \t "
        summary_val = {
            "empty": "",
            "whitespace": "  \n\t ",
            "duplicate_of_basis": basis_text,
            "distinct": distinct_summary,
            "non_string": 12345,
        }[summary_mode]

        extra_details = {"minimum_fix_set": extra_fix_set}
        if extra_release is not None:
            extra_details["fixed_release"] = extra_release

        facts = _matching_facts(rec, pin, basis=basis, details={**extra_details, "case_summary": summary_val})
        reply = tmp / "fc_reply.json"
        radar_case.write(
            reply,
            {
                "model": "model-a",
                "status": "completed",
                "output": [{"type": "message", "content": [{"type": "output_text", "text": json.dumps(facts)}]}],
            },
        )

        should_succeed = basis_mode == "valid" and summary_mode != "non_string"
        if should_succeed:
            radar_case.receive_document(case, "factcheck", reply, key_hash)
            saved = radar_case.read(case / "factcheck" / "facts.json")
            assert "case_summary" not in saved["details"]
            assert saved["details"] == extra_details
            if summary_mode == "distinct":
                assert saved["basis"] == basis_text + "\n\n" + distinct_summary
            else:
                assert saved["basis"] == basis_text
        else:
            with pytest.raises(ValueError):
                radar_case.receive_document(case, "factcheck", reply, key_hash)
            assert not (case / "factcheck" / "facts.json").exists()


# ===========================================================================
# WF-35: locate_document_pins & case_bundle owned_copy retention
# ===========================================================================


@settings(deadline=None, max_examples=35)
@given(
    fname=st_safe_filename,
    payload=st_nonempty_bytes,
    direction=st.sampled_from(["inputs_to_owned", "owned_to_inputs"]),
    scenario=st.sampled_from(
        [
            "valid_move",
            "source_already_exists",
            "wrong_sha",
            "alternate_symlink",
            "alternate_hardlink",
            "dotdot_source",
            "other_role_dir",
        ]
    ),
)
def test_wf35_locate_document_pins_safe_hash_verified_resolution(fname, payload, direction, scenario):
    """WF-35 (4164eafe54d): locate_document_pins safely resolves hash-verified sibling pins and is idempotent."""
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td).resolve()
        inputs = tmp / "inputs"
        role_dir = tmp / "auditor2"
        owned = role_dir / "evidence"
        other_role = tmp / "auditor1" / "evidence"
        inputs.mkdir()
        owned.mkdir(parents=True)
        other_role.mkdir(parents=True)

        src_dir, alt_dir = (inputs, owned) if direction == "inputs_to_owned" else (owned, inputs)
        alt_file = alt_dir / fname
        alt_file.write_bytes(payload)
        good_sha = digest(alt_file)

        cited_path = str(src_dir / fname)
        cited_sha = good_sha

        if scenario == "source_already_exists":
            (src_dir / fname).write_bytes(b"already-here")
        elif scenario == "wrong_sha":
            cited_sha = "0" * 64 if good_sha != "0" * 64 else "1" * 64
        elif scenario == "alternate_symlink":
            outside = tmp / "outside_target"
            alt_file.rename(outside)
            alt_file.symlink_to(outside)
        elif scenario == "alternate_hardlink":
            os.link(alt_file, tmp / "hardlink_extra")
        elif scenario == "dotdot_source":
            cited_path = str(src_dir / ".." / src_dir.name / fname)
        elif scenario == "other_role_dir":
            cited_path = str(other_role / fname)

        pin = {"path": cited_path, "sha256": cited_sha}
        nested = {"outer": [pin, {"keep": 1, "sha256": cited_sha}], "direct": pin}
        snapshot = copy.deepcopy(nested)

        resolved = radar_case.locate_document_pins(nested, role_dir)
        # Never mutates input in place
        assert nested == snapshot
        # Idempotent
        assert radar_case.locate_document_pins(resolved, role_dir) == resolved

        expected_path = str(alt_file) if scenario == "valid_move" else cited_path
        assert resolved["direct"] == {"path": expected_path, "sha256": cited_sha}
        assert resolved["outer"][0] == {"path": expected_path, "sha256": cited_sha}
        assert resolved["outer"][1] == {"keep": 1, "sha256": cited_sha}


@settings(deadline=None, max_examples=20)
@given(
    owned_bytes=st_nonempty_bytes,
    unverified_bytes=st_nonempty_bytes,
    failed_bytes=st_nonempty_bytes,
)
def test_wf35_case_bundle_owned_copy_retention(owned_bytes, unverified_bytes, failed_bytes):
    """WF-35 (4164eafe54d): case_bundle retains inputs/* owned_copy iff unindexed and matching sealed evidence."""
    assume(len({owned_bytes, unverified_bytes, b'{"official_fixture": true}\n'}) == 3)
    with tempfile.TemporaryDirectory() as td, pytest.MonkeyPatch.context() as mp:
        tmp = Path(td).resolve()
        mp.setattr(radar_case, "RESEARCH", tmp / "research")
        mp.setattr(radar_case, "MODELS", _default_models(tmp))

        aid = "GHSA-2345-6789-cfgh"
        cid = "case-wf35-ok"
        assume(int(hashlib.sha256(cid.encode()).hexdigest(), 16) % 10 != 0)
        case, _, pin = _make_case_tree(tmp, class_id=cid, advisory_ids=[aid], focused=True)

        primary = case / "auditor1"
        ev = primary / "evidence"
        ev.mkdir(exist_ok=True)

        p_owned = case / "inputs" / "release.txt"
        p_unver = case / "inputs" / "unverified.txt"
        p_failed = case / "inputs" / "failed.txt"
        p_owned.write_bytes(owned_bytes)
        (ev / "release.txt").write_bytes(owned_bytes)

        p_unver.write_bytes(unverified_bytes)
        (ev / "unverified.txt").write_bytes(unverified_bytes + b"-diff")

        p_failed.write_bytes(failed_bytes)
        (ev / "failed.txt").write_bytes(failed_bytes)

        index = radar_case.read(case / "inputs" / "SOURCES.json")
        index["sources"].append({"file": "failed.txt", "retained": False})
        radar_case.write(case / "inputs" / "SOURCES.json", index)

        rec = _fp_record(cid, [aid])
        work = _work_complete(pin)
        for extra in (p_owned, p_unver, p_failed):
            work["versions"]["evidence"].append({"path": str(extra), "sha256": digest(extra)})

        radar_case.assign_prompt(case, "auditor1", "primary-model", "codex-exec")
        radar_case.assign_prompt(case, "factcheck", "model-a", "codex-exec")
        _render_role_draft(case, "auditor1", {"record": rec, "research": work})
        radar_case.write(case / "factcheck" / "facts.json", _matching_facts(rec, pin))

        assert radar_case.seal("run1", "001")["phase"] == "CHECKED"
        radar_case.write(case / "reviewer" / "review.json", {"basis": "Checked sources.", "evidence": [pin]})

        bundle = radar_case.case_bundle(case, rec)
        assert set(bundle["blobs"]) == {pin["sha256"], digest(p_owned)}
        assert digest(p_unver) not in bundle["blobs"]
        if digest(p_failed) not in {pin["sha256"], digest(p_owned)}:
            assert digest(p_failed) not in bundle["blobs"]


# ===========================================================================
# WF-36: document_submission nested-research hoisting & alias inference
# ===========================================================================


@settings(deadline=None, max_examples=50)
@given(
    class_id=st_class_id,
    advisory_ids=st.lists(st_official_id, min_size=1, max_size=3, unique_by=lambda s: s.upper()),
    case_mask=st.integers(min_value=0, max_value=(1 << 20) - 1),
    states=st.lists(st.sampled_from(sorted(radar_focus.STATES)), min_size=3, max_size=3),
    research_mode=st.sampled_from(["top", "nested", "both", "neither"]),
    id_mode=st.sampled_from(
        [
            "exact",
            "reordered",
            "mismatched_ids",
            "omitted_valid",
            "omitted_missing_alias",
            "omitted_wrong_disposition",
            "wrong_class_id",
        ]
    ),
)
def test_wf36_document_submission_research_hoisting_and_alias_inference(
    class_id, advisory_ids, case_mask, states, research_mode, id_mode
):
    """WF-36 (8be4482147f): document_submission hoists nested research, infers advisory_ids safely, never mutates input."""
    info = {"class_id": class_id, "advisory_ids": list(advisory_ids)}
    alias_objs = [
        {"id": _perturb_case(aid, case_mask + idx), "state": states[idx]}
        for idx, aid in enumerate(advisory_ids)
    ]
    keyed_state = states[0]

    record: dict = {
        "class_id": class_id if id_mode != "wrong_class_id" else class_id + "-other",
        "advisory_disposition": keyed_state,
        "advisory_aliases": alias_objs,
        "verdict": "NOT_AI",
    }
    if id_mode == "exact":
        record["advisory_ids"] = list(advisory_ids)
    elif id_mode == "reordered":
        assume(len(advisory_ids) >= 2)
        record["advisory_ids"] = list(reversed(advisory_ids))
    elif id_mode == "mismatched_ids":
        record["advisory_ids"] = ["CVE-2099-999999"]
    elif id_mode == "omitted_missing_alias":
        record["advisory_aliases"] = alias_objs[:-1]
    elif id_mode == "omitted_wrong_disposition":
        other_state = next(s for s in sorted(radar_focus.STATES) if s != keyed_state)
        record["advisory_disposition"] = other_state
    # omitted_valid and wrong_class_id omit advisory_ids (or wrong_class_id sets exact)
    if id_mode == "wrong_class_id":
        record["advisory_ids"] = list(advisory_ids)

    sample_research = {"ai": {"finding": "Observed author metadata."}}
    answer: dict = {"record": record}
    if research_mode in ("nested", "both"):
        record["research"] = copy.deepcopy(sample_research)
    if research_mode in ("top", "both"):
        answer["research"] = copy.deepcopy(sample_research)

    original = copy.deepcopy(answer)
    should_succeed = research_mode != "both" and id_mode in ("exact", "omitted_valid")

    if should_succeed:
        out = radar_case.document_submission(answer, info)
        assert answer == original  # Never mutates input
        assert out["record"]["advisory_ids"] == advisory_ids
        assert "research" not in out["record"]
        if research_mode in ("top", "nested"):
            assert out["research"] == sample_research
        else:
            assert "research" not in out
    else:
        with pytest.raises(ValueError):
            radar_case.document_submission(answer, info)
        assert answer == original


# ===========================================================================
# WF-37: outcome() frontier completeness for BLOCKED (causal vs full)
# ===========================================================================


@settings(deadline=None, max_examples=50)
@given(
    class_id=st_class_id,
    delivery_valid=st.booleans(),
    status_kind=st.sampled_from(["accepted", "blocked", "mixed", "empty", "hold"]),
    problems_mode=st.sampled_from(["exact_blocked", "empty", "extra_problem", "wrong_cid"]),
    require_frontier=st.booleans(),
    checked=st.booleans(),
    attribution_first=st.booleans(),
    worklist_dims=st.sets(st.sampled_from(WORK_DIMENSIONS)),
    boundary_dims=st.sets(st.sampled_from(WORK_DIMENSIONS)),
    complete_count=st.integers(min_value=0, max_value=len(WORK_DIMENSIONS) + 1),
)
def test_wf37_outcome_frontier_completeness_causal_vs_full(
    class_id,
    delivery_valid,
    status_kind,
    problems_mode,
    require_frontier,
    checked,
    attribution_first,
    worklist_dims,
    boundary_dims,
    complete_count,
):
    """WF-37 (8be4482147f, 565eb10cb95): outcome() enforces exact ACCEPTED and BLOCKED frontier predicates."""
    rstatus = {
        "accepted": {"ACCEPTED": 1},
        "blocked": {"BLOCKED": 1},
        "mixed": {"ACCEPTED": 1, "BLOCKED": 1},
        "empty": {},
        "hold": {"HOLD": 1},
    }[status_kind]
    problems = {
        "exact_blocked": [f"{class_id}: research remains BLOCKED"],
        "empty": [],
        "extra_problem": [f"{class_id}: research remains BLOCKED", "extra"],
        "wrong_cid": ["other-case: research remains BLOCKED"],
    }[problems_mode]
    result = {
        "delivery_valid": delivery_valid,
        "research_status": rstatus,
        "problems": problems,
        "research_work": {
            "checked": checked,
            "attribution_first": attribution_first,
            "worklist": [{"dimension": d} for d in sorted(worklist_dims)],
            "evidence_boundaries": [{"dimension": d} for d in sorted(boundary_dims)],
            "dimension_counts": {"COMPLETE": complete_count},
        },
    }

    got = radar_case.outcome(result, class_id, require_frontier=require_frontier)

    required = set(CAUSAL_DIMENSIONS if attribution_first else WORK_DIMENSIONS)
    if delivery_valid and rstatus == {"ACCEPTED": 1}:
        expected = "ACCEPTED"
    elif rstatus == {"BLOCKED": 1} and problems == [f"{class_id}: research remains BLOCKED"]:
        if require_frontier:
            frontier_ok = (
                checked
                and not (worklist_dims & required)
                and bool(boundary_dims & required)
                and complete_count >= len(required)
            )
            expected = "BLOCKED" if frontier_ok else None
        else:
            expected = "BLOCKED"
    else:
        expected = None

    assert got == expected


# ===========================================================================
# WF-38: review_of sealed-input tamper immunity, string paths & type safety
# ===========================================================================


@settings(deadline=None, max_examples=25)
@given(
    seal_has_inputs=st.booleans(),
    cite_as_string=st.booleans(),
    tamper=st.sampled_from(["none", "modify_input", "add_unsealed_input", "dotdot_path", "symlink_path"]),
    payload=st_nonempty_bytes,
)
def test_wf38_review_of_sealed_input_tamper_immunity_and_string_paths(
    seal_has_inputs, cite_as_string, tamper, payload
):
    """WF-38 (b8b78a9f87c, 4f2c7f27917, f0bfbf39d85): review_of resists input tampering, resolves string paths, rejects non-canonical paths."""
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td).resolve()
        aid = "GHSA-2345-6789-cfgh"
        case, _, _ = _make_case_tree(tmp, class_id="case-wf38", advisory_ids=[aid], focused=False)

        inp = case / "inputs" / "advisory.json"
        inp.write_bytes(payload)
        orig_sha = digest(inp)
        radar_case.write(
            case / "inputs" / "SOURCES.json",
            {"sources": [{"id": aid, "file": inp.name, "retained": True, "sha256": orig_sha}]},
        )
        (case / "adjudicator" / "evidence").mkdir(exist_ok=True)
        adj_ev = case / "adjudicator" / "evidence" / "receipt.txt"
        adj_ev.write_bytes(b"sealed-adj-receipt")
        (case / "reviewer" / "evidence").mkdir(exist_ok=True)

        seal_doc = {
            "at": "2026-10-14T00:00:00Z",
            "adjudicator": {"files": {str(adj_ev): digest(adj_ev)}},
        }
        if seal_has_inputs:
            seal_doc["inputs"] = {"files": {str(p): digest(p) for p in radar_case.files_of(case / "inputs")}}
        radar_case.write(case / "SEAL.json", seal_doc)

        target_path = inp
        if tamper == "modify_input":
            inp.write_bytes(payload + b"-tampered")
        elif tamper == "add_unsealed_input":
            extra = case / "inputs" / "added.json"
            extra.write_bytes(payload)
            target_path = extra
        elif tamper == "dotdot_path":
            target_path = case / "inputs" / ".." / "inputs" / "advisory.json"
        elif tamper == "symlink_path":
            link = case / "reviewer" / "evidence" / "link.txt"
            link.symlink_to(adj_ev)
            target_path = link

        # Even if caller passes the NEW live digest for a tampered/added input, sealed inputs must reject it!
        live_sha = digest(target_path) if target_path.exists() else "0" * 64
        ev_item = str(target_path) if cite_as_string else {"path": str(target_path), "sha256": live_sha}
        review_in = {
            "decision": "RETURN",
            "basis": "Checking input citation.",
            "next_question": "Is the source intact?",
            "evidence": [ev_item],
        }
        review_snapshot = copy.deepcopy(review_in)

        # Determine exact validity per contract:
        # - symlink in reviewer/evidence triggers files_of ValueError immediately
        # - dotdot path fails path.resolve() != path (or string not in sealed)
        # - when seal_has_inputs: modify_input / add_unsealed_input MUST fail; intact succeeds for both str and dict
        # - when NOT seal_has_inputs (legacy): string paths only look at SEAL.json (not inputs), so str fails;
        #   dict path succeeds on intact/modify/add since legacy hashes live inputs
        if tamper in ("dotdot_path", "symlink_path"):
            should_pass = False
        elif seal_has_inputs:
            should_pass = tamper == "none"
        else:
            should_pass = not cite_as_string

        if should_pass:
            out = radar_case.review_of(case, review_in)
            assert review_in == review_snapshot  # Input never mutated
            assert out["evidence"] == [{"path": str(target_path), "sha256": live_sha}]
        else:
            with pytest.raises(ValueError) as exc_info:
                radar_case.review_of(case, review_in)
            if seal_has_inputs and tamper in ("modify_input", "add_unsealed_input"):
                assert str(target_path) in str(exc_info.value)


@settings(deadline=None, max_examples=25)
@given(
    direct=st.booleans(),
    attribution_first=st.booleans(),
    decision=st.sampled_from(["ACCEPT", "RETURN"]),
    source_kind=st.sampled_from(["conclusion_only", "retained_input", "lane_evidence", "lane_checks", "reviewer_evidence"]),
    dims=st.sets(st.sampled_from([*RESEARCH_FIELDS.keys(), "unknown_dim"])),
    bad_field=st.sampled_from(["none", "bad_basis_type", "bad_path_type", "bad_followups_type", "blank_followup", "blank_next_q"]),
)
def test_wf38_review_of_accept_primary_source_dimensions_and_type_safety(
    direct, attribution_first, decision, source_kind, dims, bad_field
):
    """WF-38 (0164bb53a3e, f62a725bcd2, 834b77f656a, 461f1d3cc77, 565eb10cb95): review_of primary-source, dims & types."""
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td).resolve()
        aid = "GHSA-2345-6789-cfgh"
        case, _, pin = _make_case_tree(
            tmp,
            class_id="case-wf38b",
            advisory_ids=[aid],
            focused=direct,
            attribution_first=attribution_first,
        )
        if direct:
            radar_case.write(case / "route.json", {"path": "direct", "reasons": []})

        report_f = case / "auditor1" / "REPORT.md"
        report_f.write_text("Conclusion report.\n")
        (case / "auditor1" / "evidence").mkdir(exist_ok=True)
        ev_f = case / "auditor1" / "evidence" / "commit.txt"
        ev_f.write_text("Primary commit observation.\n")
        (case / "auditor1" / "checks").mkdir(exist_ok=True)
        chk_f = case / "auditor1" / "checks" / "verify.txt"
        chk_f.write_text("Primary verification check.\n")
        (case / "reviewer" / "evidence").mkdir(exist_ok=True)
        rev_f = case / "reviewer" / "evidence" / "recheck.txt"
        rev_f.write_text("Independent reviewer receipt.\n")

        radar_case.write(
            case / "SEAL.json",
            {
                "at": "2026-10-14T00:00:00Z",
                "inputs": {"files": {str(p): digest(p) for p in radar_case.files_of(case / "inputs")}},
                "auditor1": {
                    "files": {
                        str(report_f): digest(report_f),
                        str(ev_f): digest(ev_f),
                        str(chk_f): digest(chk_f),
                    }
                },
            },
        )

        cited = {
            "conclusion_only": report_f,
            "retained_input": Path(pin["path"]),
            "lane_evidence": ev_f,
            "lane_checks": chk_f,
            "reviewer_evidence": rev_f,
        }[source_kind]

        review = {
            "decision": decision,
            "basis": "Checked cited evidence against the claim.",
            "evidence": [{"path": str(cited), "sha256": digest(cited)}],
            "reviewed_dimensions": sorted(dims),
            "follow_ups": ["Check later branch release."],
            "next_question": "Which commit fixed the branch?" if decision == "RETURN" else None,
        }

        if bad_field == "bad_basis_type":
            review["basis"] = 42
        elif bad_field == "bad_path_type":
            review["evidence"] = [{"path": 999, "sha256": digest(cited)}]
        elif bad_field == "bad_followups_type":
            review["follow_ups"] = "not-a-list"
        elif bad_field == "blank_followup":
            review["follow_ups"] = ["   "]
        elif bad_field == "blank_next_q":
            review["next_question"] = "   "

        required_dims = (set(CAUSAL_DIMENSIONS) | {"residual"}) if attribution_first else set(RESEARCH_FIELDS)
        dims_ok = (not (decision == "ACCEPT" and direct)) or (required_dims <= dims <= set(RESEARCH_FIELDS))
        primary_ok = decision != "ACCEPT" or source_kind != "conclusion_only"
        next_q_ok = decision != "RETURN" or bad_field != "blank_next_q"
        types_ok = bad_field not in ("bad_basis_type", "bad_path_type", "bad_followups_type", "blank_followup")

        if dims_ok and primary_ok and next_q_ok and types_ok:
            res = radar_case.review_of(case, review)
            assert res["decision"] == decision
        else:
            with pytest.raises(ValueError):
                radar_case.review_of(case, review)


# ===========================================================================
# WF-39: with_follow_ups deterministic review-date stamping
# ===========================================================================


@settings(deadline=None, max_examples=50)
@given(
    prior_gap=st.one_of(st.none(), st.just(""), st.just("   "), st_safe_prose),
    include_gap_key=st.booleans(),
    follow_ups=st.one_of(
        st.none(),
        st.just([]),
        st.lists(
            st.builds(lambda l, t, r: l + t + r, st_ws, st_safe_prose, st_ws),
            min_size=1,
            max_size=4,
        ),
    ),
    reviewed_date=st.dates(min_value=date(2020, 1, 1), max_value=date(2035, 12, 31)),
)
def test_wf39_with_follow_ups_deterministic_date_stamping(prior_gap, include_gap_key, follow_ups, reviewed_date):
    """WF-39 (f62a725bcd2, 244f5f430dc): with_follow_ups stamps reviewed_at[:10], ignores wall clock, never mutates."""
    rec = {"class_id": "case-wf39", "verdict": "NOT_AI"}
    if include_gap_key:
        rec["remaining_gap"] = prior_gap
    orig = copy.deepcopy(rec)
    review = {} if follow_ups is None else {"follow_ups": follow_ups}
    reviewed_at = f"{reviewed_date.isoformat()}T23:59:59+00:00"

    with pytest.MonkeyPatch.context() as mp:
        # Wall clock points to a totally different date; must NOT affect output
        mp.setattr(radar_case, "now", lambda: "1999-12-31T00:00:00+00:00")
        out = radar_case.with_follow_ups(rec, review, reviewed_at)

    assert rec == orig
    if not follow_ups:
        assert out == orig
        assert ("remaining_gap" in out) == include_gap_key
    else:
        expected_note = f"Review follow-ups ({reviewed_date.isoformat()}): " + " ".join(x.strip() for x in follow_ups)
        assert "1999-12-31" not in out["remaining_gap"]
        trimmed_prior = str(prior_gap or "").strip() if include_gap_key else ""
        expected_gap = f"{trimmed_prior}\n\n{expected_note}" if trimmed_prior else expected_note
        assert out["remaining_gap"] == expected_gap
        assert {k: v for k, v in out.items() if k != "remaining_gap"} == {
            k: v for k, v in orig.items() if k != "remaining_gap"
        }


# ===========================================================================
# WF-40: cna_repository_advisories crash safety & URL/traversal filtering
# ===========================================================================


@settings(deadline=None, max_examples=40)
@given(
    raw=st.one_of(
        st.binary(min_size=0, max_size=200),
        st.builds(
            lambda v: json.dumps(v).encode("utf-8"),
            st.recursive(
                st.one_of(st.none(), st.booleans(), st.integers(-100, 100), st.text(max_size=20)),
                lambda children: st.one_of(
                    st.lists(children, max_size=4),
                    st.dictionaries(
                        st.sampled_from(["cveMetadata", "cveId", "containers", "cna", "references", "url", "other"]),
                        children,
                        max_size=4,
                    ),
                ),
                max_leaves=10,
            ),
        ),
    ),
    advisory=st_cve_id(),
)
def test_wf40_cna_repository_advisories_crash_safety(raw, advisory):
    """WF-40 (0b5105231b7, d9465ee6904): cna_repository_advisories never crashes on arbitrary or non-dict JSON bytes."""
    with tempfile.TemporaryDirectory() as td:
        p = Path(td) / "cna.json"
        p.write_bytes(raw)
        result = list(radar_case.cna_repository_advisories(p, advisory))
        assert isinstance(result, list)
        for repo, ghsa in result:
            assert isinstance(repo, str) and repo.split("/")[1] not in {".", ".."}
            assert ghsa.startswith("GHSA-")


@settings(deadline=None, max_examples=40)
@given(
    advisory=st_cve_id(),
    advisory_mask=st.integers(min_value=0, max_value=1023),
    id_matches=st.booleans(),
    good_pairs=st.lists(
        st.tuples(
            st_github_repo(),
            st_ghsa_id(),
            st.integers(min_value=0, max_value=1023),
            st.sampled_from(["", "/", "?ref=1", "/?a=b", "#history", "/#sec"]),
        ),
        min_size=0,
        max_size=4,
    ),
    bad_urls=st.lists(
        st.sampled_from(
            [
                "https://github.com/owner/./security/advisories/GHSA-2345-6789-cfgh",
                "https://github.com/owner/../security/advisories/GHSA-2345-6789-cfgh",
                "https://github.com.evil.org/owner/repo/security/advisories/GHSA-2345-6789-cfgh",
                "https://gitlab.com/owner/repo/security/advisories/GHSA-2345-6789-cfgh",
                "https://github.com/owner/repo/security/advisories/GHSA-2345-6789-cfgh/extra",
                "https://github.com/owner/repo/security/advisories/CVE-2025-12345",
            ]
        ),
        max_size=4,
    ),
)
def test_wf40_cna_repository_advisories_url_and_traversal_filtering(
    advisory, advisory_mask, id_matches, good_pairs, bad_urls
):
    """WF-40 (0b5105231b7, d9465ee6904): cna_repository_advisories normalizes valid GitHub URLs and rejects traversal/mismatches."""
    refs = []
    expected = []
    for repo, ghsa, mask, suffix in good_pairs:
        url = f"https://github.com/{_perturb_case(repo, mask)}/security/advisories/{_perturb_case(ghsa, mask)}{suffix}"
        refs.append({"url": url})
        expected.append((repo.lower(), "GHSA-" + ghsa[5:].lower()))
    for url in bad_urls:
        refs.append({"url": url})
    refs.append({"url": 123})
    refs.append("not-a-dict")

    doc = {
        "cveMetadata": {"cveId": advisory.upper() if id_matches else "CVE-1999-00001"},
        "containers": {"cna": {"references": refs}},
    }
    with tempfile.TemporaryDirectory() as td:
        p = Path(td) / "cna.json"
        radar_case.write(p, doc)
        got = list(radar_case.cna_repository_advisories(p, _perturb_case(advisory, advisory_mask)))
        assert got == (expected if id_matches else [])


# ===========================================================================
# WF-41: neutral_packet retains repo advisories & CNA refs without polluting captured
# ===========================================================================


@settings(deadline=None, max_examples=30)
@given(
    cves=st.lists(st_cve_id(), min_size=0, max_size=2, unique_by=str.upper),
    ghsas=st.lists(st_ghsa_id(), min_size=0, max_size=2, unique_by=str.upper),
    repo_mode=st.sampled_from(["valid", "none", "dot", "dotdot", "malformed"]),
    valid_repo=st_github_repo(),
    global_status=st.sampled_from([200, 404, 500]),
    linked_ghsa=st_ghsa_id(),
)
def test_wf41_neutral_packet_retains_repo_and_cna_refs_without_polluting_captured(
    cves, ghsas, repo_mode, valid_repo, global_status, linked_ghsa
):
    """WF-41 (7e3a1762b74, 19e9e5a9dcf, 0b5105231b7): neutral_packet always fetches repo GHSA and tags CNA refs cleanly."""
    advisory_ids = [*cves, *ghsas]
    assume(len(advisory_ids) >= 1)
    assume(linked_ghsa.upper() not in {g.upper() for g in ghsas})

    repo = {
        "valid": valid_repo,
        "none": None,
        "dot": "owner/.",
        "dotdot": "owner/..",
        "malformed": "https://github.com/owner/repo",
    }[repo_mode]

    calls: list[tuple[str, bool, str | None]] = []

    def fake_fetch(ident: str, path: Path, *, issuer: bool = False, repo: str | None = None) -> dict:
        calls.append((ident, issuer, repo))
        if issuer:
            urls = [f"https://github.com/{valid_repo}/security/advisories/{linked_ghsa}"]
            if ghsas and repo_mode == "valid":
                # Also reference an already-assigned GHSA (in different case); must NOT produce a ref-* fetch
                urls.append(f"https://github.com/{valid_repo.upper()}/security/advisories/{ghsas[0].lower()}")
            body = {"cveMetadata": {"cveId": ident.upper()}, "containers": {"cna": {"references": [{"url": u} for u in urls]}}}
            radar_case.write(path, body)
            return {"retained": True, "status": 200, "file": path.name, "sha256": digest(path)}
        if repo is not None:
            radar_case.write(path, {"ghsa_id": ident, "state": "published"})
            return {"retained": True, "status": 200, "file": path.name, "sha256": digest(path)}
        radar_case.write(path, {"id": ident})
        return {"retained": global_status == 200, "status": global_status, "file": path.name, "sha256": digest(path)}

    with tempfile.TemporaryDirectory() as td:
        dest = Path(td) / "inputs"
        row = {"class_id": "case-wf41", "advisory_ids": advisory_ids, "repo": repo}
        radar_case.neutral_packet(dest, row, "2026-10-14T00:00:00Z", fake_fetch)

        sources = radar_case.read(dest / "SOURCES.json")["sources"]
        # 1. For every GHSA, repo-level fetch happens IFF repo is valid owner/repo (independent of global_status!)
        for g in ghsas:
            assert (g, False, None) in calls
            repo_fetches = [r for ident, iss, r in calls if ident == g and not iss and r is not None]
            assert repo_fetches == ([repo] if repo_mode == "valid" else [])
        # 2. For every CVE, both NVD and CNA fetched
        for c in cves:
            assert (c, False, None) in calls
            assert (c, True, None) in calls
        # 3. Referenced GHSAs deduplicated with sorted referenced_by; assigned GHSA never re-fetched as ref-*
        refs = [s for s in sources if "referenced_by" in s]
        if cves:
            assert len(refs) == 1
            assert refs[0]["id"].upper() == linked_ghsa.upper()
            assert refs[0]["referenced_by"] == sorted(cves)
        else:
            assert refs == []
        # 4. prepare_case's captured identity check ALWAYS equals row['advisory_ids']
        captured = list(dict.fromkeys(item["id"] for item in sources if "referenced_by" not in item))
        assert captured == advisory_ids


# ===========================================================================
# WF-42: fetch_advisory omits GITHUB_TOKEN on repo fetches & validates payload
# ===========================================================================


@settings(deadline=None, max_examples=40)
@given(
    id_kind=st.sampled_from(["ghsa", "cve_nvd", "cve_cna", "unrecognized"]),
    ghsa=st_ghsa_id(),
    cve=st_cve_id(),
    id_mask=st.integers(min_value=0, max_value=1023),
    repo=st.one_of(st.none(), st_github_repo()),
    token_set=st.booleans(),
    payload_kind=st.sampled_from(["valid", "wrong_id", "draft_state", "bad_json", "http_404"]),
)
def test_wf42_fetch_advisory_omits_token_on_repo_and_validates_published_payload(
    id_kind, ghsa, cve, id_mask, repo, token_set, payload_kind
):
    """WF-42 (7e3a1762b74): fetch_advisory omits GITHUB_TOKEN on repo queries and verifies published matching GHSA."""
    if id_kind == "ghsa":
        advisory_id, issuer, use_repo = _perturb_case(ghsa, id_mask), False, repo
    elif id_kind == "cve_nvd":
        advisory_id, issuer, use_repo = _perturb_case(cve, id_mask), False, None
    elif id_kind == "cve_cna":
        advisory_id, issuer, use_repo = _perturb_case(cve, id_mask), True, None
    else:
        advisory_id, issuer, use_repo = "RUSTSEC-2026-0001", False, repo
    requests_seen = []

    class _FakeOpener:
        def open(self, request, timeout=45):
            requests_seen.append(request)
            if payload_kind == "http_404":
                raise urllib.error.HTTPError(request.full_url, 404, "Not Found", {}, io.BytesIO(b'{"message":"not found"}'))
            if payload_kind == "bad_json":
                raw = b"{not-json"
            elif payload_kind == "wrong_id":
                raw = json.dumps({"ghsa_id": "GHSA-9999-8888-7777", "state": "published"}).encode()
            elif payload_kind == "draft_state":
                raw = json.dumps({"ghsa_id": advisory_id.upper(), "state": "draft"}).encode()
            else:
                raw = json.dumps({"ghsa_id": advisory_id.swapcase(), "state": "published"}).encode()
            resp = io.BytesIO(raw)
            resp.status = 200
            return resp

    with tempfile.TemporaryDirectory() as td, pytest.MonkeyPatch.context() as mp:
        mp.setattr(radar_case, "_wait_host_rate_limit", lambda host, pause: None)
        mp.setattr(radar_case.urllib.request, "build_opener", lambda *_: _FakeOpener())
        if token_set:
            mp.setenv("GITHUB_TOKEN", "test-secret-token")
            mp.setenv("NVD_API_KEY", "test-nvd-key")
        else:
            mp.delenv("GITHUB_TOKEN", raising=False)
            mp.delenv("NVD_API_KEY", raising=False)

        dest = Path(td) / "advisory.json"
        result = radar_case.fetch_advisory(advisory_id, dest, issuer=issuer, repo=use_repo)

        if id_kind == "unrecognized":
            assert result["retained"] is False
            assert requests_seen == []
            return

        assert len(requests_seen) == 1
        req = requests_seen[0]
        if id_kind == "ghsa":
            if use_repo:
                assert not req.has_header("Authorization")
                assert f"/repos/{use_repo}/security-advisories/{advisory_id}" in req.full_url
            else:
                assert req.has_header("Authorization") == token_set
        elif id_kind == "cve_cna":
            assert req.full_url == "https://cveawg.mitre.org/api/cve/" + advisory_id.upper()
            assert not req.has_header("Authorization")
        elif id_kind == "cve_nvd":
            assert req.full_url == "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=" + advisory_id.upper()
            assert req.has_header("Apikey") == token_set

        assert digest(dest) == result["sha256"]
        if payload_kind == "http_404":
            assert result["retained"] is False and result["status"] == 404
        elif id_kind == "ghsa" and use_repo:
            if payload_kind == "valid":
                assert result["retained"] is True and "error" not in result
            else:
                assert result["retained"] is False and result.get("error")
        else:
            assert result["retained"] is True


# ===========================================================================
# WF-43: _fetch_host & _run_fetch_jobs order and per-host FIFO serialization
# ===========================================================================


@settings(deadline=None, max_examples=35)
@given(
    job_specs=st.lists(
        st.tuples(
            st.sampled_from(["ghsa_global", "ghsa_repo", "cve_nvd", "cve_cna", "other"]),
            st.integers(min_value=0, max_value=3),
            st.integers(min_value=0, max_value=63),
        ),
        min_size=0,
        max_size=9,
    ),
    use_none_fetch=st.booleans(),
)
def test_wf43_fetch_host_mapping_and_run_fetch_jobs_order_and_per_host_fifo(job_specs, use_none_fetch):
    """WF-43 (uncommitted scripts/radar_case.py): _fetch_host maps deterministically; _run_fetch_jobs preserves order & per-host FIFO."""
    jobs = []
    expected_hosts = []
    for idx, (kind, delay_ms, mask) in enumerate(job_specs):
        if kind == "ghsa_global":
            aid, kw, host = _perturb_case(f"GHSA-2345-6789-c{idx:03d}", mask), {}, "api.github.com"
        elif kind == "ghsa_repo":
            aid, kw, host = _perturb_case(f"GHSA-3456-7890-c{idx:03d}", mask), {"repo": "o/r"}, "api.github.com"
        elif kind == "cve_nvd":
            aid, kw, host = _perturb_case(f"CVE-2025-100{idx}", mask), {}, "services.nvd.nist.gov"
        elif kind == "cve_cna":
            aid, kw, host = _perturb_case(f"CVE-2025-200{idx}", mask), {"issuer": True}, "cveawg.mitre.org"
        else:
            aid, kw, host = f"PYSEC-2025-{idx}", {}, "other"
        assert radar_case._fetch_host(aid, issuer=bool(kw.get("issuer")), repo=kw.get("repo")) == host
        jobs.append((kind, aid, Path(f"p{idx}.json"), kw))
        expected_hosts.append((idx, host, delay_ms))

    if use_none_fetch:
        out = radar_case._run_fetch_jobs(None, jobs)
        assert len(out) == len(jobs)
        assert all(entry["retained"] is False and "not retained" in entry["note"] for entry in out)
        return

    lock = threading.Lock()
    active_per_host: dict[str, int] = {}
    max_concurrent_per_host: dict[str, int] = {}
    order_per_host: dict[str, list[int]] = {}
    idx_by_path = {path: (idx, host, delay_ms) for (_, _, path, _), (idx, host, delay_ms) in zip(jobs, expected_hosts)}

    def fake_fetch_advisory(adv, path, **kw):
        idx, host, delay_ms = idx_by_path[path]
        with lock:
            active_per_host[host] = active_per_host.get(host, 0) + 1
            max_concurrent_per_host[host] = max(max_concurrent_per_host.get(host, 0), active_per_host[host])
            order_per_host.setdefault(host, []).append(idx)
        if delay_ms:
            time.sleep(delay_ms * 0.0005)
        with lock:
            active_per_host[host] -= 1
        return {"idx": idx, "id": adv, "host": host}

    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(radar_case, "fetch_advisory", fake_fetch_advisory)
        out = radar_case._run_fetch_jobs(radar_case.fetch_advisory, jobs)

    # Exact input index order preserved
    assert [entry["idx"] for entry in out] == list(range(len(jobs)))
    assert [entry["id"] for entry in out] == [adv for _, adv, _, _ in jobs]
    # Strict per-host serialization (concurrency <= 1) and FIFO index order
    for host, max_c in max_concurrent_per_host.items():
        assert max_c == 1, f"host {host} ran concurrently ({max_c})"
    for host, seen_order in order_per_host.items():
        assert seen_order == sorted(seen_order), f"host {host} violated FIFO: {seen_order}"


# ===========================================================================
# WF-44: prepare_locked / prepare_case / same_sources / state_of
# ===========================================================================


@settings(deadline=None, max_examples=20)
@given(
    class_id=st_class_id,
    initial_id=st_ghsa_id(),
    extra_ids=st.lists(st_cve_id(), min_size=2, max_size=2, unique_by=str.upper),
    repos=st.lists(st_github_repo(), min_size=2, max_size=2, unique=True),
    steps=st.lists(
        st.sampled_from(["noop", "append_alias", "repo_b", "repo_a_revert", "destructive_drop"]),
        min_size=2,
        max_size=5,
    ),
)
def test_wf44_prepare_prefix_repo_refresh_sequences_and_non_colliding_archives(
    class_id, initial_id, extra_ids, repos, steps
):
    """WF-44 (4307903fbef, 7e3a1762b74, 027baee4545, 9803eeb33bf): state_of, same_sources, prefix/repo refresh & archives."""
    with tempfile.TemporaryDirectory() as td, pytest.MonkeyPatch.context() as mp:
        tmp = Path(td).resolve()
        # state_of missing state.json -> PREPARING
        empty_case = tmp / "empty"
        empty_case.mkdir()
        assert radar_case.state_of(empty_case) == {"phase": "PREPARING"}

        # same_sources exactness
        assert radar_case.same_sources({"advisory_ids": [initial_id], "repo": repos[0]}, {"advisory_ids": [initial_id], "repo": repos[0]})
        assert not radar_case.same_sources({"advisory_ids": [initial_id], "repo": repos[0]}, {"advisory_ids": [initial_id], "repo": repos[1]})
        assert not radar_case.same_sources({"advisory_ids": [initial_id], "repo": repos[0]}, {"advisory_ids": [initial_id, extra_ids[0]], "repo": repos[0]})

        mp.setattr(radar_case, "RESEARCH", tmp / "research")
        mp.setattr(radar_case, "MODELS", _default_models(tmp))
        mp.setattr(radar_case, "contract", lambda: _static_contract())
        mp.setattr(claims, "DEFAULT_CLAIMS", tmp / "claims.jsonl")

        fake = _FakeLedger(
            {
                class_id: {
                    "class_id": class_id,
                    "status": "UNANALYZED",
                    "advisory_ids": [initial_id],
                    "repo": repos[0],
                }
            }
        )
        mp.setattr(radar_case, "ledger", fake)
        manifest = tmp / "manifest.txt"
        manifest.write_text(class_id + "\n")

        assert radar_case.prepare("r1", manifest, "leader", "2026-10-14T00:00:00Z", fetch=False)[0]["phase"] == "PREPARED"
        case = radar_case.case_dir("r1", "001")
        orig_claim_id = radar_case.read(case / "case.json")["claim"]["claim_id"]

        next_extra = 0
        expected_archives = 0
        for action in steps:
            row_entry = fake.rows[class_id]
            cur_ids = list(row_entry["row"]["advisory_ids"])
            cur_repo = row_entry["row"]["repo"]

            if action == "noop":
                res = radar_case.prepare("r1", manifest, "leader", "2026-10-14T00:00:00Z", fetch=False)
                assert res == []
            elif action == "append_alias" and next_extra < len(extra_ids):
                row_entry["row"]["advisory_ids"].append(extra_ids[next_extra])
                next_extra += 1
                row_entry["revision"] += 1
                res = radar_case.prepare("r1", manifest, "leader", "2026-10-14T00:00:00Z", fetch=False)
                expected_archives += 1
                assert res[0]["phase"] == "PREPARED"
            elif action == "repo_b":
                if cur_repo != repos[1]:
                    row_entry["row"]["repo"] = repos[1]
                    row_entry["revision"] += 1
                    res = radar_case.prepare("r1", manifest, "leader", "2026-10-14T00:00:00Z", fetch=False)
                    expected_archives += 1
                    assert res[0]["phase"] == "PREPARED"
            elif action == "repo_a_revert":
                if cur_repo != repos[0]:
                    row_entry["row"]["repo"] = repos[0]
                    row_entry["revision"] += 1
                    res = radar_case.prepare("r1", manifest, "leader", "2026-10-14T00:00:00Z", fetch=False)
                    expected_archives += 1
                    assert res[0]["phase"] == "PREPARED"
            elif action == "destructive_drop":
                # Non-prefix change must raise ValueError and leave inputs untouched
                before_sources = (case / "inputs" / "SOURCES.json").read_bytes()
                saved_ids = list(row_entry["row"]["advisory_ids"])
                row_entry["row"]["advisory_ids"] = ["CVE-2099-000001"]
                with pytest.raises(ValueError, match="changed advisory identity"):
                    radar_case.prepare("r1", manifest, "leader", "2026-10-14T00:00:00Z", fetch=False)
                assert (case / "inputs" / "SOURCES.json").read_bytes() == before_sources
                row_entry["row"]["advisory_ids"] = saved_ids

            info = radar_case.read(case / "case.json")
            assert info["claim"]["claim_id"] == orig_claim_id
            assert info["advisory_ids"] == row_entry["row"]["advisory_ids"]
            assert info["repo"] == row_entry["row"]["repo"]
            assert len(list(case.glob("inputs-before-*"))) == expected_archives


@settings(deadline=None, max_examples=20)
@given(
    class_id=st_class_id,
    advisory_id=st_ghsa_id(),
    case_mask=st.integers(min_value=0, max_value=1023),
    claim_target=st.sampled_from(["class_id", "alias"]),
    bad_retry_phase=st.sampled_from(["PREPARED", "SEALED", "LANDED", "HOLD", "STOPPED"]),
)
def test_wf44_prepare_casefolded_claims_interrupted_recovery_and_retry_guards(
    class_id, advisory_id, case_mask, claim_target, bad_retry_phase
):
    """WF-44 (4307903fbef, 7e3a1762b74): casefolded foreign/own claims, atomic staged recovery, retry_hold guards."""
    with tempfile.TemporaryDirectory() as td, pytest.MonkeyPatch.context() as mp:
        tmp = Path(td).resolve()
        mp.setattr(radar_case, "RESEARCH", tmp / "research")
        mp.setattr(radar_case, "MODELS", _default_models(tmp))
        mp.setattr(radar_case, "contract", lambda: _static_contract())
        mp.setattr(claims, "DEFAULT_CLAIMS", tmp / "claims.jsonl")

        fake = _FakeLedger(
            {
                class_id: {
                    "class_id": class_id,
                    "status": "UNANALYZED",
                    "advisory_ids": [advisory_id],
                    "repo": "example/project",
                }
            }
        )
        mp.setattr(radar_case, "ledger", fake)
        manifest = tmp / "manifest.txt"
        manifest.write_text(class_id + "\n")

        # 1. Foreign claim on casefolded class_id OR alias -> FOREIGN_HOLD
        claimed_name = _perturb_case(class_id if claim_target == "class_id" else advisory_id, case_mask)
        foreign = claims.claim(claims.DEFAULT_CLAIMS, claimed_name, "other-leader", scope="foreign-scope")
        res = radar_case.prepare("r1", manifest, "leader", "2026-10-14T00:00:00Z", fetch=False)
        assert res[0]["phase"] == "FOREIGN_HOLD"
        claims.release(claims.DEFAULT_CLAIMS, claimed_name, "other-leader", claim_id=foreign["claim_id"])

        # 2. Interrupted fetch leaves no partial inputs/ and re-running recovers slot 001 (never 002)
        case = radar_case.case_dir("r1", "001")
        meta = radar_case.read(case.parent / "run.json")

        def failing_fetch(*args, **kwargs):
            raise RuntimeError("simulated network interruption")

        with pytest.raises(RuntimeError, match="simulated network interruption"):
            radar_case.prepare_case(meta, case, class_id, failing_fetch, 2, retry_hold=True)
        assert not (case / "inputs").exists()
        assert radar_case.state_of(case)["phase"] == "PREPARING"
        own_claim_count = len(claims.load(claims.DEFAULT_CLAIMS))

        # Re-run succeeds in the SAME slot 001 and reuses own claim without adding a duplicate
        recovered = radar_case.prepare("r1", manifest, "leader", "2026-10-14T00:00:00Z", fetch=False)
        assert recovered[0]["phase"] == "PREPARED"
        assert radar_case.cases("r1") == [case]
        assert len(claims.load(claims.DEFAULT_CLAIMS)) == own_claim_count

        # 3. Foreign hold when inputs/SOURCES.json already exists preserves prior case.json
        case_json_before = (case / "case.json").read_bytes()
        radar_case.set_state(case, "PREPARING")
        foreign2 = claims.claim(claims.DEFAULT_CLAIMS, _perturb_case(advisory_id, case_mask), "third-leader", scope="other-2")
        held = radar_case.prepare_case(meta, case, class_id, None, 2, retry_hold=True)
        assert held["phase"] == "FOREIGN_HOLD"
        assert (case / "case.json").read_bytes() == case_json_before
        claims.release(claims.DEFAULT_CLAIMS, _perturb_case(advisory_id, case_mask), "third-leader", claim_id=foreign2["claim_id"])

        # 4. retry_hold rejects wrong class_id or disallowed phase
        with pytest.raises(ValueError, match="same held or partially prepared"):
            radar_case.prepare_case(meta, case, class_id + "-wrong", None, 2, retry_hold=True)
        radar_case.set_state(case, bad_retry_phase)
        with pytest.raises(ValueError, match="same held or partially prepared"):
            radar_case.prepare_case(meta, case, class_id, None, 2, retry_hold=True)


# ===========================================================================
# WF-45: files_of / freeze link confinement & check --dry-run no-write isolation
# ===========================================================================


@settings(deadline=None, max_examples=25)
@given(
    rel_files=st.lists(
        st.tuples(
            st.sampled_from(["", "evidence", "checks/sub"]),
            st_safe_filename,
            st_nonempty_bytes,
        ),
        min_size=1,
        max_size=5,
        unique_by=lambda t: (t[0], t[1]),
    ),
    fault=st.sampled_from(["clean", "root_symlink", "inner_symlink", "hardlink", "fifo"]),
)
def test_wf45_files_of_and_freeze_reject_links_and_special_files(rel_files, fault):
    """WF-45 (7438bc4eecc): files_of/freeze ignore .git, reject symlinks/hardlinks/special files before chmod."""
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td).resolve()
        try:
            lane = tmp / "auditor1"
            lane.mkdir()
            expected_files = []
            for sub, name, data in rel_files:
                target = (lane / sub / name) if sub else (lane / name)
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(data)
                expected_files.append(target)

            # .git contents (including symlinks/hardlinks) MUST always be ignored
            outside = tmp / "outside.txt"
            outside.write_bytes(b"external-secret")
            outside_mode_before = outside.stat().st_mode
            git_dir = lane / ".git" / "objects"
            git_dir.mkdir(parents=True)
            (git_dir / "pack").write_bytes(b"git-object")
            (git_dir / "sym").symlink_to(outside)
            os.link(outside, git_dir / "hard")

            target_dir = lane
            if fault == "root_symlink":
                link_root = tmp / "lane_link"
                link_root.symlink_to(lane)
                target_dir = link_root
            elif fault == "inner_symlink":
                (lane / "bad_sym.txt").symlink_to(outside)
            elif fault == "hardlink":
                os.link(outside, lane / "bad_hard.txt")
            elif fault == "fifo":
                os.mkfifo(lane / "bad_fifo")

            modes_before = {p: p.stat().st_mode for p in expected_files}

            if fault == "clean":
                found = radar_case.files_of(target_dir)
                assert found == sorted(expected_files)
                pins = radar_case.freeze(target_dir)
                assert set(pins) == {str(p) for p in expected_files}
                for p in expected_files:
                    assert pins[str(p)] == digest(p)
                    assert not (p.stat().st_mode & (stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH))
            else:
                with pytest.raises(ValueError, match="linked"):
                    radar_case.files_of(target_dir)
                with pytest.raises(ValueError, match="linked"):
                    radar_case.freeze(target_dir)
                # ZERO files (inside or outside) had permissions altered!
                assert outside.stat().st_mode == outside_mode_before
                for p, old_mode in modes_before.items():
                    assert p.stat().st_mode == old_mode
        finally:
            _make_writable_tree(tmp)


@settings(deadline=None, max_examples=15)
@given(
    valid_decision=st.booleans(),
    class_id=st_class_id,
    advisory_id=st_ghsa_id(),
)
def test_wf45_check_dry_run_writes_nothing_to_case_dir(valid_decision, class_id, advisory_id):
    """WF-45 (7438bc4eecc): check(..., dry_run=True) never writes any file inside the case directory."""
    with tempfile.TemporaryDirectory() as td, pytest.MonkeyPatch.context() as mp:
        tmp = Path(td).resolve()
        mp.setattr(radar_case, "RESEARCH", tmp / "research")
        mp.setattr(radar_case, "MODELS", _default_models(tmp))

        case, _, pin = _make_case_tree(
            tmp,
            class_id=class_id,
            advisory_ids=[advisory_id],
            focused=False,
            single_draft=False,
            attribution_first=False,
        )
        rec = _fp_record(class_id, [advisory_id])
        work = _work_complete(pin)
        for lane, model in (("auditor1", "model-a"), ("auditor2", "model-b")):
            radar_case.assign_prompt(case, lane, model, "codex-exec")
            _write_lane_files(case / lane, rec, work)
        assert radar_case.seal("run1", "001")["phase"] == "SEALED"
        radar_case.assign_prompt(case, "adjudicator", "model-strong", "codex-exec")
        _write_lane_files(case / "adjudicator", rec, work)
        radar_case.write(
            case / "adjudicator" / "decision.json",
            {
                "status": "ACCEPTED",
                "basis": "Fixture basis." if valid_decision else "",
                "reviewed_dimensions": list(RESEARCH_FIELDS),
                "resolutions": {},
                "evidence": [pin],
            },
        )

        snapshot = {p: p.read_bytes() for p in sorted(case.rglob("*")) if p.is_file()}
        old_mode = case.stat().st_mode
        try:
            # Make case directory read-only to prove dry_run writes ZERO files into case
            case.chmod(0o555)
            res = radar_case.check("run1", "001", dry_run=True)
        finally:
            case.chmod(old_mode)
            _make_writable_tree(tmp)

        assert res["ready"] is valid_decision
        after = {p: p.read_bytes() for p in sorted(case.rglob("*")) if p.is_file()}
        assert after == snapshot
        assert not (case / "decisions.json").exists()
        assert not (case / ".decisions-dry-run.json").exists()


# ===========================================================================
# WF-46: verify_blind & verify_direct post-freeze tamper detection
# ===========================================================================


@settings(deadline=None, max_examples=20)
@given(
    class_id=st_non_holdout_class_id,
    advisory_id=st_ghsa_id(),
    tamper=st.sampled_from(
        [
            "factcheck_add",
            "factcheck_modify",
            "factcheck_delete",
            "inputs_add",
            "inputs_modify",
            "inputs_delete",
            "assignment_modify",
            "same_model_exact",
            "same_model_alias",
            "direct_wrong_reviewer",
            "direct_missing_blind_json",
            "direct_wrong_accepted_role",
        ]
    ),
)
def test_wf46_verify_blind_and_verify_direct_post_freeze_tamper_detection(class_id, advisory_id, tamper):
    """WF-46 (461f1d3cc77): verify_blind/verify_direct freeze factcheck and reject any post-freeze tampering."""
    with tempfile.TemporaryDirectory() as td, pytest.MonkeyPatch.context() as mp:
        tmp = Path(td).resolve()
        try:
            mp.setattr(radar_case, "RESEARCH", tmp / "research")
            mp.setattr(radar_case, "MODELS", _default_models(tmp))

            case, _, pin = _make_case_tree(tmp, class_id=class_id, advisory_ids=[advisory_id], focused=True)
            rec = _fp_record(class_id, [advisory_id])
            work = _work_complete(pin)

            radar_case.assign_prompt(case, "auditor1", "auto/deepseek-v4.1-flash", "codex-exec")
            radar_case.assign_prompt(case, "factcheck", "model-a", "codex-exec")
            _render_role_draft(case, "auditor1", {"record": rec, "research": work})
            radar_case.write(case / "factcheck" / "facts.json", _matching_facts(rec, pin))

            info = radar_case.read(case / "case.json")
            facts1 = radar_case.verify_blind(case, info)
            assert (case / "blind.json").is_file()
            assert not os.access(case / "factcheck" / "facts.json", os.W_OK)
            # Idempotent re-verification succeeds before tampering
            assert radar_case.verify_blind(case, info) == facts1

            # Set up direct review state for verify_direct checks
            radar_case.write(case / "gate.json", {"accepted_role": "auditor1", "outcome": "ACCEPTED"})
            info["roles"]["reviewer"] = {"model": "model-a", "host": "codex-exec", "assignment_sha256": "0" * 64, "at": "2026-10-14T00:00:00Z"}
            radar_case.write(case / "case.json", info)
            radar_case.verify_direct(case, info)

            # Inject single tamper mutation
            if tamper == "factcheck_add":
                (case / "factcheck" / "extra.txt").write_text("added\n")
            elif tamper == "factcheck_modify":
                f = case / "factcheck" / "facts.json"
                f.chmod(0o600)
                f.write_text(f.read_text() + " ")
            elif tamper == "factcheck_delete":
                f = case / "factcheck" / "facts.json"
                f.chmod(0o600)
                f.unlink()
            elif tamper == "inputs_add":
                (case / "inputs" / "extra.json").write_text("{}\n")
            elif tamper == "inputs_modify":
                (case / "inputs" / "source.json").write_text('{"tampered": true}\n')
            elif tamper == "inputs_delete":
                (case / "inputs" / "README.md").unlink()
            elif tamper == "assignment_modify":
                (case / "assignments" / "factcheck.md").write_text("tampered prompt\n")
            elif tamper == "same_model_exact":
                info["roles"]["factcheck"]["model"] = "auto/deepseek-v4.1-flash"
            elif tamper == "same_model_alias":
                info["roles"]["factcheck"]["model"] = "group/auto-deepseek-v4-1-flash"
            elif tamper == "direct_wrong_reviewer":
                info["roles"]["reviewer"]["model"] = "model-b"
            elif tamper == "direct_missing_blind_json":
                (case / "blind.json").unlink()
            elif tamper == "direct_wrong_accepted_role":
                radar_case.write(case / "gate.json", {"accepted_role": "adjudicator", "outcome": "ACCEPTED"})

            if tamper.startswith("direct_"):
                with pytest.raises(ValueError):
                    radar_case.verify_direct(case, info)
            else:
                with pytest.raises((ValueError, FileNotFoundError)):
                    radar_case.verify_blind(case, info)
        finally:
            _make_writable_tree(tmp)


# ===========================================================================
# WF-47: seal() catches route errors into HOLD & sets BLOCKED for direct gap
# ===========================================================================


@settings(deadline=None, max_examples=20)
@given(
    class_id=st_non_holdout_class_id,
    advisory_id=st_ghsa_id(),
    mode=st.sampled_from(
        [
            "direct_fp",
            "direct_not_ai",
            "direct_gap",
            "route_err_wrong_ids",
            "route_err_missing_intro",
            "route_err_cites_index",
        ]
    ),
)
def test_wf47_seal_catches_route_errors_and_sets_direct_blocked_outcome(class_id, advisory_id, mode):
    """WF-47 (4307903fbef, 270d2776009): seal() turns route ValueError into recoverable HOLD and marks direct EVIDENCE_GAP BLOCKED."""
    with tempfile.TemporaryDirectory() as td, pytest.MonkeyPatch.context() as mp:
        tmp = Path(td).resolve()
        try:
            mp.setattr(radar_case, "RESEARCH", tmp / "research")
            mp.setattr(radar_case, "MODELS", _default_models(tmp))

            case, _, pin = _make_case_tree(tmp, class_id=class_id, advisory_ids=[advisory_id], focused=True)
            radar_case.assign_prompt(case, "auditor1", "primary-model", "codex-exec")
            radar_case.assign_prompt(case, "factcheck", "model-a", "codex-exec")

            work = _work_complete(pin)
            if mode == "direct_fp":
                rec = _fp_record(class_id, [advisory_id])
                facts = _matching_facts(rec, pin)
            elif mode == "direct_not_ai":
                rec = _not_ai_record(class_id, [advisory_id])
                facts = _matching_facts(rec, pin)
            elif mode == "direct_gap":
                rec = _gap_record(class_id, [advisory_id])
                work["ai"].update(
                    evidence_grade="UNRESOLVED",
                    missing_fact=rec["remaining_gap"],
                    routes=[
                        {
                            "id": "upstream",
                            "question": rec["remaining_gap"],
                            "source": "Maintainer record",
                            "evidence_type": "release record",
                            "status": "UNAVAILABLE",
                            "observation": "No public commit object exists.",
                            "evidence": [pin],
                        }
                    ],
                )
                facts = _matching_facts(rec, pin, missing_fact=rec["remaining_gap"], missing_dimensions=["ai"])
            elif mode == "route_err_wrong_ids":
                rec = _fp_record(class_id, ["CVE-2099-123456"])
                facts = _matching_facts(_fp_record(class_id, [advisory_id]), pin)
            elif mode == "route_err_missing_intro":
                rec = _not_ai_record(class_id, [advisory_id], intro=None)
                facts = _matching_facts(_fp_record(class_id, [advisory_id]), pin)
            else:
                # Passes lint (file exists + sha matches), fails route source_receipt (inputs/README.md forbidden!)
                readme = case / "inputs" / "README.md"
                readme_pin = {"path": str(readme), "sha256": digest(readme)}
                rec = _fp_record(class_id, [advisory_id])
                work["ai"]["evidence"] = [readme_pin]
                facts = _matching_facts(rec, pin)

            _render_role_draft(case, "auditor1", {"record": rec, "research": work})
            radar_case.write(case / "factcheck" / "facts.json", facts)

            state = radar_case.seal("run1", "001")
            if mode.startswith("route_err_"):
                assert state["phase"] == "HOLD"
                assert state["stage"] == "primary"
                assert state["problems"]
                assert not (case / "SEAL.json").exists()
                assert not (case / "route.json").exists()
            else:
                assert state["phase"] == "CHECKED", state
                gate = radar_case.read(case / "gate.json")
                expected_outcome = "BLOCKED" if mode == "direct_gap" else "ACCEPTED"
                assert gate["outcome"] == expected_outcome
        finally:
            _make_writable_tree(tmp)


# ===========================================================================
# WF-48: decisions() hoists claims['blind'] strictly on exact focused match
# ===========================================================================


@settings(deadline=None, max_examples=30)
@given(
    focused=st.booleans(),
    n_lanes=st.sampled_from([2, 3]),
    claims_shape=st.sampled_from(["lanes_and_blind", "lanes_only", "extra_key", "missing_lane"]),
    blind_val=st.one_of(st_safe_prose, st.just(""), st.just("   "), st.none(), st.integers(1, 9)),
    has_existing_blind_claim=st.booleans(),
)
def test_wf48_decisions_hoists_blind_claim_only_on_exact_focused_match(
    focused, n_lanes, claims_shape, blind_val, has_existing_blind_claim
):
    """WF-48 (3c6814d46e5): decisions() hoists claims['blind'] to blind_claim strictly under exact focused predicate."""
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td).resolve()
        lanes = [f"auditor{i}" for i in range(1, n_lanes + 1)]
        aid = "GHSA-2345-6789-cfgh"
        case, info, pin = _make_case_tree(tmp, class_id="case-wf48", advisory_ids=[aid], focused=focused, lanes=lanes)

        rec = _fp_record("case-wf48", [aid])
        work = _work_complete(pin)
        for role in (*lanes, "adjudicator"):
            _write_lane_files(case / role, rec, work)
        (case / "assignments" / "adjudicator.md").write_text("Adjudicator assignment.\n")

        res_claims = {lane: f"Claim from {lane}." for lane in lanes}
        if claims_shape == "lanes_and_blind":
            res_claims["blind"] = blind_val
        elif claims_shape == "extra_key":
            res_claims["blind"] = blind_val
            res_claims["extra"] = "unexpected"
        elif claims_shape == "missing_lane":
            del res_claims[lanes[-1]]
            res_claims["blind"] = blind_val

        resolution = {
            "claims": copy.deepcopy(res_claims),
            "observation": "Primary doc observed.",
            "reasoning": "Aligned claims.",
            "conclusion": "Settled.",
            "evidence": [pin],
        }
        if has_existing_blind_claim:
            resolution["blind_claim"] = "Already populated blind claim."

        radar_case.write(
            case / "adjudicator" / "decision.json",
            {
                "status": "ACCEPTED",
                "basis": "Fixture basis.",
                "reviewed_dimensions": list(RESEARCH_FIELDS),
                "resolutions": {"ai": resolution},
                "evidence": [pin],
            },
        )

        out = radar_case.decisions(case, info)
        out_res = out["reduction"]["cases"]["case-wf48"]["resolutions"]["ai"]

        should_hoist = (
            focused
            and claims_shape == "lanes_and_blind"
            and isinstance(blind_val, str)
            and bool(blind_val.strip())
            and not has_existing_blind_claim
        )
        if should_hoist:
            assert out_res["blind_claim"] == blind_val
            assert set(out_res["claims"]) == set(lanes)
        else:
            assert out_res["claims"] == res_claims
            if has_existing_blind_claim:
                assert out_res["blind_claim"] == "Already populated blind claim."
            else:
                assert "blind_claim" not in out_res


# ===========================================================================
# WF-49: reopen() strict RETURNED/landing guards & monotonic archive version
# ===========================================================================


@settings(deadline=None, max_examples=25)
@given(
    scenario=st.sampled_from(
        [
            "PREPARING",
            "PREPARED",
            "EXPANDED",
            "SEALED",
            "CHECKED",
            "HOLD",
            "LANDED",
            "STOPPED",
            "FOREIGN_HOLD",
            "RETURNED_WITH_RUNS",
            "RETURNED_WITH_PATCH",
            "RETURNED_NO_ADJUDICATOR",
        ]
    ),
)
def test_wf49_reopen_requires_returned_phase_and_not_landing(scenario):
    """WF-49 (79a79672649, 461f1d3cc77): reopen() rejects non-RETURNED phases and cases that started landing."""
    with tempfile.TemporaryDirectory() as td, pytest.MonkeyPatch.context() as mp:
        tmp = Path(td).resolve()
        mp.setattr(radar_case, "RESEARCH", tmp / "research")
        case, _, _ = _make_case_tree(tmp, class_id="case-wf49", focused=False)

        seal_doc = {"at": "2026-10-14T00:00:00Z", "auditor1": {"files": {}}, "adjudicator": {"files": {}}}
        if scenario == "RETURNED_NO_ADJUDICATOR":
            del seal_doc["adjudicator"]
            phase = "RETURNED"
        elif scenario == "RETURNED_WITH_RUNS":
            phase = "RETURNED"
            (case / "land").mkdir()
            radar_case.write(case / "land" / "runs.json", {"auditor1": {"run_id": "r", "completed": False}})
        elif scenario == "RETURNED_WITH_PATCH":
            phase = "RETURNED"
            (case / "land").mkdir()
            (case / "land" / "patch.jsonl").write_text("{}\n")
        else:
            phase = scenario

        radar_case.write(case / "SEAL.json", seal_doc)
        radar_case.set_state(case, phase)
        snapshot = {p: p.read_bytes() for p in sorted(case.rglob("*")) if p.is_file()}

        with pytest.raises(ValueError, match="returned adjudication"):
            radar_case.reopen("run1", "001")

        after = {p: p.read_bytes() for p in sorted(case.rglob("*")) if p.is_file()}
        assert after == snapshot


@settings(deadline=None, max_examples=25)
@given(
    adj_versions=st.sets(st.integers(min_value=1, max_value=15), max_size=4),
    rev_versions=st.sets(st.integers(min_value=1, max_value=15), max_size=4),
    has_decisions=st.booleans(),
    direct_return_first=st.booleans(),
)
def test_wf49_reopen_monotonic_version_across_adjudicator_and_reviewer_archives(
    adj_versions, rev_versions, has_decisions, direct_return_first
):
    """WF-49 (461f1d3cc77, ef2b1963c2b): reopen() picks max+1 across both adjudicator-v* and reviewer-v* without clobbering."""
    with tempfile.TemporaryDirectory() as td, pytest.MonkeyPatch.context() as mp:
        tmp = Path(td).resolve()
        try:
            mp.setattr(radar_case, "RESEARCH", tmp / "research")
            case, _, _ = _make_case_tree(tmp, class_id="case-wf49b", focused=direct_return_first)

            if direct_return_first:
                # Test direct-review return escalation path too
                radar_case.write(case / "route.json", {"path": "direct", "reasons": []})
                radar_case.write(case / "gate.json", {"outcome": "ACCEPTED"})
                radar_case.write(case / "SEAL.json", {"at": "2026-10-14T00:00:00Z", "auditor1": {"files": {}}})
                radar_case.write(case / "reviewer" / "review.json", {"decision": "RETURN", "next_question": "Q1?"})
                radar_case.set_state(case, "RETURNED")
                st_direct = radar_case.reopen("run1", "001")
                assert st_direct["phase"] == "EXPANDED"
                assert (case / "reviewer-v1" / "review.json").is_file()
                assert (case / "gate-v1.json").is_file()
                assert (case / "SEAL-v1.json").is_file()
                assert radar_case.read(case / "route.json")["path"] == "expanded"
                assert radar_case.read(case / "route.json")["return_question"] == "Q1?"
                return

            # Pre-populate arbitrary adjudicator-v{i}, reviewer-v{j}, and non-numeric distractors
            sentinels = {}
            for v in adj_versions:
                d = case / f"adjudicator-v{v}"
                d.mkdir()
                f = d / "sentinel.txt"
                f.write_text(f"adj-{v}")
                sentinels[f] = f"adj-{v}"
            for v in rev_versions:
                d = case / f"reviewer-v{v}"
                d.mkdir()
                f = d / "sentinel.txt"
                f.write_text(f"rev-{v}")
                sentinels[f] = f"rev-{v}"
            for bad in ("reviewer-vabc", "adjudicator-vold"):
                d = case / bad
                d.mkdir()
                f = d / "sentinel.txt"
                f.write_text(bad)
                sentinels[f] = bad

            adj_rec = case / "adjudicator" / "record.json"
            adj_rec.write_text('{"verdict": "NOT_AI"}\n')
            adj_rec.chmod(0o444)  # Sealed read-only!
            (case / "reviewer" / "review.json").write_text('{"decision": "RETURN"}\n')
            radar_case.write(case / "gate.json", {"outcome": "ACCEPTED"})
            if has_decisions:
                radar_case.write(case / "decisions.json", {"reduction": {}})
            radar_case.write(
                case / "SEAL.json",
                {
                    "at": "2026-10-14T00:00:00Z",
                    "auditor1": {"files": {}},
                    "auditor2": {"files": {}},
                    "adjudicator": {"files": {}},
                    "reviewer": {"files": {}},
                },
            )
            radar_case.set_state(case, "RETURNED")

            expected_v = max(adj_versions | rev_versions, default=0) + 1
            res = radar_case.reopen("run1", "001")

            assert res["phase"] == "SEALED" and res["reopened"] == expected_v
            # All prior archives untouched
            for f, content in sentinels.items():
                assert f.read_text() == content
            # New archives created at expected_v
            assert (case / f"adjudicator-v{expected_v}" / "record.json").read_text() == '{"verdict": "NOT_AI"}\n'
            assert (case / f"reviewer-v{expected_v}" / "review.json").read_text() == '{"decision": "RETURN"}\n'
            assert (case / f"gate-v{expected_v}.json").is_file()
            assert (case / f"decisions-v{expected_v}.json").is_file() == has_decisions
            # New adjudicator dir is writable copy; new reviewer dir is empty
            assert (case / "adjudicator" / "record.json").read_text() == '{"verdict": "NOT_AI"}\n'
            assert os.access(case / "adjudicator" / "record.json", os.W_OK)
            assert list((case / "reviewer").iterdir()) == []
            # SEAL.json dropped adjudicator and reviewer, kept auditors
            new_seal = radar_case.read(case / "SEAL.json")
            assert "adjudicator" not in new_seal and "reviewer" not in new_seal
            assert "auditor1" in new_seal and "auditor2" in new_seal
        finally:
            _make_writable_tree(tmp)


# ===========================================================================
# WF-50: lint_findings withdrawal-source binding & lint SUMMARY.md <= 12 lines
# ===========================================================================


@settings(deadline=None, max_examples=30)
@given(
    summary_nonempty=st.integers(min_value=0, max_value=22),
    blank_positions=st.lists(st.sampled_from(["", "   ", "\t"]), max_size=8),
    withdrawal_contract=st.booleans(),
    withdrawal_bound=st.booleans(),
    extra_unbound_hash=st_sha64,
)
def test_wf50_lint_findings_withdrawal_source_binding_and_summary_line_limit(
    summary_nonempty, blank_positions, withdrawal_contract, withdrawal_bound, extra_unbound_hash
):
    """WF-50 (cd007ff3f48, uncommitted scripts/radar_case.py): withdrawal sources must be in research pins; SUMMARY <= 12 lines."""
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td).resolve()
        aid = "CVE-2025-55555"
        case, _, pin = _make_case_tree(
            tmp,
            class_id="case-wf50",
            advisory_ids=[aid],
            focused=False,
            single_draft=False,
            withdrawal_review=withdrawal_contract,
        )
        assume(extra_unbound_hash != pin["sha256"])

        rec = _fp_record(
            "case-wf50",
            [aid],
            advisory_disposition="REJECTED",
            advisory_aliases=[{"id": aid, "state": "REJECTED"}],
            withdrawal_review={
                aid: {
                    "issuer": "CNA",
                    "date": "2026-01-10",
                    "reason": "Duplicate of another CVE.",
                    "assessment": "identifier_only",
                    "replaced_by": ["CVE-2025-66666"],
                    "case_effect": "Shared claim remains assessed under the replacement ID.",
                    "sources": [
                        {
                            "url": "https://cveawg.mitre.org/api/cve/CVE-2025-55555",
                            "sha256": pin["sha256"] if withdrawal_bound else extra_unbound_hash,
                        }
                    ],
                }
            },
        )
        assert gates.check_withdrawal_review(rec) == []
        work = _work_complete(pin)

        # Interleave non-blank summary lines with blank/whitespace lines
        lines = []
        for i in range(summary_nonempty):
            lines.append(f"Line {i + 1} concise handoff note.")
            if i < len(blank_positions):
                lines.append(blank_positions[i])
        summary_text = "\n".join(lines) + ("\n" if lines else "")

        lane = case / "auditor1"
        _write_lane_files(lane, rec, work, summary=summary_text)

        # 1. lint_findings withdrawal source binding
        findings_problems = radar_case.lint_findings(
            lane, "case-wf50", rec, {"research": work}, {"withdrawal_review": withdrawal_contract, "case_dossier": True}
        )
        has_wd_err = any("cites a withdrawal source missing from research evidence" in p for p in findings_problems)
        assert has_wd_err == (withdrawal_contract and not withdrawal_bound)

        # 2. lint SUMMARY.md concise handoff limit (<= 12 non-empty lines)
        lint_problems = radar_case.lint(lane, "case-wf50")
        if summary_nonempty == 0:
            assert any("missing SUMMARY.md" in p for p in lint_problems)
        else:
            has_limit_err = any("SUMMARY.md exceeds concise handoff limit" in p for p in lint_problems)
            assert has_limit_err == (summary_nonempty > 12)


# ===========================================================================
# WF-51: source_locators & case_bundle primary-source & locator specificity
# ===========================================================================


@settings(deadline=None, max_examples=50)
@given(
    value=st.one_of(
        st.none(),
        st.booleans(),
        st.integers(-10, 10),
        st.dictionaries(st.text(max_size=5), st.text(max_size=5), max_size=2),
        st.text(alphabet=" \t\n", max_size=5),
        st_safe_prose,
        st.lists(st_safe_prose, min_size=0, max_size=4),
        st.lists(st.one_of(st_safe_prose, st.just(""), st.just("  "), st.integers(1, 5), st.none()), min_size=1, max_size=4),
    )
)
def test_wf51_source_locators_normalization(value):
    """WF-51 (4307903fbef): source_locators returns [v] for non-blank str, v for list of non-blank strs, else []."""
    got = radar_case.source_locators(value)
    if isinstance(value, str):
        expected = [value] if value.strip() else []
    elif isinstance(value, list) and all(isinstance(x, str) and x.strip() for x in value):
        expected = value
    else:
        expected = []
    assert got == expected


@settings(deadline=None, max_examples=20)
@given(
    fname=st_safe_filename,
    ev_bytes=st_nonempty_bytes,
    prefixed_locs=st.lists(st.text(alphabet=SAFE_ALPHA, min_size=3, max_size=10), min_size=0, max_size=2),
    generic_locs=st.lists(st.text(alphabet=SAFE_ALPHA, min_size=3, max_size=10), min_size=0, max_size=2),
    fault=st.sampled_from(["valid", "unsealed_pin", "conclusion_only"]),
)
def test_wf51_case_bundle_primary_source_and_locator_specificity(fname, ev_bytes, prefixed_locs, generic_locs, fault):
    """WF-51 (4307903fbef, 4164eafe54d): case_bundle enforces sealed primary sources and filename-prefixed locator selection."""
    assume(fname != "source.json")
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td).resolve()
        aid = "GHSA-2345-6789-cfgh"
        case, _, pin = _make_case_tree(tmp, class_id="case-wf51", advisory_ids=[aid], focused=True)
        radar_case.write(case / "route.json", {"path": "direct", "reasons": []})

        primary = case / "auditor1"
        (primary / "evidence").mkdir(exist_ok=True)
        ev_file = primary / "evidence" / fname
        ev_file.write_bytes(ev_bytes)
        ev_pin = {"path": str(ev_file), "sha256": digest(ev_file)}

        report = primary / "REPORT.md"
        report.write_text("Conclusion only.\n")
        report_pin = {"path": str(report), "sha256": digest(report)}

        unsealed = primary / "evidence" / "unsealed.txt"
        unsealed.write_bytes(b"not-in-seal")
        unsealed_pin = {"path": str(unsealed), "sha256": digest(unsealed)}

        radar_case.write(
            case / "SEAL.json",
            {
                "at": "2026-10-14T00:00:00Z",
                "inputs": {"files": {str(p): digest(p) for p in radar_case.files_of(case / "inputs")}},
                "auditor1": {"files": {str(ev_file): digest(ev_file), str(report): digest(report)}},
            },
        )

        rec = _fp_record("case-wf51", [aid])
        work = _work_complete(pin)
        locators = [f"{fname}: {loc}" for loc in prefixed_locs] + [f"other: {loc}" for loc in generic_locs]
        work["ai"]["source_locator"] = locators if locators else None
        if fault == "valid":
            work["ai"]["evidence"] = [ev_pin]
        elif fault == "unsealed_pin":
            work["ai"]["evidence"] = [unsealed_pin]
        elif fault == "conclusion_only":
            work["ai"]["evidence"] = [report_pin]

        radar_case.write(primary / "research.json", {"research": work})
        radar_case.write(case / "reviewer" / "review.json", {"basis": "Reviewed primary evidence.", "evidence": [pin]})

        if fault == "unsealed_pin":
            with pytest.raises(ValueError, match="not a sealed receipt"):
                radar_case.case_bundle(case, rec)
        elif fault == "conclusion_only":
            with pytest.raises(ValueError, match="ai finding needs a sealed primary source"):
                radar_case.case_bundle(case, rec)
        else:
            bundle = radar_case.case_bundle(case, rec)
            ai_claims = [c for c in bundle["claims"] if c["dimension"] == "ai"]
            assert len(ai_claims) == 1
            if prefixed_locs:
                expected_loc = " · ".join(f"{fname}: {loc}" for loc in prefixed_locs)
            elif generic_locs:
                expected_loc = " · ".join(f"other: {loc}" for loc in generic_locs)
            else:
                expected_loc = fname
            assert ai_claims[0]["locator"] == expected_loc
            unpacked = radar_dossier.unpack(rec, bundle)
            assert unpacked[ev_pin["sha256"]] == ev_bytes


# ===========================================================================
# WF-52: duplicate_tps & _tp_advisory_index oracle + cache invalidation
# ===========================================================================


@settings(deadline=None, max_examples=35)
@given(
    rows_spec=st.lists(
        st.tuples(
            st_class_id,
            st.sampled_from(sorted(ledger_store.ALL_STATUSES)),
            st.booleans(),  # folded?
            st.lists(
                st.sampled_from(["GHSA-1111-2222-3333", "ghsa-1111-2222-3333", "CVE-2025-1001", "cve-2025-1001", "CVE-2025-2002"]),
                min_size=1,
                max_size=3,
            ),
        ),
        min_size=1,
        max_size=10,
        unique_by=lambda t: t[0],
    ),
    query_self_in_rows=st.booleans(),
    query_ids=st.lists(
        st.sampled_from(["GHSA-1111-2222-3333", "ghsa-1111-2222-3333", "CVE-2025-1001", "CVE-2025-2002", "CVE-2025-9999"]),
        min_size=1,
        max_size=3,
    ),
)
def test_wf52_duplicate_tps_oracle_and_cache_invalidation(rows_spec, query_self_in_rows, query_ids):
    """WF-52 (b98248bde52, uncommitted scripts/radar_case.py): duplicate_tps matches oracle, skips folded/non-AI/self, invalidates cache."""
    rows = []
    for cid, status, folded, aids in rows_spec:
        row = {"class_id": cid, "status": status, "advisory_ids": aids}
        if folded:
            row["duplicate_of_class_id"] = "canonical-parent"
        rows.append(row)

    query_row = {
        "class_id": rows[0]["class_id"] if query_self_in_rows else "query-new-case",
        "advisory_ids": query_ids,
    }

    with tempfile.TemporaryDirectory() as td, pytest.MonkeyPatch.context() as mp:
        ledger_path = Path(td).resolve() / "ledger.jsonl"
        mp.setattr(ledger_store, "DEFAULT_LEDGER", ledger_path)
        mp.setattr(radar_case, "_TP_INDEX_CACHE", None)

        def write_table(table):
            ledger_path.write_text("".join(json.dumps(r, sort_keys=True) + "\n" for r in table), encoding="utf-8")

        def oracle(table, q):
            q_upper = {a.upper() for a in q["advisory_ids"]}
            return {
                o["class_id"]
                for o in table
                if o["class_id"] != q["class_id"]
                and o.get("status") in radar_case.AI_STATUSES
                and not o.get("duplicate_of_class_id")
                and (q_upper & {a.upper() for a in o.get("advisory_ids", [])})
            }

        write_table(rows)
        got = radar_case.duplicate_tps(query_row)
        assert len(got) == len(set(got))
        assert set(got) == oracle(rows, query_row)
        assert query_row["class_id"] not in got

        # In-place overwrite with pinned same mtime_ns (and same length!) must invalidate cache immediately
        same_len_row1 = {"class_id": "row-aaaa", "status": "AI_ROOT_CAUSE", "advisory_ids": ["CVE-2025-1001"]}
        same_len_row2 = {"class_id": "row-bbbb", "status": "AI_ROOT_CAUSE", "advisory_ids": ["CVE-2025-1001"]}
        write_table([same_len_row1])
        st_before = ledger_path.stat()
        assert radar_case.duplicate_tps({"class_id": "other", "advisory_ids": ["cve-2025-1001"]}) == ["row-aaaa"]

        write_table([same_len_row2])
        assert ledger_path.stat().st_size == st_before.st_size
        os.utime(ledger_path, ns=(st_before.st_atime_ns, st_before.st_mtime_ns))
        assert radar_case.duplicate_tps({"class_id": "other", "advisory_ids": ["cve-2025-1001"]}) == ["row-bbbb"]


# ===========================================================================
# WF-53: land_case / land_record verdict-status parity, BLOCKED, STOP guard
# ===========================================================================


@settings(deadline=None, max_examples=20)
@given(
    verdict=st.sampled_from(
        [
            "AI_ROOT_CAUSE",
            "AI_CODE_FLAWED",
            "NOT_AI",
            "FALSE_POSITIVE",
            "EVIDENCE_GAP",
            "AI_CAUSAL_CONTRIBUTOR",
            "UNKNOWN_VERDICT",
        ]
    ),
    gate_outcome=st.sampled_from(["ACCEPTED", "BLOCKED"]),
    stop_present=st.booleans(),
    class_id=st_class_id,
    advisory_id=st_ghsa_id(),
)
def test_wf53_land_case_verdict_status_parity_blocked_and_stop_guard(
    verdict, gate_outcome, stop_present, class_id, advisory_id
):
    """WF-53 (da16d80342b, 461f1d3cc77, 4307903fbef): land_case checks STOP, verdict-outcome parity, BLOCKED & site_scope clearing."""
    with tempfile.TemporaryDirectory() as td, pytest.MonkeyPatch.context() as mp:
        tmp = Path(td).resolve()
        try:
            mp.setattr(radar_case, "RESEARCH", tmp / "research")
            mp.setattr(radar_case, "MODELS", _default_models(tmp))
            mp.setattr(claims, "DEFAULT_CLAIMS", tmp / "claims.jsonl")
            empty_ledger = tmp / "ledger.jsonl"
            empty_ledger.write_text("")
            mp.setattr(ledger_store, "DEFAULT_LEDGER", empty_ledger)
            mp.setattr(radar_case, "_TP_INDEX_CACHE", None)

            fake = _FakeLedger(
                {
                    class_id: {
                        "class_id": class_id,
                        "status": "UNANALYZED",
                        "advisory_ids": [advisory_id],
                        "repo": "example/project",
                        "site_scope": "primary",
                        "site_tier": "tier1",
                    }
                }
            )
            mp.setattr(radar_case, "ledger", fake)

            case, info, pin = _make_case_tree(
                tmp,
                class_id=class_id,
                advisory_ids=[advisory_id],
                focused=False,
                single_draft=False,
            )
            # Claim in claims store so release_claim exercises real path cleanly
            real_claim = claims.claim(claims.DEFAULT_CLAIMS, class_id, "leader", scope="run1-001")
            info["claim"] = real_claim
            info["roles"] = {
                r: {"model": "model-a", "host": "codex-exec", "assignment_sha256": "0" * 64, "at": "2026-10-14T00:00:00Z"}
                for r in radar_case.roles_of(info)
            }
            radar_case.write(case / "case.json", info)

            if verdict in ("AI_ROOT_CAUSE", "AI_CODE_FLAWED"):
                rec = _not_ai_record(
                    class_id,
                    [advisory_id],
                    verdict=verdict,
                    ai_on_bic=True,
                    ai_marker={"state": "PRESENT", "sha": "1" * 40, "quote": "Co-authored-by: Claude <noreply@anthropic.com>"},
                    remaining_gap="Minor release branch note.",
                )
            elif verdict == "NOT_AI":
                rec = _not_ai_record(class_id, [advisory_id], remaining_gap="Minor release branch note.")
            elif verdict == "FALSE_POSITIVE":
                rec = _fp_record(class_id, [advisory_id], remaining_gap="Minor note.")
            elif verdict == "EVIDENCE_GAP":
                rec = _gap_record(class_id, [advisory_id])
            else:
                rec = _fp_record(class_id, [advisory_id], verdict=verdict, remaining_gap="Unknown verdict note.")

            work = _work_complete(pin)
            for role in ("auditor1", "auditor2", "adjudicator"):
                _write_lane_files(case / role, rec, work)
            radar_case.write(
                case / "reviewer" / "review.json",
                {
                    "decision": "ACCEPT",
                    "basis": "Verified primary evidence.",
                    "evidence": [pin],
                },
            )
            radar_case.write(case / "gate.json", {"outcome": gate_outcome})
            radar_case.write(
                case / "SEAL.json",
                {
                    "at": "2026-10-14T00:00:00Z",
                    "inputs": {"files": {str(p): digest(p) for p in radar_case.files_of(case / "inputs")}},
                    "auditor1": {"files": radar_case.freeze(case / "auditor1")},
                    "auditor2": {"files": radar_case.freeze(case / "auditor2")},
                    "adjudicator": {"files": radar_case.freeze(case / "adjudicator")},
                },
            )
            radar_case.set_state(case, "CHECKED")
            seal_before = (case / "SEAL.json").read_bytes()

            if stop_present:
                (case.parent / "STOP").write_text("Operating stop")
                res = radar_case.land_case(case)
                assert res.get("run_stopped") is True
                assert fake.calls == []
                assert (case / "SEAL.json").read_bytes() == seal_before
                assert not (case / "land" / "patch.jsonl").exists()
                return

            res = radar_case.land_case(case)
            status = status_of_verdict(verdict)
            valid_pair = status in ledger_store.TERMINAL_STATUSES and (gate_outcome == "BLOCKED") == (status == "BLOCKED")

            if not valid_pair:
                assert res["phase"] == "HOLD" and res["stage"] == "land"
                assert not (case / "land" / "patch.jsonl").exists()
            else:
                assert res["phase"] == "LANDED" and res["status"] == status
                patch = radar_case.read(case / "land" / "patch.jsonl")
                assert patch["row"]["status"] == status
                assert "remaining_gap" not in patch["row"]
                assert "remaining_gap" in patch["row"]["causal_research"]
                if status in radar_case.AI_STATUSES:
                    assert res["publication"] == "PENDING"
                else:
                    assert res["publication"] == "NOT_PUBLIC"
                    assert patch["row"]["site_scope"] is None
                    assert patch["row"]["site_tier"] is None
        finally:
            _make_writable_tree(tmp)


# ===========================================================================
# WF-54: case_status assignment resumption, freshness, STOP/reopened precedence
# ===========================================================================


@settings(deadline=None, max_examples=40)
@given(
    phase=st.sampled_from(
        ["PREPARING", "PREPARED", "EXPANDED", "SEALED", "CHECKED", "HOLD", "LANDED", "RETURNED", "STOPPED", "FOREIGN_HOLD"]
    ),
    focused=st.booleans(),
    n_lanes=st.sampled_from([2, 3]),
    stop_present=st.booleans(),
    reopened=st.sampled_from([None, 0, 1, 2]),
    # Per-role assignment timestamp relation to state['at'] and deliverable completeness
    role_states=st.dictionaries(
        st.sampled_from(["auditor1", "auditor2", "auditor3", "factcheck", "adjudicator", "reviewer"]),
        st.tuples(
            st.sampled_from(["missing", "older", "equal", "newer"]),
            st.sampled_from(["none", "partial", "complete"]),
        ),
        max_size=6,
    ),
)
def test_wf54_case_status_resumption_precedence_and_deliverables(
    phase, focused, n_lanes, stop_present, reopened, role_states
):
    """WF-54 (f57f524a624): case_status enforces exact phase/STOP/reopened/timestamp/deliverable precedence."""
    lanes = [f"auditor{i}" for i in range(1, n_lanes + 1)]
    state_at = "2026-10-15T12:00:00+00:00"
    ts_map = {
        "older": "2026-10-15T11:59:59+00:00",
        "equal": state_at,
        "newer": "2026-10-15T12:00:01+00:00",
    }
    req_files = {
        "factcheck": ("facts.json",),
        "adjudicator": (*radar_case.LANE_FILES, "decision.json"),
        "reviewer": ("review.json",),
    }

    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td).resolve()
        case, info, _ = _make_case_tree(tmp, class_id="case-wf54", focused=focused, lanes=lanes)

        roles_meta = {}
        for role, (ts_kind, file_kind) in role_states.items():
            if ts_kind != "missing":
                roles_meta[role] = {"model": "m", "host": "h", "assignment_sha256": "0" * 64, "at": ts_map[ts_kind]}
            rdir = case / role
            rdir.mkdir(exist_ok=True)
            needed = req_files.get(role, radar_case.LANE_FILES)
            if file_kind == "partial" and len(needed) > 1:
                for fname in needed[:-1]:
                    (rdir / fname).write_text("{}\n")
            elif file_kind == "complete":
                for fname in needed:
                    (rdir / fname).write_text("{}\n")

        info["roles"] = roles_meta
        radar_case.write(case / "case.json", info)
        state_doc = {"phase": phase, "at": state_at, "next": "Original next."}
        if reopened is not None:
            state_doc["reopened"] = reopened
        radar_case.write(case / "state.json", state_doc)
        if stop_present:
            (case.parent / "STOP").write_text("stop")

        got = radar_case.case_status(case)

        steps = {
            "PREPARED": (["auditor1", "factcheck"] if focused else lanes, "seal"),
            "EXPANDED": (["auditor2"], "seal"),
            "SEALED": (["adjudicator"], "check"),
            "CHECKED": (["reviewer"], "land"),
        }
        base = {"case": case.name, "class_id": "case-wf54", **state_doc}

        if phase not in steps:
            assert got == base
        elif stop_present:
            assert got == {**base, "run_stopped": True, "next": "Consult the recorded batch stop."}
        elif reopened:
            assert got == base
        else:
            step_roles, command = steps[phase]
            fresh = {r for r in step_roles if r in roles_meta and roles_meta[r]["at"] >= state_at}
            if not fresh:
                assert got == base
            else:
                unassigned = [r for r in step_roles if r not in fresh]
                if unassigned:
                    assert got["next"] == "Prompt " + ", ".join(unassigned) + "."
                else:
                    pending = [
                        r
                        for r in step_roles
                        if not all((case / r / f).is_file() for f in req_files.get(r, radar_case.LANE_FILES))
                    ]
                    expected_next = (
                        "Check the existing assignments for " + ", ".join(pending) + "."
                        if pending
                        else f"Run {command} to validate the submitted files."
                    )
                    assert got["next"] == expected_next
