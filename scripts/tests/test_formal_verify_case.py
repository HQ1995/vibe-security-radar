#!/usr/bin/env python3
"""Offline unit tests for the Z3 SMT formal verifier & counterfactual refuter (`scripts/formal_verify_case.py`)."""
from __future__ import annotations

import os
from pathlib import Path
import subprocess
import sys

import z3

REPO = Path(__file__).resolve().parents[2]
SCRIPTS = REPO / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import formal_verify_case as fv


def test_z3_symlink_containment_3_version_differential_proof():
    res = fv._z3_prove_symlink_containment(
        "UNCHECKED_SYMLINK",
        "REBASED_ABS_CHECK_RAW_SYMLINK",
        "REJECT_ABS_AND_CONTAIN_REL",
    )
    assert res["parent"]["z3_status"] == "sat" and res["parent_has_vuln"] is True
    assert res["intro"]["z3_status"] == "sat" and res["intro_has_vuln"] is True
    assert res["intro"]["abstract_witness"]["linkname"].startswith("/")
    assert res["fix"]["z3_status"] == "unsat" and res["fix_resolves_vuln"] is True


def test_z3_js_single_quote_escape_3_version_differential_proof():
    res = fv._z3_prove_js_single_quote_escape(
        "FILE_ABSENT",
        "QUOTE_ONLY_ESCAPE",
        "BACKSLASH_THEN_QUOTE_ESCAPE",
    )
    assert res["parent_has_vuln"] is False
    assert res["intro"]["z3_status"] == "sat" and res["intro_has_vuln"] is True
    assert "\\" in res["intro"]["abstract_witness"]["input_x"]
    assert res["fix"]["z3_status"] == "unsat" and res["fix_resolves_vuln"] is True


def test_z3_auth_fail_open_and_regex_backtracking_proofs():
    auth = fv._z3_prove_auth_fail_open("FILE_ABSENT", "NOOP_DEFAULT_ALLOW", "FAIL_CLOSED_DEFAULT_DENY")
    assert auth["parent_has_vuln"] is False
    assert auth["intro_has_vuln"] is True and auth["intro"]["abstract_witness"]["custom_auth_configured"] is False
    assert auth["fix_resolves_vuln"] is True and auth["fix"]["z3_status"] == "unsat"

    rx = fv._z3_prove_regex_backtracking("OVERLAPPING_WILDCARD_SPLITS", "OVERLAPPING_WILDCARD_SPLITS", "BOUNDED_FIRST_DELIMITER")
    assert rx["parent_has_vuln"] is True and rx["intro_has_vuln"] is True
    assert rx["fix_resolves_vuln"] is True and rx["fix"]["z3_status"] == "unsat"


def test_z3_12_axioms_proof_and_minimal_unsat_core_refutations():
    # 1. AI_CODE_FLAWED uniquely proved; AI_ROOT_CAUSE refuted via parent_has_vuln=True
    base = {
        "claim_refuted": False,
        "intro_is_pre_ai": False,
        "is_external_registry_compromise": False,
        "has_bic_ai_marker": True,
        "marker_anachronistic": False,
        "config_only": False,
        "has_fix_ai_marker": True,
        "has_named_human_id": True,
        "anti_attribution_suppressed": False,
        "mixed_squash": False,
        "universal_ai_squash": False,
        "unreleased_window": False,
        "parent_has_vuln": True,
        "intro_has_vuln": True,
        "intro_resolved": True,
        "dag_order_valid": True,
    }
    ok = fv.verify_verdict_with_z3(base, "AI_CODE_FLAWED")
    assert ok["formal_status"] == "PROVED"
    assert ok["satisfiable_verdicts"] == ["AI_CODE_FLAWED"]
    assert ok["all_verdict_checks"]["AI_ROOT_CAUSE"]["refuted"] is True
    assert "A7_AI_ROOT_CAUSE_REQUIRES_PARENT_SAFE_AND_INTRO_VULN" in ok["all_verdict_checks"]["AI_ROOT_CAUSE"]["unsat_core"]

    # Counterfactual AI_ROOT_CAUSE directly refuted
    ref = fv.verify_verdict_with_z3(base, "AI_ROOT_CAUSE")
    assert ref["formal_status"] == "REFUTED"
    assert "FACT_parent_has_vuln=True" in ref["claimed_unsat_core"]

    # 2. Anti-attribution policy forces EVIDENCE_GAP and refutes NOT_AI
    suppressed = {**base, "has_bic_ai_marker": False, "has_fix_ai_marker": False, "anti_attribution_suppressed": True}
    gap = fv.verify_verdict_with_z3(suppressed, "EVIDENCE_GAP")
    assert gap["formal_status"] == "PROVED"
    not_ai_ref = fv.verify_verdict_with_z3(suppressed, "NOT_AI")
    assert not_ai_ref["formal_status"] == "REFUTED"
    assert "FACT_anti_attribution_suppressed=True" in not_ai_ref["claimed_unsat_core"]

    # 3. Post-AI named human NOT_AI honestly carries DEFEASIBLE_UNDER_DISCLOSURE_AXIOMS grade
    post_human = {**base, "has_bic_ai_marker": False, "has_fix_ai_marker": False}
    defeasible = fv.verify_verdict_with_z3(post_human, "NOT_AI")
    assert defeasible["formal_status"] == "PROVED"
    assert defeasible["epistemic_grade"] == "DEFEASIBLE_UNDER_DISCLOSURE_AXIOMS"

    # 4. Pre-AI chronological NOT_AI carries hard MECHANIZED_ENTAILMENT and refutes AI even with fix-side AI
    pre_ai = {**base, "intro_is_pre_ai": True, "has_bic_ai_marker": False, "has_fix_ai_marker": True}
    hard = fv.verify_verdict_with_z3(pre_ai, "NOT_AI")
    assert hard["formal_status"] == "PROVED"
    assert hard["epistemic_grade"] == "MECHANIZED_ENTAILMENT"
    assert fv.verify_verdict_with_z3(pre_ai, "AI_ROOT_CAUSE")["formal_status"] == "REFUTED"


def test_end_to_end_git_repo_formal_proof_and_smt2_export(tmp_path):
    env_base = {
        **os.environ,
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_CONFIG_SYSTEM": os.devnull,
        "GIT_AUTHOR_NAME": "Ada Human",
        "GIT_AUTHOR_EMAIL": "ada@gatech.edu",
        "GIT_COMMITTER_NAME": "Ada Human",
        "GIT_COMMITTER_EMAIL": "ada@gatech.edu",
    }

    def g(repo: Path, *args: str, extra: dict | None = None) -> str:
        return subprocess.run(
            ["git", "-C", str(repo), *args], check=True, capture_output=True, text=True, env={**env_base, **(extra or {})}
        ).stdout.strip()

    def cmt(repo: Path, files: dict[str, str], msg: str, when: str) -> str:
        for rel, body in files.items():
            p = repo / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(body, encoding="utf-8")
        g(repo, "add", "-A")
        g(repo, "commit", "-q", "-m", msg, extra={"GIT_AUTHOR_DATE": when, "GIT_COMMITTER_DATE": when})
        return g(repo, "rev-parse", "HEAD")

    repo = tmp_path / "repo"
    repo.mkdir()
    g(repo, "init", "-q", "-b", "main")
    intro = cmt(
        repo,
        {"safari.js": """const s = String(x).replace(/'/g, "\\\\'");\n"""},
        "feat: initial\n\nCo-Authored-By: Claude Opus 4.6 <noreply@anthropic.com>",
        "2026-03-18T00:00:00+0000",
    )
    g(repo, "tag", "v1.0.0")
    fix = cmt(
        repo,
        {"safari.js": """const s = escJsSingleQuote(x);\n"""},
        "fix: escape backslashes before quotes",
        "2026-10-10T00:00:00+0000",
    )

    rec = {
        "class_id": "alias-fv-01",
        "advisory_ids": ["GHSA-1111-2222-3333"],
        "verdict": "AI_ROOT_CAUSE",
        "introducer_sha": intro,
        "introducer_parent": None,
        "fix_sha": fix,
        "ai_marker": {"state": "PRESENT", "sha": intro, "source": "commit", "quote": "Co-Authored-By: Claude Opus 4.6 <noreply@anthropic.com>"},
        "fix_ai_marker": {"state": "ABSENT"},
    }
    smt_out = tmp_path / "cert.smt2"
    cert = fv.formal_verify_case(rec, repo=repo, emit_smt2_path=smt_out)
    assert cert["formal_status"] == "PROVED"
    assert cert["merkle_dag"]["release_witness_tag"] == "v1.0.0"
    assert cert["differential_code_proof"]["template"] == "JS_SINGLE_QUOTE_ESCAPE"
    assert cert["differential_code_proof"]["intro_has_vuln"] is True
    assert cert["differential_code_proof"]["fix_resolves_vuln"] is True
    assert smt_out.is_file()
    # Independently parse the exported SMT-LIB2 obligation with Z3
    smt_body = smt_out.read_text(encoding="utf-8").split("(check-sat)")[0]
    parsed = z3.parse_smt2_string(smt_body)
    assert len(parsed) > 10

    # Counterfactual AI_CODE_FLAWED must be REFUTED
    ref = fv.formal_verify_case(rec, repo=repo, claim_verdict="AI_CODE_FLAWED")
    assert ref["formal_status"] == "REFUTED"
    assert "A8_AI_CODE_FLAWED_REQUIRES_PREEXISTING_PARENT_VULN" in ref["claimed_unsat_core"]


def test_12_axioms_unconditional_totality_over_all_65536_fact_vectors():
    """Z3 UNSAT proof: EVERY one of the 2^16 boolean fact vectors admits >= 1 satisfiable verdict."""
    # Check concrete formerly-conflicting vectors directly through verify_verdict_with_z3
    base = {
        "claim_refuted": False, "intro_is_pre_ai": False, "is_external_registry_compromise": False,
        "has_bic_ai_marker": False, "marker_anachronistic": False, "config_only": False,
        "has_fix_ai_marker": False, "has_named_human_id": True, "anti_attribution_suppressed": False,
        "mixed_squash": False, "universal_ai_squash": False, "unreleased_window": False,
        "parent_has_vuln": False, "intro_has_vuln": True, "intro_resolved": True, "dag_order_valid": True,
    }
    for patch in (
        {"claim_refuted": True, "mixed_squash": True},
        {"claim_refuted": True, "anti_attribution_suppressed": True},
        {"intro_is_pre_ai": True, "mixed_squash": True},
        {"is_external_registry_compromise": True, "anti_attribution_suppressed": True},
        {"is_external_registry_compromise": True, "has_bic_ai_marker": True},
    ):
        res = fv.verify_verdict_with_z3({**base, **patch}, "EVIDENCE_GAP")
        assert len(res["satisfiable_verdicts"]) >= 1, (patch, res)

    # Full Z3 universal proof over ALL 2^16 boolean fact vectors using the real _build_axiom_solver!
    s_base, v_base, bvars = fv._build_axiom_solver({})
    axioms_expr = z3.And(*s_base.assertions())
    s_tot = z3.Solver()
    for val in range(len(fv.VERDICT_NAMES)):
        s_tot.add(z3.Not(z3.substitute(axioms_expr, (v_base, z3.IntVal(val)))))
    assert s_tot.check() == z3.unsat, f"Found conflicting fact vector: {s_tot.model()}"


def test_non_circular_fp_pre_ai_boundary_and_disjoint_git_dag(tmp_path):
    # 1. Bogus FALSE_POSITIVE without ground/withdrawal_review is REFUTED (not self-proved!)
    cert_fp = fv.formal_verify_case({"class_id": "alias-c1", "verdict": "FALSE_POSITIVE"})
    assert cert_fp["formal_status"] == "REFUTED"
    assert cert_fp["facts"]["claim_refuted"] is False

    # 2. Empty pre_ai_era_boundary does not crash or falsely set intro_is_pre_ai
    for bad_pre in ({}, {"earliest_observed_date": ""}, {"earliest_observed_date": "2021-99-99"}):
        dag = fv.verify_merkle_dag({"verdict": "AI_ROOT_CAUSE", "pre_ai_era_boundary": bad_pre}, None)
        assert dag["intro_is_pre_ai"] is False

    # 3. Disjoint branches fail dag_order_valid
    dag_disjoint = {
        "repo_verified": True, "intro_exists": True, "fix_exists": True,
        "intro_ne_fix": True, "intro_ancestor_of_fix": False, "fix_ancestor_of_intro": False,
    }
    facts = fv.extract_logical_facts({"verdict": "AI_ROOT_CAUSE"}, dag_disjoint, None)
    assert facts["dag_order_valid"] is False
