from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import audit_record_gates
import audit_reduction_gate
import repo_lint
import site_preflight


def test_repo_lint_passes_on_repository():
    assert repo_lint.run_all(repo_lint.ROOT, check_artifacts=True) == []


def test_repo_lint_catches_ci_neon_push_trigger(tmp_path):
    wf = tmp_path / ".github/workflows/bad.yml"
    wf.parent.mkdir(parents=True)
    wf.write_text("on:\n  push:\n    branches: [main]\njobs:\n  x:\n    env:\n      DATABASE_URL: ${{ secrets.DATABASE_URL }}\n")
    problems = repo_lint.check_ci_off_neon(tmp_path, [".github/workflows/bad.yml"])
    assert any("automatic trigger" in p for p in problems)


def test_repo_lint_catches_forbidden_tracked_dirs():
    problems = repo_lint.check_no_forbidden_tracked_dirs(["research/run1/case.json", ".ai-slop/state/x", "scripts/ok.py"])
    assert len(problems) == 2


def test_repo_lint_catches_cjk_and_forbidden_reader_copy(tmp_path):
    comp = tmp_path / "web/src/components/bad.tsx"
    comp.parent.mkdir(parents=True)
    comp.write_text('export const x = "AI candidate change 中文";\n')
    assert repo_lint.check_english_committed_content(tmp_path, ["web/src/components/bad.tsx"])
    assert repo_lint.check_reader_copy_terminology(tmp_path, ["web/src/components/bad.tsx"])


def test_site_preflight_rejects_filter_allowlist_keys_and_bad_copy():
    errors, _, _ = site_preflight.evaluate(
        {"cases": [], "snapshot": {}},
        allowlist={"skip_cases": ["GHSA-1234-5678-90ab"]},
    )
    assert any("unsupported filter keys" in e for e in errors)


def test_executable_schemas_cover_contracts():
    rec = audit_record_gates.schema_spec()
    assert rec["protocol_version"] == audit_record_gates.CURRENT_PROTOCOL
    assert "AI_ROOT_CAUSE" in rec["verdicts"]["ai"]
    red = audit_reduction_gate.schema_spec()
    assert red["research_contract"] == audit_reduction_gate.RESEARCH_CONTRACT
    assert set(red["work_dimensions"]) == set(audit_reduction_gate.WORK_DIMENSIONS)


def test_reader_copy_errors_prevents_ablation_failure_modes():
    # Hex words and decimal numbers must NOT falsely trigger SHA detection (9/9 Task 1 defect)
    ok = "The AI-assisted change defaced response code 20260101 until the AI-assisted fix closed it."
    assert site_preflight.reader_copy_errors(ok) == []
    # "AI-authored change/fix" and "candidate" terms must be caught (Task 1 Probe 8 failure)
    assert any("forbidden reader term" in e for e in site_preflight.reader_copy_errors(
        "The AI-authored change added an unsafe parser."
    ))
    assert any("forbidden reader term" in e for e in site_preflight.reader_copy_errors(
        "The candidate change added an unsafe parser."
    ))
    # Actual commit SHAs, PR numbers, CJK, and truncated fragments must be caught
    assert site_preflight.reader_copy_errors("Commit a1b2c3d4e5 introduced the flaw.")
    assert site_preflight.reader_copy_errors("Fixed in PR #42.")
    assert site_preflight.reader_copy_errors("Truncated mid sentence")


def test_git_evidence_checks_fix_sha_existence(tmp_path):
    import os, subprocess
    env = {
        **os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_SYSTEM": os.devnull,
        "GIT_AUTHOR_NAME": "Dev", "GIT_AUTHOR_EMAIL": "dev@example.org",
        "GIT_COMMITTER_NAME": "Dev", "GIT_COMMITTER_EMAIL": "dev@example.org",
    }
    subprocess.run(["git", "-C", str(tmp_path), "init", "-q"], check=True, env=env)
    subprocess.run(["git", "-C", str(tmp_path), "commit", "--allow-empty", "-q", "-m", "bic"], check=True, env=env)
    bic = subprocess.check_output(["git", "-C", str(tmp_path), "rev-parse", "HEAD"], text=True, env=env).strip()
    rec = {"class_id": "alias-x", "introducer_sha": bic, "fix_sha": "f" * 40}
    errs = audit_record_gates.check_git_evidence(rec, tmp_path)
    assert any("f" * 40 in e and "unavailable" in e for e in errs)


def test_research_work_rejects_verbatim_finding_copy_in_route(tmp_path):
    pin_file = tmp_path / "source.txt"
    pin_file.write_text("primary evidence\n")
    pin = {"path": str(pin_file), "sha256": audit_reduction_gate.digest(pin_file)}
    long_finding = "The preview handler passes untrusted input directly to eval without validation."
    work = {
        dim: {
            "evidence_grade": "BOUND",
            "work_state": "COMPLETE",
            "finding": long_finding,
            "source_locator": "source.txt:1",
            "evidence": [pin],
            "missing_fact": None,
            "next_permitted_route": None,
            "routes": [{
                "id": "r1",
                "question": "Check source",
                "source": "source.txt",
                "evidence_type": "text",
                "status": "ANSWERED",
                "observation": long_finding if dim == "mechanism" else "Distinct primary observation text.",
                "evidence": [pin],
            }],
        }
        for dim in audit_reduction_gate.CAUSAL_DIMENSIONS
    }
    def noop_receipt(_item, _label):
        pass
    errs, _, _, _ = audit_reduction_gate.check_research_work(work, "alias-x", noop_receipt, attribution_first=True)
    assert any("duplicates dimension finding verbatim" in e for e in errs)


def test_lint_rejects_bloated_summary(tmp_path):
    import json, radar_case
    case = tmp_path / "case"
    role = case / "auditor1"
    role.mkdir(parents=True)
    pin_file = role / "ev.txt"
    pin_file.write_text("receipt\n")
    pin = {"path": "ev.txt", "sha256": audit_reduction_gate.digest(pin_file)}
    (case / "case.json").write_text(json.dumps({"class_id": "alias-x", "contract": {"attribution_first": True}}))
    (role / "REPORT.md").write_text("# Report\n")
    (role / "record.json").write_text(json.dumps({"class_id": "alias-x", "protocol_version": audit_record_gates.CURRENT_PROTOCOL}))
    (role / "research.json").write_text(json.dumps({
        "class_id": "alias-x", "protocol_version": audit_record_gates.CURRENT_PROTOCOL,
        "contract": audit_reduction_gate.RESEARCH_CONTRACT,
        "research": {
            dim: {
                "evidence_grade": "BOUND", "work_state": "COMPLETE",
                "finding": f"Finding for {dim}.", "source_locator": "ev.txt:1",
                "evidence": [pin], "missing_fact": None, "next_permitted_route": None, "routes": [],
            }
            for dim in audit_reduction_gate.CAUSAL_DIMENSIONS
        },
    }))
    (role / "SUMMARY.md").write_text("\n".join(f"Line {i}" for i in range(1, 20)) + "\n")
    problems = radar_case.lint(role, "alias-x")
    assert any("SUMMARY.md exceeds concise handoff limit" in p for p in problems)
