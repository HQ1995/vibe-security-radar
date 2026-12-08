#!/usr/bin/env python3
"""Executable repository hygiene and policy linter.

Mechanically enforces invariants previously kept in unstructured prose (AGENTS.md,
ledger.md, release.md):
1. Committed source, docs, and curated reader prose stay in English (no CJK characters).
2. Reader-facing copy uses "AI-assisted change" / "AI-assisted fix" instead of internal
   "candidate" labels ("AI candidate", "candidate change", "candidate commit", "candidate fix",
   "candidate hunk", "AI-assisted vulnerable code").
3. Local runtime/research directories (`research/`, `.ai-slop/`, `artifacts/claims/`) are never tracked.
4. CI workflows touching Neon (`DATABASE_URL`, `requirements-neon.txt`, `psycopg`) never run on
   `push`, `pull_request`, or `schedule` triggers.
5. Offline tests stay off Neon (no unmocked `psycopg.connect` in tests; conftest blocks live connect).
6. Generated canonical exports pass `audit_envelope.py` and `site_preflight.py` offline.
7. No broken relative markdown links in tracked `.md` files.
"""
from __future__ import annotations

import ast
import json
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import audit_envelope
import audit_record_gates
import site_preflight

CJK_RE = site_preflight.CJK_RE
FORBIDDEN_READER_COPY_RE = site_preflight.FORBIDDEN_READER_COPY_RE
FORBIDDEN_TRACKED_PREFIXES = ("research/", ".ai-slop/", "artifacts/claims/")
MD_LINK_RE = re.compile(r"(?<!!)\[[^\]]+\]\(([^)#]+?)(?:#[^)]*)?\)")
NEON_WORKFLOW_MARKERS = ("DATABASE_URL", "requirements-neon.txt", "psycopg")
AUTO_WORKFLOW_TRIGGERS = re.compile(r"^\s*(?:push|pull_request|pull_request_target|schedule)\s*:", re.M)


def tracked_files(root: Path = ROOT) -> list[str]:
    proc = subprocess.run(
        ["git", "-C", str(root), "ls-files"],
        capture_output=True,
        text=True,
        check=True,
    )
    return [line for line in proc.stdout.splitlines() if line.strip()]


def check_no_forbidden_tracked_dirs(files: list[str]) -> list[str]:
    return [
        f"forbidden tracked local path: {f}"
        for f in files
        if any(f.startswith(prefix) for prefix in FORBIDDEN_TRACKED_PREFIXES)
    ]


def check_english_committed_content(root: Path, files: list[str]) -> list[str]:
    problems: list[str] = []
    # Check tracked source/doc/config text files (skip binary assets and raw upstream JSON dumps that carry quoted source code)
    text_exts = {".py", ".ts", ".tsx", ".js", ".mjs", ".css", ".md", ".yml", ".yaml", ".sql", ".txt"}
    for rel in files:
        path = root / rel
        if path.suffix.lower() not in text_exts or not path.is_file():
            continue
        if rel in {"scripts/site_preflight.py", "scripts/repo_lint.py"} or rel.startswith("scripts/tests/"):
            # Skip regex definitions or test fixtures explicitly testing CJK detection
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        if CJK_RE.search(text):
            problems.append(f"non-English (CJK) content in committed file: {rel}")

    curation = root / "scripts/publication-curation.json"
    if curation.is_file():
        data = json.loads(curation.read_text(encoding="utf-8"))
        entries = data.get("cases") if isinstance(data, dict) else data
        iterable = entries.values() if isinstance(entries, dict) else (entries or [])
        for entry in iterable:
            if not isinstance(entry, dict):
                continue
            cid = entry.get("case_id") or entry.get("class_id") or "?"
            for key in ("mechanism", "description"):
                if CJK_RE.search(str(entry.get(key) or "")):
                    problems.append(f"non-English (CJK) content in publication-curation.json {cid}.{key}")
            ce = entry.get("code_evidence")
            if isinstance(ce, dict) and CJK_RE.search(str(ce.get("summary") or "")):
                problems.append(f"non-English (CJK) content in publication-curation.json {cid}.code_evidence.summary")
    return problems


def check_reader_copy_terminology(root: Path, files: list[str]) -> list[str]:
    problems: list[str] = []
    for rel in files:
        if not (rel.startswith("web/src/app/") or rel.startswith("web/src/components/")):
            continue
        if "__tests__" in rel or not rel.endswith((".ts", ".tsx")):
            continue
        path = root / rel
        if not path.is_file():
            continue
        text = path.read_text(encoding="utf-8")
        match = FORBIDDEN_READER_COPY_RE.search(text)
        if match:
            problems.append(
                f"forbidden reader-facing term {match.group(0)!r} in {rel}; "
                'use "AI-assisted change" or "AI-assisted fix"'
            )

    curation = root / "scripts/publication-curation.json"
    if curation.is_file():
        data = json.loads(curation.read_text(encoding="utf-8"))
        entries = data.get("cases") if isinstance(data, dict) else data
        iterable = entries.values() if isinstance(entries, dict) else (entries or [])
        for entry in iterable:
            if not isinstance(entry, dict):
                continue
            cid = entry.get("case_id") or entry.get("class_id") or "?"
            for key in ("mechanism",):
                m = FORBIDDEN_READER_COPY_RE.search(str(entry.get(key) or ""))
                if m:
                    problems.append(f"forbidden reader-facing term {m.group(0)!r} in publication-curation.json {cid}.{key}")
            ce = entry.get("code_evidence")
            if isinstance(ce, dict):
                m = FORBIDDEN_READER_COPY_RE.search(str(ce.get("summary") or ""))
                if m:
                    problems.append(f"forbidden reader-facing term {m.group(0)!r} in publication-curation.json {cid}.code_evidence.summary")
    return problems


def check_ci_off_neon(root: Path, files: list[str]) -> list[str]:
    problems: list[str] = []
    for rel in files:
        if not rel.startswith(".github/workflows/") or not rel.endswith((".yml", ".yaml")):
            continue
        path = root / rel
        if not path.is_file():
            continue
        text = path.read_text(encoding="utf-8")
        if any(marker in text for marker in NEON_WORKFLOW_MARKERS):
            # Strip comments before checking for automated triggers
            uncommented = "\n".join(line.split("#", 1)[0] for line in text.splitlines())
            if AUTO_WORKFLOW_TRIGGERS.search(uncommented):
                problems.append(
                    f"CI workflow {rel} accesses Neon but defines an automatic trigger (push/pull_request/schedule); "
                    "keep Neon workflows manual (workflow_dispatch only)"
                )
    return problems


def check_tests_off_neon(root: Path, files: list[str]) -> list[str]:
    problems: list[str] = []
    conftest = root / "scripts/tests/conftest.py"
    if not conftest.is_file() or "ledger_store" not in conftest.read_text(encoding="utf-8"):
        problems.append("scripts/tests/conftest.py must guard ledger_store.connect against live Neon calls")

    for rel in files:
        if not rel.endswith(".py") or ("test_" not in Path(rel).name):
            continue
        path = root / rel
        if not path.is_file():
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=rel)
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                if node.func.attr == "connect" and isinstance(node.func.value, ast.Name) and node.func.value.id == "psycopg":
                    problems.append(f"test file {rel}:{node.lineno} calls psycopg.connect directly")
    return problems


def check_markdown_links(root: Path, files: list[str]) -> list[str]:
    problems: list[str] = []
    for rel in files:
        if not rel.endswith(".md"):
            continue
        path = root / rel
        if not path.is_file():
            continue
        text = path.read_text(encoding="utf-8")
        # Remove fenced code blocks before checking links
        cleaned = re.sub(r"```[\s\S]*?```", "", text)
        for match in MD_LINK_RE.finditer(cleaned):
            target = match.group(1).strip()
            if not target or target.startswith(("http://", "https://", "mailto:", "file://", "#")) or "{" in target:
                continue
            resolved = (path.parent / target).resolve()
            if not resolved.exists():
                problems.append(f"broken markdown link in {rel}: {target}")
    return problems


def check_generated_artifacts(root: Path) -> list[str]:
    problems: list[str] = []
    ledger = root / "artifacts/ledger.jsonl"
    if ledger.is_file():
        for line in ledger.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            row = json.loads(line)
            v = audit_envelope.violations(row)
            if v:
                problems.append(f"ledger envelope failure {row.get('class_id')}: {'; '.join(v)}")
                break
    pub = root / "web/src/generated/research-data.json"
    if pub.is_file():
        payload = site_preflight.load_json(pub)
        allowlist = site_preflight.load_json(root / "scripts/site_preflight_allowlist.json") if (root / "scripts/site_preflight_allowlist.json").is_file() else {}
        witness = site_preflight.load_json(root / "scripts/published-fix-object-witness.json") if (root / "scripts/published-fix-object-witness.json").is_file() else {}
        errors, _, _ = site_preflight.evaluate(payload, allowlist, fix_object_witness=witness)
        problems.extend(f"site_preflight: {err}" for err in errors[:10])
    return problems


def check_schema_vocabulary_coverage() -> list[str]:
    spec = audit_record_gates.schema_spec()
    text = json.dumps(spec)
    problems: list[str] = []
    for vocab in (
        audit_record_gates.DISPOSITIONS,
        audit_record_gates.GRANULARITIES,
        audit_record_gates.FIX_GRANULARITIES,
        audit_record_gates.LANDING_BASIS,
        audit_record_gates.FP_GROUNDS,
        audit_record_gates.IDENTITY_CLASSES,
        audit_record_gates.DISCLOSURE_STATES,
    ):
        for token in sorted(vocab):
            if token not in text:
                problems.append(f"audit_record_gates.schema_spec() missing vocabulary token {token}")
    return problems


def run_all(root: Path = ROOT, *, check_artifacts: bool = True) -> list[str]:
    files = tracked_files(root)
    problems: list[str] = []
    problems.extend(check_no_forbidden_tracked_dirs(files))
    problems.extend(check_english_committed_content(root, files))
    problems.extend(check_reader_copy_terminology(root, files))
    problems.extend(check_ci_off_neon(root, files))
    problems.extend(check_tests_off_neon(root, files))
    problems.extend(check_markdown_links(root, files))
    problems.extend(check_schema_vocabulary_coverage())
    if check_artifacts:
        problems.extend(check_generated_artifacts(root))
    return problems


def main(argv: list[str] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(description="Run executable repository policy and hygiene lints")
    parser.add_argument("--skip-artifacts", action="store_true", help="skip checking large generated artifacts")
    args = parser.parse_args(argv)
    problems = run_all(ROOT, check_artifacts=not args.skip_artifacts)
    for item in problems:
        print(f"FAIL: {item}", file=sys.stderr)
    if problems:
        print(f"repo_lint: FAIL ({len(problems)} violation(s))", file=sys.stderr)
        return 1
    print("repo_lint: ok")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
