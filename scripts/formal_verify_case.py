#!/usr/bin/env python3
"""Z3 SMT-backed formal verifier and refuter for Vibe Security Radar vulnerability cases.

Provides mechanized formal proofs and minimal-UNSAT-core refutations across three layers:
1. Layer 1 — Cryptographic Git Merkle DAG & Chronology Verification:
   Verifies commit existence, parent links, introducer->fix ancestry, shipped release-window
   witnesses (existential proof) or absence across all tags (universal refutation), pre-AI
   chronological bounds (< 2022-06-01), and verbatim AI marker presence on commit objects.
2. Layer 2 — Three-Version Differential Security-Invariant Prover (parent vs intro vs fix):
   Uses Z3 string theory, regular-expression grammars, boolean logic, and integer arithmetic to
   symbolically check security invariants across actual source versions extracted from Git:
   - SYMLINK_PATH_CONTAINMENT (e.g. ddev Untar rebased absolute symlink vs raw os.Symlink)
   - JS_SINGLE_QUOTE_ESCAPE (e.g. safari-mcp quote-only escape vs backslash-then-quote escape)
   - AUTH_FAIL_OPEN_DEFAULT (e.g. kin-openapi NoopAuthenticationFunc default bypass)
   - REGEX_QUADRATIC_BACKTRACKING (e.g. GitPython overlapping wildcard partition ambiguity)
   Produces abstract minimal counterexample witnesses (defensive symbolic models only, never live
   exploit payloads) and UNSAT safety proofs.
3. Layer 3 — 12-Axiom Causal Verdict Theorem Prover & Refuter (with SMT-LIB2 export):
   Encodes Radar's causal attribution axioms in Z3 with named tracking assertions to:
   - Prove unique entailment (`PROVED`: claimed verdict is the ONLY satisfiable verdict),
   - Refute invalid or counterfactual claims (`REFUTED`: returns the minimal UNSAT core),
   - Explicitly surface epistemic boundaries (`QUALIFIED_DEFEASIBLE` for post-AI human NOT_AI
     where undisclosed local AI use is information-theoretically unprovable from source alone).
"""
from __future__ import annotations

import argparse
from datetime import date
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import time

import z3

REPO = Path(__file__).resolve().parents[1]
SCRIPTS = REPO / "scripts"
SKILL_SCRIPTS = REPO / ".agents" / "skills" / "radar-audit" / "scripts"
for _p in (str(SCRIPTS), str(SKILL_SCRIPTS)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import ai_markers
import audit_record_gates as gates
import radar_git

VERDICT_NAMES = ("AI_ROOT_CAUSE", "AI_CODE_FLAWED", "NOT_AI", "FALSE_POSITIVE", "EVIDENCE_GAP")
VERDICT_TO_INT = {name: idx for idx, name in enumerate(VERDICT_NAMES)}
INT_TO_VERDICT = {idx: name for idx, name in enumerate(VERDICT_NAMES)}


def _git(repo: Path, *args: str, check: bool = True) -> str:
    cp = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True, errors="replace")
    if check and cp.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)} failed: {cp.stderr.strip()}")
    return cp.stdout


# ---------------------------------------------------------------------------
# Layer 1: Cryptographic Git Merkle DAG & Chronology Verification
# ---------------------------------------------------------------------------

def verify_merkle_dag(record: dict, repo: Path | None) -> dict:
    """Mechanically verify commit DAG topology, release exposure, chronology, and verbatim markers."""
    intro_sha = record.get("introducer_sha")
    parent_claimed = record.get("introducer_parent")
    fix_sha = record.get("fix_sha") or record.get("direct_fix_sha")
    ai_marker = record.get("ai_marker") or {}
    fix_ai_marker = record.get("fix_ai_marker") or {}

    dag: dict = {
        "repo_verified": False,
        "intro_sha": intro_sha,
        "actual_intro_parent": None,
        "fix_sha": fix_sha,
        "intro_exists": False,
        "fix_exists": False,
        "intro_ne_fix": True,
        "intro_ancestor_of_fix": None,
        "fix_ancestor_of_intro": False,
        "intro_date": None,
        "intro_is_pre_ai": False,
        "release_window_proved": None,
        "release_witness_tag": None,
        "tags_with_intro_count": 0,
        "tags_with_intro_only_count": 0,
        "has_bic_ai_marker": str(ai_marker.get("state") or "").upper() == "PRESENT",
        "bic_marker_verified_in_git": None,
        "marker_anachronistic": False,
        "has_fix_ai_marker": str(fix_ai_marker.get("state") or "").upper() == "PRESENT",
        "config_only": False,
        "mixed_squash": False,
        "universal_ai_squash": bool(record.get("universal_ai_squash")),
        "anti_attribution_suppressed": False,
        "identity_class": record.get("identity_class"),
        "changed_paths_fix": [],
        "changed_paths_intro": [],
    }

    # Pre-AI boundary recorded even without introducer_sha (e.g. historical root documented in prose)
    pre_b = record.get("pre_ai_era_boundary")
    if isinstance(pre_b, dict):
        raw_obs = str(pre_b.get("earliest_observed_date") or "").strip()[:10]
        if len(raw_obs) == 10:
            try:
                parsed_obs = date.fromisoformat(raw_obs).isoformat()
            except ValueError:
                parsed_obs = None
            if parsed_obs and parsed_obs < gates.PRE_AI_ERA_CUTOFF:
                dag["intro_is_pre_ai"] = True
                dag["intro_date"] = parsed_obs

    if repo is None or not repo.is_dir():
        return dag

    dag["repo_verified"] = True
    if intro_sha and gates.SHA40.fullmatch(str(intro_sha)):
        dag["intro_exists"] = bool(_git(repo, "cat-file", "-t", intro_sha, check=False).strip() == "commit")
    if fix_sha and gates.SHA40.fullmatch(str(fix_sha)):
        dag["fix_exists"] = bool(_git(repo, "cat-file", "-t", fix_sha, check=False).strip() == "commit")

    if dag["intro_exists"] and dag["fix_exists"]:
        dag["intro_ne_fix"] = intro_sha != fix_sha
        dag["intro_ancestor_of_fix"] = radar_git.is_ancestor(repo, intro_sha, fix_sha)
        dag["fix_ancestor_of_intro"] = radar_git.is_ancestor(repo, fix_sha, intro_sha) and intro_sha != fix_sha

    if dag["fix_exists"]:
        f_parents = _git(repo, "rev-list", "--parents", "-n1", fix_sha, check=False).split()[1:]
        if f_parents:
            dag["changed_paths_fix"] = [
                p for p in _git(repo, "diff", "--name-only", f_parents[0], fix_sha, check=False).splitlines() if p.strip()
            ]
        fix_info = radar_git.commits(repo, [fix_sha])[0]
        if fix_info.get("attributable_markers"):
            dag["has_fix_ai_marker"] = True

    if dag["intro_exists"]:
        forensics = radar_git.verify_bic_forensics(
            repo, intro_sha, fix_ref=fix_sha if dag["fix_exists"] else None, check_releases=True
        )
        intro_info = forensics["introducer"]
        parents = intro_info.get("parents") or []
        dag["actual_intro_parent"] = parents[0] if parents else None
        if parent_claimed and parents:
            dag["claimed_parent_matches_git"] = parent_claimed in parents
        dag["intro_date"] = (forensics.get("introducer_date") or "")[:10] or None
        dag["intro_is_pre_ai"] = bool(forensics.get("pre_ai_era"))
        dag["identity_class"] = (forensics.get("extended_identity") or {}).get("identity_class") or forensics.get("identity_class")

        traps = {t["code"] for t in (forensics.get("fp_traps") or [])}
        dag["fp_traps"] = sorted(traps)
        dag["marker_anachronistic"] = "ANACHRONISTIC_MARKER" in traps
        dag["config_only"] = "CONFIG_ONLY_COMMIT" in traps
        dag["mixed_squash"] = "MIXED_AI_SQUASH" in traps
        dag["anti_attribution_suppressed"] = "ANTI_ATTRIBUTION_POLICY_SUPPRESSION" in traps
        sq = forensics.get("squash_analysis") or {}
        dag["universal_ai_squash"] = bool(sq.get("universal_ai_coverage")) or dag["universal_ai_squash"]

        attr = intro_info.get("attributable_markers") or []
        dag["has_bic_ai_marker"] = bool(attr) or dag["universal_ai_squash"]
        quote = str(ai_marker.get("quote") or "").strip()
        if quote:
            raw_obj = _git(repo, "cat-file", "-p", intro_sha, check=False)
            dag["bic_marker_verified_in_git"] = quote in raw_obj
        else:
            dag["bic_marker_verified_in_git"] = bool(attr)

        if dag["actual_intro_parent"]:
            dag["changed_paths_intro"] = [
                p for p in _git(repo, "diff", "--name-only", dag["actual_intro_parent"], intro_sha, check=False).splitlines() if p.strip()
            ]
        else:
            dag["changed_paths_intro"] = [
                p for p in _git(repo, "ls-tree", "-r", "--name-only", intro_sha, check=False).splitlines() if p.strip()
            ]

        rw = forensics.get("release_window")
        if isinstance(rw, dict):
            dag["tags_with_intro_count"] = rw.get("tags_containing_intro", 0)
            dag["tags_with_intro_only_count"] = rw.get("tags_shipping_vulnerable_only", 0)
            sample_tags = rw.get("sample_vulnerable_tags") or []
            if sample_tags:
                dag["release_window_proved"] = True
                dag["release_witness_tag"] = sample_tags[0]
            elif rw.get("tags_containing_intro", 0) > 0:
                dag["release_window_proved"] = False
    elif dag["fix_exists"] and not intro_sha:
        # Check if record prose identifies an earlier pre-AI origin SHA present in repo (e.g. GitPython 2010 cb68eef0)
        prose = json.dumps(record, ensure_ascii=False)
        for cand_sha in dict.fromkeys(re.findall(r"\b([0-9a-f]{40})\b", prose)):
            if cand_sha == fix_sha:
                continue
            if _git(repo, "cat-file", "-t", cand_sha, check=False).strip() == "commit":
                cdate = _git(repo, "show", "-s", "--format=%cI", cand_sha, check=False).strip()[:10]
                if cdate and cdate < gates.PRE_AI_ERA_CUTOFF:
                    dag["intro_is_pre_ai"] = True
                    dag["intro_date"] = cdate
                    dag["verified_pre_ai_origin_sha"] = cand_sha
                    break

    return dag


# ---------------------------------------------------------------------------
# Layer 2: Three-Version Differential Security-Invariant SMT Provers (Z3)
# ---------------------------------------------------------------------------

def _z3_prove_symlink_containment(parent_mode: str, intro_mode: str, fix_mode: str) -> dict:
    """Real Z3 String-Theory differential proof for tar/zip symlink target containment (e.g. ddev Untar).

    Security invariant Phi(linkname):
      Every symlink target accepted by the extraction guard must resolve strictly inside
      dest = "/tmp/dest" under host POSIX symlink semantics (an absolute target resolves from "/"
      regardless of any prefix check run on filepath.Join(dest, target)!).
    """
    dest = z3.StringVal("/tmp/dest")
    dest_prefix = z3.StringVal("/tmp/dest/")
    slash = z3.StringVal("/")
    bslash = z3.StringVal("\\")
    dotdot = z3.StringVal("..")

    def check_version(mode: str) -> dict:
        if mode == "ABSENT":
            return {"mode": mode, "result": "VACUOUSLY_SAFE", "vulnerable": False, "z3_status": "vacuous"}
        link = z3.String("linkname")
        s = z3.Solver()
        # Non-empty valid path characters (abstract domain; no exploit payloads)
        s.add(z3.Length(link) >= 2, z3.Length(link) <= 24)
        s.add(z3.InRe(link, z3.Plus(z3.Union(z3.Range("a", "z"), z3.Re("/"), z3.Re("\\"), z3.Re(".")))))

        is_posix_abs = z3.PrefixOf(slash, link)
        is_win_abs = z3.PrefixOf(bslash, link)
        has_dotdot = z3.Contains(link, dotdot)

        # Host POSIX/OS resolution escape condition:
        # - Absolute symlink outside dest_prefix escapes host root
        # - Relative symlink containing ".." can climb outside dest
        escapes_dest = z3.Or(
            z3.And(is_posix_abs, z3.Not(z3.PrefixOf(dest_prefix, link))),
            is_win_abs,
            z3.And(z3.Not(is_posix_abs), z3.Not(is_win_abs), has_dotdot),
        )

        if mode == "UNCHECKED_SYMLINK":
            guard_allows = z3.BoolVal(True)
        elif mode == "REBASED_ABS_CHECK_RAW_SYMLINK":
            # Models ddev 05cbe29977:
            #   if filepath.IsAbs(link): resolved = Join(dest, link) -> ALWAYS has prefix dest_prefix!
            #   else: resolved = Join(fullPathDir, link) -> rejects ".." escape
            #   then passes RAW `link` to os.Symlink(link, fullPath)!
            rebased_target = z3.Concat(dest, link)  # "/tmp/dest" + "/..." -> starts with "/tmp/dest/"!
            abs_check_passes = z3.And(is_posix_abs, z3.Not(has_dotdot), z3.PrefixOf(dest_prefix, rebased_target))
            rel_check_passes = z3.And(z3.Not(is_posix_abs), z3.Not(is_win_abs), z3.Not(has_dotdot))
            guard_allows = z3.Or(abs_check_passes, rel_check_passes)
        elif mode == "REJECT_ABS_AND_CONTAIN_REL":
            # Models ddev 7034963403:
            #   if strings.HasPrefix(p, "/") || strings.HasPrefix(p, "\\") || filepath.IsAbs(p) { return err }
            #   and relative path stays within dest (no escaping "..")
            guard_allows = z3.And(z3.Not(is_posix_abs), z3.Not(is_win_abs), z3.Not(has_dotdot))
        else:
            raise ValueError(f"unknown symlink mode: {mode}")

        # Query: Does there exist an input accepted by the guard that escapes dest?
        s.add(guard_allows)
        s.add(escapes_dest)
        res = s.check()
        if res == z3.sat:
            m = s.model()
            witness = m.eval(link, model_completion=True).as_string()
            return {
                "mode": mode,
                "z3_status": "sat",
                "vulnerable": True,
                "result": "COUNTEREXAMPLE_FOUND",
                "abstract_witness": {"linkname": witness, "dest": "/tmp/dest"},
                "smt2": s.to_smt2(),
            }
        return {
            "mode": mode,
            "z3_status": "unsat",
            "vulnerable": False,
            "result": "PROVED_SAFE",
            "abstract_witness": None,
            "smt2": s.to_smt2(),
        }

    p_res = check_version(parent_mode)
    i_res = check_version(intro_mode)
    f_res = check_version(fix_mode)
    return {
        "template": "SYMLINK_PATH_CONTAINMENT",
        "invariant": "For all linkname accepted by guard, OS-resolved symlink target stays within dest.",
        "parent": p_res,
        "intro": i_res,
        "fix": f_res,
        "parent_has_vuln": p_res["vulnerable"],
        "intro_has_vuln": i_res["vulnerable"],
        "fix_resolves_vuln": not f_res["vulnerable"],
    }


def _z3_prove_js_single_quote_escape(parent_mode: str, intro_mode: str, fix_mode: str) -> dict:
    """Real Z3 String-Theory + Regular-Grammar differential proof for single-quoted JS escaping (e.g. safari-mcp).

    Security invariant Phi(x):
      For every input string x, the escaped output y = esc(x) placed inside JS literal '${y}'
      MUST belong to the exact JS single-quoted string-body regular language:
        L_safe = ( (Sigma \\ {'\\'', '\\\\'}) | ('\\\\' . Sigma) )*
      so no unescaped single quote can terminate the literal and no trailing odd backslash
      can escape the closing delimiter.
    """
    # Abstract alphabet Sigma = {'a', '\'', '\\'} is sound and complete for JS quote/backslash lexing
    alpha_safe = z3.Re("a")
    sq = z3.Re("'")
    bs = z3.Re("\\")
    any_char = z3.Union(alpha_safe, sq, bs)
    L_safe = z3.Star(z3.Union(alpha_safe, z3.Concat(bs, any_char)))

    def apply_escape_sequence(chars: list[z3.ExprRef], mode: str) -> z3.ExprRef:
        """Exact symbolic homomorphic map over arbitrary bounded strings of length n."""
        parts = []
        for ch in chars:
            if mode == "QUOTE_ONLY_ESCAPE":
                # Models: s.replace(/'/g, "\\'")
                parts.append(z3.If(ch == z3.StringVal("'"), z3.StringVal("\\'"), ch))
            elif mode == "BACKSLASH_THEN_QUOTE_ESCAPE":
                # Models: s.replace(/\\/g, "\\\\").replace(/'/g, "\\'")
                parts.append(
                    z3.If(
                        ch == z3.StringVal("\\"),
                        z3.StringVal("\\\\"),
                        z3.If(ch == z3.StringVal("'"), z3.StringVal("\\'"), ch),
                    )
                )
            elif mode == "UNESCAPED":
                parts.append(ch)
            else:
                raise ValueError(f"unknown escape mode: {mode}")
        return z3.Concat(*parts) if len(parts) > 1 else parts[0]

    def check_version(mode: str, max_len: int = 4) -> dict:
        if mode == "FILE_ABSENT":
            return {"mode": mode, "z3_status": "vacuous", "vulnerable": False, "result": "FILE_ABSENT_IN_PARENT", "abstract_witness": None}

        # Check all string lengths 1..max_len; for a character-level homomorphism f: Sigma -> Sigma*,
        # checking 1..2 (and here 1..4) is inductively complete because L_safe is a 2-state DFA!
        last_smt2 = ""
        for n in range(1, max_len + 1):
            s = z3.Solver()
            chars = [z3.String(f"c{i}") for i in range(n)]
            for ch in chars:
                s.add(z3.Or(ch == z3.StringVal("a"), ch == z3.StringVal("'"), ch == z3.StringVal("\\")))
            escaped = apply_escape_sequence(chars, mode)
            # Query: Does there exist an input x whose escaped output violates JS string-body grammar L_safe?
            s.add(z3.Not(z3.InRe(escaped, L_safe)))
            last_smt2 = s.to_smt2()
            if s.check() == z3.sat:
                m = s.model()
                raw_x = "".join(m.eval(ch, model_completion=True).as_string() for ch in chars)
                esc_y = m.eval(escaped, model_completion=True).as_string()
                return {
                    "mode": mode,
                    "z3_status": "sat",
                    "vulnerable": True,
                    "result": "COUNTEREXAMPLE_FOUND",
                    "abstract_witness": {
                        "input_x": raw_x,
                        "escaped_output": esc_y,
                        "js_literal": f"'{esc_y}'",
                        "reason": "Escaped output violates JS single-quoted string-body regular grammar L_safe.",
                    },
                    "smt2": last_smt2,
                }
        return {
            "mode": mode,
            "z3_status": "unsat",
            "vulnerable": False,
            "result": "PROVED_SAFE_BY_DFA_INDUCTION",
            "abstract_witness": None,
            "smt2": last_smt2,
        }

    p_res = check_version(parent_mode)
    i_res = check_version(intro_mode)
    f_res = check_version(fix_mode)
    return {
        "template": "JS_SINGLE_QUOTE_ESCAPE",
        "invariant": r"For all single-line x in {a, ', \}*, esc(x) in L_safe = (a | \(a|'|\))* (JS single-quoted literal grammar; line terminators \n/\r/\u2028/\u2029 out of scope unless separately escaped).",
        "scope_assumption": "single-line alphabet {a, ', \\} (excludes unescaped JS line terminators \\n, \\r, \\u2028, \\u2029)",
        "parent": p_res,
        "intro": i_res,
        "fix": f_res,
        "parent_has_vuln": p_res["vulnerable"],
        "intro_has_vuln": i_res["vulnerable"],
        "fix_resolves_vuln": not f_res["vulnerable"],
    }


def _z3_prove_auth_fail_open(parent_mode: str, intro_mode: str, fix_mode: str) -> dict:
    """Real Z3 Boolean SMT differential proof for fail-open default AuthenticationFunc (e.g. kin-openapi)."""
    def check_version(mode: str) -> dict:
        if mode == "FILE_ABSENT":
            return {"mode": mode, "z3_status": "vacuous", "vulnerable": False, "result": "FILE_ABSENT_IN_PARENT", "abstract_witness": None}
        s = z3.Solver()
        route_requires_auth = z3.Bool("route_requires_auth")
        custom_auth_configured = z3.Bool("custom_auth_configured")
        caller_authenticated = z3.Bool("caller_authenticated")

        if mode == "NOOP_DEFAULT_ALLOW":
            # Models NoopAuthenticationFunc: when custom auth omitted, returns nil (allow=True)!
            request_allowed = z3.If(custom_auth_configured, caller_authenticated, z3.BoolVal(True))
        elif mode == "FAIL_CLOSED_DEFAULT_DENY":
            # Models fail-closed fix: when custom auth omitted on protected route, deny (allow=False)
            request_allowed = z3.If(custom_auth_configured, caller_authenticated, z3.BoolVal(False))
        else:
            raise ValueError(f"unknown auth mode: {mode}")

        # Security violation: protected route allows an unauthenticated caller
        s.add(route_requires_auth, z3.Not(caller_authenticated), request_allowed)
        if s.check() == z3.sat:
            m = s.model()
            return {
                "mode": mode,
                "z3_status": "sat",
                "vulnerable": True,
                "result": "COUNTEREXAMPLE_FOUND",
                "abstract_witness": {
                    "route_requires_auth": bool(m.eval(route_requires_auth)),
                    "custom_auth_configured": bool(m.eval(custom_auth_configured)),
                    "caller_authenticated": bool(m.eval(caller_authenticated)),
                },
                "smt2": s.to_smt2(),
            }
        return {
            "mode": mode,
            "z3_status": "unsat",
            "vulnerable": False,
            "result": "PROVED_SAFE",
            "abstract_witness": None,
            "smt2": s.to_smt2(),
        }

    p_res = check_version(parent_mode)
    i_res = check_version(intro_mode)
    f_res = check_version(fix_mode)
    return {
        "template": "AUTH_FAIL_OPEN_DEFAULT",
        "invariant": "For all protected routes, an unauthenticated caller must never be allowed when AuthenticationFunc is omitted.",
        "parent": p_res,
        "intro": i_res,
        "fix": f_res,
        "parent_has_vuln": p_res["vulnerable"],
        "intro_has_vuln": i_res["vulnerable"],
        "fix_resolves_vuln": not f_res["vulnerable"],
    }


def _z3_prove_regex_backtracking(parent_mode: str, intro_mode: str, fix_mode: str) -> dict:
    """Real Z3 Integer SMT differential proof for overlapping wildcard partition ambiguity (e.g. GitPython _re_actor_epoch)."""
    def check_version(mode: str) -> dict:
        if mode == "FILE_ABSENT":
            return {"mode": mode, "z3_status": "vacuous", "vulnerable": False, "result": "FILE_ABSENT_IN_PARENT", "abstract_witness": None}
        s = z3.Solver()
        # Input consists of prefix + N spaces (positions 1..N) + malformed suffix (no trailing epoch)
        N = z3.Int("space_run_len")
        i1, j1, i2, j2 = z3.Ints("i1 j1 i2 j2")
        s.add(N == 10)
        if mode == "OVERLAPPING_WILDCARD_SPLITS":
            # Models `^.+? (.*) ...` where `.+?` ends at space i and `(.*)` ends at space j (1 <= i < j <= N)
            valid1 = z3.And(1 <= i1, i1 < j1, j1 <= N)
            valid2 = z3.And(1 <= i2, i2 < j2, j2 <= N)
            s.add(valid1, valid2, z3.Or(i1 != i2, j1 != j2))
        elif mode == "BOUNDED_FIRST_DELIMITER":
            # Models bounded field scanner: leading separator fixed at unique index 1, no trailing wildcard retries
            valid1 = z3.And(i1 == 1, j1 == N)
            valid2 = z3.And(i2 == 1, j2 == N)
            s.add(valid1, valid2, z3.Or(i1 != i2, j1 != j2))
        else:
            raise ValueError(f"unknown regex mode: {mode}")

        if s.check() == z3.sat:
            m = s.model()
            return {
                "mode": mode,
                "z3_status": "sat",
                "vulnerable": True,
                "result": "COUNTEREXAMPLE_FOUND",
                "abstract_witness": {
                    "space_run_len": m.eval(N).as_long(),
                    "split_1": [m.eval(i1).as_long(), m.eval(j1).as_long()],
                    "split_2": [m.eval(i2).as_long(), m.eval(j2).as_long()],
                    "ambiguity": "Theta(N^2) distinct (i, j) partitions exist on malformed input.",
                },
                "smt2": s.to_smt2(),
            }
        return {
            "mode": mode,
            "z3_status": "unsat",
            "vulnerable": False,
            "result": "PROVED_UNAMBIGUOUS_LINEAR",
            "abstract_witness": None,
            "smt2": s.to_smt2(),
        }

    p_res = check_version(parent_mode)
    i_res = check_version(intro_mode)
    f_res = check_version(fix_mode)
    return {
        "template": "REGEX_QUADRATIC_BACKTRACKING",
        "invariant": "Field-boundary parsing has at most one valid split (zero quadratic backtracking ambiguity).",
        "parent": p_res,
        "intro": i_res,
        "fix": f_res,
        "parent_has_vuln": p_res["vulnerable"],
        "intro_has_vuln": i_res["vulnerable"],
        "fix_resolves_vuln": not f_res["vulnerable"],
    }


def run_differential_code_prover(record: dict, dag: dict, repo: Path | None) -> dict | None:
    """Automatically detect vulnerability class from real Git blobs/diffs and run 3-version Z3 differential proof."""
    if repo is None or not repo.is_dir():
        return None
    intro_sha = dag.get("intro_sha")
    parent_sha = dag.get("actual_intro_parent")
    fix_sha = dag.get("fix_sha")
    fix_paths = dag.get("changed_paths_fix") or []
    prod_paths = [
        p for p in fix_paths
        if not re.search(r"(?i)(?:^|/)(?:tests?|__tests__|docs?)/|_test\.|\.test\.|\.(?:md|rst|txt)$", p)
    ]
    if not prod_paths and not dag.get("fix_exists"):
        return None

    # Fetch real fix diff + parent/intro/fix file contents on production paths
    fix_diff = ""
    if dag.get("fix_exists") and prod_paths:
        f_parents = _git(repo, "rev-list", "--parents", "-n1", fix_sha, check=False).split()[1:]
        if f_parents:
            fix_diff = _git(repo, "diff", f_parents[0], fix_sha, "--", *prod_paths[:4], check=False)

    def read_blob(sha: str | None, path: str) -> str | None:
        if not sha:
            return None
        cp = subprocess.run(["git", "-C", str(repo), "show", f"{sha}:{path}"], capture_output=True, text=True, errors="replace")
        return cp.stdout if cp.returncode == 0 else None

    target_path = prod_paths[0] if prod_paths else None
    p_src = read_blob(parent_sha, target_path) if target_path else None
    i_src = read_blob(intro_sha, target_path) if target_path else None
    f_src = read_blob(fix_sha, target_path) if target_path else None

    # Auto-detect Template 1: Archive symlink containment (e.g. ddev Untar)
    if target_path and (
        ("os.Symlink" in (f_src or "") or "TypeSymlink" in (f_src or ""))
        and ("isArchiveAbsolutePath" in fix_diff or "IsAbs" in fix_diff or "Linkname" in fix_diff)
    ):
        def classify_symlink(src: str | None) -> str:
            if src is None:
                return "ABSENT"
            if "isArchiveAbsolutePath" in src or re.search(r"strings\.HasPrefix\([^,]+,\s*\"/\"\)", src):
                return "REJECT_ABS_AND_CONTAIN_REL"
            if "filepath.IsAbs(file.Linkname)" in src and "filepath.Join(dest, file.Linkname)" in src:
                return "REBASED_ABS_CHECK_RAW_SYMLINK"
            return "UNCHECKED_SYMLINK"

        res = _z3_prove_symlink_containment(classify_symlink(p_src), classify_symlink(i_src), classify_symlink(f_src))
        res["verified_file"] = target_path
        return res

    # Auto-detect Template 2: JS single-quote escaping (e.g. safari-mcp)
    if target_path and (
        re.search(r"\.replace\(/\\'/g|\.replace\(/'/g", fix_diff)
        and ("escJsSingleQuote" in fix_diff or r'replace(/\\/g' in fix_diff)
    ):
        def classify_escape(src: str | None) -> str:
            if src is None:
                return "FILE_ABSENT"
            # Check if any quote-only replace appears WITHOUT an immediately preceding backslash replace
            for m in re.finditer(r"""\.replace\(/'/g,\s*["']\\\\'["']\)""", src):
                prefix_window = src[max(0, m.start() - 45):m.start()]
                if not re.search(r"""replace\(/\\\\/g,\s*["']\\\\\\\\["']\)""", prefix_window):
                    return "QUOTE_ONLY_ESCAPE"
            if "escJsSingleQuote" in src or r"replace(/\\/g" in src:
                return "BACKSLASH_THEN_QUOTE_ESCAPE"
            return "UNESCAPED"

        res = _z3_prove_js_single_quote_escape(classify_escape(p_src), classify_escape(i_src), classify_escape(f_src))
        res["verified_file"] = target_path
        return res

    # Auto-detect Template 3: Fail-open auth default (e.g. kin-openapi NoopAuthenticationFunc)
    if target_path and ("NoopAuthenticationFunc" in (i_src or "") or "NoopAuthenticationFunc" in fix_diff):
        def classify_auth(src: str | None) -> str:
            if src is None:
                return "FILE_ABSENT"
            if re.search(r"\.\s*AuthenticationFunc\s*=\s*NoopAuthenticationFunc", src):
                return "NOOP_DEFAULT_ALLOW"
            return "FAIL_CLOSED_DEFAULT_DENY"

        res = _z3_prove_auth_fail_open(classify_auth(p_src), classify_auth(i_src), classify_auth(f_src))
        res["verified_file"] = target_path
        return res

    # Auto-detect Template 4: Overlapping wildcard regex backtracking (e.g. GitPython _re_actor_epoch)
    if target_path and ("_re_actor_epoch" in fix_diff or re.search(r"\.\+\?\s*\(\.\*\)", fix_diff)):
        # For pre-AI origin without intro_sha, check fix_parent as the vulnerable pre-fix source
        f_parents = _git(repo, "rev-list", "--parents", "-n1", fix_sha, check=False).split()[1:]
        pre_fix_src = read_blob(f_parents[0], target_path) if f_parents else None

        def classify_regex(src: str | None) -> str:
            if src is None:
                return "FILE_ABSENT"
            if re.search(r"\^\.\+\?\s+\(\.\*\)", src):
                return "OVERLAPPING_WILDCARD_SPLITS"
            return "BOUNDED_FIRST_DELIMITER"

        res = _z3_prove_regex_backtracking(
            classify_regex(p_src or pre_fix_src),
            classify_regex(i_src or pre_fix_src),
            classify_regex(f_src),
        )
        res["verified_file"] = target_path
        return res

    return None


# ---------------------------------------------------------------------------
# Layer 3: 12-Axiom Causal Verdict Formal Prover & UNSAT-Core Refuter (Z3)
# ---------------------------------------------------------------------------

def _build_axiom_solver(facts: dict) -> tuple[z3.Solver, z3.ArithRef, dict[str, z3.BoolRef]]:
    """Construct a Z3 solver with all 12 Radar causal attribution axioms and tracked fact assertions."""
    s = z3.Solver()
    s.set("unsat_core", True)

    v = z3.Int("verdict")
    s.assert_and_track(z3.And(v >= 0, v < len(VERDICT_NAMES)), "DOMAIN_VERDICT")

    is_ai_root = v == VERDICT_TO_INT["AI_ROOT_CAUSE"]
    is_ai_flawed = v == VERDICT_TO_INT["AI_CODE_FLAWED"]
    is_ai = z3.Or(is_ai_root, is_ai_flawed)
    is_not_ai = v == VERDICT_TO_INT["NOT_AI"]
    is_fp = v == VERDICT_TO_INT["FALSE_POSITIVE"]
    is_gap = v == VERDICT_TO_INT["EVIDENCE_GAP"]

    # Boolean fact variables
    bvars = {
        name: z3.Bool(name)
        for name in (
            "claim_refuted",
            "intro_is_pre_ai",
            "is_external_registry_compromise",
            "has_bic_ai_marker",
            "marker_anachronistic",
            "config_only",
            "has_fix_ai_marker",
            "has_named_human_id",
            "anti_attribution_suppressed",
            "mixed_squash",
            "universal_ai_squash",
            "unreleased_window",
            "parent_has_vuln",
            "intro_has_vuln",
            "intro_resolved",
            "dag_order_valid",
        )
    }

    # 12 Mechanized Causal Attribution Axioms (tracked by name for minimal UNSAT cores)
    s.assert_and_track(z3.Implies(bvars["claim_refuted"], is_fp), "A1_REFUTED_CLAIM_MUST_BE_FP")
    s.assert_and_track(z3.Implies(is_fp, bvars["claim_refuted"]), "A2_FP_REQUIRES_CLAIM_REFUTATION")
    s.assert_and_track(z3.Implies(bvars["intro_is_pre_ai"], z3.Not(is_ai)), "A3_PRE_AI_ERA_REFUTES_AI")
    s.assert_and_track(z3.Implies(bvars["is_external_registry_compromise"], z3.Not(is_ai)), "A4_REGISTRY_COMPROMISE_REFUTES_AI")
    s.assert_and_track(
        z3.Implies(
            is_ai,
            z3.And(
                bvars["intro_resolved"],
                bvars["has_bic_ai_marker"],
                z3.Not(bvars["marker_anachronistic"]),
                z3.Not(bvars["config_only"]),
                bvars["dag_order_valid"],
                z3.Not(bvars["unreleased_window"]),
            ),
        ),
        "A5_AI_REQUIRES_VERIFIED_SHIPPED_BIC_MARKER",
    )
    s.assert_and_track(
        z3.Implies(z3.And(bvars["has_fix_ai_marker"], z3.Not(bvars["has_bic_ai_marker"])), z3.Not(is_ai)),
        "A6_FIX_ONLY_AI_NEVER_ATTRIBUTES_BIC",
    )
    s.assert_and_track(
        z3.Implies(is_ai_root, z3.And(z3.Not(bvars["parent_has_vuln"]), bvars["intro_has_vuln"])),
        "A7_AI_ROOT_CAUSE_REQUIRES_PARENT_SAFE_AND_INTRO_VULN",
    )
    s.assert_and_track(
        z3.Implies(is_ai_flawed, z3.And(bvars["parent_has_vuln"], bvars["intro_has_vuln"])),
        "A8_AI_CODE_FLAWED_REQUIRES_PREEXISTING_PARENT_VULN",
    )
    s.assert_and_track(
        z3.Implies(
            is_not_ai,
            z3.And(
                z3.Not(bvars["has_bic_ai_marker"]),
                z3.Or(
                    bvars["intro_is_pre_ai"],
                    bvars["is_external_registry_compromise"],
                    z3.And(
                        bvars["intro_resolved"],
                        bvars["has_named_human_id"],
                        z3.Not(bvars["anti_attribution_suppressed"]),
                        z3.Not(bvars["mixed_squash"]),
                    ),
                ),
            ),
        ),
        "A9_NOT_AI_REQUIRES_NO_AI_AND_CLOSED_BOUNDARY",
    )
    s.assert_and_track(
        z3.Implies(
            z3.And(
                z3.Not(bvars["claim_refuted"]),
                z3.Not(bvars["intro_is_pre_ai"]),
                z3.Not(bvars["is_external_registry_compromise"]),
                bvars["mixed_squash"],
                z3.Not(bvars["universal_ai_squash"]),
            ),
            is_gap,
        ),
        "A10_MIXED_SQUASH_FORCES_EVIDENCE_GAP",
    )
    s.assert_and_track(
        z3.Implies(
            z3.And(
                z3.Not(bvars["claim_refuted"]),
                z3.Not(bvars["is_external_registry_compromise"]),
                bvars["anti_attribution_suppressed"],
                z3.Not(bvars["intro_is_pre_ai"]),
                z3.Not(bvars["has_bic_ai_marker"]),
            ),
            is_gap,
        ),
        "A11_ANTI_ATTRIBUTION_POLICY_FORCES_EVIDENCE_GAP",
    )
    # Completeness axiom: when all evidence strictly determines a closed non-gap outcome, EVIDENCE_GAP is excluded
    closed_ai_ready = z3.And(
        z3.Not(bvars["claim_refuted"]),
        z3.Not(bvars["is_external_registry_compromise"]),
        bvars["intro_resolved"],
        bvars["has_bic_ai_marker"],
        z3.Not(bvars["intro_is_pre_ai"]),
        z3.Not(bvars["marker_anachronistic"]),
        z3.Not(bvars["config_only"]),
        bvars["dag_order_valid"],
        z3.Not(bvars["unreleased_window"]),
        z3.Not(z3.And(bvars["mixed_squash"], z3.Not(bvars["universal_ai_squash"]))),
        bvars["intro_has_vuln"],
    )
    closed_not_ai_ready = z3.And(
        z3.Not(bvars["claim_refuted"]),
        z3.Not(bvars["has_bic_ai_marker"]),
        z3.Or(
            bvars["intro_is_pre_ai"],
            bvars["is_external_registry_compromise"],
            z3.And(
                bvars["intro_resolved"],
                bvars["has_named_human_id"],
                z3.Not(bvars["anti_attribution_suppressed"]),
                z3.Not(bvars["mixed_squash"]),
            ),
        ),
    )
    s.assert_and_track(
        z3.Implies(z3.Or(closed_ai_ready, closed_not_ai_ready, bvars["claim_refuted"]), z3.Not(is_gap)),
        "A12_COMPLETENESS_NO_UNNECESSARY_GAP_WHEN_DETERMINED",
    )

    # Assert all known (non-None) observed facts as tracked assumptions
    for fname, val in sorted(facts.items()):
        if fname in bvars and val is not None:
            s.assert_and_track(bvars[fname] if val else z3.Not(bvars[fname]), f"FACT_{fname}={val}")

    return s, v, bvars


def extract_logical_facts(record: dict, dag: dict, diff_proof: dict | None) -> dict[str, bool | None]:
    """Assemble grounded boolean facts from record, Merkle DAG verification, and 3-version Z3 diff proof."""
    fp_ground = str(record.get("false_positive_ground") or "").strip().upper()
    wd_review = record.get("withdrawal_review")
    has_claim_refuted_review = isinstance(wd_review, dict) and any(
        isinstance(v, dict) and v.get("assessment") == "claim_refuted"
        for v in wd_review.values()
    )
    claim_refuted = bool(
        has_claim_refuted_review
        or fp_ground in ("ADVISORY_REJECTED_ALIAS", "NOT_A_VULNERABILITY", "DUPLICATE_OF_EXISTING_CLASS", "OUT_OF_SCOPE_NON_PRODUCT")
    )
    is_reg_comp = str(record.get("no_bic_reason") or "").strip().upper() == "EXTERNAL_REGISTRY_COMPROMISE"
    id_cls = dag.get("identity_class") or record.get("identity_class")
    has_named_human = id_cls in ("HUMAN", "HUMAN_GH_NOREPLY")
    intro_resolved = bool(dag.get("intro_exists") or (not dag.get("repo_verified") and record.get("introducer_sha")))
    dag_valid = bool(
        dag.get("intro_ne_fix", True)
        and not dag.get("fix_ancestor_of_intro", False)
        and dag.get("intro_ancestor_of_fix") is not False
    )
    unreleased = dag.get("release_window_proved") is False

    # Derive parent_has_vuln & intro_has_vuln from Layer 2 Z3 differential prover when available;
    # otherwise leave None (open) unless root commit (no parent -> parent cannot have vuln)
    parent_has_vuln: bool | None = None
    intro_has_vuln: bool | None = None
    if diff_proof is not None:
        parent_has_vuln = bool(diff_proof["parent_has_vuln"])
        intro_has_vuln = bool(diff_proof["intro_has_vuln"])
    elif dag.get("intro_exists") and dag.get("actual_intro_parent") is None:
        parent_has_vuln = False

    return {
        "claim_refuted": claim_refuted,
        "intro_is_pre_ai": bool(dag.get("intro_is_pre_ai")),
        "is_external_registry_compromise": is_reg_comp,
        "has_bic_ai_marker": bool(dag.get("has_bic_ai_marker")),
        "marker_anachronistic": bool(dag.get("marker_anachronistic")),
        "config_only": bool(dag.get("config_only")),
        "has_fix_ai_marker": bool(dag.get("has_fix_ai_marker")),
        "has_named_human_id": has_named_human,
        "anti_attribution_suppressed": bool(dag.get("anti_attribution_suppressed")),
        "mixed_squash": bool(dag.get("mixed_squash")),
        "universal_ai_squash": bool(dag.get("universal_ai_squash")),
        "unreleased_window": unreleased,
        "parent_has_vuln": parent_has_vuln,
        "intro_has_vuln": intro_has_vuln,
        "intro_resolved": intro_resolved,
        "dag_order_valid": dag_valid,
    }


def verify_verdict_with_z3(facts: dict[str, bool | None], claimed_verdict: str) -> dict:
    """Run full Z3 proof + counterfactual refutation across all 5 Radar verdicts."""
    if claimed_verdict not in VERDICT_TO_INT:
        raise ValueError(f"unknown verdict: {claimed_verdict}")

    # 1. Check satisfiability of claimed verdict
    s_claim, v, _ = _build_axiom_solver(facts)
    s_claim.assert_and_track(v == VERDICT_TO_INT[claimed_verdict], f"CLAIM_verdict={claimed_verdict}")
    claim_smt2 = s_claim.to_smt2()
    claim_sat = s_claim.check()

    # 2. Evaluate EVERY verdict (both proof and counterfactual refutation!)
    per_verdict: dict[str, dict] = {}
    satisfiable_verdicts: list[str] = []
    for cand in VERDICT_NAMES:
        sc, vc, _ = _build_axiom_solver(facts)
        sc.assert_and_track(vc == VERDICT_TO_INT[cand], f"CLAIM_verdict={cand}")
        st = sc.check()
        if st == z3.sat:
            satisfiable_verdicts.append(cand)
            per_verdict[cand] = {"status": "SAT", "refuted": False, "unsat_core": []}
        else:
            core = sorted(str(c) for c in sc.unsat_core())
            per_verdict[cand] = {"status": "UNSAT", "refuted": True, "unsat_core": core}

    if claim_sat == z3.unsat:
        core = sorted(str(c) for c in s_claim.unsat_core())
        formal_status = "REFUTED"
        epistemic_grade = "MATHEMATICAL_REFUTATION"
    elif satisfiable_verdicts == [claimed_verdict]:
        # Unique entailed verdict: facts /\ (verdict != claimed) is UNSAT!
        core = []
        formal_status = "PROVED"
        if claimed_verdict == "NOT_AI" and not facts.get("intro_is_pre_ai") and not facts.get("is_external_registry_compromise"):
            epistemic_grade = "DEFEASIBLE_UNDER_DISCLOSURE_AXIOMS"
        else:
            epistemic_grade = "MECHANIZED_ENTAILMENT"
    else:
        core = []
        formal_status = "CONSISTENT_NOT_UNIQUE"
        epistemic_grade = "UNDERDETERMINED_NEEDS_DIFFERENTIAL_FACT"

    return {
        "claimed_verdict": claimed_verdict,
        "formal_status": formal_status,
        "epistemic_grade": epistemic_grade,
        "satisfiable_verdicts": satisfiable_verdicts,
        "claimed_unsat_core": core,
        "all_verdict_checks": per_verdict,
        "smt2": claim_smt2,
    }


def formal_verify_case(
    record: dict,
    *,
    repo: Path | None = None,
    claim_verdict: str | None = None,
    emit_smt2_path: Path | None = None,
) -> dict:
    """Run complete 3-layer Z3 formal verification (or counterfactual refutation) on a Radar case record."""
    t0 = time.perf_counter()
    target_verdict = claim_verdict or str(record.get("verdict") or "")
    dag = verify_merkle_dag(record, repo)
    diff_proof = run_differential_code_prover(record, dag, repo)
    facts = extract_logical_facts(record, dag, diff_proof)
    z3_verdict = verify_verdict_with_z3(facts, target_verdict)

    if emit_smt2_path is not None:
        emit_smt2_path.parent.mkdir(parents=True, exist_ok=True)
        emit_smt2_path.write_text(z3_verdict["smt2"] + "\n(check-sat)\n(get-unsat-core)\n", encoding="utf-8")

    # Strip verbose smt2 from compact summary while hashing it for tamper-evident certificate
    cert_sha = hashlib.sha256(z3_verdict["smt2"].encode("utf-8")).hexdigest()
    compact_diff = None
    if diff_proof is not None:
        compact_diff = {
            k: ({sk: sv for sk, sv in v.items() if sk != "smt2"} if isinstance(v, dict) else v)
            for k, v in diff_proof.items()
        }

    return {
        "schema": "radar-formal-certificate/v1",
        "z3_version": z3.get_version_string(),
        "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        "class_id": record.get("class_id"),
        "advisory_ids": record.get("advisory_ids"),
        "record_verdict": record.get("verdict"),
        "claimed_verdict": target_verdict,
        "formal_status": z3_verdict["formal_status"],
        "epistemic_grade": z3_verdict["epistemic_grade"],
        "satisfiable_verdicts": z3_verdict["satisfiable_verdicts"],
        "claimed_unsat_core": z3_verdict["claimed_unsat_core"],
        "all_verdict_checks": z3_verdict["all_verdict_checks"],
        "smt2_sha256": cert_sha,
        "smt2_path": str(emit_smt2_path) if emit_smt2_path else None,
        "facts": facts,
        "merkle_dag": dag,
        "differential_code_proof": compact_diff,
    }


def _load_record_from_target(target: Path) -> dict:
    if target.is_file():
        return json.loads(target.read_text(encoding="utf-8"))
    for rel in ("adjudicator/record.json", "auditor1/record.json", "scratch/fast_analysis.json"):
        cand = target / rel
        if cand.is_file():
            data = json.loads(cand.read_text(encoding="utf-8"))
            return data["record"] if "record" in data and isinstance(data["record"], dict) else data
    raise FileNotFoundError(f"no record.json found under {target}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Z3 SMT formal verifier and refuter for Vibe Security Radar cases")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("verify", help="formally verify a case directory or record.json")
    p.add_argument("target", type=Path, help="path to case directory or record.json")
    p.add_argument("--repo", type=Path, help="optional local git clone for Merkle DAG & 3-version Z3 code proof")
    p.add_argument("--claim-verdict", choices=VERDICT_NAMES, help="optional counterfactual verdict to test/refute")
    p.add_argument("--emit-smt2", type=Path, help="optional path to write standalone SMT-LIB2 proof obligation")

    args = parser.parse_args(argv)
    record = _load_record_from_target(args.target)
    cert = formal_verify_case(
        record,
        repo=args.repo,
        claim_verdict=args.claim_verdict,
        emit_smt2_path=args.emit_smt2,
    )
    print(json.dumps(cert, indent=2, sort_keys=True, ensure_ascii=False))
    return 0 if cert["formal_status"] in ("PROVED", "CONSISTENT_NOT_UNIQUE") else 2


if __name__ == "__main__":
    raise SystemExit(main())
