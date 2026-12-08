#!/usr/bin/env python3
"""Offline tests for >1,000x AI credit reduction: tiered routing, compact context compilation,
content-addressed CreditCache, disagreement escalation, Watch token-budget circuit breaker,
compact document prompts, and real-corpus 27k-case credit budget projection.
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys

REPO = Path(__file__).resolve().parents[2]
SCRIPTS = REPO / "scripts"
SKILL_SCRIPTS = REPO / ".agents" / "skills" / "radar-audit" / "scripts"
LEAD_SCRIPTS = REPO / ".agents" / "skills" / "radar-lead" / "scripts"
for _p in (str(SCRIPTS), str(SKILL_SCRIPTS), str(LEAD_SCRIPTS)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import radar_credit_optimizer as rco
import radar_fast_analyze as rfa
import radar_focus


def _load_role_session():
    spec = importlib.util.spec_from_file_location("role_session_under_test", LEAD_SCRIPTS / "role_session.py")
    mod = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(mod)
    return mod


def _sample_analysis(
    verdict: str = "AI_ROOT_CAUSE",
    *,
    class_id: str = "alias-cred-001",
    repo: str = "acme/demo",
    intro_sha: str | None = "a" * 40,
    fix_sha: str | None = "b" * 40,
    gap_cat: str | None = None,
    self_verified: bool = True,
) -> dict:
    return {
        "class_id": class_id,
        "verdict": verdict,
        "self_verified": self_verified,
        "discovery_strategy": "advisory_commit_url",
        "fp_trap_codes": [],
        "record": {
            "class_id": class_id,
            "advisory_ids": ["GHSA-1111-2222-3333"],
            "advisory_disposition": "ACTIVE",
            "verdict": verdict,
            "introducer_sha": intro_sha,
            "fix_sha": fix_sha,
            "bic_granularity": "ATOMIC" if intro_sha else None,
            "identity_class": "HUMAN",
            "ai_marker": (
                {"state": "PRESENT", "sha": intro_sha, "source": "commit", "quote": "Co-authored-by: Claude <noreply@anthropic.com>"}
                if verdict in ("AI_ROOT_CAUSE", "AI_CODE_FLAWED") else {"state": "ABSENT"}
            ),
            "fix_ai_marker": {"state": "ABSENT"},
            "evidence_gap_category": gap_cat,
            "flaw_origin": "AI-attributed commit introduced the patched eval() call.",
            "case_summary": f"{verdict}: verified deterministic summary.",
        },
        "dossier": {
            "repo": repo,
            "advisory_reconciliation": {
                "receipts": [{"advisory_id": "GHSA-1111-2222-3333", "sha256": "c" * 64}],
            },
            "git_forensics": {
                "advisory_text_excerpt": "Remote code execution in eval() parser when untrusted payload arrives.",
                "bic_verification": {"identity_class": "HUMAN", "pre_ai_era": False},
            },
        },
    }


def test_compact_packet_compression_and_prefix_cache():
    a1 = _sample_analysis("AI_ROOT_CAUSE", class_id="alias-c1", intro_sha="1" * 40)
    a2 = _sample_analysis("AI_CODE_FLAWED", class_id="alias-c2", intro_sha="2" * 40)
    p1 = rco.compile_compact_packet(a1, prefix_cached=True)
    p2 = rco.compile_compact_packet(a2, prefix_cached=True)

    assert p1["schema"] == "radar-compact-verify-packet/v1"
    assert p1["tool_schemas_tokens"] == 0
    assert p1["turns"] == 1
    assert p1["system_prefix"] == p2["system_prefix"] == rco.COMPACT_SYSTEM_PREFIX
    assert p1["cache_key"] != p2["cache_key"]
    assert p1["estimated_cached_input_tokens"] == p1["estimated_system_tokens"] > 0

    total_tok = p1["estimated_input_tokens"] + p1["estimated_output_tokens"]
    assert total_tok < 800, f"Compact packet unexpectedly large: {total_tok} tokens"
    assert rco.HISTORICAL_BASELINE_PER_CASE["total_tokens"] / total_tok > 1000.0


def test_credit_routing_tiers_and_zero_credit_closures():
    # Tier 0 zero-credit deterministic cases
    for verdict, gap_cat in [
        ("NOT_AI", None),
        ("FALSE_POSITIVE", None),
        ("EVIDENCE_GAP", "CLOSED_SOURCE_OR_PRIVATE_REPO"),
        ("EVIDENCE_GAP", "SUPPRESSED_AI_DISCLOSURE_POLICY"),
        ("EVIDENCE_GAP", "POST_AI_PLACEHOLDER_IDENTITY"),
        ("EVIDENCE_GAP", "UNREACHABLE_POST_AI_AGGREGATE"),
    ]:
        route = rco.route_case_credits(_sample_analysis(verdict, gap_cat=gap_cat))
        assert route["tier"] == "TIER_0_ZERO_CREDIT", f"Expected zero credit for {verdict}/{gap_cat}"
        assert route["llm_calls"] == 0
        assert route["estimated_total_tokens"] == 0
        assert route["estimated_usd"] == 0.0

    # Tier 1 compact semantic check for positive AI publication double-check
    pos_route = rco.route_case_credits(_sample_analysis("AI_ROOT_CAUSE"), verify_positives_with_llm=True)
    assert pos_route["tier"] == "TIER_1_MICRO_SEMANTIC"
    assert pos_route["model"] == rco.ECONOMY_MODEL
    assert pos_route["llm_calls"] == 1
    assert pos_route["estimated_total_tokens"] < 800
    assert pos_route["credit_reduction_vs_cached_baseline"] > 1000.0
    assert pos_route["credit_reduction_vs_uncached_baseline"] > 10000.0

    # Positive AI can also run 0-credit when verify_positives_with_llm=False
    pos_zero = rco.route_case_credits(_sample_analysis("AI_ROOT_CAUSE"), verify_positives_with_llm=False)
    assert pos_zero["tier"] == "TIER_0_ZERO_CREDIT"
    assert pos_zero["estimated_usd"] == 0.0

    # Ambiguous mechanism gap routes to compact Tier 1 micro-semantic check
    amb_route = rco.route_case_credits(
        _sample_analysis("EVIDENCE_GAP", intro_sha=None, fix_sha=None, gap_cat="AMBIGUOUS_FIX_OR_UNRESOLVED_MECHANISM")
    )
    assert amb_route["tier"] == "TIER_1_MICRO_SEMANTIC"
    assert amb_route["reason"] == "AMBIGUOUS_MECHANISM_MICRO_SEMANTIC_CHECK"


def test_credit_cache_persistence_hits_and_invalidation(tmp_path):
    cache_file = tmp_path / "credit_cache.json"
    cache = rco.CreditCache(cache_file)
    sample = _sample_analysis("AI_ROOT_CAUSE")

    # Miss on first lookup
    r1 = rco.route_case_credits(sample, credit_cache=cache)
    assert r1["tier"] == "TIER_1_MICRO_SEMANTIC"
    assert r1["cache_hit"] is False
    assert cache.misses == 1

    # Confirming Tier 1 populates cache and persists to disk
    confirm = rco.escalate_on_disagreement(
        {"agree": True, "verdict": "AI_ROOT_CAUSE", "confidence": "HIGH", "reason": "Verified eval() AI commit."},
        sample,
        credit_cache=cache,
    )
    assert confirm["escalate"] is False
    assert confirm["additional_usd"] == 0.0
    assert cache_file.is_file()

    # Reloaded cache from disk returns 0-credit hit for retry OR sibling CVE sharing same commit + receipt!
    reloaded = rco.CreditCache(cache_file)
    sibling = _sample_analysis("AI_ROOT_CAUSE", class_id="alias-sibling-002")
    r2 = rco.route_case_credits(sibling, credit_cache=reloaded)
    assert r2["tier"] == "TIER_0_ZERO_CREDIT"
    assert r2["cache_hit"] is True
    assert r2["estimated_usd"] == 0.0
    assert r2["estimated_total_tokens"] == 0

    # Different introducer SHA invalidates cache key cleanly
    modified = _sample_analysis("AI_ROOT_CAUSE", intro_sha="f" * 40)
    r3 = rco.route_case_credits(modified, credit_cache=reloaded)
    assert r3["tier"] == "TIER_1_MICRO_SEMANTIC"
    assert r3["cache_hit"] is False


def test_escalate_on_disagreement_targets_frontier_compact_brief():
    sample = _sample_analysis("AI_ROOT_CAUSE")
    disputed = rco.escalate_on_disagreement(
        {
            "agree": False,
            "verdict": "AI_CODE_FLAWED",
            "confidence": "LOW",
            "reason": "Earlier helper may already contain unsanitized sink.",
            "disputed_field": "verdict",
        },
        sample,
    )
    assert disputed["escalate"] is True
    assert disputed["tier"] == "TIER_2_FRONTIER_DISPUTE"
    assert disputed["model"] == rco.FRONTIER_MODEL
    assert disputed["disputed_field"] == "verdict"
    assert disputed["additional_tokens"] < 1500
    assert disputed["additional_usd"] < 0.02
    assert rco.HISTORICAL_BASELINE_PER_CASE["cached_90pct_usd"] / disputed["additional_usd"] > 50.0


def test_batch_analyze_wired_credit_summary_and_cache(tmp_path):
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
    cmt(repo, {"src/legacy.py": "def old(x): return eval(x)\n"}, "init", "2020-01-01T00:00:00+0000")
    g(repo, "tag", "v0.1.0")
    cmt(repo, {"src/ai.py": "def ai_run(x): return eval(x)\n"}, "feat: ai\n\nCo-authored-by: Claude <noreply@anthropic.com>", "2026-01-10T00:00:00+0000")
    g(repo, "tag", "v1.0.0")
    ai_fix = cmt(repo, {"src/ai.py": "def ai_run(x): return str(x)\n"}, "fix: ai", "2026-01-15T00:00:00+0000")
    leg_fix = cmt(repo, {"src/legacy.py": "def old(x): return str(x)\n"}, "fix: old", "2026-01-16T00:00:00+0000")

    def mk_case(idx: str, cid: str, aid: str, body: dict) -> Path:
        cdir = tmp_path / "run" / idx
        (cdir / "inputs").mkdir(parents=True, exist_ok=True)
        (cdir / "case.json").write_text(json.dumps({"class_id": cid, "advisory_ids": [aid], "repo": "acme/demo", "cutoff": "2026-11-28T23:59:59Z"}), encoding="utf-8")
        raw = json.dumps(body).encode("utf-8")
        (cdir / "inputs" / f"00-{aid}.json").write_bytes(raw)
        (cdir / "inputs" / "SOURCES.json").write_text(json.dumps({
            "cutoff": "2026-11-28T23:59:59Z",
            "sources": [{"id": aid, "retained": True, "file": f"00-{aid}.json", "sha256": hashlib.sha256(raw).hexdigest(), "url": f"https://api.github.com/advisories/{aid}"}],
        }), encoding="utf-8")
        return cdir

    c1 = mk_case("001", "alias-b1", "GHSA-0001-0001-0001", {
        "ghsa_id": "GHSA-0001-0001-0001", "published_at": "2026-02-01T00:00:00Z", "withdrawn_at": None,
        "references": [f"https://github.com/acme/demo/commit/{ai_fix}"], "vulnerabilities": [],
    })
    c2 = mk_case("002", "alias-b2", "GHSA-0002-0002-0002", {
        "ghsa_id": "GHSA-0002-0002-0002", "published_at": "2026-02-01T00:00:00Z", "withdrawn_at": None,
        "references": [f"https://github.com/acme/demo/commit/{leg_fix}"], "vulnerabilities": [],
    })
    c3 = mk_case("003", "alias-b3", "CVE-2026-99901", {
        "cveMetadata": {"cveId": "CVE-2026-99901", "state": "REJECTED", "dateRejected": "2026-02-01T00:00:00Z"},
        "containers": {"cna": {"providerMetadata": {"shortName": "MITRE"}, "rejectedReasons": [{"lang": "en", "value": "Not a vulnerability; intended behavior."}]}},
    })

    batch = rfa.batch_analyze([c1, c2, c3], repo_path=repo, write_output=False)
    assert batch["all_self_verified"] is True
    assert batch["verdict_counts"] == {"AI_ROOT_CAUSE": 1, "NOT_AI": 1, "FALSE_POSITIVE": 1}
    cs = batch["credit_summary"]
    assert cs["cases"] == 3
    assert cs["zero_credit_cases"] == 2
    assert cs["total_llm_calls"] == 1
    assert cs["baseline_total_tokens"] / cs["upgraded_total_tokens"] > 1000.0
    assert cs["baseline_cached_usd"] / cs["upgraded_total_usd"] > 10000.0


def test_role_session_token_usage_tracking_and_circuit_breaker():
    rs = _load_role_session()
    # Disabled when max_tokens == 0 (default backwards-compatible behavior)
    w_off = rs.Watch(loop_limit=12, max_tokens=0)
    w_off.feed(json.dumps({"type": "turn.completed", "usage": {"input_tokens": 50000, "cached_input_tokens": 40000, "output_tokens": 1200}}))
    assert w_off.usage["input_tokens"] == 50000
    assert w_off.usage["cached_input_tokens"] == 40000
    assert w_off.usage["output_tokens"] == 1200
    assert w_off.usage["total_tokens"] == 51200
    assert w_off.token_budget_exceeded is None

    # Active hard credit circuit breaker triggers immediately once budget is reached
    w_cap = rs.Watch(loop_limit=12, max_tokens=2000)
    w_cap.feed(json.dumps({"type": "turn.completed", "usage": {"input_tokens": 900, "cached_input_tokens": 600, "output_tokens": 200}}))
    assert w_cap.token_budget_exceeded is None
    w_cap.feed(json.dumps({"type": "response.completed", "response": {"usage": {"input_tokens": 800, "input_tokens_details": {"cached_tokens": 500}, "output_tokens": 250}}}))
    assert w_cap.usage["total_tokens"] == 2150
    assert w_cap.usage["cached_input_tokens"] == 1100
    assert w_cap.token_budget_exceeded == {"used": 2150, "limit": 2000}


def test_role_session_run_stops_on_token_budget(tmp_path):
    rs = _load_role_session()
    emitter = (
        "import json, sys, time; "
        "print(json.dumps({'type':'turn.completed','usage':{'input_tokens':1800,'output_tokens':400}}), flush=True); "
        "time.sleep(30)"
    )
    events = tmp_path / "events.jsonl"
    log_path = tmp_path / "session.log"
    stop = tmp_path / "STOP"
    watch = rs.Watch(loop_limit=12, max_tokens=2000)
    with log_path.open("a") as log:
        code, reason = rs.run(
            [sys.executable, "-c", emitter],
            "prompt",
            events,
            log,
            watch,
            deadline=__import__("time").time() + 15,
            stop=stop,
        )
    assert code == 127
    assert reason == "token_budget"
    assert watch.token_budget_exceeded == {"used": 2200, "limit": 2000}
    assert watch.usage["total_tokens"] == 2200


def test_compact_document_prompt_reduces_tokens_and_preserves_contract():
    info = {
        "class_id": "alias-prompt-01",
        "advisory_ids": ["CVE-2026-12345", "GHSA-aaaa-bbbb-cccc"],
        "cutoff": "2026-11-28T23:59:59Z",
        "contract": {"version": "2026-10-15.1", "attribution_first": False},
    }
    info2 = {**info, "class_id": "alias-prompt-02"}
    dims = ["advisory", "mechanism", "bic", "ai", "fix", "versions"]

    for role in ("factcheck", "auditor1", "adjudicator", "reviewer"):
        full_p = radar_focus.document_prompt(role, info, dims, True)
        compact_p = radar_focus.compact_document_prompt(role, info, dims, True)
        compact_p2 = radar_focus.compact_document_prompt(role, info2, dims, True)
        assert len(compact_p) < len(full_p) * 0.5, f"Compact prompt for {role} was not <50% of full prompt"
        assert compact_p.startswith(radar_focus.COMPACT_DOCUMENT_PREFIX)
        assert compact_p2.startswith(radar_focus.COMPACT_DOCUMENT_PREFIX)
        assert "alias-prompt-01" in compact_p
        assert "CVE-2026-12345" in compact_p
        assert '{"stop":"reason"}' in compact_p

    with_brief = radar_focus.compact_document_prompt(
        "factcheck", info, dims, True, forensic_brief={"verdict": "NOT_AI", "introducer_sha": "a" * 40}
    )
    assert "forensic_brief" in with_brief and "NOT_AI" in with_brief


def test_real_ledger_credit_budget_exceeds_1000x():
    plan = rco.plan_ledger_credit_budget(REPO / "artifacts" / "ledger.jsonl", verify_positives_with_llm=True)
    assert plan["open_canonical_cases"] > 25000
    assert plan["single_tier1_call_tokens"] < 800
    assert plan["single_tier1_call_usd"] < 0.001

    for key in ("realistic_projection", "conservative_worst_case_projection"):
        proj = plan[key]
        tok_factor = proj["baseline_total_tokens"] / proj["upgraded_total_tokens"]
        usd_cached_factor = proj["baseline_cached_usd"] / proj["upgraded_total_usd"]
        usd_uncached_factor = proj["baseline_uncached_usd"] / proj["upgraded_total_usd"]
        assert tok_factor > 10_000.0, f"{key} token reduction {tok_factor}x below 10,000x"
        assert usd_cached_factor > 10_000.0, f"{key} cached USD reduction {usd_cached_factor}x below 10,000x"
        assert usd_uncached_factor > 100_000.0, f"{key} uncached USD reduction {usd_uncached_factor}x below 100,000x"


def test_neutral_forensic_pack_is_verdict_free_and_pinned(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    env = {
        **os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_SYSTEM": os.devnull,
        "GIT_AUTHOR_NAME": "Ada", "GIT_AUTHOR_EMAIL": "ada@example.org",
        "GIT_COMMITTER_NAME": "Ada", "GIT_COMMITTER_EMAIL": "ada@example.org",
    }
    def g(*args, when="2026-01-10T00:00:00+0000"):
        return subprocess.run(
            ["git", "-C", str(repo), *args], check=True, capture_output=True, text=True,
            env={**env, "GIT_AUTHOR_DATE": when, "GIT_COMMITTER_DATE": when},
        ).stdout.strip()
    g("init", "-q", "-b", "main")
    (repo / "app.py").write_text("def run(x):\n    return eval(x)\n", encoding="utf-8")
    g("add", "-A")
    g("commit", "-q", "-m", "feat: run\n\nCo-authored-by: Claude <noreply@anthropic.com>")
    g("tag", "v1.0.0")
    (repo / "app.py").write_text("def run(x):\n    return str(x)\n", encoding="utf-8")
    g("add", "-A")
    g("commit", "-q", "-m", "fix: sanitize run", when="2026-02-01T00:00:00+0000")
    fix_sha = g("rev-parse", "HEAD")

    cdir = tmp_path / "case"
    (cdir / "inputs").mkdir(parents=True)
    (cdir / "case.json").write_text(json.dumps({
        "class_id": "alias-fpk-01", "advisory_ids": ["GHSA-1111-2222-3333"],
        "repo": "acme/demo", "cutoff": "2026-12-08T00:00:00Z",
    }), encoding="utf-8")
    raw = json.dumps({
        "ghsa_id": "GHSA-1111-2222-3333", "summary": "RCE in run()", "published_at": "2026-02-05T00:00:00Z",
        "withdrawn_at": None, "references": [f"https://github.com/acme/demo/commit/{fix_sha}"], "vulnerabilities": [],
    }).encode("utf-8")
    (cdir / "inputs/00-GHSA-1111-2222-3333.json").write_bytes(raw)
    (cdir / "inputs/SOURCES.json").write_text(json.dumps({
        "cutoff": "2026-12-08T00:00:00Z",
        "sources": [{"id": "GHSA-1111-2222-3333", "retained": True, "file": "00-GHSA-1111-2222-3333.json",
                     "sha256": hashlib.sha256(raw).hexdigest(), "url": "https://api.github.com/advisories/GHSA-1111-2222-3333"}],
    }), encoding="utf-8")

    pack = rco.build_neutral_forensic_pack(cdir, repo_path=repo)
    assert pack["receipts_count"] >= 2
    idx_path = Path(pack["index_path"])
    assert idx_path.is_file()
    idx = json.loads(idx_path.read_text(encoding="utf-8"))
    # Strictly neutral: must NOT leak draft verdict or route_hint into role inputs!
    assert "verdict" not in idx and "draft_verdict" not in idx and "route_hint" not in idx
    assert idx["fix_sha"] == fix_sha
    assert (cdir / "inputs/forensics/01-fix-diff.txt").is_file()


def test_radar_focus_ignores_vacuous_missing_fact_strings():
    assert radar_focus._has_real_missing_fact(None) is False
    assert radar_focus._has_real_missing_fact("") is False
    assert radar_focus._has_real_missing_fact("None") is False
    assert radar_focus._has_real_missing_fact("No decisive fact is missing. Repository advisory returned 404.") is False
    assert radar_focus._has_real_missing_fact("Missing pre-squash member commits behind PR #812.") is True

