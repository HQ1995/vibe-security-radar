#!/usr/bin/env python3
from pathlib import Path
import sys

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import ai_markers


def test_high_precision_coauthor_and_date_plausibility():
    hits = ai_markers.scan_commit(
        author="Alice <alice@example.org>",
        message="feat: add preview\n\nCo-authored-by: Claude <noreply@anthropic.com>",
        commit_date="2025-07-02T12:00:00+00:00",
    )
    assert any(
        h["tool"] == "claude_code" and h["precision"] == "high"
        and h["date_plausible"] is True and h["attributable"] is True
        for h in hits
    )

    anachronistic = ai_markers.scan_commit(
        author="Alice <alice@example.org>",
        message="Co-authored-by: Claude <noreply@anthropic.com>",
        commit_date="2024-02-01T00:00:00+00:00",
    )
    assert any(
        h["tool"] == "claude_code" and h["date_plausible"] is False
        and h["attributable"] is False and "warning" in h
        for h in anachronistic
    )


def test_broad_bot_and_pr_body_patterns():
    bot_hits = ai_markers.scan_commit(
        author="cursor[bot] <206951365+cursor[bot]@users.noreply.github.com>",
        message="Fix parser",
        commit_date="2025-08-01",
    )
    assert any(h["tool"] == "cursor" and h["precision"] == "high" and h["attributable"] is True for h in bot_hits)

    pr_hits = ai_markers.scan_pr_text("Fix bug", "Summary\n\nGenerated with [Claude Code](https://claude.ai/code)")
    assert any(h["tool"] == "claude_code" and h["precision"] == "high" for h in pr_hits)


def test_non_attributable_repo_config_paths():
    for p in ("CLAUDE.md", ".cursorrules", "AGENTS.md", ".github/copilot-instructions.md", "sub/.claude/settings.json", ".kimi/config.json"):
        assert ai_markers.is_non_attributable_config_path(p) is True
    for p in ("src/auth.py", "web/src/app/page.tsx", "README.md"):
        assert ai_markers.is_non_attributable_config_path(p) is False


@pytest.mark.parametrize("author,message,expected_tool", [
    ("Alice <a@ex.io>", "🤖 Generated with [Claude Code](https://claude.com/claude-code)", "claude_code"),
    ("Alice <a@ex.io>", "Co-Authored-By: Claude Opus 4.6", "claude_code"),
    ("Alice <a@ex.io>", "Co-Authored-By: Claude Sonnet 4.5", "claude_code"),
    ("Alice <a@ex.io>", "Generated-by: Claude Opus 4.7 (1M context) following guidelines", "claude_code"),
    ("Alice <a@ex.io>", "Ask Claude to implement PKCE support (for OAuth 2.1).", "claude_code"),
    ("Alice <a@ex.io>", "Have Claude write an OAuth provider implementation.", "claude_code"),
    ("Alice <a@ex.io>", "Co-Authored-By: claude-flow <ruv@ruv.net>", "claude_flow"),
    ("Alice <a@ex.io>", "Co-authored-by: Copilot <175728472+Copilot@users.noreply.github.com>", "github_copilot"),
    ("Copilot <copilot-rework@github.com>", "Fix redirect check", "github_copilot"),
    ("google-labs-jules[bot] <161369871+labs-code-app[bot]@users.noreply.github.com>", "Add endpoint", "google_jules"),
    ("Paul Gauthier (aider) <paul@aider.chat>", "feat: stream diff", "aider"),
    ("Alice <a@ex.io>", "Co-authored-by: kiloconnect[bot] <240665456+kiloconnect[bot]@users.noreply.github.com>", "kilo_code"),
    ("Alice <a@ex.io>", "🤖 Generated with [opencode](https://opencode.ai)", "opencode"),
    ("opencode <noreply@opencode.ai>", "Add helper", "opencode"),
    ("Alice <a@ex.io>", "Generated with [Devin]", "devin"),
    ("Alice <a@ex.io>", "AI-assisted: yes\nModel: GPT-5.3-Codex", "explicit_disclosure"),
    ("Alice <a@ex.io>", "LLM-assisted; works cleanly", "explicit_disclosure"),
    ("praisonai-triage-agent[bot] <272766704+praisonai-triage-agent[bot]@users.noreply.github.com>", "Auto fix", "unknown_ai"),
])
def test_recovered_real_world_high_precision_markers(author, message, expected_tool):
    hits = ai_markers.scan_commit(author=author, message=message, commit_date="2026-06-01T00:00:00Z")
    assert any(h["tool"] == expected_tool and h["precision"] == "high" and h["attributable"] is True for h in hits), hits


@pytest.mark.parametrize("author,committer,commit_date,message", [
    ("Alice <alice@example.org>", "Alice <alice@example.org>", "2026-03-01", "fix(sql): cursor pagination skips last row"),
    ("Bob <bob@example.org>", "Bob <bob@example.org>", "2026-03-01", "feat: add openai and anthropic client adapters for llm gateway"),
    ("dependabot[bot] <49699333+dependabot[bot]@users.noreply.github.com>", "GitHub <noreply@github.com>", "2026-03-01", "Bump lodash"),
    ("renovate[bot] <29139614+renovate[bot]@users.noreply.github.com>", "GitHub <noreply@github.com>", "2026-03-01", "Update deps"),
    ("github-actions[bot] <41898282+github-actions[bot]@users.noreply.github.com>", "github-actions[bot] <41898282+github-actions[bot]@users.noreply.github.com>", "2026-03-01", "chore: deploy docs"),
    ("pre-commit-ci[bot] <66853113+pre-commit-ci[bot]@users.noreply.github.com>", "pre-commit-ci[bot] <66853113+pre-commit-ci[bot]@users.noreply.github.com>", "2026-03-01", "style: auto format"),
    ("Jules Verne <jules@example.org>", "Jules Verne <jules@example.org>", "2026-03-01", "feat: parser\n\nCo-authored-by: Claude Monet <claude@example.org>"),
    ("Dev <dev@stackblitz.com>", "Dev <dev@stackblitz.com>", "2026-03-01", "fix: webcontainer race"),
    ("Pierre <pierre@example.fr>", "Pierre <pierre@example.fr>", "2026-03-01", "docs: aider les utilisateurs a configurer le serveur"),
    ("Eve <eve@example.org>", "Eve <eve@example.org>", "2026-03-01", "security: verify commit is NOT AI-assisted and has no AI-generated code"),
    ("Sam <sam@example.org>", "Sam <sam@example.org>", "2026-03-01", "feat(warp): upgrade warp HTTP server and gemini protocol"),
    ("Ken <ken@example.org>", "Ken <ken@example.org>", "2026-03-01", "test: reject trailers\n\n```\nCo-authored-by: Claude <noreply@anthropic.com>\n```"),
    ("Lin <lin@example.org>", "Lin <lin@example.org>", "2026-03-01", "feat: add AI-assisted search autocomplete in UI"),
    ("Kim <kim@example.org>", "Kim <kim@example.org>", "2026-03-01", "fix: gpt-4 limits\n\nCo-authored-by: Kimi Tanaka <kimi@example.jp>"),
    ("Devin Smith <devin@example.org>", "Devin Smith <devin@example.org>", "2026-03-01", "refactor: clean up copilot docs and continue button"),
    ("Han <han@example.org>", "Han <han@example.org>", "2026-03-01", "Attribute the conditional disclosure to the AI-assisted change"),
    ("Ray <ray@example.org>", "Ray <ray@example.org>", "2026-03-01", "fix: roo routing and goose db migration tool"),
    ("Zoe <zoe@example.org>", "Zoe <zoe@example.org>", "2026-03-01", "docs: add CLAUDE.md\n\nCo-authored-by: John Bolt <john.bolt@example.org>"),
    ("Auditor <aud@example.org>", "Auditor <aud@example.org>", "2026-03-01", "rg -i 'co-authored-by|generated-with|claude|copilot' returned no matches"),
    ("Doc <doc@example.org>", "Doc <doc@example.org>", "2026-03-01", 'docs: tool patterns (e.g. "Generated with Claude Code") and `claude[bot]`'),
])
def test_zero_false_positives_on_tricky_negatives(author, committer, commit_date, message):
    assert ai_markers.scan_commit(author=author, committer=committer, message=message, commit_date=commit_date) == []


def test_classify_author_identity_vocabulary():
    assert ai_markers.classify_author_identity("Ada Lovelace <ada@gatech.edu>")["identity_class"] == "HUMAN"
    assert ai_markers.classify_author_identity("Ada <12345+ada@users.noreply.github.com>")["identity_class"] == "HUMAN_GH_NOREPLY"
    assert ai_markers.classify_author_identity("Ada Lovelace")["identity_class"] == "NAMED_NO_EMAIL"
    assert ai_markers.classify_author_identity("claude[bot] <209825114+claude[bot]@users.noreply.github.com>", commit_date="2026-01-01")["identity_class"] == "AI_CODER_BOT"
    assert ai_markers.classify_author_identity("root <root@localhost>")["identity_class"] == "PLACEHOLDER"
    assert ai_markers.classify_author_identity("did:key:z6MkqDnb7Siv3Cwj7pGJq4T5EsUisECqR8KpnDLwcaZq5TPr")["identity_class"] == "PLACEHOLDER"
    assert ai_markers.classify_author_identity("")["identity_class"] == "PLACEHOLDER"


def test_multiline_aether_squash_marker_detected():
    hits = ai_markers.scan_commit(message="Merged via squash.\n\nPrepared head SHA: deadbeef0123456789")
    assert any(h["tool"] == "aether" for h in hits)


def test_parallel_batch_scanner_and_raw_git_log_scanner():
    commits = [
        ("Alice <alice@corp.io>", "Alice <alice@corp.io>", "feat: add auth\n\nCo-authored-by: Claude <noreply@anthropic.com>", "2026-03-01"),
        ("Bob <bob@corp.io>", "Bob <bob@corp.io>", "fix: cursor pagination", "2026-03-01"),
        ("Cara <cara@corp.io>", "Cara <cara@corp.io>", "fix(gateway): clamp scopes [AI] (#77413)", "2026-03-01"),
        ("Dan <dan@corp.io>", "Dan <dan@corp.io>", "fix: handler\n\nAssisted-by: Antigravity", "2026-06-01"),
        ("Eve <eve@corp.io>", "Eve <eve@corp.io>", "fix: guard\n\nCo-authored-by: Copilot", "2026-03-01"),
        ("cubic-dev-ai[bot] <bot@cubic.dev>", "GitHub <noreply@github.com>", "fix: typo", "2026-03-01"),
    ] * 400  # 2,400 commits -> triggers fork parallel path on POSIX

    with ai_markers.BatchScanner(workers=4) as scanner:
        res = scanner.scan_commits(commits)
    assert len(res) == 5 * 400
    assert scanner.total_commits == 2400
    assert scanner.commits_per_second > 0
    for base in range(0, len(commits), 6):
        assert base in res and any(h["tool"] == "claude_code" and h["attributable"] for h in res[base])
        assert (base + 1) not in res
        assert (base + 2) in res and any(h["attributable"] for h in res[base + 2])
        assert (base + 3) in res and any(h["tool"] == "google_antigravity" and h["attributable"] for h in res[base + 3])
        assert (base + 4) in res and any(h["tool"] == "github_copilot" and h["attributable"] for h in res[base + 4])
        assert (base + 5) in res and any(h["attributable"] for h in res[base + 5])

    # Raw git log format scanner (exercises ripgrep path on >=4000 records / >=200KB)
    raw_entries = []
    for i in range(4200):
        sha = f"{i:040x}"
        if i in (10, 2000, 4199):
            msg = "feat: patch\n\nCo-authored-by: Claude <noreply@anthropic.com>"
        else:
            msg = f"chore: routine maintenance change number {i} touching cursor query pagination"
        raw_entries.append(f"{sha}\x1fDev {i%20} <dev{i%20}@corp.io>\x1fDev {i%20} <dev{i%20}@corp.io>\x1f2026-04-01T00:00:00Z\x1f{msg}\x1e")
    raw_hits = ai_markers.scan_git_log_raw("".join(raw_entries).encode("utf-8"))
    assert [h["sha"] for h in raw_hits] == [f"{10:040x}", f"{2000:040x}", f"{4199:040x}"]


def test_first_party_text_and_git_notes_and_meta_discussion_suppression():
    fp_hits = ai_markers.scan_first_party_text(
        "| Developer | JM / Claude |\nOpenAI GPT-5 via Codex desktop\nAI assistance was used in preparing this change (model: GPT-5.5-Cyber)",
        labels=["claude-code-coauthored", "bug"],
        created_at="2026-04-01",
    )
    tools = {h["tool"] for h in fp_hits if h["attributable"]}
    assert {"claude_code", "openai_codex", "explicit_disclosure"} <= tools

    note_hits = ai_markers.scan_git_notes("AI-Attribution: Qwen Code\nModel: qwen3-coder", commit_date="2026-03-01")
    assert any(h["tool"] == "qwen_code" and h["attributable"] for h in note_hits)

    # Meta-discussion and comma-enumerated AI signal lists must produce 0 FPs
    assert ai_markers.scan_commit(message="docs: co-authored-by trailers from Claude and attribution phrases treated as authorship signals") == []
    assert ai_markers.scan_commit(message="docs: match AI-generated, AI-assisted, Copilot-assisted, ChatGPT, and written with GPT patterns") == []

