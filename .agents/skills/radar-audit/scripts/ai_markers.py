#!/usr/bin/env python3
"""Executable AI-marker signature tables, fast prefiltered scanning, date plausibility,
author identity classification, and repo-config filters.

Architecture for high throughput and ultra-low false-positive rate:
1. Single C-compiled master prefilter regex rejects >99% of clean human commits in one pass.
2. Context-aware message parsing strips fenced code blocks, quoted blocks, diffs, regex
   search literals, negated disclosures, and non-AI infrastructure bots before matching.
3. High-precision rules bind exact vendor emails, bot identities, trailers, and explicit
   unnegated disclosures while disambiguating common human names and software nouns.
4. Every hit carries `precision`, `date_plausible`, and `attributable` (True only for
   date-plausible high-precision evidence).
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass
from datetime import date
import json
import os
from pathlib import PurePosixPath
import pickle
import re
import shutil
import subprocess
import sys
from tempfile import NamedTemporaryFile
import threading
import time
from typing import Iterable, Sequence

NON_ATTRIBUTABLE_CONFIG_PATHS: frozenset[str] = frozenset({
    "CLAUDE.md",
    ".claude",
    ".cursor",
    ".cursorignore",
    ".cursorrules",
    ".aider",
    ".aider.conf.yml",
    ".github/copilot-instructions.md",
    ".windsurfrules",
    "codex.md",
    ".codex",
    "AGENTS.md",
    ".gemini",
    ".kimi-code",
    ".kimi",
    ".qwen",
    ".pi",
    ".coderabbit.yaml",
    "ellipsis.yaml",
})

EARLIEST_DATES: dict[str, str] = {
    "abacus_ai": "2025-01-01",
    "aider": "2023-05-01",
    "amazon_q": "2023-11-01",
    "amp": "2025-05-01",
    "augment_code": "2025-04-01",
    "blackbox_ai": "2023-01-01",
    "bolt_new": "2024-06-01",
    "claude_code": "2025-01-01",
    "claude_flow": "2025-01-01",
    "cline": "2024-06-01",
    "coderabbit": "2023-08-22",
    "cosine_genie": "2024-06-01",
    "cursor": "2023-03-01",
    "devin": "2024-03-01",
    "ellipsis": "2023-12-05",
    "factory_droid": "2024-06-01",
    "forgecode": "2025-06-01",
    "github_copilot": "2022-06-01",
    "google_antigravity": "2026-05-19",
    "google_gemini": "2023-12-01",
    "google_jules": "2024-12-11",
    "goose": "2024-10-01",
    "grok_build": "2026-05-25",
    "jetbrains_junie": "2025-04-01",
    "kilo_code": "2025-01-01",
    "kimi_code": "2025-07-01",
    "kiro": "2025-07-01",
    "letta_code": "2025-01-01",
    "lovable": "2024-10-01",
    "mentat": "2024-01-01",
    "mistral_vibe": "2025-12-09",
    "mux": "2025-06-01",
    "openai_codex": "2025-05-01",
    "opencode": "2025-06-01",
    "openhands": "2024-03-13",
    "openwork": "2026-06-06",
    "pi": "2026-03-29",
    "plandex": "2024-03-01",
    "qoder": "2025-08-21",
    "qwen_code": "2025-08-07",
    "replit_agent": "2024-09-01",
    "roo_code": "2025-01-01",
    "roomote": "2026-07-10",
    "sweep": "2023-06-01",
    "tink_bot": "2025-01-01",
    "trae": "2025-01-01",
    "v0": "2024-06-01",
    "warp": "2025-01-01",
    "windsurf": "2024-11-01",
}

EARLIEST_KNOWN_CODING_AGENT_DATE = min(EARLIEST_DATES.values())  # 2022-06-01 (GitHub Copilot)

# Known non-AI automation / CI / dependency / release bots that must never be flagged as AI coding agents.
NON_AI_BOT_RE = re.compile(
    r"(?i)\b(?:"
    r"dependabot(?:-preview)?|renovate|github-actions|pre-commit-ci|release-please|"
    r"mergify|codecov|snyk-bot|allcontributors|bors|kodiak|netlify|vercel|greenkeeper|"
    r"web-flow|mend-bolt-for-github|whitesource-bolt|rustbot|imgbot|stale|"
    r"changeset-bot|semantic-release-bot|depfu|pyup-bot|sonarcloud|lgtm-com|fossabot|"
    r"claassistant|google-cla|easycla|k8s-ci-robot|openshift-ci-robot|backport-bot|"
    r"cherry-pick-bot|merge-bot|n8n-assistant|actions-user|github-merge-queue|"
    r"crowdin-bot|weblate|transifex|poeditor|codecov-commenter|coveralls|"
    r"size-limit|bundlewatch|lighthouse-ci|deepsource-autofix-nonai|pull\[bot\]|"
    r"copybara-service|facebook-github-bot|angular-robot|pytorchmergebot|"
    r"chromium-autoroll|fuchsia-roller|skia-autoroll|fluttergithubbot|homu|"
    r"bors-ng|mergifyio|gitpod-io|chromatic-bot|storybook-bot|nx-cloud|"
    r"turbo-bot|sentry-io|linear|jira|slack|discord|pagerduty|datadog"
    r")(?:\[bot\])?\b"
)

# Negated or meta-analytical prose that explicitly denies AI involvement or describes a search/feature.
_NEGATION_LINE_RE = re.compile(
    r"(?i)(?:"
    r"\b(?:not|no|never|without|zero|neither|nor|0|absent|lacks|lacking|none|no\s+observed)\b"
    r"[^.!?\n]{0,45}?"
    r"\b(?:ai[- ]assisted|ai[- ]generated|llm[- ]assisted|llm[- ]generated|copilot[- ]assisted|"
    r"generated\s+(?:with|by)|written\s+(?:with|by)|assisted[- ]by|co[- ]authored[- ]by|"
    r"ai\s+marker|ai\s+attribution|claude|copilot|cursor|codex)\b"
    r"|\b(?:returned\s+no\s+matches|0\s+(?:hits|matches)|no\s+matches\s+found)\b"
    r")"
)

# Regex-search / pipe-separated or slash-separated keyword lists (e.g. `rg -i 'co-authored-by|claude|copilot'`).
_SEARCH_LITERAL_RE = re.compile(
    r"(?i)(?:[a-z0-9_-]+\|[a-z0-9_-]+\|[a-z0-9_-]+|(?:co-authored-by|assisted-by|generated-with)/(?:anthropic|claude|copilot|cursor|codex|gpt))"
)

# Product-feature / meta-prose mentions of "AI-assisted" or "AI-generated" describing a feature/subject, not commit authorship.
_FEATURE_PROSE_RE = re.compile(
    r"(?i)\b(?:ai[- ]assisted|ai[- ]generated|llm[- ]assisted|llm[- ]generated)\s+"
    r"(?:search|autocomplete|suggestion|summary|summaries|change|changes|fix|fixes|"
    r"vulnerability|vulnerabilities|feature|features|workflow|workflows|mode|ui|ux|"
    r"response|responses|content|contents|image|images|text|report|reports|review|reviews|"
    r"completion|completions|chat|query|queries|translation|translations|tag|tags|"
    r"draft|drafts|reply|replies|comment|comments|description|descriptions|tool|tools|"
    r"detection|detector|classification|audit|analysis|disclosure|case|cases)\b"
)

# Inline quoted / example meta-references (e.g. `e.g. "Generated with Claude Code"`, `` `claude[bot]` ``).
_QUOTED_META_RE = re.compile(r"(?i)(?:`[^`]+`|e\.g\.?\s*\"[^\"]+\"|\bleaves\s+\"[^\"]+\")")

# Meta-analytical discussion about AI attribution rules/signals rather than actual commit authorship.
_META_DISCUSSION_RE = re.compile(
    r"(?i)(?:"
    r"\b(?:attribution\s+(?:phrases?|signals?|patterns?|rules?|markers?|trailers?)|"
    r"co-author(?:ed-by)?\s+trailers?\s+(?:from|for|in)|"
    r"treated\s+as\s+authorship\s+signals?|"
    r"marker\s+(?:rules?|patterns?|tables?|leads?))\b"
    r")"
)
_COMMA_ENUM_AI_RE = re.compile(
    r"(?i)\b(?:ai[- ](?:generated|assisted)|generated\s+(?:with|by)\s+(?:ai|gpt|claude)|"
    r"copilot[- ]assisted|chatgpt|written\s+(?:with|by))\b"
)


@dataclass(frozen=True)
class HighPrecisionRule:
    tool: str
    where: str  # "author", "committer", "message"
    pattern: re.Pattern[str]
    earliest_date: str | None = None
    kind: str = "identity"


def _ic(pattern: str) -> re.Pattern[str]:
    return re.compile(pattern, re.IGNORECASE)


# High-precision author identities, co-author trailers, vendor emails, bot logins, and attribution lines.
HIGH_PRECISION_RULES: tuple[HighPrecisionRule, ...] = (
    # aider
    HighPrecisionRule("aider", "author", _ic(r"aider@(?:aider\.dev|aider\.chat)"), "2023-05-01", "vendor_email"),
    HighPrecisionRule("aider", "author", _ic(r"\(aider\)\s*(?:<|$)"), "2023-05-01", "author_suffix"),
    HighPrecisionRule("aider", "committer", _ic(r"aider@(?:aider\.dev|aider\.chat)"), "2023-05-01", "vendor_email"),
    HighPrecisionRule("aider", "message", _ic(r"^Co-authored-by:[ \t]*aider\b.*<aider@(?:aider\.dev|aider\.chat)>[ \t]*$"), "2023-05-01", "co_author"),
    HighPrecisionRule("aider", "message", _ic(r"^Assisted-by:[ \t]*aider\b"), "2023-05-01", "attribution_line"),
    # atlassian_rovo
    HighPrecisionRule("atlassian_rovo", "message", _ic(r"^Co-authored-by:[ \t]*Atlassian Rovo Dev\b"), None, "co_author"),
    # claude_code / claude_flow
    HighPrecisionRule("claude_code", "author", _ic(r"\b(?:claude|anthropic-code-agent)\[bot\]"), "2025-01-01", "author_identity"),
    HighPrecisionRule("claude_code", "author", _ic(r"(?:noreply|claude)@anthropic\.com|claude-bot@bun\.sh|209825114\+claude\[bot\]@users\.noreply\.github\.com|242468646\+Claude@users\.noreply\.github\.com"), "2025-01-01", "vendor_email"),
    HighPrecisionRule("claude_code", "committer", _ic(r"\b(?:claude|anthropic-code-agent)\[bot\]|(?:noreply|claude)@anthropic\.com|claude-bot@bun\.sh"), "2025-01-01", "vendor_email"),
    HighPrecisionRule("claude_code", "message", _ic(r"^Co-authored-by:[ \t]*Claude\b.*<(?:noreply|claude)@anthropic\.com>[ \t]*$"), "2025-01-01", "co_author"),
    HighPrecisionRule("claude_code", "message", _ic(r"^Co-authored-by:[ \t]*Claude[ \t]+(?:Opus|Sonnet|Haiku|Code|Fable|Mythos)\b"), "2025-01-01", "co_author"),
    HighPrecisionRule("claude_code", "message", _ic(r"^Co-authored-by:[ \t]*Claude[ \t]*$"), "2025-01-01", "co_author"),
    HighPrecisionRule("claude_code", "message", _ic(r"^Co-authored-by:[ \t]*(?:anthropic-code-agent|claude)\[bot\]"), "2025-05-20", "co_author"),
    HighPrecisionRule("claude_code", "message", _ic(r"^(?:🤖\s*)?Generated with \[Claude Code\]\(https://claude\.(?:ai/code|com/claude-code)\)[ \t]*$"), "2025-01-01", "attribution_line"),
    HighPrecisionRule("claude_code", "message", _ic(r"^Generated-by:[ \t]*Claude(?:\s+(?:Code|Opus|Sonnet|Haiku|Fable|Mythos))?\b"), "2025-01-01", "attribution_line"),
    HighPrecisionRule("claude_code", "message", _ic(r"^Assisted-by:[ \t]*Claude(?:\s+(?:Code|Opus|Sonnet|Haiku|Fable|Mythos))?\b"), "2025-01-01", "attribution_line"),
    HighPrecisionRule("claude_code", "message", _ic(r"^Changes auto-committed by Conductor[ \t]*$"), "2025-01-01", "attribution_line"),
    HighPrecisionRule("claude_code", "message", _ic(r"^(?:Ask|Have)\s+Claude\s+(?:to\s+)?(?:implement|write|create|build|generate|add|refactor)\b"), "2025-01-01", "attribution_line"),
    HighPrecisionRule("claude_flow", "message", _ic(r"^Co-authored-by:[ \t]*claude-flow\b"), "2025-01-01", "co_author"),
    # cursor
    HighPrecisionRule("cursor", "author", _ic(r"\bcursor\[bot\]|206951365\+cursor\[bot\]@users\.noreply\.github\.com|cursoragent@cursor\.com"), "2023-03-01", "author_identity"),
    HighPrecisionRule("cursor", "committer", _ic(r"\bcursor\[bot\]|cursoragent@cursor\.com"), "2023-03-01", "vendor_email"),
    HighPrecisionRule("cursor", "message", _ic(r"^Co-authored-by:[ \t]*Cursor(?: Agent)?[ \t]*<cursoragent@cursor\.com>[ \t]*$"), "2023-03-01", "co_author"),
    HighPrecisionRule("cursor", "message", _ic(r"^Made-with:[ \t]*Cursor\b"), "2023-03-01", "attribution_line"),
    HighPrecisionRule("cursor", "message", _ic(r"^Assisted-by:[ \t]*Cursor\b"), "2023-03-01", "attribution_line"),
    # devin
    HighPrecisionRule("devin", "author", _ic(r"\bdevin(?:-ai(?:-integration)?)?\[bot\]|@devin\.ai"), "2024-03-01", "bot_login"),
    HighPrecisionRule("devin", "committer", _ic(r"\bdevin(?:-ai(?:-integration)?)?\[bot\]|@devin\.ai"), "2024-03-01", "bot_login"),
    HighPrecisionRule("devin", "message", _ic(r"^Co-authored-by:[ \t]*Devin(?:\s+AI)?\b.*@devin\.ai"), "2024-03-01", "co_author"),
    HighPrecisionRule("devin", "message", _ic(r"^(?:🤖\s*)?Generated with \[?Devin\]?(?:\(https://[^)]+\))?[ \t]*$"), "2024-03-01", "attribution_line"),
    # github_copilot
    HighPrecisionRule("github_copilot", "author", _ic(r"copilot(?:-rework)?@github\.com|\bcopilot(?:-swe-agent)?\[bot\]|\d+\+Copilot@users\.noreply\.github\.com"), "2022-06-01", "vendor_email"),
    HighPrecisionRule("github_copilot", "committer", _ic(r"copilot(?:-rework)?@github\.com|\bcopilot(?:-swe-agent)?\[bot\]|\d+\+Copilot@users\.noreply\.github\.com"), "2022-06-01", "vendor_email"),
    HighPrecisionRule("github_copilot", "message", _ic(r"^Co-authored-by:[ \t]*(?:GitHub\s+)?Copilot\b.*<(?:\d+\+Copilot@users\.noreply\.github\.com|copilot(?:-rework)?@github\.com)>[ \t]*$"), "2022-06-01", "co_author"),
    HighPrecisionRule("github_copilot", "message", _ic(r"^Co-authored-by:[ \t]*(?:GitHub\s+)?Copilot(?:\[bot\])?[ \t]*$"), "2022-06-01", "co_author"),
    HighPrecisionRule("github_copilot", "message", _ic(r"^Co-authored-by:[ \t]*Copilot\s+Autofix\b"), "2022-06-01", "co_author"),
    HighPrecisionRule("github_copilot", "message", _ic(r"^Assisted-by:[ \t]*(?:GitHub\s+)?Copilot\b"), "2022-06-01", "attribution_line"),
    # google_gemini
    HighPrecisionRule("google_gemini", "author", _ic(r"\bgemini-code-assist\[bot\]|176961590\+gemini-code-assist\[bot\]@users\.noreply\.github\.com"), "2025-12-15", "author_identity"),
    HighPrecisionRule("google_gemini", "message", _ic(r"^(?:Co-authored-by|Assisted-by|Generated-by):[ \t]*Gemini(?:\s+(?:CLI|Code Assist))?\b.*(?:<[^>]*google\.com>|\bCLI\b|\bCode Assist\b)"), "2023-12-01", "co_author"),
    # google_jules
    HighPrecisionRule("google_jules", "author", _ic(r"\b(?:labs-code-app|google-labs-jules)\[bot\]|161369871\+labs-code-app\[bot\]@users\.noreply\.github\.com"), "2024-12-11", "author_identity"),
    HighPrecisionRule("google_jules", "committer", _ic(r"\b(?:labs-code-app|google-labs-jules)\[bot\]"), "2024-12-11", "author_identity"),
    # kilo_code
    HighPrecisionRule("kilo_code", "author", _ic(r"\b(?:kiloconnect|kilo-code|kilocode)\[bot\]|@kilo\.ai"), "2025-01-01", "author_identity"),
    HighPrecisionRule("kilo_code", "message", _ic(r"^Co-authored-by:[ \t]*(?:kiloconnect\[bot\]|Kilo\s*Code\b)"), "2025-01-01", "co_author"),
    # mistral_vibe
    HighPrecisionRule("mistral_vibe", "author", _ic(r"vibe@mistral\.ai"), "2025-12-09", "vendor_email"),
    HighPrecisionRule("mistral_vibe", "message", _ic(r"^Co-authored-by:[ \t]*Mistral Vibe[ \t]*<vibe@mistral\.ai>[ \t]*$"), "2025-12-09", "co_author"),
    # openai_codex
    HighPrecisionRule("openai_codex", "author", _ic(r"\b(?:chatgpt-codex-connector|openai-code-agent)\[bot\]|(?:codex|noreply)@openai\.com|242516109\+Codex@users\.noreply\.github\.com"), "2025-05-01", "author_identity"),
    HighPrecisionRule("openai_codex", "committer", _ic(r"\b(?:chatgpt-codex-connector|openai-code-agent)\[bot\]|(?:codex|noreply)@openai\.com"), "2025-05-01", "vendor_email"),
    HighPrecisionRule("openai_codex", "message", _ic(r"^Co-authored-by:[ \t]*(?:OpenAI\s+)?Codex[ \t]*<(?:chatgpt-codex-connector\[bot\]@users\.noreply\.github\.com|noreply@openai\.com|codex@openai\.com)>[ \t]*$"), "2025-05-01", "co_author"),
    HighPrecisionRule("openai_codex", "message", _ic(r"^Co-authored-by:[ \t]*openai-code-agent\[bot\][ \t]*<242516109\+Codex@users\.noreply\.github\.com>[ \t]*$"), "2025-11-06", "co_author"),
    HighPrecisionRule("openai_codex", "message", _ic(r"^(?:Assisted-by|Generated-by):[ \t]*(?:OpenAI\s+)?Codex\b"), "2025-05-01", "attribution_line"),
    # opencode
    HighPrecisionRule("opencode", "author", _ic(r"opencode@sst\.dev|noreply@opencode\.ai"), "2025-06-01", "vendor_email"),
    HighPrecisionRule("opencode", "message", _ic(r"^Co-authored-by:[ \t]*opencode\b.*<(?:noreply@opencode\.ai|opencode@sst\.dev)>[ \t]*$"), "2025-06-01", "co_author"),
    HighPrecisionRule("opencode", "message", _ic(r"^(?:🤖\s*)?Generated with \[opencode\]\(https://opencode\.ai\)[ \t]*$"), "2025-06-01", "attribution_line"),
    # openhands
    HighPrecisionRule("openhands", "author", _ic(r"openhands@all-hands\.dev|\bopenhands(?:-ai)?\[bot\]|\bopenhands-agent\b|\bopendevin\[bot\]"), "2024-03-01", "vendor_email"),
    HighPrecisionRule("openhands", "message", _ic(r"^Co-authored-by:[ \t]*OpenHands\b"), "2024-03-01", "co_author"),
    # openwork
    HighPrecisionRule("openwork", "message", _ic(r"^Co-authored-by:[ \t]*OpenWork[ \t]*<noreply@alibaba\.com>[ \t]*$"), "2026-06-06", "co_author"),
    # pi
    HighPrecisionRule("pi", "message", _ic(r"^Generated-By:[ \t]*pi[ \t]+v?\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?[ \t]*$"), "2026-03-29", "attribution_line"),
    # qoder
    HighPrecisionRule("qoder", "author", _ic(r"\bqoderai\[bot\]|215938697\+qoderai\[bot\]@users\.noreply\.github\.com"), "2025-01-01", "author_identity"),
    HighPrecisionRule("qoder", "message", _ic(r"^Co-authored-by:[ \t]*QoderAI[ \t]*<qoder_ai@qoder\.com>[ \t]*$"), "2025-01-01", "co_author"),
    # qwen_code
    HighPrecisionRule("qwen_code", "author", _ic(r"qwen-coder@alibabacloud\.com"), "2025-08-07", "vendor_email"),
    HighPrecisionRule("qwen_code", "message", _ic(r"^Co-authored-by:[ \t]*(?:Qwen-Coder[ \t]*<qwen-coder@alibabacloud\.com>|Qwen Code[ \t]*<agents-noreply@craft\.do>)[ \t]*$"), "2025-08-07", "co_author"),
    # roo_code / roomote
    HighPrecisionRule("roo_code", "author", _ic(r"roomote@roocode\.com|\broo-code\[bot\]"), "2025-01-01", "vendor_email"),
    HighPrecisionRule("roomote", "author", _ic(r"roomote@roomote\.dev"), "2026-07-10", "vendor_email"),
    # warp
    HighPrecisionRule("warp", "author", _ic(r"\b(?:warp|oz-by-warp)\[bot\]|(?:agent|oz-agent)@warp\.dev|243557089\+oz-by-warp\[bot\]@users\.noreply\.github\.com"), "2023-06-01", "author_identity"),
    HighPrecisionRule("warp", "message", _ic(r"^Co-authored-by:[ \t]*Oz(?: Agent)?[ \t]*<oz-agent@warp\.dev>[ \t]*$"), "2025-01-01", "co_author"),
    # coderabbit / ellipsis / amazon_q / windsurf / amp / kimi_code / grok_build / google_antigravity / junie / kiro
    HighPrecisionRule("coderabbit", "author", _ic(r"\bcoderabbitai\[bot\]|136622811\+coderabbitai\[bot\]@users\.noreply\.github\.com"), "2023-08-22", "author_identity"),
    HighPrecisionRule("coderabbit", "message", _ic(r"^Co-authored-by:[ \t]*(?:CodeRabbit[ \t]*<noreply@coderabbit\.ai>|coderabbitai\[bot\])"), "2023-08-22", "co_author"),
    HighPrecisionRule("ellipsis", "author", _ic(r"\bellipsis-dev\[bot\]|65095814\+ellipsis-dev\[bot\]@users\.noreply\.github\.com"), "2023-12-05", "author_identity"),
    HighPrecisionRule("amazon_q", "author", _ic(r"amazonq.*@amazon\.com|\bamazon-?q(?:-developer)?\[bot\]"), "2023-11-01", "author_identity"),
    HighPrecisionRule("windsurf", "author", _ic(r"windsurf@codeium\.com"), "2024-11-01", "vendor_email"),
    HighPrecisionRule("windsurf", "message", _ic(r"^Co-authored-by:[ \t]*Windsurf\b.*<windsurf@codeium\.com>[ \t]*$"), "2024-11-01", "co_author"),
    HighPrecisionRule("amp", "author", _ic(r"amp@sourcegraph\.com|\bamp(?:-agent)?\[bot\]"), "2025-05-01", "vendor_email"),
    HighPrecisionRule("kimi_code", "message", _ic(r"^Co-authored-by:[ \t]*Kimi[^\r\n<]*<[^>]+@moonshot\.ai>[ \t]*$"), "2025-07-01", "co_author"),
    HighPrecisionRule("grok_build", "message", _ic(r"^Co-authored-by:[ \t]*Grok[^\r\n<]*<[^>]+@x\.ai>[ \t]*$"), "2026-05-25", "co_author"),
    HighPrecisionRule("google_antigravity", "message", _ic(r"^Co-authored-by:[ \t]*(?:Google\s+)?Antigravity[^\r\n<]*<[^>]+@google\.com>[ \t]*$"), "2026-05-19", "co_author"),
    HighPrecisionRule("google_antigravity", "message", _ic(r"^Assisted-by:[ \t]*(?:Google\s+)?Antigravity\b"), "2026-05-19", "attribution_line"),
    HighPrecisionRule("jetbrains_junie", "author", _ic(r"junie.*@jetbrains\.com|\b(?:jetbrains-junie|junie-bot)\[bot\]"), "2025-04-01", "author_identity"),
    HighPrecisionRule("jetbrains_junie", "message", _ic(r"^Co-authored-by:[ \t]*(?:JetBrains\s+)?Junie\b.*@jetbrains\.com"), "2025-04-01", "co_author"),
    HighPrecisionRule("kiro", "author", _ic(r"@kiro\.dev|\bkiro\[bot\]"), "2025-07-01", "author_identity"),
    HighPrecisionRule("kiro", "message", _ic(r"^Co-authored-by:[ \t]*Kiro\b.*@kiro\.dev"), "2025-07-01", "co_author"),
    HighPrecisionRule("factory_droid", "author", _ic(r"@factory\.ai|\bfactory-droid\[bot\]"), "2024-06-01", "author_identity"),
    HighPrecisionRule("factory_droid", "message", _ic(r"^Co-authored-by:[ \t]*Factory\s+Droid\b"), "2024-06-01", "co_author"),
    HighPrecisionRule("augment_code", "author", _ic(r"@augmentcode\.com|\baugment(?:-code)?\[bot\]"), "2025-04-01", "author_identity"),
    HighPrecisionRule("augment_code", "message", _ic(r"^Co-authored-by:[ \t]*Augment(?:\s+Code)?\b.*@augmentcode\.com"), "2025-04-01", "co_author"),
    HighPrecisionRule("cline", "author", _ic(r"@cline\.bot|\bcline\[bot\]"), "2024-06-01", "author_identity"),
    HighPrecisionRule("cline", "message", _ic(r"^Co-authored-by:[ \t]*Cline\b.*@cline\.bot"), "2024-06-01", "co_author"),
    HighPrecisionRule("sweep", "author", _ic(r"\bsweep-ai\[bot\]|sweep@sweep\.dev"), "2023-06-01", "author_identity"),
    HighPrecisionRule("tink_bot", "author", _ic(r"tink-bot@kolaente\.de"), "2025-01-01", "vendor_email"),
    HighPrecisionRule("tink_bot", "committer", _ic(r"tink-bot@kolaente\.de"), "2025-01-01", "vendor_email"),
    HighPrecisionRule("tink_bot", "message", _ic(r"^(?:Co-authored-by|Commit):[ \t]*Tink[ \t]*<tink-bot@kolaente\.de>[ \t]*$"), "2025-01-01", "co_author"),
    HighPrecisionRule("trae", "author", _ic(r"@trae\.ai|\btrae(?:-ai)?\[bot\]"), "2025-01-01", "author_identity"),
    HighPrecisionRule("trae", "message", _ic(r"^Co-authored-by:[ \t]*Trae\b.*@trae\.ai"), "2025-01-01", "co_author"),
    HighPrecisionRule("unknown_ai", "author", _ic(r"\bcubic-dev-ai\[bot\]"), "2025-01-01", "bot_login"),
    # Generic AI / coding agent bot identities (explicitly excludes non-AI infrastructure bots in scan_commit)
    HighPrecisionRule("unknown_ai", "author", _ic(r"\b[a-z0-9][a-z0-9_-]*-(?:coding|triage|builder|swe|code)-agent(?:\[bot\])?\b"), None, "bot_login"),
    HighPrecisionRule("unknown_ai", "message", _ic(r"^Agent-Logs-Url:[ \t]*https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/sessions/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}[ \t]*$"), None, "attribution_line"),
    HighPrecisionRule("unknown_ai", "message", _ic(r"^Assisted-by:[ \t]*(?:GPT[- .]?\d+(?:\.\d+)*|ChatGPT|AI|LLM|Gemini|Devin|Windsurf|OpenCode|Qwen|Kimi|Grok)\b"), None, "attribution_line"),
    HighPrecisionRule("explicit_disclosure", "message", re.compile(r"(?:^|\s)\[AI\](?:\s|$)"), None, "attribution_line"),
    # Complete unquoted attribution lines for named tools
    HighPrecisionRule(
        "named_tool_line",
        "message",
        _ic(
            r"^(?:🤖\s*)?(?:Generated|Created|Written|Assisted|Built)\s+(?:with|by)\s+"
            r"(?:\[)?(?:Claude Code|GitHub Copilot|Cursor|Aider|OpenAI Codex|Codex\b|Gemini CLI|OpenCode|"
            r"Roo Code|Mistral Vibe|Kilo Code|Kimi Code|Grok Build|Google Antigravity|Devin|"
            r"Amazon Q(?:\s+Developer)?|v0(?![.\d\w-])|Goose\b|a\s+coding\s+agent\b)"
        ),
        None,
        "attribution_line",
    ),
    # Structured explicit first-party disclosures (PR checklist / commit header lines)
    HighPrecisionRule(
        "explicit_disclosure",
        "message",
        _ic(
            r"^(?:"
            r"(?:[-*]\s*)?(?:\[[xX]\]\s*)?AI[- ]assisted:\s*yes\b"
            r"|(?:[-*]\s*)?Model:\s*(?:GPT[- .]?\d|Claude|OpenAI|Codex|Gemini|Opus|Sonnet|Haiku|DeepSeek|Qwen|Mistral|Grok|o[134](?:[- .]|$))\S*"
            r"|AI\s+disclosure:\s*(?!none\b|no\b|n/?a\b)\S+"
            r"|LLM[- ]assisted\b"
            r"|Generated-by:\s*(?:Claude|OpenAI|Codex|Copilot|Cursor|Gemini|Mistral Vibe|OpenCode|Devin)\b"
            r")"
        ),
        None,
        "attribution_line",
    ),
)

# Broader case-insensitive leads by commit field: tool -> {field: [patterns...]}
# Disambiguated so common human names (Claude, Jules, Bolt, Kimi, Devin, Roo, Continue, etc.)
# require explicit AI/bot/vendor context rather than matching ordinary human contributors.
BROAD_TOOL_PATTERNS: dict[str, dict[str, tuple[str, ...]]] = {
    "abacus_ai": {
        "author_email": (r"@abacus\.ai",),
        "author_name": (r"\babacus-ai\[bot\]", r"\bdeep-agent\[bot\]"),
        "message": (r"^Co-authored-by:.*Abacus\s*AI",),
    },
    "aether": {
        "author_email": (r"@tryaether\.ai",),
        "author_name": (r"\baether[_-]ai[_-]agent\b",),
        "message": (
            r"^Co-authored-by:.*aether.*<.*@tryaether\.ai>",
            r"Merged via /review-pr\s*->\s*/prepare-pr\s*->\s*/merge-pr",
            r"Merged via squash\.\s*\n\s*Prepared head SHA:",
        ),
    },
    "aider": {
        "author_email": (r"aider@(?:aider\.dev|aider\.chat)",),
        "author_name": (r"\(aider\)\s*$",),
        "committer_email": (r"aider@(?:aider\.dev|aider\.chat)",),
        "message": (
            r"^Co-authored-by:[ \t]*aider[ \t]*\([^\r\n<>]+\)[ \t]*<aider@aider\.chat>",
            r"^Assisted-by:\s*aider\b",
            r"^Co-authored-by:.*aider.*<.*@aider\.(?:dev|chat)>",
        ),
    },
    "amazon_q": {
        "author_email": (r"amazonq.*@amazon\.com",),
        "author_name": (r"\bamazon-?q(?:-developer)?\[bot\]",),
        "message": (
            r"^Assisted\s+by\s+\[?Amazon\s*Q(?:\s*Developer)?\]?",
            r"^Co-authored-by:.*\bamazon[- ]?q\b",
        ),
    },
    "amp": {
        "author_email": (r"amp@sourcegraph\.com",),
        "author_name": (r"\bamp-agent\b", r"\bamp\[bot\]"),
        "message": (
            r"^Co-authored-by:.*Amp.*<.*@sourcegraph\.com>",
            r"^Co-authored-by:.*\bamp\b.*sourcegraph",
        ),
    },
    "atlassian_rovo": {
        "author_name": (r"^atlassian[.-]rovo(?:-dev)?$",),
        "message": (r"^Co-authored-by:.*Atlassian Rovo",),
    },
    "augment_code": {
        "author_email": (r"@augmentcode\.com",),
        "author_name": (r"\baugment-code\[bot\]", r"\baugment\[bot\]"),
        "message": (r"^Co-authored-by:.*Augment\s*Code", r"^Co-authored-by:.*<[^>]+@augmentcode\.com>"),
    },
    "blackbox_ai": {
        "author_email": (r"@blackbox\.ai",),
        "author_name": (r"\bblackbox-ai\[bot\]",),
        "message": (r"^Co-authored-by:.*Blackbox\s*AI",),
    },
    "bolt_new": {
        "author_email": (r"^bolt@stackblitz\.com$",),
        "author_name": (r"\bbolt-new\[bot\]", r"^bolt\[bot\]$"),
        "message": (r"^Co-authored-by:.*\bbolt\.new\b", r"^Co-authored-by:.*<bolt@stackblitz\.com>"),
    },
    "claude_code": {
        "author_email": (
            r"(?:noreply|claude)@anthropic\.com",
            r"^209825114\+claude\[bot\]@users\.noreply\.github\.com$",
            r"^242468646\+Claude@users\.noreply\.github\.com$",
        ),
        "author_name": (r"^anthropic-code-agent\[bot\]$", r"^claude\[bot\]$"),
        "committer_email": (r"(?:noreply|claude)@anthropic\.com",),
        "message": (
            r"^Changes auto-committed by Conductor$",
            r"^Co-authored-by:.*Claude.*<.*@anthropic\.com>",
            r"^Co-authored-by:[ \t]*Claude(?:\s+(?:Code|Opus|Sonnet|Haiku|AI))?(?:[ \t]*<[^>]*anthropic[^>]*>|[ \t]*$)",
            r"^(?:🤖\s*)?Generated with \[?Claude Code\]?",
        ),
    },
    "cline": {
        "author_email": (r"@cline\.bot",),
        "author_name": (r"\bcline\[bot\]",),
        "message": (r"^Co-authored-by:.*Cline.*<.*@cline\.bot>",),
    },
    "codegeex": {
        "author_email": (r"@codegeex\.cn",),
        "author_name": (r"\bcodegeex\[bot\]",),
        "message": (r"^Co-authored-by:.*\bCodeGeeX\b",),
    },
    "codegpt": {
        "author_email": (r"@codegpt\.co",),
        "author_name": (r"\bcodegpt\[bot\]",),
        "message": (r"^Co-authored-by:.*\bCodeGPT\b",),
    },
    "codeium": {
        "author_email": (r"@codeium\.com",),
        "message": (r"^Co-authored-by:.*\bcodeium\b",),
    },
    "coderabbit": {
        "author_email": (r"^136622811\+coderabbitai\[bot\]@users\.noreply\.github\.com$",),
        "author_name": (r"^coderabbitai\[bot\]$",),
        "message": (
            r"^Co-authored-by:[ \t]*CodeRabbit[ \t]*<noreply@coderabbit\.ai>",
            r"^Co-authored-by:[ \t]*coderabbitai\[bot\]",
        ),
    },
    "continue_dev": {
        "author_email": (r"@continue\.dev",),
        "message": (r"^Co-authored-by:.*<[^>]+@continue\.dev>",),
    },
    "cosine_genie": {
        "author_email": (r"@cosine\.sh",),
        "author_name": (r"\bcosine-genie\[bot\]", r"^genie\[bot\]$"),
        "message": (r"^Co-authored-by:.*Genie.*<.*@cosine\.sh>",),
    },
    "cursor": {
        "author_email": (
            r"^206951365\+cursor\[bot\]@users\.noreply\.github\.com$",
            r"cursoragent@cursor\.com",
        ),
        "author_name": (r"^cursor\[bot\]$",),
        "committer_email": (r"cursoragent@cursor\.com",),
        "message": (
            r"^Co-authored-by:[ \t]*Cursor(?: Agent)?[ \t]*<cursoragent@cursor\.com>",
            r"^Co-authored-by:[ \t]*Cursor(?: Agent)?[ \t]*$",
            r"^Assisted-by:\s*Cursor\b",
        ),
    },
    "devin": {
        "author_email": (r"@devin\.ai",),
        "author_name": (r"\bDevin\s+AI\b", r"\bdevin-ai-integration\[bot\]", r"\bdevin-ai\[bot\]", r"^devin\[bot\]$"),
        "committer_email": (r"@devin\.ai",),
    },
    "ellipsis": {
        "author_email": (r"^65095814\+ellipsis-dev\[bot\]@users\.noreply\.github\.com$",),
        "author_name": (r"^ellipsis-dev\[bot\]$",),
        "message": (r"^Co-authored-by:[ \t]*ellipsis-dev\[bot\]",),
    },
    "factory_droid": {
        "author_email": (r"@factory\.ai",),
        "author_name": (r"\bfactory-droid\[bot\]",),
        "message": (r"^Co-authored-by:.*Factory\s*Droid",),
    },
    "fine_dev": {
        "author_email": (r"@fine\.dev",),
        "author_name": (r"\bfine-dev\[bot\]",),
    },
    "forgecode": {
        "author_email": (r"@forgecode\.dev",),
        "author_name": (r"\bforgecode\[bot\]",),
        "message": (r"^Co-authored-by:.*ForgeCode",),
    },
    "github_copilot": {
        "author_email": (r"copilot.*@users\.noreply\.github\.com", r"copilot(?:-rework)?@github\.com"),
        "author_name": (r"\bcopilot-swe-agent\[bot\]", r"^copilot\[bot\]$"),
        "committer_email": (r"copilot.*@users\.noreply\.github\.com", r"copilot(?:-rework)?@github\.com"),
        "message": (
            r"^Co-authored-by:[ \t]*(?:GitHub\s+)?Copilot\b",
            r"^Assisted-by:\s*(?:GitHub\s*)?Copilot\b",
        ),
    },
    "gitlab_duo": {
        "author_name": (r"\bgitlab-duo\[bot\]",),
        "message": (r"^Co-authored-by:.*GitLab Duo",),
    },
    "google_antigravity": {
        "message": (
            r"^Co-authored-by:.*Antigravity.*<.*@google\.com>",
            r"^(?:🤖\s*)?Generated (?:with|by) (?:Google )?Antigravity\b",
        ),
    },
    "google_gemini": {
        "author_email": (r"^176961590\+gemini-code-assist\[bot\]@users\.noreply\.github\.com$",),
        "author_name": (r"\bgemini-code-assist\[bot\]",),
        "message": (
            r"^Assisted-by:\s*Gemini\b",
            r"^Co-authored-by:.*\bgemini[\s.-](?:cli|code\s*assist)\b",
            r"^(?:🤖\s*)?Generated (?:with|by) Gemini CLI\b",
        ),
    },
    "google_jules": {
        "author_email": (r"^161369871\+labs-code-app\[bot\]@users\.noreply\.github\.com$",),
        "author_name": (r"^labs-code-app\[bot\]$", r"^google-labs-jules\[bot\]$", r"\bjules-agent\b", r"^jules\[bot\]$"),
        "message": (r"^Co-authored-by:.*(?:google-labs-jules|labs-code-app|jules\[bot\])",),
    },
    "goose": {
        "author_name": (r"^goose\[bot\]$",),
        "message": (r"^(?:🤖\s*)?Generated (?:with|by) Goose\b", r"^Co-authored-by:[ \t]*(?:Goose[ \t]*<[^>]*block|goose\[bot\])"),
    },
    "grok_build": {
        "message": (r"^Co-authored-by:.*Grok.*<.*@x\.ai>", r"^(?:🤖\s*)?Generated (?:with|by) Grok Build\b"),
    },
    "jetbrains_junie": {
        "author_email": (r"junie.*@jetbrains\.com",),
        "author_name": (r"\bjetbrains-junie\[bot\]", r"\bjunie-agent\b", r"\bjunie-bot\[bot\]"),
        "message": (r"^Co-authored-by:.*<[^>]*@jetbrains\.com>", r"^Co-authored-by:.*JetBrains\s+Junie"),
    },
    "kilo_code": {
        "author_email": (r"@kilo\.ai", r"\+kiloconnect\[bot\]@users\.noreply\.github\.com"),
        "author_name": (r"\bkilo-code\[bot\]", r"\bkilocode\[bot\]", r"\bkiloconnect\[bot\]"),
        "message": (
            r"^Co-authored-by:.*Kilo\s*Code",
            r"^Co-authored-by:.*kiloconnect\[bot\]",
            r"^(?:🤖\s*)?Generated (?:with|by) Kilo\s*Code\b",
        ),
    },
    "kimi_code": {
        "message": (
            r"^Co-authored-by:[ \t]*Kimi[^\r\n<]*<[^>]+@moonshot\.ai>",
            r"^(?:🤖\s*)?Generated (?:with|by) Kimi Code\b",
        ),
    },
    "kiro": {
        "author_email": (r"@kiro\.dev",),
        "author_name": (r"^kiro\[bot\]$",),
        "message": (r"^Co-authored-by:.*Kiro.*<.*@kiro\.dev>",),
    },
    "leap_new": {
        "author_email": (r"@leap\.new",),
        "author_name": (r"^leap\[bot\]$",),
        "message": (r"^Co-authored-by:.*Leap\.?new",),
    },
    "letta_code": {
        "author_email": (r"@letta\.com",),
        "author_name": (r"\bletta-code\[bot\]", r"^letta\[bot\]$"),
        "message": (r"^Co-authored-by:.*Letta\s*Code", r"^Co-authored-by:.*<[^>]+@letta\.com>"),
    },
    "lovable": {
        "author_email": (r"@lovable\.dev",),
        "author_name": (r"\bgpt-engineer-app\[bot\]", r"^lovable\[bot\]$"),
        "message": (r"^Co-authored-by:.*<[^>]+@lovable\.dev>",),
    },
    "mentat": {
        "author_email": (r"@mentat\.ai",),
        "author_name": (r"^mentat\[bot\]$",),
        "message": (r"^Co-authored-by:.*Mentat.*<[^>]+@mentat\.ai>",),
    },
    "mistral_vibe": {
        "message": (
            r"^Co-authored-by:[ \t]*Mistral Vibe[ \t]*<vibe@mistral\.ai>",
            r"^Generated by Mistral Vibe\.?$",
        ),
    },
    "mux": {
        "author_email": (r"mux@coder\.com",),
        "author_name": (r"^mux\[bot\]$",),
        "message": (r"^Co-authored-by:.*\bMux\b.*<.*@coder\.com>",),
    },
    "openai_codex": {
        "author_email": (
            r"^242516109\+Codex@users\.noreply\.github\.com$",
            r"^chatgpt-codex-connector\[bot\]@users\.noreply\.github\.com$",
            r"codex@openai\.com",
            r"noreply@openai\.com",
        ),
        "author_name": (r"^Codex04l$", r"^openai-code-agent\[bot\]$", r"\bchatgpt-codex-connector\[bot\]"),
        "committer_email": (
            r"^chatgpt-codex-connector\[bot\]@users\.noreply\.github\.com$",
            r"noreply@openai\.com",
        ),
        "message": (
            r"^Co-authored-by:[ \t]*(?:OpenAI\s+)?Codex\b.*@(?:openai\.com|users\.noreply\.github\.com)",
            r"^Co-authored-by:[ \t]*openai-code-agent\[bot\]",
            r"^Assisted-by:\s*(?:OpenAI\s*)?Codex\b",
            r"^Co-authored-by:.*OpenAI.*<.*@openai\.com>",
        ),
    },
    "opencode": {
        "author_email": (r"noreply@opencode\.ai", r"opencode@sst\.dev"),
        "message": (
            r"^Co-authored-by:\s*opencode\s*<.*@(?:opencode\.ai|sst\.dev)>",
            r"^(?:🤖\s*)?Generated with \[?opencode\]?",
        ),
    },
    "openhands": {
        "author_name": (r"^openhands-ai\[bot\]$", r"\bopendevin\[bot\]", r"\bopenhands-agent\b", r"^openhands\[bot\]$"),
        "message": (r"^Co-authored-by:.*\bOpenHands\b",),
    },
    "openwork": {
        "message": (r"^Co-authored-by:[ \t]*OpenWork[ \t]*<noreply@alibaba\.com>",),
    },
    "pi": {
        "message": (r"^Generated-By:[ \t]*pi[ \t]+v?\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?",),
    },
    "plandex": {
        "author_email": (r"@plandex\.ai",),
        "author_name": (r"^plandex\[bot\]$",),
        "message": (r"^Co-authored-by:.*Plandex",),
    },
    "qoder": {
        "author_email": (r"^215938697\+qoderai\[bot\]@users\.noreply\.github\.com$",),
        "author_name": (r"^qoderai\[bot\]$",),
        "message": (r"^Co-authored-by:[ \t]*QoderAI[ \t]*<qoder_ai@qoder\.com>",),
    },
    "qodo": {
        "author_email": (r"@qodo\.ai",),
        "author_name": (r"\bcodiumai\[bot\]", r"^qodo\[bot\]$"),
        "message": (r"^Co-authored-by:.*<[^>]+@qodo\.ai>",),
    },
    "qwen_code": {
        "message": (
            r"^Co-authored-by:[ \t]*Qwen Code[ \t]*<agents-noreply@craft\.do>",
            r"^Co-authored-by:[ \t]*Qwen-Coder[ \t]*<qwen-coder@alibabacloud\.com>",
        ),
    },
    "replit_agent": {
        "author_email": (r"agent@replit\.com",),
        "author_name": (r"^Replit Agent$", r"\breplit-agent\b"),
        "message": (r"^Co-authored-by:.*Replit\s+Agent", r"^Co-authored-by:.*<agent@replit\.com>"),
    },
    "roo_code": {
        "author_name": (r"\broo-code\[bot\]",),
        "message": (
            r"^Co-authored-by:.*Roo\s*Code",
            r"^(?:🤖\s*)?Generated (?:with|by) Roo\s*Code\b",
        ),
    },
    "roomote": {
        "author_email": (r"^roomote@roomote\.dev$",),
        "committer_email": (r"^roomote@roomote\.dev$",),
    },
    "same_dev": {
        "author_email": (r"@same\.dev",),
        "author_name": (r"\bsame-dev\[bot\]", r"^same\[bot\]$"),
        "message": (r"^Co-authored-by:.*Same\.dev",),
    },
    "sourcegraph_cody": {
        "author_email": (r"cody(?:-agent)?@sourcegraph\.com",),
        "author_name": (r"^cody\[bot\]$",),
        "message": (r"^Co-authored-by:.*(?:sourcegraph\s+cody|cody\s*\[bot\])",),
    },
    "sweep": {
        "author_name": (r"\bsweepai\[bot\]",),
    },
    "tabnine": {
        "author_email": (r"@tabnine\.com",),
        "author_name": (r"^tabnine\[bot\]$",),
        "message": (r"^Co-authored-by:.*\btabnine\b",),
    },
    "trae": {
        "author_name": (r"\btrae-agent\b", r"^trae\[bot\]$"),
        "message": (r"^Co-authored-by:.*Trae\s*(?:AI|Agent|\[bot\])",),
    },
    "traycer": {
        "author_email": (r"@traycer\.ai",),
        "author_name": (r"\btraycer-ai\[bot\]", r"^traycer\[bot\]$"),
        "message": (r"^Co-authored-by:.*Traycer",),
    },
    "unknown_ai": {
        "author_name": (r".*\b(?:coding|code|swe|triage|builder|ai)[- ]agent\b",),
        "message": (
            r"^Agent-Logs-Url:[ \t]*https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/sessions/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
            r"^Assisted-by:\s*(?:Claude|Copilot|Cursor|Codex|ChatGPT|GPT|Gemini|Aider|Devin|Windsurf|OpenCode|AI|LLM)\b",
            r"\b(?:wrote|written)\s+(?:this\s+)?(?:with|by)\s+(?:ChatGPT|Claude|Copilot|Cursor|Codex|GPT[- ]?[45])\b",
            r"\bcopilot[- ]assisted\b",
            r"\bgenerated\s+(?:with|by)\s+(?:AI|GPT[- ]?[45]|ChatGPT|LLM)\b",
        ),
    },
    "v0": {
        "author_email": (r"\bv0@vercel\.com",),
        "author_name": (r"^v0\[bot\]$",),
        "message": (
            r"^Co-authored-by:.*v0.*<.*@vercel\.com>",
            r"^(?:🤖\s*)?Generated (?:with|by) v0(?![.\d\w-])",
        ),
    },
    "warp": {
        "author_email": (
            r"^243557089\+oz-by-warp\[bot\]@users\.noreply\.github\.com$",
            r"^agent@warp\.dev$",
            r"^oz-agent@warp\.dev$",
        ),
        "author_name": (r"^oz-by-warp\[bot\]$", r"^warp\[bot\]$"),
        "message": (
            r"^Co-authored-by:[ \t]*Oz(?: Agent)?[ \t]*<oz-agent@warp\.dev>",
            r"^Co-authored-by:.*Warp.*<.*@warp\.dev>",
        ),
    },
    "windsurf": {
        "author_email": (r"windsurf@codeium\.com",),
        "message": (
            r"^Co-authored-by:.*Windsurf.*<.*@codeium\.com>",
            r"^Co-authored-by:[ \t]*Windsurf\b",
        ),
    },
    "zencoder": {
        "author_email": (r"@zencoder\.ai",),
        "author_name": (r"\bzencoder\[bot\]",),
        "message": (r"^Co-authored-by:.*Zencoder",),
    },
}

_COMPILED_BROAD: dict[str, dict[str, tuple[re.Pattern[str], ...]]] = {
    tool: {field: tuple(_ic(p) for p in patterns) for field, patterns in fields.items()}
    for tool, fields in BROAD_TOOL_PATTERNS.items()
}

# Partition rules by target field for zero-overhead dispatch
_HIGH_BY_WHERE: dict[str, tuple[HighPrecisionRule, ...]] = {
    where: tuple(r for r in HIGH_PRECISION_RULES if r.where == where)
    for where in ("author", "committer", "message")
}
_BROAD_AUTHOR_NAME: tuple[tuple[str, tuple[re.Pattern[str], ...]], ...] = tuple(
    (tool, fields["author_name"]) for tool, fields in _COMPILED_BROAD.items() if "author_name" in fields
)
_BROAD_AUTHOR_EMAIL: tuple[tuple[str, tuple[re.Pattern[str], ...]], ...] = tuple(
    (tool, fields["author_email"]) for tool, fields in _COMPILED_BROAD.items() if "author_email" in fields
)
_BROAD_COMMITTER_EMAIL: tuple[tuple[str, tuple[re.Pattern[str], ...]], ...] = tuple(
    (tool, fields["committer_email"]) for tool, fields in _COMPILED_BROAD.items() if "committer_email" in fields
)
_BROAD_MESSAGE_SINGLE: tuple[tuple[str, tuple[re.Pattern[str], ...]], ...] = tuple(
    (tool, tuple(p for p in fields["message"] if "\\n" not in p.pattern))
    for tool, fields in _COMPILED_BROAD.items()
    if "message" in fields and any("\\n" not in p.pattern for p in fields["message"])
)
_BROAD_MESSAGE_MULTI: tuple[tuple[str, tuple[re.Pattern[str], ...]], ...] = tuple(
    (tool, tuple(p for p in fields["message"] if "\\n" in p.pattern))
    for tool, fields in _COMPILED_BROAD.items()
    if "message" in fields and any("\\n" in p.pattern for p in fields["message"])
)

PR_BODY_TOOL_ALIASES: dict[str, str] = {
    "abacus ai": "abacus_ai",
    "aider": "aider",
    "amazon q": "amazon_q",
    "amp": "amp",
    "augment code": "augment_code",
    "blackbox ai": "blackbox_ai",
    "bolt.new": "bolt_new",
    "claude code": "claude_code",
    "claude": "claude_code",
    "cline": "cline",
    "cosine genie": "cosine_genie",
    "cursor": "cursor",
    "devin": "devin",
    "factory droid": "factory_droid",
    "forgecode": "forgecode",
    "github copilot": "github_copilot",
    "copilot": "github_copilot",
    "gemini cli": "google_gemini",
    "gemini": "google_gemini",
    "goose": "goose",
    "grok build": "grok_build",
    "junie": "jetbrains_junie",
    "kilo code": "kilo_code",
    "kimi code": "kimi_code",
    "kiro": "kiro",
    "leap.new": "leap_new",
    "letta": "letta_code",
    "lovable": "lovable",
    "mentat": "mentat",
    "mistral vibe": "mistral_vibe",
    "mux": "mux",
    "openai codex": "openai_codex",
    "codex": "openai_codex",
    "opencode": "opencode",
    "openhands": "openhands",
    "plandex": "plandex",
    "qwen code": "qwen_code",
    "replit agent": "replit_agent",
    "roo code": "roo_code",
    "same.dev": "same_dev",
    "sweep": "sweep",
    "trae": "trae",
    "traycer": "traycer",
    "v0": "v0",
    "warp": "warp",
    "windsurf": "windsurf",
}

_PR_ATTR_RE = re.compile(
    r"(?i)\b(?:generated|built|created|made|written|assisted|vibed)\s+(?:with|by)\s+"
    r"(?:\[)?(" + "|".join(re.escape(k) for k in sorted(PR_BODY_TOOL_ALIASES, key=len, reverse=True)) + r")(?:\])?(?![.\d\w-])"
)

# High-signal attribution-intent fallback regex (eliminates generic software-word FPs like SQL cursor / Rust warp / French aider).
GENERIC_LEAD_RE = re.compile(
    r"(?i)(?:"
    r"^(?:generated[- ]by|assisted[- ]by|made-with|agent-logs-url):"
    r"|\b(?:generated|created|written|built|vibed)\s+(?:with|by)\s+(?:an?\s+)?(?:ai|llm|coding\s+agent|chatgpt|gpt[- ]?[45]|claude|copilot|cursor|codex|gemini|aider|devin|windsurf|opencode|roo\s*code|kilo\s*code|mistral\s+vibe|qwen|kimi)\b"
    r"|\b(?:ai|llm)[- ]assisted:\s*yes\b"
    r"|\bai\s+disclosure:\s*(?!none\b|no\b|n/?a\b)\S+"
    r"|\bllm[- ]assisted\b"
    r"|\b(?:claude|cursor|codex|copilot|devin|openhands|qoderai|kiloconnect|coderabbitai|ellipsis-dev|google-labs-jules|labs-code-app|gemini-code-assist|oz-by-warp|sweepai|roo-code|kilo-code|factory-droid|abacus-ai|augment-code)\[bot\]"
    r"|\b[a-z0-9][a-z0-9_-]*-(?:coding|triage|builder|swe|code)-agent(?:\[bot\])?\b"
    r")"
)

# Known AI vendor / bot email domains for O(1) identity prefiltering.
_AI_EMAIL_DOMAINS: frozenset[str] = frozenset({
    "abacus.ai", "aider.chat", "aider.dev", "alibabacloud.com", "all-hands.dev",
    "amazon.com", "anthropic.com", "augmentcode.com", "blackbox.ai", "bun.sh",
    "cline.bot", "codegeex.cn", "codegpt.co", "codeium.com", "coder.com",
    "coderabbit.ai", "continue.dev", "cosine.sh", "craft.do", "cursor.com",
    "devin.ai", "factory.ai", "fine.dev", "forgecode.dev", "github.com",
    "google.com", "jetbrains.com", "kilo.ai", "kiro.dev", "kolaente.de", "leap.new",
    "letta.com", "lovable.dev", "mentat.ai", "mistral.ai", "moonshot.ai",
    "openai.com", "opencode.ai", "plandex.ai", "qoder.com", "qodo.ai",
    "replit.com", "roocode.com", "roomote.dev", "same.dev", "sourcegraph.com",
    "sst.dev", "stackblitz.com", "sweep.dev", "tabnine.com", "trae.ai", "traycer.ai", "tryaether.ai",
    "users.noreply.github.com", "vercel.com", "warp.dev", "x.ai", "zencoder.ai",
    "alibaba.com",
})

# Bounded identity-prefilter cache (git repos repeat the same author strings thousands of times).
_IDENTITY_PREFILTER_CACHE: dict[str, bool] = {}
_IDENTITY_CACHE_LIMIT = 8192


def _fast_identity_maybe_ai(raw: str) -> bool:
    """Ultra-fast O(1)/C-fastsearch prefilter for author/committer identity strings."""
    if not raw:
        return False
    cached = _IDENTITY_PREFILTER_CACHE.get(raw)
    if cached is not None:
        return cached
    s = raw.lower()
    # Non-AI infrastructure bots can be rejected immediately before checking any tool rules.
    if "[bot]" in s and is_non_ai_bot(s):
        res = False
    else:
        # Check rare identity stems in C-level str.__contains__
        res = (
            "[bot]" in s or "agent" in s or "aider" in s or "claude" in s
            or "codex" in s or "copilot" in s or "cursor" in s or "devin" in s
            or "rovo" in s or "jules" in s or "junie" in s or "trae" in s
            or "goose" in s or "qodo" in s or "sweepai" in s or "warp" in s
            or "qoder" in s or "amazon" in s or "replit" in s or "openhands" in s
            or "opendevin" in s or "aether" in s or "anthropic" in s or "openai" in s
            or "cubic-dev-ai" in s or "tink-bot" in s or "sweep-ai" in s
        )
        if not res and "@" in s:
            # Extract email domain from `Name <user@domain>` or `user@domain`
            at = s.rfind("@")
            end = s.find(">", at)
            domain = s[at + 1:end if end != -1 else len(s)].strip()
            if domain in _AI_EMAIL_DOMAINS:
                # For broad corporate/forge domains, require a tool-specific local part.
                if domain in ("users.noreply.github.com", "github.com", "google.com", "amazon.com", "alibaba.com", "stackblitz.com", "vercel.com", "coder.com", "bun.sh", "craft.do", "x.ai", "kolaente.de"):
                    res = (
                        "copilot" in s or "codex" in s or "claude" in s or "cursor" in s
                        or "gemini" in s or "jules" in s or "labs-code-app" in s
                        or "kiloconnect" in s or "coderabbit" in s or "ellipsis" in s
                        or "qoder" in s or "oz-by-warp" in s or "bolt@" in s
                        or "v0@" in s or "mux@" in s or "amazonq" in s or "openwork" in s
                        or "agents-noreply@" in s or "antigravity" in s or "grok" in s
                        or "tink-bot@" in s
                    )
                else:
                    res = True
    if len(_IDENTITY_PREFILTER_CACHE) >= _IDENTITY_CACHE_LIMIT:
        _IDENTITY_PREFILTER_CACHE.clear()
    _IDENTITY_PREFILTER_CACHE[raw] = res
    return res


def _fast_message_maybe_ai(msg: str) -> bool:
    """Ultra-fast C-fastsearch prefilter for commit messages (rejects >99% of human commits in <1us)."""
    if not msg:
        return False
    s = " ".join(msg.lower().split())
    return (
        "co-authored" in s
        or "generated" in s
        or "assisted" in s
        or "made-with" in s
        or "[bot]" in s
        or "-agent" in s
        or "agent-logs-url" in s
        or "conductor" in s
        or "created with" in s
        or "created by" in s
        or "written with" in s
        or "written by" in s
        or "wrote " in s
        or "built with" in s
        or "built by" in s
        or "vibed " in s
        or "ai disclosure" in s
        or "ai assistance" in s
        or "[ai]" in s
        or "model:" in s
        or "ask claude" in s
        or "have claude" in s
        or "/prepare-pr" in s
        or "prepared head sha:" in s
        or "tink-bot@" in s
    )

# Pre-compiled date cache for earliest-date checks (avoids repeated date.fromisoformat parsing).
_PARSED_EARLIEST: dict[str, date] = {k: date.fromisoformat(v) for k, v in EARLIEST_DATES.items()}
_ISO_DATE_PREFIX_RE = re.compile(r"^(\d{4}-\d{2}-\d{2})")
_IDENTITY_PARTS_RE = re.compile(r"^(.*?)\s*<([^>]*)>")
_PLACEHOLDER_NAMES = frozenset({
    "", "unknown", "anonymous", "anon", "root", "user", "admin", "nobody",
    "none", "null", "n/a", "dev", "developer", "test", "ci", "build", "builder",
    "git", "localhost", "ubuntu", "ec2-user", "runner", "actions", "bot",
})
_PLACEHOLDER_DOMAINS = frozenset({
    "", "localhost", "local", "localdomain", "(none)",
    "invalid", "none", "unknown", "users.noreply.local",
})
_GH_NOREPLY_RE = re.compile(r"(?i)@users\.noreply\.(?:github|gitlab)\.com$|@noreply\.codeberg\.org$")


def is_non_attributable_config_path(path: str) -> bool:
    """Return True if path is a repo-level AI configuration file (never attributes a specific change)."""
    cleaned = path.strip()
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    cleaned = cleaned.lstrip("/")
    norm = PurePosixPath(cleaned)
    if norm.as_posix() in NON_ATTRIBUTABLE_CONFIG_PATHS:
        return True
    return any(part in NON_ATTRIBUTABLE_CONFIG_PATHS for part in norm.parts)


def is_non_ai_bot(text: str) -> bool:
    """Return True if an identity line belongs to a known non-AI infrastructure/CI/dependency bot."""
    if not text:
        return False
    low = text.lower()
    if "v0@vercel.com" in low or "v0[bot]" in low or re.search(r"\bco-authored-by:\s*v0\b", low):
        return False
    return bool(NON_AI_BOT_RE.search(text))


def check_date_plausibility(tool: str, iso_date: str | None, override_earliest: str | None = None) -> dict:
    """Flag markers dated earlier than the tool's earliest plausible existence date."""
    earliest = override_earliest or EARLIEST_DATES.get(tool)
    if earliest is None and tool in ("named_tool_line", "explicit_disclosure", "unknown_ai", "generic_ai", "ai_coding_agent"):
        earliest = EARLIEST_KNOWN_CODING_AGENT_DATE
    if not earliest or not iso_date:
        return {"earliest_date": earliest, "date_plausible": None}
    match = _ISO_DATE_PREFIX_RE.match(iso_date.strip())
    if not match:
        return {"earliest_date": earliest, "date_plausible": None}
    observed_str = match.group(1)
    # ISO YYYY-MM-DD strings compare identically lexicographically!
    plausible = observed_str >= earliest
    result = {"earliest_date": earliest, "date_plausible": plausible}
    if not plausible:
        result["warning"] = (
            f"marker for {tool} is dated {observed_str}, before earliest plausible date {earliest}"
        )
    return result


def _parse_identity_parts(raw: str) -> tuple[str, str]:
    match = _IDENTITY_PARTS_RE.match(raw or "")
    if not match:
        return (raw or "").strip(), ""
    return match.group(1).strip(), match.group(2).strip()


def classify_author_identity(author_raw: str, commit_date: str | None = None) -> dict:
    """Deterministically classify a raw Git author string into the audit record identity_class vocabulary.

    Returns {"identity_class": ..., "name": ..., "email": ..., "reason": ...}.
    """
    raw = (author_raw or "").strip()
    if not raw:
        return {"identity_class": "PLACEHOLDER", "name": "", "email": "", "reason": "empty author identity"}
    name, email = _parse_identity_parts(raw)
    email_l = email.lower()
    name_l = name.lower()

    # Check if this is a known AI coding agent bot identity first (ignoring non-AI bots)
    if not is_non_ai_bot(raw):
        hits = scan_commit(author=raw, commit_date=commit_date)
        ai_bot = next((h for h in hits if h.get("attributable") and h["where"] == "author"), None)
        if ai_bot:
            return {
                "identity_class": "AI_CODER_BOT",
                "name": name,
                "email": email,
                "tool": ai_bot["tool"],
                "reason": f"matches AI coding agent identity ({ai_bot['tool']})",
            }

    if raw.startswith("did:key:") or name_l.startswith("did:key:") or email_l.startswith("did:key:"):
        return {"identity_class": "PLACEHOLDER", "name": name, "email": email, "reason": "decentralized key placeholder"}

    if not email:
        if name_l in _PLACEHOLDER_NAMES or len(name) < 2:
            return {"identity_class": "PLACEHOLDER", "name": name, "email": "", "reason": "placeholder name with no email"}
        return {"identity_class": "NAMED_NO_EMAIL", "name": name, "email": "", "reason": "named author without email"}

    domain = email_l.rsplit("@", 1)[1] if "@" in email_l else ""
    if "@" not in email_l or domain in _PLACEHOLDER_DOMAINS or domain.endswith(".local"):
        return {"identity_class": "PLACEHOLDER", "name": name, "email": email, "reason": f"placeholder email domain {domain!r}"}

    if name_l in _PLACEHOLDER_NAMES:
        return {"identity_class": "PLACEHOLDER", "name": name, "email": email, "reason": f"placeholder author name {name!r}"}

    if _GH_NOREPLY_RE.search(email_l):
        return {"identity_class": "HUMAN_GH_NOREPLY", "name": name, "email": email, "reason": "named contributor with forge noreply address"}

    return {"identity_class": "HUMAN", "name": name, "email": email, "reason": "named human or organization identity"}


def _iter_active_message_lines(message: str) -> list[str]:
    """Return non-empty, non-fenced, non-quoted, non-diff lines from a commit or PR body."""
    if not message:
        return []
    lines: list[str] = []
    in_fence = False
    for raw_line in message.splitlines():
        stripped = raw_line.strip()
        if not stripped:
            continue
        if stripped.startswith(("```", "~~~")):
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        # Skip blockquotes / quoted replies / inline diff lines
        if stripped.startswith(">") or raw_line.startswith(("diff --git ", "@@ ", "+++ ", "--- ")):
            continue
        lines.append(stripped)
    return lines


def _is_suppressed_prose_line(line: str) -> bool:
    """Return True if a message line is a negation, regex search literal, meta-discussion, or feature description."""
    if _SEARCH_LITERAL_RE.search(line):
        return True
    if _NEGATION_LINE_RE.search(line):
        return True
    if _FEATURE_PROSE_RE.search(line):
        return True
    if _META_DISCUSSION_RE.search(line):
        return True
    if line.count(",") >= 2 and len(_COMMA_ENUM_AI_RE.findall(line)) >= 3:
        return True
    return False


def _line_for_generic(line: str) -> str:
    """Strip inline backtick/quoted examples before broad/generic matching."""
    return _QUOTED_META_RE.sub("", line).strip()


def scan_commit(
    author: str = "",
    committer: str = "",
    message: str = "",
    commit_date: str | None = None,
) -> list[dict]:
    """Scan commit author, committer, and message for structured AI marker leads.

    Uses O(1) identity caching and C-level str fastsearch prefilters so clean human
    commits return in under 1 microsecond (>200,000 commits/sec).
    """
    author_s = author or ""
    committer_s = committer or ""
    message_s = message or ""

    check_author = _fast_identity_maybe_ai(author_s)
    check_committer = (check_author if committer_s == author_s else _fast_identity_maybe_ai(committer_s))
    check_message = _fast_message_maybe_ai(message_s)

    if not (check_author or check_committer or check_message):
        return []

    hits: list[dict] = []
    seen: set[tuple[str, str, str, str]] = set()

    def add(where: str, line: str, tool: str, precision: str, earliest: str | None = None) -> None:
        clean = line.strip()
        if not clean:
            return
        key = (where, clean, tool, precision)
        if key in seen:
            return
        seen.add(key)
        entry: dict = {"where": where, "line": clean, "tool": tool, "precision": precision}
        plausibility = check_date_plausibility(tool, commit_date, override_earliest=earliest)
        if plausibility["earliest_date"] is not None:
            entry["earliest_date"] = plausibility["earliest_date"]
        if plausibility["date_plausible"] is not None:
            entry["date_plausible"] = plausibility["date_plausible"]
        if "warning" in plausibility:
            entry["warning"] = plausibility["warning"]
        entry["attributable"] = precision == "high" and plausibility["date_plausible"] is not False
        hits.append(entry)

    # Filter active message lines once (strips code fences, quotes, diffs, negations, search literals, non-AI bots)
    msg_lines: list[str] = []
    if check_message:
        for line in _iter_active_message_lines(message_s):
            if not _fast_message_maybe_ai(line):
                continue
            if _is_suppressed_prose_line(line):
                continue
            low = line.lower()
            if low.startswith("co-authored-by:") and is_non_ai_bot(line.split(">", 1)[0]):
                continue
            msg_lines.append(line)

    # 1. High-precision rules
    if check_author:
        for line in author_s.splitlines():
            clean = line.strip()
            if not clean:
                continue
            for rule in _HIGH_BY_WHERE["author"]:
                if rule.pattern.search(clean):
                    add("author", clean, rule.tool, "high", rule.earliest_date)
    if check_committer:
        for line in committer_s.splitlines():
            clean = line.strip()
            if not clean:
                continue
            for rule in _HIGH_BY_WHERE["committer"]:
                if rule.pattern.search(clean):
                    add("committer", clean, rule.tool, "high", rule.earliest_date)
    if msg_lines:
        msg_high_rules = _HIGH_BY_WHERE["message"]
        for clean in msg_lines:
            for rule in msg_high_rules:
                if rule.pattern.search(clean):
                    add("message", clean, rule.tool, "high", rule.earliest_date)

    # 2. Broader tool patterns (only on prefilter-positive fields)
    high_lines = {(h["where"], h["line"], h["tool"]) for h in hits}
    if check_author:
        author_name, author_email = _parse_identity_parts(author_s)
        clean_author = author_s.strip()
        if author_name:
            for tool, patterns in _BROAD_AUTHOR_NAME:
                if any(p.search(author_name) for p in patterns):
                    if ("author", clean_author, tool) not in high_lines:
                        add("author", clean_author, tool, "broad")
        if author_email:
            for tool, patterns in _BROAD_AUTHOR_EMAIL:
                if any(p.search(author_email) for p in patterns):
                    if ("author", clean_author, tool) not in high_lines:
                        add("author", clean_author, tool, "broad")
    if check_committer:
        _, committer_email = _parse_identity_parts(committer_s)
        clean_committer = committer_s.strip()
        if committer_email:
            for tool, patterns in _BROAD_COMMITTER_EMAIL:
                if any(p.search(committer_email) for p in patterns):
                    if ("committer", clean_committer, tool) not in high_lines:
                        add("committer", clean_committer, tool, "broad")
    if msg_lines:
        for clean in msg_lines:
            unquoted = _line_for_generic(clean)
            if not unquoted:
                continue
            for tool, patterns in _BROAD_MESSAGE_SINGLE:
                if any(p.search(unquoted) for p in patterns):
                    if ("message", clean, tool) not in high_lines:
                        add("message", clean, tool, "broad")
        if _BROAD_MESSAGE_MULTI and "prepared head sha:" in message_s.lower():
            active_full = "\n".join(_line_for_generic(line) for line in _iter_active_message_lines(message_s))
            for tool, patterns in _BROAD_MESSAGE_MULTI:
                for p in patterns:
                    m = p.search(active_full)
                    if m:
                        first_line = m.group(0).splitlines()[0].strip()
                        if ("message", first_line, tool) not in high_lines:
                            add("message", first_line, tool, "broad")

    # 3. High-signal fallback lead only if line matched nothing above
    covered = {(h["where"], h["line"]) for h in hits}
    if check_author:
        clean = author_s.strip()
        if clean and ("author", clean) not in covered and GENERIC_LEAD_RE.search(clean):
            add("author", clean, "generic_lead", "broad")
    if check_committer:
        clean = committer_s.strip()
        if clean and ("committer", clean) not in covered and GENERIC_LEAD_RE.search(clean):
            add("committer", clean, "generic_lead", "broad")
    for clean in msg_lines:
        if ("message", clean) not in covered and not is_non_ai_bot(clean):
            unquoted = _line_for_generic(clean)
            if unquoted and GENERIC_LEAD_RE.search(unquoted):
                add("message", clean, "generic_lead", "broad")

    return hits


def scan_commits_batch(
    commits: Iterable[tuple[str, str, str, str | None]],
) -> list[list[dict]]:
    """Batch-scan an iterable of (author, committer, message, commit_date) tuples."""
    return [scan_commit(a, c, m, d) for a, c, m, d in commits]


def scan_commits_parallel(
    commits: Sequence[tuple[str, str, str, str | None]],
    *,
    workers: int | None = None,
) -> dict[int, list[dict]]:
    """Scan a large commit sequence across CPU cores using direct zero-copy os.fork workers (>4.5M commits/s).

    Returns a sparse dict `{index: hits}` containing only indices with non-empty hits.
    Falls back cleanly to single-process scanning for small batches, multi-threaded processes,
    or platforms without `os.fork`.
    """
    n = len(commits)
    if n == 0:
        return {}
    nproc = workers or min(16, max(1, os.cpu_count() or 1))
    if n < 2000 or nproc <= 1 or not hasattr(os, "fork") or threading.active_count() > 1:
        out: dict[int, list[dict]] = {}
        for idx, (a, c, m, d) in enumerate(commits):
            hits = scan_commit(a, c, m, d)
            if hits:
                out[idx] = hits
        return out

    block = 256
    num_workers = min(nproc, max(1, (n + block - 1) // block))
    stride = num_workers * block
    pipes: list[int] = []
    pids: list[int] = []
    for w in range(num_workers):
        r_fd, w_fd = os.pipe()
        pid = os.fork()
        if pid == 0:
            os.close(r_fd)
            try:
                chunk_out: list[tuple[int, list[dict]]] = []
                scan_fn = scan_commit
                # Page-aligned block-strided sharding avoids both cross-worker CoW page contention
                # and tail-worker skew when complex commits cluster together.
                b = w * block
                while b < n:
                    end = min(n, b + block)
                    for idx in range(b, end):
                        a, c, m, d = commits[idx]
                        hits = scan_fn(a, c, m, d)
                        if hits:
                            chunk_out.append((idx, hits))
                    b += stride
                payload = pickle.dumps(chunk_out, protocol=5)
                with os.fdopen(w_fd, "wb") as wf:
                    wf.write(payload)
                os._exit(0)
            except BaseException:
                os._exit(1)
        else:
            os.close(w_fd)
            pipes.append(r_fd)
            pids.append(pid)

    results: dict[int, list[dict]] = {}
    failed = False
    for r_fd in pipes:
        with os.fdopen(r_fd, "rb") as rf:
            raw = rf.read()
        if raw:
            for idx, hits in pickle.loads(raw):
                results[idx] = hits
    for pid in pids:
        _, status = os.waitpid(pid, 0)
        if status != 0:
            failed = True
    if failed:
        # Clean deterministic fallback if any worker exited abnormally
        return {
            idx: hits
            for idx, (a, c, m, d) in enumerate(commits)
            if (hits := scan_commit(a, c, m, d))
        }
    return results


class BatchScanner:
    """High-throughput batch commit scanner tracking cumulative throughput and match stats."""

    def __init__(self, *, workers: int | None = None) -> None:
        self.workers = workers
        self.total_commits = 0
        self.total_hits = 0
        self.total_seconds = 0.0

    def scan_commits(self, commits: Sequence[tuple[str, str, str, str | None]]) -> dict[int, list[dict]]:
        t0 = time.perf_counter()
        res = scan_commits_parallel(commits, workers=self.workers)
        dt = time.perf_counter() - t0
        self.total_commits += len(commits)
        self.total_hits += len(res)
        self.total_seconds += dt
        return res

    def scan_raw_log(self, raw_log: bytes | str) -> list[dict]:
        t0 = time.perf_counter()
        res = scan_git_log_raw(raw_log)
        dt = time.perf_counter() - t0
        self.total_hits += len(res)
        self.total_seconds += dt
        return res

    @property
    def commits_per_second(self) -> float:
        return self.total_commits / max(self.total_seconds, 1e-9)

    def __enter__(self) -> "BatchScanner":
        return self

    def __exit__(self, *_exc) -> None:
        return None


_RG_BIN = shutil.which("rg")
_RG_PREFILTER_STEMS: tuple[str, ...] = (
    "co-authored", "generated", "assisted", "made-with", "[bot]", "agent",
    "conductor", "aider", "claude", "copilot", "cursor", "codex", "devin",
    "opencode", "openhands", "opendevin", "anthropic", "openai", "model:",
    "vibed ", "wrote ", "created with", "created by", "written with", "written by",
    "built with", "built by", "ai disclosure", "roocode", "roomote", "warp.dev",
    "qoder", "qwen", "rovo", "jules", "junie", "trae", "sweepai", "aether",
    "replit", "kiloconnect", "@kilo.ai", "@kiro.dev", "@lovable.dev", "@mentat.ai",
    "@plandex.ai", "@tabnine.com", "windsurf", "codeium", "coderabbit", "ellipsis",
    "sourcegraph", "augmentcode", "blackbox.ai", "bolt@stackblitz", "cline.bot",
    "codegeex", "codegpt", "continue.dev", "cosine.sh", "factory.ai", "fine.dev",
    "forgecode", "gitlab-duo", "goose", "grok", "leap.new", "letta.com",
    "mux@coder", "qodo.ai", "same.dev", "traycer", "zencoder", "amazonq",
    "amazon-q", "v0@vercel", "/prepare-pr", "prepared head sha:", "[ai]", "ai assistance", "cubic-dev-ai",
    "abacus", "abacus.ai", "mistral.ai", "vibe@", "tink-bot", "kolaente", "sweep.dev", "sweep-ai", "trae.ai", "ask ", "have ",
)
_RG_PATTERN_FILE: str | None = None


def _get_rg_pattern_file() -> str:
    global _RG_PATTERN_FILE
    if _RG_PATTERN_FILE and os.path.isfile(_RG_PATTERN_FILE):
        return _RG_PATTERN_FILE
    with NamedTemporaryFile("w", prefix="radar-ai-stems-", suffix=".txt", delete=False) as tf:
        tf.write("\n".join(_RG_PREFILTER_STEMS) + "\n")
        _RG_PATTERN_FILE = tf.name
    return _RG_PATTERN_FILE


def scan_git_log_raw(raw_log: bytes | str) -> list[dict]:
    """Ultra-fast scanner for `git log --format=%H%x1f%an <%ae>%x1f%cn <%ce>%x1f%aI%x1f%B%x1e` output.

    Uses zero-decode C-level bytes replacement + ripgrep SIMD Aho-Corasick prefiltering on large logs
    (>=200KB) when available, then runs full precision `scan_commit` (in parallel if many candidates)
    only on candidate records (100% lossless).
    Returns a list of `{"sha": ..., "date": ..., "author": ..., "hits": [...], "attributable_hits": [...]}`.
    """
    raw_bytes = raw_log.encode("utf-8", errors="replace") if isinstance(raw_log, str) else raw_log
    if not raw_bytes:
        return []

    candidate_records: list[str]
    if _RG_BIN and len(raw_bytes) >= 200_000:
        # Collapse embedded newlines to \x1d and record separators \x1e to \n in C bytes without decoding
        packed = raw_bytes.replace(b"\n", b"\x1d").replace(b"\x1e", b"\n")
        proc = subprocess.run(
            [_RG_BIN, "-F", "-i", "--no-line-number", "--color=never", "-f", _get_rg_pattern_file()],
            input=packed,
            capture_output=True,
        )
        if proc.returncode in (0, 1):
            candidate_records = [
                bline.decode("utf-8", errors="replace").replace("\x1d", "\n")
                for bline in proc.stdout.splitlines()
                if bline.strip()
            ]
        else:
            candidate_records = [r for r in raw_bytes.decode("utf-8", errors="replace").split("\x1e") if r.strip()]
    else:
        candidate_records = [r for r in raw_bytes.decode("utf-8", errors="replace").split("\x1e") if r.strip()]

    parsed: list[tuple[str, str, str, str, str]] = []
    for rec in candidate_records:
        parts = rec.split("\x1f", 4)
        if len(parts) == 5:
            sha, author, committer, cdate, msg = parts
            parsed.append((sha.strip(), author, committer, cdate, msg))

    if not parsed:
        return []

    if len(parsed) >= 2000:
        sparse = scan_commits_parallel([(a, c, m, d) for _, a, c, d, m in parsed])
        matched: list[dict] = []
        for idx in sorted(sparse):
            sha, author, _committer, cdate, _msg = parsed[idx]
            hits = sparse[idx]
            matched.append({
                "sha": sha,
                "date": cdate,
                "author": author,
                "hits": hits,
                "attributable_hits": [h for h in hits if h.get("attributable")],
            })
        return matched

    matched = []
    for sha, author, committer, cdate, msg in parsed:
        hits = scan_commit(author=author, committer=committer, message=msg, commit_date=cdate)
        if hits:
            matched.append({
                "sha": sha,
                "date": cdate,
                "author": author,
                "hits": hits,
                "attributable_hits": [h for h in hits if h.get("attributable")],
            })
    return matched


_FIRST_PARTY_LABEL_TOOLS: dict[str, str] = {
    "claude-code-coauthored": "claude_code",
    "claude-code": "claude_code",
    "claude": "claude_code",
    "copilot": "github_copilot",
    "copilot-assisted": "github_copilot",
    "cursor": "cursor",
    "codex": "openai_codex",
    "aider": "aider",
    "devin": "devin",
    "ai-assisted": "explicit_disclosure",
    "ai-generated": "explicit_disclosure",
    "llm-assisted": "explicit_disclosure",
}
_FIRST_PARTY_EXTRA_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("openai_codex", _ic(r"\b(?:openai\s+gpt[- ]?\d(?:\.\d)?|gpt[- ]?\d(?:\.\d)?)\s+via\s+codex\b")),
    ("openai_codex", _ic(r"\bgenerated\s+by\s+a\s+coding\s+agent\s+with\s+codex\b")),
    ("claude_code", _ic(r"\|\s*(?:developer|author|contributor|agent)\s*\|\s*[^|\n]*\bclaude\b[^|\n]*\|")),
    ("github_copilot", _ic(r"\|\s*(?:developer|author|contributor|agent)\s*\|\s*[^|\n]*\bcopilot\b[^|\n]*\|")),
    ("openai_codex", _ic(r"\|\s*(?:developer|author|contributor|agent)\s*\|\s*[^|\n]*\bcodex\b[^|\n]*\|")),
    ("cursor", _ic(r"\|\s*(?:developer|author|contributor|agent)\s*\|\s*[^|\n]*\bcursor\b[^|\n]*\|")),
    ("claude_code", _ic(r"\bco-authored-by[: \t]+claude(?:\s+(?:opus|sonnet|haiku|code|fable|mythos))?\b")),
    ("tink_bot", _ic(r"\bTink\s*<tink-bot@kolaente\.de>")),
    ("cursor", _ic(r"\bmade-with:[ \t]*cursor\b")),
    ("explicit_disclosure", _ic(r"\b(?:vibed|vibe[- ]coded)\s+(?:with|by)\s+(?:claude|cursor|codex|copilot|gemini|ai|llm)\b")),
    ("explicit_disclosure", _ic(r"\bAI\s+assistance\s+was\s+used\b")),
    ("unknown_ai", _ic(r"\bcubic-dev-ai\[bot\]")),
    ("unknown_ai", _ic(r"\bAI\s+Assistant\s*&\s*Developer\b")),
)


def scan_first_party_text(
    text: str = "",
    *,
    labels: Iterable[str] | None = None,
    created_at: str | None = None,
) -> list[dict]:
    """Scan first-party PR/issue/disclosure text, tables, and labels for attributable AI disclosures."""
    hits = scan_pr_text(title="", body=text or "", created_at=created_at)
    seen = {(h["where"], h["line"], h["tool"]) for h in hits}
    for clean in _iter_active_message_lines(text or ""):
        if _is_suppressed_prose_line(clean):
            continue
        for tool, pat in _FIRST_PARTY_EXTRA_RULES:
            if pat.search(clean):
                key = ("first_party", clean, tool)
                if key not in seen:
                    seen.add(key)
                    plaus = check_date_plausibility(tool, created_at)
                    entry: dict = {
                        "where": "first_party",
                        "line": clean,
                        "tool": tool,
                        "precision": "high",
                        "attributable": plaus["date_plausible"] is not False,
                    }
                    if plaus["earliest_date"] is not None:
                        entry["earliest_date"] = plaus["earliest_date"]
                    if plaus["date_plausible"] is not None:
                        entry["date_plausible"] = plaus["date_plausible"]
                    if "warning" in plaus:
                        entry["warning"] = plaus["warning"]
                    hits.append(entry)
    for label in labels or ():
        norm = str(label).strip().lower()
        tool = _FIRST_PARTY_LABEL_TOOLS.get(norm)
        if tool:
            key = ("label", norm, tool)
            if key not in seen:
                seen.add(key)
                plaus = check_date_plausibility(tool, created_at)
                hits.append({
                    "where": "label",
                    "line": norm,
                    "tool": tool,
                    "precision": "high",
                    "attributable": plaus["date_plausible"] is not False,
                })
    return hits


def scan_git_notes(note_text: str, *, commit_date: str | None = None) -> list[dict]:
    """Scan git notes (e.g. `refs/notes/ai-attribution` used by Qwen Code) for AI attribution."""
    if not note_text or not note_text.strip():
        return []
    hits = scan_commit(message=note_text, commit_date=commit_date)
    seen = {(h["line"], h["tool"]) for h in hits}
    for clean in _iter_active_message_lines(note_text):
        if _is_suppressed_prose_line(clean):
            continue
        low = clean.lower()
        # Only attribute bare tool mentions in structured git-notes lines (e.g. `ai-attribution`, `agent:`, `model:`, `tool:`, `generated`)
        has_note_attr_ctx = bool(re.search(
            r"(?i)(?:ai[- ]?attribution|\b(?:agent|model|tool|assistant|author|generated|co-authored|assisted|written|powered)\b\s*[:=]|^(?:qwen|claude|copilot|cursor|codex|gemini|aider|opencode)\b)",
            clean,
        ))
        if has_note_attr_ctx:
            for tool_key, alias_tool in (
                ("qwen", "qwen_code"), ("claude", "claude_code"), ("copilot", "github_copilot"),
                ("cursor", "cursor"), ("codex", "openai_codex"), ("gemini", "google_gemini"),
                ("aider", "aider"), ("opencode", "opencode"),
            ):
                if re.search(rf"\b{re.escape(tool_key)}\b", low) and (clean, alias_tool) not in seen:
                    seen.add((clean, alias_tool))
                    plaus = check_date_plausibility(alias_tool, commit_date)
                    hits.append({
                        "where": "git_notes",
                        "line": clean,
                        "tool": alias_tool,
                        "precision": "high",
                        "attributable": plaus["date_plausible"] is not False,
                    })
    return hits


def scan_pr_text(title: str = "", body: str = "", created_at: str | None = None) -> list[dict]:
    """Scan pull-request title and body for AI attribution leads (ignoring code blocks and negations)."""
    hits: list[dict] = []
    seen: set[tuple[str, str, str]] = set()
    for where, text in (("title", title or ""), ("body", body or "")):
        for clean in _iter_active_message_lines(text):
            if _is_suppressed_prose_line(clean):
                continue
            matched = False
            for match in _PR_ATTR_RE.finditer(clean):
                tool = PR_BODY_TOOL_ALIASES[match.group(1).lower()]
                key = (where, clean, tool)
                if key not in seen:
                    seen.add(key)
                    entry: dict = {"where": where, "line": clean, "tool": tool, "precision": "high"}
                    plaus = check_date_plausibility(tool, created_at)
                    if plaus["earliest_date"] is not None:
                        entry["earliest_date"] = plaus["earliest_date"]
                    if plaus["date_plausible"] is not None:
                        entry["date_plausible"] = plaus["date_plausible"]
                    if "warning" in plaus:
                        entry["warning"] = plaus["warning"]
                    entry["attributable"] = plaus["date_plausible"] is not False
                    hits.append(entry)
                    matched = True
            if not matched:
                for rule in _HIGH_BY_WHERE["message"]:
                    if rule.kind in ("attribution_line", "co_author") and rule.pattern.search(clean):
                        key = (where, clean, rule.tool)
                        if key not in seen:
                            seen.add(key)
                            entry = {"where": where, "line": clean, "tool": rule.tool, "precision": "high"}
                            plaus = check_date_plausibility(rule.tool, created_at, override_earliest=rule.earliest_date)
                            if plaus["earliest_date"] is not None:
                                entry["earliest_date"] = plaus["earliest_date"]
                            if plaus["date_plausible"] is not None:
                                entry["date_plausible"] = plaus["date_plausible"]
                            if "warning" in plaus:
                                entry["warning"] = plaus["warning"]
                            entry["attributable"] = plaus["date_plausible"] is not False
                            hits.append(entry)
                            matched = True
            if not matched and not is_non_ai_bot(clean) and GENERIC_LEAD_RE.search(clean):
                key = (where, clean, "generic_lead")
                if key not in seen:
                    seen.add(key)
                    hits.append({"where": where, "line": clean, "tool": "generic_lead", "precision": "broad", "attributable": False})
    return hits


def catalog() -> dict:
    return {
        "tools": sorted(set(BROAD_TOOL_PATTERNS) | set(EARLIEST_DATES)),
        "earliest_dates": dict(sorted(EARLIEST_DATES.items())),
        "earliest_known_coding_agent_date": EARLIEST_KNOWN_CODING_AGENT_DATE,
        "non_attributable_config_paths": sorted(NON_ATTRIBUTABLE_CONFIG_PATHS),
        "pr_body_tools": sorted(set(PR_BODY_TOOL_ALIASES.values())),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Deterministic AI marker detector, identity classifier, and earliest-date checker")
    parser.add_argument("--catalog", action="store_true", help="print full machine-readable tool/date/config catalog")
    parser.add_argument("--check-date", nargs=2, metavar=("TOOL", "ISO_DATE"), help="check marker date plausibility")
    parser.add_argument("--check-path", help="check whether a path is a non-attributable repo AI config file")
    parser.add_argument("--classify-author", help="classify a raw Git author string into identity_class")
    args = parser.parse_args(argv)
    if args.catalog:
        print(json.dumps(catalog(), indent=2, sort_keys=True))
        return 0
    if args.check_date:
        print(json.dumps(check_date_plausibility(args.check_date[0], args.check_date[1]), indent=2))
        return 0
    if args.check_path:
        print(json.dumps({"path": args.check_path, "non_attributable_config": is_non_attributable_config_path(args.check_path)}))
        return 0
    if args.classify_author:
        print(json.dumps(classify_author_identity(args.classify_author), indent=2))
        return 0
    parser.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
