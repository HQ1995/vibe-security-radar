---
name: radar-audit
description: Independently research one assigned Vibe Security Radar case—cause, impact, history, and AI role—from primary evidence and deliver a contract-compliant audit record.
---

# Radar audit (domain judgment)

Use `.agents/skills/radar-audit/scripts/radar_git.py --help` (which runs `ai_markers.py` and
`advisory_lifecycle.py` automatically) for commit, parent-diff, landing, release, carrier, PR,
advisory, and package receipts, and `scripts/audit_record_gates.py --schema` +
`scripts/audit_reduction_gate.py --schema` for exact JSON schemas and vocabularies.

## Causal and verdict judgment

1. **Advisory identity & withdrawal:** Confirm the keyed advisory and all aliases; confirmed aliases
   share one case verdict. A retired/rejected/duplicate identifier (`identifier_only`) does NOT refute
   the shared claim—record `withdrawal_review` with the issuer rationale and replacement IDs and
   continue the causal audit. `FALSE_POSITIVE` requires affirmative evidence refuting the shared claim.
2. **Cause & impact:** Trace real callers, validation order, and consuming sinks at the affected
   revision; a helper or test caller alone does not prove product exposure. Separate static inference
   from executed observation.
3. **Introduction & parent comparison:** Compare the introducing/exposing change to its immediate
   parent under matched configuration and authority. If the parent already allows the effect, this
   change did not introduce it. Separate atomic `introducer_sha` from its merge/squash `landing_commit`.
   A single-parent commit or release commit can still bundle unrelated changes; decompose or mark
   `AGGREGATE_MEMBERS_UNREACHABLE` after one bounded PR-ref probe.
4. **Repair & releases:** Verify caller wiring, sibling routes, and actual released content—not just
   ancestry or advisory labels. Track partial fixes through residual bypasses to closure.
5. **AI role & verdicts:**
   - `AI_ROOT_CAUSE`: vulnerable behavior first enters the tree in an AI-attributed change (including
     a human-authored commit explicitly disclosing LLM assistance for that logic).
   - `AI_CODE_FLAWED`: earlier non-AI origin is recorded in `flaw_origin`; the AI-attributed flawed
     logic, new exposure path, or incomplete remediation is `introducer_sha`.
   - `NOT_AI`: recovered named human/org identity (`HUMAN` or `HUMAN_GH_NOREPLY`), no AI marker on
     any local carrier (`radar_git.py carriers`), and contemporaneous disclosure-convention check.
     Placeholder, anonymous, or missing objects are `EVIDENCE_GAP`, never `NOT_AI`.
   - `EVIDENCE_GAP`: decisive fact remains unknown after the bounded probe (retained inputs -> local
     history -> one authoritative fetch). A crash, timeout, or rate limit is an execution failure,
     never `EVIDENCE_GAP`.
   - Bind AI attribution strictly to the causal object. Fix-only AI markers (`fix_ai_marker`) and
     repository config files (`CLAUDE.md`, `.cursorrules`, `AGENTS.md`, etc.) never attribute a defect.
