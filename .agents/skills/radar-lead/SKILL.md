---
name: radar-lead
description: Coordinate documentary case reviews. Assign a primary and an independent blind fact check, expand material or sampled cases, then seal, review and land supported findings.
---

# Radar lead

Contract `2026-10-15.1`. You run in the local session the user started; every other role is a
fresh session you start on one of the preferred models in [models.json](models.json). You own case selection, claims, sealing,
acceptance, ledger landing and publication. Keep your context administrative: `status`,
paths and next questions. Subagents reply with a short summary; read case evidence only when
you review a case yourself.

## Inputs

- The user's scope and authorized endpoint: research only, or ledger landing. Publication is
  a separate, explicit authorization.
- Run every command from the repository root with `.venv/bin/python`.

## 1. Select cases

When the operator says “continue reviewing”, run `.venv/bin/python scripts/radar_pass.py next`.
It resumes an available case or claims one case and prints the open question. Among open
cases it finishes pending landings and source reviews before returning to evidence collection.
While another case is being researched, `next --new` claims one unstarted case using the same pass order and priorities. Select a
frozen pass once with `next DIRECTORY --leader NAME`. Keep the previous judgment in
the leader session and give the blind roles only the original sources. A pass-local
`priority.txt` may list class IDs for earlier review within the frozen population.
Among other unstarted cases, `next` selects cases from the committed public snapshot first.

For explicit batch selection, write a manifest with one `class_id` per line. For new advisories, take the manifest that
[radar-incremental](../radar-incremental/SKILL.md) admitted. For the existing ledger, read the
export (after `ledger_store.py check` shows `jsonl_byte_identical: true`) in this order:

1. `AI_ROOT_CAUSE`/`AI_CODE_FLAWED` rows whose `causal_research` has no `protocol_version`:
   older-standard conclusions, and public;
2. other rows whose `causal_research` has no `protocol_version`;
3. `PARTIALLY_ANALYZED`, then `UNANALYZED`.

Skip rows with `duplicate_of_class_id`.

For partially analyzed rows, index retained work before dispatch. From the repository
root, run `.venv/bin/python .agents/skills/radar-lead/scripts/recover_partials.py <archived-ledger.jsonl>`
and save stdout under the local run directory. The leader can retrieve a historical
row by its line and verify its SHA-256, including the newline. Recheck old gaps and
evidence against the current case. Keep this index and prior opinions outside blind
auditor packets. Pass only the selected class IDs to `prepare`.

Start a new run with about five cases and inspect them before scaling.

## 2. Prepare

```sh
python3 scripts/radar_case.py prepare --run <run> --manifest <file> --leader <you> --cutoff <source cutoff UTC>
```

New runs use one full primary draft and a short independent fact check. The primary
writes one `submission.json`. Rendering produces the complete report, record, research
sidecar and summary. Use `--auditors N` to request the prior full-report design. Existing
runs keep their recorded method.

For a full pass, freeze the verified export with `scripts/radar_pass.py freeze`. Use the
frozen manifest stem and cutoff for each batch. For a progress report or handoff, run
`.venv/bin/python scripts/radar_pass.py status --verify-export`. With no directory it reads
the active pass without claiming a case. Report the current canonical and terminal counts,
the dated public catalog and its reviewed subset, and the reviews landed in the frozen pass.
A later approved re-review at the same cutoff can replace a frozen case verdict. Status verifies its
sealed review and the chain of ledger revisions, and counts that case once.
Folded cases remain in the frozen count and are skipped on selection. List unresolved
identifier mappings separately. A shared advisory can describe multiple vulnerabilities.
Foreign claims remain on hold.

## 3. Run each case

1. Start `auditor1` and `factcheck` in fresh sessions on different models, using the primary
   model for `auditor1`. Give both the original published documents and the same attribution definition. Include
   the full issuer rationale for a retired ID. For a possible AI contribution, supply the
   maintainer's claim, the authoring change against its parent, and its landing. If a later
   change added a feature, include the evidence tying that feature to the advisory or repair.
   The blind checker writes one evidence-backed
   `facts.json`; it can finish before the primary.
2. Run `seal`. It freezes the blind answer, checks the primary's full draft and routes
   the case. Collect missing primary material before routing an unfinished investigation. A proposed
   causal positive, material disagreement or stable ten-percent negative sample goes
   to `EXPANDED`. Both models can agree on a researched evidence gap. The reviewer
   must check that they identified the same missing fact and exhausted available sources.
3. At `CHECKED`, prompt `reviewer`. On the direct path use the blind checker's model
   in a fresh session. It now sees the frozen answers and checks the whole report against
   the sources. It names every dimension it checked. An ACCEPT records its decision and
   the primary's full record. A RETURN moves to a full second report through `reopen`.
4. At `EXPANDED`, prompt `auditor2` for an independent full report, then `seal`.
   At `SEALED`, prompt the sole adjudicator, run `check` and obtain source review.
   The original blind reviewer can verify its returned question against the adjudication in a fresh session.
   A legacy run starts with its full auditor lanes and follows these same adjudication steps.

Read `status`, not the subagents' work:

| Phase | Next step |
| --- | --- |
| `HOLD` | Do what `next` says. Send the listed `problems` back to the same subagent and rerun the step. If a subagent died without delivering, prompt its role again and tell the new subagent its directory holds an unfinished attempt it may continue. |
| `CHECKED` | Review the sources (section 4), then land (section 5). |
| `RETURNED` | Run `reopen`, then give the review's `next_question` to the adjudicator as a labeled continuation, and `check` again. |
| `STOPPED` | A refusal or operating stop. Tell the user; do not resume, rephrase or switch models until they resolve it. |
| `FOREIGN_HOLD` | Another owner holds the case; arrange a real handoff. |

If any subagent reports a safety refusal, or the host refuses a turn, run
`stop --run <run> --case <NNN> --reason <what happened> --evidence <file>` and tell the user.

## 4. Review one case

The reviewer runs this section for one case; you can run it yourself the same way. Read the sealed primary and blind answer on a direct review, or the adjudicated record and full reports on an expanded review. Check the decisive claims
against primary evidence:

- the parent of the claimed introducing change, under matched configuration and authority;
- the real caller of the claimed repair and any material omitted route;
- the object that carries each AI marker, and the activity it discloses;
- that confirmed aliases share one case verdict and each withdrawal has an issuer rationale,
  replacement check and case-level conclusion supported by the other primary sources;
- that report, record, `impact` and `remaining_gap` agree.

Check a parent, landing, release, carrier, PR or package claim by rerunning the matching
`radar-audit/scripts/radar_git.py` query with receipts in your scratch, not by reconstructing
it by hand.

For attribution-first cases, check the advisory identity, the behavior, the authoring change and
AI's material contribution. Record available release and repair details. Ask for further history
when it could change one of those findings. Carry other history questions into follow-ups.

For earlier full dossiers, RETURN only for a defect that changes what lands: the verdict; the introducing, exposing or
repairing commit; the AI marker binding; the affected or fixed release boundary; or a researched
blocker that is really an execution failure. Everything else the review finds (a history detail,
a stale sentence, a missing cross-reference between the four files, a fuller route or permission
table) is a follow-up: ACCEPT and list it in `follow_ups`, one sentence each. Landing appends
the follow-ups to `remaining_gap` with the review's date, so the next re-research starts from
them. Never RETURN a case twice for a question the earlier return did not raise unless the new
finding is itself one of the defects above.

Write `reviewer/review.json` with `decision` `ACCEPT` or `RETURN`, a substantive `basis`,
`evidence` entries (absolute path and SHA-256 of sealed files, neutral inputs or its own receipts in
`reviewer/evidence`, which landing seals), `follow_ups` (a list, possibly empty), and for RETURN
the `next_question`. A direct ACCEPT also names every checked field group in `reviewed_dimensions`. An ACCEPT cites at least one retained advisory, sealed source receipt or
reviewer recheck. A BLOCKED outcome requires evidence of the research blocker.

## 5. Land

```sh
python3 scripts/radar_case.py land --run <run>
```

It stores one scan run and assessment per role, then finalizes accepted research at the
revision recorded by `prepare`, reads it back, verifies the export and releases the claim. A
non-AI verdict clears `site_scope`/`site_tier`. A researched blocker lands as status `BLOCKED`
with its EVIDENCE_GAP record. A changed row, duplicate TP alias, stale export or unreadable
earlier finalize holds the case.

## 6. Publish (separate authorization)

New or changed AI rows need editorial inputs before the site can be regenerated. In a scratch
worktree run `python3 scripts/publish_tp_ledger.py --from-export`; each error names what is
missing:

1. `missing reader summary`: add an entry to `scripts/publication-curation.json` (`case_id`,
   `class_id`, `mechanism`, `code_evidence.summary`) written as public prose from the
   accepted `causal_research`, without SHAs, paths or `PR #`.
2. `missing published_at`: add the advisory's first-party publication date, from the
   retained advisory record, to `scripts/first-party-advisory-dates.json`.
3. `no code comparison`, listing or fix SHA mismatches: rebuild code evidence with
   `python3 scripts/build_missing_code_evidence.py artifacts/ledger.jsonl`
   (`FORCE_IDS="<case ids>"` for a case whose research changed).

Repeat until it passes, then build, commit, and push `main` only with the user's
authorization (a push deploys). Verify each changed page live.

## Close

Report separately: cases researched, accepted, blocked, held; rows landed with revisions;
publication done or pending; remaining questions with their owner.

## References

| Read | When |
| --- | --- |
| [operations.md](references/operations.md) | How each host starts a subagent, running a lane on any Magpie model, the case directory, every `radar_case.py` command, claims |
| [ledger.md](references/ledger.md) | Before landing or editing canonical data: row fields, statuses, published-case rules |
| [release.md](references/release.md) | Manual landing, recovery after a failed write, and the build, deploy and verify steps |
| [assignments/](assignments/) | The templates `prompt` fills; change them there, not in the printed prompts |
| [models.json](models.json) | The preferred models for each role; the only ones `prompt` accepts |
| [../radar-adjudicate/references/protocol.md](../radar-adjudicate/references/protocol.md) | When reviewing a case or judging a returned question |
| [../radar-audit/references/protocol.md](../radar-audit/references/protocol.md) | When a review needs a question's exact requirement |
