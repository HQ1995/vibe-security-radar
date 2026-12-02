# Operations

Run commands from the repository root using the project environment.

```sh
uv venv .venv && uv pip install --python .venv/bin/python -r scripts/requirements.txt
.venv/bin/python scripts/<tool>.py ...
```

## Operating arrangement

The workflow runs inside a local Codex or Claude Code session. The session that loads
radar-lead is the leader; every other role is a fresh Codex session it starts on a
preferred model.

| Role | Skill | Owns |
| --- | --- | --- |
| Leader | radar-lead, radar-incremental | Selection, claims, sealing, acceptance, canonical writes, publication |
| Primary / expanded auditor | radar-audit | `research/<run>/<NNN>/auditor1` ... `auditorN` |
| Blind fact checker | radar-lead factcheck assignment | `factcheck/facts.json` |
| Adjudicator | radar-adjudicate | `research/<run>/<NNN>/adjudicator` |
| Reviewer | radar-lead, "Review one case" | `research/<run>/<NNN>/reviewer/review.json` |

Use the primary entry in [models.json](../models.json) for `auditor1` in a focused
run. Use an auditor model for `factcheck`. After the blind answer is frozen, the
same model reviews direct cases in a fresh session. Expanded cases use the auditor,
adjudicator and reviewer rosters.

A Codex or Claude Code leader starts each worker through the same local Linux launcher.
Use an assigned model available on Magpie. The native Claude Agent tool cannot apply
the worker mounts. An unavailable provider or sandbox leaves the lane unstarted.

```sh
P=research/<run>/<NNN>/scratch/<role>
A=$(python3 scripts/radar_case.py prompt --run <run> --case <NNN> --role <role> --model <model> --host codex-magpie)
printf '%s' "$A" | python3 .agents/skills/radar-lead/scripts/role_session.py --model <model> \
  --scratch $P --out research/<run>/<NNN>/<role>   # reviewer: add --require review.json
```

Assignments and model selection are locked per case. Run the primary and blind check
concurrently. Follow the phase reported by `seal`. On expanded or legacy cases, seal
all full auditor reports before starting the adjudicator. The role launcher records
events and status, stops loops and times out stalled sessions. A safety refusal or
operating stop ends the run.

For a tool-free review, generate the assignment with `prompt --host magpie-documents`.
When the ledger names a GitHub repository, `prepare` captures both the global GHSA
and the public repository advisory. Compare their disposition and release fields.
Preparing a case also retains repository advisories linked from its CNA. The source index
marks these with `referenced_by`. For a prepared case, `next` also lists GHSA links in the
verified issuer record whose identifiers are missing from the case. A link may describe a
replacement or another finding in the same bulletin. Compare the issuer's link, reported change, release and
reporter with the maintainer's record before adding a confirmed alias to the ledger.
After a confirmed alias or the product repository changes in the ledger, `next` or another
`prepare` refreshes an unassigned case. It keeps the claim and prior packet for comparison.
When a retained GHSA names a different GitHub source repository, `next` shows both values.
Confirm the product against its maintainer or package registry before correcting the ledger.
`next` also lists issuer and GitHub records edited after the case cutoff. Check the
dated archive when an edited record supplies a decisive lifecycle or version claim.
Send the assignment, field definitions and primary evidence in a fresh request.
Include the GHSA claim, identifiers, references and review type, and the CNA reason
and `replacedBy` field. Follow replacement records and cited upstream statements
before closing a withdrawn case. Keep original bytes and their digests with the packet.
Independent roles receive only neutral evidence. After sealing, the adjudicator and
reviewer also receive the upstream reports identified by their assignment. Retain the
request and raw response in the role's scratch directory, then import the response.

```sh
python3 scripts/radar_case.py receive --run <run> --case <NNN> --role <role> \
  --reply <response.json> --assignment-sha256 <digest-of-the-sent-assignment>
```

The importer recognizes explicit stops, verifies the responding model and validates
the returned files. It can move an unambiguous nested research sidecar into the
submission envelope. If the model omitted the ID list but explicitly identified
every assigned alias and its keyed disposition, the importer restores their assignment
order. The original model reply is retained. Inspect an invalid reply before retrying.
If a citation swaps the neutral inputs and the role's own evidence directory, the importer
can resolve the missing file by its exact filename and SHA-256. An existing changed file
still fails validation.
Index extra primary documents in `inputs/SOURCES.json` before the blind reading. Later
sources go in the reviewing role's evidence directory. A frozen neutral citation can also
be archived from an identically named and hashed copy sealed as that role's evidence.

The launcher uses bubblewrap on first launch and checkpoint resume. The role starts
in its scratch directory. Its scratch and delivery directories are the only writable
project mounts. Temporary files and the Codex home are private to the session. The
launcher projects the Magpie provider configuration into that temporary home. The
operator's home, ledger export, site data and other auditors' delivery and scratch
directories are unavailable to an auditor. Give each auditor only neutral evidence.
The host network remains available to the gateway process. The leader owns shared
case state, sealing, claims and canonical writes.

## Case directory

```text
research/<run>/run.json, STOP               leader
research/<run>/<NNN>/case.json              leader: identity, base revision, claim, contract commit, roles and models
                     state.json             leader: phase and next step
                     manifest.txt, inputs/  neutral packet: question and advisory records with receipts
                     assignments/<role>.md  the exact prompt each subagent received
                     auditor1/, auditor2/   one auditor each; read-only after seal
                     adjudicator/           read-only after a passing check
                     reviewer/review.json
                     scratch/<role>/        scratch clones and experiments; never sealed
                     SEAL.json, decisions.json, gate.json, land/
```

## Case commands

```sh
python3 scripts/radar_case.py prepare --run <run> --manifest <class ids> --leader <name> --cutoff <UTC> [--auditors N]
python3 scripts/radar_case.py prompt --run <run> --case <NNN> --role <role> --model <model> [--host <h>]
python3 scripts/radar_case.py lint <role directory>
python3 scripts/radar_case.py seal --run <run> --case <NNN>
python3 scripts/radar_case.py compare --run <run> --case <NNN>
python3 scripts/radar_case.py check --run <run> --case <NNN> [--dry-run]
python3 scripts/radar_case.py reopen --run <run> --case <NNN>
python3 scripts/radar_case.py land --run <run> [--case <NNN>]
python3 scripts/radar_case.py status --run <run>
python3 scripts/radar_case.py stop --run <run> --case <NNN> --reason <text> [--evidence <file>]
```

- **prepare** reads each row (`ledger_store.py get`), holds a case another owner occupies,
  claims the rest, retains its advisory records from GitHub and NVD with receipts, and
  records the repository commit that carries the contract. New runs default to primary plus blind check. Explicit `--auditors N` requests the legacy full-report design.
- **prompt** prints and saves the assignment for one role (`auditor1` ... `auditorN`,
  `factcheck`, `adjudicator`, `reviewer`) on a model allowed for that role, and records the model and host. The adjudicator's prompt needs
  every lane sealed; the reviewer's needs a passing check.
- **lint** checks a role directory: required files, class ID, protocol version, the
  research-work sidecar and its receipts. Workers run it themselves.
- **compare** shows, for each research dimension and field, what every delivered lane (and
  the adjudicator, once it delivers) concluded, with its model. It reads records only.
- **seal** routes a focused primary and blind answer to source review or expanded research. For full reports it records their record-gate results and the hash
  of every file, and makes the files read-only. The frozen blind answer and routed primary remain immutable during expanded review.
- **check** verifies the sealed lanes, builds `decisions.json` from the adjudicator's
  `decision.json` and runs the reduction gate on every lane. A pass (ACCEPTED, or a
  researched BLOCKED) seals the adjudicator; otherwise its problems go back to the
  adjudicator. `--dry-run` writes nothing.
- **reopen** keeps a checked adjudication and its review as `adjudicator-vN/` and
  `reviewer-vN/` and gives the adjudicator a writable copy for a labeled continuation.
- **land** validates the review, stores one scan run and assessment per role, then
  finalizes the research at the prepared revision with readback and an export check (a
  researched blocker lands as `BLOCKED`), and releases the claim. It never
  repeats a finalize whose result it cannot read back.
- A reviewed `BLOCKED` outcome counts toward pass coverage when all six research
  dimensions are complete and the record identifies the unresolved fact and the sources
  checked. An open source route keeps the expanded review in progress.
- **stop** records an upstream refusal or operating stop; `prepare` and `prompt` refuse new
  work in the run until it is resolved with the user.

## Claim commands

The shared log is `artifacts/claims/claims.jsonl` (local, never published); always run this
checkout's `scripts/claims.py`.

```sh
python3 scripts/claims.py claim --class-id <id> --owner <leader> --scope <batch>
python3 scripts/claims.py list [--class-id <id>] [--all]
python3 scripts/claims.py release --class-id <id> --owner <leader> --claim-id <receipt id>
```

Claims mean occupied or free, never research progress. Keep the receipt ID; neither another
owner nor an old receipt can release a newer acquisition. Leases expire after 24 hours but an
expired foreign claim still blocks ledger writes: find the owner, confirm the work stopped, write a
stopped-work handoff and release it with its own claim ID.

## Incremental intake

`fetch.py`, `build_delta.py`, `intake_rows.py` and `watermark.py` live with the
[radar-incremental](../../radar-incremental/SKILL.md) skill, which gives their order.
`artifacts/source-watermark.json` records the verified source cutoff and the full delta chain;
its data files are kept in `.ai-slop/sources/`. Frozen batches from before 2026-10-14 that
imported `cve_analyzer` replay with `PYTHONPATH=<worktree at f857e3f>/cve-analyzer/src`.

## Publication

`publish_tp_ledger.py` builds `web/src/generated/research-data.json` from Neon (or a
digest-matching export) plus the committed editorial inputs in `scripts/*.json`;
`site_preflight.py` (which also checks `scripts/publication_adjudications.json`) and
`check_advisory_links.py` gate the build. The radar-lead skill's Publish section lists the inputs a
new or changed AI case needs; [release](release.md) covers build, deploy and live verification.

Offline tests: `python3 -m pytest scripts/tests .agents/skills/radar-audit/scripts
.agents/skills/radar-lead/scripts .agents/skills/radar-incremental/scripts`. They use
fixture deliveries, real gates and fake ledgers; they never contact Neon.
