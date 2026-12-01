# Submission

Both writing modes deliver the same role files and run the same checks. For an operating
stop or a missing input, write the handoff directly to `SUMMARY.md` and stop.

## Single-draft delivery

When the assignment selects this mode, keep one `submission.json` in your own scratch
directory. Start it within 15 minutes. Its top-level fields are:

- `record`: the complete record object, including `class_id` and `protocol_version`.
- `research`: use the six dimension names directly as keys. The renderer adds the sidecar envelope. Put each finding,
  scope, uncertainty, route and receipt here once.
- `decision`: the decision object from the decisions reference, for the adjudicator only.
- `execution_notes`: optional text retaining execution problems or handoff qualifications.

Use `python3 -B scripts/radar_case.py render <your output directory>` to render the four
delivery files and the adjudicator's decision. The command also retains the submitted source.
The handoff gives the verdict, evidence boundaries, open questions and execution notes;
the report carries the four answers. Edit the scratch draft and render again for corrections. Review the generated report and
run the checks below. Put extended reasoning and counterevidence in the research findings.
Existing handwritten deliverables are preserved.

## Standard report-first delivery

What each auditor and the adjudicator deliver, in the directory their assignment owns:

1. Save receipts in `evidence/` as you go: command or URL, repository and full object SHA or
   version, capture time, exit or HTTP status and the raw output. Keep failed probes.
   `radar_git.py --out <your directory>/evidence` writes such a receipt for each query,
   including a failed one.
2. Write `REPORT.md` first, then derive `record.json` and the research-work sidecar
   `research.json` with file writes or a script; never interpolate source text or whole JSON
   documents into shell strings. After a write failure, inspect the files before continuing.
3. Receipts inside `research.json` (and the adjudicator's `decision.json`) are
   `{"path", "sha256"}`, with paths relative to your directory.
4. For either writing mode, run these checks and keep their output in `checks/`:
   - `python3 -B scripts/radar_case.py lint <your directory>`: required files, class ID,
     protocol version, the research-work sidecar and its receipts;
   - `python3 -B scripts/audit_record_gates.py --strict <your directory>/record.json`, and
     with the product clone `--repo <clone>`. They check structure and local objects, not
     truth; never invent a value for a check you could not run, explain it instead;
   - the adjudicator also runs `python3 -B scripts/radar_case.py check --run <run> --case <NNN>
     --dry-run`, the reduction gate over every lane; a researched BLOCKED decision reports
     outcome BLOCKED.
5. Write `SUMMARY.md` (at most ten lines: the answer to each question, open questions,
   execution failures) and reply with it.

The leader then seals your directory: the files become read-only and their hashes are
recorded. A later correction is a labeled continuation; the sealed original is kept.

The [research-work sidecar](research-work.md) keeps supported conclusions apart from
unfinished work. A crash, timeout, rate limit or empty response is an execution failure,
never an EVIDENCE_GAP. Delivering grants no claim, ledger or publication authority.
