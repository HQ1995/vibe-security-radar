# Ledger and published data

Neon `ledger_rows` is the ground truth. `artifacts/ledger.jsonl` is its export and the
copy that saves Neon traffic:
- `finalize`, `apply` and `intake` refresh it incrementally by `updated_at`;
- `check` and `publish_tp_ledger.py --prefer-export` ask Neon only for a digest and read
  the export when it matches;
- the site build, duplicate checks and incremental reconciliation read it;
- `bootstrap` restores an empty database from it.

Never hand-edit it. `ledger_store.py export-history` writes a full local backup of the
history tables to `.ai-slop/ledger-history` (untracked); take one before a large migration.
Reader-facing values without a ledger column (curated summaries, severity, release ranges,
advisory dates, code evidence) live in committed files under `scripts/`. `scripts/advisory-months.json`
dates each row of the original universe for the monthly research-coverage strip; rows admitted later
are dated by their own `source_intake` records. Operational order
and recovery follow the [release reference](release.md).

Field definitions: [Ledger SQL](../../../../scripts/ledger_schema.sql) and
[published types](../../../../web/src/lib/research-data.ts).

The public site is a concise projection, without internal workflow dashboards.
The ledger retains full assessments, evidence and history; published types do not
define the research evidence standard.

## Ledger rows

A row holds only the fields below; earlier fields remain in `ledger_versions`.

| Group | Fields |
| --- | --- |
| Identity | `class_id`, `status`, `advisory_ids`, `advisory_aliases`, `advisory_identity`, `advisories`, `advisory_ids_source`, `source_intake`, `repo`, `duplicate_of_class_id` |
| Conclusion | `causal_research` |
| Publication | `site_scope`, `site_tier`, `site_publication`, `code_evidence`, `candidate_set`, `minimum_fix_set`, `carrier_set`, `candidate_sources`, `candidate_fix_edges`, `ir_chain`, `gates`, `gates_source`, `fixed_release`, `vulnerable_release`, `unpatched`, `mechanism`, `description`, `cwes`, `references`, `severity`, `fix_authorship` |

- `class_id` is the immutable advisory-cluster key. `advisory_ids` only grow; a write that
  removes one is rejected.
- `ledger_store.py get <CVE-or-GHSA>` resolves a confirmed identifier to the same
  canonical row and status. An ambiguous identifier needs source reconciliation.
  Source lifecycle values belong in `causal_research.advisory_aliases`; issuer
  rationales and replacement links belong in `causal_research.withdrawal_review`.
- A maintainer can group several findings in one advisory. For example, both
  [CVE-2026-56264](https://www.cve.org/CVERecord?id=CVE-2026-56264) and
  [CVE-2026-56266](https://www.cve.org/CVERecord?id=CVE-2026-56266) cite the same
  [Crawl4AI advisory](https://github.com/unclecode/crawl4ai/security/advisories/GHSA-365w-hqf6-vxfg)
  for distinct issues. Look these up by CVE. The shared GHSA remains visible in
  `status` under `identity.shared_ledger_ids`.
- `status`: `UNANALYZED`, `PARTIALLY_ANALYZED`, or terminal `AI_ROOT_CAUSE`,
  `AI_CODE_FLAWED`, `NOT_AI`, `BLOCKED`, `FALSE_POSITIVE`.
  `EVIDENCE_GAP` is an audit verdict; it lands as `BLOCKED`.
- `causal_research` is the one accepted record, and every reader uses only it. Its
  `verdict` matches `status` (`EVIDENCE_GAP` on a `BLOCKED` row); null, empty or malformed
  values are errors, never a fallback. A record with `legacy_projection` was copied
  unchanged from an older field on 2026-10-15 without new research; it has no
  `protocol_version`, so case selection treats it as an older-standard conclusion.
- `duplicate_of_class_id` names the canonical row of the same vulnerability: a CVE assigned
  to a maintainer advisory, its unreviewed mirror, or a withdrawn duplicate advisory. The
  canonical row carries the union of advisory IDs and the strongest research. The publisher
  and case selection skip duplicate rows. A duplicate keeps a conflicting conclusion only as
  the opposing argument for re-research.
- `repo` is the advisory-side repository namespace: the repository the keyed advisory
  designates in its `linked_repos` / `vendor_products`, resolved against object content when
  the advisory leaves it implicit, never an advisory database. It is not necessarily where
  the row's own objects resolve - `alias-4caa00e9` (CVE-2026-1739) has advisory, product and
  repair objects in `free5gc/pcf` while its introducer resolves only in `free5gc/free5gc`.
- `finalize` lands research: `expected_revision`, supporting `assessment_ids` and a
  terminal `causal_research`. Every terminal finalization checks the same current protocol,
  identity, strict record and attribution gates, including negative and unresolved cases.
  The patch carries a `source_bundle` covering the six research dimensions and the source
  review. A supporting `REVIEW_ACCEPT` assessment at the base revision pins the fingerprint
  of its manifest (the accepted record digest and evidence claims). `apply` lands maintenance (identity repairs, migrations) with
  an actor and description. New terminal verdicts and changes to accepted research require
  `finalize`. Maintenance checks revisions, attaches assessments when given, and both
  paths run the envelope gate. Assessments and row versions are append-only.

## Reopen a case by identifier

Run `python3 scripts/ledger_store.py dossier <CVE, GHSA or class ID> --out <new directory>`.
The directory includes the accepted row and revision, a readable CASE.md, locations for
decisive passages, and hash-named original files. Run `sha256sum -c SHA256SUMS` inside it
to verify the bytes offline. Older cases can be viewed without `--out`; an absent archive
is reported explicitly. A maintenance-only revision may reuse an archive with exactly the
same accepted record fingerprint. Backfill with `archive-sources ID --revision N --bundle FILE`
from previously cited evidence, or use `--sealed-case CASE_DIRECTORY` to verify the original
sealed findings against their immutable ledger assessments before archiving. Backfill preserves the verdict. Source blobs are private
and deduplicated in Neon; the public JSONL and the history export do not include their bytes.
Use a database backup or export individual dossiers to preserve the source archive.

## Published cases

- Only `AI_ROOT_CAUSE` / `AI_CODE_FLAWED` rows without `duplicate_of_class_id` are TPs.
  The public `case_id` is the maintainer advisory; mirrors, CVEs and withdrawn duplicates
  are aliases, and a renamed page keeps a redirect in `web/public/_redirects`.
  `published_at` is the maintainer advisory's first-party date, never a mirror's or the
  introducer's.
- `candidate_set` identifies causal AI changes; `carrier_set` identifies merges
  carrying them; `minimum_fix_set` identifies the direct security fixes.
- Unpatched cases require `unpatched.confirmed=true`, `reason` and
  `potential_fix.approach`/`rationale`; reference commit/URL may be null.
  Keep `fix_sha`/`direct_fix_sha` null, `minimum_fix_set` empty, and omit fixed
  release/fix evidence. Candidate evidence is still required.
- `ir_chain` is mandatory for `AI_INCOMPLETE_REMEDIATION` and absent otherwise:
  original defect/author, `attempted_remediation`, `residual_bypass`, `final_closure`.
  Its candidate/fix SHA sets must match the case. Missing `original_sha` requires
  `unresolved_reason` and `original_author_kind=UNKNOWN`; final closure may be
  absent only for a substantiated unpatched case.
- Curated `code_evidence` belongs on the canonical row. Hunk roles `candidate`
  and `fix` identify source commits; `before_after` identifies a composed comparison.
  Unavailable code needs `unavailable_reason`. Case-level prose is not a hunk annotation.
  `annotation_mode="hunk_specific"` requires distinct annotations and matching
  `required_anchors` for the displayed roles.
- Reader copy is finished prose. A `description`, `mechanism` or evidence
  `summary` must end a sentence; a value that stops mid-word means a writer sliced
  the text at a character offset and the tail is lost. Length caps cut at a
  sentence boundary (`site_preflight.clip_sentence`), never at an offset, and
  `site_preflight.py` rejects a payload whose reader copy is a fragment or an
  audit shorthand dump.
- Preserve canonical field values, including explicit nulls/empty sets, over
  display overrides. `publication_status` is `confirmed`, `qualified` or
  `provisional`; incomplete evidence cannot be confirmed and `confirmed` requires
  empty `publication_issues`.
- Read counts from `snapshot`: the ledger counts exclude folded duplicates. The total is terminal outcomes + in progress + not started;
  case count = confirmed + qualified + provisional.

Checks: [audit records](../../../../scripts/audit_record_gates.py),
[ledger transactions](../../../../scripts/ledger_store.py),
[publication](../../../../scripts/site_preflight.py). Causal judgment follows the
[Audit protocol](../../radar-audit/references/protocol.md).
