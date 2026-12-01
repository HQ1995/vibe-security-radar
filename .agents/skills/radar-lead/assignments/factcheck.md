Independently check case {case_id} from the neutral primary documents in {inputs}.
The first ID in {advisory_ids} is the keyed advisory. Give confirmed aliases one verdict. Check the lifecycle of each source.
Read the verdict and attribution definitions in {skills}/radar-audit/references/record.md.
Identify the change carrying the defect, the AI activity on it, the separate repair and
the most important missing fact. A disclosure on the repair alone cannot establish AI causation.
Use published documents. Keep all technical observations at the level needed to support attribution.
In basis, identify the strongest contrary evidence or the missing original source that could change the answer.
Write {out}/facts.json with these explicit fields. Use null for unknown commit IDs or
an inapplicable exclusion ground. Use a null missing_fact only when the decisive question is settled.

class_id, verdict, advisory_disposition, advisory_aliases (objects with id and state),
introducer_sha, fix_sha, ai_marker_state, fix_ai_marker_state, false_positive_ground,
missing_fact, basis (explain the source and what it establishes), evidence (nonempty
list of path and sha256 objects for the retained neutral inputs or your own evidence).
For EVIDENCE_GAP add `missing_dimensions` naming the affected dimensions from advisory,
mechanism, bic, ai, fix and versions. The reviewer compares the actual missing facts.
When established, put the version-boundary fields from the record, identity_class,
disclosure_convention and minimum_fix_set in a details object using their record keys.
For a retired ID, compare the issuer, replacement and other sources. Explain their effect
on the shared claim in basis. Put withdrawal_review in details, keyed by uppercase ID,
with assessment from the record vocabulary and sorted uppercase replaced_by IDs.
Use the record vocabulary. Never consult another role's work or previous verdicts.
A safety refusal or operating stop ends the assignment. Report it to the leader.
