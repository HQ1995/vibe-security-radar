CREATE TABLE IF NOT EXISTS ledger_source_blobs (
    sha256 text PRIMARY KEY CHECK (sha256 ~ '^[a-f0-9]{64}$'),
    body bytea NOT NULL
);
CREATE TABLE IF NOT EXISTS ledger_source_manifests (
    class_id text NOT NULL,
    revision integer NOT NULL,
    record_sha256 text NOT NULL,
    manifest text NOT NULL,
    PRIMARY KEY (class_id, revision),
    FOREIGN KEY (class_id, revision) REFERENCES ledger_versions(class_id, revision)
);

DO $$
DECLARE
    reader record;
BEGIN
    FOR reader IN SELECT grantee FROM information_schema.role_table_grants
                  WHERE table_schema = current_schema() AND table_name = 'case_assessments'
                    AND privilege_type = 'SELECT' AND grantee <> current_user AND grantee <> 'PUBLIC'
    LOOP
        EXECUTE format('GRANT SELECT ON ledger_source_blobs, ledger_source_manifests TO %I', reader.grantee);
    END LOOP;
    IF NOT EXISTS (SELECT 1 FROM pg_trigger WHERE tgrelid = 'ledger_source_blobs'::regclass
                   AND tgname = 'ledger_source_blobs_append_only') THEN
        CREATE TRIGGER ledger_source_blobs_append_only BEFORE UPDATE OR DELETE ON ledger_source_blobs
          FOR EACH ROW EXECUTE FUNCTION reject_immutable_history_mutation();
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_trigger WHERE tgrelid = 'ledger_source_manifests'::regclass
                   AND tgname = 'ledger_source_manifests_append_only') THEN
        CREATE TRIGGER ledger_source_manifests_append_only BEFORE UPDATE OR DELETE ON ledger_source_manifests
          FOR EACH ROW EXECUTE FUNCTION reject_immutable_history_mutation();
    END IF;
END
$$;
