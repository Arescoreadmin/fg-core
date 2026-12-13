-- Migration 0221: FG-C1-CUSTOMER-REMEDIATION-CLOSEOUT-001 (I-4.1, C1-GAP-0005) —
-- customer remediation evidence attachments in the canonical artifact
-- authority (fa_artifacts, 0078), and FORCE ROW LEVEL SECURITY on fa_artifacts.
--
-- This subsystem is NOT standalone. It is a tenant-scoped component of the
-- Field Assessment Engagement Substrate.
--
-- Authorized by FDR-C1-POST-I4-RECON (D-6, D-7): exactly one additive
-- migration that extends the fa_artifacts artifact-type classification for
-- remediation evidence and applies FORCE ROW LEVEL SECURITY to fa_artifacts
-- only. Historical migrations are unchanged; this is not a database-wide RLS
-- campaign.
--
-- 1. Classification. The 0078 inline CHECK (artifact_type IN ('audio',
--    'document', 'export')) is replaced by the named, table-scoped
--    ck_fa_artifacts_artifact_type, which adds 'remediation_evidence': a file a
--    customer attached to remediation evidence, bound into fa_remediation_events
--    (0220) by its server-computed SHA-256. It is never assessment evidence and
--    never an evidence-provenance row. Only CHECK constraints of THIS table
--    that reference artifact_type are replaced (lookup by conrelid, never by
--    name alone); a table built by ORM create_all (no CHECK) gains the named
--    constraint. Every existing row already satisfies the new constraint.
--
-- 2. FORCE ROW LEVEL SECURITY. fa_artifacts kept ENABLE only, so its owner
--    bypassed fa_artifacts_tenant_isolation. FORCE applies the existing
--    policy to the owner too. The runtime role owns no table (restricted
--    runtime, 001A), so its behaviour is unchanged; artifact reads and writes
--    always run with app.tenant_id bound (auth_ctx_db_session). The policy
--    must already exist: forcing RLS on a table without its policy would
--    deny every row, so its absence aborts the migration with nothing applied.
--
-- Idempotent and forward-only. Rollback of the application below this change
-- leaves the extra classification value unused.

SET LOCAL lock_timeout = '5s';

DO $$
DECLARE
    c record;
BEGIN
    IF to_regclass('fa_artifacts') IS NULL THEN
        RAISE EXCEPTION 'fa_artifacts is missing: migration 0078 must precede 0221';
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_policy
        WHERE polrelid = 'fa_artifacts'::regclass
          AND polname = 'fa_artifacts_tenant_isolation'
    ) THEN
        RAISE EXCEPTION 'fa_artifacts_tenant_isolation is missing: refusing FORCE RLS';
    END IF;

    FOR c IN
        SELECT conname
        FROM pg_constraint
        WHERE conrelid = 'fa_artifacts'::regclass
          AND contype = 'c'
          AND conname <> 'ck_fa_artifacts_artifact_type'
          AND pg_get_constraintdef(oid) ~ 'artifact_type'
    LOOP
        EXECUTE format('ALTER TABLE fa_artifacts DROP CONSTRAINT %%I', c.conname);
    END LOOP;

    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'ck_fa_artifacts_artifact_type'
          AND conrelid = 'fa_artifacts'::regclass
    ) THEN
        ALTER TABLE fa_artifacts
            ADD CONSTRAINT ck_fa_artifacts_artifact_type CHECK (
                artifact_type IN ('audio', 'document', 'export', 'remediation_evidence')
            );
    END IF;
END $$;

ALTER TABLE fa_artifacts ENABLE ROW LEVEL SECURITY;
ALTER TABLE fa_artifacts FORCE ROW LEVEL SECURITY;

-- Schema compatibility (0214 contract): an artifact at head 0214 or later
-- never writes 'remediation_evidence' and its runtime role owns no table, so
-- it stays compatible with this schema.
INSERT INTO public.schema_compatibility (version, min_artifact_head)
VALUES ('0221', '0214') ON CONFLICT (version) DO NOTHING;
