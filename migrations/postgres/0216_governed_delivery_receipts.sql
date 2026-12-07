-- Migration 0216: FG-C1-PORTAL-GOVERNED-DELIVERY-001 (C1-GAP-0003) —
-- fa_governed_delivery_receipts: append-only customer acknowledgment of a
-- governed portal delivery.
--
-- This subsystem is NOT standalone. It is a tenant-scoped component of the
-- Field Assessment Engagement Substrate.
--
-- One row records that an authenticated portal user, acting through an active
-- named portal membership, explicitly acknowledged receipt of the exact
-- artifact made available by one SUCCEEDED governed delivery attempt
-- (fa_governed_delivery_attempts, 0192). Boundary chain (0192), extended:
--   authorization is not transport; transport attempt is not delivery;
--   delivery (availability) is not download; download is not receipt;
--   receipt is not acceptance of findings, risk acceptance, remediation
--   approval, certification or legal acceptance.
-- Receipts are not cryptographically signed.
--
-- Idempotency identity: UNIQUE (tenant_id, delivery_attempt_id,
-- recipient_membership_id). The attempt is immutable, so a repeated or
-- concurrent acknowledgment by the same membership converges on one row.
--
-- Protection (the 0211/0212/0213 final state for new fa_* tables):
--   ENABLE + FORCE ROW LEVEL SECURITY (the runtime role owns no table)
--   fa_governed_delivery_receipts_tenant_isolation   PERMISSIVE FOR ALL
--   fa_governed_delivery_receipts_tenant_fail_closed RESTRICTIVE FOR ALL; its
--     WITH CHECK also requires the parent attempt to be a SUCCEEDED
--     portal_membership attempt of the same tenant, engagement and recipient.
-- A row is visible or writable only when app.tenant_id is a non-blank value
-- equal to the row's tenant_id. Append-only: UPDATE and DELETE are refused by
-- the shared append_only_guard() (0013) and by ORM listeners.
--
-- Additive and forward-only: one new table; nothing existing changes. A
-- rollback of the application below this change leaves the table unused.
-- (Percent signs are doubled per the repository's psycopg migration rule.)

SET LOCAL lock_timeout = '5s';

-- Existing-table compatibility (0213 pattern): CREATE TABLE IF NOT EXISTS does
-- not verify a table that already exists (for example built by ORM
-- create_all), so an existing table must match the ORM exactly; any drift
-- aborts the migration with nothing applied.
DO $$
DECLARE
    drift text;
BEGIN
    IF to_regclass('public.fa_governed_delivery_receipts') IS NULL THEN
        RETURN;
    END IF;
    WITH expected (column_name, data_type, max_len, is_nullable) AS (
        VALUES
            ('id', 'character varying', 64, 'NO'),
            ('tenant_id', 'character varying', 255, 'NO'),
            ('engagement_id', 'character varying', 64, 'NO'),
            ('delivery_request_id', 'character varying', 64, 'NO'),
            ('authorization_id', 'character varying', 64, 'NO'),
            ('delivery_attempt_id', 'character varying', 64, 'NO'),
            ('report_id', 'character varying', 255, 'NO'),
            ('report_version_id', 'character varying', 64, 'NO'),
            ('report_version', 'integer', NULL, 'NO'),
            ('manifest_hash', 'character varying', 64, 'NO'),
            ('artifact_sha256', 'character varying', 64, 'NO'),
            ('recipient_membership_id', 'character varying', 255, 'NO'),
            ('portal_user_id', 'character varying', 255, 'NO'),
            ('acknowledged_at', 'character varying', 64, 'NO'),
            ('correlation_id', 'character varying', 128, 'NO'),
            ('schema_version', 'character varying', 16, 'NO')
    )
    SELECT string_agg(e.column_name, ', ' ORDER BY e.column_name) INTO drift
    FROM expected e
    LEFT JOIN information_schema.columns c
        ON c.table_schema = 'public'
       AND c.table_name = 'fa_governed_delivery_receipts'
       AND c.column_name = e.column_name
    WHERE c.column_name IS NULL
       OR c.data_type <> e.data_type
       OR c.is_nullable <> e.is_nullable
       OR (e.max_len IS NOT NULL AND c.character_maximum_length IS DISTINCT FROM e.max_len);
    IF drift IS NOT NULL THEN
        RAISE EXCEPTION 'fa_governed_delivery_receipts drifts from the ORM: %%', drift;
    END IF;
END $$;

CREATE TABLE IF NOT EXISTS fa_governed_delivery_receipts (
    id VARCHAR(64) NOT NULL,
    tenant_id VARCHAR(255) NOT NULL,
    engagement_id VARCHAR(64) NOT NULL,
    delivery_request_id VARCHAR(64) NOT NULL,
    authorization_id VARCHAR(64) NOT NULL,
    delivery_attempt_id VARCHAR(64) NOT NULL
        REFERENCES fa_governed_delivery_attempts(id),
    report_id VARCHAR(255) NOT NULL,
    report_version_id VARCHAR(64) NOT NULL,
    report_version INTEGER NOT NULL,
    manifest_hash VARCHAR(64) NOT NULL,
    artifact_sha256 VARCHAR(64) NOT NULL,
    recipient_membership_id VARCHAR(255) NOT NULL,
    portal_user_id VARCHAR(255) NOT NULL,
    acknowledged_at VARCHAR(64) NOT NULL,
    correlation_id VARCHAR(128) NOT NULL,
    schema_version VARCHAR(16) NOT NULL,
    PRIMARY KEY (id),
    CONSTRAINT uq_fa_governed_delivery_receipts_attempt_member
        UNIQUE (tenant_id, delivery_attempt_id, recipient_membership_id)
);

CREATE INDEX IF NOT EXISTS ix_fa_governed_delivery_receipts_tenant_member
    ON fa_governed_delivery_receipts (tenant_id, engagement_id, recipient_membership_id);

ALTER TABLE fa_governed_delivery_receipts ENABLE ROW LEVEL SECURITY;
ALTER TABLE fa_governed_delivery_receipts FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS fa_governed_delivery_receipts_tenant_isolation ON fa_governed_delivery_receipts;
CREATE POLICY fa_governed_delivery_receipts_tenant_isolation ON fa_governed_delivery_receipts
    AS PERMISSIVE FOR ALL TO PUBLIC
    USING (
        tenant_id IS NOT NULL
        AND NULLIF(btrim(current_setting('app.tenant_id', true)), '') IS NOT NULL
        AND tenant_id = current_setting('app.tenant_id', true)
    )
    WITH CHECK (
        tenant_id IS NOT NULL
        AND NULLIF(btrim(current_setting('app.tenant_id', true)), '') IS NOT NULL
        AND tenant_id = current_setting('app.tenant_id', true)
    );
DROP POLICY IF EXISTS fa_governed_delivery_receipts_tenant_fail_closed ON fa_governed_delivery_receipts;
CREATE POLICY fa_governed_delivery_receipts_tenant_fail_closed ON fa_governed_delivery_receipts
    AS RESTRICTIVE FOR ALL TO PUBLIC
    USING (
        tenant_id IS NOT NULL
        AND NULLIF(btrim(current_setting('app.tenant_id', true)), '') IS NOT NULL
        AND tenant_id = current_setting('app.tenant_id', true)
    )
    WITH CHECK (
        tenant_id IS NOT NULL
        AND NULLIF(btrim(current_setting('app.tenant_id', true)), '') IS NOT NULL
        AND tenant_id = current_setting('app.tenant_id', true)
        AND EXISTS (
            SELECT 1 FROM fa_governed_delivery_attempts p
            WHERE p.id = fa_governed_delivery_receipts.delivery_attempt_id
              AND p.tenant_id = fa_governed_delivery_receipts.tenant_id
              AND p.engagement_id = fa_governed_delivery_receipts.engagement_id
              AND p.authorization_id = fa_governed_delivery_receipts.authorization_id
              AND p.outcome = 'SUCCEEDED'
              AND p.recipient_type = 'portal_membership'
              AND p.recipient_id = fa_governed_delivery_receipts.recipient_membership_id
              AND p.artifact_sha256 = fa_governed_delivery_receipts.artifact_sha256
        )
    );

DROP TRIGGER IF EXISTS fa_governed_delivery_receipts_no_update ON fa_governed_delivery_receipts;
CREATE TRIGGER fa_governed_delivery_receipts_no_update
    BEFORE UPDATE ON fa_governed_delivery_receipts
    FOR EACH ROW EXECUTE FUNCTION append_only_guard();
DROP TRIGGER IF EXISTS fa_governed_delivery_receipts_no_delete ON fa_governed_delivery_receipts;
CREATE TRIGGER fa_governed_delivery_receipts_no_delete
    BEFORE DELETE ON fa_governed_delivery_receipts
    FOR EACH ROW EXECUTE FUNCTION append_only_guard();

-- Schema compatibility (0214 contract): 0216 only adds a table no earlier
-- application reads, so every artifact compatible with 0215 (head 0214 or
-- later) remains compatible with it.
INSERT INTO public.schema_compatibility (version, min_artifact_head)
VALUES ('0216', '0214') ON CONFLICT (version) DO NOTHING;
