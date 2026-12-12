-- Migration 0220: FG-C1-CUSTOMER-REMEDIATION-LOOP-001 (I-4, C1-GAP-0005) —
-- fa_remediation_events: the append-only, release-bound decision and evidence
-- ledger of the governed customer remediation loop.
--
-- This subsystem is NOT standalone. It is a tenant-scoped component of the
-- Field Assessment Engagement Substrate.
--
-- Reuse, not a second authority: the remediation identity and its current
-- state are the canonical Remediation Authority task (fa_rem_task, 0144) and
-- its state machine; verification records stay in fa_rem_verification. One
-- row here records one material decision: the server-derived actor, the
-- event, the task state before and after, the disclosed report version a
-- customer acted on, the submitted document with its server-computed SHA-256,
-- and a per-remediation hash chain (prev_event_sha256 -> event_sha256).
--
-- Boundary chain: a customer evidence submission is an assertion with a
-- recorded digest, not verified evidence; a verification request is not
-- verification; a VERIFIED decision is not closure; only REMEDIATION_CLOSED by
-- a closure authority different from the verifier closes the finding.
--
-- Identities:
--   UNIQUE (tenant_id, remediation_id, sequence)        ordering, concurrent append
--   UNIQUE (tenant_id, remediation_id, idempotency_key)  request idempotency
--   UNIQUE (tenant_id, engagement_id, finding_id) WHERE REMEDIATION_OPENED
--                                                        one remediation per finding
--
-- Protection (the 0216 pattern for new fa_* tables):
--   ENABLE + FORCE ROW LEVEL SECURITY (the runtime role owns no table)
--   fa_remediation_events_tenant_isolation    PERMISSIVE FOR ALL
--   fa_remediation_events_tenant_fail_closed  RESTRICTIVE FOR ALL; its
--     WITH CHECK also binds, in the database:
--       - the parent fa_rem_task of the same tenant and the same finding;
--       - the finding: fa_normalized_findings of this tenant and engagement;
--       - customer events: an active portal_user_memberships row of this
--         tenant and engagement held by exactly actor_id, and the disclosed
--         report (governance_reports id/tenant/engagement/version/manifest);
--       - recorded_at: ISO-8601 UTC within [db clock - 5 min, db clock + 1 min].
--   Table CHECKs pair event types with actor kinds and fix hash formats.
--   Append-only: UPDATE and DELETE are refused by append_only_guard() (0013)
--   and by ORM listeners.
--
-- Structural vs actor provenance (residual, as 0217): the database proves an
-- event is consistent with a real task, finding, membership and report. It
-- cannot prove which human pressed the button; a compromised runtime holding
-- the tenant binding could insert a structurally consistent event.
--
-- Additive and forward-only: one new table; nothing existing changes. A
-- rollback of the application below this change leaves the table unused.
-- (Percent signs are doubled per the repository's psycopg migration rule.)

SET LOCAL lock_timeout = '5s';

-- Existing-table compatibility (0216 pattern): an existing table (for example
-- built by ORM create_all) must match the ORM exactly; any drift aborts the
-- migration with nothing applied.
DO $$
DECLARE
    drift text;
BEGIN
    IF to_regclass('public.fa_remediation_events') IS NULL THEN
        RETURN;
    END IF;
    WITH expected (column_name, data_type, max_len, is_nullable) AS (
        VALUES
            ('id', 'character varying', 64, 'NO'),
            ('tenant_id', 'character varying', 255, 'NO'),
            ('engagement_id', 'character varying', 64, 'NO'),
            ('finding_id', 'character varying', 64, 'NO'),
            ('remediation_id', 'character varying', 64, 'NO'),
            ('sequence', 'integer', NULL, 'NO'),
            ('event_type', 'character varying', 48, 'NO'),
            ('actor_kind', 'character varying', 32, 'NO'),
            ('actor_id', 'character varying', 255, 'NO'),
            ('membership_id', 'character varying', 255, 'YES'),
            ('from_state', 'character varying', 32, 'YES'),
            ('to_state', 'character varying', 32, 'YES'),
            ('report_id', 'character varying', 255, 'YES'),
            ('report_version', 'integer', NULL, 'YES'),
            ('manifest_hash', 'character varying', 64, 'YES'),
            ('payload', 'json', NULL, 'NO'),
            ('internal_payload', 'json', NULL, 'YES'),
            ('content_sha256', 'character varying', 64, 'NO'),
            ('prev_event_sha256', 'character varying', 64, 'YES'),
            ('event_sha256', 'character varying', 64, 'NO'),
            ('idempotency_key', 'character varying', 128, 'NO'),
            ('correlation_id', 'character varying', 128, 'NO'),
            ('recorded_at', 'character varying', 64, 'NO'),
            ('schema_version', 'character varying', 16, 'NO')
    )
    SELECT string_agg(e.column_name, ', ' ORDER BY e.column_name) INTO drift
    FROM expected e
    LEFT JOIN information_schema.columns c
        ON c.table_schema = 'public'
       AND c.table_name = 'fa_remediation_events'
       AND c.column_name = e.column_name
    WHERE c.column_name IS NULL
       OR c.data_type <> e.data_type
       OR c.is_nullable <> e.is_nullable
       OR (e.max_len IS NOT NULL AND c.character_maximum_length IS DISTINCT FROM e.max_len);
    IF drift IS NOT NULL THEN
        RAISE EXCEPTION 'fa_remediation_events drifts from the ORM: %%', drift;
    END IF;
END $$;

CREATE TABLE IF NOT EXISTS fa_remediation_events (
    id VARCHAR(64) NOT NULL,
    tenant_id VARCHAR(255) NOT NULL,
    engagement_id VARCHAR(64) NOT NULL,
    finding_id VARCHAR(64) NOT NULL,
    remediation_id VARCHAR(64) NOT NULL,
    sequence INTEGER NOT NULL,
    event_type VARCHAR(48) NOT NULL,
    actor_kind VARCHAR(32) NOT NULL,
    actor_id VARCHAR(255) NOT NULL,
    membership_id VARCHAR(255),
    from_state VARCHAR(32),
    to_state VARCHAR(32),
    report_id VARCHAR(255),
    report_version INTEGER,
    manifest_hash VARCHAR(64),
    payload JSON NOT NULL,
    internal_payload JSON,
    content_sha256 VARCHAR(64) NOT NULL,
    prev_event_sha256 VARCHAR(64),
    event_sha256 VARCHAR(64) NOT NULL,
    idempotency_key VARCHAR(128) NOT NULL,
    correlation_id VARCHAR(128) NOT NULL,
    recorded_at VARCHAR(64) NOT NULL,
    schema_version VARCHAR(16) NOT NULL,
    PRIMARY KEY (id),
    CONSTRAINT uq_fa_remediation_events_sequence
        UNIQUE (tenant_id, remediation_id, sequence),
    CONSTRAINT uq_fa_remediation_events_idempotency
        UNIQUE (tenant_id, remediation_id, idempotency_key)
);

-- Constraints are added idempotently so a table built by create_all gains them.
-- The lookup is scoped to this table (conrelid), never to the name alone.
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'fk_fa_remediation_events_task'
          AND conrelid = 'fa_remediation_events'::regclass
    ) THEN
        ALTER TABLE fa_remediation_events
            ADD CONSTRAINT fk_fa_remediation_events_task
            FOREIGN KEY (remediation_id) REFERENCES fa_rem_task(id);
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'ck_fa_remediation_events_shape'
          AND conrelid = 'fa_remediation_events'::regclass
    ) THEN
        ALTER TABLE fa_remediation_events
            ADD CONSTRAINT ck_fa_remediation_events_shape CHECK (
                sequence >= 1
                AND (sequence = 1) = (event_type = 'REMEDIATION_OPENED')
                AND (
                    (actor_kind = 'customer_member'
                     AND event_type IN ('REMEDIATION_OPENED', 'OWNER_ASSIGNED',
                                        'PROGRESS_RECORDED', 'EVIDENCE_SUBMITTED',
                                        'VERIFICATION_REQUESTED')
                     AND membership_id IS NOT NULL
                     AND report_id IS NOT NULL
                     AND report_version IS NOT NULL
                     AND manifest_hash IS NOT NULL)
                    OR (actor_kind = 'verifier'
                        AND event_type IN ('VERIFICATION_STARTED', 'VERIFICATION_DECIDED')
                        AND membership_id IS NULL)
                    OR (actor_kind = 'closure_authority'
                        AND event_type = 'REMEDIATION_CLOSED'
                        AND membership_id IS NULL)
                )
                AND content_sha256 ~ '^[0-9a-f]{64}$'
                AND event_sha256 ~ '^[0-9a-f]{64}$'
                AND (prev_event_sha256 IS NULL) = (sequence = 1)
                AND (prev_event_sha256 IS NULL OR prev_event_sha256 ~ '^[0-9a-f]{64}$')
                AND idempotency_key ~ '^[A-Za-z0-9._:-]{8,128}$'
                AND correlation_id ~ '^[A-Za-z0-9._-]{1,128}$'
            );
    END IF;
END $$;

CREATE UNIQUE INDEX IF NOT EXISTS uq_fa_remediation_events_opened
    ON fa_remediation_events (tenant_id, engagement_id, finding_id)
    WHERE event_type = 'REMEDIATION_OPENED';

CREATE INDEX IF NOT EXISTS ix_fa_remediation_events_engagement
    ON fa_remediation_events (tenant_id, engagement_id, event_type, recorded_at);

ALTER TABLE fa_remediation_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE fa_remediation_events FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS fa_remediation_events_tenant_isolation ON fa_remediation_events;
CREATE POLICY fa_remediation_events_tenant_isolation ON fa_remediation_events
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

DROP POLICY IF EXISTS fa_remediation_events_tenant_fail_closed ON fa_remediation_events;
CREATE POLICY fa_remediation_events_tenant_fail_closed ON fa_remediation_events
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
            SELECT 1 FROM fa_rem_task t
            WHERE t.id = fa_remediation_events.remediation_id
              AND t.tenant_id = fa_remediation_events.tenant_id
              AND t.finding_id = fa_remediation_events.finding_id
        )
        AND EXISTS (
            SELECT 1 FROM fa_normalized_findings f
            WHERE f.id = fa_remediation_events.finding_id
              AND f.tenant_id = fa_remediation_events.tenant_id
              AND f.engagement_id = fa_remediation_events.engagement_id
        )
        AND (
            fa_remediation_events.actor_kind <> 'customer_member'
            OR (
                EXISTS (
                    SELECT 1 FROM portal_user_memberships pum
                    WHERE pum.id::text = fa_remediation_events.membership_id
                      AND pum.portal_user_id::text = fa_remediation_events.actor_id
                      AND pum.tenant_id = fa_remediation_events.tenant_id
                      AND pum.engagement_id = fa_remediation_events.engagement_id
                      AND pum.active = true
                )
                AND EXISTS (
                    SELECT 1 FROM governance_reports g
                    WHERE g.id = fa_remediation_events.report_id
                      AND g.tenant_id = fa_remediation_events.tenant_id
                      AND g.engagement_id = fa_remediation_events.engagement_id
                      AND g.version = fa_remediation_events.report_version
                      AND g.manifest_hash = fa_remediation_events.manifest_hash
                )
            )
        )
        -- The cast is guarded by CASE (SQL does not order AND operands).
        AND CASE
              WHEN fa_remediation_events.recorded_at
                   ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,6})?(Z|\+00:00)$'
              THEN fa_remediation_events.recorded_at::timestamptz
                       >= clock_timestamp() - interval '5 minutes'
                   AND fa_remediation_events.recorded_at::timestamptz
                       <= clock_timestamp() + interval '1 minute'
              ELSE false
            END
    );

DROP TRIGGER IF EXISTS fa_remediation_events_no_update ON fa_remediation_events;
CREATE TRIGGER fa_remediation_events_no_update
    BEFORE UPDATE ON fa_remediation_events
    FOR EACH ROW EXECUTE FUNCTION append_only_guard();
DROP TRIGGER IF EXISTS fa_remediation_events_no_delete ON fa_remediation_events;
CREATE TRIGGER fa_remediation_events_no_delete
    BEFORE DELETE ON fa_remediation_events
    FOR EACH ROW EXECUTE FUNCTION append_only_guard();

-- Schema compatibility (0214 contract): 0220 only adds a table no earlier
-- application reads, so every artifact compatible with 0219 (head 0214 or
-- later) remains compatible with it.
INSERT INTO public.schema_compatibility (version, min_artifact_head)
VALUES ('0220', '0214') ON CONFLICT (version) DO NOTHING;
