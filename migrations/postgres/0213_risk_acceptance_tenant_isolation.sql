-- Migration 0213: FG-RISK-ACCEPTANCE-RLS-001 — risk-acceptance and
-- risk-governance tenant RLS, and migration ownership of the tables it
-- protects.
--
-- Seven tenant-bearing risk-governance tables had no RLS (classified gaps in
-- the #939 census; FG-RISK-ACCEPTANCE-PG-BIND-001 residual): isolation rested
-- on application tenant predicates only. #950 bound every consumer to the
-- authenticated tenant per transaction (api.db.tenant_session), which this
-- migration requires.
--
-- None of the seven was created by a migration: only ORM create_all built
-- them, so the migrations-only runner (CI DB Postgres Verify, the compose
-- frostgate-migrate service) had none of them. As 0212 did, this migration
-- adopts them: CREATE TABLE / CREATE INDEX IF NOT EXISTS with DDL compiled
-- from the ORM models by SQLAlchemy's PostgreSQL compiler (identical columns,
-- types, nullability, keys and indexes), a no-op wherever create_all already
-- built them, and then states their protection, so every construction path
-- ends in the same state:
--
--   ENABLE + FORCE ROW LEVEL SECURITY (the runtime role owns none of them)
--   <table>_tenant_isolation   PERMISSIVE FOR ALL, USING = WITH CHECK
--   <table>_tenant_fail_closed RESTRICTIVE FOR ALL, same expression; its
--                              WITH CHECK also verifies the row's parents
--
-- with the 0210/0211/0212 rule: a row is visible or writable only when
-- app.tenant_id is a non-blank value equal to the row's tenant_id (NOT NULL on
-- all seven). Missing, empty, whitespace-only, unknown or malformed context
-- matches no row; WITH CHECK denies cross-tenant writes and moving a row to
-- another tenant; the restrictive guard keeps a later permissive policy from
-- widening access.
--
-- Parent integrity (0211's direct+fk form; there are no foreign keys, and
-- the audit trails must survive their parent by contract): a write is
-- accepted only when its parent rows exist in the same tenant —
--   risk_acceptances                -> fa_engagements (assessment_id) and
--                                      fa_normalized_findings (finding_id, in
--                                      that engagement)
--   risk_acceptance_audits,
--   risk_acceptance_approvals,
--   risk_reviews,
--   risk_governance_escalations     -> risk_acceptances (risk_acceptance_id)
--   risk_acceptance_approval_audits -> risk_acceptances and the approval of
--                                      that risk acceptance (approval_id)
-- These mirror the application's existing predicates (present since PR 14.1
-- and 14.2); every application insert flushes the parent first and no path
-- deletes these rows. Reads are unchanged by the parent checks. Tables are
-- ordered parents first; no policy reads a child, so evaluation never recurses.
--
-- Not changed: existing data, ownership, grants, functions, other tables.
-- Forward-only: never roll the application back below #950 once applied.

SET LOCAL lock_timeout = '5s';

-- Existing-table compatibility, checked before anything changes: CREATE TABLE
-- IF NOT EXISTS does not verify a table that already exists, so every adopted
-- table that is already present must match the ORM exactly (columns, types,
-- lengths, nullability, no column default, primary key (id)). Any drift
-- aborts the whole migration, nothing applied, naming each difference. Extra
-- nullable or defaulted columns are tolerated: they cannot break writes.
-- Tables that do not exist yet are created below from the same definitions.
-- (Percent signs are doubled per the repository's psycopg migration rule.)
DO $$
DECLARE
    drift text;
BEGIN
    WITH expected (table_name, column_name, data_type, max_len, is_nullable) AS (
        VALUES
            ('risk_acceptances', 'id', 'character varying', 64, 'NO'),
            ('risk_acceptances', 'tenant_id', 'character varying', 255, 'NO'),
            ('risk_acceptances', 'schema_version', 'character varying', 16, 'NO'),
            ('risk_acceptances', 'finding_id', 'character varying', 64, 'NO'),
            ('risk_acceptances', 'assessment_id', 'character varying', 64, 'NO'),
            ('risk_acceptances', 'remediation_task_id', 'character varying', 64, 'YES'),
            ('risk_acceptances', 'status', 'character varying', 32, 'NO'),
            ('risk_acceptances', 'title', 'character varying', 512, 'NO'),
            ('risk_acceptances', 'business_justification', 'text', NULL, 'NO'),
            ('risk_acceptances', 'risk_rationale', 'text', NULL, 'NO'),
            ('risk_acceptances', 'accepted_by', 'character varying', 255, 'NO'),
            ('risk_acceptances', 'accepted_at', 'character varying', 64, 'YES'),
            ('risk_acceptances', 'approver_name', 'character varying', 512, 'YES'),
            ('risk_acceptances', 'approver_role', 'character varying', 255, 'YES'),
            ('risk_acceptances', 'approval_authority', 'character varying', 64, 'YES'),
            ('risk_acceptances', 'approval_source', 'character varying', 64, 'NO'),
            ('risk_acceptances', 'expires_at', 'character varying', 64, 'YES'),
            ('risk_acceptances', 'inherent_risk', 'character varying', 32, 'YES'),
            ('risk_acceptances', 'residual_risk', 'character varying', 32, 'YES'),
            ('risk_acceptances', 'compensating_controls', 'json', NULL, 'YES'),
            ('risk_acceptances', 'review_required', 'boolean', NULL, 'NO'),
            ('risk_acceptances', 'review_frequency_days', 'integer', NULL, 'YES'),
            ('risk_acceptances', 'next_review_at', 'character varying', 64, 'YES'),
            ('risk_acceptances', 'created_at', 'character varying', 64, 'NO'),
            ('risk_acceptances', 'updated_at', 'character varying', 64, 'NO'),
            ('risk_acceptance_audits', 'id', 'character varying', 64, 'NO'),
            ('risk_acceptance_audits', 'tenant_id', 'character varying', 255, 'NO'),
            ('risk_acceptance_audits', 'risk_acceptance_id', 'character varying', 64, 'NO'),
            ('risk_acceptance_audits', 'event_type', 'character varying', 64, 'NO'),
            ('risk_acceptance_audits', 'actor', 'character varying', 255, 'NO'),
            ('risk_acceptance_audits', 'old_state', 'json', NULL, 'YES'),
            ('risk_acceptance_audits', 'new_state', 'json', NULL, 'YES'),
            ('risk_acceptance_audits', 'reason', 'text', NULL, 'YES'),
            ('risk_acceptance_audits', 'event_at', 'character varying', 64, 'NO'),
            ('risk_acceptance_approvals', 'id', 'character varying', 64, 'NO'),
            ('risk_acceptance_approvals', 'tenant_id', 'character varying', 255, 'NO'),
            ('risk_acceptance_approvals', 'schema_version', 'character varying', 16, 'NO'),
            ('risk_acceptance_approvals', 'risk_acceptance_id', 'character varying', 64, 'NO'),
            ('risk_acceptance_approvals', 'approver_name', 'character varying', 255, 'NO'),
            ('risk_acceptance_approvals', 'approver_email', 'character varying', 255, 'YES'),
            ('risk_acceptance_approvals', 'approver_role', 'character varying', 255, 'YES'),
            ('risk_acceptance_approvals', 'approval_authority', 'character varying', 255, 'YES'),
            ('risk_acceptance_approvals', 'approval_type', 'character varying', 64, 'NO'),
            ('risk_acceptance_approvals', 'status', 'character varying', 64, 'NO'),
            ('risk_acceptance_approvals', 'comments', 'text', NULL, 'YES'),
            ('risk_acceptance_approvals', 'approved_at', 'character varying', 64, 'YES'),
            ('risk_acceptance_approvals', 'expires_at', 'character varying', 64, 'YES'),
            ('risk_acceptance_approvals', 'quorum_required', 'integer', NULL, 'YES'),
            ('risk_acceptance_approvals', 'quorum_position', 'integer', NULL, 'YES'),
            ('risk_acceptance_approvals', 'is_required', 'boolean', NULL, 'NO'),
            ('risk_acceptance_approvals', 'created_at', 'character varying', 64, 'NO'),
            ('risk_acceptance_approvals', 'updated_at', 'character varying', 64, 'NO'),
            ('risk_acceptance_approval_audits', 'id', 'character varying', 64, 'NO'),
            ('risk_acceptance_approval_audits', 'tenant_id', 'character varying', 255, 'NO'),
            ('risk_acceptance_approval_audits', 'approval_id', 'character varying', 64, 'NO'),
            ('risk_acceptance_approval_audits', 'risk_acceptance_id', 'character varying', 64, 'NO'),
            ('risk_acceptance_approval_audits', 'event_type', 'character varying', 128, 'NO'),
            ('risk_acceptance_approval_audits', 'actor', 'character varying', 255, 'NO'),
            ('risk_acceptance_approval_audits', 'old_state', 'json', NULL, 'YES'),
            ('risk_acceptance_approval_audits', 'new_state', 'json', NULL, 'YES'),
            ('risk_acceptance_approval_audits', 'reason', 'text', NULL, 'YES'),
            ('risk_acceptance_approval_audits', 'event_at', 'character varying', 64, 'NO'),
            ('risk_approval_policies', 'id', 'character varying', 64, 'NO'),
            ('risk_approval_policies', 'tenant_id', 'character varying', 255, 'NO'),
            ('risk_approval_policies', 'schema_version', 'character varying', 16, 'NO'),
            ('risk_approval_policies', 'policy_name', 'character varying', 255, 'NO'),
            ('risk_approval_policies', 'description', 'text', NULL, 'YES'),
            ('risk_approval_policies', 'active', 'boolean', NULL, 'NO'),
            ('risk_approval_policies', 'approval_threshold', 'character varying', 64, 'NO'),
            ('risk_approval_policies', 'required_roles', 'json', NULL, 'YES'),
            ('risk_approval_policies', 'required_count', 'integer', NULL, 'NO'),
            ('risk_approval_policies', 'quorum_percentage', 'integer', NULL, 'YES'),
            ('risk_approval_policies', 'auto_expire_days', 'integer', NULL, 'YES'),
            ('risk_approval_policies', 'review_frequency_days', 'integer', NULL, 'NO'),
            ('risk_approval_policies', 'sequential', 'boolean', NULL, 'NO'),
            ('risk_approval_policies', 'created_at', 'character varying', 64, 'NO'),
            ('risk_approval_policies', 'updated_at', 'character varying', 64, 'NO'),
            ('risk_reviews', 'id', 'character varying', 64, 'NO'),
            ('risk_reviews', 'tenant_id', 'character varying', 255, 'NO'),
            ('risk_reviews', 'schema_version', 'character varying', 16, 'NO'),
            ('risk_reviews', 'risk_acceptance_id', 'character varying', 64, 'NO'),
            ('risk_reviews', 'review_type', 'character varying', 64, 'NO'),
            ('risk_reviews', 'reviewer', 'character varying', 255, 'YES'),
            ('risk_reviews', 'status', 'character varying', 64, 'NO'),
            ('risk_reviews', 'review_due_at', 'character varying', 64, 'NO'),
            ('risk_reviews', 'review_completed_at', 'character varying', 64, 'YES'),
            ('risk_reviews', 'review_notes', 'text', NULL, 'YES'),
            ('risk_reviews', 'outcome', 'character varying', 64, 'YES'),
            ('risk_reviews', 'created_at', 'character varying', 64, 'NO'),
            ('risk_reviews', 'updated_at', 'character varying', 64, 'NO'),
            ('risk_governance_escalations', 'id', 'character varying', 64, 'NO'),
            ('risk_governance_escalations', 'tenant_id', 'character varying', 255, 'NO'),
            ('risk_governance_escalations', 'schema_version', 'character varying', 16, 'NO'),
            ('risk_governance_escalations', 'risk_acceptance_id', 'character varying', 64, 'NO'),
            ('risk_governance_escalations', 'trigger', 'character varying', 128, 'NO'),
            ('risk_governance_escalations', 'level', 'character varying', 32, 'NO'),
            ('risk_governance_escalations', 'details', 'json', NULL, 'YES'),
            ('risk_governance_escalations', 'actor', 'character varying', 255, 'NO'),
            ('risk_governance_escalations', 'resolved', 'boolean', NULL, 'NO'),
            ('risk_governance_escalations', 'resolved_at', 'character varying', 64, 'YES'),
            ('risk_governance_escalations', 'resolved_by', 'character varying', 255, 'YES'),
            ('risk_governance_escalations', 'created_at', 'character varying', 64, 'NO')
    ),
    actual AS (
        SELECT c.table_name::text AS table_name,
               c.column_name::text AS column_name,
               c.data_type::text AS data_type,
               c.character_maximum_length::int AS max_len,
               c.is_nullable::text AS is_nullable,
               c.column_default::text AS column_default
        FROM information_schema.columns c
        WHERE c.table_schema = current_schema()
          AND c.table_name IN (
              'risk_acceptances', 'risk_acceptance_audits',
              'risk_acceptance_approvals', 'risk_acceptance_approval_audits',
              'risk_approval_policies', 'risk_reviews',
              'risk_governance_escalations'
          )
    ),
    pk AS (
        SELECT t.relname::text AS table_name,
               coalesce((SELECT pg_get_constraintdef(x.oid) FROM pg_constraint x
                         WHERE x.conrelid = t.oid AND x.contype = 'p'), 'missing')
                   AS definition
        FROM pg_class t
        WHERE t.relnamespace = current_schema()::regnamespace
          AND t.relkind = 'r'
          AND t.relname IN (
              'risk_acceptances', 'risk_acceptance_audits',
              'risk_acceptance_approvals', 'risk_acceptance_approval_audits',
              'risk_approval_policies', 'risk_reviews',
              'risk_governance_escalations'
          )
    )
    SELECT string_agg(issue, '; ' ORDER BY issue) INTO drift FROM (
        SELECT format('missing or changed %%s.%%s (expected %%s(%%s) nullable=%%s)',
                      e.table_name, e.column_name, e.data_type,
                      coalesce(e.max_len::text, '-'), e.is_nullable) AS issue
        FROM expected e
        WHERE e.table_name IN (SELECT table_name FROM pk)
          AND NOT EXISTS (
            SELECT 1 FROM actual a
            WHERE a.table_name = e.table_name AND a.column_name = e.column_name
              AND a.data_type = e.data_type
              AND a.max_len IS NOT DISTINCT FROM e.max_len
              AND a.is_nullable = e.is_nullable
        )
        UNION ALL
        SELECT format('unexpected default on %%s.%%s: %%s',
                      a.table_name, a.column_name, a.column_default)
        FROM actual a JOIN expected e USING (table_name, column_name)
        WHERE a.column_default IS NOT NULL
        UNION ALL
        SELECT format('unexpected NOT NULL column without default %%s.%%s',
                      a.table_name, a.column_name)
        FROM actual a
        WHERE a.is_nullable = 'NO' AND a.column_default IS NULL
          AND NOT EXISTS (
              SELECT 1 FROM expected e
              WHERE e.table_name = a.table_name AND e.column_name = a.column_name
          )
        UNION ALL
        SELECT format('%%s: primary key is %%s, expected PRIMARY KEY (id)',
                      pk.table_name, pk.definition)
        FROM pk
        WHERE pk.definition <> 'PRIMARY KEY (id)'
    ) d;
    IF drift IS NOT NULL THEN
        RAISE EXCEPTION 'FG-RISK-ACCEPTANCE-RLS-001: existing risk-governance tables differ from the canonical schema; reconcile them before applying 0213: %%', drift
            USING ERRCODE = 'invalid_table_definition';
    END IF;
END
$$;


-- risk_acceptances (ORM-only until now: api/db_models_risk_acceptance.py RiskAcceptance)
CREATE TABLE IF NOT EXISTS risk_acceptances (
	id VARCHAR(64) NOT NULL,
	tenant_id VARCHAR(255) NOT NULL,
	schema_version VARCHAR(16) NOT NULL,
	finding_id VARCHAR(64) NOT NULL,
	assessment_id VARCHAR(64) NOT NULL,
	remediation_task_id VARCHAR(64),
	status VARCHAR(32) NOT NULL,
	title VARCHAR(512) NOT NULL,
	business_justification TEXT NOT NULL,
	risk_rationale TEXT NOT NULL,
	accepted_by VARCHAR(255) NOT NULL,
	accepted_at VARCHAR(64),
	approver_name VARCHAR(512),
	approver_role VARCHAR(255),
	approval_authority VARCHAR(64),
	approval_source VARCHAR(64) NOT NULL,
	expires_at VARCHAR(64),
	inherent_risk VARCHAR(32),
	residual_risk VARCHAR(32),
	compensating_controls JSON,
	review_required BOOLEAN NOT NULL,
	review_frequency_days INTEGER,
	next_review_at VARCHAR(64),
	created_at VARCHAR(64) NOT NULL,
	updated_at VARCHAR(64) NOT NULL,
	PRIMARY KEY (id)
);
CREATE INDEX IF NOT EXISTS ix_risk_accept_expires_at ON risk_acceptances (tenant_id, expires_at);
CREATE INDEX IF NOT EXISTS ix_risk_accept_next_review ON risk_acceptances (tenant_id, next_review_at);
CREATE INDEX IF NOT EXISTS ix_risk_accept_tenant_assessment ON risk_acceptances (tenant_id, assessment_id);
CREATE INDEX IF NOT EXISTS ix_risk_accept_tenant_finding ON risk_acceptances (tenant_id, finding_id);
CREATE INDEX IF NOT EXISTS ix_risk_accept_tenant_status ON risk_acceptances (tenant_id, status);
CREATE INDEX IF NOT EXISTS ix_risk_acceptances_finding_id ON risk_acceptances (finding_id);
CREATE INDEX IF NOT EXISTS ix_risk_acceptances_remediation_task_id ON risk_acceptances (remediation_task_id);
CREATE INDEX IF NOT EXISTS ix_risk_acceptances_tenant_id ON risk_acceptances (tenant_id);
ALTER TABLE risk_acceptances ENABLE ROW LEVEL SECURITY;
ALTER TABLE risk_acceptances FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS risk_acceptances_tenant_isolation ON risk_acceptances;
CREATE POLICY risk_acceptances_tenant_isolation ON risk_acceptances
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
DROP POLICY IF EXISTS risk_acceptances_tenant_fail_closed ON risk_acceptances;
CREATE POLICY risk_acceptances_tenant_fail_closed ON risk_acceptances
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
            SELECT 1 FROM fa_engagements e
            WHERE e.id = risk_acceptances.assessment_id
              AND e.tenant_id = risk_acceptances.tenant_id
        )
        AND EXISTS (
            SELECT 1 FROM fa_normalized_findings f
            WHERE f.id = risk_acceptances.finding_id
              AND f.engagement_id = risk_acceptances.assessment_id
              AND f.tenant_id = risk_acceptances.tenant_id
        )
    );

-- risk_acceptance_audits (ORM-only until now: api/db_models_risk_acceptance.py RiskAcceptanceAudit)
CREATE TABLE IF NOT EXISTS risk_acceptance_audits (
	id VARCHAR(64) NOT NULL,
	tenant_id VARCHAR(255) NOT NULL,
	risk_acceptance_id VARCHAR(64) NOT NULL,
	event_type VARCHAR(64) NOT NULL,
	actor VARCHAR(255) NOT NULL,
	old_state JSON,
	new_state JSON,
	reason TEXT,
	event_at VARCHAR(64) NOT NULL,
	PRIMARY KEY (id)
);
CREATE INDEX IF NOT EXISTS ix_risk_acceptance_audits_risk_acceptance_id ON risk_acceptance_audits (risk_acceptance_id);
CREATE INDEX IF NOT EXISTS ix_risk_acceptance_audits_tenant_id ON risk_acceptance_audits (tenant_id);
CREATE INDEX IF NOT EXISTS ix_risk_audits_event_at ON risk_acceptance_audits (event_at);
CREATE INDEX IF NOT EXISTS ix_risk_audits_event_type ON risk_acceptance_audits (tenant_id, event_type);
CREATE INDEX IF NOT EXISTS ix_risk_audits_tenant_ra ON risk_acceptance_audits (tenant_id, risk_acceptance_id);
ALTER TABLE risk_acceptance_audits ENABLE ROW LEVEL SECURITY;
ALTER TABLE risk_acceptance_audits FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS risk_acceptance_audits_tenant_isolation ON risk_acceptance_audits;
CREATE POLICY risk_acceptance_audits_tenant_isolation ON risk_acceptance_audits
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
DROP POLICY IF EXISTS risk_acceptance_audits_tenant_fail_closed ON risk_acceptance_audits;
CREATE POLICY risk_acceptance_audits_tenant_fail_closed ON risk_acceptance_audits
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
            SELECT 1 FROM risk_acceptances p
            WHERE p.id = risk_acceptance_audits.risk_acceptance_id
              AND p.tenant_id = risk_acceptance_audits.tenant_id
        )
    );

-- risk_acceptance_approvals (ORM-only until now: api/db_models_risk_governance.py RiskAcceptanceApproval)
CREATE TABLE IF NOT EXISTS risk_acceptance_approvals (
	id VARCHAR(64) NOT NULL,
	tenant_id VARCHAR(255) NOT NULL,
	schema_version VARCHAR(16) NOT NULL,
	risk_acceptance_id VARCHAR(64) NOT NULL,
	approver_name VARCHAR(255) NOT NULL,
	approver_email VARCHAR(255),
	approver_role VARCHAR(255),
	approval_authority VARCHAR(255),
	approval_type VARCHAR(64) NOT NULL,
	status VARCHAR(64) NOT NULL,
	comments TEXT,
	approved_at VARCHAR(64),
	expires_at VARCHAR(64),
	quorum_required INTEGER,
	quorum_position INTEGER,
	is_required BOOLEAN NOT NULL,
	created_at VARCHAR(64) NOT NULL,
	updated_at VARCHAR(64) NOT NULL,
	PRIMARY KEY (id)
);
CREATE INDEX IF NOT EXISTS ix_risk_acceptance_approvals_risk_acceptance_id ON risk_acceptance_approvals (risk_acceptance_id);
CREATE INDEX IF NOT EXISTS ix_risk_acceptance_approvals_tenant_id ON risk_acceptance_approvals (tenant_id);
CREATE INDEX IF NOT EXISTS ix_risk_approval_status ON risk_acceptance_approvals (tenant_id, status);
CREATE INDEX IF NOT EXISTS ix_risk_approval_tenant_ra ON risk_acceptance_approvals (tenant_id, risk_acceptance_id);
ALTER TABLE risk_acceptance_approvals ENABLE ROW LEVEL SECURITY;
ALTER TABLE risk_acceptance_approvals FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS risk_acceptance_approvals_tenant_isolation ON risk_acceptance_approvals;
CREATE POLICY risk_acceptance_approvals_tenant_isolation ON risk_acceptance_approvals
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
DROP POLICY IF EXISTS risk_acceptance_approvals_tenant_fail_closed ON risk_acceptance_approvals;
CREATE POLICY risk_acceptance_approvals_tenant_fail_closed ON risk_acceptance_approvals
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
            SELECT 1 FROM risk_acceptances p
            WHERE p.id = risk_acceptance_approvals.risk_acceptance_id
              AND p.tenant_id = risk_acceptance_approvals.tenant_id
        )
    );

-- risk_acceptance_approval_audits (ORM-only until now: api/db_models_risk_governance.py RiskAcceptanceApprovalAudit)
CREATE TABLE IF NOT EXISTS risk_acceptance_approval_audits (
	id VARCHAR(64) NOT NULL,
	tenant_id VARCHAR(255) NOT NULL,
	approval_id VARCHAR(64) NOT NULL,
	risk_acceptance_id VARCHAR(64) NOT NULL,
	event_type VARCHAR(128) NOT NULL,
	actor VARCHAR(255) NOT NULL,
	old_state JSON,
	new_state JSON,
	reason TEXT,
	event_at VARCHAR(64) NOT NULL,
	PRIMARY KEY (id)
);
CREATE INDEX IF NOT EXISTS ix_risk_acceptance_approval_audits_approval_id ON risk_acceptance_approval_audits (approval_id);
CREATE INDEX IF NOT EXISTS ix_risk_acceptance_approval_audits_risk_acceptance_id ON risk_acceptance_approval_audits (risk_acceptance_id);
CREATE INDEX IF NOT EXISTS ix_risk_approval_audit_tenant_ra ON risk_acceptance_approval_audits (tenant_id, risk_acceptance_id);
ALTER TABLE risk_acceptance_approval_audits ENABLE ROW LEVEL SECURITY;
ALTER TABLE risk_acceptance_approval_audits FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS risk_acceptance_approval_audits_tenant_isolation ON risk_acceptance_approval_audits;
CREATE POLICY risk_acceptance_approval_audits_tenant_isolation ON risk_acceptance_approval_audits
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
DROP POLICY IF EXISTS risk_acceptance_approval_audits_tenant_fail_closed ON risk_acceptance_approval_audits;
CREATE POLICY risk_acceptance_approval_audits_tenant_fail_closed ON risk_acceptance_approval_audits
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
            SELECT 1 FROM risk_acceptances p
            WHERE p.id = risk_acceptance_approval_audits.risk_acceptance_id
              AND p.tenant_id = risk_acceptance_approval_audits.tenant_id
        )
        AND EXISTS (
            SELECT 1 FROM risk_acceptance_approvals a
            WHERE a.id = risk_acceptance_approval_audits.approval_id
              AND a.risk_acceptance_id = risk_acceptance_approval_audits.risk_acceptance_id
              AND a.tenant_id = risk_acceptance_approval_audits.tenant_id
        )
    );

-- risk_approval_policies (ORM-only until now: api/db_models_risk_governance.py RiskApprovalPolicy)
CREATE TABLE IF NOT EXISTS risk_approval_policies (
	id VARCHAR(64) NOT NULL,
	tenant_id VARCHAR(255) NOT NULL,
	schema_version VARCHAR(16) NOT NULL,
	policy_name VARCHAR(255) NOT NULL,
	description TEXT,
	active BOOLEAN NOT NULL,
	approval_threshold VARCHAR(64) NOT NULL,
	required_roles JSON,
	required_count INTEGER NOT NULL,
	quorum_percentage INTEGER,
	auto_expire_days INTEGER,
	review_frequency_days INTEGER NOT NULL,
	sequential BOOLEAN NOT NULL,
	created_at VARCHAR(64) NOT NULL,
	updated_at VARCHAR(64) NOT NULL,
	PRIMARY KEY (id)
);
CREATE INDEX IF NOT EXISTS ix_risk_approval_policies_tenant_id ON risk_approval_policies (tenant_id);
ALTER TABLE risk_approval_policies ENABLE ROW LEVEL SECURITY;
ALTER TABLE risk_approval_policies FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS risk_approval_policies_tenant_isolation ON risk_approval_policies;
CREATE POLICY risk_approval_policies_tenant_isolation ON risk_approval_policies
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
DROP POLICY IF EXISTS risk_approval_policies_tenant_fail_closed ON risk_approval_policies;
CREATE POLICY risk_approval_policies_tenant_fail_closed ON risk_approval_policies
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
    );

-- risk_reviews (ORM-only until now: api/db_models_risk_governance.py RiskReview)
CREATE TABLE IF NOT EXISTS risk_reviews (
	id VARCHAR(64) NOT NULL,
	tenant_id VARCHAR(255) NOT NULL,
	schema_version VARCHAR(16) NOT NULL,
	risk_acceptance_id VARCHAR(64) NOT NULL,
	review_type VARCHAR(64) NOT NULL,
	reviewer VARCHAR(255),
	status VARCHAR(64) NOT NULL,
	review_due_at VARCHAR(64) NOT NULL,
	review_completed_at VARCHAR(64),
	review_notes TEXT,
	outcome VARCHAR(64),
	created_at VARCHAR(64) NOT NULL,
	updated_at VARCHAR(64) NOT NULL,
	PRIMARY KEY (id)
);
CREATE INDEX IF NOT EXISTS ix_risk_review_due ON risk_reviews (tenant_id, review_due_at);
CREATE INDEX IF NOT EXISTS ix_risk_review_status ON risk_reviews (tenant_id, status);
CREATE INDEX IF NOT EXISTS ix_risk_review_tenant_ra ON risk_reviews (tenant_id, risk_acceptance_id);
CREATE INDEX IF NOT EXISTS ix_risk_reviews_risk_acceptance_id ON risk_reviews (risk_acceptance_id);
CREATE INDEX IF NOT EXISTS ix_risk_reviews_tenant_id ON risk_reviews (tenant_id);
ALTER TABLE risk_reviews ENABLE ROW LEVEL SECURITY;
ALTER TABLE risk_reviews FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS risk_reviews_tenant_isolation ON risk_reviews;
CREATE POLICY risk_reviews_tenant_isolation ON risk_reviews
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
DROP POLICY IF EXISTS risk_reviews_tenant_fail_closed ON risk_reviews;
CREATE POLICY risk_reviews_tenant_fail_closed ON risk_reviews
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
            SELECT 1 FROM risk_acceptances p
            WHERE p.id = risk_reviews.risk_acceptance_id
              AND p.tenant_id = risk_reviews.tenant_id
        )
    );

-- risk_governance_escalations (ORM-only until now: api/db_models_risk_governance.py RiskGovernanceEscalation)
CREATE TABLE IF NOT EXISTS risk_governance_escalations (
	id VARCHAR(64) NOT NULL,
	tenant_id VARCHAR(255) NOT NULL,
	schema_version VARCHAR(16) NOT NULL,
	risk_acceptance_id VARCHAR(64) NOT NULL,
	trigger VARCHAR(128) NOT NULL,
	level VARCHAR(32) NOT NULL,
	details JSON,
	actor VARCHAR(255) NOT NULL,
	resolved BOOLEAN NOT NULL,
	resolved_at VARCHAR(64),
	resolved_by VARCHAR(255),
	created_at VARCHAR(64) NOT NULL,
	PRIMARY KEY (id)
);
CREATE INDEX IF NOT EXISTS ix_risk_escalation_level ON risk_governance_escalations (tenant_id, level, resolved);
CREATE INDEX IF NOT EXISTS ix_risk_escalation_tenant_ra ON risk_governance_escalations (tenant_id, risk_acceptance_id);
CREATE INDEX IF NOT EXISTS ix_risk_governance_escalations_risk_acceptance_id ON risk_governance_escalations (risk_acceptance_id);
CREATE INDEX IF NOT EXISTS ix_risk_governance_escalations_tenant_id ON risk_governance_escalations (tenant_id);
ALTER TABLE risk_governance_escalations ENABLE ROW LEVEL SECURITY;
ALTER TABLE risk_governance_escalations FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS risk_governance_escalations_tenant_isolation ON risk_governance_escalations;
CREATE POLICY risk_governance_escalations_tenant_isolation ON risk_governance_escalations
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
DROP POLICY IF EXISTS risk_governance_escalations_tenant_fail_closed ON risk_governance_escalations;
CREATE POLICY risk_governance_escalations_tenant_fail_closed ON risk_governance_escalations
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
            SELECT 1 FROM risk_acceptances p
            WHERE p.id = risk_governance_escalations.risk_acceptance_id
              AND p.tenant_id = risk_governance_escalations.tenant_id
        )
    );

SET LOCAL lock_timeout TO DEFAULT;
