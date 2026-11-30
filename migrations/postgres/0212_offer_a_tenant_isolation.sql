-- Migration 0212: FG-OFFER-A-RLS-001 — Offer A report/control tenant RLS, and
-- migration ownership of the tables it protects.
--
-- Eleven tenant-bearing tables on the Offer A assessment path (governance
-- reporting, control registry, governance portal, asset candidates) had no RLS
-- in production (FG-PRODUCTION-RLS-PROOF-001: relrowsecurity = false, no
-- policy, owner postgres, fg_app SELECT/INSERT/UPDATE/DELETE): the seven named
-- report/control tables and the four tenant-bearing siblings their services
-- write (founder-approved scope). Isolation rested on application filters
-- only, and the routers serving them opened tenant-unbound sessions.
--
-- None of the eleven was created by a migration: only ORM create_all built
-- them. The migrations-only runner (CI DB Postgres Verify, the compose
-- frostgate-migrate service) therefore had none of them, so an ALTER here
-- would fail there and a guarded ALTER would skip them, after which the
-- application would create them without RLS (the construction-order defect
-- FG-FA-RLS-DRIFT-001 had to defer). This migration adopts them (founder-
-- approved): CREATE TABLE / CREATE INDEX IF NOT EXISTS with DDL compiled from
-- the ORM models by SQLAlchemy's PostgreSQL compiler (identical columns,
-- types, nullability, primary and unique keys and indexes), a no-op wherever
-- create_all already built them (fresh installs and production), and then
-- states their protection, so every construction path ends in the same state:
--
--   ENABLE + FORCE ROW LEVEL SECURITY (the runtime role owns none of them)
--   <table>_tenant_isolation   PERMISSIVE FOR ALL, USING = WITH CHECK
--   <table>_tenant_fail_closed RESTRICTIVE FOR ALL, same expression
--
-- with the 0210/0211 rule: a row is visible or writable only when
-- app.tenant_id is a non-blank value equal to the row's tenant_id (NOT NULL on
-- all eleven). Missing, empty, whitespace-only, unknown or malformed context
-- matches no row; WITH CHECK denies cross-tenant writes and moving a row to
-- another tenant; the restrictive guard keeps a later permissive policy from
-- widening access.
--
-- No foreign keys: parent identifiers (control, evidence, risk acceptance,
-- report, engagement, entity) are application references to rows that are
-- themselves tenant-owned and RLS-protected and are resolved through
-- tenant-scoped lookups, so no parent sub-select is added here (see
-- docs/security/FG_OFFER_A_RLS_001.md, indirect ownership).
--
-- Not changed: existing data, ownership, grants, functions, other tables.
-- The routers serving these tables bind the authenticated tenant per
-- transaction (api.db.tenant_session) in the same change.

SET LOCAL lock_timeout = '5s';


-- control_audits (ORM-only until now: api/db_models_control_registry.py ControlAudit)
CREATE TABLE IF NOT EXISTS control_audits (
	id VARCHAR(64) NOT NULL,
	tenant_id VARCHAR(255) NOT NULL,
	control_id VARCHAR(64) NOT NULL,
	event_type VARCHAR(128) NOT NULL,
	actor VARCHAR(255) NOT NULL,
	old_state JSON,
	new_state JSON,
	reason TEXT,
	event_at VARCHAR(64) NOT NULL,
	PRIMARY KEY (id)
);
CREATE INDEX IF NOT EXISTS ix_control_audit_tenant_control ON control_audits (tenant_id, control_id);
CREATE INDEX IF NOT EXISTS ix_control_audits_control_id ON control_audits (control_id);
CREATE INDEX IF NOT EXISTS ix_control_audits_tenant_id ON control_audits (tenant_id);
ALTER TABLE control_audits ENABLE ROW LEVEL SECURITY;
ALTER TABLE control_audits FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS control_audits_tenant_isolation ON control_audits;
CREATE POLICY control_audits_tenant_isolation ON control_audits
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
DROP POLICY IF EXISTS control_audits_tenant_fail_closed ON control_audits;
CREATE POLICY control_audits_tenant_fail_closed ON control_audits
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

-- control_evidence_links (ORM-only until now: api/db_models_control_registry.py ControlEvidenceLink)
CREATE TABLE IF NOT EXISTS control_evidence_links (
	id VARCHAR(64) NOT NULL,
	tenant_id VARCHAR(255) NOT NULL,
	control_id VARCHAR(64) NOT NULL,
	evidence_id VARCHAR(255) NOT NULL,
	evidence_type VARCHAR(128) NOT NULL,
	linked_at VARCHAR(64) NOT NULL,
	linked_by VARCHAR(255),
	PRIMARY KEY (id)
);
CREATE INDEX IF NOT EXISTS ix_cev_link_tenant_control ON control_evidence_links (tenant_id, control_id);
CREATE INDEX IF NOT EXISTS ix_cev_link_tenant_evidence ON control_evidence_links (tenant_id, evidence_id);
CREATE INDEX IF NOT EXISTS ix_control_evidence_links_control_id ON control_evidence_links (control_id);
CREATE INDEX IF NOT EXISTS ix_control_evidence_links_tenant_id ON control_evidence_links (tenant_id);
ALTER TABLE control_evidence_links ENABLE ROW LEVEL SECURITY;
ALTER TABLE control_evidence_links FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS control_evidence_links_tenant_isolation ON control_evidence_links;
CREATE POLICY control_evidence_links_tenant_isolation ON control_evidence_links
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
DROP POLICY IF EXISTS control_evidence_links_tenant_fail_closed ON control_evidence_links;
CREATE POLICY control_evidence_links_tenant_fail_closed ON control_evidence_links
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

-- control_registry (ORM-only until now: api/db_models_control_registry.py ControlRegistry)
CREATE TABLE IF NOT EXISTS control_registry (
	id VARCHAR(64) NOT NULL,
	tenant_id VARCHAR(255) NOT NULL,
	schema_version VARCHAR(16) NOT NULL,
	control_id VARCHAR(255) NOT NULL,
	title VARCHAR(512) NOT NULL,
	description TEXT,
	control_type VARCHAR(64) NOT NULL,
	criticality VARCHAR(32) NOT NULL,
	owner VARCHAR(255),
	owner_email VARCHAR(255),
	business_unit VARCHAR(255),
	effectiveness_rating VARCHAR(64) NOT NULL,
	verification_status VARCHAR(64) NOT NULL,
	control_status VARCHAR(32) NOT NULL,
	review_frequency_days INTEGER NOT NULL,
	next_review_at VARCHAR(64),
	last_review_at VARCHAR(64),
	last_verified_at VARCHAR(64),
	created_at VARCHAR(64) NOT NULL,
	updated_at VARCHAR(64) NOT NULL,
	PRIMARY KEY (id)
);
CREATE INDEX IF NOT EXISTS ix_control_registry_tenant_id ON control_registry (tenant_id);
CREATE INDEX IF NOT EXISTS ix_control_tenant_control_id ON control_registry (tenant_id, control_id);
CREATE INDEX IF NOT EXISTS ix_control_tenant_status ON control_registry (tenant_id, control_status);
CREATE INDEX IF NOT EXISTS ix_control_tenant_type ON control_registry (tenant_id, control_type);
CREATE INDEX IF NOT EXISTS ix_control_tenant_verification ON control_registry (tenant_id, verification_status);
ALTER TABLE control_registry ENABLE ROW LEVEL SECURITY;
ALTER TABLE control_registry FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS control_registry_tenant_isolation ON control_registry;
CREATE POLICY control_registry_tenant_isolation ON control_registry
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
DROP POLICY IF EXISTS control_registry_tenant_fail_closed ON control_registry;
CREATE POLICY control_registry_tenant_fail_closed ON control_registry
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

-- control_reviews (ORM-only until now: api/db_models_control_registry.py ControlReview)
CREATE TABLE IF NOT EXISTS control_reviews (
	id VARCHAR(64) NOT NULL,
	tenant_id VARCHAR(255) NOT NULL,
	schema_version VARCHAR(16) NOT NULL,
	control_id VARCHAR(64) NOT NULL,
	reviewer VARCHAR(255),
	status VARCHAR(32) NOT NULL,
	review_date VARCHAR(64) NOT NULL,
	completed_at VARCHAR(64),
	outcome VARCHAR(64),
	notes TEXT,
	effectiveness_before VARCHAR(64),
	effectiveness_after VARCHAR(64),
	evidence_snapshot JSON,
	created_at VARCHAR(64) NOT NULL,
	updated_at VARCHAR(64) NOT NULL,
	PRIMARY KEY (id)
);
CREATE INDEX IF NOT EXISTS ix_control_review_date ON control_reviews (tenant_id, review_date);
CREATE INDEX IF NOT EXISTS ix_control_review_status ON control_reviews (tenant_id, status);
CREATE INDEX IF NOT EXISTS ix_control_review_tenant_control ON control_reviews (tenant_id, control_id);
CREATE INDEX IF NOT EXISTS ix_control_reviews_control_id ON control_reviews (control_id);
CREATE INDEX IF NOT EXISTS ix_control_reviews_tenant_id ON control_reviews (tenant_id);
ALTER TABLE control_reviews ENABLE ROW LEVEL SECURITY;
ALTER TABLE control_reviews FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS control_reviews_tenant_isolation ON control_reviews;
CREATE POLICY control_reviews_tenant_isolation ON control_reviews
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
DROP POLICY IF EXISTS control_reviews_tenant_fail_closed ON control_reviews;
CREATE POLICY control_reviews_tenant_fail_closed ON control_reviews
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

-- ga_asset_candidates (ORM-only until now: api/db_models_governance_asset_candidates.py GaAssetCandidate)
CREATE TABLE IF NOT EXISTS ga_asset_candidates (
	candidate_id VARCHAR(64) NOT NULL,
	tenant_id VARCHAR(255) NOT NULL,
	engagement_id VARCHAR(64),
	scan_result_id VARCHAR(64),
	report_id VARCHAR(64),
	source_type VARCHAR(64) NOT NULL,
	candidate_type VARCHAR(64) NOT NULL,
	risk_signal VARCHAR(128) NOT NULL,
	suggested_name VARCHAR(512) NOT NULL,
	suggested_asset_type VARCHAR(64) NOT NULL,
	confidence INTEGER NOT NULL,
	peak_confidence INTEGER NOT NULL,
	status VARCHAR(32) NOT NULL,
	promoted_asset_id VARCHAR(64),
	promoted_at VARCHAR(64),
	auto_promoted BOOLEAN NOT NULL,
	rejected_reason TEXT,
	rejected_at VARCHAR(64),
	reviewed_by VARCHAR(512),
	last_manifest_hash VARCHAR(64) NOT NULL,
	evidence_ref_ids JSON NOT NULL,
	detection_count INTEGER NOT NULL,
	first_detected_at VARCHAR(64) NOT NULL,
	last_detected_at VARCHAR(64) NOT NULL,
	schema_version VARCHAR(16) NOT NULL,
	created_at VARCHAR(64) NOT NULL,
	updated_at VARCHAR(64) NOT NULL,
	PRIMARY KEY (candidate_id),
	CONSTRAINT uq_ga_candidate_signal UNIQUE (tenant_id, source_type, candidate_type, risk_signal)
);
CREATE INDEX IF NOT EXISTS ix_ga_asset_candidates_status ON ga_asset_candidates (status);
CREATE INDEX IF NOT EXISTS ix_ga_asset_candidates_tenant_id ON ga_asset_candidates (tenant_id);
CREATE INDEX IF NOT EXISTS ix_ga_candidates_promoted_asset ON ga_asset_candidates (promoted_asset_id);
CREATE INDEX IF NOT EXISTS ix_ga_candidates_tenant_source ON ga_asset_candidates (tenant_id, source_type);
CREATE INDEX IF NOT EXISTS ix_ga_candidates_tenant_status ON ga_asset_candidates (tenant_id, status);
CREATE INDEX IF NOT EXISTS ix_ga_candidates_tenant_engagement_scan_status
    ON ga_asset_candidates (tenant_id, engagement_id, scan_result_id, status);
ALTER TABLE ga_asset_candidates ENABLE ROW LEVEL SECURITY;
ALTER TABLE ga_asset_candidates FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS ga_asset_candidates_tenant_isolation ON ga_asset_candidates;
CREATE POLICY ga_asset_candidates_tenant_isolation ON ga_asset_candidates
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
DROP POLICY IF EXISTS ga_asset_candidates_tenant_fail_closed ON ga_asset_candidates;
CREATE POLICY ga_asset_candidates_tenant_fail_closed ON ga_asset_candidates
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

-- governance_portal_audits (ORM-only until now: api/db_models_governance_portal.py GovernancePortalAudit)
CREATE TABLE IF NOT EXISTS governance_portal_audits (
	id VARCHAR(64) NOT NULL,
	tenant_id VARCHAR(255) NOT NULL,
	schema_version VARCHAR(16) NOT NULL,
	event_type VARCHAR(64) NOT NULL,
	actor VARCHAR(255) NOT NULL,
	entity_type VARCHAR(64),
	entity_id VARCHAR(255),
	event_at VARCHAR(64) NOT NULL,
	created_at VARCHAR(64) NOT NULL,
	PRIMARY KEY (id)
);
CREATE INDEX IF NOT EXISTS ix_gov_portal_audit_tenant_actor ON governance_portal_audits (tenant_id, actor);
CREATE INDEX IF NOT EXISTS ix_gov_portal_audit_tenant_event ON governance_portal_audits (tenant_id, event_type, event_at);
CREATE INDEX IF NOT EXISTS ix_governance_portal_audits_tenant_id ON governance_portal_audits (tenant_id);
ALTER TABLE governance_portal_audits ENABLE ROW LEVEL SECURITY;
ALTER TABLE governance_portal_audits FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS governance_portal_audits_tenant_isolation ON governance_portal_audits;
CREATE POLICY governance_portal_audits_tenant_isolation ON governance_portal_audits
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
DROP POLICY IF EXISTS governance_portal_audits_tenant_fail_closed ON governance_portal_audits;
CREATE POLICY governance_portal_audits_tenant_fail_closed ON governance_portal_audits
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

-- portal_acknowledgements (ORM-only until now: api/db_models_governance_portal.py PortalAcknowledgement)
CREATE TABLE IF NOT EXISTS portal_acknowledgements (
	id VARCHAR(64) NOT NULL,
	tenant_id VARCHAR(255) NOT NULL,
	schema_version VARCHAR(16) NOT NULL,
	entity_type VARCHAR(64) NOT NULL,
	entity_id VARCHAR(255) NOT NULL,
	acknowledged_by VARCHAR(255) NOT NULL,
	acknowledged_at VARCHAR(64) NOT NULL,
	comments TEXT,
	created_at VARCHAR(64) NOT NULL,
	PRIMARY KEY (id)
);
CREATE INDEX IF NOT EXISTS ix_portal_ack_tenant_actor ON portal_acknowledgements (tenant_id, acknowledged_by);
CREATE INDEX IF NOT EXISTS ix_portal_ack_tenant_entity ON portal_acknowledgements (tenant_id, entity_type, entity_id);
CREATE INDEX IF NOT EXISTS ix_portal_acknowledgements_tenant_id ON portal_acknowledgements (tenant_id);
ALTER TABLE portal_acknowledgements ENABLE ROW LEVEL SECURITY;
ALTER TABLE portal_acknowledgements FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS portal_acknowledgements_tenant_isolation ON portal_acknowledgements;
CREATE POLICY portal_acknowledgements_tenant_isolation ON portal_acknowledgements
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
DROP POLICY IF EXISTS portal_acknowledgements_tenant_fail_closed ON portal_acknowledgements;
CREATE POLICY portal_acknowledgements_tenant_fail_closed ON portal_acknowledgements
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

-- risk_acceptance_control_links (ORM-only until now: api/db_models_control_registry.py RiskAcceptanceControlLink)
CREATE TABLE IF NOT EXISTS risk_acceptance_control_links (
	id VARCHAR(64) NOT NULL,
	tenant_id VARCHAR(255) NOT NULL,
	risk_acceptance_id VARCHAR(64) NOT NULL,
	control_id VARCHAR(64) NOT NULL,
	rationale TEXT,
	created_at VARCHAR(64) NOT NULL,
	PRIMARY KEY (id)
);
CREATE INDEX IF NOT EXISTS ix_racl_tenant_control ON risk_acceptance_control_links (tenant_id, control_id);
CREATE INDEX IF NOT EXISTS ix_racl_tenant_ra ON risk_acceptance_control_links (tenant_id, risk_acceptance_id);
CREATE INDEX IF NOT EXISTS ix_risk_acceptance_control_links_control_id ON risk_acceptance_control_links (control_id);
CREATE INDEX IF NOT EXISTS ix_risk_acceptance_control_links_risk_acceptance_id ON risk_acceptance_control_links (risk_acceptance_id);
CREATE INDEX IF NOT EXISTS ix_risk_acceptance_control_links_tenant_id ON risk_acceptance_control_links (tenant_id);
ALTER TABLE risk_acceptance_control_links ENABLE ROW LEVEL SECURITY;
ALTER TABLE risk_acceptance_control_links FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS risk_acceptance_control_links_tenant_isolation ON risk_acceptance_control_links;
CREATE POLICY risk_acceptance_control_links_tenant_isolation ON risk_acceptance_control_links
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
DROP POLICY IF EXISTS risk_acceptance_control_links_tenant_fail_closed ON risk_acceptance_control_links;
CREATE POLICY risk_acceptance_control_links_tenant_fail_closed ON risk_acceptance_control_links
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

-- risk_governance_attestations (ORM-only until now: api/db_models_governance_reporting.py GovernanceAttestation)
CREATE TABLE IF NOT EXISTS risk_governance_attestations (
	id VARCHAR(64) NOT NULL,
	report_id VARCHAR(64) NOT NULL,
	tenant_id VARCHAR(255) NOT NULL,
	attestor VARCHAR(255) NOT NULL,
	attestor_role VARCHAR(255),
	attestation_type VARCHAR(64) NOT NULL,
	attested_at VARCHAR(64) NOT NULL,
	attestation_statement TEXT NOT NULL,
	signature_hash VARCHAR(64) NOT NULL,
	schema_version VARCHAR(16) NOT NULL,
	actor_type VARCHAR(32) NOT NULL,
	created_at VARCHAR(64) NOT NULL,
	PRIMARY KEY (id)
);
CREATE INDEX IF NOT EXISTS ix_rg_attestation_tenant_report ON risk_governance_attestations (tenant_id, report_id);
CREATE INDEX IF NOT EXISTS ix_risk_governance_attestations_report_id ON risk_governance_attestations (report_id);
CREATE INDEX IF NOT EXISTS ix_risk_governance_attestations_tenant_id ON risk_governance_attestations (tenant_id);
ALTER TABLE risk_governance_attestations ENABLE ROW LEVEL SECURITY;
ALTER TABLE risk_governance_attestations FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS risk_governance_attestations_tenant_isolation ON risk_governance_attestations;
CREATE POLICY risk_governance_attestations_tenant_isolation ON risk_governance_attestations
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
DROP POLICY IF EXISTS risk_governance_attestations_tenant_fail_closed ON risk_governance_attestations;
CREATE POLICY risk_governance_attestations_tenant_fail_closed ON risk_governance_attestations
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

-- risk_governance_report_audits (ORM-only until now: api/db_models_governance_reporting.py GovernanceReportAudit)
CREATE TABLE IF NOT EXISTS risk_governance_report_audits (
	id VARCHAR(64) NOT NULL,
	report_id VARCHAR(64) NOT NULL,
	tenant_id VARCHAR(255) NOT NULL,
	event_type VARCHAR(64) NOT NULL,
	actor VARCHAR(255) NOT NULL,
	event_at VARCHAR(64) NOT NULL,
	details JSON,
	created_at VARCHAR(64) NOT NULL,
	PRIMARY KEY (id)
);
CREATE INDEX IF NOT EXISTS ix_rg_report_audit_tenant_report_event ON risk_governance_report_audits (tenant_id, report_id, event_at);
CREATE INDEX IF NOT EXISTS ix_risk_governance_report_audits_report_id ON risk_governance_report_audits (report_id);
CREATE INDEX IF NOT EXISTS ix_risk_governance_report_audits_tenant_id ON risk_governance_report_audits (tenant_id);
ALTER TABLE risk_governance_report_audits ENABLE ROW LEVEL SECURITY;
ALTER TABLE risk_governance_report_audits FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS risk_governance_report_audits_tenant_isolation ON risk_governance_report_audits;
CREATE POLICY risk_governance_report_audits_tenant_isolation ON risk_governance_report_audits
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
DROP POLICY IF EXISTS risk_governance_report_audits_tenant_fail_closed ON risk_governance_report_audits;
CREATE POLICY risk_governance_report_audits_tenant_fail_closed ON risk_governance_report_audits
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

-- risk_governance_reports (ORM-only until now: api/db_models_governance_reporting.py GovernanceReport)
CREATE TABLE IF NOT EXISTS risk_governance_reports (
	id VARCHAR(64) NOT NULL,
	tenant_id VARCHAR(255) NOT NULL,
	risk_acceptance_id VARCHAR(64) NOT NULL,
	report_version INTEGER NOT NULL,
	generated_at VARCHAR(64) NOT NULL,
	generated_by VARCHAR(255) NOT NULL,
	report_hash VARCHAR(64) NOT NULL,
	manifest_hash VARCHAR(64),
	schema_version VARCHAR(16) NOT NULL,
	snapshot_timestamp VARCHAR(64),
	status VARCHAR(32) NOT NULL,
	created_at VARCHAR(64) NOT NULL,
	PRIMARY KEY (id)
);
CREATE INDEX IF NOT EXISTS ix_rg_report_tenant_ra ON risk_governance_reports (tenant_id, risk_acceptance_id);
CREATE INDEX IF NOT EXISTS ix_rg_report_tenant_status ON risk_governance_reports (tenant_id, status);
CREATE INDEX IF NOT EXISTS ix_risk_governance_reports_risk_acceptance_id ON risk_governance_reports (risk_acceptance_id);
CREATE INDEX IF NOT EXISTS ix_risk_governance_reports_tenant_id ON risk_governance_reports (tenant_id);
ALTER TABLE risk_governance_reports ENABLE ROW LEVEL SECURITY;
ALTER TABLE risk_governance_reports FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS risk_governance_reports_tenant_isolation ON risk_governance_reports;
CREATE POLICY risk_governance_reports_tenant_isolation ON risk_governance_reports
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
DROP POLICY IF EXISTS risk_governance_reports_tenant_fail_closed ON risk_governance_reports;
CREATE POLICY risk_governance_reports_tenant_fail_closed ON risk_governance_reports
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

SET LOCAL lock_timeout TO DEFAULT;

