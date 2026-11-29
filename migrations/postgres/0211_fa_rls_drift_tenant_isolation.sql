-- Migration 0211: FG-FA-RLS-DRIFT-001 — field-assessment tenant RLS, fresh and
-- incremental databases alike.
--
-- Thirty-one fa_* tables, created by migrations 0123-0203, carry tenant_id but
-- have no RLS statement of their own. They relied on the catalog loops in 0094
-- and 0095 (ENABLE + FORCE on every fa_* table that exists at that moment) and
-- 0111 (a tenant_isolation policy on every fa_* table with tenant_id). Those
-- loops only see tables that already exist when they run:
--
--   fresh database (init_db: ORM create_all of every model, then migrations):
--     the 29 ORM-modelled tables exist before 0094, so they are enabled,
--     forced and get the 0111 policy. The two SQL-only tables
--     (fa_scan_authorizations 0200, fa_customer_authorization_receipts 0203)
--     have no RLS.
--   incrementally upgraded database (production): the loops ran long before
--     0123-0203 created these tables, so all 31 have no RLS at all.
--
-- On an incrementally upgraded database the runtime role reads and writes
-- every tenant's rows on these tables; isolation rests on application query
-- filters only. Verified in production (FG-PRODUCTION-RLS-PROOF-001, before
-- 0210/0211): relrowsecurity = false and no policy on all 31.
--
-- Six further fa_* tables have the same construction-order dependency but are
-- protected in production (preventive repair, not a production omission):
-- fa_connector_schedules, fa_drift_alerts, fa_drift_baselines,
-- fa_evidence_lifecycle_events, fa_evidence_provenance, fa_legal_holds. They
-- have no CREATE TABLE migration; only the ORM creates them, so they are
-- protected only when create_all ran before the loops (every deploy so far).
-- A database migrated before the application first starts has them without
-- RLS. Their existing policy is replaced by the same rule (the only difference
-- is that a whitespace-only context no longer matches) plus the guard.
--
-- This migration states the protection explicitly for all 37 tables, so both
-- paths end with the same state:
--
--   ENABLE + FORCE ROW LEVEL SECURITY (FORCE matches the sibling fa_* tables
--   and the fresh path; the runtime role is not the owner either way).
--   <table>_tenant_isolation  PERMISSIVE FOR ALL, USING = WITH CHECK
--   <table>_tenant_fail_closed RESTRICTIVE FOR ALL, same expression
--
-- with the 0210 rule: a row is visible or writable only when app.tenant_id is a
-- non-blank value equal to the row's tenant_id. Missing, empty,
-- whitespace-only, unknown or malformed context matches no row. There is no
-- NULL-tenant (tenant_id is NOT NULL on all 37), empty-context or
-- administrative wildcard. The restrictive guard keeps a later permissive
-- policy from widening access. WITH CHECK denies cross-tenant writes and moving
-- a row to another tenant.
--
-- Indirect ownership: four tables reference other tenant-owned rows, by
-- foreign keys that PostgreSQL checks without RLS (on the incremental path all
-- of them; on the fresh path the ORM declares only the receipt/authorization
-- ones). The restrictive guard's WITH CHECK additionally requires each
-- referenced row to belong to the row's tenant, so a tenant cannot attach its
-- rows to another tenant's objects:
--   fa_customer_authorization_receipts  engagement
--   fa_scan_authorizations              engagement; receipt (same engagement)
--   fa_scan_evidence_envelopes          engagement; scan result,
--                                       authorization, receipt (when set)
--   fa_evidence_custody_events          envelope (evidence_id)
-- The sub-selects themselves run under the caller's RLS on the referenced
-- tables.
--
-- The fresh path's 0111 loop policy (<table>_tenant_isolation, which accepted
-- an empty-but-not-NULL context against an empty tenant_id) is replaced under
-- the same name.
--
-- Not changed: columns, types, ownership, grants, functions, data, indexes and
-- every other table. Every application path that reads or writes these tables
-- binds the authenticated tenant per transaction (api.db.tenant_session), see
-- docs/security/FG_FA_RLS_DRIFT_001.md.
--
-- Locking: ALTER TABLE ... ROW LEVEL SECURITY and DROP/CREATE POLICY take a
-- short ACCESS EXCLUSIVE lock per table, in the alphabetical order below.
-- lock_timeout bounds each wait, so a busy table fails the migration instead of
-- queueing traffic behind it, and the transaction rolls back unchanged.
--
-- Rollback: forward-only. Removing these policies re-opens cross-tenant access.
SET LOCAL lock_timeout = '5s';

-- fa_connector_schedules (created by the ORM; no CREATE TABLE migration; preventive)
ALTER TABLE fa_connector_schedules ENABLE ROW LEVEL SECURITY;
ALTER TABLE fa_connector_schedules FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS fa_connector_schedules_tenant_isolation ON fa_connector_schedules;
CREATE POLICY fa_connector_schedules_tenant_isolation ON fa_connector_schedules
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
DROP POLICY IF EXISTS fa_connector_schedules_tenant_fail_closed ON fa_connector_schedules;
CREATE POLICY fa_connector_schedules_tenant_fail_closed ON fa_connector_schedules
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

-- fa_control_effectiveness (created by 0133)
ALTER TABLE fa_control_effectiveness ENABLE ROW LEVEL SECURITY;
ALTER TABLE fa_control_effectiveness FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS fa_control_effectiveness_tenant_isolation ON fa_control_effectiveness;
CREATE POLICY fa_control_effectiveness_tenant_isolation ON fa_control_effectiveness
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
DROP POLICY IF EXISTS fa_control_effectiveness_tenant_fail_closed ON fa_control_effectiveness;
CREATE POLICY fa_control_effectiveness_tenant_fail_closed ON fa_control_effectiveness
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

-- fa_control_effectiveness_history (created by 0133)
ALTER TABLE fa_control_effectiveness_history ENABLE ROW LEVEL SECURITY;
ALTER TABLE fa_control_effectiveness_history FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS fa_control_effectiveness_history_tenant_isolation ON fa_control_effectiveness_history;
CREATE POLICY fa_control_effectiveness_history_tenant_isolation ON fa_control_effectiveness_history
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
DROP POLICY IF EXISTS fa_control_effectiveness_history_tenant_fail_closed ON fa_control_effectiveness_history;
CREATE POLICY fa_control_effectiveness_history_tenant_fail_closed ON fa_control_effectiveness_history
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

-- fa_control_ranking (created by 0134)
ALTER TABLE fa_control_ranking ENABLE ROW LEVEL SECURITY;
ALTER TABLE fa_control_ranking FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS fa_control_ranking_tenant_isolation ON fa_control_ranking;
CREATE POLICY fa_control_ranking_tenant_isolation ON fa_control_ranking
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
DROP POLICY IF EXISTS fa_control_ranking_tenant_fail_closed ON fa_control_ranking;
CREATE POLICY fa_control_ranking_tenant_fail_closed ON fa_control_ranking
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

-- fa_customer_authorization_receipts (created by 0203)
ALTER TABLE fa_customer_authorization_receipts ENABLE ROW LEVEL SECURITY;
ALTER TABLE fa_customer_authorization_receipts FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS fa_customer_authorization_receipts_tenant_isolation ON fa_customer_authorization_receipts;
CREATE POLICY fa_customer_authorization_receipts_tenant_isolation ON fa_customer_authorization_receipts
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
DROP POLICY IF EXISTS fa_customer_authorization_receipts_tenant_fail_closed ON fa_customer_authorization_receipts;
CREATE POLICY fa_customer_authorization_receipts_tenant_fail_closed ON fa_customer_authorization_receipts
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
            WHERE e.id = fa_customer_authorization_receipts.engagement_id
              AND e.tenant_id = fa_customer_authorization_receipts.tenant_id
        )
    );

-- fa_drift_alerts (created by the ORM; no CREATE TABLE migration; preventive)
ALTER TABLE fa_drift_alerts ENABLE ROW LEVEL SECURITY;
ALTER TABLE fa_drift_alerts FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS fa_drift_alerts_tenant_isolation ON fa_drift_alerts;
CREATE POLICY fa_drift_alerts_tenant_isolation ON fa_drift_alerts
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
DROP POLICY IF EXISTS fa_drift_alerts_tenant_fail_closed ON fa_drift_alerts;
CREATE POLICY fa_drift_alerts_tenant_fail_closed ON fa_drift_alerts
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

-- fa_drift_baselines (created by the ORM; no CREATE TABLE migration; preventive)
ALTER TABLE fa_drift_baselines ENABLE ROW LEVEL SECURITY;
ALTER TABLE fa_drift_baselines FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS fa_drift_baselines_tenant_isolation ON fa_drift_baselines;
CREATE POLICY fa_drift_baselines_tenant_isolation ON fa_drift_baselines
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
DROP POLICY IF EXISTS fa_drift_baselines_tenant_fail_closed ON fa_drift_baselines;
CREATE POLICY fa_drift_baselines_tenant_fail_closed ON fa_drift_baselines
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

-- fa_evidence (created by 0123)
ALTER TABLE fa_evidence ENABLE ROW LEVEL SECURITY;
ALTER TABLE fa_evidence FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS fa_evidence_tenant_isolation ON fa_evidence;
CREATE POLICY fa_evidence_tenant_isolation ON fa_evidence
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
DROP POLICY IF EXISTS fa_evidence_tenant_fail_closed ON fa_evidence;
CREATE POLICY fa_evidence_tenant_fail_closed ON fa_evidence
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

-- fa_evidence_audit_events (created by 0123)
ALTER TABLE fa_evidence_audit_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE fa_evidence_audit_events FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS fa_evidence_audit_events_tenant_isolation ON fa_evidence_audit_events;
CREATE POLICY fa_evidence_audit_events_tenant_isolation ON fa_evidence_audit_events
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
DROP POLICY IF EXISTS fa_evidence_audit_events_tenant_fail_closed ON fa_evidence_audit_events;
CREATE POLICY fa_evidence_audit_events_tenant_fail_closed ON fa_evidence_audit_events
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

-- fa_evidence_control_links (created by 0129)
ALTER TABLE fa_evidence_control_links ENABLE ROW LEVEL SECURITY;
ALTER TABLE fa_evidence_control_links FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS fa_evidence_control_links_tenant_isolation ON fa_evidence_control_links;
CREATE POLICY fa_evidence_control_links_tenant_isolation ON fa_evidence_control_links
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
DROP POLICY IF EXISTS fa_evidence_control_links_tenant_fail_closed ON fa_evidence_control_links;
CREATE POLICY fa_evidence_control_links_tenant_fail_closed ON fa_evidence_control_links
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

-- fa_evidence_custody_events (created by 0201)
ALTER TABLE fa_evidence_custody_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE fa_evidence_custody_events FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS fa_evidence_custody_events_tenant_isolation ON fa_evidence_custody_events;
CREATE POLICY fa_evidence_custody_events_tenant_isolation ON fa_evidence_custody_events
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
DROP POLICY IF EXISTS fa_evidence_custody_events_tenant_fail_closed ON fa_evidence_custody_events;
CREATE POLICY fa_evidence_custody_events_tenant_fail_closed ON fa_evidence_custody_events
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
            SELECT 1 FROM fa_scan_evidence_envelopes env
            WHERE env.id = fa_evidence_custody_events.evidence_id
              AND env.tenant_id = fa_evidence_custody_events.tenant_id
        )
    );

-- fa_evidence_freshness_records (created by 0131)
ALTER TABLE fa_evidence_freshness_records ENABLE ROW LEVEL SECURITY;
ALTER TABLE fa_evidence_freshness_records FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS fa_evidence_freshness_records_tenant_isolation ON fa_evidence_freshness_records;
CREATE POLICY fa_evidence_freshness_records_tenant_isolation ON fa_evidence_freshness_records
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
DROP POLICY IF EXISTS fa_evidence_freshness_records_tenant_fail_closed ON fa_evidence_freshness_records;
CREATE POLICY fa_evidence_freshness_records_tenant_fail_closed ON fa_evidence_freshness_records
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

-- fa_evidence_lifecycle_events (created by the ORM; no CREATE TABLE migration; preventive)
ALTER TABLE fa_evidence_lifecycle_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE fa_evidence_lifecycle_events FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS fa_evidence_lifecycle_events_tenant_isolation ON fa_evidence_lifecycle_events;
CREATE POLICY fa_evidence_lifecycle_events_tenant_isolation ON fa_evidence_lifecycle_events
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
DROP POLICY IF EXISTS fa_evidence_lifecycle_events_tenant_fail_closed ON fa_evidence_lifecycle_events;
CREATE POLICY fa_evidence_lifecycle_events_tenant_fail_closed ON fa_evidence_lifecycle_events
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

-- fa_evidence_ownership (created by 0123)
ALTER TABLE fa_evidence_ownership ENABLE ROW LEVEL SECURITY;
ALTER TABLE fa_evidence_ownership FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS fa_evidence_ownership_tenant_isolation ON fa_evidence_ownership;
CREATE POLICY fa_evidence_ownership_tenant_isolation ON fa_evidence_ownership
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
DROP POLICY IF EXISTS fa_evidence_ownership_tenant_fail_closed ON fa_evidence_ownership;
CREATE POLICY fa_evidence_ownership_tenant_fail_closed ON fa_evidence_ownership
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

-- fa_evidence_provenance (created by the ORM; no CREATE TABLE migration; preventive)
ALTER TABLE fa_evidence_provenance ENABLE ROW LEVEL SECURITY;
ALTER TABLE fa_evidence_provenance FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS fa_evidence_provenance_tenant_isolation ON fa_evidence_provenance;
CREATE POLICY fa_evidence_provenance_tenant_isolation ON fa_evidence_provenance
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
DROP POLICY IF EXISTS fa_evidence_provenance_tenant_fail_closed ON fa_evidence_provenance;
CREATE POLICY fa_evidence_provenance_tenant_fail_closed ON fa_evidence_provenance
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

-- fa_evidence_relationships (created by 0123)
ALTER TABLE fa_evidence_relationships ENABLE ROW LEVEL SECURITY;
ALTER TABLE fa_evidence_relationships FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS fa_evidence_relationships_tenant_isolation ON fa_evidence_relationships;
CREATE POLICY fa_evidence_relationships_tenant_isolation ON fa_evidence_relationships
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
DROP POLICY IF EXISTS fa_evidence_relationships_tenant_fail_closed ON fa_evidence_relationships;
CREATE POLICY fa_evidence_relationships_tenant_fail_closed ON fa_evidence_relationships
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

-- fa_evidence_risk_links (created by 0129)
ALTER TABLE fa_evidence_risk_links ENABLE ROW LEVEL SECURITY;
ALTER TABLE fa_evidence_risk_links FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS fa_evidence_risk_links_tenant_isolation ON fa_evidence_risk_links;
CREATE POLICY fa_evidence_risk_links_tenant_isolation ON fa_evidence_risk_links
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
DROP POLICY IF EXISTS fa_evidence_risk_links_tenant_fail_closed ON fa_evidence_risk_links;
CREATE POLICY fa_evidence_risk_links_tenant_fail_closed ON fa_evidence_risk_links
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

-- fa_evidence_trust_events (created by 0123)
ALTER TABLE fa_evidence_trust_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE fa_evidence_trust_events FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS fa_evidence_trust_events_tenant_isolation ON fa_evidence_trust_events;
CREATE POLICY fa_evidence_trust_events_tenant_isolation ON fa_evidence_trust_events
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
DROP POLICY IF EXISTS fa_evidence_trust_events_tenant_fail_closed ON fa_evidence_trust_events;
CREATE POLICY fa_evidence_trust_events_tenant_fail_closed ON fa_evidence_trust_events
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

-- fa_freshness_daily_snapshots (created by 0132)
ALTER TABLE fa_freshness_daily_snapshots ENABLE ROW LEVEL SECURITY;
ALTER TABLE fa_freshness_daily_snapshots FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS fa_freshness_daily_snapshots_tenant_isolation ON fa_freshness_daily_snapshots;
CREATE POLICY fa_freshness_daily_snapshots_tenant_isolation ON fa_freshness_daily_snapshots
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
DROP POLICY IF EXISTS fa_freshness_daily_snapshots_tenant_fail_closed ON fa_freshness_daily_snapshots;
CREATE POLICY fa_freshness_daily_snapshots_tenant_fail_closed ON fa_freshness_daily_snapshots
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

-- fa_freshness_exceptions (created by 0131)
ALTER TABLE fa_freshness_exceptions ENABLE ROW LEVEL SECURITY;
ALTER TABLE fa_freshness_exceptions FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS fa_freshness_exceptions_tenant_isolation ON fa_freshness_exceptions;
CREATE POLICY fa_freshness_exceptions_tenant_isolation ON fa_freshness_exceptions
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
DROP POLICY IF EXISTS fa_freshness_exceptions_tenant_fail_closed ON fa_freshness_exceptions;
CREATE POLICY fa_freshness_exceptions_tenant_fail_closed ON fa_freshness_exceptions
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

-- fa_freshness_policies (created by 0131)
ALTER TABLE fa_freshness_policies ENABLE ROW LEVEL SECURITY;
ALTER TABLE fa_freshness_policies FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS fa_freshness_policies_tenant_isolation ON fa_freshness_policies;
CREATE POLICY fa_freshness_policies_tenant_isolation ON fa_freshness_policies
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
DROP POLICY IF EXISTS fa_freshness_policies_tenant_fail_closed ON fa_freshness_policies;
CREATE POLICY fa_freshness_policies_tenant_fail_closed ON fa_freshness_policies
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

-- fa_freshness_score_snapshots (created by 0132)
ALTER TABLE fa_freshness_score_snapshots ENABLE ROW LEVEL SECURITY;
ALTER TABLE fa_freshness_score_snapshots FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS fa_freshness_score_snapshots_tenant_isolation ON fa_freshness_score_snapshots;
CREATE POLICY fa_freshness_score_snapshots_tenant_isolation ON fa_freshness_score_snapshots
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
DROP POLICY IF EXISTS fa_freshness_score_snapshots_tenant_fail_closed ON fa_freshness_score_snapshots;
CREATE POLICY fa_freshness_score_snapshots_tenant_fail_closed ON fa_freshness_score_snapshots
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

-- fa_freshness_trend_snapshots (created by 0132)
ALTER TABLE fa_freshness_trend_snapshots ENABLE ROW LEVEL SECURITY;
ALTER TABLE fa_freshness_trend_snapshots FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS fa_freshness_trend_snapshots_tenant_isolation ON fa_freshness_trend_snapshots;
CREATE POLICY fa_freshness_trend_snapshots_tenant_isolation ON fa_freshness_trend_snapshots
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
DROP POLICY IF EXISTS fa_freshness_trend_snapshots_tenant_fail_closed ON fa_freshness_trend_snapshots;
CREATE POLICY fa_freshness_trend_snapshots_tenant_fail_closed ON fa_freshness_trend_snapshots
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

-- fa_governance_chain_events (created by 0136)
ALTER TABLE fa_governance_chain_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE fa_governance_chain_events FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS fa_governance_chain_events_tenant_isolation ON fa_governance_chain_events;
CREATE POLICY fa_governance_chain_events_tenant_isolation ON fa_governance_chain_events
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
DROP POLICY IF EXISTS fa_governance_chain_events_tenant_fail_closed ON fa_governance_chain_events;
CREATE POLICY fa_governance_chain_events_tenant_fail_closed ON fa_governance_chain_events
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

-- fa_governance_chain_executions (created by 0136)
ALTER TABLE fa_governance_chain_executions ENABLE ROW LEVEL SECURITY;
ALTER TABLE fa_governance_chain_executions FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS fa_governance_chain_executions_tenant_isolation ON fa_governance_chain_executions;
CREATE POLICY fa_governance_chain_executions_tenant_isolation ON fa_governance_chain_executions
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
DROP POLICY IF EXISTS fa_governance_chain_executions_tenant_fail_closed ON fa_governance_chain_executions;
CREATE POLICY fa_governance_chain_executions_tenant_fail_closed ON fa_governance_chain_executions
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

-- fa_governance_health_snapshots (created by 0136)
ALTER TABLE fa_governance_health_snapshots ENABLE ROW LEVEL SECURITY;
ALTER TABLE fa_governance_health_snapshots FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS fa_governance_health_snapshots_tenant_isolation ON fa_governance_health_snapshots;
CREATE POLICY fa_governance_health_snapshots_tenant_isolation ON fa_governance_health_snapshots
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
DROP POLICY IF EXISTS fa_governance_health_snapshots_tenant_fail_closed ON fa_governance_health_snapshots;
CREATE POLICY fa_governance_health_snapshots_tenant_fail_closed ON fa_governance_health_snapshots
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

-- fa_legal_holds (created by the ORM; no CREATE TABLE migration; preventive)
ALTER TABLE fa_legal_holds ENABLE ROW LEVEL SECURITY;
ALTER TABLE fa_legal_holds FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS fa_legal_holds_tenant_isolation ON fa_legal_holds;
CREATE POLICY fa_legal_holds_tenant_isolation ON fa_legal_holds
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
DROP POLICY IF EXISTS fa_legal_holds_tenant_fail_closed ON fa_legal_holds;
CREATE POLICY fa_legal_holds_tenant_fail_closed ON fa_legal_holds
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

-- fa_remediation_learning (created by 0135)
ALTER TABLE fa_remediation_learning ENABLE ROW LEVEL SECURITY;
ALTER TABLE fa_remediation_learning FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS fa_remediation_learning_tenant_isolation ON fa_remediation_learning;
CREATE POLICY fa_remediation_learning_tenant_isolation ON fa_remediation_learning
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
DROP POLICY IF EXISTS fa_remediation_learning_tenant_fail_closed ON fa_remediation_learning;
CREATE POLICY fa_remediation_learning_tenant_fail_closed ON fa_remediation_learning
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

-- fa_remediation_outcome (created by 0135)
ALTER TABLE fa_remediation_outcome ENABLE ROW LEVEL SECURITY;
ALTER TABLE fa_remediation_outcome FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS fa_remediation_outcome_tenant_isolation ON fa_remediation_outcome;
CREATE POLICY fa_remediation_outcome_tenant_isolation ON fa_remediation_outcome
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
DROP POLICY IF EXISTS fa_remediation_outcome_tenant_fail_closed ON fa_remediation_outcome;
CREATE POLICY fa_remediation_outcome_tenant_fail_closed ON fa_remediation_outcome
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

-- fa_remediation_pattern (created by 0135)
ALTER TABLE fa_remediation_pattern ENABLE ROW LEVEL SECURITY;
ALTER TABLE fa_remediation_pattern FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS fa_remediation_pattern_tenant_isolation ON fa_remediation_pattern;
CREATE POLICY fa_remediation_pattern_tenant_isolation ON fa_remediation_pattern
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
DROP POLICY IF EXISTS fa_remediation_pattern_tenant_fail_closed ON fa_remediation_pattern;
CREATE POLICY fa_remediation_pattern_tenant_fail_closed ON fa_remediation_pattern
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

-- fa_remediation_persistence (created by 0135)
ALTER TABLE fa_remediation_persistence ENABLE ROW LEVEL SECURITY;
ALTER TABLE fa_remediation_persistence FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS fa_remediation_persistence_tenant_isolation ON fa_remediation_persistence;
CREATE POLICY fa_remediation_persistence_tenant_isolation ON fa_remediation_persistence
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
DROP POLICY IF EXISTS fa_remediation_persistence_tenant_fail_closed ON fa_remediation_persistence;
CREATE POLICY fa_remediation_persistence_tenant_fail_closed ON fa_remediation_persistence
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

-- fa_scan_authorizations (created by 0200)
ALTER TABLE fa_scan_authorizations ENABLE ROW LEVEL SECURITY;
ALTER TABLE fa_scan_authorizations FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS fa_scan_authorizations_tenant_isolation ON fa_scan_authorizations;
CREATE POLICY fa_scan_authorizations_tenant_isolation ON fa_scan_authorizations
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
DROP POLICY IF EXISTS fa_scan_authorizations_tenant_fail_closed ON fa_scan_authorizations;
CREATE POLICY fa_scan_authorizations_tenant_fail_closed ON fa_scan_authorizations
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
            WHERE e.id = fa_scan_authorizations.engagement_id
              AND e.tenant_id = fa_scan_authorizations.tenant_id
        )
        AND (
            fa_scan_authorizations.customer_receipt_id IS NULL
            OR EXISTS (
                SELECT 1 FROM fa_customer_authorization_receipts r
                WHERE r.id = fa_scan_authorizations.customer_receipt_id
                  AND r.tenant_id = fa_scan_authorizations.tenant_id
                  AND r.engagement_id = fa_scan_authorizations.engagement_id
            )
        )
    );

-- fa_scan_evidence_envelopes (created by 0201)
ALTER TABLE fa_scan_evidence_envelopes ENABLE ROW LEVEL SECURITY;
ALTER TABLE fa_scan_evidence_envelopes FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS fa_scan_evidence_envelopes_tenant_isolation ON fa_scan_evidence_envelopes;
CREATE POLICY fa_scan_evidence_envelopes_tenant_isolation ON fa_scan_evidence_envelopes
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
DROP POLICY IF EXISTS fa_scan_evidence_envelopes_tenant_fail_closed ON fa_scan_evidence_envelopes;
CREATE POLICY fa_scan_evidence_envelopes_tenant_fail_closed ON fa_scan_evidence_envelopes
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
            WHERE e.id = fa_scan_evidence_envelopes.engagement_id
              AND e.tenant_id = fa_scan_evidence_envelopes.tenant_id
        )
        AND (
            fa_scan_evidence_envelopes.scan_result_id IS NULL
            OR EXISTS (
                SELECT 1 FROM fa_scan_results sr
                WHERE sr.id = fa_scan_evidence_envelopes.scan_result_id
                  AND sr.tenant_id = fa_scan_evidence_envelopes.tenant_id
            )
        )
        AND (
            fa_scan_evidence_envelopes.authorization_ref IS NULL
            OR EXISTS (
                SELECT 1 FROM fa_scan_authorizations sa
                WHERE sa.id::text = fa_scan_evidence_envelopes.authorization_ref::text
                  AND sa.tenant_id = fa_scan_evidence_envelopes.tenant_id
            )
        )
        AND (
            fa_scan_evidence_envelopes.customer_receipt_id IS NULL
            OR EXISTS (
                SELECT 1 FROM fa_customer_authorization_receipts r
                WHERE r.id::text = fa_scan_evidence_envelopes.customer_receipt_id::text
                  AND r.tenant_id = fa_scan_evidence_envelopes.tenant_id
            )
        )
    );

-- fa_verification_request_audits (created by 0130)
ALTER TABLE fa_verification_request_audits ENABLE ROW LEVEL SECURITY;
ALTER TABLE fa_verification_request_audits FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS fa_verification_request_audits_tenant_isolation ON fa_verification_request_audits;
CREATE POLICY fa_verification_request_audits_tenant_isolation ON fa_verification_request_audits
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
DROP POLICY IF EXISTS fa_verification_request_audits_tenant_fail_closed ON fa_verification_request_audits;
CREATE POLICY fa_verification_request_audits_tenant_fail_closed ON fa_verification_request_audits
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

-- fa_verification_requests (created by 0130)
ALTER TABLE fa_verification_requests ENABLE ROW LEVEL SECURITY;
ALTER TABLE fa_verification_requests FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS fa_verification_requests_tenant_isolation ON fa_verification_requests;
CREATE POLICY fa_verification_requests_tenant_isolation ON fa_verification_requests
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
DROP POLICY IF EXISTS fa_verification_requests_tenant_fail_closed ON fa_verification_requests;
CREATE POLICY fa_verification_requests_tenant_fail_closed ON fa_verification_requests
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

-- fa_verification_results (created by 0130)
ALTER TABLE fa_verification_results ENABLE ROW LEVEL SECURITY;
ALTER TABLE fa_verification_results FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS fa_verification_results_tenant_isolation ON fa_verification_results;
CREATE POLICY fa_verification_results_tenant_isolation ON fa_verification_results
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
DROP POLICY IF EXISTS fa_verification_results_tenant_fail_closed ON fa_verification_results;
CREATE POLICY fa_verification_results_tenant_fail_closed ON fa_verification_results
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

-- fa_verifications (created by 0129)
ALTER TABLE fa_verifications ENABLE ROW LEVEL SECURITY;
ALTER TABLE fa_verifications FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS fa_verifications_tenant_isolation ON fa_verifications;
CREATE POLICY fa_verifications_tenant_isolation ON fa_verifications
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
DROP POLICY IF EXISTS fa_verifications_tenant_fail_closed ON fa_verifications;
CREATE POLICY fa_verifications_tenant_fail_closed ON fa_verifications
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
