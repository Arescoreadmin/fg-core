-- Migration 0210: FG-RLS-FAIL-CLOSED-001 — fail-closed tenant RLS policies.
--
-- Replaces twelve tenant-isolation policies that granted access when the
-- tenant context was missing or empty, and the unconditional receipts policy:
--
--   0027  cp_commands_tenant_isolation        control_plane_commands
--   0027  cp_event_ledger_tenant_isolation    control_plane_event_ledger
--   0027  cp_heartbeats_tenant_isolation      control_plane_heartbeats
--   0027  cp_receipts_via_commands_isolation  control_plane_command_receipts
--   0139  fa_glr_tenant_isolation             fa_governance_learning_records
--   0139  fa_gla_tenant_isolation             fa_governance_learning_aggregates
--   0140  fa_grh_tenant_isolation             fa_governance_recommendation_history
--   0140  fa_gro_tenant_isolation             fa_governance_recommendation_outcomes
--   0140  fa_gaa_tenant_isolation             fa_governance_accuracy_aggregates
--   0140  fa_gpb_tenant_isolation             fa_governance_playbooks
--   0141  fa_god_tenant_isolation             fa_governance_optimization_decisions
--   0141  fa_goa_tenant_isolation             fa_governance_optimization_aggregates
--   0141  fa_gos_tenant_isolation             fa_governance_optimization_snapshots
--
-- Root cause: app.tenant_id is bound transaction-locally with
-- set_config(..., true). On a pooled connection that has bound it once,
-- current_setting('app.tenant_id', true) returns '' (not NULL) after the
-- commit or rollback, so "OR current_setting(...) = ''" exposed every tenant's
-- rows to any later transaction that did not bind a tenant. The 0027 policies
-- additionally allowed a NULL context, and the ledger policy let any tenant
-- read and write tenant-less (global) events. The receipts policy was
-- USING (true): every receipt of every tenant was readable and a receipt
-- could be written against any tenant's command.
--
-- New rule, identical for all thirteen tables: a row is visible or writable
-- only when the context is a non-blank value equal to the row's tenant
-- (receipts: equal to the tenant of the receipt's command). Missing, empty,
-- whitespace-only, unknown or malformed context matches no row. There is no
-- NULL-tenant, empty-context or administrative wildcard.
--
-- Each table gets the corrected permissive policy (same name as before) and a
-- RESTRICTIVE guard with the same expression, so a permissive policy added
-- later cannot widen access on these tables. Both policies carry WITH CHECK,
-- so INSERT and the new row of an UPDATE must also belong to the context
-- tenant (no cross-tenant writes, no moving a row to another tenant).
--
-- Fresh databases (ORM create_all before the 0094/0095 catalog loops, the CI
-- path) also carry a loop-generated <table>_tenant_isolation policy on the nine
-- governance tables that incrementally migrated databases (production) never
-- had. It is dropped so both construction paths end with exactly the same two
-- policies per table. It granted nothing the corrected policy does not.
--
-- Not changed: RLS enable/force state (the nine governance tables stay
-- forced, the four control-plane tables stay enabled), ownership, grants,
-- functions, data, and every other table. Tenant-less (global) ledger events
-- are no longer visible to the runtime role. Production has no tenant-less
-- credential that reaches them (FG_API_KEY is rejected in production).
--
-- Locking: DROP/CREATE POLICY takes a short ACCESS EXCLUSIVE lock per table.
-- lock_timeout bounds the wait so a busy table fails the migration instead of
-- queueing traffic behind it, and the transaction rolls back unchanged.
--
-- Rollback: forward-only. Re-creating the old policies would re-open the
-- cross-tenant exposure. See docs/security/FG_RLS_FAIL_CLOSED_001.md.

SET LOCAL lock_timeout = '5s';

-- control_plane_commands (policy from 0027)
DROP POLICY IF EXISTS cp_commands_tenant_isolation ON control_plane_commands;
CREATE POLICY cp_commands_tenant_isolation ON control_plane_commands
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
DROP POLICY IF EXISTS control_plane_commands_tenant_fail_closed ON control_plane_commands;
CREATE POLICY control_plane_commands_tenant_fail_closed ON control_plane_commands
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

-- control_plane_event_ledger (policy from 0027)
DROP POLICY IF EXISTS cp_event_ledger_tenant_isolation ON control_plane_event_ledger;
CREATE POLICY cp_event_ledger_tenant_isolation ON control_plane_event_ledger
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
DROP POLICY IF EXISTS control_plane_event_ledger_tenant_fail_closed ON control_plane_event_ledger;
CREATE POLICY control_plane_event_ledger_tenant_fail_closed ON control_plane_event_ledger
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

-- control_plane_heartbeats (policy from 0027)
DROP POLICY IF EXISTS cp_heartbeats_tenant_isolation ON control_plane_heartbeats;
CREATE POLICY cp_heartbeats_tenant_isolation ON control_plane_heartbeats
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
DROP POLICY IF EXISTS control_plane_heartbeats_tenant_fail_closed ON control_plane_heartbeats;
CREATE POLICY control_plane_heartbeats_tenant_fail_closed ON control_plane_heartbeats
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

-- control_plane_command_receipts (policy from 0027)
DROP POLICY IF EXISTS cp_receipts_via_commands_isolation ON control_plane_command_receipts;
CREATE POLICY cp_receipts_via_commands_isolation ON control_plane_command_receipts
    AS PERMISSIVE FOR ALL TO PUBLIC
    USING (
        EXISTS (
            SELECT 1 FROM control_plane_commands c
            WHERE c.command_id = control_plane_command_receipts.command_id
              AND NULLIF(btrim(current_setting('app.tenant_id', true)), '') IS NOT NULL
              AND c.tenant_id = current_setting('app.tenant_id', true)
        )
    )
    WITH CHECK (
        EXISTS (
            SELECT 1 FROM control_plane_commands c
            WHERE c.command_id = control_plane_command_receipts.command_id
              AND NULLIF(btrim(current_setting('app.tenant_id', true)), '') IS NOT NULL
              AND c.tenant_id = current_setting('app.tenant_id', true)
        )
    );
DROP POLICY IF EXISTS control_plane_command_receipts_tenant_fail_closed ON control_plane_command_receipts;
CREATE POLICY control_plane_command_receipts_tenant_fail_closed ON control_plane_command_receipts
    AS RESTRICTIVE FOR ALL TO PUBLIC
    USING (
        EXISTS (
            SELECT 1 FROM control_plane_commands c
            WHERE c.command_id = control_plane_command_receipts.command_id
              AND NULLIF(btrim(current_setting('app.tenant_id', true)), '') IS NOT NULL
              AND c.tenant_id = current_setting('app.tenant_id', true)
        )
    )
    WITH CHECK (
        EXISTS (
            SELECT 1 FROM control_plane_commands c
            WHERE c.command_id = control_plane_command_receipts.command_id
              AND NULLIF(btrim(current_setting('app.tenant_id', true)), '') IS NOT NULL
              AND c.tenant_id = current_setting('app.tenant_id', true)
        )
    );

-- fa_governance_learning_records (policy from 0139)
DROP POLICY IF EXISTS fa_governance_learning_records_tenant_isolation ON fa_governance_learning_records;
DROP POLICY IF EXISTS fa_glr_tenant_isolation ON fa_governance_learning_records;
CREATE POLICY fa_glr_tenant_isolation ON fa_governance_learning_records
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
DROP POLICY IF EXISTS fa_governance_learning_records_tenant_fail_closed ON fa_governance_learning_records;
CREATE POLICY fa_governance_learning_records_tenant_fail_closed ON fa_governance_learning_records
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

-- fa_governance_learning_aggregates (policy from 0139)
DROP POLICY IF EXISTS fa_governance_learning_aggregates_tenant_isolation ON fa_governance_learning_aggregates;
DROP POLICY IF EXISTS fa_gla_tenant_isolation ON fa_governance_learning_aggregates;
CREATE POLICY fa_gla_tenant_isolation ON fa_governance_learning_aggregates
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
DROP POLICY IF EXISTS fa_governance_learning_aggregates_tenant_fail_closed ON fa_governance_learning_aggregates;
CREATE POLICY fa_governance_learning_aggregates_tenant_fail_closed ON fa_governance_learning_aggregates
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

-- fa_governance_recommendation_history (policy from 0140)
DROP POLICY IF EXISTS fa_governance_recommendation_history_tenant_isolation ON fa_governance_recommendation_history;
DROP POLICY IF EXISTS fa_grh_tenant_isolation ON fa_governance_recommendation_history;
CREATE POLICY fa_grh_tenant_isolation ON fa_governance_recommendation_history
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
DROP POLICY IF EXISTS fa_governance_recommendation_history_tenant_fail_closed ON fa_governance_recommendation_history;
CREATE POLICY fa_governance_recommendation_history_tenant_fail_closed ON fa_governance_recommendation_history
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

-- fa_governance_recommendation_outcomes (policy from 0140)
DROP POLICY IF EXISTS fa_governance_recommendation_outcomes_tenant_isolation ON fa_governance_recommendation_outcomes;
DROP POLICY IF EXISTS fa_gro_tenant_isolation ON fa_governance_recommendation_outcomes;
CREATE POLICY fa_gro_tenant_isolation ON fa_governance_recommendation_outcomes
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
DROP POLICY IF EXISTS fa_governance_recommendation_outcomes_tenant_fail_closed ON fa_governance_recommendation_outcomes;
CREATE POLICY fa_governance_recommendation_outcomes_tenant_fail_closed ON fa_governance_recommendation_outcomes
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

-- fa_governance_accuracy_aggregates (policy from 0140)
DROP POLICY IF EXISTS fa_governance_accuracy_aggregates_tenant_isolation ON fa_governance_accuracy_aggregates;
DROP POLICY IF EXISTS fa_gaa_tenant_isolation ON fa_governance_accuracy_aggregates;
CREATE POLICY fa_gaa_tenant_isolation ON fa_governance_accuracy_aggregates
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
DROP POLICY IF EXISTS fa_governance_accuracy_aggregates_tenant_fail_closed ON fa_governance_accuracy_aggregates;
CREATE POLICY fa_governance_accuracy_aggregates_tenant_fail_closed ON fa_governance_accuracy_aggregates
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

-- fa_governance_playbooks (policy from 0140)
DROP POLICY IF EXISTS fa_governance_playbooks_tenant_isolation ON fa_governance_playbooks;
DROP POLICY IF EXISTS fa_gpb_tenant_isolation ON fa_governance_playbooks;
CREATE POLICY fa_gpb_tenant_isolation ON fa_governance_playbooks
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
DROP POLICY IF EXISTS fa_governance_playbooks_tenant_fail_closed ON fa_governance_playbooks;
CREATE POLICY fa_governance_playbooks_tenant_fail_closed ON fa_governance_playbooks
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

-- fa_governance_optimization_decisions (policy from 0141)
DROP POLICY IF EXISTS fa_governance_optimization_decisions_tenant_isolation ON fa_governance_optimization_decisions;
DROP POLICY IF EXISTS fa_god_tenant_isolation ON fa_governance_optimization_decisions;
CREATE POLICY fa_god_tenant_isolation ON fa_governance_optimization_decisions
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
DROP POLICY IF EXISTS fa_governance_optimization_decisions_tenant_fail_closed ON fa_governance_optimization_decisions;
CREATE POLICY fa_governance_optimization_decisions_tenant_fail_closed ON fa_governance_optimization_decisions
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

-- fa_governance_optimization_aggregates (policy from 0141)
DROP POLICY IF EXISTS fa_governance_optimization_aggregates_tenant_isolation ON fa_governance_optimization_aggregates;
DROP POLICY IF EXISTS fa_goa_tenant_isolation ON fa_governance_optimization_aggregates;
CREATE POLICY fa_goa_tenant_isolation ON fa_governance_optimization_aggregates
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
DROP POLICY IF EXISTS fa_governance_optimization_aggregates_tenant_fail_closed ON fa_governance_optimization_aggregates;
CREATE POLICY fa_governance_optimization_aggregates_tenant_fail_closed ON fa_governance_optimization_aggregates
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

-- fa_governance_optimization_snapshots (policy from 0141)
DROP POLICY IF EXISTS fa_governance_optimization_snapshots_tenant_isolation ON fa_governance_optimization_snapshots;
DROP POLICY IF EXISTS fa_gos_tenant_isolation ON fa_governance_optimization_snapshots;
CREATE POLICY fa_gos_tenant_isolation ON fa_governance_optimization_snapshots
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
DROP POLICY IF EXISTS fa_governance_optimization_snapshots_tenant_fail_closed ON fa_governance_optimization_snapshots;
CREATE POLICY fa_governance_optimization_snapshots_tenant_fail_closed ON fa_governance_optimization_snapshots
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
