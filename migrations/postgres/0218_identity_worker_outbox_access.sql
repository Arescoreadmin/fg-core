-- Migration 0218: FG-C1-IDENTITY-WORKER-RESTRICTED-ROLE-001 (C1-GAP-0035) —
-- worker-only access to identity_projection_outbox for a restricted role.
--
-- Incident FG-PRODUCTION-DEPLOYMENT-INCIDENT-001 found the identity projection
-- worker connected as the database owner (`postgres`). It worked only because
-- the owner bypasses row-level security: identity_projection_outbox has
-- ENABLE + FORCE RLS and a single tenant policy (0184), and the worker never
-- binds app.tenant_id because it drains the outbox for every tenant. A
-- restricted role would therefore see zero rows and silently project nothing.
--
-- This migration states the worker's access explicitly so the worker can run
-- on a dedicated restricted role (fg_identity_worker, provisioned by the
-- operator with scripts/postgres/provision_identity_worker_role.sql):
--
--   identity_projection_outbox_worker_select  FOR SELECT
--   identity_projection_outbox_worker_update  FOR UPDATE (USING + WITH CHECK)
--
-- Both are PERMISSIVE and bound to the session identity
-- (current_user = 'fg_identity_worker'). They do not reference the role
-- object, so the migration does not need CREATEROLE, does not fail when the
-- role is absent, and yields the same catalog on every database. Before the
-- role is provisioned no session matches, so nothing changes.
--
-- What the policies do NOT grant (privileges, not policy, are the boundary):
--   * no INSERT or DELETE policy for the worker, so it can never add or
--     remove outbox rows even if a privilege were granted by mistake;
--   * which columns the worker may UPDATE is set by the column-level grant in
--     the provisioning script (status, attempt_count, next_attempt_at,
--     last_error_code, processed_at); tenant_id, roles, provider_subject,
--     principal_id, membership_id and projection_revision stay immutable;
--   * the runtime role (fg_app) is unaffected: its sessions never match the
--     predicate, so it stays bound to app.tenant_id by the 0184 policy.
--
-- tools/ci/check_core_rls.py registers these two policies as the only
-- role-bound policies in the schema; any other policy keyed on the session
-- identity fails CI. Forward-only and idempotent: DROP POLICY IF EXISTS then
-- CREATE POLICY. 0184 is unchanged.

DROP POLICY IF EXISTS identity_projection_outbox_worker_select
    ON identity_projection_outbox;
CREATE POLICY identity_projection_outbox_worker_select
    ON identity_projection_outbox
    AS PERMISSIVE
    FOR SELECT
    USING (current_user = 'fg_identity_worker');

DROP POLICY IF EXISTS identity_projection_outbox_worker_update
    ON identity_projection_outbox;
CREATE POLICY identity_projection_outbox_worker_update
    ON identity_projection_outbox
    AS PERMISSIVE
    FOR UPDATE
    USING (current_user = 'fg_identity_worker')
    WITH CHECK (current_user = 'fg_identity_worker');

-- Schema compatibility (0214 contract): 0218 adds two policies that match no
-- session except fg_identity_worker, so the runtime and every artifact
-- compatible with 0217 (head 0214 or later) is unaffected and remains
-- compatible with it.
INSERT INTO public.schema_compatibility (version, min_artifact_head)
VALUES ('0218', '0214') ON CONFLICT (version) DO NOTHING;
