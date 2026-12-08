-- Migration 0217: FG-C1-PORTAL-GOVERNED-DELIVERY-INTEGRITY-001 (I-3.1) —
-- database-enforced receipt provenance and the portal-member listing index.
--
-- This subsystem is NOT standalone. It is a tenant-scoped component of the
-- Field Assessment Engagement Substrate.
--
-- 0216 is unchanged. This migration is additive and forward-only:
--   1. ix_fa_governed_delivery_attempts_portal_member: partial index serving
--      the bounded customer delivery listing (scoped count + page ordered
--      attempted_at DESC, id DESC).
--   2. Existing-row validation: every existing receipt must already satisfy
--      the structural provenance rules below; otherwise the migration aborts
--      with a count only (no identifiers, hashes or tenant values) and nothing
--      is applied or rewritten.
--   3. fa_governed_delivery_receipts_tenant_fail_closed (RESTRICTIVE) is
--      recreated with a stronger WITH CHECK. Besides the 0216 conditions a new
--      receipt row must bind, in the database:
--        - the parent attempt's report_id and report_version_id;
--        - the parent authorization: its delivery_request_id, outcome
--          AUTHORIZED and the same portal_membership recipient;
--        - the delivered report: governance_reports id/tenant/engagement,
--          version and manifest_hash;
--        - the membership: an active portal_user_memberships row of this
--          tenant and engagement held by exactly portal_user_id;
--        - correlation_id: ^[A-Za-z0-9._-]{1,128}$;
--        - acknowledged_at: ISO-8601 UTC, within [db clock - 5 min,
--          db clock + 1 min] and not before the parent attempt.
--      USING is unchanged (tenant isolation), so reads are unaffected.
--
-- Structural vs actor provenance (residual, documented in
-- docs/security/invariants and customer_disclosure_authority.md §17): the
-- database proves a receipt is consistent with a real, current, successful,
-- membership-bound delivery. It cannot prove that the named human pressed
-- "acknowledge": a compromised runtime holding the tenant binding can still
-- insert a structurally consistent receipt for a member of that tenant.
--
-- Lock bounds: lock_timeout 5s. CREATE INDEX takes SHARE on
-- fa_governed_delivery_attempts (writes wait, reads continue); the policy
-- swap takes ACCESS EXCLUSIVE on fa_governed_delivery_receipts briefly.
-- (Percent signs are doubled per the repository's psycopg migration rule.)

SET LOCAL lock_timeout = '5s';

CREATE INDEX IF NOT EXISTS ix_fa_governed_delivery_attempts_portal_member
    ON fa_governed_delivery_attempts
       (tenant_id, engagement_id, recipient_id, attempted_at DESC, id DESC)
    WHERE outcome = 'SUCCEEDED' AND transport_type = 'portal_membership';

-- Existing-row validation (structural rules only: membership activity and
-- acknowledgment freshness are insert-time conditions, not history).
DO $$
DECLARE
    bad bigint;
BEGIN
    SELECT count(*) INTO bad
    FROM fa_governed_delivery_receipts r
    WHERE NOT (
        r.correlation_id ~ '^[A-Za-z0-9._-]{1,128}$'
        AND r.acknowledged_at ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,6})?(Z|\+00:00)$'
        AND EXISTS (
            SELECT 1
            FROM fa_governed_delivery_attempts p
            JOIN fa_governed_delivery_authorizations z
              ON z.id = p.authorization_id AND z.tenant_id = p.tenant_id
            JOIN governance_reports g
              ON g.id = p.report_id AND g.tenant_id = p.tenant_id
            WHERE p.id = r.delivery_attempt_id
              AND p.tenant_id = r.tenant_id
              AND p.engagement_id = r.engagement_id
              AND p.authorization_id = r.authorization_id
              AND p.outcome = 'SUCCEEDED'
              AND p.recipient_type = 'portal_membership'
              AND p.recipient_id = r.recipient_membership_id
              AND p.artifact_sha256 = r.artifact_sha256
              AND p.report_id = r.report_id
              AND p.report_version_id = r.report_version_id
              AND z.delivery_request_id = r.delivery_request_id
              AND z.outcome = 'AUTHORIZED'
              AND z.recipient_type = 'portal_membership'
              AND z.recipient_id = r.recipient_membership_id
              AND g.version = r.report_version
              AND g.manifest_hash = r.manifest_hash
        )
        AND EXISTS (
            SELECT 1 FROM portal_user_memberships pum
            WHERE pum.id::text = r.recipient_membership_id
              AND pum.portal_user_id::text = r.portal_user_id
              AND pum.tenant_id = r.tenant_id
              AND pum.engagement_id = r.engagement_id
        )
    );
    IF bad > 0 THEN
        RAISE EXCEPTION 'fa_governed_delivery_receipts: %% existing receipt(s) with inconsistent provenance; 0217 not applied', bad;
    END IF;
END
$$;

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
        AND correlation_id ~ '^[A-Za-z0-9._-]{1,128}$'
        AND EXISTS (
            SELECT 1
            FROM fa_governed_delivery_attempts p
            JOIN fa_governed_delivery_authorizations z
              ON z.id = p.authorization_id AND z.tenant_id = p.tenant_id
            JOIN governance_reports g
              ON g.id = p.report_id AND g.tenant_id = p.tenant_id
            WHERE p.id = fa_governed_delivery_receipts.delivery_attempt_id
              AND p.tenant_id = fa_governed_delivery_receipts.tenant_id
              AND p.engagement_id = fa_governed_delivery_receipts.engagement_id
              AND p.authorization_id = fa_governed_delivery_receipts.authorization_id
              AND p.outcome = 'SUCCEEDED'
              AND p.recipient_type = 'portal_membership'
              AND p.recipient_id = fa_governed_delivery_receipts.recipient_membership_id
              AND p.artifact_sha256 = fa_governed_delivery_receipts.artifact_sha256
              AND p.report_id = fa_governed_delivery_receipts.report_id
              AND p.report_version_id = fa_governed_delivery_receipts.report_version_id
              AND z.delivery_request_id = fa_governed_delivery_receipts.delivery_request_id
              AND z.outcome = 'AUTHORIZED'
              AND z.recipient_type = 'portal_membership'
              AND z.recipient_id = fa_governed_delivery_receipts.recipient_membership_id
              AND g.version = fa_governed_delivery_receipts.report_version
              AND g.manifest_hash = fa_governed_delivery_receipts.manifest_hash
              -- The cast is guarded by CASE (SQL does not order AND operands).
              AND CASE
                    WHEN fa_governed_delivery_receipts.acknowledged_at
                         ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,6})?(Z|\+00:00)$'
                    THEN fa_governed_delivery_receipts.acknowledged_at::timestamptz
                             >= clock_timestamp() - interval '5 minutes'
                         AND fa_governed_delivery_receipts.acknowledged_at::timestamptz
                             <= clock_timestamp() + interval '1 minute'
                         AND fa_governed_delivery_receipts.acknowledged_at::timestamptz
                             >= p.attempted_at::timestamptz
                    ELSE false
                  END
        )
        AND EXISTS (
            SELECT 1 FROM portal_user_memberships pum
            WHERE pum.id::text = fa_governed_delivery_receipts.recipient_membership_id
              AND pum.portal_user_id::text = fa_governed_delivery_receipts.portal_user_id
              AND pum.tenant_id = fa_governed_delivery_receipts.tenant_id
              AND pum.engagement_id = fa_governed_delivery_receipts.engagement_id
              AND pum.active = true
        )
    );

-- Schema compatibility (0214 contract): 0217 adds an index and strengthens a
-- write policy that the 0216 application already satisfies (it writes only
-- consistent, fresh receipts), so every artifact compatible with 0216 (head
-- 0214 or later) remains compatible with it.
INSERT INTO public.schema_compatibility (version, min_artifact_head)
VALUES ('0217', '0214') ON CONFLICT (version) DO NOTHING;
