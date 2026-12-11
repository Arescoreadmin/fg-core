-- Migration 0219: FG-PRODUCTION-RELEASE-AUTHORITY C2.3B closeout (D8) —
-- durable execution attestations in the release ledger.
--
-- The migrator signs an execution_attestation (purpose execution_attest, a
-- dedicated key of the receipt's own trust policy) after each governed
-- execution commits. Until now that signed document existed only in the
-- migrator's output, so the ledger could not show later that an execution
-- was authenticated. This migration adds one append-only table to the
-- existing release ledger (schema fg_release_authority, 0214). It is not a
-- second execution authority: a row is evidence about a receipt that
-- already exists, and verification (api.release_continuity.verified_ledger
-- through api.release_protocol.verify_receipt_chain) checks the signature
-- under the receipt's historical trust policy and every signed claim against
-- the receipt. A row that only matches a digest authenticates nothing.
--
--   execution_attestations  one row per receipt at most (receipt_digest is
--                           the primary key); written once by
--                           python -m api.schema_migrator; never updated,
--                           deleted or truncated.
--
-- Binding enforced here (defence in depth; signatures are verified in code):
--   * receipt_digest references receipts (receipt_digest), and a BEFORE
--     INSERT trigger requires receipt_sequence, release_id, attempt_id and
--     database_id to equal the referenced receipt's own values;
--   * CHECK constraints require the same claims inside the signed document
--     payload, the document kind to be execution_attestation and the
--     evidence version to be 1.
--
-- Access: the schema is owned by the migration identity and PUBLIC has
-- nothing (0214). The runtime role has no USAGE on fg_release_authority, so
-- it can neither read nor write this table. A read-only historical verifier
-- is an operator-provisioned role granted USAGE on the schema and SELECT on
-- the ledger tables only. The append-only triggers also refuse the owner.
-- They do not bind a superuser or the table owner acting deliberately
-- (ALTER TABLE ... DISABLE TRIGGER); that trust assumption is documented in
-- docs/security/FG_PRODUCTION_RELEASE_AUTHORITY_001C2_3B.md.
--
-- Historical executions that predate this table keep no attestation and are
-- classified "unattested"; nothing is back-filled. Forward-only. Bounded:
-- lock_timeout 5s. No existing object is modified (0214 is unchanged).

SET LOCAL lock_timeout = '5s';

CREATE TABLE IF NOT EXISTS fg_release_authority.execution_attestations (
    receipt_digest     text        PRIMARY KEY
                                   REFERENCES fg_release_authority.receipts (receipt_digest),
    receipt_sequence   bigint      NOT NULL UNIQUE CHECK (receipt_sequence > 0),
    release_id         uuid        NOT NULL REFERENCES fg_release_authority.releases (release_id),
    attempt_id         uuid        NOT NULL,
    database_id        text        NOT NULL CHECK (database_id ~ '^sha256:[0-9a-f]{64}$'),
    attestation_digest text        NOT NULL UNIQUE CHECK (attestation_digest ~ '^sha256:[0-9a-f]{64}$'),
    evidence_version   smallint    NOT NULL CHECK (evidence_version = 1),
    document           jsonb       NOT NULL,
    recorded_at        timestamptz NOT NULL DEFAULT clock_timestamp(),
    CHECK (receipt_digest ~ '^sha256:[0-9a-f]{64}$'),
    CHECK (document ->> 'kind' = 'execution_attestation'),
    CHECK (document -> 'payload' ->> 'receipt_digest' = receipt_digest),
    CHECK ((document -> 'payload' ->> 'receipt_sequence')::bigint = receipt_sequence),
    CHECK (document -> 'payload' ->> 'release_id' = release_id::text),
    CHECK (document -> 'payload' ->> 'attempt_id' = attempt_id::text),
    CHECK (document -> 'payload' ->> 'database_id' = database_id)
);

-- The row must describe the receipt it references. The body names the
-- receipts table unqualified under a pinned search_path (catalog first, then
-- the authority schema, whose CREATE privilege only the migration identity
-- holds; pg_temp last so a temporary table cannot shadow it). That keeps the
-- body identical on every database, which the bootstrap structural
-- conformance check (api.release_state.authority_conformance) requires.
CREATE OR REPLACE FUNCTION fg_release_authority.execution_attestation_binding()
RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog, fg_release_authority, pg_temp AS $fn$
DECLARE r record;
BEGIN
    SELECT sequence, release_id, receipt ->> 'attempt_id' AS attempt_id,
           receipt -> 'target' ->> 'database_id' AS database_id
      INTO r
      FROM receipts
     WHERE receipt_digest = NEW.receipt_digest;
    IF NOT FOUND
       OR r.sequence <> NEW.receipt_sequence
       OR r.release_id <> NEW.release_id
       OR r.attempt_id IS DISTINCT FROM NEW.attempt_id::text
       OR r.database_id IS DISTINCT FROM NEW.database_id THEN
        RAISE EXCEPTION 'execution attestation does not describe its receipt'
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END;
$fn$;

DROP TRIGGER IF EXISTS execution_attestations_binding ON fg_release_authority.execution_attestations;
CREATE TRIGGER execution_attestations_binding
    BEFORE INSERT ON fg_release_authority.execution_attestations
    FOR EACH ROW EXECUTE FUNCTION fg_release_authority.execution_attestation_binding();
DROP TRIGGER IF EXISTS execution_attestations_append_only ON fg_release_authority.execution_attestations;
CREATE TRIGGER execution_attestations_append_only
    BEFORE UPDATE OR DELETE ON fg_release_authority.execution_attestations
    FOR EACH ROW EXECUTE FUNCTION fg_release_authority.append_only();
DROP TRIGGER IF EXISTS execution_attestations_no_truncate ON fg_release_authority.execution_attestations;
CREATE TRIGGER execution_attestations_no_truncate
    BEFORE TRUNCATE ON fg_release_authority.execution_attestations
    FOR EACH STATEMENT EXECUTE FUNCTION fg_release_authority.append_only();

REVOKE ALL ON fg_release_authority.execution_attestations FROM PUBLIC;
REVOKE ALL ON FUNCTION fg_release_authority.execution_attestation_binding() FROM PUBLIC;

-- Schema compatibility (0214 contract): 0219 adds one table in
-- fg_release_authority, which no application reads, so every artifact
-- compatible with 0218 (head 0214 or later) remains compatible with it.
INSERT INTO public.schema_compatibility (version, min_artifact_head)
VALUES ('0219', '0214') ON CONFLICT (version) DO NOTHING;
