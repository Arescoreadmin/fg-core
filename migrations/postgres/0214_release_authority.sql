-- Migration 0214: FG-PRODUCTION-RELEASE-AUTHORITY-001B — durable release
-- authority state and explicit schema-compatibility declarations.
--
-- 1. Schema fg_release_authority (owned by the migration identity). It is
--    outside public on purpose: the canonical runtime grants
--    (api.db._grant_runtime_role_access_to) are "ON ALL TABLES IN SCHEMA
--    public" plus default privileges in public, so nothing here is ever
--    granted to the application runtime. PUBLIC gets nothing; the runtime
--    role has no USAGE on the schema.
--
--      trust_policies  the active signed trust policy (version chain)
--      releases        one row per admitted authorization (release id and
--                      authorization digest unique); claims immutable;
--                      state machine executing -> succeeded | failed |
--                      abandoned, one transition, enforced by trigger
--      receipts        append-only digest chain of execution receipts
--      revocations     append-only signed revocations (release / signer)
--
--    Rows are written only by python -m api.schema_migrator inside its
--    governed transactions; the tables are created empty. A database becomes
--    governed when its first trust policy is recorded by a signed bootstrap.
--
-- 2. public.schema_compatibility: every migration that keeps older
--    applications working declares the oldest artifact head it supports. The
--    restricted runtime accepts a newer schema only when every unknown
--    version is declared compatible with its own head (Stage A accepted any
--    newer version). Readable by the runtime, writable only by the migrator
--    (the runtime grant routine revokes writes on it and on schema_migrations).
--
-- Forward-only. Bounded: lock_timeout 5s. No existing object is modified.

SET LOCAL lock_timeout = '5s';

CREATE SCHEMA IF NOT EXISTS fg_release_authority;
REVOKE ALL ON SCHEMA fg_release_authority FROM PUBLIC;

CREATE TABLE IF NOT EXISTS fg_release_authority.trust_policies (
    policy_version         integer     PRIMARY KEY CHECK (policy_version > 0),
    policy_digest          text        NOT NULL UNIQUE CHECK (policy_digest ~ '^sha256:[0-9a-f]{64}$'),
    previous_policy_digest text        NULL CHECK (previous_policy_digest ~ '^sha256:[0-9a-f]{64}$'),
    root_fingerprints      text[]      NOT NULL CHECK (cardinality(root_fingerprints) BETWEEN 1 AND 8),
    document               jsonb       NOT NULL,
    activated_by           uuid        NOT NULL,
    activated_at           timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE IF NOT EXISTS fg_release_authority.releases (
    release_id             uuid        PRIMARY KEY,
    kind                   text        NOT NULL CHECK (kind IN ('bootstrap', 'release', 'recovery', 'trust_update')),
    authorization_digest   text        NOT NULL UNIQUE CHECK (authorization_digest ~ '^sha256:[0-9a-f]{64}$'),
    authorization_document jsonb       NOT NULL,
    signer_key_ids         text[]      NOT NULL,
    database_id            text        NOT NULL CHECK (database_id ~ '^sha256:[0-9a-f]{64}$'),
    attempt_id             uuid        NOT NULL UNIQUE,
    recovery_of            uuid        NULL REFERENCES fg_release_authority.releases (release_id),
    admitted_at            timestamptz NOT NULL,
    state                  text        NOT NULL CHECK (state IN ('executing', 'succeeded', 'failed', 'abandoned')),
    state_seq              integer     NOT NULL DEFAULT 1 CHECK (state_seq IN (1, 2)),
    finished_at            timestamptz NULL,
    outcome_code           text        NULL,
    receipt_sequence       bigint      NULL UNIQUE,
    CHECK ((state = 'executing') = (finished_at IS NULL)),
    CHECK ((state = 'executing') = (state_seq = 1))
);
-- At most one release executes per database at a time (durable fence).
CREATE UNIQUE INDEX IF NOT EXISTS releases_one_executing
    ON fg_release_authority.releases (database_id) WHERE state = 'executing';

CREATE TABLE IF NOT EXISTS fg_release_authority.receipts (
    sequence                bigint      PRIMARY KEY CHECK (sequence > 0),
    previous_receipt_digest text        NULL CHECK (previous_receipt_digest ~ '^sha256:[0-9a-f]{64}$'),
    receipt_digest          text        NOT NULL UNIQUE CHECK (receipt_digest ~ '^sha256:[0-9a-f]{64}$'),
    release_id              uuid        NOT NULL REFERENCES fg_release_authority.releases (release_id),
    receipt                 jsonb       NOT NULL,
    recorded_at             timestamptz NOT NULL DEFAULT clock_timestamp(),
    CHECK ((sequence = 1) = (previous_receipt_digest IS NULL))
);

CREATE TABLE IF NOT EXISTS fg_release_authority.revocations (
    revocation_id      uuid        PRIMARY KEY,
    kind               text        NOT NULL CHECK (kind IN ('release', 'signer')),
    subject            text        NOT NULL,
    document_digest    text        NOT NULL UNIQUE CHECK (document_digest ~ '^sha256:[0-9a-f]{64}$'),
    document           jsonb       NOT NULL,
    effective_at       timestamptz NOT NULL,
    recorded_at        timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX IF NOT EXISTS revocations_subject ON fg_release_authority.revocations (kind, subject);

-- Append-only: receipts, revocations and trust policies never change.
CREATE OR REPLACE FUNCTION fg_release_authority.append_only()
RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog AS $fn$
BEGIN
    RAISE EXCEPTION 'release authority record is append-only (%%)', TG_TABLE_NAME
        USING ERRCODE = 'insufficient_privilege';
END;
$fn$;

-- Releases: claims immutable; exactly one transition out of 'executing'.
CREATE OR REPLACE FUNCTION fg_release_authority.release_transition()
RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog AS $fn$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'release records cannot be deleted' USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF TG_OP = 'INSERT' THEN
        IF NEW.state <> 'executing' OR NEW.state_seq <> 1 THEN
            RAISE EXCEPTION 'a release is admitted as executing' USING ERRCODE = 'check_violation';
        END IF;
        RETURN NEW;
    END IF;
    IF OLD.state <> 'executing'
       OR NEW.state NOT IN ('succeeded', 'failed', 'abandoned')
       OR NEW.state_seq <> OLD.state_seq + 1 THEN
        RAISE EXCEPTION 'invalid release transition %% -> %%', OLD.state, NEW.state
            USING ERRCODE = 'check_violation';
    END IF;
    IF (NEW.release_id, NEW.kind, NEW.authorization_digest, NEW.authorization_document, NEW.signer_key_ids,
        NEW.database_id, NEW.attempt_id, NEW.recovery_of, NEW.admitted_at)
       IS DISTINCT FROM
       (OLD.release_id, OLD.kind, OLD.authorization_digest, OLD.authorization_document, OLD.signer_key_ids,
        OLD.database_id, OLD.attempt_id, OLD.recovery_of, OLD.admitted_at) THEN
        RAISE EXCEPTION 'admitted release claims are immutable' USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN NEW;
END;
$fn$;

DROP TRIGGER IF EXISTS releases_transition ON fg_release_authority.releases;
CREATE TRIGGER releases_transition
    BEFORE INSERT OR UPDATE OR DELETE ON fg_release_authority.releases
    FOR EACH ROW EXECUTE FUNCTION fg_release_authority.release_transition();
DROP TRIGGER IF EXISTS releases_no_truncate ON fg_release_authority.releases;
CREATE TRIGGER releases_no_truncate BEFORE TRUNCATE ON fg_release_authority.releases
    FOR EACH STATEMENT EXECUTE FUNCTION fg_release_authority.append_only();

DO $do$
DECLARE t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['receipts', 'revocations', 'trust_policies'] LOOP
        EXECUTE format('DROP TRIGGER IF EXISTS %%I ON fg_release_authority.%%I', t || '_append_only', t);
        EXECUTE format('CREATE TRIGGER %%I BEFORE UPDATE OR DELETE ON fg_release_authority.%%I '
                       'FOR EACH ROW EXECUTE FUNCTION fg_release_authority.append_only()', t || '_append_only', t);
        EXECUTE format('DROP TRIGGER IF EXISTS %%I ON fg_release_authority.%%I', t || '_no_truncate', t);
        EXECUTE format('CREATE TRIGGER %%I BEFORE TRUNCATE ON fg_release_authority.%%I '
                       'FOR EACH STATEMENT EXECUTE FUNCTION fg_release_authority.append_only()', t || '_no_truncate', t);
    END LOOP;
END;
$do$;

REVOKE ALL ON ALL TABLES IN SCHEMA fg_release_authority FROM PUBLIC;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA fg_release_authority FROM PUBLIC;

CREATE TABLE IF NOT EXISTS public.schema_compatibility (
    version            text        PRIMARY KEY,
    min_artifact_head  text        NOT NULL,
    declared_at        timestamptz NOT NULL DEFAULT clock_timestamp(),
    CHECK (min_artifact_head <= version)
);
-- 0214 adds objects no earlier application reads: any artifact at 0213 or
-- later remains compatible with it.
INSERT INTO public.schema_compatibility (version, min_artifact_head)
VALUES ('0214', '0213') ON CONFLICT (version) DO NOTHING;
