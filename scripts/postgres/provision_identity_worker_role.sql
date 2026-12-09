-- FG-C1-IDENTITY-WORKER-RESTRICTED-ROLE-001 (C1-GAP-0035) — provision the
-- restricted database role of the identity projection worker.
--
-- Operator-run, idempotent. Run as a role with CREATEROLE and ownership of
-- identity_projection_outbox (the migrator / database owner), AFTER migration
-- 0218 is applied:
--
--   psql "$OWNER_DSN" -v ON_ERROR_STOP=1 --single-transaction \
--        -f scripts/postgres/provision_identity_worker_role.sql
--
-- The role is created NOLOGIN and without a password. Enabling login and
-- setting the credential is a separate, secret-handling operator step that
-- this repository never performs or records:
--
--   ALTER ROLE fg_identity_worker LOGIN PASSWORD '<from the secret store>';
--
-- The worker then connects with AG_IDENTITY_DB_URL as fg_identity_worker. On
-- PostgreSQL it refuses to start as any other role, or as a role that is
-- superuser, BYPASSRLS, CREATEROLE or CREATEDB
-- (admin_gateway/identity/worker_main.py).
--
-- Resulting authority (the minimum the worker's SQL needs):
--   * USAGE on schema public;
--   * SELECT on identity_projection_outbox (claim, backlog, permanent rows);
--   * UPDATE on identity_projection_outbox (status, attempt_count,
--     next_attempt_at, last_error_code, processed_at) only;
--   * rows visible/updatable only through the 0218 worker policies;
--   * nothing else: no other table, sequence or function grant, no INSERT or
--     DELETE, no ownership, no role membership, no default privileges, and no
--     such authority reachable through PUBLIC grants (effective privileges are
--     verified, not only grants that name the worker).
--
-- Known residual (registered separately, not changed here): PUBLIC holds the
-- default EXECUTE on the repository's SECURITY DEFINER functions, so every
-- login role, this one included, can call them. A role-level REVOKE cannot
-- remove a PUBLIC grant; the repair is a REVOKE ... FROM PUBLIC migration.
--
-- The final DO block verifies that state and raises if any extra authority
-- exists (e.g. from an earlier manual grant); with --single-transaction the
-- whole run is then rolled back.

DO $provision$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'fg_identity_worker') THEN
        CREATE ROLE fg_identity_worker NOLOGIN NOSUPERUSER NOBYPASSRLS
            NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION;
    END IF;
END
$provision$;

ALTER ROLE fg_identity_worker NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE
    NOINHERIT NOREPLICATION;

-- Strip any authority granted earlier (table-level REVOKE also removes the
-- column-level privileges of every column).
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM fg_identity_worker;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM fg_identity_worker;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA public FROM fg_identity_worker;
REVOKE CREATE ON SCHEMA public FROM fg_identity_worker;

GRANT USAGE ON SCHEMA public TO fg_identity_worker;
GRANT SELECT ON identity_projection_outbox TO fg_identity_worker;
GRANT UPDATE (status, attempt_count, next_attempt_at, last_error_code, processed_at)
    ON identity_projection_outbox TO fg_identity_worker;

DO $verify$
DECLARE
    r pg_roles%ROWTYPE;
    n bigint;
BEGIN
    SELECT * INTO r FROM pg_roles WHERE rolname = 'fg_identity_worker';
    IF r.rolsuper OR r.rolbypassrls OR r.rolcreaterole OR r.rolcreatedb
       OR r.rolinherit OR r.rolreplication THEN
        RAISE EXCEPTION 'fg_identity_worker has an elevated role attribute';
    END IF;

    SELECT count(*) INTO n FROM pg_class WHERE relowner = r.oid;
    IF n > 0 THEN
        RAISE EXCEPTION 'fg_identity_worker owns % relation(s)', n;
    END IF;

    SELECT count(*) INTO n FROM pg_auth_members
     WHERE member = r.oid OR roleid = r.oid;
    IF n > 0 THEN
        RAISE EXCEPTION 'fg_identity_worker has % role membership(s)', n;
    END IF;

    SELECT count(*) INTO n FROM pg_default_acl d
     WHERE EXISTS (SELECT 1 FROM aclexplode(d.defaclacl) a WHERE a.grantee = r.oid);
    IF n > 0 THEN
        RAISE EXCEPTION 'fg_identity_worker appears in % default privilege(s)', n;
    END IF;

    SELECT count(*) INTO n FROM information_schema.role_table_grants
     WHERE grantee = 'fg_identity_worker'
       AND NOT (table_schema = 'public'
                AND table_name = 'identity_projection_outbox'
                AND privilege_type = 'SELECT');
    IF n > 0 THEN
        RAISE EXCEPTION 'fg_identity_worker has % unexpected table privilege(s)', n;
    END IF;

    SELECT count(*) INTO n FROM information_schema.role_column_grants
     WHERE grantee = 'fg_identity_worker'
       AND NOT (table_schema = 'public'
                AND table_name = 'identity_projection_outbox'
                AND (privilege_type = 'SELECT'
                     OR (privilege_type = 'UPDATE'
                         AND column_name IN ('status', 'attempt_count',
                                             'next_attempt_at', 'last_error_code',
                                             'processed_at'))));
    IF n > 0 THEN
        RAISE EXCEPTION 'fg_identity_worker has % unexpected column privilege(s)', n;
    END IF;

    -- Effective authority, PUBLIC grants included (the checks above only see
    -- grants naming the worker): any relation other than the outbox, any
    -- write on the outbox beyond the five status columns, any sequence, any
    -- CREATE on a schema or the database, any direct function grant.
    SELECT count(*) INTO n
      FROM pg_class c JOIN pg_namespace s ON s.oid = c.relnamespace
     WHERE c.relkind IN ('r', 'p', 'v', 'm', 'f')
       AND s.nspname NOT IN ('pg_catalog', 'information_schema')
       AND s.nspname NOT LIKE 'pg\_toast%'
       AND (has_table_privilege(r.oid, c.oid,
                'INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER')
            OR (NOT (s.nspname = 'public'
                     AND c.relname = 'identity_projection_outbox')
                AND has_any_column_privilege(r.oid, c.oid,
                        'SELECT, INSERT, UPDATE, REFERENCES')));
    IF n > 0 THEN
        RAISE EXCEPTION 'fg_identity_worker has effective authority on % relation(s)', n;
    END IF;

    SELECT count(*) INTO n FROM pg_attribute a
     WHERE a.attrelid = 'public.identity_projection_outbox'::regclass
       AND a.attnum > 0 AND NOT a.attisdropped
       AND (has_column_privilege(r.oid, a.attrelid, a.attnum, 'INSERT, REFERENCES')
            OR (has_column_privilege(r.oid, a.attrelid, a.attnum, 'UPDATE')
                AND a.attname NOT IN ('status', 'attempt_count', 'next_attempt_at',
                                      'last_error_code', 'processed_at')));
    IF n > 0 THEN
        RAISE EXCEPTION 'fg_identity_worker can write % unapproved outbox column(s)', n;
    END IF;

    SELECT count(*) INTO n
      FROM pg_class c JOIN pg_namespace s ON s.oid = c.relnamespace
     WHERE c.relkind = 'S'
       AND s.nspname NOT IN ('pg_catalog', 'information_schema')
       AND s.nspname NOT LIKE 'pg\_toast%'
       -- CASE: the planner may evaluate the call before the relkind filter.
       AND CASE WHEN c.relkind = 'S'
                THEN has_sequence_privilege(r.oid, c.oid, 'USAGE, SELECT, UPDATE')
           END;
    IF n > 0 THEN
        RAISE EXCEPTION 'fg_identity_worker has effective authority on % sequence(s)', n;
    END IF;

    SELECT count(*) INTO n FROM pg_namespace s
     WHERE s.nspname NOT IN ('pg_catalog', 'information_schema')
       AND s.nspname NOT LIKE 'pg\_%'
       AND has_schema_privilege(r.oid, s.oid, 'CREATE');
    IF n > 0 OR has_database_privilege(r.oid, current_database(), 'CREATE') THEN
        RAISE EXCEPTION 'fg_identity_worker can create objects (schema or database)';
    END IF;

    SELECT count(*) INTO n FROM pg_proc p
     WHERE EXISTS (SELECT 1 FROM aclexplode(p.proacl) a WHERE a.grantee = r.oid);
    IF n > 0 THEN
        RAISE EXCEPTION 'fg_identity_worker has % direct function grant(s)', n;
    END IF;

    SELECT count(*) INTO n FROM pg_policies
     WHERE tablename = 'identity_projection_outbox'
       AND policyname IN ('identity_projection_outbox_worker_select',
                          'identity_projection_outbox_worker_update');
    IF n <> 2 THEN
        RAISE EXCEPTION 'migration 0218 worker policies are missing (found %)', n;
    END IF;
END
$verify$;
