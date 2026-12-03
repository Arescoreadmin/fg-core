-- FG-RELEASE-GATE-REPAIR-001: declare the release gate's own verification
-- database disposable (api/release_state.DISPOSABLE_DATABASE_MARKER) so its
-- production-profile migrate service may construct it before bootstrap.
--
-- Run only by scripts/postgres/declare_verification_database.sh, which first
-- proves the target container and volume were created by the current
-- verification lifecycle. This block additionally refuses any database that
-- is not pristine: already commented (disposable or not), governed (release
-- authority present), migrated (ledger present) or holding any relation
-- outside the system schemas. COMMENT ON DATABASE itself requires the database
-- owner or a superuser.
DO $declare$
DECLARE
  existing text := shobj_description(
    (SELECT oid FROM pg_database WHERE datname = current_database()),
    'pg_database');
  relations bigint;
BEGIN
  IF existing IS NOT NULL THEN
    RAISE EXCEPTION 'verification_database_not_pristine: database already carries a comment';
  END IF;
  IF to_regnamespace('fg_release_authority') IS NOT NULL THEN
    RAISE EXCEPTION 'verification_database_not_pristine: release authority present (governed)';
  END IF;
  IF to_regclass('public.schema_migrations') IS NOT NULL THEN
    RAISE EXCEPTION 'verification_database_not_pristine: migration ledger present';
  END IF;
  SELECT count(*) INTO relations
    FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
   WHERE n.nspname NOT IN ('pg_catalog', 'information_schema')
     AND n.nspname NOT LIKE 'pg\_toast%'
     AND n.nspname NOT LIKE 'pg\_temp%'
     AND c.relkind IN ('r', 'p', 'v', 'm', 'f', 'S');
  IF relations > 0 THEN
    RAISE EXCEPTION 'verification_database_not_pristine: % relation(s) present', relations;
  END IF;
  EXECUTE format('COMMENT ON DATABASE %I IS %L', current_database(),
                 'frostgate:disposable-database/v1');
END
$declare$;
