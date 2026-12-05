-- FG-C1-PG-RUNTIME-INTEGRITY-001 — READ-ONLY preflight for migration 0215.
--
-- This subsystem is NOT standalone. It is a tenant-scoped component of the
-- Field Assessment Engagement Substrate.
--
-- One SELECT; it writes nothing and takes only ACCESS SHARE on
-- governance_reports. Run it only inside a read-only transaction with a
-- statement timeout, as the owner-equivalent read role named in the runbook
-- (docs/runbooks/fg_c1_0215_production_preflight.md):
--
--   BEGIN TRANSACTION READ ONLY;
--   SET LOCAL statement_timeout = '120s';
--   SET LOCAL lock_timeout = '2s';
--   \i fg_c1_0215_preflight_readonly.sql
--   ROLLBACK;
--
-- It mirrors the checks 0215 itself performs (column types, dependent
-- views/rules, identity-changing numbers, duplicate keys) and adds what an
-- operator needs to plan: sizes, encoding, unsupported-escape candidates,
-- lock holders and open transactions. 0215 remains the authority: it
-- re-checks everything under lock and aborts on any finding.
-- tests/test_report_jsonb_migration_postgres.py executes this file.

WITH RECURSIVE
cols AS (
    SELECT a.attname::text AS name,
           format_type(a.atttypid, a.atttypmod) AS type,
           a.attnotnull AS not_null
      FROM pg_attribute a
     WHERE a.attrelid = 'public.governance_reports'::regclass
       AND a.attname IN ('report_json', 'section_hashes')
       AND a.attnum > 0
       AND NOT a.attisdropped
),
conv AS (
    SELECT coalesce(array_agg(name) FILTER (WHERE type = 'json'), '{}') AS names
      FROM cols
),
escapes AS (
    SELECT g.id
      FROM public.governance_reports g, conv
     WHERE cardinality(conv.names) > 0
       AND (coalesce(g.report_json::text, '') || coalesce(g.section_hashes::text, ''))
           ~ '\\u0000|\\u[dD][89abAB][0-9a-fA-F]{2}(?!\\u[dD][c-fC-F])|(?<!\\u[dD][89abAB][0-9a-fA-F]{2})\\u[dD][c-fC-F][0-9a-fA-F]{2}'
),
-- Rows with escape candidates are reported above and kept out of the walk:
-- PostgreSQL's JSON functions raise on \u0000 instead of returning it.
walk(id, val) AS (
    SELECT g.id, g.report_json::json
      FROM public.governance_reports g, conv
     WHERE 'report_json' = ANY (conv.names)
       AND g.id NOT IN (SELECT id FROM escapes)
    UNION ALL
    SELECT g.id, g.section_hashes::json
      FROM public.governance_reports g, conv
     WHERE 'section_hashes' = ANY (conv.names)
       AND g.section_hashes IS NOT NULL
       AND g.id NOT IN (SELECT id FROM escapes)
    UNION ALL
    SELECT w.id, c.val
      FROM walk w
      CROSS JOIN LATERAL (
          SELECT e.value
            FROM json_each(CASE WHEN json_typeof(w.val) = 'object' THEN w.val END) e
          UNION ALL
          SELECT x.value
            FROM json_array_elements(CASE WHEN json_typeof(w.val) = 'array' THEN w.val END) x
      ) c(val)
),
numbers AS (
    SELECT id, val::text AS before_text, (val::text)::jsonb::text AS after_text
      FROM walk
     WHERE json_typeof(val) = 'number'
),
bad_numbers AS (
    SELECT DISTINCT id
      FROM numbers
     WHERE (before_text ~ '[.eE]') <> (after_text ~ '[.]')
        OR (before_text ~ '^-' AND after_text !~ '^-')
),
dup_keys AS (
    SELECT DISTINCT w.id
      FROM walk w
     WHERE json_typeof(w.val) = 'object'
       AND (SELECT count(*) - count(DISTINCT k) FROM json_object_keys(w.val) k) > 0
),
dependents AS (
    SELECT DISTINCT v.oid::regclass::text AS name
      FROM pg_depend d
      JOIN pg_rewrite r ON r.oid = d.objid
      JOIN pg_class v ON v.oid = r.ev_class
      JOIN pg_attribute a ON a.attrelid = d.refobjid AND a.attnum = d.refobjsubid
     WHERE d.refobjid = 'public.governance_reports'::regclass
       AND a.attname IN ('report_json', 'section_hashes')
       AND v.oid <> 'public.governance_reports'::regclass
),
facts AS (
    SELECT
        (SELECT jsonb_object_agg(name, type) FROM cols) AS column_types,
        (SELECT count(*) FROM cols WHERE type NOT IN ('json', 'jsonb')) AS unsupported_types,
        (SELECT count(*) FROM cols) AS columns_found,
        (SELECT cardinality(names) FROM conv) AS columns_to_convert,
        (SELECT coalesce(jsonb_agg(id ORDER BY id), '[]') FROM bad_numbers) AS identity_changing_number_rows,
        (SELECT coalesce(jsonb_agg(id ORDER BY id), '[]') FROM dup_keys) AS duplicate_key_rows,
        (SELECT coalesce(jsonb_agg(id ORDER BY id), '[]') FROM escapes) AS unsupported_escape_candidate_rows,
        (SELECT coalesce(jsonb_agg(name ORDER BY name), '[]') FROM dependents) AS dependent_objects
)
SELECT jsonb_build_object(
    'server_version', current_setting('server_version'),
    'server_encoding', current_setting('server_encoding'),
    'transaction_read_only', current_setting('transaction_read_only'),
    'column_types', f.column_types,
    'report_json_not_null', (SELECT not_null FROM cols WHERE name = 'report_json'),
    'migration_0215_recorded', EXISTS (
        SELECT 1 FROM public.schema_migrations WHERE version = '0215'),
    'latest_recorded_migrations', (
        SELECT jsonb_agg(version ORDER BY version)
          FROM (SELECT version FROM public.schema_migrations
                 ORDER BY version DESC LIMIT 5) v),
    'row_count', (SELECT count(*) FROM public.governance_reports),
    'heap_bytes', pg_relation_size('public.governance_reports'::regclass),
    'toast_bytes', coalesce((
        SELECT pg_total_relation_size(reltoastrelid) FROM pg_class
         WHERE oid = 'public.governance_reports'::regclass AND reltoastrelid <> 0), 0),
    'index_bytes', pg_indexes_size('public.governance_reports'::regclass),
    'total_bytes', pg_total_relation_size('public.governance_reports'::regclass),
    'json_column_bytes', (
        SELECT coalesce(sum(pg_column_size(report_json)
                            + coalesce(pg_column_size(section_hashes), 0)), 0)
          FROM public.governance_reports),
    'rls_enabled_forced', (
        SELECT jsonb_build_array(relrowsecurity, relforcerowsecurity) FROM pg_class
         WHERE oid = 'public.governance_reports'::regclass),
    'immutability_trigger', (
        SELECT tgenabled::text FROM pg_trigger
         WHERE tgrelid = 'public.governance_reports'::regclass
           AND tgname = 'governance_reports_immutability_guard'),
    'dependent_objects', f.dependent_objects,
    'identity_changing_number_rows', f.identity_changing_number_rows,
    'duplicate_key_rows', f.duplicate_key_rows,
    'unsupported_escape_candidate_rows', f.unsupported_escape_candidate_rows,
    'other_sessions_holding_locks', (
        SELECT count(DISTINCT pid) FROM pg_locks
         WHERE relation = 'public.governance_reports'::regclass
           AND pid <> pg_backend_pid()),
    'oldest_other_transaction_seconds', (
        SELECT round(extract(epoch FROM max(now() - xact_start)))
          FROM pg_stat_activity
         WHERE xact_start IS NOT NULL AND pid <> pg_backend_pid()),
    'verdict', CASE
        WHEN f.columns_found <> 2 OR f.unsupported_types > 0 THEN 'BLOCKED_UNSUPPORTED_SCHEMA'
        WHEN f.columns_to_convert = 0 THEN 'ALREADY_JSONB_NO_OP'
        WHEN jsonb_array_length(f.dependent_objects) > 0 THEN 'BLOCKED_DEPENDENT_OBJECTS'
        WHEN jsonb_array_length(f.identity_changing_number_rows) > 0
          OR jsonb_array_length(f.duplicate_key_rows) > 0
          OR jsonb_array_length(f.unsupported_escape_candidate_rows) > 0
            THEN 'BLOCKED_IDENTITY_FINDINGS'
        WHEN current_setting('server_encoding') <> 'UTF8' THEN 'BLOCKED_ENCODING'
        ELSE 'CONVERTIBLE'
    END
) AS preflight
FROM facts f;
