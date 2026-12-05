-- Migration 0215: FG-C1-PG-RUNTIME-INTEGRITY-001 (C1-GAP-0028) — governance
-- report content columns are JSONB on every construction path.
--
-- This subsystem is NOT standalone. It is a tenant-scoped component of the
-- Field Assessment Engagement Substrate.
--
-- Defect: the ORM declared governance_reports.report_json and section_hashes
-- as generic JSON, and api.db.construct_schema runs ORM create_all before the
-- SQL migrations, so a freshly constructed database got json columns and
-- 0055 (CREATE TABLE IF NOT EXISTS ... JSONB) and 0064 (ADD COLUMN IF NOT
-- EXISTS ... JSONB) were no-ops. The 0083 immutability trigger then compares
-- json values (json has no equality operator): every UPDATE of a finalized
-- report failed with "operator does not exist: json = json", so QA approval
-- returned 500 and no report could be released. A migrations-only database
-- already has JSONB. The ORM now declares JSONB on PostgreSQL as well.
--
-- What this migration does, on any existing database:
--   * column already jsonb      -> nothing (no lock beyond the catalog read,
--                                  no rewrite);
--   * column json               -> converted to jsonb, after the preflight
--                                  below proves the conversion preserves the
--                                  report's verification identity;
--   * any other type, a missing
--     column or a dependent view -> abort, nothing applied.
--
-- Verification identity (the reason for the preflight): report verification
-- (api.field_assessment.report_integrity) re-derives manifest_hash from
-- json.dumps(report_json, sort_keys=True) and checks the legacy Ed25519
-- signature over the same string; the trust-binding signature binds
-- manifest_hash. Identity is therefore preserved exactly when the parsed
-- value Python reads back is unchanged. JSONB keeps object keys, strings,
-- booleans, nulls and exact numeric values, but it can change three things
-- Python observes, and it erases one forensic distinction:
--   1. a float written in exponent form with no fraction (1e+16, 1.5e1)
--      comes back without a decimal point, so Python reads an int;
--   2. negative zero (-0.0) comes back as 0.0;
--   3. a number whose float-ness changes for any other reason;
--   4. duplicate object keys collapse to the last value (Python already
--      reads the last value, but the stored evidence of the duplicate is
--      lost).
-- Any of these in any row aborts the migration, naming the row ids, with
-- nothing changed. No report is re-signed, re-hashed or rewritten. Strings
-- that JSONB cannot hold (\u0000, unpaired surrogates) fail the conversion
-- itself, which also aborts with nothing applied.
--
-- Preserved: NOT NULL (report_json), nullability (section_hashes), the
-- absence of defaults, every index (none references these columns), the
-- 0083 immutability trigger (row triggers do not fire on a type rewrite and
-- the trigger function is unchanged), RLS and FORCE RLS, the tenant policy,
-- ownership and grants. Checked again after the conversion.
--
-- Locking: when a column needs converting, SHARE mode is taken first
-- (writers wait, readers continue) so the preflight and the conversion see
-- the same rows; ALTER COLUMN TYPE json -> jsonb then takes ACCESS EXCLUSIVE
-- and rewrites the table (readers and writers wait for the rewrite; it is
-- proportional to the stored report volume). Each lock wait is bounded by
-- lock_timeout 5s: if a lock is not granted the migration fails with nothing
-- applied and can be retried. Runs inside the migrator's single transaction,
-- so a failure or interruption at any point rolls everything back. New
-- content JSONB would return changed is refused by the ORM
-- (api.db_models_governance_report.unrepresentable_number_path).
--
-- Compatibility: an artifact at 0214 keeps working on the converted schema
-- (it binds JSON parameters and PostgreSQL casts json to jsonb on
-- assignment), so 0215 declares 0214 as its oldest compatible head.
--
-- Forward-only. No data other than the column representation changes.

SET LOCAL lock_timeout = '5s';

DO $$
DECLARE
    col          text;
    col_type     text;
    dependents   text;
    bad_numbers  text;
    dup_keys     text;
    to_convert   text[] := ARRAY[]::text[];
BEGIN
    IF to_regclass('public.governance_reports') IS NULL THEN
        RAISE EXCEPTION 'FG-C1-PG-RUNTIME-INTEGRITY-001: governance_reports is missing; apply 0055 first';
    END IF;

    FOREACH col IN ARRAY ARRAY['report_json', 'section_hashes'] LOOP
        SELECT format_type(a.atttypid, a.atttypmod)
          INTO col_type
          FROM pg_attribute a
         WHERE a.attrelid = 'public.governance_reports'::regclass
           AND a.attname = col
           AND a.attnum > 0
           AND NOT a.attisdropped;
        IF col_type IS NULL THEN
            RAISE EXCEPTION 'FG-C1-PG-RUNTIME-INTEGRITY-001: governance_reports.%% is missing', col;
        ELSIF col_type = 'json' THEN
            to_convert := to_convert || col;
        ELSIF col_type <> 'jsonb' THEN
            RAISE EXCEPTION 'FG-C1-PG-RUNTIME-INTEGRITY-001: governance_reports.%% has unsupported type %%; expected json or jsonb', col, col_type;
        END IF;
    END LOOP;

    IF cardinality(to_convert) = 0 THEN
        RETURN;  -- already canonical: nothing to change
    END IF;

    -- Block writers (not readers) before the preflight, so no row can be
    -- committed between the preflight and the conversion: SHARE conflicts
    -- with every INSERT/UPDATE/DELETE and waits for those in flight, so the
    -- preflight below sees every row the conversion will rewrite. Bounded by
    -- lock_timeout; the ALTER below then upgrades to ACCESS EXCLUSIVE.
    LOCK TABLE public.governance_reports IN SHARE MODE;

    -- A view or rule that depends on a column would block or silently
    -- survive the rewrite; refuse rather than drop it.
    SELECT string_agg(DISTINCT v.oid::regclass::text, ', ')
      INTO dependents
      FROM pg_depend d
      JOIN pg_rewrite r ON r.oid = d.objid
      JOIN pg_class v ON v.oid = r.ev_class
      JOIN pg_attribute a
        ON a.attrelid = d.refobjid AND a.attnum = d.refobjsubid
     WHERE d.refobjid = 'public.governance_reports'::regclass
       AND a.attname = ANY (to_convert)
       AND v.oid <> 'public.governance_reports'::regclass;
    IF dependents IS NOT NULL THEN
        RAISE EXCEPTION 'FG-C1-PG-RUNTIME-INTEGRITY-001: objects depend on governance_reports report columns (%%); reconcile them before applying 0215', dependents;
    END IF;

    -- Identity preflight over every json value of every row (recursive walk
    -- of the json representation, which keeps each number's original text
    -- and every duplicate key).
    WITH RECURSIVE walk(id, val) AS (
        SELECT g.id, g.report_json
          FROM public.governance_reports g
         WHERE 'report_json' = ANY (to_convert)
        UNION ALL
        SELECT g.id, g.section_hashes::json
          FROM public.governance_reports g
         WHERE 'section_hashes' = ANY (to_convert)
           AND g.section_hashes IS NOT NULL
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
        SELECT id,
               val::text AS before_text,
               (val::text)::jsonb::text AS after_text
          FROM walk
         WHERE json_typeof(val) = 'number'
    ),
    objects AS (
        SELECT id, val FROM walk WHERE json_typeof(val) = 'object'
    )
    SELECT
        (SELECT string_agg(DISTINCT id, ', ')
           FROM numbers
          WHERE (before_text ~ '[.eE]') <> (after_text ~ '[.]')
             OR (before_text ~ '^-' AND after_text !~ '^-')),
        (SELECT string_agg(DISTINCT o.id, ', ')
           FROM objects o
          WHERE (SELECT count(*) - count(DISTINCT k)
                   FROM json_object_keys(o.val) k) > 0)
      INTO bad_numbers, dup_keys;

    IF bad_numbers IS NOT NULL THEN
        RAISE EXCEPTION 'FG-C1-PG-RUNTIME-INTEGRITY-001: converting these governance_reports rows to jsonb would change a number''s verified representation (exponent float or negative zero): %%; nothing applied', bad_numbers;
    END IF;
    IF dup_keys IS NOT NULL THEN
        RAISE EXCEPTION 'FG-C1-PG-RUNTIME-INTEGRITY-001: these governance_reports rows contain duplicate JSON object keys that jsonb would erase: %%; nothing applied', dup_keys;
    END IF;

    FOREACH col IN ARRAY to_convert LOOP
        EXECUTE format(
            'ALTER TABLE public.governance_reports ALTER COLUMN %%I TYPE jsonb USING %%I::jsonb',
            col, col
        );
    END LOOP;
END $$;

-- Postconditions on every path (converted or already canonical).
DO $$
DECLARE
    bad text;
BEGIN
    SELECT string_agg(a.attname || ':' || format_type(a.atttypid, a.atttypmod), ', ')
      INTO bad
      FROM pg_attribute a
     WHERE a.attrelid = 'public.governance_reports'::regclass
       AND a.attname IN ('report_json', 'section_hashes')
       AND format_type(a.atttypid, a.atttypmod) <> 'jsonb';
    IF bad IS NOT NULL THEN
        RAISE EXCEPTION 'FG-C1-PG-RUNTIME-INTEGRITY-001: postcondition failed, not jsonb: %%', bad;
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_attribute
         WHERE attrelid = 'public.governance_reports'::regclass
           AND attname = 'report_json' AND attnotnull
    ) THEN
        RAISE EXCEPTION 'FG-C1-PG-RUNTIME-INTEGRITY-001: postcondition failed, report_json lost NOT NULL';
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_class
         WHERE oid = 'public.governance_reports'::regclass
           AND relrowsecurity AND relforcerowsecurity
    ) THEN
        RAISE EXCEPTION 'FG-C1-PG-RUNTIME-INTEGRITY-001: postcondition failed, governance_reports RLS is not enabled and forced';
    END IF;
    IF to_regproc('public.governance_report_immutability_guard') IS NOT NULL
       AND NOT EXISTS (
        SELECT 1 FROM pg_trigger
         WHERE tgrelid = 'public.governance_reports'::regclass
           AND tgname = 'governance_reports_immutability_guard'
           AND tgenabled <> 'D'
    ) THEN
        RAISE EXCEPTION 'FG-C1-PG-RUNTIME-INTEGRITY-001: postcondition failed, the report immutability trigger is missing or disabled';
    END IF;
END $$;

INSERT INTO public.schema_compatibility (version, min_artifact_head)
VALUES ('0215', '0214') ON CONFLICT (version) DO NOTHING;

SET LOCAL lock_timeout TO DEFAULT;
