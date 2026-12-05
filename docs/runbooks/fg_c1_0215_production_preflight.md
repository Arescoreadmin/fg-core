# Runbook: migration 0215 production preflight (read-only)

**Work item:** FG-C1-PG-RUNTIME-INTEGRITY-001 (C1-GAP-0028), PR #965.

**Status:** prepared, **never executed against production**. Production compatibility is **NOT_VERIFIED**. Running this runbook needs founder authorization for read-only production access. Applying 0215 needs a separate release authorization.

This subsystem is NOT standalone. It is a tenant-scoped component of the Field Assessment Engagement Substrate.

## 1. What 0215 does

0215 converts `governance_reports.report_json` and `section_hashes` from `json` to `jsonb`, but only where they are still `json`. Each column falls into one of three cases:

| Column state | What 0215 does |
|---|---|
| Already `jsonb` | Nothing: no rewrite, only a catalog read. |
| `json`, and the preflight passes | `SHARE` lock (writers wait), then the preflight, then `ALTER COLUMN TYPE jsonb` (`ACCESS EXCLUSIVE`, table rewrite). Every step runs in the migrator's single transaction. |
| Any other state | Aborts, and nothing is applied. See the list below. |

It aborts with nothing applied when it finds:
- another type;
- a missing column;
- a dependent view or rule;
- a number whose verified form would change;
- a duplicate key;
- a `\u0000` or unpaired surrogate;
- a lock wait over 5 s.

No report is re-signed or rewritten. Reports keep their manifest hash and signatures. This was proven on PostgreSQL 16.13 and 18.4, including across separate application processes and across the baseline and repaired code.

## 2. Read-only preflight

Run [`sql/fg_c1_0215_preflight_readonly.sql`](sql/fg_c1_0215_preflight_readonly.sql). It is one `SELECT` that writes nothing, and `tests/test_report_jsonb_migration_postgres.py` runs it against the migration on both PostgreSQL majors.

```sql
BEGIN TRANSACTION READ ONLY;
SET LOCAL statement_timeout = '120s';   -- abort, never wait indefinitely
SET LOCAL lock_timeout = '2s';
\i docs/runbooks/sql/fg_c1_0215_preflight_readonly.sql
ROLLBACK;
```

**Role:**
- Use a read role that can read `governance_reports` under RLS. That means the table owner, or a role with `BYPASSRLS` used only for this read.
- The restricted app role sees no rows without a tenant context, so its results are meaningless here.
- Never use a write-capable session for this step.

**Load:** the query walks every stored JSON value.
- Measured locally, it took 3.1–3.3 s for 2,001 reports of about 41 KB each.
- Run it off-peak and keep the statement timeout.
- If it times out, the volume is above the measured envelope. Re-plan before continuing.

## 3. What to record

The preflight returns one JSON object. Record the whole object in the release evidence.

| Item | Preflight field |
|---|---|
| Current column types | `column_types`, `report_json_not_null` |
| Whether 0215 is already applied; ledger tail | `migration_0215_recorded`, `latest_recorded_migrations` |
| Report count | `row_count` |
| Relation, TOAST, index and total size | `heap_bytes`, `toast_bytes`, `index_bytes`, `total_bytes`, `json_column_bytes` |
| Dependent objects | `dependent_objects` |
| Integrity compatibility | `identity_changing_number_rows`, `duplicate_key_rows`, `unsupported_escape_candidate_rows` |
| Encoding | `server_encoding` (must be `UTF8`) |
| RLS and immutability | `rls_enabled_forced`, `immutability_trigger` |
| Lock and transaction exposure | `other_sessions_holding_locks`, `oldest_other_transaction_seconds` |
| Verdict | `verdict` |

The verdict is one of:
- `ALREADY_JSONB_NO_OP`
- `CONVERTIBLE`
- `BLOCKED_UNSUPPORTED_SCHEMA`
- `BLOCKED_DEPENDENT_OBJECTS`
- `BLOCKED_IDENTITY_FINDINGS`
- `BLOCKED_ENCODING`

`oldest_other_transaction_seconds` covers only sessions this role may see. Without `pg_read_all_stats` it may be incomplete.

## 4. Expected lock behaviour

| Phase | Lock | Effect on the application |
|---|---|---|
| Type check | none beyond catalog | none |
| `LOCK … IN SHARE MODE` | `SHARE` | Report inserts and updates wait until the transaction ends. Reads continue. |
| Preflight inside 0215 | `SHARE` held | As above, for the duration of the walk. Measured locally: 3.1–3.3 s at 2,001 × 41 KB. |
| `ALTER COLUMN TYPE` | `ACCESS EXCLUSIVE` | Reads and writes of `governance_reports` wait. Measured locally: 0.75 s at the same volume. |

**Lock waits:** each lock wait is capped at 5 s (`lock_timeout`). While 0215 waits for a lock, later lock requests queue behind it, so application queries on the table can stall for up to 5 s even if 0215 then gives up.

**Deadlocks:** a deadlock with an application transaction aborts one side. If 0215 is aborted, it applies nothing and can be retried.

**Local timings are not a production maintenance window.** Derive the window from the measured `json_column_bytes` and `row_count`, plus margin, and agree it before applying.

## 5. Runtime and storage requirements

**Disk:**
- The rewrite writes a new copy of the heap and TOAST and rebuilds the indexes.
- Before the old copy is released at commit, free disk must exceed the current `total_bytes` plus about 20%. The table grew 16% locally, plus WAL.
- WAL volume is about the size of the new table. Check replica lag and the WAL archive capacity.

**Runtime:** about preflight + rewrite. Scale the local figures linearly by `json_column_bytes` as a first estimate only.

## 6. Backup and recovery prerequisites

1. **A verified backup.** A fresh logical or physical backup, or a confirmed point-in-time-recovery window, covering the moment before the apply. Restore must be tested for this database.
2. **Rollback inside the transaction:** a failure or interruption during 0215 rolls back, because it is one transaction. This was proven by terminating the backend mid-migration.
3. **Rollback after commit:** 0215 is forward-only. Leaving `jsonb` means a restore, or a separately authorized reverse migration. None exists, and none is needed for identity, which is preserved.
4. **Previous artifact:** an artifact at 0214 runs unchanged on the converted schema. `schema_compatibility` declares `0215 → 0214`.

## 7. Release authorization requirements

**Signed release authorization:**
- 0215 must be applied through the canonical schema authority (`python -m api.schema_migrator`). See `docs/security/FG_PRODUCTION_RELEASE_AUTHORITY_001B.md`.
- The signed release authorization must name the migration manifest that contains 0215.

**No bypass:**
- Never run the SQL file by hand.
- Never use `apply_migrations` directly against production.

**Deployment containment is required first.** While production boots in legacy mode, starting an artifact that contains 0215 makes the API's own startup (`init_db`) try to apply it. If the preflight inside 0215 then aborts, or the lock times out, the API fails to start.

**Before merge or deploy:**
1. This preflight has returned `CONVERTIBLE` or `ALREADY_JSONB_NO_OP`.
2. The founder has approved the window.
3. Containment is verified.

## 8. Operator abort criteria

Do not apply 0215, and escalate, if any of the following holds:
- The verdict is anything other than `CONVERTIBLE` or `ALREADY_JSONB_NO_OP`.
- `rls_enabled_forced` is not `[true, true]`, or `immutability_trigger` is not `O`.
- Free disk is below the requirement in §5, or replica lag and the WAL archive cannot absorb the rewrite.
- A long-running transaction (`oldest_other_transaction_seconds`) cannot be ended in the window.
- No verified backup or point-in-time-recovery window exists.
- No signed release authorization exists, or deployment containment is unverified.
- The preflight timed out.

**Blocked rows:** rows listed under `identity_changing_number_rows`, `duplicate_key_rows` or `unsupported_escape_candidate_rows` are historical evidence. Do not edit them to make the migration pass. Disposition needs a founder decision: keep them in a `json` archive table, or re-issue them. 0215 will refuse to proceed while they remain.

## 9. Not done by this PR

- No production query has been run.
- Production column types, row count and sizes are unknown.
- No window has been agreed.
- No backup has been verified.
