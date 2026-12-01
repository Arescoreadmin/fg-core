# FG-PRODUCTION-RELEASE-AUTHORITY-001A — separate runtime and schema execution authority

**Classification:** P0 REPAIR. Stage A of the combined program:
- FG-PRODUCTION-RELEASE-AUTHORITY-001;
- FG-RUNTIME-ELEVATED-CREDENTIALS-001.

**Status:** engineering preparation only.

**Authorization:**
- `check_customer_one_roadmap.py --work-class REPAIR` → AUTHORIZED.
- No migration.
- **Merge is BLOCKED** until the founder approves the deployment containment plan (§16).
- Production release is not authorized.

**Base:** `main` `80cd20efb` (#952).

## 1. Executive summary

Before this change:
- Production API startup always ran ORM `create_all` and every pending SQL migration.
- It did so with `FG_DB_MIGRATION_URL`, an owner/superuser-class credential that therefore stayed in the API process for its whole lifetime.
- Railway deploys every push to `main` without waiting for CI. So merge, application deployment and schema mutation were one event.

Stage A adds two things:
- **A restricted runtime mode.** The API performs no DDL. It needs, and reads, only `FG_DB_URL`, and refuses to start unless its role is restricted and the ledger is compatible.
- **A dedicated canonical migrator.** It is the only schema authority in that mode.

The historical boot path remains available, unchanged, as an explicitly **transitional** mode. It is the default when the mode is unset, so merging Stage A does not change what production does.

Stage A does **not** remove a credential, change a deployment or establish release authorization. Those are founder operations (§16–17) and Stage B (§20).

## 2. Production evidence (FG-PRODUCTION-RLS-PROOF-001 Phase C)

The packages are local and restricted. SHA-256 manifests were re-verified before use:
- C0 `phase-c/20261201T161527Z`;
- C1 `phase-c1-20261201T164137Z`;
- C2 `phase-c2-20261201T170326Z`.

Production state relevant here (C1/C2):
- **Runtime role:** `fg_app` is NOSUPERUSER, NOBYPASSRLS, NOCREATEDB and NOCREATEROLE. It has no database or `public` CREATE privilege, depth-0 membership only, and owns 0 of 399 tables. It would pass every restricted-role assertion below.
- **Table ownership:** all 399 tables are owned by `postgres`. This is ownership evidence only, not proof of the effective privileges of a credential.
- **Credentials in the API environment:**
  - `FG_DB_MIGRATION_URL` is present.
  - `DATABASE_URL` is present and names a non-runtime identity.
- **Deployment:**
  - The API has no healthcheck.
  - Railway `api` deploys from GitHub with `checkSuites: false` (`.railway/railway.ts`).
- **Corrected acceptance matrix (C2):**
  - Counts: 80 PASS, 1 FAIL, 2 NOT VERIFIED, 1 BLOCKED.
  - AC58 FAIL: there is no process-level separation of runtime and migration authority.

## 3. Root cause

`api/db.py:init_db` is both the runtime boot path and the schema authority:
1. On PostgreSQL it builds `mig_engine` from `FG_DB_MIGRATION_URL`. **If that is unset, it silently uses the runtime engine**, so the runtime role is asked to perform DDL.
2. It then runs `Base.metadata.create_all`, `apply_migrations` (one transaction, no lock) and blanket grants.
3. It is called by the FastAPI lifespan on every start.

As a result:
- the API needs the DDL credential;
- every deployment is a potential schema change;
- no step between merge and DDL can refuse.

## 4. Schema authority graph (census of `80cd20efb`)

| # | Path | Entrypoint / caller | Identity | Transaction / lock | Production? | Disposition |
|---|---|---|---|---|---|---|
| S1 | `init_db` → ORM `create_all(checkfirst)` | API lifespan (`api/main.py`), `Makefile` itest, tests | `FG_DB_MIGRATION_URL`, else the runtime | own transaction; no lock | **yes, every boot** | legacy_boot only; restricted never |
| S2 | `init_db` → `apply_migrations` (+ `CREATE TABLE IF NOT EXISTS schema_migrations`) | same | same | one transaction for all pending; no lock | **yes** | legacy_boot only |
| S3 | `init_db` → `_grant_runtime_role_access` (GRANT, ALTER DEFAULT PRIVILEGES) | same | migration engine | own transaction | yes, when separate | legacy_boot only |
| S4 | `api/db_migrations.py main --apply` (CLI) | `docker-compose` `frostgate-migrate`, CI `db-postgres-verify` | `FG_DB_MIGRATION_URL`, **else `FG_DB_URL`** | one transaction | not in Railway | unchanged; **not** equivalent to S1–S3 (no `create_all`, no grants); non-canonical for production |
| S5 | **new** `python -m api.schema_migrator --apply` | operator / migrator deployment | `FG_DB_MIGRATION_URL` only | advisory lock (bounded) + the S1–S3 sequence | not deployed | canonical schema authority |
| S6 | SQLite `create_all`, `_ensure_connectors_sqlite`, `_auto_migrate_sqlite`, `services/*/ensure_sqlite_*`, `testing_control_tower_store`, `api/auth_scopes/mapping.py`, agent queue | dev, tests, the agent | SQLite file | — | no (SQLite) | unchanged; restricted mode refuses SQLite |
| S7 | `admin_gateway` `init_db` (`create_all`) | gateway lifespan, only when **not** prod-like | `AG_DB_URL` → `FG_DB_URL` | — | not in prod mode | unchanged (separate service) |
| S8 | `admin_gateway/alembic.ini` + `migrations` (1 revision) | **manual only**; no code path runs Alembic | `sqlalchemy.url` / env | Alembic | ran once (production has `alembic_version`) | separate schema authority (§21) |
| S9 | `services/embeddings` pgvector checks | API startup | runtime | read-only | yes | no DDL (raises with an operator hint) |
| S10 | Identity projection worker | `admin_gateway.identity.worker_main` | `AG_IDENTITY_DB_URL` → `FG_DB_URL` | DML (`FOR UPDATE SKIP LOCKED`) | yes (feature branch) | no DDL (§22) |

Two further facts:
- No path creates roles or extensions at runtime. Extensions and SECURITY DEFINER functions come only from SQL migrations.
- The migration ledger (`schema_migrations`) is written only by S2, S4 and S5.

Regression coverage before this change:
- S1–S3: `tests/test_migrations_postgres_replay.py` and the PG RLS modules (through `init_db`).
- S4: the CI smoke test.
- The silent fallback in S1 was untested.

## 5. Credential consumer graph

| Variable | Consumers (source) | Connects? | Restricted runtime |
|---|---|---|---|
| `FG_DB_URL` | `api/db.py:_db_url` → `get_engine` (every API session); startup validation; readiness; admin-gateway fallback; worker fallback | yes | **required**, the only credential |
| `FG_DB_MIGRATION_URL` | `api/db.py:_db_migration_url` (`init_db` only); `api/db_migrations.py:_require_db_url` (CLI); `api/identity_backfill_preflight.py` (operator tool); `api/schema_migrator.py` | yes | **never read**; presence reported by name (report-only) or rejected (`FG_DB_REJECT_ELEVATED_CREDENTIALS=1`) |
| `DATABASE_URL` | `api/config/required_env.py` (presence); `api/config/startup_validation.py:_check_localhost_urls` (loopback); compose; CI fixtures; `.railway/railway.ts` | **no code path connects with it** (verified across `api/`, `admin_gateway/`, `services/`, `jobs/`, `agent/`, `tools/`, `scripts/` and settings models; `api/config.py` uses `env_prefix="FG_"`) | not required (it was a historical presence requirement); never read |
| `AG_DB_URL`, `AG_IDENTITY_DB_URL` | admin-gateway, worker | yes | n/a (other services) |

Prohibited fallbacks, now enforced:
- With `FG_DB_URL` unset, the restricted runtime raises `runtime_credential_missing` in `_db_url`, the single resolution point. It never uses SQLite, `DATABASE_URL` or `FG_DB_MIGRATION_URL`.
- The migrator never falls back to `FG_DB_URL` or `DATABASE_URL`.

## 6. Runtime configuration design

There is one new variable on the existing configuration authority (`os.environ`, as `FG_DB_*` already is).

| `FG_DB_EXECUTION_MODE` | Meaning |
|---|---|
| `restricted` | the application runtime; no DDL (§9) |
| `migrator` | reserved for `python -m api.schema_migrator`; an API process refuses to serve (`init_db` raises `migrator_mode_not_servable`, and the lifespan raises) |
| `legacy_boot` / unset | TRANSITIONAL historical boot (§8) |
| anything else | **fails closed** (`execution_mode_invalid`) at the lifespan and at `init_db`/`_db_url` |

The required production environment is mode-specific (`required_prod_env_vars`):
- `restricted` requires `FG_DB_URL` instead of `DATABASE_URL`.
- The legacy list (`REQUIRED_PROD_ENV_VARS`) is unchanged.

Supporting variables:
- `FG_DB_REJECT_ELEVATED_CREDENTIALS` (restricted only): turns the report-only presence warning into a startup refusal.
- `FG_SCHEMA_REVALIDATE_SECONDS` (readiness freshness): default 60, bounded to [0, 3600].

## 7. Dedicated migrator design (`api/schema_migrator.py`)

It reuses `api.db.construct_schema`. That function is now the single owner of the canonical sequence:
1. ORM `create_all(checkfirst)`.
2. `api.db_migrations.apply_migrations`: the existing discovery, ordering, ledger, single transaction and error behaviour.
3. Runtime-role grants.

The legacy boot calls the same function. A static guard proves it is the only caller of `apply_migrations` in `api/db.py`, so there is no second migration engine.

The remaining ORM-only construction dependency is recorded, not removed: migrations 0073+ alter tables first created by `create_all`. It stays inside the migrator and never runs in the restricted runtime. FG-FA-RLS-CONSTRUCTION-ORDER-001 / the schema authority initiative owns removing it.

| Property | Behaviour |
|---|---|
| Credential | `FG_DB_MIGRATION_URL` only, explicitly. It must be a PostgreSQL URL. |
| Runtime role | Named by `FG_DB_RUNTIME_ROLE`, or parsed (without connecting) from `FG_DB_URL`'s username. Identifier-validated. The migrator never needs the runtime password. |
| Identity guard | Refuses to run as the runtime role (`migration_identity_is_runtime_role`). |
| Lock | Session advisory lock `0x4647534348454D41`. It is taken by polling `pg_try_advisory_lock` on an AUTOCOMMIT connection, so the lock holder is never idle in a transaction. The deadline is `FG_MIGRATOR_LOCK_TIMEOUT_SECONDS` (default 60, bounded to 1–600). |
| Ledger preflight | Refused before any statement: a gap, divergent history (an unknown version not newer than the artifact) and a ledger newer than the artifact (`ledger_ahead_of_artifact`). Otherwise `apply_migrations` would skip past or re-run such states. |
| Postflight | The ledger must be compatible with the artifact afterwards. |
| Failure | The migration transaction rolls back (atomic). Exit 5 with `error_class` and `sqlstate` only; no driver message. |
| Evidence | One JSON line: codes, versions, counts, durations, `migration_identity.superuser`, `release_authorization`. No URL, user name, host or password. |
| Process | Imports no ASGI app, server, worker or thread module. A subprocess test asserts that `api.main`, `uvicorn` and `admin_gateway` are not loaded and that one thread exists. |
| Exit codes | 0 ok · 2 configuration · 3 lock timeout · 4 ledger refused · 5 migration failed |

## 8. Transitional compatibility (`legacy_boot`)

This is the current startup behaviour, byte-for-byte equivalent: the same calls in the same order and transactions, now through `construct_schema`.

Each production-like start logs:

```
schema_authority.legacy_boot_ddl mode=legacy_boot transitional=true release_authority=not_established elevated_credentials_present=<names>
```

The log carries variable names only.

It is **not** release authority. **Removal criteria (Stage B):**
- the migrator runs as its own deployment step;
- the API runs `restricted` without elevated variables;
- Stage B then makes an unset or legacy mode a production startup error.

## 9. Restricted runtime startup

`init_db` → `_init_db_restricted` → `verify_restricted_runtime`. This path contains only catalog reads: an allowlist static guard, plus SQL-capture proof (§12).

**Role assertions** (catalog only; the role is judged before anything else is read with it):
- `rolsuper`, `rolbypassrls`, `rolcreaterole` and `rolcreatedb` are all false;
- no `CREATE` on the database or on `public`;
- it owns, or can `SET ROLE` to the owner of, **no** relation or schema (`pg_has_role(..., 'MEMBER')`, which covers NOINHERIT membership);
- it is a member of no superuser, BYPASSRLS, CREATEROLE, CREATEDB or relation-owning role.

**Ledger compatibility** (`analyze_ledger`). The supported window: every migration of the artifact is applied, and anything else is strictly newer.

| Ledger state | Code | Runtime |
|---|---|---|
| all artifact versions | `compatible` | starts |
| plus versions newer than the artifact | `schema_ahead` | **starts** (application-rollback window, cf. the 0213 rollback boundary), with a warning |
| empty / no ledger | `schema_missing` | refuses |
| artifact versions missing at the head | `required_migration_missing` | refuses |
| a version missing below an applied one | `ledger_gap` | refuses |
| an unknown version ≤ the artifact head | `ledger_inconsistent` | refuses |
| ledger complete but a required object missing (`schema_migrations`, `tenants`, `tenant_credentials`) | `required_object_missing` | refuses |

Failure handling:
- Errors are `SchemaAuthorityError(code, detail)`. The detail holds codes and versions only.
- Connection failures become `database_unavailable` plus the driver class and SQLSTATE.
- In production the existing lifespan re-raises, so the process does not start.
- Elsewhere `db_init_ok=False` and readiness answers 503.

## 10. Readiness and error sanitization (FG-READINESS-DETAIL-001)

`/health/live` is unchanged and remains independent of the schema.

`/health/ready` (same contract):
- A DB init failure now answers `db_init_failed` or `db_init_failed:<code>`. It previously embedded the exception text.
- Redis and NATS failures answer `dependencies_unhealthy: redis[; nats]`. They previously embedded the exception and health-check messages.
- A missing SQLite database answers `db_missing`. It previously disclosed the path.
- The full text stays in the logs and in `app.state.db_init_error`, which `/stats/debug` exposes behind status auth.

In restricted mode, readiness re-verifies role and ledger at most every `FG_SCHEMA_REVALIDATE_SECONDS`:
- the check is two catalog reads, never a per-request scan;
- a failure answers `schema_authority_failed:<code>` and clears the cached evidence, so stale evidence never reports ready.

Schema changes after startup only through the migrator; this bounds detection to one interval. `/health` is unchanged.

## 11. Compatibility matrix (A8, disposable PG16.13 and PG18.4)

The #952 rows execute the exact accepted source (`80cd20efb`) from a disposable detached worktree. The catalog column compares the schema fingerprint before and after (§12).

| Application | Schema | Mode | Result PG16 | Result PG18 | Catalog |
|---|---|---|---|---|---|
| #952 | 0213 | historical startup | starts; applies nothing | same | unchanged |
| #952 | 0212 | historical startup | applies 0213 (production history) | same | changed (expected) |
| candidate | 0213 | restricted | starts (`compatible`) | same | unchanged |
| candidate | 0212 | restricted | refuses `required_migration_missing` | same | unchanged |
| candidate | empty | restricted | refuses `schema_missing`; the database stays empty | same | unchanged |
| candidate | empty | migrator | 213 applied, `compatible` | same | constructed |
| candidate | 0212 | migrator | `["0213"]`, `compatible` | same | upgraded |
| candidate | 0213 | migrator | `[]` | same | unchanged |
| candidate | 0213 | transitional (`legacy_boot`) | starts; applies nothing | same | unchanged |
| candidate | 0213 | restricted, no elevated variables | starts | same | unchanged |
| candidate | 0213 | restricted, malformed elevated variables | starts; names reported, never parsed | same | unchanged |
| candidate | 0213 | restricted, rejection enforced | refuses `elevated_credential_present` | same | unchanged |

Rollback-boundary probe (both majors):
- **Setup:** the #952 source booted against a migrator-built 0213 schema with **only** `FG_DB_URL`, the post-T4 environment.
- **Result:** it **fails to start**: `InsufficientPrivilege: permission denied for schema public`. The historical path issues DDL as the runtime role.
- **Catalog:** unchanged. The failure is closed.

## 12. PostgreSQL runtime proof (`tests/test_schema_authority_postgres.py`)

**Identity split.**
- Migration identity: the cluster superuser (production: `postgres`).
- Runtime identity: a fresh LOGIN role, NOSUPERUSER, NOBYPASSRLS, NOCREATEDB, NOCREATEROLE, NOINHERIT, owning nothing.
- Every scenario runs in its own disposable database. `current` is constructed from empty **by the migrator** and cloned with `CREATE DATABASE … TEMPLATE`.

**The application proof** (`test_restricted_runtime_serves_the_business_lifecycle_with_no_ddl`):
- **Start:** the full FastAPI lifespan in `restricted` mode, with only `FG_DB_URL`. `DATABASE_URL` and `FG_DB_MIGRATION_URL` are removed.
- **Health:** readiness answers 200 with `dependencies.schema=compatible`; liveness 200.
- **Workload:**
  - canonical API keys minted on the runtime role;
  - an engagement and finding seeded through `tenant_session`;
  - over HTTP: risk acceptance create → `pending_approval` → `approved` → approval record and decision → `active` → governance report;
  - the exact audit trail `risk_created, risk_submitted, risk_approved, risk_activated`.
- **Cross-tenant:** tenant B gets 404 on read and on transition, and A's record is absent from B's list.
- **SQL capture:** every statement of every engine in the process is captured before execution (`before_cursor_execute` on `Engine`), so a denied attempt is still detected. Results:
  - **0 DDL** statements (CREATE, ALTER, DROP, GRANT, REVOKE, TRUNCATE, COMMENT, REINDEX, CLUSTER, VACUUM, REFRESH, SECURITY LABEL, IMPORT FOREIGN, SET/RESET ROLE, SET SESSION AUTHORIZATION);
  - every statement ran as the runtime role (no elevated engine);
  - `_db_migration_url` was never called.
- **Catalog fingerprint:** byte-identical before and after. It covers relations, columns, indexes, constraints, policies, RLS flags, triggers, functions, ownership, ACLs, memberships, extensions and the ledger.

The other tests in the module cover:
- fresh construction by the migrator;
- the current-schema no-op;
- 0212 → 0213 historical upgrade converging on the fresh fingerprint;
- unsafe-ledger refusal with an unchanged catalog;
- injected failure: atomic rollback (SQLSTATE `22012`, no message) and a successful retry;
- two concurrent migrators (0213 applied exactly once);
- a bounded lock timeout;
- explicit-credential refusals;
- a migrator process with no server or worker;
- five incompatible-schema refusals with an unchanged catalog (an empty database stays empty);
- the newer-schema window;
- six privileged-identity refusals, including the migration superuser used as the runtime identity, plus an invalid password (sanitized);
- elevated-variable reporting and rejection;
- readiness on an empty database and on stale evidence;
- a missing runtime credential;
- legacy boot unchanged.

**Result:** - **New module:** 16/16 on PG16.13 (32.7 s) and on PG18.4 (14.9 s).
- **Mandatory suites, including the new module:**
  - PG16: **1,644 passed** (1,628 baseline + 16), 0 skipped, 0 failed, 255 s;
  - PG18: **1,596 passed** (1,580 + 16), 0 skipped, 0 failed, 111 s.
- **Execution proof:** `tools/ci/check_pg_proof_junit.py 16=… 18=…` → `PostgreSQL proof JUnit check: OK (16, 18)`.

## 13. Negative test matrix (A10)

| # | Scenario | Enforced property | Test |
|---|---|---|---|
| 1 | missing restricted runtime credential | `runtime_credential_missing`; no fallback | unit `test_restricted_runtime_never_falls_back_to_another_database`, PG `..._without_a_runtime_credential_fails_closed` |
| 2 | migration credential absent in restricted runtime | starts (it is not needed) | PG business proof, matrix |
| 3 | `DATABASE_URL` absent in restricted runtime | starts; not required | unit `test_restricted_runtime_requires_the_runtime_credential_not_database_url`, PG business proof |
| 4 | malformed migration URL in restricted runtime | never parsed; reported by name | PG `test_elevated_credential_presence_...`, matrix |
| 5 | elevated fallback attempt | `_db_url` raises in restricted mode | unit #1 |
| 6 | implicit database URL fallback (SQLite default) | refused in restricted mode; preserved in legacy | unit #1 |
| 7 | runtime role is superuser | `runtime_role_superuser` | PG `test_restricted_runtime_refuses_privileged_runtime_identities` |
| 8 | runtime role has BYPASSRLS | `runtime_role_bypassrls` | same |
| 9 | runtime role owns protected tables | `runtime_role_owns_relations` | same |
| 10 | runtime role can assume the owner | `runtime_role_elevated_membership` | same |
| 11 | missing schema | `schema_missing`; the database untouched | PG `test_restricted_runtime_refuses_incompatible_schemas_...` |
| 12 | required migration missing | `required_migration_missing` | same + matrix |
| 13 | ledger gap | `ledger_gap` (runtime and migrator) | same + `test_migrator_refuses_unsafe_ledgers_...` |
| 14 | unsupported newer migration | runtime: `schema_ahead` accepted (policy); migrator: `ledger_ahead_of_artifact` refused | same |
| 15 | database connection failure | `database_unavailable` (class + SQLSTATE) | PG invalid password; `test_migrator_requires_...` |
| 16 | invalid mode | `execution_mode_invalid` at the lifespan | unit `test_unknown_execution_mode_fails_closed`, `test_api_lifespan_refuses_...` |
| 17 | production mode default ambiguity | unset → `legacy_boot`, deterministically, with a transitional warning | unit `test_execution_mode_resolution_is_deterministic`, `test_production_legacy_boot_is_reported_as_transitional` |
| 18 | accidental ORM initialization | allowlist static guard; SQL capture | unit `test_restricted_boot_path_contains_no_schema_mutation`, PG business proof |
| 19 | accidental migration execution | same | same |
| 20 | background worker in migrator mode | import ban; subprocess thread count 1 | unit `test_migrator_does_not_import_...`, PG `test_migrator_process_starts_no_server_and_no_worker` |
| 21 | API server in migrator mode | lifespan raises; `init_db` raises | unit `test_api_lifespan_refuses_migrator_and_unknown_modes`, `test_restricted_runtime_refuses_sqlite_and_migrator_mode_refuses_init` |
| 22 | migration failure and rollback | exit 5; catalog unchanged; retry succeeds | PG `test_failed_migration_rolls_back_and_a_retry_succeeds` |
| 23 | lock contention | exit 3 within the deadline; ledger unchanged | PG `test_lock_contention_is_bounded` |
| 24 | duplicate migrator invocation | serialized; each migration applied once | PG `test_concurrent_migrators_apply_each_migration_once` |
| 25 | readiness false positive | 503 on an empty schema and on stale evidence | PG `test_readiness_fails_on_...` |
| 26 | secret-bearing startup exception | detail holds codes/versions only | PG refusals assert no password/host |
| 27 | secret-bearing readiness exception | stable codes | unit `test_readiness_*_sanitized`, `..._not_the_exception`, static guard |
| 28 | stale schema compatibility evidence | revalidation interval; a failure clears the cache | PG `test_readiness_fails_on_a_missing_schema_and_on_stale_evidence` |
| 29 | existing development initialization | SQLite `init_db` unchanged | unit `test_existing_sqlite_development_initialization_is_preserved` |
| 30 | existing SQLite test compatibility | fg-fast and fg-security suites | §15 |

## 14. Mutation results (A12)

| ID | Mutation | File | Detected by (exit ≠ 0) | Restored (SHA-256) |
|---|---|---|---|---|
| M01 | reintroduce ORM create_all in restricted runtime | `api/db.py` | DETECTED: unit+static, postgres16 | yes `b9df217be0c6` |
| M02 | reintroduce startup migration execution in restricted runtime | `api/db.py` | DETECTED: unit+static, postgres16 | yes `b9df217be0c6` |
| M03 | require DATABASE_URL in restricted runtime | `api/config/required_env.py` | DETECTED: unit+static | yes `b2fca4db14d0` |
| M04 | require FG_DB_MIGRATION_URL in restricted runtime | `api/config/required_env.py` | DETECTED: unit+static | yes `b2fca4db14d0` |
| M05 | fall back to migration credentials | `api/db.py` | DETECTED: unit+static, postgres16 | yes `b9df217be0c6` |
| M06 | fall back to an unrelated database URL (DATABASE_URL) | `api/db.py` | DETECTED: unit+static, postgres16 | yes `b9df217be0c6` |
| M07 | accept a superuser runtime identity | `api/schema_authority.py` | DETECTED: postgres16 | yes `ea590cb845eb` |
| M08 | accept BYPASSRLS | `api/schema_authority.py` | DETECTED: postgres16 | yes `ea590cb845eb` |
| M09 | accept protected-table ownership | `api/schema_authority.py` | DETECTED: postgres16 | yes `ea590cb845eb` |
| M10 | accept migration-owner membership | `api/schema_authority.py` | DETECTED: postgres16 | yes `ea590cb845eb` |
| M11 | skip required schema compatibility | `api/schema_authority.py` | DETECTED: unit+static, postgres16 | yes `ea590cb845eb` |
| M12 | accept a missing migration | `api/schema_authority.py` | DETECTED: unit+static, postgres16 | yes `ea590cb845eb` |
| M13 | accept a ledger gap | `api/schema_authority.py` | DETECTED: unit+static, postgres16 | yes `ea590cb845eb` |
| M14 | report readiness despite missing schema (no revalidation) | `api/main.py` | DETECTED: unit+static (passed), postgres16 | yes `0ef1cdb7768d` |
| M15 | report readiness despite invalid runtime authority (swallow revalidation failure) | `api/schema_authority.py` | DETECTED: postgres16 | yes `ea590cb845eb` |
| M16 | start the API server in migrator mode | `api/main.py` | DETECTED: unit+static | yes `0ef1cdb7768d` |
| M17 | start an unrelated worker in migrator mode | `api/schema_migrator.py` | DETECTED: unit+static, postgres16 (passed) | yes `3159fa44fbfb` |
| M18 | permit concurrent unsafe migration execution (no lock) | `api/schema_migrator.py` | DETECTED: postgres16 | yes `3159fa44fbfb` |
| M19 | swallow migration failure | `api/schema_migrator.py` | DETECTED: postgres16 | yes `3159fa44fbfb` |
| M20 | expose raw credential-bearing exception in readiness | `api/main.py` | DETECTED: unit+static | yes `0ef1cdb7768d` |
| M21 | permit unknown execution mode | `api/schema_authority.py` | DETECTED: unit+static | yes `ea590cb845eb` |
| M22 | implicit production fallback to the SQLite default | `api/db.py` | DETECTED: unit+static, postgres16 | yes `b9df217be0c6` |
| M23 | remove the PostgreSQL 16 proof membership | `.github/workflows/ci.yml` | DETECTED: invariant-coverage, unit+static | yes `99cc9f010510` |
| M24 | remove the PostgreSQL 18 proof membership | `.github/workflows/ci.yml` | DETECTED: invariant-coverage, unit+static | yes `99cc9f010510` |
| M25 | remove the mandatory execution-proof step | `.github/workflows/ci.yml` | DETECTED: junit-step-guard | yes `99cc9f010510` |
| M26 | remove the enforcing invariant reference | `tools/testing/policy/invariants.yaml` | DETECTED: unit+static, invariant-coverage (passed) | yes `63c5a916b525` |
| M27 | weaken canonical tenant-session binding | `api/db.py` | DETECTED: postgres16 | yes `b9df217be0c6` |
| M28 | unexpected runtime catalog mutation in restricted boot | `api/db.py` | DETECTED: unit+static, postgres16 | yes `b9df217be0c6` |

**Result:** 28/28 detected. Every mutation was executed in a disposable worktree, and every file was restored and hash-verified.

Single-detector notes:
- **M14:** the static check still saw the revalidation name in an import line; PostgreSQL readiness caught it.
- **M17:** the subprocess test exercises only `--status`; the import ban caught it.
- **M26:** invariant coverage did not flag the renamed entry; the registry unit test did.

Independent containment:
- **M27** (tenant binding removed): also contained by FORCE RLS (`new row violates row-level security policy`).
- **M19** (swallowed migration failure): also contained by the migrator postflight (`postflight_incompatible`).
- **M25** is guarded by the existing `tests/tools/test_invariant_registry.py::test_pg_proof_junit_step_runs_on_both_majors_in_the_real_workflow`.

## 15. Engineering validation

All gates ran locally and sequentially on the final source.

| Gate | Result | Baseline (#952) |
|---|---|---|
| `make audit-coverage-check` | PASS: 77/77 routes audited, 0 exceptions | 77/77, 0 |
| `make sql-migration-percent-guard`, `check-core-rls`, `check-connectors-rls` | PASS (no migration change) | — |
| `make testing-module-workflow-check` | PASS | — |
| `make fg-contract` | PASS | — |
| `tools/ci/check_security_regression_gates.py` | PASS | — |
| `tools/testing/security/check_invariant_coverage.py --changed …` | PASS (`INV-SCHEMA-AUTHORITY-001` registered on PG16 and PG18) | — |
| `tools/ci/check_timeout_hierarchy.py` | PASS | — |
| `tools/ci/fg_full_shard.py --validate --total-shards 10` | PASS | — |
| `make test-core-invariants` | 56 passed, 2 skipped | 56 |
| `make agent-unit` | 688 passed, 1 skipped | 688 |
| `make ci-assessment-security` | 399 passed | 399 |
| `make fg-security` | 1,782 passed, 1 skipped (1,734 + the 48 new tests) | 1,734 |
| `make fg-fast-full` | PASS: 1,210 passed, 2 skipped, plus sub-gates 5/10/5/7; offline simulation evidence GREEN (6/6) | 1,210 |
| PG16 mandatory suite | 1,644 passed, 0 skipped | 1,628 |
| PG18 mandatory suite | 1,596 passed, 0 skipped | 1,580 |
| `tools/ci/check_pg_proof_junit.py` | OK (16, 18) | OK |
| `make soc-review-sync` | PASS (SOC execution-gates entry added) | — |

**Performance (A16, PG18.4, disposable):**

| Measurement | Result |
|---|---|
| Restricted verification (role + ledger + objects) | median 2.05 ms, p95 2.34 ms |
| Restricted application startup (full lifespan) | 569 ms |
| Readiness, cached evidence | 1.69 ms |
| Readiness, revalidating every request | 3.94 ms |
| Migrator `--status` | 6 ms |
| Migrator `--apply` on a current schema | 20 ms |
| Migrator fresh construction (213 migrations) | 1.9 s |

Bounds:
- **Lock wait:** at most `FG_MIGRATOR_LOCK_TIMEOUT_SECONDS` (60 s default); the test measured exit 3 within 10 s at a 1 s deadline.
- **Connections:** the restricted runtime adds no connections beyond the existing engine. The migrator uses one lock connection plus the canonical sequence's pool.

**Scope:** no dependency was changed and no frontend file was touched. The accepted frontend dependency correction is untouched.

## 16. Deployment containment plan (founder decision; nothing executed)

**The bypass path (verified from `.railway/railway.ts` and C1/C2 metadata):**
- Railway `api` builds and deploys every push to `main` through the GitHub integration with `checkSuites: false`. It does not wait for CI, and no GitHub environment approval gates it.
- Railway configuration changes are applied by the founder in the dashboard. `railway.ts` is a pulled snapshot, and no workflow applies it.

**What a merge of Stage A deploys:**
- With `FG_DB_EXECUTION_MODE` unset (production today), the API boots through the unchanged legacy path.
- Observable differences:
  1. readiness 503 details are codes only;
  2. one `schema_authority.legacy_boot_ddl` warning per start;
  3. an *invalid* `FG_DB_EXECUTION_MODE` would now stop startup. Production sets none, per the C1 variable names.
- It is behaviour-neutral but **still an unattended production startup deployment**. Hence the hard blocker.

**Founder containment options before merge** (pick one; verify each in the Railway dashboard, because Railway behaviour was not exercised here):

| Option | Action | Effect on the running deployment |
|---|---|---|
| C-1 (recommended) | `api` → Settings → Source: enable "Wait for CI" (check suites) **and** configure the healthcheck (C2 `HEALTHCHECK_ASSESSMENT.md`: path `/health/ready`, timeout 120 s) | The setting changes alone should not redeploy. The next deploy waits for CI and is swapped only once ready. |
| C-2 | Disconnect automatic deploys for `api` (Source → disconnect / disable auto-deploy); deploy merges manually from an exact commit | The running deployment stays; every deploy becomes an explicit act tied to one commit |
| C-3 | Accept the auto-deploy of a behaviour-neutral build | Watch the first boot: the `legacy_boot_ddl` line, readiness 200; roll back to `80cd20efb` (≥ `d87b60985`) if needed |

**If none is approved, Stage A merge remains BLOCKED.**

**Service identity.** Today `api` is the only service with the core image's start command. A separate migrator service must be created (§17), because a Railway pre-deploy command runs with the *same* service variables and would keep `FG_DB_MIGRATION_URL` in the API's environment.

## 17. Credential transition plan (founder-executed, after merge and containment)

Each step is independently reversible. Expected log lines contain variable names only.

| Step | Action | Expected | Reversal |
|---|---|---|---|
| T0 | Preconditions: G1 HTTP checks (C2); healthcheck configured; production `/health/ready` = 200 | — | — |
| T1 | Create Railway service `schema-migrator`: same repo and Dockerfile; start `python -m api.schema_migrator --apply`; restart policy *never*; no domain; no auto-deploy. Variables: `FG_DB_MIGRATION_URL` (reference the existing value), `FG_DB_RUNTIME_ROLE=fg_app`, `FG_ENV=prod`. | no effect on `api` | delete the service |
| T2 | Run it once with start command `python -m api.schema_migrator --status` | JSON `result=ok`, `ledger_before=compatible`, `pending=0`, `artifact_head=0213`, `migration_identity.superuser=true` (expected given C1) | — |
| T3 | `api`: set `FG_DB_EXECUTION_MODE=restricted`; deploy | `schema_authority.mode mode=restricted elevated_credentials_present=FG_DB_MIGRATION_URL,DATABASE_URL`, then `schema_authority.elevated_credential_present … enforcement=report_only`; readiness 200 with `dependencies.schema=compatible` | unset the variable (back to legacy) |
| T4 | `api`: remove `FG_DB_MIGRATION_URL` and `DATABASE_URL`; deploy | `elevated_credentials_present=none`; readiness 200 | §19 (not: restore the credential) |
| T5 | `api`: set `FG_DB_REJECT_ELEVATED_CREDENTIALS=1`; deploy | unchanged; a re-added elevated variable now stops startup | unset |
| T6 | Every later schema change: deploy the migrator from the release commit, run `--apply`, then deploy `api` from the same commit | the API refuses (`schema_incompatible`) if the migrator was skipped, and the healthcheck keeps the old deployment | — |

Afterwards, `FG_DB_MIGRATION_URL` exists only in `schema-migrator`. Rotating the migration credential is a separate decision (FG-RUNTIME-ELEVATED-CREDENTIALS-001 Stage B).

## 18. Healthcheck configuration plan

As C2 `HEALTHCHECK_ASSESSMENT.md` (preserved): path `/health/ready`, timeout 120 s.

Stage A strengthens readiness: in restricted mode it now fails on an incompatible ledger or a non-restricted role. Configure it **before** T3, so that a restricted deploy that fails verification is never swapped in. Migrations no longer run at API boot after T3, so the C2 caveat ("migrations run before the healthcheck") no longer applies to the API.

## 19. Rollback boundary

- With 0213 applied, do not roll the application back below `d87b60985` (unchanged).
- **Stage A introduces a stricter boundary after T4:** - **Measured (§11):** the #952 application cannot boot once the API holds only `FG_DB_URL`. It fails closed with `permission denied for schema public`.
- **Therefore:**
  - after T4 (migration credential removed from `api`), the minimum rollback target is **the Stage A merge commit**;
  - before T4, the `d87b60985` boundary applies;
  - in restricted mode, an application rollback to any Stage A or later commit needs no credential change.
- A new application whose artifact needs a migration the database lacks refuses `schema_incompatible`. With the healthcheck configured, the previous deployment keeps serving.
- Restoring `FG_DB_MIGRATION_URL` to `api` is **not** a rollback mechanism. A genuine emergency would need explicit founder authorization and a bounded recovery plan: re-add it, roll back, then remove it again with T4.

## 20. Stage B interface

`api.schema_migrator.release_authorization(evidence)` is the single extension point. It runs before any statement, and every evidence record carries its result.

In Stage A it returns `not_enforced`:
- a static guard proves that its body is exactly that constant;
- no environment variable can satisfy it;
- no signing secret or key exists in the API or the migrator.

Stage B (FG-PRODUCTION-RELEASE-AUTHORITY-001B) binds a signed record to:
- repository, commit and artifact digest;
- the migration manifest digest and the predecessor schema fingerprint (the probe v4 subset);
- environment, service and operation;
- approver, issuance time and expiry;
- a single-use release id, with execution state stored in the database (replay, revocation and concurrency protection).

A release authorization is never generated by the artifact it authorizes.

## 21. Admin Gateway boundary (unchanged)

The gateway is a separate schema authority:
- `admin_gateway/alembic.ini` + `admin_gateway/migrations` (one revision, `20250128_000001_create_products_tables`; production has `alembic_version`, `products` and `product_endpoints` without RLS);
- `create_all` only when not prod-like;
- no code path runs Alembic automatically;
- its database identity is `AG_DB_URL` → `FG_DB_URL`. The production identity is NOT VERIFIED (C2 G2).

The running revision has no commit provenance (C2).

Required future integration:
- keep its own Alembic engine; do not merge it into the core runner;
- run `alembic upgrade` only from a governed migrator step authorized by the same Stage B record (`service: "admin-gateway"`, Alembic head set);
- give it a least-privilege runtime role separate from `fg_app` and `postgres`;
- redeploy it from a known `main` commit first.

## 22. Projection worker boundary (unchanged)

- **Source authority.** `admin_gateway/identity/worker_main.py` and `projection_worker.py` exist on `main`. They are **identical** to the deployed `347d4465` for `admin_gateway/identity/` and `admin_gateway/db/` (`git diff` is empty). Only the Railway source branch (`feat/auth-role-001c-worker-deployment`) is off-`main`.
- **What it does.** It polls `identity_projection_outbox` with `FOR UPDATE SKIP LOCKED`, without tenant binding. That table has FORCE RLS with a tenant-equality policy.
- **Consequence.** As `fg_app` it sees no rows (fail-closed, non-functional). As an owner or superuser it works by bypassing RLS. Which applies is unverified (C2 G2/G3); this record does not assume a superuser.
- **Least privilege options:**
  - a dedicated `fg_identity_projector` role whose cross-tenant read is limited by GRANTs to the outbox and projection tables;
  - a SECURITY DEFINER claim function owned by a non-superuser (aligned with FG-DB-SECURITY-DEFINER-001).
- **Retirement risk:** a stall of the Auth0 projection, if it currently works.
- **Redeploy risk:** an unchanged code path with whatever credential it has today.
- **Next bounded scope:** FG-IDENTITY-PROJECTION-AUTHORITY-001, after G2/G3. No change in Stage A.

## 23. Residual risks

- **P0:** the elevated credential remains in the API until T3–T4. Stage A only makes its removal possible.
- **P0:** auto-deploy without CI (`checkSuites: false`) until C-1 or C-2.
- **Release authorization:** not enforced (Stage B).
- **CLI fallback (S4):** `api/db_migrations.py` CLI keeps its `FG_DB_URL` fallback. It is non-canonical for production; compose and CI use it.
- **ORM-only construction:** the migrator still depends on ORM `create_all` (recorded).
- **Gateway and worker:** provenance and credentials are unverified.
- **Readiness interval:** readiness revalidates at most every 60 s, so a schema regression made between checks is detected within one interval.

## 24. Acceptance matrix

| AC | Status | Evidence |
|---|---|---|
| AC01 | PASS | `check_customer_one_roadmap.py --work-class REPAIR` → AUTHORIZED |
| AC02 | PASS | `80cd20efb` is HEAD and `origin/main`; ancestry verified |
| AC03 | PASS | C0, C1 and C2 `SHA256SUMS` verified before use |
| AC04 | PASS | §4 (10 paths) |
| AC05 | PASS | §5 |
| AC06 | PASS | SHA-256 `5a0c7079…cedd0` before and after; never staged |
| AC07 | PASS | validation worktrees 948/949/950/952 untouched (a separate disposable worktree was used) |
| AC08 | PASS | `fg-revenue-ops` never opened or written |
| AC09 | PASS | no production connection, probe or HTTP request |
| AC10 | PASS | no deployment, Railway, Vercel or GitHub settings change |
| AC11 | PASS | `FG_DB_URL` only; PG proof (all statements as the runtime role) |
| AC12 | PASS | the business proof runs with `FG_DB_MIGRATION_URL` removed |
| AC13 | PASS | `required_prod_env_vars` (unit); the business proof runs without `DATABASE_URL` |
| AC14 | PASS | unit + PG + M05/M06/M22 |
| AC15 | PASS | invalid password → `database_unavailable` (PG) |
| AC16 | PASS | BYPASSRLS refused (PG, M08) |
| AC17 | PASS | ownership refused (PG, M09) |
| AC18 | PASS | owner membership refused (PG, M10) |
| AC19 | PASS | details carry codes and SQLSTATE only (PG, unit) |
| AC20 | PASS | full lifespan on the restricted role, PG16 + PG18 |
| AC21 | PASS | `api/schema_migrator.py` |
| AC22 | PASS | static guard: `construct_schema` is the only `apply_migrations` caller |
| AC23 | PASS | SQL capture: 0 DDL; allowlist guard; M01 |
| AC24 | PASS | same; M02 |
| AC25 | PASS | an empty database stays empty; fingerprints unchanged |
| AC26 | PASS | catalog fingerprint identical (PG16 + PG18) |
| AC27 | PASS | fresh construction by the migrator (PG, matrix) |
| AC28 | PASS | 0212→0213 converges on the fresh fingerprint; #952 legacy on 0212 applies 0213 |
| AC29 | PASS | `schema_migrations` unchanged in form and use |
| AC30 | PASS | no file under `migrations/` changed |
| AC31 | PASS | injected failure: catalog unchanged; retry succeeds |
| AC32 | PASS | concurrent migrators apply 0213 exactly once |
| AC33 | PASS | bounded lock timeout (exit 3) |
| AC34 | PASS | subprocess: no `api.main`/`uvicorn`; lifespan refuses the migrator mode |
| AC35 | PASS | subprocess thread count 1; import ban; M17 |
| AC36 | PASS | matrix + PG |
| AC37 | PASS | PG readiness on an empty database |
| AC38 | PASS | matrix 0212 row; PG |
| AC39 | PASS | PG + unit |
| AC40 | PASS | `schema_ahead` policy (runtime accepts; migrator refuses) |
| AC41 | PASS | `database_unavailable`; readiness 503 |
| AC42 | PASS | Redis failure → `dependencies_unhealthy: redis` (unit); existing behaviour kept |
| AC43 | PASS | liveness 200 while readiness is 503 (PG) |
| AC44 | PASS | unit + static guard (FG-READINESS-DETAIL-001) |
| AC45 | PASS | §8 |
| AC46 | PASS | unset → `legacy_boot`, deterministically; unknown values fail closed |
| AC47 | PASS | SQLite `init_db` unit test |
| AC48 | PASS | fg-security, agent-unit and assessment-security suites green |
| AC49 | PASS | §11 on PG16 + PG18 |
| AC50 | PASS | §19 (measured) |
| AC51 | PASS | risk lifecycle + governance report over HTTP (PG) |
| AC52 | PASS | `tenant_session` binding; M27 detected |
| AC53 | PASS | PG business proof; the existing 1,644/1,596 suites |
| AC54 | PASS | `POST /governance-reports` 201 under the restricted runtime |
| AC55 | PASS | exact audit trail; the existing atomic-audit test in the suites |
| AC56 | PASS | 404 read/transition, list exclusion (PG) |
| AC57 | PASS | no elevated variable present during the proof |
| AC58 | PASS | PG16: 1,644 passed |
| AC59 | PASS | PG18: 1,596 passed |
| AC60 | PASS | the new module in both CI steps; JUnit check OK |
| AC61 | PASS | existing modules unchanged; invariant coverage PASS |
| AC62 | PASS | `check_pg_proof_junit.py` OK (16, 18) |
| AC63 | PASS | `INV-SCHEMA-AUTHORITY-001` + static guards |
| AC64 | PASS | 28/28 detected (§14) |
| AC65 | PASS | 28/28 restored and hash-verified |
| AC66 | PASS | 77/77 |
| AC67 | PASS | 0 exceptions |
| AC68 | PASS | RLS gates + PG suites |
| AC69 | PASS | `make fg-contract` |
| AC70 | PASS | §15 (all gates green) |
| AC71 | PASS | shard validate |
| AC72 | PASS | regenerated by `tools/ci/run_offline_ceremony_simulation.py` after the final change; `make verify-offline-simulation-evidence` OK (GREEN, 6/6) |
| AC73 | PASS | no frontend or lockfile change |
| AC74 | PASS | per-test databases and roles dropped; the disposable containers and worktrees are removed after evidence capture |
| AC75 | PASS | §16 |
| AC76 | PASS | §16 prepared. **Approval: not given (BLOCKED for merge).** |
| AC77 | PASS | §17 prepared; not executed |
| AC78 | PASS | §18 prepared; not executed |
| AC79 | PASS | §21 |
| AC80 | PASS | §22 |
| AC81 | PASS | §20 (hook only; nothing enforced) |
| AC82 | PASS | production release explicitly unauthorized |
| AC83 | PASS | draft PR; merge BLOCKED pending containment approval |
| AC84 | PASS | commercial activation remains BLOCKED |

These results are about engineering preparation only. Production containment is **NOT ESTABLISHED**:
- the elevated credential is still in production `api`;
- auto-deploy without CI is still active;
- release authorization is not enforced.
