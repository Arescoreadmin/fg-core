# PostgreSQL schema and tenant transaction integrity (FG-C1-PG-RUNTIME-INTEGRITY-001)

This subsystem is NOT standalone. It is a tenant-scoped component of the Field Assessment Engagement Substrate.

Program FG-CUSTOMER-ONE-001, proposed directive I-12, milestone C1-05.

- **Gaps:**
  - C1-GAP-0028 (P1): repaired.
  - C1-GAP-0029 (P1): repaired.
  - C1-GAP-0030 (P2): blocked on founder decision D-9.
- **Work class:** `REPAIR` (defect repair; `tools/ci/check_customer_one_roadmap.py --work-class REPAIR` exits 0). It is not a `next_sequence` authorization.
- **Invariants:** `INV-REPORT-JSONB-001` and `INV-TENANT-TXN-001`.

## 1. Defects

### 1.1 C1-GAP-0028: report content stored as `json`

1. `governance_reports.report_json` and `section_hashes` were declared in the ORM as generic `JSON`.
2. `api.db.construct_schema` runs ORM `create_all` before the SQL migrations. A freshly built database therefore got `json` columns.
3. Migrations 0055 (`CREATE TABLE IF NOT EXISTS ... JSONB`) and 0064 (`ADD COLUMN IF NOT EXISTS ... JSONB`) then did nothing.
4. The 0083 immutability trigger compares `NEW.report_json IS DISTINCT FROM OLD.report_json`, and `json` has no equality operator.
5. As a result, every UPDATE of a finalized report failed with `operator does not exist: json = json`:
   - QA approval returned 500 and rolled back.
   - No report could reach a released state.

A database built from migrations only already had JSONB.

### 1.2 C1-GAP-0029: tenant context lost after commit

1. The RLS tenant setting (`app.tenant_id`, `set_config(..., true)`) is transaction-local. `COMMIT` and `ROLLBACK` clear it.
2. Field Assessment routes bound it once per request, then committed.
3. Any later database access on the same session ran with no tenant, and FORCE RLS hid the row. This covers:
   - an explicit `refresh` or query;
   - the lazy reload of an attribute that `expire_on_commit` had expired.

As a result, each of the 15 audited write routes **committed its change and then answered HTTP 500**. A client retry could duplicate a non-idempotent effect, such as a second scan result, artifact or bundle.

### 1.3 C1-GAP-0030: legacy grant-secret sessions (not changed)

`POST /portal/authenticate` issues a grant session. The portal scope middleware then reads FORCE-RLS `portal_grant_sessions` without a tenant and refuses every use with 403 `PORTAL_SESSION_INVALID`.

Re-verified unchanged on PostgreSQL 16 and 18: the session fails closed and discloses nothing. Both possible fixes change authentication behaviour, and that needs founder decision D-9:
- retire grant secrets in core outside isolated development and synthetic environments (preferred);
- repair grant-session validation.

This change does neither.

## 2. Schema ownership and migration 0215

### 2.1 Ownership

The SQL migrations own the canonical schema. The ORM must produce the same column types, because `create_all` runs first.

`api/db_models_governance_report.py` therefore declares `JSON().with_variant(JSONB(), "postgresql")`:
- JSONB on PostgreSQL.
- Unchanged JSON on SQLite. No SQLite behaviour reaches PostgreSQL.

### 2.2 What migration 0215 does

`migrations/postgres/0215_governance_report_jsonb_integrity.sql`:

| Existing column | Action |
|---|---|
| `jsonb` | Nothing. No rewrite; `relfilenode` is unchanged, which is tested. |
| `json` | Converted to `jsonb` after the identity preflight (§3). |
| Missing, any other type, or a dependent view or rule | Abort. Nothing is applied. |

- **Postconditions,** checked on every path:
  - Both columns are `jsonb`.
  - `report_json` is still NOT NULL.
  - RLS is enabled and forced.
  - The immutability trigger is present and enabled.
- **Compatibility:** 0215 declares `schema_compatibility ('0215', '0214')`. An artifact at 0214 keeps working: it binds JSON, and PostgreSQL casts json to jsonb on assignment (tested).
- **Release authority:** it is an ordinary forward-only file applied by the canonical runner inside the governed transaction. No alternate command exists, and the signed-release path is unchanged.

### 2.3 Locking and operations

- `ALTER COLUMN TYPE json → jsonb` takes ACCESS EXCLUSIVE and rewrites the table. Readers and writers wait for the rewrite, which is proportional to stored report volume.
- `SET LOCAL lock_timeout = '5s'` bounds lock acquisition. On timeout nothing is applied and the migration can be retried (tested).
- `statement_timeout` is not changed.
- The table rewrite roughly doubles the table's on-disk size until the old files are released at commit.
- Production prerequisites, all NOT_VERIFIED and not authorized here:
  - a read-only check of the production column type;
  - a maintenance window sized to the report volume;
  - the signed release process.

## 3. Cryptographic continuity

Report verification (`api.field_assessment.report_integrity`) works from the parsed Python value of `report_json`:
- `manifest_hash` is re-derived from `json.dumps(report_json, sort_keys=True, separators=(",", ":"), ensure_ascii=True)`.
- The legacy Ed25519 signature covers the same string.
- The trust-binding signature binds `manifest_hash`.

Identity is preserved exactly when JSONB returns a value that Python parses to the same object. JSONB keeps keys, strings, booleans, nulls and exact decimal values. It changes what Python observes in these cases, all executed on PostgreSQL 16 and 18:

| Stored text | JSONB returns | Python effect | 0215 action |
|---|---|---|---|
| `1e+16` (Python's form for floats ≥ 1e16), `1.7976931348623157e+308`, `1.5e1` | integer text | float becomes int, so the hash changes | abort |
| `-0.0` | `0.0` | sign lost, so the hash changes | abort |
| duplicate object keys | last value only | same parsed value, but the stored evidence of the duplicate is erased | abort |
| `\u0000`, unpaired surrogate | conversion error | n/a | abort |
| `1e-07`, `1e-300`, `0.30000000000000004`, big ints, unicode, nesting, unsorted keys | equivalent text | identical | converted |

The preflight walks every value recursively, using the `json` representation, which keeps each number's original text and every duplicate key. Any offending row aborts the migration, naming the row ids, with nothing changed.

No report is re-signed, re-hashed or rewritten. A blocked database needs an explicit operator decision on the named rows.

**Tested:** application-generated signed reports and synthetic historical bodies keep identical values across the conversion:
- stored manifest, re-derived manifest and legacy signature verification;
- HTTP `/verify` verdict, `manifest_hash` and `signature`.

## 4. Transaction-context lifecycle

### 4.1 Mechanism

```
auth_ctx_db_session   request.state.db_session = Session; set_tenant_context (first transaction)
_resolve_caller_tenant(request, actor_ctx)
    tenant := request.state.tenant_id | auth.tenant_id     (server-side authentication)
    tenant == actor_ctx.tenant_id, else 403 ACTOR_TENANT_MISMATCH
    _bind_request_session_tenant(request, tenant)
        api.db.bind_tenant_session(request.state.db_session, tenant)
            session.info["fg_tenant_id"] = tenant  (refuses a different tenant: RuntimeError)
            after_begin listener on this Session -> set_config('app.tenant_id', tenant, true)
```

`bind_tenant_session` is the existing canonical binder, used by `api.db.tenant_session` since #950. No new tenant authority is introduced. Its guarantees:

- **Scoped to one Session.** The binding is re-applied at the start of every later transaction of that Session (after commit, rollback or restart) and nowhere else.
- **Never leaks to the pool.** The setting stays transaction-local, so a pooled connection never carries a tenant to its next user (tested by checking out every pooled connection).
- **Never from client input.** The tenant comes from server-side authentication and is checked against the actor. Headers, query, path and body values are never used (tested; also rejected by the guard's TTC003 rule).
- **No new writes.** It adds no commit and no write, and it does not change transaction ownership, rollback or audit semantics.
- **Cost:** one `set_config` round trip per transaction (§8).

### 4.2 Scope

Every Field Assessment handler calls `_resolve_caller_tenant`, so all 122 `auth_ctx_db_session` routes are covered, including:
- the 15 audited sites;
- 6 further rollback and commit sequences found by this inventory.

`api.deps.auth_ctx_db_session` itself is unchanged. It also serves non-Field-Assessment routers whose MSP flows switch tenants. Commit-then-access sequences outside Field Assessment are registered as C1-GAP-0032 and are not repaired here.

The same ORM-before-migration mechanism affects other tables. A schema inventory found 82 candidate json-versus-JSONB columns, with one confirmed failure: `api/workforce.py:115` uses `json @> ...`. This is registered as C1-GAP-0033 and is not repaired here.

## 5. Failure and retry semantics

- **Successful response.** The response now reflects the committed state. Each successful write is recorded once: one row and one audit event (tested).
- **No new idempotency.** Non-idempotent creates stay non-idempotent; the repair removes the misleading 500 that invited a retry.
- **Existing idempotency is preserved.** Governed delivery returns the same receipt and one authorization row for a repeated `idempotency_key` (tested on PostgreSQL).
- **Rollback.** The rollback and retry path of concurrent version creation answers without 500 and keeps version numbers unique (tested).
- **Error contracts are unchanged.** Database failures still surface as the canonical 500 contract, without SQL, stack traces or tenant data. A session bound to one tenant that is asked for another raises, which fails closed.
- **No automatic retry** was added anywhere.

## 6. Regression prevention

`tools/ci/check_tenant_transaction_context.py` is a bounded AST analysis of `api/field_assessment.py` and `api/engagement_portal.py`. It is enforced by `tests/security/test_tenant_transaction_context_guard.py` in the fg-security lane through `INV-TENANT-TXN-001`.

| Rule | Detects |
|---|---|
| TTC001 | Commit or rollback, then session access, with no re-bind, unless the session is bound for its lifetime. |
| TTC002 | A route committing its request session before resolving the tenant. |
| TTC003 | A tenant binding derived from client input. |
| TTC004 | The canonical resolver or binder no longer binding. While TTC004 fails, TTC001 stops trusting the resolver. |

- **Result:** 23 violations on the baseline, 0 after the repair.
- **Mutation campaigns** (evidence `11_mutation/`):
  - Campaign 1 (`41ce2f2a7`): 21 of 23 killed. M05 and M07r survived.
  - Campaign 2 (`87c1c71b0`): the tests were strengthened. M07r, M05q and M05h are killed.
  - M05 is equivalent at runtime: the gateway refuses a mismatched `X-Tenant-Id` before the handler. It is killed statically.
  - M14 was not executed (D-9).
- **Relation to `tools/ci/check_connector_tenant_context.py`** (FG-ASSESSMENT-CONNECTOR-RLS-001, `make connector-tenant-context-check`): that existing guard is narrower and stricter for the three synchronous connector routes. It requires an explicit re-bind right after each commit and checks job transitions and admission locking. It is unchanged and still passes. The two are complementary: explicit re-binds remain valid under the lifetime binding.
- **No exclusion list.**
- **Limits:**
  - Calls are matched by name.
  - Session aliasing and commits inside other modules' services are not tracked. The lifetime binding covers those at runtime, and the PostgreSQL tests are the behavioural proof.

## 7. Threat model (summary)

The full matrix, with evidence locations, is in the evidence archive under `10_security/threat_model.md`.

| Threat | Mitigation in this change | Executed test |
|---|---|---|
| T01/T16 context reuse, pooled contamination | transaction-local lifetime binding per Session | pooled-connection test; interleaved tenants |
| T02/T03 missing context after commit or rollback | `after_begin` re-bind | 15 sites; concurrent rollback test |
| T04 client-controlled re-binding | server-resolved tenant; TTC003 | header and query spoof test; guard fixtures |
| T07 privileged runtime bypass | restricted role (NOSUPERUSER, NOBYPASSRLS, NOINHERIT, owns nothing) | role attribute and ownership test |
| T08/T09 signature invalidation, immutability bypass | identity preflight; postconditions | upgrade, abort and immutability tests |
| T10/T11 misleading 500, duplicate effects | response reflects the commit; no added writes | single-recording and idempotency tests |
| T13/T15 legacy grant sessions | unchanged and failing closed (D-9) | legacy grant probe (evidence) |
| T18/T19 historical migration change, construction drift | protected hashes unchanged; ORM JSONB | ORM type test; fresh-construction test |
| T20 guard bypass | TTC004 distrust; invariant registry | guard fixtures; mutation campaign |

## 8. Performance

Measured locally on disposable PostgreSQL 18.4 (request costs) and 16.13 / 18.4 (migration), with synthetic data, sequential runs and no contention. These are not production SLOs.

**Requests:** N=100 after 10 discarded warm-up requests, FastAPI TestClient, one connection pool.

| Route | Baseline `c90ffe0db` | Repaired |
|---|---|---|
| GET engagement | 200; 9 statements; p50 34.9 ms; p95 37.5 ms | 200; 10 statements (+1 `set_config`); p50 35.6 ms; p95 37.1 ms |
| PATCH observation | 500 on every request (13 statements, then failure) | 200; 15 statements; p50 38.0 ms; p95 39.6 ms |

The binder re-applies the tenant once more when the resolver binds a session the dependency already set. Skipping that statement would mean trusting the transaction's current setting, so it is kept: a bounded, measured cost rather than a security shortcut.

**Migration 0215:** 2,001 reports of about 41 KB each; 25.7 MB on disk before, 30.0 MB after.

| Step | PostgreSQL 16.13 | PostgreSQL 18.4 |
|---|---|---|
| Total | 4.02 s | 4.17 s |
| Identity preflight (ACCESS SHARE; readers and writers proceed) | 3.14 s | 3.33 s |
| `ALTER ... TYPE jsonb` under ACCESS EXCLUSIVE | 0.75 s | 0.76 s |
| Re-run on an already-JSONB table | 0.006 s | 0.006 s |

Both scale with stored report volume. Size the maintenance window from the production row count, which is NOT_VERIFIED.

**Report verification:** cost is unchanged. Verification parses the same value, and psycopg decodes json and jsonb alike.

## 9. Independent verification

On disposable PostgreSQL 16 and 18 (`FG_DB_URL` pointing at an empty database, `FG_EXPECT_PG_MAJOR` set):

```
pytest -q tests/test_pg_runtime_integrity_postgres.py tests/test_report_jsonb_migration_postgres.py tests/test_customer_disclosure_runtime_postgres.py
pytest -q tests/test_schema_authority_postgres.py tests/test_release_authority_postgres.py tests/test_release_trust_continuity_postgres.py
pytest -q tests/security/test_tenant_transaction_context_guard.py
python tools/ci/check_tenant_transaction_context.py
python tools/testing/security/check_invariant_coverage.py
```

The release-authority suites derive the repository head and the next synthetic migration version from `migrations/postgres`, so adding 0215 does not change what they prove.

## 10. Production activation limitations

None of the following is authorized or verified by this change:
- the production column type;
- applying 0215 in production through the signed release process;
- production deployment containment;
- the production BFF credential transition (C1-GAP-0005);
- real OIDC browser acceptance;
- founder decision D-9.

Commercial gate: NO_GO.
