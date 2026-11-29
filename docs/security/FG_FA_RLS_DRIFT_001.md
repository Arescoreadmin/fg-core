# FG-FA-RLS-DRIFT-001 — field-assessment tenant RLS and migration parity

Status: implemented on branch `fix/fg-fa-rls-drift-001` (REPAIR work class). Not merged, not deployed. Production is untouched. **Customer-data acceptance remains BLOCKED.**

Invariant: `INV-RLS-002` (extended). Migration: `0211_fa_rls_drift_tenant_isolation.sql`. Base: `main` `11a17d234` (after #938, migration 0210).

**Scope: the 31 confirmed production omissions** (§3). Six further construction-order tables were evaluated under the founder scope amendment and **deferred** with evidence (§3a).

## 1. Authorization and evidence

- `tools/ci/check_customer_one_roadmap.py --work-class REPAIR` → AUTHORIZED. The roadmap's Freeze Law section states that defect repair needs no item entry.
- Production evidence: the private FG-PRODUCTION-RLS-PROOF-001 Phase B run of 2026-11-28 (22:27 UTC). Its checksum manifest verifies (23/23 files). It is kept outside the repository; only table names are reproduced here.
- What the evidence shows:
  - PostgreSQL 18.6.
  - Runtime role `fg_app`: non-superuser, no BYPASSRLS, owns nothing, cannot assume the owner.
  - 399 tables; 365 tenant tables, of which 279 have RLS and **86 have none**.
  - **31 of the 86 are `fa_*` tables.**
  - Schema at 0209.
- That snapshot **predates 0210 and 0211**. No newer production observation exists, and this work made none.

## 2. Root cause

Migrations 0094/0095 (ENABLE + FORCE RLS) and 0111 (a `<table>_tenant_isolation` policy) are catalog loops over the `fa_*` tables that **exist when they run**. The 31 tables were created by migrations 0123–0203 with no RLS statement of their own.

| Construction path | What the loops saw | Result for the 31 before 0211 |
|---|---|---|
| Fresh install (`init_db`: ORM `create_all` of every model, then migrations) | The 29 ORM-modelled tables already exist | 29 enabled + forced with the 0111 policy. The 2 SQL-only tables (`fa_scan_authorizations` 0200, `fa_customer_authorization_receipts` 0203) have none. |
| Incremental upgrade (production) | The loops ran long before 0123 | **All 31 without RLS** |

The static guard did not catch this. `tools/ci/check_core_rls.py` excluded every `fa_*` table on the assumption that the loops covered them, and its `CREATE TABLE` regex silently skipped `fa_customer_authorization_receipts`, whose body contains a `;`.

Isolation on these tables rested only on application query filters. The eight routers that use them opened **unbound** sessions (`Session(get_engine())`, no tenant context). On a fresh install, where 29 tables were forced, those routers fail closed: on unchanged `main` every write returned 500, and reads returned empty 200s, including a "0 controls recalculated" success. On production they work only because RLS is missing.

## 3. Inventory (exact production set, all 31 reconciled)

All 31 have a direct, `NOT NULL` `tenant_id`. In the PostgreSQL 16 and 18 test databases built from current `main`, all 31 have an index led by `tenant_id` on both paths. Before 0211, the fresh path had them enabled + forced with one policy (29 tables) or nothing (2). The incremental path and production had nothing.

| Tables | Created by | ORM | Runtime consumers |
|---|---|---|---|
| `fa_evidence`, `_audit_events`, `_ownership`, `_relationships`, `_trust_events` | 0123 | yes | evidence authority router; portal workspace (read); governance loop (read); digital twin (offline) |
| `fa_evidence_control_links`, `_risk_links`, `fa_verifications` | 0129 | yes | evidence authority router |
| `fa_verification_requests`, `_request_audits`, `_results` | 0130 | yes | verification workflow router |
| `fa_evidence_freshness_records`, `fa_freshness_exceptions`, `fa_freshness_policies` | 0131 | yes | evidence freshness router |
| `fa_freshness_daily_snapshots`, `_score_snapshots`, `_trend_snapshots` | 0132 | yes | freshness score history router |
| `fa_control_effectiveness`, `_history` | 0133 | yes | control effectiveness router; governance optimization (read) |
| `fa_control_ranking` | 0134 | yes | explainability router |
| `fa_remediation_outcome`, `_persistence`, `_learning`, `_pattern` | 0135 | yes | remediation effectiveness router; remediation authority (read) |
| `fa_governance_chain_events`, `_executions`, `fa_governance_health_snapshots` | 0136 | yes | governance chain router; governance optimization (read); governance loop (read) |
| `fa_scan_authorizations` | 0200 | **no** | field-assessment scan scope + scan execution |
| `fa_evidence_custody_events`, `fa_scan_evidence_envelopes` | 0201 | yes | field-assessment scan import (runtime evidence capture) |
| `fa_customer_authorization_receipts` | 0203 | **no** | field-assessment customer consent routes |

Four tables reference other tenant-owned rows. On the incremental path these are real foreign keys, which PostgreSQL checks **without RLS**. On the fresh path the ORM declares only the receipt and authorization keys.

| Table | References |
|---|---|
| receipts | engagement |
| authorizations | engagement, receipt |
| envelopes | engagement, scan result, authorization, receipt |
| custody events | envelope |

ORM/migration schema divergence, recorded and not repaired here (FG-SCHEMA-AUTHORITY-001):
- `tenant_id` is VARCHAR(255) on the fresh path and TEXT on the incremental path for 10 tables. The test asserts the exact set.
- The envelope and custody foreign keys exist only on the incremental path.

Production's actual foreign-key state for the envelope and custody tables is **UNKNOWN**. It depends on whether the 0201 deploy's `create_all` ran first, which a read-only schema check would answer.

## 3a. Six construction-order tables — evaluated, DEFERRED (founder scope amendment)

The founder authorized adding six more `fa_*` tables with the same construction-order dependency, if they met the stated conditions:
- `fa_connector_schedules`, `fa_drift_alerts` and `fa_drift_baselines` (ORM `api/db_models_drift.py`);
- `fa_evidence_lifecycle_events`, `fa_legal_holds` and `fa_evidence_provenance` (ORM `api/db_models_field_assessment.py`).

They fail one condition, so they are **deferred** with this evidence.

| Check | Evidence |
|---|---|
| Same defect | Yes. No `CREATE TABLE` migration; only the ORM creates them. Their protection comes from the 0094/0095/0111 loops (and, for provenance, a `to_regclass`-guarded block in 0105), so it exists only if `create_all` ran before those migrations. |
| Production protection | Protected. The Phase B probe shows all six enabled + forced with the single 0111 policy `<table>_tenant_isolation`, not fail-open and active for `fg_app`. **They are not production omissions.** |
| Tenant semantics | Direct, NOT NULL `tenant_id`, no foreign keys. Same rule as the 31. |
| Consumers | Request paths only, already under forced RLS in production: `api/field_assessment.py` (drift scheduling, legal holds, lifecycle, provenance, verification bundle), trust monitoring and report-authority inputs. Proven at runtime under the existing policy (`tests/test_fa_rls_drift_runtime_postgres.py`: connector schedules, legal hold and lifecycle events). |
| **Bounded scope** | **Fails.** On the path the repair is meant to prevent (migrations run before the application, e.g. `python -m api.db_migrations`, the CI "DB Postgres Verify" job and the compose `frostgate-migrate` service), these tables **do not exist when 0211 runs**. An unguarded statement breaks that runner: PR CI failed with `relation "fa_connector_schedules" does not exist`. A `to_regclass`-guarded statement would skip them, and the application's later `create_all` would create them without RLS with 0211 already recorded. That is the same flaw as 0105, so the repair would not prevent anything. Real prevention needs a schema-authority change, which is outside this PR. |

**Proposed repair: FG-FA-RLS-CONSTRUCTION-ORDER-001.** Make RLS independent of table creation order for ORM-only `fa_*` tables, by one of:
- (a) `CREATE TABLE IF NOT EXISTS` migrations matching the ORM (with FG-SCHEMA-AUTHORITY-001), followed by explicit RLS; or
- (b) an RLS assertion step in `init_db` after `create_all`, which fails startup on an unprotected registered table.

Then add the six to the registry and the census. The census here keeps them as a classified Path B gap, so the ratchet stays truthful. `tests/test_fa_rls_drift_postgres.py::test_migrations_only_runner_on_an_empty_database` proves the migrations-only path and that the six do not exist there.

## 4. Runtime consumer classification

| Consumer | Session / binding | Class (before) | Repair |
|---|---|---|---|
| evidence authority (29 blocks), verification workflow (13), evidence freshness (14), freshness score history (7), control effectiveness (6), explainability (6), remediation effectiveness (11), governance chain (10) | `Session(get_engine())`, unbound | **FAIL** (proven on `main`: 8/31 calls 500, silent empty reads) | `api.db.tenant_session(tenant_id)`. `tenant_id` comes from `require_bound_tenant(request)` in all 96 blocks (AST-verified). |
| governance optimization | `tenant_session` (#938) | PASS | — |
| engagement portal (evidence workspace) | `set_tenant_context` first, read before commit | PASS | — |
| governance orchestration (loop counts on `fa_evidence`, health snapshots) | `set_tenant_context` first, read-only dashboard | PASS | — |
| remediation authority (effectiveness read) | `set_tenant_context` first, read-only | PASS | — |
| field assessment: customer receipts, scan import, evidence capture, custody | `auth_ctx_db_session` (transaction-local, once). Background scan tasks re-bind after every commit and rollback. Capture runs inside the bound import transaction. | PASS (receipts over HTTP; capture at the service layer under the route binding) | — |
| field assessment: scan-authorization create, list, effective-status routes | `auth_ctx_db_session` | **Pre-existing defect, not RLS:** 500 on PostgreSQL on `main` and here, from `:param::uuid` in raw `text()` (never bound) and a VARCHAR = UUID comparison | Recorded: FG-FA-SCAN-AUTH-PG-BIND-001 |
| digital twin builder | no API caller | NOT APPLICABLE (offline tooling) | — |
| background workers / jobs / agent | none touch the 31 tables | NOT APPLICABLE | — |

`auth_ctx_db_session` was deliberately **not** changed globally. MSP routes switch tenant context inside one session, and re-binding after a commit could then return the MSP's own rows where a managed tenant's are expected. Post-commit work on other `fa_*` tables in `field_assessment.py` remains the existing "post-commit tenant-context" item.

## 5. Repair

**Migration 0211.** For each of the 31 tables, in alphabetical order under `SET LOCAL lock_timeout = '5s'`:
- `ENABLE` + `FORCE ROW LEVEL SECURITY`. FORCE matches the sibling `fa_*` tables and the fresh path. The runtime role is not the owner either way.
- `<table>_tenant_isolation`: PERMISSIVE FOR ALL TO PUBLIC, replacing the fresh path's 0111 policy under the same name.
- `<table>_tenant_fail_closed`: RESTRICTIVE.
- Both policies use the 0210 rule in USING and WITH CHECK: `tenant_id IS NOT NULL AND NULLIF(btrim(ctx),'') IS NOT NULL AND tenant_id = ctx`.
- On the four reference-bearing tables, the restrictive WITH CHECK also requires each referenced row to belong to the row's tenant. A scan authorization's receipt must also be for the same engagement. The sub-selects run under the caller's RLS.

There is no NULL-tenant, empty-context or administrative wildcard. Nothing else changes: columns, types, ownership, grants, functions, data and indexes are untouched. No new index is needed, and none was added.

**Routers.** The 96 session blocks named in §4 now use `tenant_session` (canonical, #938). It binds before any work, re-binds at the start of each transaction, refuses a blank tenant or a change of tenant, and is transaction-local.

**Guard (`tools/ci/check_core_rls.py`, fg-fast).**
- `FA_DRIFT_REPAIRED_TABLES` is the machine-readable registry: table → creating migration, ownership, referenced relations.
- For every registry table, the final migration state must have:
  - ENABLE and FORCE;
  - exactly the permissive + restrictive pair, both with WITH CHECK;
  - the non-blank guard and the tenant comparison in every clause;
  - each referenced relation consulted in the guard's WITH CHECK.
- From 0212 on, an `fa_*` tenant table must state its RLS explicitly; the catalog loops no longer cover it by assumption.
- The `CREATE TABLE` name match no longer breaks on a `;` in the body.

**PostgreSQL census (`tests/test_fa_rls_drift_postgres.py`).** On both paths, every tenant table without RLS must be a listed, owned gap. This works as a ratchet both ways: a new unprotected tenant table fails, and a gap that becomes protected must be removed from the list. Tables created before 0212 are classified here rather than by static migration order, because many `fa_*` tables were created by the ORM before their `CREATE TABLE IF NOT EXISTS` migration.

## 6. Results (local, disposable PostgreSQL, synthetic data)

**Reproduction on unchanged `main`**, as a restricted non-owner role without BYPASSRLS, on PG 16.13 and PG 18.4:
- Incremental path: all 31 tables expose both tenants with no context, with empty context and cross-tenant. Cross-tenant UPDATE succeeds unless an immutability trigger rejects it.
- Fresh path: the same holds for the 2 SQL-only tables.
- After 0211: zero exposure on both paths, and own-tenant access works on all 31.

| Suite | PG 16.13 | PG 18.4 |
|---|---|---|
| `tests/test_fa_rls_drift_postgres.py` (new, 31 tables × 2 paths + migrations-only runner) | 654 passed | 654 passed |
| `tests/test_fa_rls_drift_runtime_postgres.py` (new) | 16 passed | 16 passed |
| CI-equivalent Migrations Replay set (replay + #938 modules + new) | 933 passed, 0 skipped (#938: 263) | 885 passed, 0 skipped (#938: 215; no replay module, as in CI) |
| `tests/tools/test_core_rls.py` | 55 passed (36 before) | — |
| SQLite suites of the eight routers' consumers (33 files) | 4155 passed, 0 failed | — |

**What the new PostgreSQL module proves, per table on both paths (A–T):**
- **Catalog:** the policy pair and FORCE are present.
- **Reads:** each tenant sees only its own rows. A never-bound connection, an empty, blank or malformed context, and an unknown tenant see nothing.
- **Writes:**
  - Cross-tenant and context-less inserts are denied (plain INSERT, no RETURNING).
  - Cross-tenant UPDATE and DELETE touch nothing.
  - Moving a row to another tenant is denied by WITH CHECK alone (immutability triggers are disabled for that check).
- **Transactions and pooling:** commit, rollback and pooled reuse clear the context. Concurrent tenants stay isolated.
- **Legitimate use:** own rows can be inserted, read, updated and deleted.
- **Hardening:** an added `USING (true)` permissive policy cannot widen access. The 7 reference checks refuse another tenant's objects, and a receipt from the same tenant but a different engagement is refused.
- **Schema facts:** `tenant_id` is NOT NULL everywhere.
- **Path facts:**
  - Path B before 0211 equals production (all 31 unprotected). This also fails if the fixture pre-creates ORM tables.
  - Both paths converge on identical policies; only the deparsed `(tenant_id)::text` of VARCHAR columns is normalised.
  - The type-divergence set is asserted exactly.

**Runtime module:** full app, real API keys, restricted role, real `init_db`. It covers:
- **All eight routers:** write, commit, re-read, then write again; foreign ids return 404, missing credentials 401, and a forged `X-Tenant-Id` header grants nothing.
- **Pools and concurrency:** the first request on a fresh pool is bound, and concurrent tenants stay isolated.
- **Correct outcomes:** recalculation and snapshot runs produce real rows, not empty successes.
- **`tenant_session` behaviour:** a blank or changed tenant does no work, and work stays bound across rollback-retry and savepoints.
- **Field-assessment tables:** customer receipts over HTTP, and scan evidence capture (authorization, envelopes, custody, reference checks) under the route binding, invisible to another tenant.

**Mutations (15 executed, all detected; run against the 31-table 0211, and again against the interim 37-table version; every file restored and the code tree verified against HEAD):**

| # | Mutation | Static guard | PostgreSQL / runtime proof |
|---|---|---|---|
| 1 | Omit `fa_verifications` from 0211 | FAIL | 18 failed |
| 2 | `DISABLE ROW LEVEL SECURITY` on `fa_evidence` | FAIL (check added after this mutation was first missed) | 28 failed |
| 3 | Drop a permissive policy | FAIL | 13 failed |
| 4 | Remove the tenant comparison | FAIL (check added after this mutation was first missed) | 18 failed |
| 5 | Empty-context wildcard | FAIL | 10 failed |
| 6 | Missing-context wildcard | FAIL | 6 failed |
| 7 | `WITH CHECK (true)` | FAIL | 6 failed |
| 8 | Add an unconditional permissive policy | FAIL | 3 failed (runtime isolation held, by design) |
| 9 | governance-chain router unbound | n/a | 1 failed |
| 9b | evidence-authority router unbound | n/a | 8 failed |
| 10 | `set_config(..., false)` (session-persistent) | n/a | 62 failed |
| 11 | Path B skips 0211 | n/a | 324 failed |
| 12 | Path B pre-creates ORM tables | n/a | 4 failed |
| 13 | Drop the engagement check (authorizations) | FAIL | 4 failed |
| 14 | Null-tenant visibility on `fa_evidence` | FAIL | 4 failed; #938 semantic guard 1 failed |

**Locking and atomicity (PG16 and PG18).**
- **Lock conflict:** the database was built at 0210 with data, and a conflicting lock was held on `fa_verifications`. 0211 fails after 5.06–5.07 s with "lock timeout". No table changes, 0211 is not recorded, and the retry applies `['0211']` in 0.07–0.08 s.
- **Data preserved:** row digests, indexes and constraints are identical before and after, and `lock_timeout` does not leak.
- **Single transaction:** the runner applies all pending migrations in one transaction. A database still at 0209 gets 0210 + 0211 together, and the #938 lock test covers that combined run.

**Performance.** 20,000 `fa_evidence` rows across 20 tenants. A tenant read under RLS uses a bitmap index scan, taking 1.1 ms on PG16 and 0.9 ms on PG18 for 1,000 rows. The plan is printed by the test.

**Older image (unchanged `main`) against a 0211 database:**
- Starts, passes the migration check, and `/health` returns 200.
- `/health/ready` returns 503 in this harness for every revision, so readiness is not established.
- Field-assessment writes return 500.
- Reads return 200 with **empty** results, so data written by the new image is invisible to the old one.

Rollback therefore fails closed but makes the features silently look empty. Recovery is forward-only.

## 7. Deployment decision package (repository inspection only; Railway not contacted)

| # | Topic | Finding |
|---|---|---|
| 1 | Automatic triggers | `.railway/railway.ts`: `api` = `github("Arescoreadmin/fg-core", {checkSuites: false})`, i.e. a push to `main` builds and deploys without waiting for CI. GHCR images are also published on push to `main`. **Merge = production deploy.** |
| 2 | Migration timing | `api.main` lifespan → `init_db()` before the server accepts requests: `create_all` (migration identity), then every pending migration **in one transaction**, then grants to `fg_app`. A database at 0209 gets 0210 + 0211 together; at 0210, 0211 alone. |
| 3 | Old/new overlap | 1 replica. The new container commits 0211 during its own startup while the old container still serves until Railway switches traffic and stops it. The `api` service declares **no Railway healthcheck** in the repository config (the image has a Docker `HEALTHCHECK` on `/health`). The switch timing, overlap and draining are Railway service settings not visible in the repository, so the overlap length is **UNKNOWN**. |
| 4 | Readiness | `/health` is liveness only. `/health/ready` returned 503 in the local harness for every revision, so readiness gating is **not established**. |
| 5 | In-flight assessment work | Requests on the old container during the overlap that write the 31 tables fail with 500 (RLS denial, transaction rolled back, nothing partial). Background scan tasks already bind per transaction; scan-evidence capture on the old code runs inside its bound transaction and is unaffected. |
| 6 | Write interruption | For the overlap duration only: the eight routers' writes on the old container. |
| 7 | Silent empty results | The old container's reads on the eight routers return 200 with empty data (proven), e.g. dashboards and lists look empty. No cross-tenant data. |
| 8 | Single replica | No mixed-version fleet beyond the old/new switch. A failed startup (e.g. lock timeout) leaves the old container serving and the schema unchanged. |
| 9 | Maintenance window | Recommended: low traffic, no active assessment or scan sessions, operator present. |
| 10 | Failure containment | `lock_timeout 5s` per statement; migration is all-or-nothing (proven). On a startup failure, keep the old container, find the lock holder (`pg_locks`), retry. |
| 11 | Forward-only recovery | Fix forward in the application. **Never** drop or loosen the 0211/0210 policies. Re-deploying the previous image is **not** a safe recovery: it fails closed (500 on writes, empty reads) on these features. |
| 12 | Catalog verification (read-only) | All 31 tables `relrowsecurity` and `relforcerowsecurity` true, exactly `<t>_tenant_isolation` (permissive) + `<t>_tenant_fail_closed` (restrictive), both with WITH CHECK; `schema_migrations` max `0211`. |
| 13 | Smoke validation | `/health`; on a synthetic tenant: create + read evidence, verification request, freshness record, remediation outcome, governance-chain execute; a second synthetic tenant sees none of it. |

**Option: application-binding-first (two deploys).**
1. Deploy the router binding without 0211.
2. Then deploy 0211.

This is demonstrably compatible: the branch code without 0211, on a 0210 database where the fresh path already forces 29 of the tables, gave 0 of 31 calls 5xx with correct persistence (PG18). On production's unprotected tables the binding only sets the transaction-local context. In the second deploy's overlap, the old container is already bound, so the overlap produces no 500s and no empty reads. That is the tested runtime configuration. It needs the PR to merge in two steps, so it is a **founder decision**; it is not implemented here.

**Read-only inspection needed to close #3/#4** (founder or operator, separately authorized):
- the `api` service's healthcheck path and timeout, deployment overlap and draining settings, and restart policy;
- the current `schema_migrations` max (0209 or 0210);
- the live source branch and auto-deploy flag.

## 8. Residual risks and follow-on items (open, not accepted)

- **Remaining tenant tables without RLS:** 54 in the census, which is production's 55 minus `products`. `products` has RLS on both paths here but not in production (production-only drift). Owners: FG-OFFER-A-RLS-001, FG-BILLING-RLS-001 and the comprehensive coverage campaign.
- **FG-FA-SCAN-AUTH-PG-BIND-001 (P0, functional; separate PR).** See §10.
- **FG-VERIFICATION-EVIDENCE-REF-001:** a verification request accepts another tenant's evidence id. It is stored under the caller's tenant and exposes nothing.
- **Carried over from #938, unchanged:**
  - FG-RLS-INDIRECT-AND-NULL-TENANT-001 (8 tables);
  - FG-ASSESSMENT-ACTIVATION-RLS-001 (0199);
  - FG-DB-SECURITY-DEFINER-001;
  - the control-plane v2 write defects (`with db.begin()` after binding; the ledger sequence overflowing `::INTEGER`);
  - post-commit tenant context on `auth_ctx_db_session` routes;
  - FG-SCHEMA-AUTHORITY-001;
  - FG-RUNTIME-DB-ROLE-001.
- **Operational, not provable locally:** production deployment of 0210/0211, the production catalog after deploy, readiness, backup/restore, #849, and #925's operational ownership and notification. None is claimed.

## 9. Acceptance boundary

| Layer | State |
|---|---|
| Source implementation | Done on this branch |
| Local engineering proof | PASS (PG16 + PG18, the module counts in §6) |
| GitHub CI proof | See the PR's current-head checks |
| Production deployment | NOT DONE (founder decision) |
| Production database verification | NOT DONE (needs separate authorization) |
| Customer-data acceptance | **BLOCKED** |

## 10. FG-FA-SCAN-AUTH-PG-BIND-001 — repair proposal (not implemented here)

**Defect.** `api/field_assessment.py` has 12 `:param::type` binds in raw `text()` SQL. SQLAlchemy does not bind a parameter that is directly followed by `::`, so PostgreSQL receives a literal `:engagement_id` and raises a syntax error. The `engagement_id::uuid` casts also compare VARCHAR(64) with UUID, which has no operator.

| Route | Handler | Statements |
|---|---|---|
| `POST /field-assessment/engagements/{id}/scan-authorizations` | `create_scan_authorization` | INSERT |
| `POST …/scan-authorizations/{auth_id}/activate` | `activate_scan_authorization` | SELECT, UPDATE |
| `POST …/scan-authorizations/{auth_id}/revoke` | `revoke_scan_authorization` | UPDATE |
| `GET …/scan-authorizations` | `list_scan_authorizations` | SELECT |
| `GET …/scan-authorizations/effective-status` | `get_effective_scan_authorization_status` | SELECT |

**Reproduction.**
- On unchanged `main` (`11a17d234`) and on this branch, over HTTP on PostgreSQL 16 with a restricted runtime role, create, list and effective-status return 500 with `syntax error at or near ":"`.
- Activate and revoke contain the same pattern; activate could not be reached, because no authorization could be created.
- Customer receipts on the same router work.

**Severity: P0.**
- Network-scan, DNS/email and web-headers scans (3 of Offer A's 13 connectors) call `check_scan_authorized`, which requires an active `fa_scan_authorizations` row.
- The only application writers of that row are the create and activate routes above. On PostgreSQL those connectors therefore cannot be authorized or run.
- MS Graph and the questionnaire do not use this gate.
- No verified safe alternative exists. Operator-written SQL would bypass the audited authorization workflow.
- The existing PostgreSQL tests insert the authorization row directly, which is why the defect stayed hidden.

**Proposed bounded repair (separate PR, REPAIR class):**
1. Replace each `:p::type` with `CAST(:p AS type)`.
2. Drop the `::uuid` casts on `engagement_id`, which is VARCHAR(64).
3. Add a restricted-role PostgreSQL HTTP test of create → activate → effective-status → scan-start authorization → revoke, including cross-tenant denial, on PG16 and PG18.
4. Add a static guard rejecting `:\w+::` inside `text()` SQL.

It does not depend on 0211; the 0211 policies already allow these writes for the bound tenant, as the service-layer capture test shows.
