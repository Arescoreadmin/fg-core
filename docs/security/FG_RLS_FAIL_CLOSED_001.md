# FG-RLS-FAIL-CLOSED-001 — fail-closed PostgreSQL tenant policies

Status: implemented on branch `fix/fg-rls-fail-closed-001` (REPAIR work class).
Not deployed. **Customer-data acceptance remains BLOCKED.** The other mandatory
production requirements are still open:
- 86 tables have no RLS;
- the `SECURITY DEFINER` lookup functions are superuser-owned and executable by any role;
- 8 tables expose rows that have no tenant;
- there is no runtime role check at startup.

Local tests do not prove production acceptance.

## 1. Root cause

`app.tenant_id` is bound per transaction with `set_config('app.tenant_id', <tenant>, true)`; see `api/db.py::set_tenant_context`. The behaviour that matters:

| Connection state | `current_setting('app.tenant_id', true)` |
|---|---|
| Backend never bound a tenant | `NULL` |
| Bound once, then COMMIT or ROLLBACK (every reused pooled connection) | `''` |

Twelve policies treated one or both of these states as "every tenant". The thirteenth, on `control_plane_command_receipts`, granted access unconditionally.

| Origin | Table | Policy | Defect |
|---|---|---|---|
| 0027 | `control_plane_commands` | `cp_commands_tenant_isolation` | `ctx IS NULL OR ctx = '' OR tenant_id = ctx` |
| 0027 | `control_plane_event_ledger` | `cp_event_ledger_tenant_isolation` | Same, plus `tenant_id IS NULL OR`. Any tenant could read the global chain and write into it. |
| 0027 | `control_plane_heartbeats` | `cp_heartbeats_tenant_isolation` | `ctx IS NULL OR ctx = '' OR tenant_id = ctx` |
| 0027 | `control_plane_command_receipts` | `cp_receipts_via_commands_isolation` | `USING (true)`. Every tenant's receipts were readable, and a receipt could be written against any command. |
| 0139 | `fa_governance_learning_records` | `fa_glr_tenant_isolation` | `tenant_id = ctx OR ctx = ''` |
| 0139 | `fa_governance_learning_aggregates` | `fa_gla_tenant_isolation` | same |
| 0140 | `fa_governance_recommendation_history` | `fa_grh_tenant_isolation` | same |
| 0140 | `fa_governance_recommendation_outcomes` | `fa_gro_tenant_isolation` | same |
| 0140 | `fa_governance_accuracy_aggregates` | `fa_gaa_tenant_isolation` | same |
| 0140 | `fa_governance_playbooks` | `fa_gpb_tenant_isolation` | same |
| 0141 | `fa_governance_optimization_decisions` | `fa_god_tenant_isolation` | same |
| 0141 | `fa_governance_optimization_aggregates` | `fa_goa_tenant_isolation` | same |
| 0141 | `fa_governance_optimization_snapshots` | `fa_gos_tenant_isolation` | same |

Policy details shared by all thirteen:
- Each was `PERMISSIVE`, `FOR ALL`, `TO PUBLIC`, and the only policy on its table in production.
- None had `WITH CHECK`, so the `USING` expression also authorized writes.
- The context source is always `app.tenant_id`. The tenant identifier is text: `TEXT` in the SQL migrations, `VARCHAR` in the ORM models.
- None was changed by any migration after the one that created it.

Production catalog confirmation:
- **When:** read-only probe on 2026-11-28, from FG-PRODUCTION-RLS-PROOF-001 Phase B. The evidence is kept outside the repository.
- **Database:** PostgreSQL 18.6, migration revision 0209. All tables are owned by `postgres`.
- **Runtime role:** `fg_app` is not superuser, has no BYPASSRLS, owns no table and cannot assume an owner role.
- **Policies:** all thirteen exist word for word and are active for `fg_app`.
- **RLS state:** the nine governance tables are forced; the four control-plane tables are enabled but not forced.

No production rows were read and no cross-tenant access was attempted. No breach has been established.

## 2. Reproduction on unchanged `main` (synthetic data, disposable PostgreSQL)

`tests/test_rls_fail_closed_postgres.py` was run against a fresh database built from `main`'s migrations. Migration 0210 was absent. The role model was production's:
- `LOGIN`, `NOSUPERUSER`, `NOBYPASSRLS`, `NOINHERIT`;
- no ownership of any table and no membership in an owner role;
- DML on every table, matching `fg_app`;
- a pool size of 1, so connection reuse is real.

Results were identical on PostgreSQL 16.13 and 18.4: **98 failed, 103 passed, 2 errors.**

| State | Effect on `main` |
|---|---|
| Context emptied by commit or rollback on a reused connection | All 13 tables exposed both tenants' rows. Cross-tenant inserts were accepted. |
| Context never set (fresh backend) | The 3 control-plane tables and receipts were exposed. The 9 governance tables were denied, because `NULL = ''` is not true. |
| Malformed or unknown context | Receipts (all rows) and the ledger's tenant-less row were exposed. |
| Extra permissive `USING (true)` policy added | All 13 tables were exposed. There was no restrictive guard. |

The 2 errors come from the path-B fixture: it asserts that 0210 gets applied, and 0210 does not exist on `main`.

## 3. Legitimate paths that depended on the defect

**Governance learning, adaptive-intelligence and optimization routes.** These are `api/governance_learning.py`, `api/governance_adaptive_intelligence.py` and `api/governance_optimization.py`, with 39 sessions in total.
- They opened `Session(get_engine())` and never bound a tenant.
- In production their behaviour therefore depended on which pooled connection they received:
  - a fresh backend returned no rows and rejected inserts;
  - a reused backend saw every tenant, with only the application filter in the way.
- `ingest_outcome` also re-reads its row after `commit()`, when the transaction-local context is already gone.
- Replacement: `api/db.py::tenant_session(tenant_id)`, built on `bind_tenant_session`. It binds the tenant already resolved by `require_bound_tenant` at the start of every transaction of that Session, using the existing statement. That makes it one authority, not a second one. The binding never outlives the Session, and a Session cannot be bound to a second tenant.

**Control-plane "global admin".** This is an auth context with no tenant, and its session has no tenant context.
- In production it cannot be reached by any credential:
  - the `FG_API_KEY` env key is rejected in production;
  - stored credentials always carry a tenant (platform admin uses `frostgate-internal`);
  - the internal admin token has no `control-plane:*` scope.
- After 0210, this path sees and writes no tenant rows and no tenant-less ledger events. No replacement is provided. A tenant-less platform view of these tables would need its own narrowly authorized design, not an empty-context wildcard.

## 4. Repair: migration 0210 (`0210_rls_fail_closed_tenant_policies.sql`)

For each of the 13 tables:
- **Corrected policy.** The policy keeps its name and is re-created as `PERMISSIVE FOR ALL TO PUBLIC`, with the same expression in `USING` and `WITH CHECK`:
  ```sql
  tenant_id IS NOT NULL
  AND NULLIF(btrim(current_setting('app.tenant_id', true)), '') IS NOT NULL
  AND tenant_id = current_setting('app.tenant_id', true)
  ```
  For receipts, the expression is `EXISTS (SELECT 1 FROM control_plane_commands c WHERE c.command_id = <receipt>.command_id AND <same context rule> AND c.tenant_id = <context>)`. A receipt therefore belongs to the tenant of its command.
- **Restrictive guard.** `<table>_tenant_fail_closed` is created `AS RESTRICTIVE` with the same expression in both clauses. A permissive policy added later cannot widen access.
- **Fresh-only policy dropped (governance tables).** Fresh databases also carry a loop-generated `<table>_tenant_isolation` policy: there, the ORM `create_all` runs before the 0094/0095 catalog loops. Production never had it. It is dropped so both construction paths end with the same two policies.

Properties:
- **Write-side effects.** `UPDATE` cannot move a row to another tenant, because `WITH CHECK` applies to the new row.
- **Denials.** A cross-tenant `UPDATE` or `DELETE` matches no row, so append-only triggers do not fire.
- **Not changed.** RLS enable and force state, ownership, grants, functions, data, every other table, and the `SECURITY DEFINER` lookups.
- **Locking.** The migration sets `SET LOCAL lock_timeout = '5s'` and resets it at the end. DROP/CREATE POLICY takes a short ACCESS EXCLUSIVE lock per table. A table held busy for more than 5 s fails the migration and the transaction rolls back unchanged; it does not queue traffic behind the lock.
- **Deterministic and replay-safe.** Every statement is `DROP POLICY IF EXISTS` plus `CREATE POLICY`. The runner records version 0210 once.

## 5. Tests and regression guards

| Guard | Where | Lane |
|---|---|---|
| `tests/test_rls_fail_closed_postgres.py`: 203 PostgreSQL tests plus a static cross-check | Migrations Replay job (pg16, and pg18 as a second service) | `CI Required` |
| Catalog-wide semantic guard: every RLS policy evaluated as PostgreSQL combines them (permissive OR, restrictive AND) against synthetic rows, with missing, empty, blank and foreign context | same file | same |
| `tools/ci/check_core_rls.py`: the final definition of every `CREATE POLICY` is rejected on an empty- or missing-context wildcard, a `COALESCE` context default, or an unconditional policy; the 13 tables must keep their permissive + restrictive pair with `WITH CHECK` | `make check-core-rls` | `fg-fast` |
| `tests/tools/test_core_rls.py`: 10 new tests (26 → 36). One positive; nine negative (omitted repair, each of the four patterns, re-introduced policy, missing guard, missing `WITH CHECK`, `main()` failing) | | `fg-fast` |
| Invariant `INV-RLS-002` | `tools/testing/policy/invariants.yaml` | |

The tests cover every repaired table:
- A, B: each tenant sees only its own rows.
- C, D, K, L: never-set context, context emptied by commit, and context cleared by rollback all expose nothing.
- E, F: blank, whitespace, injection-shaped, padded, combined and unknown contexts expose nothing.
- G: cross-tenant and context-less inserts are denied. These use plain `INSERT` with no `RETURNING`, because `RETURNING` also applies the SELECT policy and would mask a weak `WITH CHECK`. Nothing is persisted.
- H, J: cross-tenant `UPDATE` and `DELETE` match 0 rows.
- I: moving a row to another tenant is denied.
- M: a reused pooled connection stays isolated (A, then B, then unbound, all on the same backend PID).
- N: concurrent transactions of two tenants each see only their own rows.
- O: a tenant can still write and read its own rows.
- P: an added `USING (true)` policy cannot widen access.
- The tenant-less ledger event is invisible to every tenant.
- A governance engine round trip runs under fail-closed RLS (`ingest_outcome`, then commit, then re-read).

The semantic guard found three production tables the probe's text patterns missed. They carry the same null-tenant pattern on tenant columns with a different name: `assessment_activations.provisioned_tenant_id`, plus `authority_tenant_id` in `internal_platform_authority_events` and `platform_service_principal_events`. With the five already known, that makes eight null-tenant tables. All are classified, under FG-RLS-INDIRECT-AND-NULL-TENANT-001, and visible in `CLASSIFIED_EXCEPTIONS`. They are not repaired here.

## 6. Fresh versus incremental schema construction

- **Path A (fresh):** ORM `create_all`, then all migrations. This is what CI does, and it is also the order in `init_db`.
- **Path B (incremental):**
  1. Apply migrations 0001–0209 one at a time, with no ORM table pre-created.
  2. Run the startup `create_all` of the current code.
  3. Apply 0210 through the production runner.

  All 209 migrations apply cleanly on this path; full incremental replay is not blocked.

Findings:
- **Policy divergence.** Before 0210, path A had an extra loop-generated policy on the 9 governance tables, and production does not have it. Path B and production each have exactly one policy. After 0210, both paths have identical RLS state and policies. The comparison normalizes `(col)::text` casts, as described next.
- **Type divergence.** The ORM declares `VARCHAR` and `TEXT`/`UUID` differently from the SQL migrations. For example, on path A `control_plane_commands.command_id` is `VARCHAR`, while the SQL migration makes it `UUID`. This is recorded for FG-SCHEMA-AUTHORITY-001; RLS semantics are unaffected.
- **Field-assessment drift.** Path B leaves 31 of production's `fa_*` tables without RLS, exactly the production set, plus 3 that production does protect. This is evidence for FG-FA-RLS-DRIFT-001. It is not a production replica, because intermediate deploys' ORM snapshots are not replayed.

Full migration parity with production is **not** claimed. A bounded fixture was tested.

## 7. Mutation controls (temporary, restored by SHA-256, never committed)

Run on PostgreSQL 18.4 and 16.13; the counts were identical.

| # | Mutation | Detected by | Result |
|---|---|---|---|
| 1 | Empty-context allowance restored | D/K, L, M, G, P, catalog pair, semantic guard, path B, bound session; static `EMPTY_CONTEXT_WILDCARD` | 86 failed |
| 2 | Missing context permitted | C, G, catalog pair, semantic guard, path B; static `MISSING_CONTEXT_WILDCARD` | 47 failed |
| 3 | Tenant comparison removed | A/B, C–P, semantic guard (the static guard does not see this; runtime does) | 167 failed |
| 4a | `WITH CHECK` removed | catalog pair; static `FAIL_CLOSED_NO_WITH_CHECK`. Runtime is unchanged, because PostgreSQL applies `USING` as the check for `FOR ALL`. | 18 failed |
| 4b | `WITH CHECK` weakened to `true` | G, P, catalog pair, semantic guard; static `UNCONDITIONAL_POLICY` | 46 failed |
| 5a | Permissive `USING (true)` added | catalog pair; static `UNCONDITIONAL_POLICY`. Runtime is unchanged, because the restrictive guard holds. | 19 failed |
| 5b | 5a, with the restrictive guards removed | almost every runtime test | 200 failed |
| 6 | Session-persistent context (`set_config(..., false)`) | D/K, L, M, G, path B, bound session | 54 failed |
| 7 | Migration 0210 omitted | runtime, catalog, path B; static, 13 tables | 106 failed, 2 errors |
| 8 | Path-B fixture does not apply the repair | both parity tests | 2 failed |

## 8. Deployment preconditions and rollback

Preconditions, all founder-owned and none performed here:
1. Founder approval of this PR and of a production deployment window.
2. Optional but recommended: the schema-only rehearsal described in section 9, run first.
3. Deploy at low traffic, with one API replica. `init_db` applies 0210 under the migration credential before serving. If any of the 13 tables is locked for more than 5 s, startup fails. Whether Railway then keeps the previous deployment serving is **UNVERIFIED**.
4. Deploy the application code (the governance routes' `tenant_session`) together with 0210, never 0210 alone. Old code against the new policies fails closed: governance reads return nothing and writes are denied.

Rollback is forward-only:
- Re-creating the old policies re-opens the exposure and is not a rollback option.
- If a functional problem appears, redeploy the previous application image. The database keeps 0210, the affected routes fail closed, and no data is exposed. Then fix forward with a reviewed migration.
- Capture `pg_policies` for the 13 tables, catalog only, before deploying, for the record.

## 9. Production verification plan (requires separate authorization)

- **Probe re-run.** After deployment, run the approved read-only catalog probe method (FG-PRODUCTION-RLS-PROOF-001 v3, catalog queries only) once. Expect:
  - the 13 tables each have exactly the two policies above;
  - the probe's Q14 flags are false for all 13;
  - force and enable state is unchanged;
  - `schema_migrations` includes 0210.
- **Optional semantic guard in production.** The guard reads no rows: it evaluates policy expressions on an in-memory synthetic row. The receipts subquery is the one exception, because it probes `control_plane_commands` with a NULL id. Running it in production would need its own approval.
- **Schema-only rehearsal (prepared, not executed).**
  1. A `pg_dump --schema-only` of production is restored into an isolated, disposable database. No data is copied.
  2. 0210 and the guard tests are run there.
  3. This needs a reviewed procedure, credentials handled outside the agent, and destruction of the copy afterwards.

  It is the only way to prove the upgrade on production's exact catalog history.

## 10. Adjacent risk reconciliation (not repaired here)

| Finding | Status | Owner |
|---|---|---|
| 86 production tenant tables without RLS (54 static candidates, 31 `fa_*` drift tables, `products`) | Confirmed in production; path B reproduces the 31 `fa_*` tables | FG-FA-RLS-DRIFT-001, FG-OFFER-A-RLS-001, FG-BILLING-RLS-001 |
| 6 billing/subscription tables, Offer A report/control tables | Unprotected (no RLS) | FG-BILLING-RLS-001, FG-OFFER-A-RLS-001 |
| Null-tenant visibility | 8 tables (5 known + 3 found by the semantic guard) | FG-RLS-INDIRECT-AND-NULL-TENANT-001 |
| 5 `SECURITY DEFINER` lookups owned by a superuser and executable by PUBLIC | Unchanged and not broken (no table they read is touched) | FG-DB-SECURITY-DEFINER-001 |
| Routes with unbound `Session(get_engine())` | Governance learning/adaptive/optimization: fixed here (39 sessions) | this PR |
| | `remediation_effectiveness`, `control_effectiveness`, `control_effectiveness_explainability`, most of `governance_chain`: tables have **no RLS** in production, so isolation is application-only. **P0**, tied to FG-FA-RLS-DRIFT-001; enabling RLS there without binding breaks them. | FG-FA-RLS-DRIFT-001 |
| | `actor_attribution`: RLS tables, so the routes fail closed (functional, no exposure). P1. | post-commit tenant-context repair |
| | `executive_intelligence`, `ui_*_dashboard`, `audit`: core tables, unresolved | post-commit tenant-context repair |
| Control-plane v2 MSP cross-tenant reads | The session is bound to the MSP's own tenant, so customer rows are not visible under RLS. Fail-closed, functional only; unchanged by 0210. | unresolved candidate |
| ORM/SQL column type divergence (`VARCHAR` vs `TEXT`/`UUID`) | Observed between construction paths | FG-SCHEMA-AUTHORITY-001 |
| Runtime role check at startup, dev parity (CI's app user is a superuser owner) | Unchanged | FG-RUNTIME-DB-ROLE-001 |

Disproven hypothesis: production bypasses RLS through ownership or superuser rights. The runtime role is restricted and does not own the tables.
