# FG-RISK-ACCEPTANCE-RLS-001: database-enforced risk-governance tenant isolation (migration 0213)

**Status:** implemented and tested locally on PostgreSQL 16 and 18. It is **not** production verified, **not** release authorized and **not** commercially authorized.

> **ENGINEERING REVIEW ONLY. PRODUCTION COMPATIBILITY AND RELEASE AUTHORIZATION ARE REQUIRED BEFORE MERGE.** See §23 and §25.

## 1. Executive summary

Seven risk-acceptance and risk-governance tables had no row-level security, and no migration created them; only ORM `create_all` did. Isolation therefore rested entirely on the application's tenant predicates. #950 bound every consumer to the authenticated tenant per transaction, and this change adds the database layer underneath.

**What migration 0213 does:**
1. Adopts the seven tables into migration authority, with DDL compiled from the ORM models exactly as 0212 did.
2. Refuses to proceed, with per-column diagnostics, when an existing table differs from the canonical schema.
3. Enables and forces RLS, with the 0210–0212 fail-closed permissive and restrictive policy pair on every table.
4. Has the restrictive WITH CHECK verify each row's parent engagement, finding, risk acceptance or approval in the same tenant (0211's `direct+fk` form).

**Results:**
- **No application code changed.** The candidate's `api/` and `services/` are byte-identical to #950.
- **PostgreSQL proofs (fresh databases, 0 skips):** 1,628 on PG16 and 1,580 on PG18. That is the #950 baseline of 1,323 and 1,275, plus the new 304-test module and one lifecycle assertion.
- **Static RLS inventory:** 169 → 176 tables.

## 2. Canonical authorization

| Authority | Evidence |
|---|---|
| Work class | `check_customer_one_roadmap.py --work-class REPAIR` → AUTHORIZED |
| Migration 0213 development | The founder directive FG-RISK-ACCEPTANCE-RLS-001 authorizes developing and testing it locally |
| Ancestry | Branched from `main` `d87b60985` (#950), which contains #949 (`1869a530a`) |
| Migration number | 0212 was the latest; no open PR adds a migration; 0213 was free |
| Scope | Exactly the seven tables in §3. No expansion. |
| **Not authorized** | merge, deployment, production migration, production access or role change, customer data |

## 3. Exact seven-table inventory

All seven have `tenant_id VARCHAR(255) NOT NULL` with no default and `PRIMARY KEY (id)` as a string. None has a foreign key, unique or check constraint. Before 0213, none had RLS, FORCE RLS or a policy, and none was created by a migration.

| Table | ORM model | Classification | Parents (application references) | Tenant-leading indexes |
|---|---|---|---|---|
| `risk_acceptances` | `api/db_models_risk_acceptance.py` `RiskAcceptance` | direct, parent-derived | `fa_engagements` (`assessment_id`); `fa_normalized_findings` (`finding_id`, in that engagement) | tenant_id; (tenant, finding); (tenant, status); (tenant, assessment); (tenant, expires_at); (tenant, next_review_at) |
| `risk_acceptance_audits` | same file, `RiskAcceptanceAudit` | audit, append-only, survives its parent | `risk_acceptances` | tenant_id; (tenant, ra); (tenant, event_type) |
| `risk_acceptance_approvals` | `api/db_models_risk_governance.py` `RiskAcceptanceApproval` | direct, parent-derived | `risk_acceptances` | tenant_id; (tenant, ra); (tenant, status) |
| `risk_acceptance_approval_audits` | same file, `RiskAcceptanceApprovalAudit` | audit, append-only | `risk_acceptances`; `risk_acceptance_approvals` (`approval_id`, same RA) | (tenant, ra) |
| `risk_approval_policies` | same file, `RiskApprovalPolicy` | direct tenant configuration | none | tenant_id |
| `risk_reviews` | same file, `RiskReview` | direct, parent-derived | `risk_acceptances` | tenant_id; (tenant, ra); (tenant, status); (tenant, due) |
| `risk_governance_escalations` | same file, `RiskGovernanceEscalation` | append-only records | `risk_acceptances` | tenant_id; (tenant, ra); (tenant, level, resolved) |

**What the tables do not have:**
- **Global or null-owned records:** none. `tenant_id` is NOT NULL on all seven, and the drift check refuses a nullable or defaulted `tenant_id`.
- **Ownership:** the migration identity owns every table. The runtime role owns none and has DML only (`SELECT`, `INSERT`, `UPDATE`, `DELETE`; no TRUNCATE), the production `fg_app` shape.

**Inventory reconciliation:**
- **Repository census:** `REMAINING_GAP` in `tests/test_fa_rls_drift_postgres.py` goes from 43 to **36**.
- **Production projection (conditional, not measured):** the inventory reported 365 tenant-bearing tables, 279 with RLS and 86 without. After 0211 and 0212 the projection was 321 and 44. If 0213 applies to the same unchanged inventory, it would be **328 and 37**: about 89.86% RLS presence, and a 56.98% reduction in the original missing-RLS inventory.
- **Why the counts differ by one:** `products` is production-only drift. It is protected on every repository construction path but was reported unprotected in production. It is a separate item.
- **Static counts are not comparable to production counts:** `check-core-rls` counts tenant-bearing tables that migrations create (169 → 176). That is a different population from the measured production inventory, so the two numbers must not be combined.

## 4. Original database-level reproduction

**Setup:** the unchanged `main` schema 0212, built the way production was (migrations then `create_all`). The runtime role is restricted, and there are two synthetic tenants with two rows per table each. Every write was rolled back.

| Table | Unbound read | A sees B | Insert as B | Update B | Delete B | Move A→B | Foreign parent |
|---|---|---|---|---|---|---|---|
| all seven (identical) | 4 rows (both tenants) | 2 | 1 row | 1 | 1 | 1 | accepted (except `risk_approval_policies`, which has no parent) |

After 0213, on the same probe:
- every read returns 0 rows;
- every foreign insert, move and parent write is refused with `42501`, "new row violates row-level security policy";
- every foreign update and delete affects 0 rows.

**Scope of the claim:** this is direct database exposure to a role that already has database access. It is **not** a demonstrated HTTP vulnerability or a data breach. Over HTTP, the application's tenant predicates prevented it, as #950 proved and its 23 PostgreSQL HTTP tests still show.

**Red-to-green:** with migration 0213 removed from an otherwise identical tree, the new module gives **276 failed, 28 passed**. The failures are real security failures:
- 135 writes that should have been refused succeeded;
- cross-tenant and unbound reads returned the other tenant's rows (2 or 4 where 0 was expected);
- the expected `0213` ledger entry and protected state were missing.

The 28 passes are the ones that should pass without 0213:
- own-tenant CRUD (the positive control);
- the role shape;
- the major version;
- the "unprotected before 0213" reproduction;
- NOT NULL `tenant_id`;
- path convergence, which is trivially true when the ORM built every path.

## 5. ORM and migration authority analysis

**Generation:** 0213's DDL is generated by the same SQLAlchemy PostgreSQL compiler as 0212. The generator reproduces 0212's `control_audits` and `risk_governance_reports` blocks byte-for-byte, and 0213's body equals the generator's output.

**The drift check:** `CREATE TABLE IF NOT EXISTS` does not verify a table that already exists, so 0213 checks every adopted table that is present **before changing anything**. The expected column list is generated from the ORM.
- **Refused, naming each difference** (`invalid_table_definition`):
  - a missing column, or a changed type, length or nullability;
  - any column default (most importantly on `tenant_id`);
  - an extra NOT NULL column without a default;
  - a primary key other than `(id)`.
- **Tolerated:** extra nullable or defaulted columns, because they cannot break writes.
- **Not created yet:** tables that don't exist are created afterwards from the same definitions.

**History:** no historical migration changed; the diff touches no file in `migrations/postgres/` other than the new 0213. The 0212 module now accepts later migrations running after 0212 (`applied[0] == "0212"`) and keeps all of its assertions, the same convention #949 used for 0211.

## 6. Runtime consumer census

| Consumer | Tables | Session | Tenant authority |
|---|---|---|---|
| `api/risk_acceptance.py` (7 sessions) | all risk-acceptance tables | `tenant_session` (#950) | `require_bound_tenant` |
| `api/risk_governance.py` (17) | the governance tables | `tenant_session` (#950) | same |
| `api/control_registry.py` (via `fetch_risk_acceptance`) | `risk_acceptances` | `tenant_session` (#948) | same |
| `api/governance_reporting.py`, `api/governance_portal.py` | reads of all seven | `tenant_session` (#948) | same |
| `api/evidence_authority.py` coverage (`count_total_known_risks`, raw SQL with a tenant predicate) | `risk_acceptances` | `tenant_session` | same |

**Not consumers:**
- `verification_bundle` and the field-assessment risk routes use `fa_risk_acceptances`, a different table already protected by 0211.
- `governance_simulation` only uses an enum string.
- `governance_chain` and `verification_authority` use `evidence_authority` only to create and look up evidence.

**No other path touches the seven tables:** there is no scheduler, worker, export, MSP path, maintenance script, retention job or recovery tool. The full import census is in §6 of the PR.

**Application changes required: none.**

## 7. Threat model

| Threat | Control |
|---|---|
| A runtime-role connection reads or writes another tenant's risk decisions, for example through an application regression that drops a predicate or binding | RLS USING and WITH CHECK with FORCE; the restrictive guard |
| A missing, blank, whitespace-only or malformed tenant context | the `NULLIF(btrim(...), '') IS NOT NULL` guard plus equality: no row matches |
| A later permissive policy widening access | the restrictive policy is ANDed with every permissive one |
| Attaching a row to a foreign or missing engagement, finding, risk acceptance or approval | parent checks in the restrictive WITH CHECK |
| Moving a row to another tenant | WITH CHECK on UPDATE |
| The runtime role disabling enforcement | it owns nothing and is NOSUPERUSER, NOBYPASSRLS, NOINHERIT and in no role; tested in §11 |
| A migration silently accepting a drifted table | the pre-change drift check |
| Partial migration | the single-transaction runner; tested in §15 |

## 8. Policy design

- **Pattern:** the 0210/0211/0212 pattern, unchanged.
  - `<table>_tenant_isolation`: PERMISSIVE FOR ALL TO PUBLIC, USING equal to WITH CHECK.
  - `<table>_tenant_fail_closed`: RESTRICTIVE, same expression.
- **Expression:** `tenant_id IS NOT NULL AND NULLIF(btrim(current_setting('app.tenant_id', true)), '') IS NOT NULL AND tenant_id = current_setting('app.tenant_id', true)`.
- **Parent checks:** the restrictive WITH CHECK adds them (§9).
- **No shortcuts:** no new setting, no SECURITY DEFINER, no special tenant, no `USING (true)`.

## 9. Parent relationship integrity

| Case | Outcome | Proof |
|---|---|---|
| Valid same-tenant parent | allowed | `test_bcd_*`; every HTTP lifecycle test |
| Foreign-tenant parent (insert or re-point) | denied (42501) | `test_foreign_and_missing_parents_are_denied` (8 relations × 3 paths) |
| Missing parent | denied | same |
| Finding from another engagement of the same tenant | denied | `test_finding_from_another_engagement_of_the_same_tenant_is_denied` |
| Approval audit naming an approval of a different risk acceptance | denied | `test_approval_audit_must_name_the_approval_of_its_risk_acceptance` |
| Reassigned parent ownership | the parent's own RLS and the tenant equality in EXISTS (§21, M12) | parent matrix |
| Existing valid historical relationships | preserved, readable and writable | `test_existing_records_stay_readable_and_writable_by_their_tenant` |
| Historical orphan (parent missing before 0213) | kept, readable, never reassigned; writes fail closed until an authorized reconciliation | `test_historical_orphan_rows_stay_readable_but_cannot_be_rewritten` |

**Compatibility:**
- **Inserts:** every application insert flushes its parent first.
- **Deletes:** no path deletes any of these rows.
- **Application predicates:** the matching checks have existed since PR 14.1 and 14.2.
- **No recursion:** no policy reads a child table.
- **Reads:** unaffected by the parent checks.

**Residual:** `remediation_task_id` stays an application-only reference, because it is nullable and unvalidated (§24).

## 10. Catalog parity evidence

The three construction paths are compared on columns, types, lengths, nullability, defaults, indexes, constraints, RLS flags, policies (name, command, permissive or restrictive, roles, USING and WITH CHECK) and grants. They are identical:
- **A:** fresh install.
- **B:** production history, cloned from a 0212 template.
- **C:** migrations-only.

The test is `test_three_construction_paths_converge_on_one_catalog`.

The index set is exactly the ORM's indexes plus the primary keys, so a migrations-only database gets the same tenant-leading indexes.

## 11. Restricted-role evidence

The catalog shows the runtime role is NOSUPERUSER, NOBYPASSRLS, NOINHERIT, NOCREATEROLE and NOCREATEDB, is a member of no role and owns nothing (`test_runtime_role_is_the_production_shape`).

For each of the seven tables, the role cannot do any of the following (`test_runtime_role_cannot_bypass_or_change_enforcement`):
- `SET ROLE` to the owner;
- DISABLE or NO FORCE RLS;
- DROP or CREATE a policy;
- change the owner;
- TRUNCATE;
- create a role.

## 12. Historical migration compatibility

- **0210–0212:** unchanged.
- **#939 census ratchet:** 43 → 36.
- **0212 module:** its bounded-lock and midway-failure tests now accept later migrations in the same run, with all assertions kept.
- **All earlier modules:** pass in the full membership runs (§19).

## 13. Existing data preservation

**Setup:** a production-history 0212 database with synthetic records of two tenants in all seven tables, parent-consistent.

After the bounded lock failure and the retry, every row, index and constraint is byte-identical (`_fingerprint`). Each tenant can still read and update exactly its own records under the restricted role.

## 14. Bounded locking proof

- **Setup:** an ACCESS SHARE lock is held on `risk_governance_escalations`, the last table in 0213's order, so six tables had already been altered inside the transaction.
- **Result:** 0213 failed with "lock timeout" after **5.03 s on both PG16 and PG18**. No partial state remained and no ledger row was written.
- **Retry:** applied in **0.03 s** once the lock was released.
- **Settings:** `lock_timeout` is session-default afterwards.
- **Self-bounding:** the test runs the migration in a thread with a 30 s join, so an unbounded wait fails the test instead of hanging CI.

## 15. Atomic failure and retry proof

The runner applies every pending migration in one transaction and writes the ledger inside it.

| Failure | Database shape | Result |
|---|---|---|
| Injected at 5 points: after table adoption, after index creation, after the first policy change, mid-sequence, before the ledger | ORM-built and migrations-only (10 cases) | identical state (no adopted table, RLS or policy), no ledger entry, then a clean retry |
| A real permission failure on the last table (not its owner) | production history | "must be owner"; nothing partial; applied once fixed |
| Drift (6 kinds) | production history | refused with diagnostics; nothing applied |
| Lock (§14) | production history | bounded, nothing partial |

**Recovery:** forward-only.
- Fix the cause (release the lock, reconcile the drift the message names, correct ownership) and rerun the runner.
- Never edit the ledger by hand, and never disable RLS as recovery.

## 16. Application compatibility matrix

**Method:** fresh databases per run, PG16 (PG18 where shown). The probe is #950's accepted 23-test HTTP lifecycle module. Existing-record reads were checked by seeding a risk acceptance through the owner and reading it back through the application.

| Application | Schema | HTTP lifecycle | Existing record (GET / list) | Classification |
|---|---|---|---|---|
| #949 `1869a530a` | 0212 | 19 failed, 4 passed (16× 422, 1× 500 at creation) | 200 / 1 | historical defect baseline |
| #949 | 0213 | the same 19 failed | **404 / empty 200** | incompatible: existing records invisible; fails closed, no exposure |
| #950 `d87b60985` | 0212 | 23/23 | 200 / 1 | accepted |
| #950 | 0213 | **23/23 (PG16 and PG18)** | 200 / 1 | compatible: the application-first prerequisite holds |
| Candidate (same application as #950) | 0212 | 23/23 | — | compatible before the migration |
| Candidate | 0213 | **31/31 (PG16 and PG18)**, including Offer A runtime | — | intended runtime |

**Deployment boundary:**
- **Minimum compatible application:** #950 (`d87b60985`).
- **Rollback:** never roll the application back below #950 once 0213 is applied. Existing risk records would become invisible, and creation would return 422 or 500.
- **Deployment order:** #950 is already merged, so deploy and verify it in production first; then 0213.

## 17. Complete HTTP lifecycle evidence

`tests/test_risk_acceptance_runtime_postgres.py` now runs on schema 0213: it has 24 tests, the 23 from #950 plus `test_lifecycle_runs_on_the_0213_protected_schema`. The flow it covers is:
1. two authenticated tenants;
2. engagement and finding prerequisites (the documented harness);
3. creation over HTTP;
4. submit, approve and activate;
5. the approval decision;
6. an owned control link;
7. a review and an escalation;
8. generating, retrieving, verifying and deterministically regenerating the governance report;
9. the exact audit trail.

**Isolation:** tenant B gets non-disclosing 404s on every route.

**No seeding:** the no-seeding control is unchanged.

## 18. Audit and reporting integrity

- **Audit tables under the matrix:** `risk_acceptance_audits` and `risk_acceptance_approval_audits` are in the full per-table matrix. No foreign or unbound read, no foreign write, and every write needs a same-tenant parent.
- **Under the restricted role:**
  - the mandatory-audit-failure rollback holds (#950 test, now on 0213);
  - required audit writes succeed;
  - report verification is unchanged.
- **Not rewritten:** no historical actor or audit row is modified.
- **Attribution is not resolved here:** this does **not** fix service-key attribution. That remains FG-ACTOR-ATTRIBUTION-001.

## 19. PostgreSQL 16 and 18 results

Run on fresh databases with images `pgvector/pgvector:pg16` (16.13) and `pg18` (18.4), membership exactly as in `ci.yml`, and the runtime role as in §11.

| Run | Collected | Passed | Failed | Skipped | Exit |
|---|---|---|---|---|---|
| PG16 (11 modules) | 1,628 | 1,628 | 0 | 0 | 0 |
| PG18 (10 modules) | 1,580 | 1,580 | 0 | 0 | 0 |
| New module alone (PG16 / PG18) | 304 / 304 | 304 / 304 | 0 | 0 | 0 |

`check_pg_proof_junit.py` on both JUnit reports: OK.

## 20. Static and invariant controls

- **`tools/ci/check_core_rls.py`:**
  - the `RISK_ACCEPTANCE` registry, with the parents each table must consult;
  - `RISK_ACCEPTANCE_NOT_ADOPTED` once 0212 exists;
  - every consulted parent must be bound to the row's tenant (`<alias>.tenant_id = <table>.tenant_id`), for all repair registries;
  - failure codes padded to 25 characters plus a space, so long codes stay separated; existing output is byte-identical.
- **`tests/tools/test_core_rls.py`:** 148 tests, 67 new. It now carries the `security` marker, so it runs in the required fg-fast lane; this closes the inaccurate lane label recorded in #950 for this file.
- **`tools/ci/check_pg_proof_junit.py`:** new. It runs as a CI step after the PG18 proof and requires every migrations-replay enforcing test to have executed and passed on each major. This closes the #950 residual about `-k`/`-m` filters and conftest hooks, **for registered enforcing tests**.
- **`tests/tools/test_invariant_registry.py`:** pins the execution-proof step to both majors (closes mutation M29b).
- **Invariant registry:** `INV-RISK-ACCEPTANCE-RLS-001`, with 3 fg-fast and 7 migrations-replay enforcing tests.
- **Unchanged:** the #950 per-major membership checker; the application tenant-predicate guard and no-seeding control.

## 21. Mutation matrix

**How the campaign ran:**
- **Isolation:** an isolated copy of the candidate tree (3,875 files, SHA-256 manifest).
- **One mutation at a time:** each mutation was applied, the selected suites were run, and the file was restored. The manifest was re-verified after every batch and showed no residue.
- **Fresh databases:** each PostgreSQL suite ran against a freshly created database.
- **Per-table mutations:** these ran once for each of the seven tables (M13: the five tables that have parents; M12: the six parent-bound tables).

**Totals:** 112 mutations. Every one was detected or contained, and none survived. The first pass left one per-table mutation (M12) and M29b undetected. Each gap got a guard, then a rerun:

| Gap | Guard added | Rerun result |
|---|---|---|
| M12 | `check_core_rls` now requires each consulted parent alias to be bound to the row's tenant | 6/6 detected |
| M29b | registry test pins the execution-proof step to both majors | detected |

**Results:**

| ID | Mutation | Static | PG | HTTP | Result |
|---|---|---|---|---|---|
| M01 ×7 | remove ENABLE RLS | Y | Y | | detected |
| M02 ×7 | remove FORCE RLS | Y | Y | | detected |
| M03 ×7 | remove restrictive policy | Y | Y | | detected |
| M04 ×7 | remove permissive policy | Y | Y | | detected |
| M05 ×7 | tenant equality → unconditional | Y | Y | | detected |
| M06 | drop `tenant_id IS NOT NULL` from policies | Y | n¹ | | detected (static) |
| M07 ×7 | drop non-blank context guard | Y | n¹ | | detected (static) |
| M08 | remove restrictive USING | Y | Y | | detected |
| M09 ×7 | remove restrictive WITH CHECK | Y | Y | | detected |
| M10 ×7 | wrong tenant setting name | Y | Y | | detected |
| M11 ×7 | permit tenant reassignment | Y | Y | | detected |
| M12 ×6 | drop parent tenant equality inside EXISTS | Y | n² | | detected (static) |
| M13 ×5 | remove parent EXISTS conditions | Y | Y | | detected |
| M14 ×7 | omit table from 0213 | Y | Y | | detected |
| M15 | omit a tenant-leading index | n | Y | | detected |
| M16 | `tenant_id` nullable in adopted DDL | n | Y | | detected |
| M17 | fresh / incremental column-type divergence | n | Y | | detected |
| M17b | drift refusal removed | n | Y | | detected |
| M18 | unbounded lock acquisition | n | Y | | detected |
| M19 | COMMIT mid-migration (partial success) | n | Y | | detected |
| M20 | ledger row recorded before completion | | Y | | detected |
| M21 | risk acceptance GET on an unbound session | Y | | Y | detected |
| M22 | drop the app tenant predicate (`fetch_risk_acceptance`) | Y | | n³ | detected (static); contained by RLS |
| M23 | session-global tenant context | n | Y | Y | detected |
| M24 | remove required audit persistence | | | Y | detected |
| M25 | drop the app tenant predicates on audit retrieval | Y | | n³ | detected (static); contained by RLS |
| M25b | audit retrieval on an unbound session | Y | | Y | detected |
| M26 | reintroduce direct seeding in the lifecycle proof | Y | | | detected |
| M27 / M28 | remove the new module from the PG16 / PG18 step | Y | | | detected |
| M29 | remove the entire PG18 proof step | Y | | | detected |
| M29b | remove the JUnit execution-proof step | Y | | | detected (after the new guard) |
| M30 / M30b | remove or repoint the invariant reference | Y | | | detected |
| M31 ×7 | add an unconditional permissive bypass policy | Y | Y | | detected |
| M32 | harness runtime role gains BYPASSRLS | | Y | | detected |

**Notes:**
1. M06 and M07 are equivalent at runtime. `tenant_id` is NOT NULL and the application never binds a blank tenant, so an RLS predicate cannot tell the difference. The static guard is the control.
2. M12 is equivalent at runtime while the parent tables keep FORCE RLS. The EXISTS sub-select already sees only the current tenant's parents. The new static binding check keeps the policy correct by itself, without relying on the parent table's RLS.
3. M22 and M25 are defence-in-depth predicates. With them removed, RLS still confines every read to the bound tenant (the HTTP suites pass unchanged). This is the containment the migration exists to provide. The tenant-predicate guard detects their removal.

**Raw results** (outside the repository, never edited): the session scratchpad `rls13/mutations*.jsonl` files.

## 22. Performance observations

Measured on PG16 and PG18 with synthetic data:
- **Tenant-scoped reads:** on 20,000 risk acceptances across 20 tenants, they use a tenant-leading index scan (≈0.04 ms execution).
- **Parent-check cost:** an insert evaluating the parent EXISTS check costs ≈0.08–0.09 ms per row (200 inserts).
- **No regressions:** no N+1 queries and no recursion. Pagination limits are unchanged.
- **Migration time:** 0213 applies in 0.03 s on seven tables with existing rows.
- **No timing thresholds:** only plan shape is asserted.

The duplicate `set_config` in the first transaction of `tenant_session` stays a separate micro-optimisation.

## 23. Deployment and recovery boundary

1. **#950 must be running everywhere first:** every API instance and worker must be proven to run #950 or a compatible successor.
2. **Apply 0213 through the canonical runner** under the migration identity. It is bounded at 5 s per lock and is atomic.
3. **On failure:** fix the cause the error names and rerun. Do not disable RLS and do not edit the ledger.
4. **Never roll the application back below #950** after 0213.

There is no destructive down-migration.

## 24. Residual risks

| Item | Severity | Owner |
|---|---|---|
| `remediation_task_id` is an application-only reference (nullable, unvalidated) | Low | FG-RLS-INDIRECT-AND-NULL-TENANT-001 |
| Historical orphan children, if any exist in production, become write-locked (fail closed) until reconciled; no application path creates them | Low; production count unknown | the production verification step should count them |
| `fa_engagements` and `fa_normalized_findings` differ between the ORM and migration 0097 (seen while seeding) | Medium, existing | FG-SCHEMA-AUTHORITY-001 |
| The JUnit check covers **registered** enforcing tests, not every test in a module; arbitrary `if:` expressions are still not evaluated | Low | follow-on CI-assurance item |
| Shared `fgk` service subject; `unknown` actors in control registry and reporting | Medium | FG-ACTOR-ATTRIBUTION-001 |
| Control-link permission, concurrent identical transitions, notify handling, `test_sql_bind_params` lane label | Low | carried from #950 |
| `products` is unprotected in production only | Medium | separate production-drift item |

## 25. Production prerequisites (HARD MERGE BLOCKER)

None of these is verified, and this work did not access production.
1. The exact deployed revision contains #950, or a proven compatible successor.
2. The production migration ledger reaches 0212.
3. 0213 has not been applied.
4. The runtime role is restricted (NOSUPERUSER, NOBYPASSRLS, not an owner).
5. Migration-owner separation.
6. Every API and worker consumer is compatible.
7. Incompatible instances are retired.
8. The recovery and forward-remediation strategy is approved.
9. The founder-authorized synthetic production smoke test is complete.
10. The founder explicitly authorizes the migration release.

No green CI result overrides this.

## 26. Acceptance criteria matrix

See the PR description (AC01–AC84). In summary:
- **PASS:** authority and scope; database enforcement; relationship and transaction integrity; migration safety; application compatibility; regression and assurance, with local evidence.
- **Pending:** CI.
- **BLOCKED by design:** AC82 (merge pending production authorization).
- **Unverified by design:** AC80–AC81 and AC83–AC84 (production).

### Reproduce

```bash
docker run -d --name pg16 -e POSTGRES_USER=fg_user -e POSTGRES_PASSWORD=fg_password \
  -e POSTGRES_DB=frostgate -p 127.0.0.1:55416:5432 pgvector/pgvector:pg16
FG_ENV=test FG_DB_BACKEND=postgres FG_EXPECT_PG_MAJOR=16 \
  FG_DB_URL=postgresql+psycopg://fg_user:fg_password@127.0.0.1:55416/<fresh_db> \
  pytest -q tests/test_risk_acceptance_rls_postgres.py tests/test_risk_acceptance_runtime_postgres.py
python tools/ci/check_core_rls.py && pytest -q tests/tools/test_core_rls.py
```

Use a fresh database per run: the runtime HTTP modules call `init_db()` on `FG_DB_URL`.
