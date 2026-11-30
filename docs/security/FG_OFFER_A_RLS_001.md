# FG-OFFER-A-RLS-001 — Offer A report/control tenant isolation

Status: implementation in two stages, neither merged nor deployed. Production is untouched. Customer-data acceptance stays **BLOCKED**.

- **Base:** `main` `aebaa9a2b`.
- **Authorization:** `check_customer_one_roadmap.py --work-class REPAIR` → AUTHORIZED.
- **Founder decisions taken during the work:**
  1. Adopt the ORM-only tables into migration 0212.
  2. Scope: the seven named tables plus four tenant-bearing siblings.
  3. Two-stage rollout, application first.

## 1. Inventory and production evidence

Private evidence: FG-PRODUCTION-RLS-PROOF-001. Its `SHA256SUMS` manifests verify in full (Phase B 23/23, Phase A 10/10, preflight 69/69). `PHASE-B-FINAL-REPORT.md` matches `1aa10387…` and `B3_probe.json` matches `9e4e14b4…`. No production evidence is copied into this repository.

| Table | Production (B3 Q07, PG 18.6, `fg_app`) | Origin (Phase A) | Disposition |
|---|---|---|---|
| `risk_governance_reports` | RLS off, 0 policies, owner `postgres`, `fg_app` S/I/U/D | ORM only | Confirmed missing RLS |
| `ga_asset_candidates` | same | ORM only (0066 only adds a guarded index) | Confirmed missing RLS |
| `control_registry` | same | ORM only | Confirmed missing RLS |
| `control_evidence_links` | same | ORM only | Confirmed missing RLS |
| `control_reviews` | same | ORM only | Confirmed missing RLS |
| `control_audits` | same | ORM only | Confirmed missing RLS |
| `portal_acknowledgements` | same | ORM only | Confirmed missing RLS |
| `risk_acceptance_control_links` (sibling) | same | ORM only | Confirmed; added with founder approval |
| `risk_governance_attestations` (sibling) | same | ORM only | Confirmed; added with founder approval |
| `risk_governance_report_audits` (sibling) | same | ORM only | Confirmed; added with founder approval |
| `governance_portal_audits` (sibling) | same | ORM only | Confirmed; added with founder approval |

**The seven** are the tables named in Phase B §15. **The four siblings** belong to the report's wider FG-OFFER-A-RLS-001 scope ("7 report/control + 7 risk acceptance/governance + 5 audit tables"). They are written by the same services and routers.

**No double counting:**
- None of the eleven is among 0211's 31 tables, 0210's 13 policy repairs, #939's six deferred construction-order tables or the six billing tables.
- `risk_governance_report_manifests` has no `tenant_id` and is not a tenant table.
- Still open and outside this item: `risk_acceptances` and its approval and audit tables.

**Every one of the eleven:**
- has a direct `tenant_id VARCHAR(255) NOT NULL`;
- has no foreign key and no server default;
- uses application references only for parents (control, evidence, risk acceptance, report, engagement, entity).

## 2. Root cause

1. **No RLS.** No migration ever stated RLS for these tables. The 0094/0095/0111 catalog loops are `fa_*`-only.
2. **Construction order.** Only `create_all` built the tables. The migrations-only runner (CI DB Postgres Verify, compose `frostgate-migrate`) therefore never had them. A guarded RLS statement would have skipped them, and the application would then create them unprotected (the same defect #939 deferred).
3. **Unbound sessions.** The three routers serving them opened tenant-unbound sessions: `control_registry` (16), `governance_reporting` (10) and `governance_portal` (11), 37 blocks in all. The governance-portal routes therefore already returned empty results for the RLS-protected `fa_*` data they read.

**Reproduced on unchanged `main`** (PG16, NOSUPERUSER/NOBYPASSRLS/NOINHERIT non-owner role):
- All eleven had RLS off and no policy.
- With tenant A's context, an empty context or no context, the runtime role read both tenants' rows and updated tenant B's rows.

This is database-level exposure. At the application level, the services filter by `tenant_id` and the runtime tests show cross-tenant HTTP access is denied. HTTP exploitability through these routers was not demonstrated.

## 3. Stage 1 — application tenant binding (PR-A)

- **Routers:** the 37 blocks in `api/control_registry.py`, `api/governance_reporting.py` and `api/governance_portal.py` move from `with Session(get_engine())` to the canonical `api.db.tenant_session(tenant_id)`. The tenant comes from `require_bound_tenant` and is re-bound for every transaction.
- **Asset candidates:** `api/governance_asset_candidates.py` (review, promote, reject) now builds its response before `db.commit()`. Under 0212 the post-commit reload of the expired row would raise `ObjectDeletedError` (500 after a durable write); this was measured.
- **Authority and audit unchanged:** no new tenant authority, no authentication change, no schema change.

**Proof:** `tests/test_offer_a_rls_runtime_postgres.py` covers the full app, canonical API keys and the restricted role. It runs on 0211 in Stage 1 and under 0212 in Stage 2.

| Flow | Coverage |
|---|---|
| Control registry | create, list, get, update, evidence, risk links, reviews, verify, audit, dashboard, sweeps |
| Governance reporting | report, manifest, timeline, attest, attestations, verify, HTML export |
| Governance portal | acknowledgements, dashboard, risks, controls, evidence, audit |
| Asset candidates | inbox, review, promote, reject |
| Raw-COUNT consumers | orchestration dashboard (`control_health_pct`) and evidence coverage |

- **Positive controls:** the rows exist and are returned.
- **Negative controls:** another tenant gets a 404 or an empty list, with no durable effect.
- **Count consumers:** `evaluate_control_health` returns 0 on any error, so the test asserts tenant A's real ratio rather than accepting 0.

## 4. Stage 2 — migration 0212 (PR-B)

`0212_offer_a_tenant_isolation.sql`, forward-only, with `lock_timeout` set to 5 s. For each of the eleven tables it:

1. runs `CREATE TABLE` and `CREATE INDEX IF NOT EXISTS`, compiled from the ORM models by SQLAlchemy's PostgreSQL compiler, including 0066's candidate index;
2. runs ENABLE and FORCE ROW LEVEL SECURITY;
3. creates the 0210/0211 pair:
   - `<t>_tenant_isolation`: PERMISSIVE, FOR ALL;
   - `<t>_tenant_fail_closed`: RESTRICTIVE, FOR ALL;
   - each with USING = WITH CHECK = `tenant_id IS NOT NULL AND NULLIF(btrim(current_setting('app.tenant_id', true)), '') IS NOT NULL AND tenant_id = current_setting('app.tenant_id', true)`.

No migration of data, no grant, ownership or role change, and no SECURITY DEFINER.

The Stage 2 results (parity, restricted-role matrix, lock, atomicity, performance, guard, mutations, gates) are recorded in §6.

## 5. Deployment decision

**Measured compatibility (PG16):**

| Application | Schema | Result |
|---|---|---|
| main | 0211 | current production behaviour (no RLS on the eleven) |
| Stage 1 | 0211 | every flow passes: **safe to deploy alone** |
| main | 0212 | writes return 500; reads return 200 with **empty lists**; no cross-tenant data |
| Stage 1 + 2 | 0212 | every flow passes |

Merging is expected to auto-deploy (Railway watches `main`), and the old container serves during the overlap. Merging 0212 together with the application change, or rolling the application back after 0212, would reproduce the main-on-0212 row.

**Required order:**
1. Merge Stage 1, deploy it, and verify it in production (founder-authorized smoke checks).
2. Only then merge Stage 2.

After Stage 2, recovery is forward-only. Never roll the application back below Stage 1.

## 6. Stage 2 evidence (migration 0212)

**Construction parity** (`tests/test_offer_a_rls_postgres.py`):

| Path | How it is built |
|---|---|
| A, fresh | `create_all`, then migrations |
| B, production history | 0001–0211 with no ORM, then the startup `create_all`, then 0212 |
| C, migrations only | the runner alone |

- **Before 0212:** paths A and B reproduce production (all eleven tables unprotected).
- **Path C:** 0212 itself creates and protects the tables.
- **Convergence:** all three paths end in the same catalog: columns, types, nullability, constraints, indexes (including 0066's), RLS flags and policies.

**Restricted-role matrix** (11 tables × 3 paths, NOSUPERUSER/NOBYPASSRLS/NOINHERIT, owns nothing, real pooled connection):
- **Positive control:** both tenants have persisted rows.
- **Reads:** each tenant reads only its own rows. Missing, empty, malformed and unknown contexts see nothing.
- **Writes:**
  - cross-tenant and contextless inserts are denied;
  - cross-tenant updates and deletes touch nothing;
  - reassigning a row's tenant is denied;
  - RETURNING exposes only the tenant's own rows;
  - a bulk insert containing one foreign row is rejected whole;
  - an upsert cannot take over another tenant's row;
  - a tenant can create, update and delete its own rows.
- **Context lifetime:** commit and rollback clear the context, and the reused pooled connection carries no tenant.
- **Policy composition:** an extra `USING (true)` permissive policy is blocked by the restrictive guard.
- **Concurrency:** concurrent tenants stay isolated.

**Lock and atomicity:**
- **Lock:** with an ACCESS SHARE lock held on a late table, 0212 fails after **5.03 s** (PG18) with nothing applied and no ledger entry. The retry applies in **0.03 s**, and rows, indexes and constraints are unchanged.
- **Failure midway:** 0212 is made to fail on its last table after ten tables were altered (the migration identity does not own it, "must be owner"). Nothing is left behind and the ledger is unchanged. Once fixed, it applies.

**Performance (synthetic):** 20,000 `control_registry` rows over 20 tenants. A tenant read under RLS takes about 1 ms, with an index scan (the primary key, for `ORDER BY id`). No production-scale claim.

**Static guard** (`tools/ci/check_core_rls.py`, `OFFER_A_REPAIRED_TABLES`): the same required final state as the 0211 registry, plus `OFFER_A_NOT_ADOPTED` (every table must be created by a migration). 169 tables verified, with 11 new guard tests.

**Application predicate control** (`tests/tools/test_offer_a_tenant_predicates.py`): every repository query on the eleven models filters by that model's `tenant_id`. It found one gap, `upsert_candidate`, and the explicit predicate was added.

**Invariant checker** (`tools/testing/security/check_invariant_coverage.py`, part of fg-security):
- Every `enforced_by` test must exist, and every migrations-replay module must be a member of `ci.yml`.
- It found a stale reference: INV-RLS-001 named a test renamed by #627. It now points at the renamed test.

**Mutation controls** (PG16; every file restored and hash-verified):

| # | Mutation | Detected by |
|---|---|---|
| M01 | 0212 omitted | static guard + 310 PostgreSQL tests |
| M02 | one table omitted | static guard + 61 tests |
| M03 | DISABLE RLS later | static guard + 63 tests |
| M04 | FORCE removed | static guard + PostgreSQL catalog tests |
| M05 | restrictive guard dropped | static guard + tests |
| M06 | missing-context wildcard (permissive only) | static guard (behaviour contained by the restrictive guard) |
| M06b | missing-context wildcard (both policies) | static guard + isolation tests |
| M07 | empty-context wildcard | static guard + isolation tests |
| M08 | tenant comparison removed | static guard + 54 tests |
| M09 | WITH CHECK removed | static guard |
| M10 | unconditional permissive policy | static guard + catalog tests |
| M11 | parent-ownership check removed | **not applicable**: no foreign keys and no parent sub-select by design (§4) |
| M12 | router binding removed | 3 runtime tests (500 / empty) |
| M13 | session-persistent context | pool-reuse test |
| M14 | post-commit governed access | candidate flow (500) |
| M15 | application tenant predicate removed | **contained by RLS**; detected by the predicate control |
| M16 | parent (control) predicate removed | runtime evidence test |
| M17 | `:t::text` placeholder in `governance_loop` | runtime count test. The bind guard does not see SQL passed through a helper, a documented limitation. |
| M18 | control-created audit removed | runtime audit assertion (control registry is outside the #940 audit-coverage file scope) |
| M19 | failed audit commits the mutation | **not applicable**: control-registry audits are flushed in the request's single transaction, with no separate commit |
| M20 | runtime consumer dropped from the proof | invariant checker |
| M21 | PostgreSQL proof removed from CI | invariant checker |
| M22 | fresh / migrations-only type divergence | parity test |
| M23 | unbound dashboard reports 0 controls | runtime count test (positive control) |
| M24 | Stage 1 reverted (old application on 0212) | runtime portal test |


## 7. Found, not repaired

- **FG-RISK-ACCEPTANCE-PG-BIND-001 (new).** `api/risk_acceptance.py` opens 7 tenant-unbound sessions. On PostgreSQL its engagement lookup under the forced RLS of `fa_engagements` finds nothing, so `POST /risk-acceptances` answers 422. Governance reports need a risk acceptance, so this blocks the reporting chain end to end on PostgreSQL. It is pre-existing and outside this item; the reporting tests seed the risk acceptance directly.
- **Still open:** `risk_acceptances` and the related approval and audit tables, the governance-asset and graph tables, readiness, billing, and the other items in the census (43 after Stage 2).
- **Carried:**
  - FG-DB-SECURITY-DEFINER-001, FG-BILLING-RLS-001, FG-PUBLIC-PATH-SUFFIX-001, FG-SCAN-AUTH-SUPERSESSION-001;
  - FG-FA-RLS-CONSTRUCTION-ORDER-001, FG-RLS-INDIRECT-AND-NULL-TENANT-001, FG-SCHEMA-AUTHORITY-001, FG-RUNTIME-DB-ROLE-001;
  - production 0210/0211 verification and revision provenance.
- **Scan-authorization supersession** does not involve any of the eleven tables. It remains a separate P0 investigation.
- **The verification foreign-evidence finding** does not intersect these tables.

**Conditional production projection.** If the production RLS proof is verified after 0211 and 0212 are applied: 310 + 11 = **321 of 365** tenant tables with RLS (about 87.9%), 44 still without. This is a projection, not a measurement. Presence of RLS is not the same as effective isolation.
