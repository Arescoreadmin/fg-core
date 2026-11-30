# FG-FA-SCAN-AUTH-PG-BIND-001 — scan authorization on PostgreSQL, consent to evidence

Status: implementation PR, not merged and not deployed. Production is untouched. Customer-data acceptance stays **BLOCKED**.

Base: `main` `36517400f`. Authorization: `check_customer_one_roadmap.py --work-class REPAIR` → AUTHORIZED.

Founder decisions taken during the work:
- (a) Activation authenticates its key per route.
- (b) FG-IDENTITY-RESOLVER-PG-BIND-001 is included here, because it directly blocks the consent path.

## 1. Root cause — six defects, one outcome

On PostgreSQL, under the production identity split (a NOSUPERUSER, NOBYPASSRLS, NOINHERIT runtime role that owns nothing), **no scan authorization could ever become active.** The network, DNS/email and web-headers connectors, the only consumers of the authority, could therefore never be admitted.

| # | Defect | Where | Effect on unchanged `main` |
|---|---|---|---|
| D1 | `:name::type` in raw `text()` (13 placeholders in 6 statements) | create, activate, revoke, list, effective-status routes (`api/field_assessment.py`) | SQLAlchemy's bind regex skips a name followed by `::`, so the literal `:name` reaches PostgreSQL: `psycopg.errors.SyntaxError at or near ":"` → **500**. Nothing persisted, no audit event. |
| D2 | `engagement_id` cast to `uuid` | the same statements | The column is `VARCHAR(64)` (engagement ids are 32 hex characters), so `varchar = uuid` would fail even once bound. |
| D3 | Every path ending in `/activate` is a public auth-gate suffix (`api/security/public_paths.py`, added in #804 for the HMAC ingest activation) | activate route, which declared only `authz_scope` (a runtime no-op) | The gate never authenticated the key, the actor resolved as anonymous, and `require_permission` answered **403** on every database. This failed closed; no bypass was found. |
| D4 | `(:tenant_id IS NULL OR …)` is untyped (FG-IDENTITY-RESOLVER-PG-BIND-001) | `IdentityResolver._RESOLVE_SQL` | `AmbiguousParameter`. Every Auth0 human request failed membership binding with **503** `MEMBERSHIP_LOOKUP_ERROR`, so no customer could approve consent. Production always requires consent (`consent_required()`), so no scope could be activated even after D1–D3. `/portal/identity/login` also returned 500. |
| D5 | Approval denial audited after `db.rollback()` | `approve_customer_authorization` | The rollback cleared the transaction-local tenant binding, so fail-closed RLS refused the denial record. A correct 409 became a **500** with no audit trail. |
| D6 | Mutation committed before its audit event | create, activate, revoke | Two transactions: a failed audit write left an unaudited committed state change. |

Defect matrix on unchanged `main` (PG 16, restricted role, real HTTP):

| Route | main | Classification |
|---|---|---|
| POST scan-authorizations | 500 SyntaxError | Confirmed (D1, D2) |
| POST …/activate | 403 (anonymous actor) | Confirmed (D3); its SQL also had D1 |
| POST …/revoke | 500 SyntaxError | Confirmed (D1) |
| GET scan-authorizations | 500 SyntaxError | Confirmed (D1, D2) |
| GET …/effective-status | 500 SyntaxError | Confirmed (D1) |
| POST customer-authorizations/{id}/approve (Auth0 human) | 503 MEMBERSHIP_LOOKUP_ERROR | Confirmed (D4) |
| the same route, wrong consent version | 500 RLS violation on the denial audit | Confirmed (D5) |
| Customer receipt create/get/list | 201/200 | Not affected (already uses `CAST(:p AS uuid)`) |
| `check_scan_authorized` (execution guard) | correct SQL | Not affected; correct but unreachable without an active scope |
| SQLite | `fa_scan_authorizations` does not exist (migration-only table, no ORM model): 500 on main and here | Not applicable: the authority is PostgreSQL-only |

**Production impact.** The production probe (FG-PRODUCTION-RLS-PROOF-001) recorded catalog state only (the tables exist), with no request logs or row counts. Impact on production traffic is **unverified**; it is inferred from the code being identical.

## 2. Repair

- **SQL (D1, D2).**
  - `engagement_id` is bound as plain text.
  - `id` uses `CAST(:auth_id AS uuid)`.
  - `CAST(:targets AS jsonb)` and `CAST(:expires_at / :effective_from AS timestamptz)`.
  - Parameterization is preserved; no value is interpolated.
- **Input handling.** Malformed input never reaches SQL:
  - A malformed authorization id answers exactly like an unknown or foreign one: 404, no driver error, no existence signal.
  - A malformed timestamp answers 422. A naive timestamp is treated as UTC.
- **Activation auth (D3).** `require_scopes("governance:write")` replaces `authz_scope` on this route only, the pattern the provisioning and admin `/activate` routes already use. The global public-path list is unchanged; narrowing the suffix is proposed as FG-PUBLIC-PATH-SUFFIX-001.
- **Identity resolver (D4).** `CAST(:tenant_id AS TEXT) IS NULL`. Semantics are unchanged: NULL still means any tenant, and a value still matches exactly.
- **Approval denial (D5).** The route re-binds the tenant (canonical `set_tenant_context`) after the rollback, before the denial record.
- **Atomic audit (D6).** Create, activate and revoke write their `scan.authorization.*` event in the mutation's transaction, with one commit. The events now carry the authorization id, the bound receipt id and a SHA-256 scope fingerprint instead of target details.

No migration. No schema, role, grant or RLS change.

## 3. Consumer inventory

| Consumer | Authority | Tenant / engagement | PostgreSQL before → after |
|---|---|---|---|
| Five scan-authorization routes | API key + `scan.scope.manage` / `scan.read` | auth context; engagement checked by `get_engagement` and in SQL | broken → works |
| Customer receipt routes (request, get, list, approve, reject, revoke) | API key; approve needs a verified Auth0 customer with `scan.consent.approve` | auth context; receipt loaded by tenant + engagement | approve broken (D4, D5) → works |
| Dispatch admission `_c6_check_all_targets_authorized` → `check_scan_authorized` | route actor | caller tenant + engagement | correct, previously unreachable |
| Network scan, DNS/email, web headers (`connector-runs/*/initiate`) | `scan.trigger` | the same | admitted only with an active scope |
| Worker `ScanExecutionGuard` (worker start + per-target/redirect checkpoints) | `system:scan_execution_guard` | fresh session per check, tenant bound before reading | correct; proven here |
| Evidence envelopes and custody events | the worker | stamped with the authorization context; 0211 WITH CHECK verifies authorization, receipt and engagement ownership | proven here |

No other connector consumes `fa_scan_authorizations`. MSP delegated assessment and the customer portal don't write it.

## 4. Proof (PostgreSQL 16 and 18, restricted role, real HTTP)

`tests/test_scan_authorization_pg_bind_postgres.py`: 23 tests, run on PG16 and PG18.
- The original 16 were run on unchanged `main`: 14 failed. The two that passed check the role shape and the query plan.
- The 7 tests added for the acceptance amendment (§9) were written after that run.

`tests/tools/test_scan_authorization_sql_scope.py` (6 tests, fg-fast) is the source-level predicate control.

| Proof | Covered |
|---|---|
| A–E | Create, list (the legitimate tenant sees its rows: a positive control, not an empty 200), activate, effective-status, revoke. A second activation or revocation is a lost CAS, and a revoked scope cannot be re-activated. |
| F–K, X | Tenant B cannot list, activate or revoke A's scope from either engagement. The same tenant cannot cross engagements. With no context or an empty context the runtime role sees no row; with B bound it sees and updates none of A's. A missing key gets 401. |
| H, receipt ownership | Another tenant's or another engagement's approved receipt cannot back a scope. A pending receipt, a scope wider than its receipt, and an API key acting as approver are all refused. B's customer cannot approve A's receipt. |
| L, M, W | Malformed ids give 404, malformed timestamps give 422, malformed receipts give 409. SQL-injection payloads are stored verbatim as data. |
| N–R, Q | Web headers end to end: no scope → 403, no job, no outbound call. With an active scope: admitted, worker revalidated, job `complete`, HTTP only to the in-scope host. Out-of-scope target, wrong operation, revoked, expired or not-yet-effective scope, and foreign tenant all give 403 or 404 with no job and no outbound call. Network and DNS/email are admitted (jobs `complete`, TCP/TLS/DNS calls only to in-scope targets) and denied without a scope or for the wrong operation. |
| Revoked after admission | The scope is revoked between dispatch and worker start: the worker halts, the job is `cancelled`, there is no outbound call and no evidence. |
| Y | Envelopes and custody events belong to the tenant and engagement. Envelopes carry this authorization's id and, for a consent-bound scope, the customer receipt id: consent → execution → evidence. |
| S, U | An audit-store failure on create, activate or revoke leaves no state change. Each transition writes exactly one event. |
| T | Alternating tenants on the pool: no context left on returned connections, and rows stay in their own tenant. |
| V | Six concurrent activations → one 200 and five 404 (version 2). Six concurrent revocations → one 200. One event each. |
| Identity resolution | A bound, active member resolves. Unknown subjects, foreign tenants and inactive members are denied. Portal identity login gives 200 for a member and 404 for another tenant. |
| Performance | 5,000 synthetic scopes for another tenant: the list query plan uses the `(tenant_id, engagement_id, status)` index. No production-scale claim. |

External I/O is replaced only at the network boundary: validator DNS, the HTTP client, sockets and DNS queries. The authorization authority, guard and validators run for real, and nothing leaves the host.

**Linearization.**
- Activation and revocation are single `UPDATE … WHERE status IN (…) RETURNING` statements; PostgreSQL row locking serializes them.
- Admission reads the latest committed state at dispatch.
- The worker re-reads it at start and before every target or redirect hop.
- A revocation committed at time T is observed at the next checkpoint after T. In-flight requests are not aborted (the existing, documented behaviour in `scan_execution_guard.py`). Cancellation of running work is not instantaneous and is not claimed.

## 5. Regression guard

`tools/ci/check_sql_bind_params.py`, run by `make sql-migration-percent-guard`, which is part of fg-fast. **This changes the `Makefile`.**

- **What it flags:** `:name::type` and untyped `:name IS [NOT] NULL` in SQL handed to `text()`, resolved through import aliases and module-level SQL constants.
- **What it ignores:** column and literal casts, docstrings and comments.
- **Results:** it reports all 13 route placeholders and the resolver defect as they were on `36517400f` (tests embed those statements verbatim). The repository is clean.
- **Limits:** a static scan does not prove SQL correct; the PostgreSQL runtime tests are the authority.

The repository-wide inventory of both patterns, across every SQL-like string constant in `api/` and `services/`, found no other occurrence.

## 6. Mutation controls (PG 16; every file restored and hash-verified)

| Mutation | Detected by |
|---|---|
| M01 `:auth_id::uuid` restored | static guard + 9 runtime tests |
| M02 `engagement_id` cast to uuid (legitimate CAST syntax) | runtime only: list and lifecycle tests |
| M03 tenant predicate removed from the activation UPDATE | **Contained** by RLS 0211 (B's session sees none of A's rows), so behaviour tests stay green. **Detected** by the source-level control `test_scan_authorization_sql_scope.py` (added because of this result). |
| M04 engagement predicate removed from the UPDATE only | **Contained** by the pre-check SELECT. **Detected** by the source-level control; **M04b** (both removed) is also detected by the cross-engagement behaviour test. |
| M05 receipt loaded without engagement | consent-chain test |
| M06 expiry check disabled | expiry test |
| M07 / M07b / M07c single revocation layers removed | **Contained, not detected**: the status filter, the status check and the `revoked_at` check each enforce revocation independently. **M07d** (all three removed, in a disposable run only) is detected by 2 behaviour tests. |
| M08 scope match forced | web-headers admission test |
| M09 worker-start revalidation removed | 2 tests |
| M10 revoked scope re-activatable | lifecycle test |
| M11 revoke audit removed | audit-coverage gate + 3 tests |
| M12 commit before audit | 8 tests |
| M13 activation ignores status (replay) | lifecycle + concurrency tests |
| M14 approval-denial re-binding removed | consent-chain test |
| M15 evidence stamped with a foreign authorization | evidence test (0211 WITH CHECK refuses it) |
| M16 dispatch denial suppressed | 3 admission tests |
| M17 activate back on `authz_scope` | 10 tests |
| M18 resolver untyped NULL restored | static guard + 4 tests |

## 6a. Final security acceptance amendment

**Activation authentication boundary.**
- **Implementation:** `require_scopes` → `require_api_key_always` → `verify_api_key_detailed`, the canonical credential verification the gate itself uses. No second authority.
- **Negative controls (PG16/18):**
  - missing, empty and invalid keys get 401, while the gate stamp is `public`;
  - a revoked credential gets 401;
  - a read-only key gets 403;
  - a foreign-tenant key gets 404;
  - a foreign engagement gets 404;
  - a caller-supplied `X-Tenant-Id` naming another tenant never acts on that tenant;
  - trailing-slash (307 → 401), upper-case and suffix variants never reach the route unauthenticated.
- **Lifecycle:** restrictions are kept. There is no second activation and no re-activation after revocation.
- **Public endpoint:** the intended `/ingest/assessment/{id}/activate` stays public and refuses invalid activations by its own rules.

**Suffix inventory.** Every registered route ending in a path parameter (406 probes) was called with the final segment set to `activate` or `payment-status` and no credentials.
- **Refused:** every request except two got 401 at the gate or 403 from route-level permission checks.
- **The two that reached handler logic:**
  - `GET /identity/invitations/{token}` is intentionally public (the `/identity/invitations/` prefix; token lookup).
  - `GET /admin/identity/principal-tenant/{principal_id}` requires the internal admin gateway.
- **Conclusion:** no route that relies only on the gate is reachable through the suffix. FG-PUBLIC-PATH-SUFFIX-001 remains a latent hazard for future routes.

**Identity resolver** (FG-IDENTITY-RESOLVER-PG-BIND-001).
- **Consumers:** `IdentityResolver` has exactly two: `auth_dispatch._bind_membership` (every Auth0 human request) and `portal_identity_login`. Both are exercised on PG16/18. The FIAP `identity_authority` path uses `TenantResolver`, whose SQL is unchanged.
- **Matrix:**
  - explicit tenant: resolves;
  - NULL filter: resolves only the bound tenant's member under RLS;
  - foreign, unknown and malformed tenant filters: nothing;
  - missing membership: denied;
  - another issuer for the same subject: denied;
  - inactive member: 403 `MEMBERSHIP_INACTIVE` on a governed route;
  - foreign-tenant member: denied;
  - no tenant binding: nothing.
- **Multiple memberships:** a bound identity cannot be bound in a second tenant (`uq_tenant_users_bound_identity`, migration 0099), so a NULL filter can never pick between tenants.
- **Disposition:** the work item is **resolved for all of its consumers**; no residual scope.
- **The #940 tripwire test:** replaced by the shared non-mutating scenario. It keeps the no-write assertion (the route's session records no flush or write) and adds 200 for a member, 404 for another tenant and 401 for a bad token.

**Refused consent.**
- 409 `CONSENT_STATEMENT_VERSION_MISMATCH`.
- The receipt status is unchanged and it cannot back a scope.
- There is no `scan.consent.approved` event and the scope is not effective.
- Exactly one `scan.consent.approval_denied` record, attributed to the Auth0 subject and the tenant, whose payload is only the receipt id. No consent contents, tokens or keys.
- This is denied-attempt auditing: the record commits on its own because nothing else changed. It is distinct from the business-mutation atomicity below.

**Atomicity** (create, activate, revoke).
- An audit-store failure leaves no change.
- A failure after the audit row is flushed leaves neither row: no false success event.
- Repeats are lost CAS transitions (404), not duplicates.
- Responses come from `RETURNING` values: no post-commit reload.
- No credential material in the audit trail.
- **Audit gate inventory:** all three routes are in it and audited directly (`_c6_write_audit_event`): 77/77, 0 exceptions, unchanged.

**Already-running scans.**
- A revocation committed while the first target is in flight is observed at the next checkpoint.
- The second target is never contacted, and the job ends `cancelled`, not `complete`.
- The in-flight request is not aborted; cancellation is not instantaneous.

## 7. Deployment and recovery

- **Change type:** application only, compatible with the 0211 schema.
- **Trigger:** merging is expected to deploy automatically (Railway watches `main`).
- **Old image during overlap:** the previous image keeps the broken behaviour (500/403/503). A rollback re-breaks scan authorization and Auth0 sessions, so recovery is forward only.
- **Existing data:** a production scope row created by other means (none can be via HTTP) is unaffected. Revocation state and evidence are untouched.
- **Authentication change, explicitly:** Auth0 human sessions on PostgreSQL start resolving memberships instead of 503. Members who are unbound, inactive, unknown or in another tenant are still denied.
- **Production smoke checks (founder authorization required):**
  - an Auth0 login for a synthetic member;
  - the lifecycle (create → activate → effective-status → revoke) on a synthetic tenant and engagement;
  - web-headers admission against a target the founder authorizes.

No production action was taken.

## 8. Remaining findings

- **FG-PUBLIC-PATH-SUFFIX-001** (proposed). Every path ending in `/activate` or `/payment-status` is public at the gate. Today every such route is either intentionally public or authenticates itself, but a future route relying on the gate would be exposed.
- **Activation does not supersede earlier active scopes.** The guard uses the newest by `effective_from`; revoking it makes an older active scope effective again. These are existing semantics and an operator action, not a caller widening.
- **Free-text revocation reason** in the revoke audit event (operator-supplied, existing behaviour).
- **Carried and unchanged:**
  - FG-OFFER-A-RLS-001, FG-DB-SECURITY-DEFINER-001, FG-BILLING-RLS-001, FG-FA-RLS-CONSTRUCTION-ORDER-001, FG-RLS-INDIRECT-AND-NULL-TENANT-001, FG-SCHEMA-AUTHORITY-001, FG-RUNTIME-DB-ROLE-001;
  - the remaining RLS enforcement, verification evidence ownership, the control-plane PostgreSQL defects and agent evidence durability;
  - backup and restore proof, production revision provenance, nightly ownership, production 0210/0211 verification, and independent QA and delivery proof.
