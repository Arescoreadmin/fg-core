# FG-RISK-ACCEPTANCE-PG-BIND-001 — PostgreSQL risk-acceptance authority and governed reporting lifecycle

Status: implemented and tested locally, not merged, not deployed. Production is untouched. Customer-data acceptance stays **BLOCKED**.

- **Base:** `main` `1869a530a`, which contains #948 `fc4a3aafb` and #949 `1869a530a`. `origin/main` had not moved at the time of writing.
- **Authorization:** `check_customer_one_roadmap.py --work-class REPAIR` returned **AUTHORIZED**.
- **Migration:** none. 0210, 0211 and 0212 are unchanged, and no 0213 was introduced.

## 1. Executive summary

On PostgreSQL, the risk-acceptance lifecycle did not work under the restricted runtime role, and neither did the risk-governance lifecycle built on it. The cause was tenant-unbound sessions in both routers.

- **Creation** returned **422** for a legitimate same-tenant engagement.
- **Transitions that notify** returned **500**.
- **Approvals, reviews and escalations** returned **500**.

As a result, governance reporting could only be exercised from a directly seeded risk acceptance.

**The repair:**
- Binds all **24** session blocks (7 + 17) through the canonical `api.db.tenant_session`.
- Makes control-to-risk links require a risk acceptance that the tenant owns. Before this, a foreign or unknown acceptance id was accepted with 201.
- Attributes every risk and governance audit event to the canonical `ActorContext` subject instead of `"unknown"`.

**Proof:**
- The whole chain now runs over real HTTP under the restricted role on PostgreSQL 16 and 18: engagement/finding prerequisite → acceptance → lifecycle → approval → review → control link → governance report → attestation → verification.
- The chain is proven in a new mandatory PG module, and the Offer A proof no longer seeds risk acceptances.

## 2. Root cause

| # | Failing path | Original PostgreSQL behaviour | Source |
|---|---|---|---|
| 1 | `POST /risk-acceptances` → `RiskAcceptanceEngine.create` → `assert_assessment_exists` reads `fa_engagements` | **422** `assessment_id='…' not found for tenant.` The session had no `app.tenant_id`, so forced RLS (0094/0210/0211) returned no rows. | `api/risk_acceptance.py:65` (`with Session(engine)`), `services/risk_acceptance/repository.py:24` |
| 2 | `POST /risk-acceptances/{id}/transitions?notify_recipient=…` → `NotificationEngine.notify` writes `notifications` (FORCE RLS) | **500**, WITH CHECK violation; the transition rolled back | `services/risk_acceptance/engine.py:357` |
| 3 | approvals, reviews and escalations → `GovernanceEngine._emit_timeline` writes `governance_timeline_events` (FORCE RLS) | **500** on every create; decide and complete were unreachable | `services/risk_governance/engine.py:851` |
| 4 | `POST /controls/{id}/risk-links` | **201** for a foreign or unknown `risk_acceptance_id` (no ownership check) | `services/control_registry/engine.py` `link_risk` |
| 5 | Audit attribution | every `risk_acceptance_audits` and approval-audit row had `actor="unknown"`, because `request.state.key_prefix` is never set by the credential authority | `api/risk_acceptance.py` / `api/risk_governance.py` `_actor` |

**Why SQLite never showed it:** SQLite has no RLS, and `set_tenant_context` is a no-op there. The unbound session therefore read every row, and the ownership checks passed.

**Why the restrictive policies exposed it:** since 0210/0211, a missing context matches no row, and the WITH CHECK clause refuses writes. The unbound session was silently blind to the parent authorities (`fa_engagements`, `fa_normalized_findings`). It was also forbidden to write the governed side-effect tables (`notifications`, `governance_timeline_events`).

`risk_acceptances` itself has no RLS, which is why reads and lists worked while creation did not.

## 3. Reproduction evidence

Reproduced on unchanged `main` `1869a530a`, PostgreSQL 16, with a restricted role that is NOSUPERUSER, NOBYPASSRLS and NOINHERIT, owns nothing and has no role memberships. The full app ran with canonical API keys.

| Operation | Status | Durable effect |
|---|---|---|
| `POST /risk-acceptances` (own engagement and finding) | 422 | none |
| `GET`, list, `PATCH`, transition without notify | 200 | correct; `risk_acceptances` has no RLS |
| transition with `notify_recipient` | 500 | rolled back; status unchanged, 0 notifications |
| `POST …/approvals`, `…/reviews`, `…/escalations` | 500 | rolled back; 0 rows |
| `POST /controls/{id}/risk-links` with a foreign or unknown acceptance | 201 | a link row pointing at a foreign or non-existent acceptance |

**Regression proof (A4):** the final test files were run against an untouched `git archive 1869a530a` export.
- **50 failures:** 19 of the 22 new runtime tests, the 3 Offer A runtime tests that now create acceptances over HTTP, 26 static binding checks and 2 invariant-checker tests.
- The three new runtime tests that pass on both trees are the role-shape check, the root-cause RLS property and the authentication/scope negative control. They hold by design on both trees.

No unintended mutation or successful-mutation audit event occurred on the failing paths. Every failure rolled back.

## 4. Route and session census

**`api/risk_acceptance.py`** (7 routes, 7 sessions, all repaired). Every route takes the tenant from `require_bound_tenant(request)`, authenticates through `require_scopes`, and authorizes through `require_permission`.

| Route | Scope / permission | Tables read | Tables written | Audit event |
|---|---|---|---|---|
| `POST /risk-acceptances` | write / `risk.accept` | `fa_engagements`*, `fa_normalized_findings`* | `risk_acceptances`, `risk_acceptance_audits` | `risk_created` |
| `GET /risk-acceptances` | read / `governance.read` | `risk_acceptances` | – | – |
| `GET /risk-acceptances/{id}` | read / `governance.read` | `risk_acceptances` | – | – |
| `PATCH /risk-acceptances/{id}` | write / `risk.accept` | `risk_acceptances` | `risk_acceptances`, audits | `risk_updated` |
| `POST /risk-acceptances/{id}/transitions` | write / `risk.accept` | `risk_acceptances` | + `notifications`* | `risk_submitted`, `risk_approved`, `risk_activated`, `risk_rejected`, `risk_revoked`, `risk_expired` |
| `GET /risk-acceptances/{id}/transitions` | read / `governance.read` | `risk_acceptances` | – | – |
| `GET /risk-acceptances/{id}/audit` | read / `governance.read` | `risk_acceptances`, audits | – | – |

**`api/risk_governance.py`** (17 routes, 17 sessions, all repaired; permission `governance.decision` or `governance.read`):
- approvals: create, list, get, decision, audit;
- reviews: create, list, get, complete;
- escalations: list, create;
- policies: list, create, get;
- dashboard;
- maintenance: `expire-approvals`, `mark-overdue-reviews`.

Writes go to `risk_acceptance_approvals`, `risk_acceptance_approval_audits`, `risk_reviews`, `risk_governance_escalations` and `risk_approval_policies`, plus `governance_timeline_events`* and `notifications`*.

**Shared characteristics of all 24 routes:**
- **Transaction boundary:** a single `tenant_session` per request. The route commits after the engine returns, and the engine never commits.
- **Response serialization:** Pydantic models are built inside the engine before commit. No ORM object is touched after commit.

`*` marks a forced-RLS authority.

**Intentionally unbound sessions:** none remain in these routers. The static guard requires all of them to be bound.

## 5. Database authority inventory

| Table | Migration authority | RLS | Tenant | Disposition |
|---|---|---|---|---|
| `risk_acceptances` | ORM only | none | `tenant_id` NOT NULL, tenant-leading indexes | classified gap (#939 census `REMAINING_GAP`) |
| `risk_acceptance_audits` | ORM only | none | same | classified gap |
| `risk_acceptance_approvals` | ORM only | none | same | classified gap |
| `risk_acceptance_approval_audits` | ORM only | none | same | classified gap |
| `risk_approval_policies` | ORM only | none | same | classified gap |
| `risk_reviews` | ORM only | none | same | classified gap |
| `risk_governance_escalations` | ORM only | none | same | classified gap |
| `risk_acceptance_control_links` | 0212 | ENABLE + FORCE + fail-closed pair | same | protected (#949) |
| `fa_engagements`, `fa_normalized_findings` | 0094/0211 | FORCE, fail-closed | same | parent authorities |
| `notifications`, `governance_timeline_events` | migrations | FORCE | same | governed side effects |

**Parent references** are application-level, with no foreign keys: `finding_id`, `assessment_id` and `risk_acceptance_id`.

**Runtime role:** the role needs only SELECT, INSERT and UPDATE grants; it owns nothing. The migration scope was not expanded. Database-level isolation for the seven tables is the separate item in §18.

## 6. Runtime consumer dependencies

| Consumer | Session | Status |
|---|---|---|
| `api/risk_acceptance.py` | was unbound, now `tenant_session` | **repaired** |
| `api/risk_governance.py` | was unbound, now `tenant_session` | **repaired** |
| `api/governance_reporting.py` → `services/governance_reporting` | `tenant_session` (#948) | inherits safely |
| `api/governance_portal.py` → `services/governance_portal` | `tenant_session` (#948) | inherits safely |
| `api/control_registry.py` → risk links | `tenant_session` (#948) | inherits; ownership check added |
| `api/evidence_authority.py`, `api/verification_authority.py`, `api/governance_chain.py` | bound (29, 13 and 10 sessions) | inherits safely |
| `api/field_assessment.py` → `services/verification_bundle` | bound via the auth context | inherits safely |
| `services/governance_simulation`, `governance_execution` | no API caller | not reachable |
| `RiskAcceptanceEngine.expire_overdue` | no runtime caller (tests only) | not reachable; EXPIRED is reached through the transition route |

Background workers, schedulers, MSP or delegated routes and admin authorities: no other consumer constructs `RiskAcceptanceEngine` or `GovernanceEngine`.

## 7. Implementation changes

**Routers:**
- `api/risk_acceptance.py` and `api/risk_governance.py`:
  - 24 blocks move from `with Session(get_engine())` to `with tenant_session(tenant_id)`;
  - `_actor` returns `ActorContext.subject`, the canonical authenticated subject already resolved by `require_permission`.
- `api/control_registry.py`: `ControlTenantViolation` maps to 404 `Risk acceptance not found.`

**Services:**
- `services/control_registry/engine.py`: `link_risk` requires `fetch_risk_acceptance(tenant_id, id)`. This reuses the canonical risk-acceptance repository predicate and the existing exception; nothing new is introduced.

**Tests:**
- `tests/test_risk_acceptance_runtime_postgres.py` (new, 23 tests).
- `tests/test_offer_a_rls_runtime_postgres.py`: `_risk()` now creates over HTTP. The control-link step uses an owned acceptance.
- `tests/test_control_registry.py`: link tests use owned acceptances, and CCR-19b covers foreign and unknown ids.

**Static guards:**
- `tests/tools/test_offer_a_tenant_predicates.py`:
  - risk-family models and repositories are added to the predicate control;
  - router binding control;
  - no-seeding control for the end-to-end proofs;
  - the `security` marker, so the module runs in the required fg-fast lane.
- `tools/testing/security/check_invariant_coverage.py`: migrations-replay membership is checked **per PostgreSQL major** (§15).
- `tests/tools/test_invariant_registry.py`: one-sided omission reproducer, plus the `security` marker.

**Registry and CI:**
- `tools/testing/policy/invariants.yaml`: `INV-RISK-ACCEPTANCE-001`.
- `.github/workflows/ci.yml`: the new module is added to the PG16 and PG18 steps. **This is a CI workflow change** (test lists only).

**Unchanged:**
- schema, migrations, RLS, roles and grants;
- authentication and the permission model, scopes and the state machine;
- expiry and supersession semantics;
- OpenAPI (`contracts-core-diff` and `contract-authority-check` pass).

## 8. Threat model

| Threat | Control |
|---|---|
| Unbound session blind to parents, or writing side effects without a tenant | `tenant_session` per transaction; static binding guard; runtime proof |
| Tenant from a header, body or path | tenant only from `require_bound_tenant`. The static guard rejects any other source, and extra fields are refused by `extra="forbid"` |
| Cross-tenant read or mutation of an acceptance | application predicate (statically required, since the table has no RLS), plus 404 non-disclosure |
| Foreign or unknown engagement, finding or acceptance used as a relationship | engagement check, finding check (same tenant and same engagement), and the link ownership check; all return identical responses |
| Session reuse across tenants | `bind_tenant_session` refuses rebinding; the binding is transaction-local; pooled connections were proven clean |
| Audit bypass or partial commit | the audit is flushed in the same transaction; a failed audit leaves nothing committed |
| Wrong actor attribution | `ActorContext.subject` (Auth0 human subject or key prefix), never the secret |

## 9. Tenant isolation proof

Isolation tests in `tests/test_risk_acceptance_runtime_postgres.py` (PG16 and PG18):
- **Positive controls on both tenants:** both create, read, list and filter their own records.
- **Foreign-tenant probes:** tenant B gets 404 on every read and mutation route of tenant A's acceptance (9 routes), byte-identical to an unknown id, and the row is unchanged.
- **Filters:** filters by A's assessment or finding return empty for B.
- **Forged identity:** a forged `X-Tenant-Id` never moves data, and a forged body `tenant_id` is refused (422).
- **Authentication:**
  - a missing or invalid key returns 401;
  - a credential revoked through `revoke_credential` returns 401;
  - a read-only key returns 403;
  - an Auth0 `viewer` returns 403;
  - a `compliance_reviewer` whose transport key lacks `governance:write` returns 403.
- **Binding:** an empty or blank tenant is refused, and rebinding a session to a second tenant is refused.
- **Pool and concurrency:** alternating tenants on a reused pool leave no context behind, and 8 concurrent creates across two tenants all land in the right tenant.

## 10. Lifecycle proof

Over HTTP:

**State machine:**
- The full path runs DRAFT → PENDING_APPROVAL → APPROVED → (PATCH `expires_at`) → ACTIVE → REVOKED.
- ACTIVE is refused from DRAFT, and refused without `expires_at`.
- Terminal states allow nothing.
- The rejection and expiry paths are both covered.
- Schema-invalid targets and extra fields return 422.
- A foreign tenant, a read-only key or no key cannot transition, and nothing is mutated.

**Governance workflow:**
- Approval request → decision; review → completion; escalation; policy; dashboard; both maintenance sweeps.

**Concurrency** (existing contract, unchanged): the state machine reads then writes without a row lock. Four concurrent identical submissions end with PENDING_APPROVAL, and the number of `risk_submitted` events equals the number of 200 responses. The state is never corrupted. A row-lock or idempotency guarantee would be a contract change, recorded in §18.

**NOT APPLICABLE:**
- **Renewal or supersession:** no such operation exists in `ALLOWED_TRANSITIONS` or the routers.
- **Expiration by a scheduled job:** there is no runtime caller of `expire_overdue`.

## 11. Audit atomicity proof

**Exact audit trail** for the full path: `risk_created, risk_submitted, risk_approved, risk_updated, risk_activated, risk_revoked`. Approvals record `approval_requested, approval_granted`.

**Failure injection:** with `insert_audit_event` failing, create, transition and update all return 500, and nothing is committed: row count, status, title and audit trail are all unchanged. The next request on the pool succeeds.

**Denied operations:** 422, 403 and 404 responses add no audit row.

**Attribution:**
- An Auth0 human's subject is recorded on `risk_created`, `risk_submitted` and `approval_requested`.
- For service keys, the key prefix is recorded, never the secret.
- No credential, token, connection string or evidence body is logged or persisted by this change.

## 12. Reporting integration proof

`test_governed_reporting_chain_consumes_http_lifecycle_records` builds the whole chain over HTTP:
- an HTTP-created acceptance, approved and made ACTIVE;
- an approval decision, an owned control link and a review;
- `POST /governance-reports`.

**Report contents:**
- risk section: status `active`, `expires_at` and `accepted_at` set;
- approval chain: `["approved"]`;
- compensating controls: the linked control with its rationale;
- review history and counts;
- timeline: `risk_created`, `risk_submitted`, `risk_approved` and `risk_activated`.

**Retrieval and integrity:**
- Retrieval returns the same `report_hash`.
- `verify` succeeds and report audits are written.
- Regenerating from unchanged records produces version + 1 with the same `manifest_hash` (deterministic).

**Isolation and authorization:** tenant B has its own report (positive control) and cannot list, read or generate a report for A's acceptance. A read-only key cannot generate a report.

**State semantics:**
- `test_report_reflects_revoked_and_expired_state`: revoked, expired and rejected acceptances are reported with that status and the matching timeline event.
- `test_dashboard_applies_risk_state_semantics`: an expired acceptance counts as expired; only an ACTIVE acceptance expiring within 30 days counts as upcoming; a revoked one counts as neither.

**AC38:** `tests/test_offer_a_rls_runtime_postgres.py` creates every risk acceptance through the route, and a static control forbids `RiskAcceptance(...)` or a raw INSERT in either proof.

## 13. PostgreSQL 16 and 18 results

Measured on disposable `pgvector/pgvector:pg16` and `:pg18` containers, each with a fresh database. The source revision was the working tree on `1869a530a` plus this change, with migrations through 0212. The runtime role is created per module as NOSUPERUSER / NOBYPASSRLS / NOINHERIT, owning nothing and with no memberships; `test_runtime_role_is_the_production_shape` asserts this.

| Run | Membership | Collected | Passed | Failed | Skipped | Duration | Exit |
|---|---|---|---|---|---|---|---|
| PG16 (`FG_EXPECT_PG_MAJOR=16`) | the 10 modules of the CI step, including the migration replay and the new module | 1,323 | 1,323 | 0 | 0 | 170.8 s | 0 |
| PG18 (`FG_EXPECT_PG_MAJOR=18`) | the 9 modules of the CI step, including the new module | 1,275 | 1,275 | 0 | 0 | 130.2 s | 0 |

**Baseline before this change:** PG16 1,300 and PG18 1,252. The difference is exactly the 23 new tests on each major, with no reduction. Both runs produced JUnit evidence.

## 14. Mutation matrix

The campaign ran in an isolated export of the working tree. Every file was restored and re-verified by SHA-256 (14 of 14 match), and nothing in the main worktree was mutated.

| ID | Mutation | Result |
|---|---|---|
| M01 | binding removed from create | runtime + static |
| M02 | binding removed from retrieval | static (the table has no RLS, so runtime cannot observe it) |
| M03 | binding removed from listing | static (same reason) |
| M04 | binding removed from the approval decision | runtime + static |
| M05 | bind after the first protected query | static (runtime-equivalent within one transaction) |
| M06 | tenant from a request header | static; runtime contained by the auth gate's header refusal |
| M07 | tenant from the request body | static + contract; runtime contained by `fa_engagements` RLS |
| M08 | tenant predicate removed (`fetch_risk_acceptance`) | runtime + static |
| M09 | engagement ownership check removed | runtime (error-contract assertion added after the first run had contained it) |
| M10 | finding ownership check removed | runtime |
| M11 | control ownership predicate removed | static; contained by 0212 RLS |
| M12 | same-tenant engagement consistency removed | runtime |
| M13 | DRAFT → ACTIVE allowed | runtime |
| M14 | required audit event removed | runtime |
| M15 | commit before audit | runtime |
| M16 | post-commit re-read | contained by the per-transaction re-binding; **M16b** (that re-binding removed) is detected by runtime |
| M17 | cross-tenant control linkage | runtime |
| M18 | reporting tenant filter removed | runtime + static |
| M19 | ineligible acceptance counted as upcoming | runtime |
| M20 | scope write → read | runtime (scope-layer test added after the first run had contained it by permission) |
| M21 | blank tenant binds nothing | runtime |
| M22 | enforcing test removed | invariant checker + static |
| M23 | module removed from PG16 CI | invariant checker (PG16 step) |
| M24 | module removed from PG18 CI | invariant checker (PG18 step); **not detectable before this PR** |
| M25 | session-global binding | runtime |
| M26 | direct seeding reintroduced | static |

**Initial survivors:** M09, M16 and M20 survived the first run, contained by independent controls. Detectors were added for M09 and M20, and M16's containing control was mutated directly (M16b). In the final state, every applicable mutation is detected or contained by a control that is itself regression-tested.

## 15. Static guard results

Both guard modules now carry the `security` marker and run in the **required fg-fast lane**. Before this PR, `tests/tools/*` ran only in the fg-full shards.

**Router binding control:** every route in the five governance routers (`risk_acceptance` 7, `risk_governance` 17, `control_registry`, `governance_reporting`, `governance_portal`) opens sessions only through `tenant_session(t)`, where `t` comes from `require_bound_tenant`. No `Session`, `sessionmaker` or `set_tenant_context` call is allowed in those routers.

**Predicate control:** every query on 16 models across six repositories filters by `tenant_id`. The models are the 11 Offer A models, the 7 risk models and the two parent authorities.

**No-seeding control:** applies to both end-to-end proofs.

**Invariant checker:** the #949 check was a substring test over the whole workflow, so a module removed from only the PG16 or only the PG18 step passed. The reproducer is `test_one_sided_postgres_omission_fails`. The smallest fix requires membership in every step that pins `FG_EXPECT_PG_MAJOR`, and fails closed when no such step exists.

The PR #950 corrective pass found that majors were still discovered from the steps present. Removing or disabling the whole PG18 step therefore passed, as did a module named only in a shell comment, an `echo` or an `--ignore`. That gap is now closed; see §21.

**Limits:** static analysis does not prove runtime behaviour. M02, M03 and M05 are visible only statically, M09–M21 only at runtime, and M22–M24 only through the registry. The guards complement the runtime proof; they do not replace it.

## 16. Performance observations

- **Indexes:** list, filter, audit, approval and review queries all have tenant-leading indexes, such as `ix_risk_acceptances_tenant_id`, `(tenant_id, assessment_id)`, `(tenant_id, finding_id)`, `(tenant_id, status)` and `(tenant_id, risk_acceptance_id)`. The list plan uses `ix_risk_acceptances_tenant_id`.
- **Statements per request** (PG16, measured): create, read, list and transition each issue 9 `set_config` calls. The rest is 7 SELECT + 4 INSERT for create, and 6 SELECT + 3 INSERT + 1 UPDATE for a transition.
- **Binding overhead:** the canonical `tenant_session` issues 2 `set_config` calls in its first transaction (the explicit bind plus the `after_begin` listener) and 1 per later transaction. This is existing #948 behaviour, left unchanged, and recorded as a micro-optimisation follow-up.
- **No N+1:** no per-row queries were introduced.
- **Pagination:** limits stay bounded at ≤ 500, and over-limit requests return 422.

## 17. Deployment compatibility

- **No migration;** this is an application-only change. It works on the accepted 0212 schema, which is what the suite runs against.
- **No coordinated database change:** it needs no production privilege and no role change.
- **Forward deploy:** safe on its own.
- **Old application:** an earlier application on the same schema returns to the defect state (422/500 on these routes, no data exposure). Rolling back below this revision restores a broken but fail-closed lifecycle. **Never roll production back below the #948 revision while 0212 is present.**
- **Behaviour changes visible to clients:**
  - control-risk links with a foreign or unknown acceptance now return 404 instead of 201; 404 is already part of this route's contract;
  - audit `actor` values change from `"unknown"` to the authenticated subject.

## 18. Residual risks and adjacent findings

| Item | Evidence | Severity | Blocks this PR | Recommendation |
|---|---|---|---|---|
| Seven risk tables have no RLS (O1) | §5; `REMAINING_GAP` in `tests/test_fa_rls_drift_postgres.py` | High (database-level only; the HTTP path is predicate-protected, and the predicates are now statically required) | No | **FG-RISK-ACCEPTANCE-RLS-001**: adopt the seven ORM-only tables in a founder-authorized 0213 using the 0212 pattern. This PR is its application-first prerequisite: every consumer is now bound. |
| Canonical service-key subject is the literal `fgk` for every tenant API key | `api/identity_providers/api_key.py` (`subject=key_prefix`; `key_prefix="fgk"` in `api/auth_scopes/resolution.py`) | Medium (service actions are not uniquely attributable; humans are) | No | **FG-ACTOR-ATTRIBUTION-001**: carry `credential_id` in the canonical subject. Changing it alters the authorization model, so it was not done here. |
| `control_registry` and `governance_reporting` `_actor` still read `request.state.key_prefix` (`"unknown"`) | those files, `_actor` | Medium | No | Fold into FG-ACTOR-ATTRIBUTION-001 |
| `POST /controls/{id}/risk-links` has a scope but no `require_permission` | `api/control_registry.py` | Low | No | Review in the control-registry authorization pass |
| Concurrent identical transitions can both succeed (no row lock) | §10 | Low (state stays canonical; each success is audited) | No | Contract decision: row lock or idempotency key |
| `GovernanceEngine` swallows notify exceptions inside the transaction | `services/risk_governance/engine.py` `except Exception: pass` after `notify` | Low (a failed flush would make the commit fail with 500, not a silent loss) | No | Use a savepoint or move notify after commit |
| Invariant lane labels: `tests/tools/test_core_rls.py` and `test_sql_bind_params.py` are labelled `fg-fast` but carry no fg-fast marker | `tools/testing/policy/invariants.yaml` | Low | No | Mark them, or relabel to `fg-full` |
| Duplicate `set_config` in the first transaction of `tenant_session` | §16 | Informational | No | Micro-optimisation |
| The PostgreSQL proof guard does not evaluate arbitrary `if` expressions, pytest `-k`/`-m` selection or conftest collection hooks | §21 | Low (the CI JUnit counts remain the runtime proof) | No | Compare per-major JUnit counts against the registered modules in a later CI-assurance item |

O2 (verification foreign-evidence ownership): the risk-acceptance lifecycle consumes no evidence references, so it was not inspected. O3 (scan supersession), O4 (SECURITY DEFINER) and O5 (billing RLS) are preserved as separate items and were not touched.

## 19. Production verification requirements

None of the following has been performed:
- confirm the deployed application revision includes this change;
- run `POST /risk-acceptances` against a synthetic tenant in staging and production under the production runtime role;
- confirm `risk_acceptance_audits.actor` is no longer `unknown`;
- confirm migrations 0210–0212 are applied (still outstanding from #948/#949).

## 20. Acceptance matrix

The full AC01–AC56 matrix, with an evidence reference for each criterion, is in the PR description.

| Group | Result |
|---|---|
| Authority (AC01–AC10) | PASS: REPAIR authorized; #949 ancestry; audit file hash unchanged; validation worktrees clean; defect reproduced; route, session and consumer census (§3–§6) |
| Transaction security (AC11–AC20) | PASS (§9, §15) |
| Business lifecycle (AC21–AC30) | PASS. Renewal and supersession are NOT APPLICABLE: no such operation exists (§10) |
| Audit and evidence (AC31–AC40) | PASS (§11, §12); offline evidence regenerated canonically after the final source |
| Regression and operations (AC41–AC56) | PASS locally. CI on the final head is pending until it runs. Production is **not verified** (§19) |

## 21. PR #950 corrective pass

**Advisory:** [GHSA-ghv9-86vm-4v8m](https://github.com/advisories/GHSA-ghv9-86vm-4v8m) / CVE-2026-137199, critical. `cross-spawn` allows command injection on Windows when spawning batch files.
- **Affected:** `>= 7.0.0 < 7.1.0` and `< 6.0.7`.
- **Published:** 2026-12-01T02:58Z, after the last green `main` frontend run at 02:06Z.
- **`origin/main` (`1869a530a`):** has the same lockfiles and is equally affected.

| | Console | Portal |
|---|---|---|
| Path | root dev dependency `eslint@^8.57.0` → `eslint@8.57.1` → `cross-spawn@^7.0.2` | same |
| Before | `cross-spawn@7.0.6` (dev), full tree 1 critical, production 0 | same |
| After | `cross-spawn@7.1.2` (dev), full tree 0, production 0 | same |
| Lockfile diff | 3 lines (version, resolved, integrity) | 3 lines |

**Not affected:** `apps/web` and the root project contain no `cross-spawn`, and nothing consumes the 6.x line.

**Mechanism:** `npm update cross-spawn` (normal transitive resolution). No override, manifest, policy, exception or threshold changed.

**Why 7.1.2, not 7.1.0:** it is what resolution selects inside `^7.0.2`.
- It has the same API, `node >= 8` and dependencies.
- It adds the upstream follow-up Windows hardening fixes (quoting, running batch files by resolved path).
- 8.0.0 is ESM-only, requires Node ≥ 22.13 and is outside ESLint's range.

**Proof (local, Node 22.22.2 / npm 10.9.7; the lockfile format is unchanged for CI's Node 20):**
- `npm ci` is clean in both apps.
- `npm ls --all` gives the same problem set as an isolated export of the unchanged head (pre-existing linked-package peer dependencies).
- `npm audit signatures` verified every package.
- `npm audit` is 0/0.
- The canonical `frontend_dependency_audit.py` audit and SBOM pass.
- `make ci-console` passed 2,577 of 2,579 tests (0 failures, 2 skipped).
- `make ci-portal` passed 85/85.
- The console typecheck and both production builds pass.

**Windows:** ESLint uses `cross-spawn.sync` only for `--init` and `--env-info`, with a fixed program and a separate argument list. This was assessed from source; native Windows execution was **not** tested.

**Guard reproducer:** run on the unchanged checker against mutated copies of the real `ci.yml`. Each of these passed:
- the whole PG18 step removed;
- `if: false` or `${{ false }}`;
- `continue-on-error: true`;
- a job-level `if: false`;
- the module only in a shell comment, `--ignore=` or `--deselect`, or an `echo`.

Removing both steps already failed. A YAML comment can never count, because the parser strips it.

**Guard fix:**
- `REQUIRED_PG_MAJORS = ("16", "18")`.
- Disabled steps and jobs are not counted.
- Membership is a positional `pytest` argument parsed with `shlex`.

**Guard tests:** `test_postgres_proof_step_cannot_be_removed_disabled_or_faked` (9 cases, all 9 failing on the old checker) and `test_postgres_proof_step_positive_controls` (the real `if: ${{ !cancelled() }}` shape).

**Remaining limitation:** see the §18 row.
