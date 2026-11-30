# FG-AUDIT-COVERAGE-REPAIR-001 — accountable mutations and audit-exception governance

Status: implementation PR, not merged and not deployed. Customer-data acceptance stays **BLOCKED**.

## 1. What failed

The audit-coverage gate (`tools/ci/check_audit_coverage.py`, `make audit-coverage-check`) is a mandatory part of fg-security. Seven of its registry exceptions had an expiration date of 2026-11-29. On 2026-11-30 (UTC) the gate reported:

```
79 mutation routes | audited=69 excepted=3 expired=7 violations=0 | coverage=91.1%
```

Four tests failed on unchanged `main` `ff1f785a4`:

- `tests/security/test_audit_coverage_gate.py`: `test_gate_passes_on_current_codebase` and `test_coverage_is_100_percent`.
- `tests/tools/test_audit_coverage.py`: `test_t9_full_gate_returns_zero` and `test_t9_coverage_is_100_percent`.

The cause was a real governance deadline. The test was not flaky: none of the seven routes had received the audit work the exceptions deferred.

## 2. Registry reconciliation (all 17 entries)

| Entry | Route | Finding | Disposition |
|---|---|---|---|
| EXC-FA-001…007 (expired 2026-09-01, never reported) | `initiate_*_scan` (7) | Each launcher writes `scan.initiated` through `_c6_write_audit_event` before its `db.commit()`. The gate counted them as audited, so the stale exceptions were never consulted. | Retired as **stale**. The gate now fails on stale entries. |
| EXC-FA-008 | `promote_connector_run_assets` | Genuine gap: candidate→asset promotion had no engagement event (`create_asset` audits only new assets, in the asset registry). | **Audited** in the route |
| EXC-FA-009 | `create_connector_schedule` | Genuine gap, plus the PostgreSQL defect in §4. | **Audited** in the route; defect repaired |
| EXC-FA-010 | `promote_engagement_route` | Genuine gap: the admin retry ran promotion without an event. It also had the same post-commit defect. | **Audited** in the route; defect repaired |
| EXC-FA-011 | `verify_engagement_report_route` | **Not a mutation.** It recomputes the report hash and signature and writes nothing. The exception's claim that it "marks a report as QA-verified" was wrong. | **Classified non-mutating** (NM-FA-011) |
| EXC-FA-012 | `patch_questionnaire_response` | Genuine gap, plus the same post-commit defect. | **Audited** in the route; defect repaired |
| EXC-PORTAL-001 | `portal_authenticate` | Already audited inside `PortalGrantService.authenticate`, in the route's transaction: `grant.used` on success and `grant.denied` on every rejection. The AST gate could not see it. | **Verified delegated authority** |
| EXC-PORTAL-002 | `portal_revoke_session` | Genuine gap: revocation wrote no event. A repeat revoke also re-stamped `revoked_at`. | **Audited** in `PortalGrantService.revoke_session`; idempotent |
| EXC-FA-013 (2027-01-01) | `create_risk_acceptance_route` | Delegation confirmed: `record_decision_with_risk_acceptance` → `record_decision` → `emit_engagement_audit_event` runs unconditionally before the caller commits. On PostgreSQL the route returned 500 after the decision and its event had committed (post-commit reload). | **Verified delegated authority**; reload repaired |
| EXC-FA-014 (2027-01-01) | `create_governance_exception_route` | The same as EXC-FA-013. | **Verified delegated authority**; reload repaired |
| EXC-PORTAL-003 (2026-12-01) | `portal_identity_login` | **Not a mutation.** It validates the JWT and runs one SELECT on `tenant_users`. | **Classified non-mutating** (NM-PORTAL-003) |

No expiration date was extended; the test `test_no_expiration_was_extended` guards this. The registry now holds **zero exceptions**.

## 3. New audit events

All events are written with `audit_atomicity_svc.emit` (schema 2.0) or the portal grant sink, flushed into the route's own transaction, and committed together with the mutation or not at all.

| Route | Event | Emitted when | Payload (identifiers and hashes only) |
|---|---|---|---|
| promote-assets | `connector_run.assets_promoted` | at least one candidate changed state | run, counts, up to 200 sorted asset/candidate ids + count + SHA-256 of the full list |
| connector-schedules | `connector_schedule.created` / `.updated` | the governed fields differ (source, cron, trigger, active, created_by) | before/after state, before/after hash |
| promote | `engagement.governance_promotion_attempted` | the route ran (no record) or re-ran (failed record) a promotion | promotion id, outcome (`completed`/`failed`), prior status, counts, `error_recorded` flag (never the exception text) |
| questionnaire PATCH | `questionnaire.response_updated` | status, confidence, evidence text or linked document changed (pending link changes are flushed first; runtime sessions do not autoflush) | before/after status, confidence, **SHA-256 and length** of the evidence text (never the text), linked document id |
| DELETE portal session | `session.revoked` (portal_grant_audit_events) | an active session is revoked | grant id, client id, calling key prefix, IP, user agent. Never the session id, which is a bearer credential. |

Every event carries the authoritative tenant (from the auth context, never the request body), the authenticated actor (`ActorContext.subject`; for portal, the API key prefix), the entity id, the request correlation id and the server timestamp.

**Retries and no-ops.** An identical re-save (schedule or answer), a second promote-assets call (nothing left in `detected`), a status call on a completed promotion and a repeat revoke all emit nothing.

**Failures.** A rolled-back request leaves no event:
- If the audit write fails, the request returns 500 and the schedule is not committed.
- If the business step fails after the event is flushed, neither is committed.

A failed promotion is recorded with outcome `failed`, never as a success.

**Related attribution fix.** `create_portal_grant` and `revoke_portal_grant` read `request.state.auth.key_name`, which `AuthResult` does not define. As a result, every `portal_grant.created` and `portal_grant.revoked` event was attributed to `"console"`. They now record the key prefix, which is the subject `api.identity_providers.api_key` uses.

## 4. The post-commit reload defect (PostgreSQL)

`auth_ctx_db_session` binds the tenant with `set_tenant_context`, which is transaction-local. After `db.commit()`, the next attribute access on an expired row reloads it in a new transaction, with an empty `app.tenant_id`. The fail-closed policies (0210/0211) return no row, and SQLAlchemy raises `ObjectDeletedError`.

The routes below committed their write and then answered 500, reproduced on unchanged `main` on PG16 under a NOSUPERUSER/NOBYPASSRLS non-owner role:

| Route | main | This branch |
|---|---|---|
| POST connector-schedules | 500, row committed | 201 |
| PATCH questionnaire response | 500, answer committed | 200 |
| POST promote | 500, promotion `completed` | 200 |
| POST risk-acceptances / exceptions | 500, decision and event committed | 201 |

The repair is bounded: each of these routes builds its response before `db.commit()`, so nothing reads the row after the commit. `auth_ctx_db_session` itself is unchanged. Moving it to `bind_tenant_session` would touch every route on that dependency and remains the #938 carried item.

## 5. Gate changes (`tools/ci/check_audit_coverage.py`)

- **Reachability.** An audit call counts only in the route's own scope, where it can run. These do not count:
  - calls in nested functions or lambdas;
  - calls after an unconditional `return`, `raise`, `continue` or `break` in the same block;
  - calls under a constant-false `if`/`while`, or in the `else` of a constant-true `if`.

  `audit_atomicity_svc` counts only through `.emit`. All 69 previously recognised routes remain recognised.
- **Delegated audit authorities** (`DELEGATED_AUDIT_AUTHORITIES`, 4 entries). A route calling `<receiver>.<method>()` counts only when all of these hold:
  - the route imports the receiver from the declared module;
  - that module binds `receiver = Class()`;
  - every declared hop of the audit path is a reachable call (for example `authenticate → self._create_session → self._audit → PortalGrantAuditEvent`).

  A broken path is a configuration error (exit 2). There is no name allowlist and no comment-based suppression.
- **Non-mutating classification** (`non_mutating_routes` in the registry). Each entry requires:
  - a rationale and an owner;
  - a `verified_by` test that must exist (resolved by AST);
  - no write call (`commit`/`flush`/`add`/`delete`/`merge`/`begin_nested`/`bulk_*`, or `insert()`/`update()`/`delete()`) in the route body.

  The runtime proofs wrap the route's own session and record every flush and write statement. A positive control shows that the recorder catches a writing route. Classified routes leave the coverage denominator, so `coverage_pct` and `actual_audit_pct` both report 77/77.
- **Stale entries.** A registry entry whose route is gone or now audited fails the gate (exit 1). Duplicate entries are configuration errors.
- **Expiry.** The boundary is unchanged: an exception is valid through its expiration date (UTC) and expired from the next day. The exception report adds:
  - `expiring_within_{30,14,7}_days`;
  - `expired_ids`;
  - `remediation_reference` and `reason` per entry;
  - `missing_remediation_reference`.

  The gate prints a ⏳ warning at each horizon. A warning never makes an expired exception pass (tested at −1, 0, 1, 7, 8, 14, 15, 30 and 31 days).

## 6. Evidence

| Check | Result |
|---|---|
| Gate on branch | 77 routes, audited 77, excepted 0, expired 0, stale 0, non-mutating 2, coverage 100.0%, actual 100.0% |
| `tests/security/test_audit_coverage_repair.py` (SQLite, HTTP + gate semantics) | 59 passed |
| `tests/test_audit_coverage_repair_postgres.py` | 19 passed on PG 16 and 19 passed on PG 18, restricted role |
| Mutations | 18/18 detected (incl. M14: evidence-link flush removed) (one run per mutation, files restored, hashes verified). M13 (post-commit reload restored) is PostgreSQL-only and is detected by 6 PostgreSQL tests. |
| Suites exercising these routes (26 files, SQLite) | 1,144 passed, 0 failed |
| PostgreSQL CI sets | PG16 951 passed, PG18 903 passed, 0 skipped (baseline 933 / 885 + 18), measured before the review fix that added one scenario (now 952 / 904 expected) |
| fg-fast / fg-security | 884 passed, 2 skipped / 1,733 passed, 1 skipped (baseline 1,675 + 58) |
| Core invariants / agent / assessment-security | 56 + 2 skipped / 688 + 1 skipped / 399 |

The PostgreSQL module is added to the PG16 and PG18 Migrations Replay steps (`.github/workflows/ci.yml`, test lists only). INV-AUDIT-001 is added to `tools/testing/policy/invariants.yaml`.

## 7. Found and not repaired here

- **FG-IDENTITY-RESOLVER-PG-BIND-001.** `IdentityResolver._RESOLVE_SQL` uses `(:tenant_id IS NULL OR tenant_id = :tenant_id)`, which psycopg cannot type (`AmbiguousParameter`), so `/portal/identity/login` returns 500 on PostgreSQL on `main`. `auth_dispatch._bind_membership` calls the same resolver for every Auth0 JWT actor, so the impact may reach all Auth0 human sessions on PostgreSQL. Production impact is **unverified**. The proposed fix is `CAST(:tenant_id AS TEXT) IS NULL` plus a PostgreSQL HTTP test. It changes authentication behaviour, so it needs separate authorization. `test_identity_login_writes_nothing_and_pins_the_resolver_bind_defect` pins the current behaviour.
- **Verify-route audit policy (founder decision).** A failed report verification can indicate tampering. Recording verification attempts would turn a read-scope route into a writer, so it was not added.
- **`promote_connector_run_assets` partial failure.** A candidate that fails to promote is logged and skipped inside the same transaction (pre-existing). On PostgreSQL, a failed flush aborts the transaction, so the commit fails and nothing is recorded (fail closed).
- **`auth_ctx_db_session` post-commit binding** for the remaining routes on that dependency (#938 carried item).

## 8. Deployment coupling

Merging to `main` is expected to deploy automatically: Railway watches `main` with `checkSuites: false`, as established in FG-FA-RLS-DRIFT-001.

- There is no migration and no schema change.
- New event types appear in `fa_engagement_audit_events` and `portal_grant_audit_events`.
- Old and new images are compatible during an overlap.

Merge and deploy are founder decisions.
