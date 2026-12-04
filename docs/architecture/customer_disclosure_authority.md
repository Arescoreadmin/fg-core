# Customer Disclosure Authority — FG-C1-PORTAL-RELEASE-BOUNDARY-001

**This subsystem is NOT standalone. It is a tenant-scoped component of the Field Assessment Engagement Substrate.**

| | |
|---|---|
| Program / item | FG-CUSTOMER-ONE-001 · I-1 · milestone C1-05 |
| Gap | C1-GAP-0002 (P0, security blocker) |
| Status | Implemented in a draft PR. Independent acceptance is PENDING. Production acceptance is not established. The gap is **not closed**. |
| Authority | `services/field_assessment/customer_disclosure.py` |

This document is the architecture record, threat model, route disclosure
matrix, behaviour-state reference, independent validation guide and handoff
for the client-portal disclosure boundary.

---

## 1. Decision

Core decides what a client-portal (customer) request may see, in one place,
and fails closed.

1. **Route gate.** `PortalClientScopeMiddleware` classifies every
   portal-origin request under `/field-assessment/engagements` before any
   session work, using `classify_portal_route`. A route/method pair is
   allowed only if it is in `CUSTOMER_ROUTE_REGISTRY`. Anything else is
   denied with `403 PORTAL_DISCLOSURE_DENIED`. This includes routes added in
   the future.
2. **Release-controlled read model.** Substantive content (findings,
   severity aggregates, remediation grouping) is never read from live
   operator tables for a portal request. It is projected from the stored
   `report_json` snapshot of exactly one report version, chosen by
   `choose_disclosure_snapshot`:
   - the newest version whose canonical state is **FINAL** (independent
     human QA, QUALIFIED decision, clean signed proof, unchanged evidence,
     clean provenance — `_authoritative_report_state`);
   - otherwise the newest version the canonical `draft_access_decision`
     allows. This happens only when the engagement enables
     `report_access_policy.customer_draft_review`, and never for a REJECTED
     version. That version is labelled `DRAFT_REVIEW`;
   - otherwise nothing (`NOT_RELEASED`).
3. **Customer-safe DTOs.** Customer responses are built from explicit field
   allowlists (`_ENGAGEMENT_FIELDS`, `_FINDING_FIELDS`,
   `_ENGAGEMENT_METADATA_KEYS`). Unknown fields are dropped. There is no
   fallback to operator serialisation.
4. **BFF allowlist parity.** The portal BFF forwards engagement routes only by
   exact template (`apps/portal/lib/coreDisclosureAllowlist.ts`). That list
   must equal the core registry; `tests/security/test_portal_disclosure_parity.py`
   fails on drift. Core remains the enforcement point.
5. **No caching.** Every portal-origin response carries
   `Cache-Control: no-store`, which the middleware forces. Snapshot routes
   also carry `X-FG-Disclosure-State`.

Guiding rules, as stated in the directive:

- Tenant membership does not imply engagement membership.
- Engagement membership does not imply information disclosure authority.
- Report existence does not imply customer visibility.
- Report generation does not imply QA approval.
- QA approval does not automatically imply customer release.
- Authentication does not imply authorisation.
- A successful HTTP response does not establish disclosure correctness.

## 2. Request flow

```
browser ─► portal BFF (/api/core/[...path])
             │ exact (method, template) allowlist; else 403 (BFF)
             ▼
core: AuthGate ─► PortalClientScopeMiddleware
             │ 1. classify_portal_route  → 403 PORTAL_DISCLOSURE_DENIED (+ telemetry)
             │ 2. session / engagement binding (pnu1 named user, grant session,
             │    or BFF-asserted membership) → 403 on mismatch
             │ 3. forces Cache-Control: no-store on the response
             ▼
handler (portal origin)
   CUSTOMER_SAFE_PRE_RELEASE    → project_engagement / report-version metadata
   RELEASED_SNAPSHOT_ONLY       → _customer_disclosure_snapshot → project_* → audit
   AUTHORIZED_DRAFT_REVIEW_ONLY → _authoritative_report_state + _enforce_report_content_access
```

Operator callers do not send `X-Portal-Source: client-portal`, and their
behaviour is unchanged. A request carrying the portal marker is customer
access regardless of the transport key's own permissions. Forging the marker
therefore only narrows access, and a marker without a valid session is
denied. Customers never hold API keys; only the BFF service account does.

## 3. Route disclosure matrix

A machine-readable inventory of every route/method under
`/field-assessment/engagements` is generated from the running application by
`services.field_assessment.customer_disclosure.route_inventory`. It is
stored with the directive evidence as `03_route_disclosure_inventory/`.
At authoring time it classified 169 route/method pairs: 3
CUSTOMER_SAFE_PRE_RELEASE, 4 RELEASED_SNAPSHOT_ONLY, 3
AUTHORIZED_DRAFT_REVIEW_ONLY, 1 DENIED and 158 OPERATOR_ONLY.
Every pair not listed below is **OPERATOR_ONLY** for portal origin.

| Method | Template (relative to `/field-assessment/engagements`) | Class | Customer form |
|---|---|---|---|
| GET/HEAD | `` (list) | CUSTOMER_SAFE_PRE_RELEASE | Bound engagement only; customer engagement DTO |
| GET/HEAD | `/{engagement_id}` | CUSTOMER_SAFE_PRE_RELEASE | Customer engagement DTO. No `assessor_id`; metadata limited to `portal_ai_enabled` |
| GET/HEAD | `/{engagement_id}/reports` | CUSTOMER_SAFE_PRE_RELEASE | Version metadata (state, marking, release blockers, manifest hash); operator identities null |
| GET/HEAD | `/{engagement_id}/summary` | RELEASED_SNAPSHOT_ONLY | Counts from the disclosed snapshot; collection counts always null |
| GET/HEAD | `/{engagement_id}/findings` | RELEASED_SNAPSHOT_ONLY | Snapshot findings, customer finding DTO |
| GET/HEAD | `/{engagement_id}/findings/{finding_id}` | RELEASED_SNAPSHOT_ONLY | A finding present in the snapshot; otherwise a 404 identical to "not found" |
| GET/HEAD | `/{engagement_id}/remediation-roadmap` | RELEASED_SNAPSHOT_ONLY | Grouping of the snapshot's open findings; coverage null |
| GET/HEAD | `/{engagement_id}/reports/{version}` | AUTHORIZED_DRAFT_REVIEW_ONLY | Existing canonical draft-access policy |
| GET/HEAD | `/{engagement_id}/reports/{version}/export` | AUTHORIZED_DRAFT_REVIEW_ONLY | Existing canonical draft-access policy |
| POST | `/{engagement_id}/reports/{version}/verify` | AUTHORIZED_DRAFT_REVIEW_ONLY | Signature verification of an accessible version only (now enforced) |
| PATCH | `/{engagement_id}/findings/{finding_id}` | DENIED | Customers cannot edit assessor findings |

Explicitly withheld (a sample of what was readable before this change):
`audit-events`, `scan-jobs`, `scan-results`, `observations`,
`document-analyses`, `evidence-links`, `questionnaires`,
`governance-decisions`, `exceptions`, `risk-acceptances`, `portal-grants`,
`verification-bundle*`, `ai-vendor-governance*`, `tim/*`, `etcc/*`,
`certifications*`, `drift*`, `next-actions`, `execution-state`, `artifacts`,
connector and scan-authorisation routes, report versions/qualification, and
every write.

Observations, scan results and evidence are withheld rather than projected.
The released snapshot does not yet carry a reviewed customer form of them.
A customer projection for them is future work behind this registry (§8).

Other portal surfaces (`/governance/assets*`, `/portal/*`, `/ui/ai/chat`)
are outside this registry and keep their existing authorities.

## 4. Behaviour states

| State (`disclosure.state`) | When | Findings / summary / roadmap | UI |
|---|---|---|---|
| `NOT_RELEASED` | No FINAL version, and draft review not permitted (or only REJECTED drafts) | Empty list; counts `null`; no phases | "Your assessment report has not been released yet" |
| `DRAFT_REVIEW` | No FINAL; engagement enables customer draft review; newest non-rejected draft | Projected from that draft snapshot, `is_draft: true` | Amber "Draft for your review — not a released report" |
| `RELEASED` | Newest FINAL version exists | Projected from that FINAL snapshot | "From released report version N" |

Transitions and invariants (each has a test):

- QA approval without a QUALIFIED decision → still `NOT_RELEASED`.
- A newer draft never replaces a FINAL release.
- Evidence changed after release → the version is no longer FINAL →
  disclosure stops (fail closed).
- QA rejection after approval is refused by the existing QA route (409).
  **There is no canonical withdrawal workflow** (§9).
- Revoking the portal grant or session → 403 on the next request.
- Live finding inserts or edits after a snapshot never reach the customer.
- A failure in canonical state evaluation → 5xx; nothing is served and
  there is no fallback.

Withheld panels (activity timeline, verification bundle, AI governance,
notifications) show a neutral "not shared in the client portal" state
instead of an error.

## 5. Threat model

| # | Threat | Mitigation | Evidence (tests) |
|---|---|---|---|
| T1 | Customer reads unreleased findings via the findings API | Snapshot-only read model | `test_unreleased_findings_are_not_disclosed` |
| T2 | Aggregates leak unreleased severity counts | Summary from snapshot; nulls otherwise | `test_unreleased_aggregates_are_not_disclosed` |
| T3 | Operator records (audit, scan jobs, grants…) read by customer | Default-deny route gate | `test_every_non_customer_route_is_denied_for_portal_origin`, `test_baseline_leak_routes_are_closed` |
| T4 | New route added without review | Unregistered ⇒ denied | `test_future_routes_fail_closed` |
| T5 | Method smuggling on an allowed path | Method-exact registry | `test_write_methods_on_customer_read_routes_are_denied` |
| T6 | Path traversal / double slash / encoded segments | Decoded-path classification equals routing; BFF rejects `.`/`..`/empty segments | `test_path_manipulation_cannot_reach_operator_routes` |
| T7 | Query or header injection (`include_drafts`, forged `X-Report-State`) | No request input reaches the decision | `test_query_and_header_injection_cannot_change_disclosure` |
| T8 | Operator key + forged portal marker | Marker ⇒ customer semantics; session required | `test_operator_key_with_portal_marker_but_no_session_is_denied` |
| T9 | Cross-engagement / cross-tenant read | Existing binding preserved; PG RLS | `test_cross_engagement_access_is_denied`, `test_cross_tenant_isolation_under_rls` |
| T10 | QA approval treated as release | FINAL requires QUALIFIED + proof + provenance | `test_qa_approval_alone_is_not_release` |
| T11 | Later draft silently replaces released content | FINAL preferred | `test_later_draft_never_replaces_final` |
| T12 | Live mutation after release changes customer view | Snapshot binding | `test_released_view_is_isolated_from_live_mutation` |
| T13 | Operator fields in customer DTO | Field allowlists | `test_engagement_dto_excludes_operator_fields`, `test_projection_drops_unknown_snapshot_fields` |
| T14 | Existence oracle via finding detail | Unreleased = not found | `test_unreleased_finding_detail_is_indistinguishable_from_missing` |
| T15 | Browser/proxy caching of customer data | Forced `no-store` | `test_every_customer_visible_response_is_no_store` |
| T16 | BFF forwards more than core allows | Exact allowlist + parity test | `test_bff_allowlist_equals_core_customer_registry` |
| T17 | Verify used as an unreleased-version oracle | Draft-access enforced on verify | `test_unreleased_report_cannot_be_verified_by_customer` |
| T18 | Evaluation fault falls back to live data | No fallback path | `test_snapshot_evaluation_failure_discloses_nothing` |
| T19 | Disclosure not auditable | `portal.disclosure_decided` ledger event; route denials as telemetry | `test_disclosure_decisions_are_audited_without_content`, `test_route_denials_emit_telemetry` |
| T20 | Behaviour differs under forced RLS | Restricted runtime role on PG16/PG18 | `tests/test_customer_disclosure_runtime_postgres.py` |

Route denials are recorded as structured telemetry
(`frostgate.portal_disclosure`, `portal.disclosure_denied`) and not as
ledger rows. They happen before the session is bound, so writing a ledger
row would let an unbound caller write into any engagement's audit trail.
Ledger events carry route, state, report id/version, evaluated versions,
reason code and correlation id. They never carry content.

## 6. Audit and telemetry

| Signal | Where | Fields |
|---|---|---|
| `portal.disclosure_decided` | `fa_engagement_audit_events` (RLS) | `reason_code` ∈ {DISCLOSURE_RELEASED_SNAPSHOT, DISCLOSURE_AUTHORIZED_DRAFT_REVIEW, DISCLOSURE_NOT_RELEASED}; payload: route, disclosure_state, report_id, report_version, report_state, evaluated_versions, correlation_id |
| `report.content_accessed` / `report.access_denied` | existing; now also `channel=verify` | existing |
| `portal.disclosure_denied` | log `frostgate.portal_disclosure` (WARNING) | reason_code, classification, method, route_template, request_id |

## 7. Performance

The evidence `13_performance/` holds the measured costs. Snapshot selection
evaluates at most `_DISCLOSURE_SNAPSHOT_SCAN_LIMIT` (25) versions. Only
QA-approved versions are evaluated for FINAL, because FINAL requires QA
approval (`evaluate_report_state`). Per-request cost is one canonical state
evaluation per evaluated version, plus one audit write.

Measured locally with SQLite through the in-process test client (514 findings in
the released snapshot, 7 report versions, 30 samples each). These figures show
relative cost only and are not a production SLO:

| Route | p50 | p95 |
| --- | --- | --- |
| operator `GET /findings?limit=100` | 35.4 ms | 36.3 ms |
| portal `GET /findings?limit=100` | 56.2 ms | 59.7 ms |
| operator `GET /summary` | 34.2 ms | 35.1 ms |
| portal `GET /summary` | 54.7 ms | 58.0 ms |
| portal `GET /remediation-roadmap` | 58.0 ms | 63.4 ms |
| portal denied route (mean of 100) | 29.9 ms | — |
| `classify_portal_route` (pure) | 1.34 µs | — |

The first portal call in each series took about 440 ms because the cache was
cold. Portal reads cost about 20 ms more than operator reads, which comes from
snapshot selection and the audit write.

## 8. Extending the customer surface

To make a new engagement sub-resource customer-visible:

1. Add a `_route(...)` entry to `CUSTOMER_ROUTE_REGISTRY` with the narrowest
   class and a rationale.
2. In the handler, branch on `_is_portal_origin(request)`. For snapshot
   content, call `_customer_disclosure_snapshot`, project from
   `decision.record.report_json` with a field allowlist, and return through
   `_customer_disclosure_response`. Never return the operator model.
3. Add the identical `{ method, template }` line to
   `apps/portal/lib/coreDisclosureAllowlist.ts`.
4. Add adversarial and positive tests (pre-release, draft review, release,
   live-mutation isolation, DTO allowlist) and extend the PG runtime test if
   the handler touches new tables.

Skipping step 1 leaves the route denied. Skipping step 3 fails the parity test.

## 9. Known limitations and pre-existing findings (not fixed here)

- **No canonical withdrawal.** QA rejection of an approved report returns
  409. Disclosure of a released version stops only when the canonical state
  stops being FINAL, for example after an evidence change.
- **Qualification is injected in tests.** FINAL-path tests run QA
  approval through the real independent-QA routes. The QUALIFIED decision
  uses the existing `tests.test_governed_delivery._inject_qualification`
  helper, because production qualification needs production gates
  (C1-GAP-0012).
- **PostgreSQL (pre-existing, outside this change):**
  1. `governance_reports.report_json` is created as `json` by ORM
     `create_all`, while migration 0055 declares `JSONB`. The 0083
     immutability trigger then raises `operator does not exist: json = json`
     on every UPDATE of a finalised report, so QA approval returns 500.
     The production column type is NOT_VERIFIED.
  2. `PATCH /field-assessment/engagements/{id}` returns 500 under forced
     RLS (post-commit refresh).
  3. Report version creation returns 500 on the restricted role.
  4. Legacy grant sessions never validate on PostgreSQL: the middleware
     reads FORCE-RLS `portal_grant_sessions` without a tenant binding.
     Production uses pnu1 named-user sessions, which work.

  The PG runtime test documents each workaround.
- Observations, scan results, evidence links and documents are withheld,
  not projected (§3).

## 10. Independent validation guide

From a clean checkout of the PR head:

```bash
make venv
.venv/bin/python -m pytest -q tests/test_assessment_assurance/test_customer_disclosure_boundary.py
.venv/bin/python -m pytest -q tests/security/test_portal_disclosure_parity.py
.venv/bin/python -m pytest -q tests/test_assessment_assurance tests/test_customer_zero_e2e
(cd apps/portal && node --test tests/*.test.js)
# PostgreSQL 16 and 18 (disposable local database, superuser DSN):
FG_ENV=test FG_DB_BACKEND=postgres FG_EXPECT_PG_MAJOR=16 FG_DB_URL=postgresql+psycopg://... \
  .venv/bin/python -m pytest -q tests/test_customer_disclosure_runtime_postgres.py
python tools/testing/security/check_invariant_coverage.py   # INV-DISCLOSURE-001
```

Reproduce the original finding: on the PR's base commit, run the baseline
probe (stored in the evidence as `02_baseline_reproduction/probe_source.py`).
Then run it on the PR head and compare.

## 11. Handoff

- **I-3 FG-C1-PORTAL-GOVERNED-DELIVERY-001.** Deliver from the same
  disclosure decision. A governed portal delivery should require
  `choose_disclosure_snapshot(...).state == RELEASED`, and should bind the
  delivered artefact to `decision.record.id` and `manifest_hash`. Do not add
  a second release test. Register any new delivery route in
  `CUSTOMER_ROUTE_REGISTRY` and the BFF list.
- **I-4 FG-C1-CUSTOMER-REMEDIATION-LOOP-001.** Customer finding writes are
  `DENIED` today (`PATCH findings/{id}`). A remediation loop should add a
  separate customer-owned write resource that references snapshot finding
  ids, with audit events, rather than re-enabling PATCH on assessor
  findings. Verification of closure is an assessor action producing a new
  report version.
- **I-7 FG-C1-CUSTOMER-INPUT-WORKFLOWS-001.** Questionnaires, evidence upload
  and document intake are OPERATOR_ONLY for portal origin. Each input surface
  chosen under D-1 needs its own registry entry, a customer-owned DTO
  (no assessor scoring or notes), and tests proving inputs never become
  customer-visible findings before release.
