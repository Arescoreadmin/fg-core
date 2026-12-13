# Customer Disclosure Authority — FG-C1-PORTAL-RELEASE-BOUNDARY-001

**This subsystem is NOT standalone. It is a tenant-scoped component of the Field Assessment Engagement Substrate.**

| | |
|---|---|
| Program / item | FG-CUSTOMER-ONE-001 · I-1 · milestone C1-05 |
| Gap | C1-GAP-0002 (P0, security blocker) |
| Status | Implemented. Independent acceptance ACCEPTED (scoped, 2026-12-12, FDR-C1-GAP-0002-I1). Production acceptance NOT_STARTED. The gap is **not closed**. RF-001 (MEDIUM): corrected in code by FG-C1-GOVERNANCE-ASSET-CUSTOMER-PROJECTION-001 (I-14, §15.1), effective on founder-approved merge; production remediation NOT_VERIFIED. |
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
| GET/HEAD | `/{engagement_id}/deliveries` | RELEASED_SNAPSHOT_ONLY | Deliveries addressed to the caller's own named membership (§17) |
| GET/HEAD | `/{engagement_id}/deliveries/{delivery_id}/artifact` | RELEASED_SNAPSHOT_ONLY | Exact authorized artifact, only while its report is the RELEASED snapshot (§17) |
| POST | `/{engagement_id}/deliveries/{delivery_id}/receipt` | RELEASED_SNAPSHOT_ONLY | Explicit, append-only receipt (§17) |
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
is not truncated (hardening H-05). It runs two ordered id-only queries, one
over QA-approved versions and one over all versions. Both are ordered by
`version DESC, id DESC`; `version` is unique per tenant and engagement
(`uq_governance_reports_tenant_engagement_version`), which also serves the
ordering. Records are loaded lazily, and evaluation stops at the first
decisive version. Only QA-approved versions are evaluated for FINAL, because
FINAL requires QA approval (`evaluate_report_state`). Per-request cost is one
canonical state evaluation per evaluated version, plus one audit write.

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

## 9. Known limitations and pre-existing findings

- **No canonical withdrawal (C1-GAP-0031, proposed I-13).** QA rejection of
  an approved report returns 409, and version supersession does not change
  FINAL. Today's containment is revoking the customer's grant, named-user
  membership or session. That stops every customer route on the next request
  of an existing session (hardening H-03, executed). Content that was already
  downloaded or rendered cannot be withdrawn.
- **Qualification is injected in tests.** FINAL-path tests run QA approval
  and version approval through the real routes. The QUALIFIED decision uses
  the existing `tests.test_governed_delivery._inject_qualification` helper,
  because production qualification needs production gates (C1-GAP-0012).
- **PostgreSQL (hardening H-04).** Each item below was reproduced with the
  canonical `construct_schema` on baseline `ba0ee590f` and on the PR head,
  on PostgreSQL 16 and 18, on the restricted role:
  1. `governance_reports.report_json` is `json`, because ORM `create_all`
     runs before migration 0055 (JSONB). The 0083 trigger then raises
     `json = json` on every UPDATE of a finalized report, so QA approval
     returns 500. Pre-existing; proposed separately (C1-GAP-0028, I-12)
     because it needs a governed migration. The PG runtime test aligns the
     column. The production column type is NOT_VERIFIED.
  2. Post-commit refresh without tenant re-binding returns 500 under forced
     RLS. **Fixed here** for the four release-path routes: engagement PATCH,
     version create, submit-for-review and approve. Fifteen other routes are
     proposed separately (C1-GAP-0029).
  3. Legacy grant sessions never validate on PostgreSQL, and core does not
     enforce their retirement (the BFF disables grant login in production).
     This fails closed. Proposed separately (C1-GAP-0030).
- Observations, scan results, evidence links and documents are withheld,
  not projected (§3).
- **Non-engagement portal surfaces** (`portal/*` and `governance/assets/*`)
  are BFF prefix-forwarded and are outside the engagement registry. Before
  release, the hardening probe found no finding or report data in them.

## 10. Independent validation guide

From a clean checkout of the PR head:

```bash
make venv
.venv/bin/python -m pytest -q tests/test_assessment_assurance/test_customer_disclosure_boundary.py
.venv/bin/python -m pytest -q tests/security/test_portal_disclosure_parity.py
.venv/bin/python -m pytest -q tests/test_assessment_assurance/test_customer_disclosure_hardening.py  # H-01..H-06
make fg-contract   # customer schemas in contracts/core/openapi.json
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

- **I-3 FG-C1-PORTAL-GOVERNED-DELIVERY-001.** Implemented as specified
  here; see §17. Deliver from the same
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

## 12. Credential and origin model (hardening H-01)

Credential classes:

| Credential | What it is |
| --- | --- |
| Operator API keys | Tenant-bound `fgk.` credentials with governance scopes. |
| Portal BFF credential | A tenant-bound credential held only server-side by the portal BFF (`CORE_API_KEY`, never `NEXT_PUBLIC_*`). It carries the scope **`portal:bff`**. |
| Customer sessions | Grant sessions and pnu1 named-user sessions. Neither is a credential: each is valid only together with the BFF credential and the portal origin, and is validated server-side against grants or memberships. |

Rules, enforced in `PortalClientScopeMiddleware` before any handler:

1. `X-Portal-Source` must be absent or exactly one `client-portal`. Any
   other value or duplicate is ambiguous and returns 403
   `PORTAL_ORIGIN_INVALID`.
2. A `portal:bff` credential without the portal origin may reach only the
   BFF bootstrap endpoints: `POST /portal/authenticate`,
   `POST /portal/named-users/enroll`, `POST /ingest/assessment/orgs` and
   `POST /ingest/assessment/{id}/checkout`. Anything else returns 403
   `PORTAL_ORIGIN_REQUIRED`. Handlers also treat a `portal:bff` credential
   as portal origin (`_is_portal_origin`).
3. Origin metadata only ever restricts. An operator credential with the
   portal origin but no customer session is denied. Without the origin it
   keeps its operator view.

**Current production credential (as recorded in
`docs/governance/status/EXECUTION_STATE.md`):** the portal BFF key holds
`governance:read` and `governance:write`, without `portal:bff`. After this
change merges and core is deployed, that key keeps one pre-existing
behaviour: without the portal origin header it is still an operator-capable
tenant credential. Exploiting that requires the server-side BFF secret
(C1-GAP-0005). It is **not** a secure end state, and no fallback to it is
presented as secure.

Behaviour that is active as soon as core is deployed, whatever the key:

- origin validation;
- the customer route registry and the non-engagement allowlist (§15);
- listing and envelope projections;
- untruncated snapshot selection.

**Merging is not activation.** The credential boundary of rule 2 is active
only once the BFF uses a `portal:bff` credential.

**Required production scopes for the BFF credential:**

| Scope | Needed for |
| --- | --- |
| `governance:read` | proxied reads, `POST /portal/authenticate`, `POST /portal/named-users/enroll` |
| `governance:write` | `POST /governance/assets/{id}/attestations`, the only write the BFF forwards; core now bounds any portal-origin write to that route |
| `ingest:assessment` | only if self-serve purchase (`/ingest/assessment/orgs`, `.../checkout`) is used through the portal |
| `portal:bff` | the binding itself |

No other scope may be granted.

**Activation sequence (founder-authorized operation, outside I-1):**

1. Merge only after deciding on deployment containment (see below).
2. Issue a new BFF credential with exactly the scopes above, tenant-bound to
   `CORE_TENANT_ID`, through the canonical credential authority. Do not
   modify the old key.
3. Set the portal deployment's `CORE_API_KEY` to the new credential and
   redeploy the portal.
4. Verify from a staging or authorized host with synthetic data:
   - without the origin header, the new credential gets 403
     `PORTAL_ORIGIN_REQUIRED` on `GET /field-assessment/engagements` and
     `GET /governance/assets`;
   - an ambiguous origin gets 403 `PORTAL_ORIGIN_INVALID`;
   - portal login (OIDC), engagement view and attestation still work.
5. Revoke the old BFF credential.
6. Record the evidence under C1-GAP-0005.

**Rollback.** Code rollback reverts the merge commit. Credential rollback, used
only if step 4 fails, restores the old `CORE_API_KEY` while the old
credential is still unrevoked. This returns to the pre-activation behaviour
above, which is a degraded state, not a secure one. After step 5,
rolling back means issuing a new credential rather than reviving the old one.

**Deployment containment: NOT_VERIFIED (founder merge-decision
prerequisite).** In the repository, a push to `main` runs
`frostgate-release-images`, which builds and publishes images to ghcr.io
after its release gate. The portal deploys through Vercel git integration
(`apps/portal/vercel.json` ignore step). Production core deployment is driven
by the hosting provider's integration, outside the repository; earlier merges
were followed by a production deployment within seconds (ROADMAP #954, #955).
Whether merging #961 deploys core and portal together, and in which order,
cannot be established from repository evidence.

Mixed-version compatibility:

- New core with the old portal: withheld totals become `null`. The old
  portal renders them as empty, never as `0` findings.
- Old core with the new portal: the portal types accept numbers.

## 13. Report listings (hardening H-02)

`GET /field-assessment/engagements/{id}/reports` and the portal workspace
`GET /portal/engagement/reports` both serve portal-origin requests through
`_customer_report_listing`. A version is listed only if the customer may open
it: it is FINAL, or the canonical draft-access decision permits it (customer
draft review, not REJECTED). Pagination and `total` count visible versions
only, so later drafts, rejections and status changes are invisible.

Each item is built by `project_report_listing_item`:

- `report_state` is `{state, marking}`. `release_blockers` is never
  serialized.
- `compiled_by` and `qa_approved_by` are null.
- `qa_approved_at` is present only for released versions.
- `manifest_hash` is present for every listed version. It is the
  verification reference of a version the customer may open; the download
  carries the same value in `X-Manifest-Hash`, which is the #816
  draft-review contract.

The operator listing is unchanged.

## 14. Customer contract (hardening H-06)

Portal-origin bodies of the six customer routes are validated against strict
models before they are returned: `CustomerEngagement`,
`CustomerEngagementList`, `CustomerFinding`, `CustomerFindingList`,
`CustomerSummary` and `CustomerRoadmap`, in
`services/field_assessment/customer_disclosure.py`, with
`extra="forbid"`. An unreviewed field fails closed rather than being
serialized.

These models are published in `contracts/core/openapi.json` as the
alternative 200 schema of each route (`anyOf` with the operator model). They
were regenerated with `make contract-authority-refresh`, an additive change.
Withheld aggregates are `null`, never `0`. That covers `total_count`,
`total_open_findings` and the summary counts. The portal types and pages
render a withheld value as "—".

### 13.1 Report documents

`GET .../reports/{version}` and the JSON export return the signed report body
(`report`, `signature`, `manifest_hash`, `section_hashes`) unchanged. Its
integrity depends on the exact bytes, so it is not redacted. For portal origin,
the unsigned `report_state` envelope is projected by `project_report_state`:

- Kept: `state`, `marking`, `is_draft`, `access_basis`,
  `signed_manifest_hash`, `production_qualified`, `limited_coverage`,
  `qa_approved` and `qa_approved_at`.
- Never serialized: reviewer identity, internal release blockers, QA
  internals and provenance fingerprints.

The PDF rendered for portal origin names the reviewer as "an independent QA
reviewer". Release blockers of a draft are rendered as "not disclosed in the
client portal", never as "None".

**Decision for independent review:** the signed body itself carries opaque
evidence references per finding (`evidence_ref_ids`, `evidence_envelope_id`,
`source_attribution`). They are references to the customer's own engagement
evidence, not actor identities or reason codes. Removing them would need a
change to the signed deliverable contract (RX/I-10), not a response
projection.

**`asset_id` classification (FG-C1-PORTAL-RELEASE-BOUNDARY-CLOSEOUT-001,
supplement Item B, 2026-12-12):** `asset_id` in
`report_json.normalized_findings` (serialized by `_safe_finding_dict` in
`api/field_assessment.py:11956`) is an opaque UUID referencing the
customer's own AI system inventory. The key is always present; the value is
null when the finding is not linked to a governance asset. When non-null, a
portal customer can call `GET /governance/assets/{asset_id}`, which is in
`PORTAL_NON_ENGAGEMENT_RULES`. Before I-14 that response included
`created_by_email` and `owner_email` (RF-001, MEDIUM); it now returns the
customer projection of §15.1. `asset_id` itself is
not an actor identity and cannot be removed without breaking the signed
deliverable contract. The `created_by_email` / `owner_email` disclosure is
governed by the governance assets feature's own authority (§15) and is
corrected by FG-C1-GOVERNANCE-ASSET-CUSTOMER-PROJECTION-001.
`test_evidence_references_in_signed_body_retrieve_nothing` now also probes
`GET /governance/assets/{ref}`, and
`test_signed_asset_reference_reaches_no_operator_identity` follows a real
signed `asset_id` through every governance asset read (§15.1).

## 15. Non-engagement portal surface (closeout F-03)

`classify_portal_route` also governs portal-origin requests outside
`/field-assessment/engagements`. They must match
`PORTAL_NON_ENGAGEMENT_RULES`, which mirror exactly what the BFF forwards:

- `GET`/`HEAD` under `/portal` and `/governance/assets`;
- `POST /governance/assets/{id}/attestations`;
- `POST /ui/ai/chat`.

Everything else returns 403 `PORTAL_DISCLOSURE_DENIED` in core.
`tests/security/test_portal_disclosure_parity.py` fails on drift.

Before this, core accepted portal-origin operator writes reached directly
with the BFF credential: asset create, patch and decommission, owners,
relationships, policies, invitations and acknowledgements. The BFF did not
forward them, but core did not refuse them. The content of the permitted
tenant-level GET surfaces (asset governance, portal governance views,
`/portal/me`) is governed by those features' own authorities. The pre-release
probe found no engagement finding or report data in them.

**RF-001 (MEDIUM, 2026-12-12):** governance asset responses returned to
portal customers include `created_by_email` and `owner_email` from
`AssetResponse` (`api/governance_assets.py`). No portal-origin projection
exists. This is a governance surface operator-identity disclosure, not a
field-assessment boundary violation; it does not expose finding or report
content. It pre-dates I-1 and was not introduced by it. Corrective
authority: FG-C1-GOVERNANCE-ASSET-CUSTOMER-PROJECTION-001 (I-14,
authorized 2026-12-12). Required before production activation. Does not
block I-4 merge. The fix must use explicit permitted-field projection (not
introduce a second governance asset authority) and preserve tenant isolation,
canonical authorization and signed historical assessment integrity.

### 15.1 Governance asset customer projection (FG-C1-GOVERNANCE-ASSET-CUSTOMER-PROJECTION-001, I-14)

RF-001 is corrected in `api/governance_assets.py` by a response projection
only. Nothing else changes: tenant resolution, scopes, stored records, audit
chains and the signed report body (including `asset_id`) are untouched. No
migration, and no second governance asset authority.

- **Origin.** The canonical `api.field_assessment._is_portal_origin` decides
  (§12): the exact `X-Portal-Source: client-portal` header, a `portal:bff`
  credential, or a validated portal session marker. The current production
  BFF key (without `portal:bff`) is projected whenever it sends the origin
  header, which the BFF always does.
- **Projection.** Each identity-bearing operator response has a customer
  model with `extra="forbid"`. The model is the explicit permitted-field
  list: only its declared fields are copied, so an unreviewed field is never
  serialized. An import-time check refuses a customer model that declares a
  withheld field or a field its operator model lacks.
- **Withheld from portal origin:** `created_by_email`, `owner_email`,
  `assigned_by_email`, `bound_by_email`.

| Portal-reachable read | Customer model |
| --- | --- |
| `GET /governance/assets` | `CustomerAssetResponse` |
| `GET /governance/assets/{id}` | `CustomerAssetResponse` |
| `GET /governance/assets/{id}/versions` | `CustomerAssetVersionResponse` |
| `GET /governance/assets/{id}/versions/{hash}` | `CustomerAssetVersionResponse` |
| `GET /governance/assets/{id}/owners` | `CustomerOwnerResponse` |
| `GET /governance/assets/{id}/attestations` | `CustomerAttestationResponse` |
| `GET /governance/assets/{id}/relationships` | `CustomerRelationshipResponse` |
| `GET /governance/assets/{id}/policies` | `CustomerPolicyBindingResponse` |

The authorized scope names the first four reads. The other four are reached
from the same `asset_id` (the version hash is published as
`current_version_hash`) and carry the same identity class. Without them the
acceptance criterion that the signed `asset_id` reaches no operator email
would not hold, so they use the same projection. The remaining reads
(`summary`, `shadow`, `attestation-health`, `continuity-gaps`, `risk`,
`blast-radius`) carry no identity field; a test asserts this.

The customer models are published as the alternative 200 schema (`anyOf`)
in `contracts/core/openapi.json`, as for the engagement routes (§14). The
operator view is unchanged. The portal renders none of the withheld fields.
Its type for `owner_email` is already nullable, and the attestation form has
the customer enter the owner email.

Reviewed and kept:

- `metadata` and `version_payload`. System-written metadata (promotion)
  carries candidate and signal fields only, and the version payload
  (`_version_payload`) has no actor field. The version payload is the
  hash-chained snapshot; projecting it would break `version_hash`
  verification.
- Free-form operator-declared `metadata` is asset content, not attribution.
  It is served as written.
- The `POST .../attestations` response echoes the `owner_email` that the
  customer submitted. It discloses nothing that the caller did not send.

Limitations:

- `POST .../attestations` answers 400 when the submitted email is not an
  assigned owner. A customer could use that to confirm a guessed owner
  email. This is pre-existing, not changed here, and recorded for the
  governance asset authority.
- Production remediation is NOT_VERIFIED. The evidence is synthetic only.

## 16. Signed report body (closeout F-02)

The customer receives the exact signed `report` body. Its canonical SHA-256
(`_derive_manifest_hash_from_report_json`) equals `manifest_hash`, and
`/verify` returns `valid` for the same hash. The projected `report_state`
envelope is labelled `report_state_projection:
CUSTOMER_PROJECTION_NOT_COVERED_BY_SIGNATURE` in JSON and in the
`X-FG-Report-State-Projection` header (document, JSON and PDF export). The
customer PDF states that it is a rendering, and that the signed content is
identified by the printed SHA-256.

The opaque evidence references in the signed body (`evidence_ref_ids`,
`evidence_envelope_id`, the scan-result id in `source_attribution`) retrieve
nothing on any customer path. Every evidence, scan, observation and document
route by id, list or portal workspace is denied or not found, and no
response echoes a reference
(`test_evidence_references_in_signed_body_retrieve_nothing`). They refer only
to the customer's own engagement evidence.


## 17. Governed portal delivery (FG-C1-PORTAL-GOVERNED-DELIVERY-001, I-3)

This subsystem is NOT standalone. It is a tenant-scoped component of the
Field Assessment Engagement Substrate. Invariant: `INV-PORTAL-DELIVERY-001`.

### 17.1 Authority ownership (nothing new is an authority)

| Concern | Authority (reused) | I-3 addition |
|---|---|---|
| Qualification | `_require_production_qualified`, `FaQualificationDecision` (QUALIFIED, signed APPROVAL binding) | none |
| Release | `choose_disclosure_snapshot` through `_customer_disclosure_snapshot(release_only=True)`: newest FINAL wins; draft review never qualifies for delivery | none |
| Delivery authorization | `governed_delivery_route` and its ACCEPTANCE trust signature (`_verify_delivery_authorization_trust`, extracted unchanged from `/execute`) | none |
| Transport evidence | `fa_governed_delivery_attempts` (0192): append-only, one SUCCEEDED attempt per authorization | `transport_type = portal_membership` |
| Recipient | `portal_user_memberships` via the named `pnu1.` session (`PortalClientScopeMiddleware` -> `validate_session`) | re-checked in every customer handler |
| Receipt | — | `fa_governed_delivery_receipts` (0216) |

### 17.2 Transports

- `operator_direct`: unchanged (bytes served once to the operator by `/execute`).
- `portal_membership`: `/execute` runs every existing check (signed
  authorization, current qualification, version not superseded or
  QA-rejected, recipient membership active, production release gate), then
  requires channel `direct_download` and the canonical RELEASED decision for
  exactly the authorized report, and records one SUCCEEDED attempt with the
  artifact SHA-256 and length. The operator receives availability metadata
  only (`artifact_bytes_served_to_operator: false`), never the bytes.
- `portal_grant`: fail-closed (501), pending founder decision D-9 (C1-GAP-0030).
- `portal_invitation`: fail-closed (501). An invitation never grants artifact
  access; after acceptance, the operator authorizes a delivery to the
  resulting membership (a new signed authorization, never a rewrite).

A SUCCEEDED portal attempt means the artifact was durably made available to
the named membership. It does not mean it was downloaded, acknowledged or
accepted.

### 17.3 Artifact identity

The artifact is the existing governed-delivery artifact: the canonical JSON
serialization (`sort_keys`, compact separators, ASCII) of the signed
`GovernanceReportRecord.report_json`. It is deterministic, so no separate
blob store exists: every download re-renders the bytes and serves them only
when (a) the stored `manifest_hash` re-derives from the same content and (b)
the SHA-256 and length equal the SUCCEEDED attempt's `artifact_sha256` and
`artifact_bytes_length`, for the same report record and report version. The
binding chain: delivery request -> signed authorization -> SUCCEEDED attempt
(tenant, engagement, report record, report version, result fingerprint,
recipient membership, artifact SHA-256) -> receipt (adds manifest hash and
report version number). Signed report bodies are not modified.

### 17.4 Customer routes and recipient semantics

Customer access requires a portal-origin request with a named `pnu1.`
session whose membership is bound to the engagement in the path. Each handler
re-checks the membership row (active, same tenant, engagement and portal
user; user active). Operator credentials, legacy grant sessions and the
BFF-asserted `X-FG-Membership-*` headers never qualify
(`403 PORTAL_NAMED_MEMBERSHIP_REQUIRED`). Identity never comes from a
caller-supplied membership id.

- `GET deliveries` (limit 1–50, offset): the caller's own SUCCEEDED portal
  deliveries, newest first, with `availability` (`AVAILABLE` only when the
  canonical delivery eligibility decision of §17.12 holds now; otherwise
  `NOT_CURRENTLY_AVAILABLE`, shown as history with no manifest hash) and the
  caller's own receipt status. No other member's deliveries or receipts, no
  internal identifiers. Paginated in SQL (§17.12).
- `GET deliveries/{delivery_id}/artifact`: every condition re-verified
  (signed authorization, qualification, version state, production gate,
  RELEASED decision, manifest, artifact SHA-256), plus the customer export
  route's report-content trust gate (`_report_export_trust_gate`: signature,
  manifest, provenance trust policy) and canonical content-access decision
  (channel `delivery:artifact`), so delivery is never broader than export.
  Denials are one generic
  `409 DELIVERY_NOT_CURRENTLY_AVAILABLE` (the reason is logged for operators,
  not disclosed). The gate evaluation runs in a savepoint, so a failing gate
  or database error denies without poisoning the request. Response:
  `Cache-Control: no-store`, `nosniff`, a fixed
  `attachment; filename="frostgate-assessment-report-v<N>.json"`,
  `X-FG-Artifact-SHA256`, `X-Manifest-Hash`. The download is audited
  (`portal.delivery_artifact_downloaded`) and is never a receipt.
- `POST deliveries/{delivery_id}/receipt` `{"artifact_sha256": "<hex>"}`:
  requires the canonical delivery eligibility decision (§17.12, the same as
  download, including the report-content trust gate) and the exact artifact
  hash.
- Missing, foreign-tenant, other-engagement, other-member, unexecuted and
  malformed delivery ids are one indistinguishable `404 DELIVERY_NOT_FOUND`.

### 17.5 Receipt semantics

A receipt records that an authenticated portal user, through an active named
membership, explicitly acknowledged the exact delivered artifact. It is not
acceptance of findings, risk acceptance, remediation approval, certification,
legal acceptance or evidence that every page was reviewed, and it is not
cryptographically signed. One receipt per (tenant, delivery attempt,
membership): repeated or concurrent acknowledgments converge on one row
(`created: false` for all but the first). Receipts are append-only (database
triggers and ORM listeners) and bind tenant, engagement, request,
authorization, attempt, report record, version id and number, manifest hash,
artifact SHA-256, membership, portal user, server timestamp and request
correlation id. Audit: `portal.delivery_receipt_acknowledged`.

### 17.6 Revocation, supersession and history

New access fails closed when qualification is lost, the version is
superseded or QA-rejected, evidence changes so the version is no longer
FINAL, a newer FINAL replaces it as the release, the membership is revoked or
its auth version bumped, the user is suspended, or the session is revoked.
Historical attempts and receipts are never rewritten; the listing keeps them
(`NOT_CURRENTLY_AVAILABLE`). FrostGate cannot recall bytes a customer already
downloaded. Report withdrawal (C1-GAP-0031) is not implemented here; every
existing denial mechanism above is enforced.

### 17.7 Retry, idempotency and recovery

- `/execute` is idempotent per authorization: one SUCCEEDED attempt (partial
  unique index, 0192); a repeat or concurrent call returns
  `409 DELIVERY_ALREADY_EXECUTED`. Gate failures write no attempt. The
  attempt, the version's `delivered` transition and the audit event commit
  together, before the response.
- One active authorization per (version, recipient, channel) is enforced by
  `uq_fa_governed_delivery_authorizations_active` (0191).
- Receipt POST: insert, or converge on the winner after a unique violation.
- Recovery: an interrupted `/execute` either committed (repeat returns 409 and
  the listing shows the delivery) or did not (repeat succeeds). No manual
  repair state exists.

### 17.8 Migration 0216 (forward-only, additive)

Creates `fa_governed_delivery_receipts` with ENABLE + FORCE RLS, the
permissive `_tenant_isolation` and restrictive `_tenant_fail_closed` policies
(blank-context guard; the restrictive WITH CHECK requires a SUCCEEDED
`portal_membership` attempt of the same tenant, engagement, authorization,
recipient and artifact hash), a unique (tenant, attempt, membership)
constraint, a foreign key to the attempt, and append-only triggers on the
shared `append_only_guard()` (0013). Nothing existing changes.

Production preflight (read-only; not executed by this change):
1. Confirm 0215 is the latest applied version and 0216 is absent
   (`SELECT version FROM schema_migrations ORDER BY version DESC LIMIT 3`).
2. Confirm `to_regclass('public.fa_governed_delivery_receipts') IS NULL`, or
   that an existing table matches the ORM (the migration aborts on drift).
3. Confirm `append_only_guard()` exists and the runtime role is NOSUPERUSER,
   NOBYPASSRLS and owns no table (the AC58 finding must be resolved first).
Rollback assessment: the change is additive. Rolling the application back
leaves the table unused and harmless; dropping it would destroy receipt
evidence and is not part of any rollback. Forward recovery: a failed
migration applies nothing (single transaction, lock timeout 5 s); fix and
re-run.

### 17.9 Production prerequisites (not verified)

Production remains NOT_VERIFIED. Before any production use: the release
authority and restricted runtime role (#953–#955 containment, AC58), a
production trust-binding authority for signed authorizations, production
qualification under real gates (C1-GAP-0012), the portal BFF credential with
`portal:bff` scope, named-user (`pnu1.`) login in production, and
independent acceptance of this change with #961, #965, #966 and #967
reconciled. Local disposable tests are not production approval.

### 17.10 Known limitations

- The delivered artifact is the signed JSON. The customer PDF export
  (`/reports/{version}/export`) remains the existing, separately governed
  rendering; a PDF delivery channel is future work.
- No notification is sent; the customer discovers deliveries in the portal.
- The named portal-user authority exists only on PostgreSQL, so the
  end-to-end journey is proven on PostgreSQL 16/18
  (`tests/test_portal_governed_delivery_postgres.py`); the SQLite lane proves
  the release binding, route surface, identity refusals, contract and
  append-only enforcement.
- Pre-existing: a second authorization for the same version, recipient and
  channel with a different idempotency key returns 500 (unique violation in
  `governed_delivery_route`) instead of 409. The invariant holds; the error
  mapping does not. Not changed by I-3.
- Pre-existing: on PostgreSQL, re-verifying tampered evidence of owner-seeded
  synthetic envelopes cannot mark them INVALID under the restrictive RLS
  policy. The delivery path denies instead of failing; the root cause is
  outside I-3.

- AC-03 (#961) is inherited, not resolved: the delivered artifact is the
  same signed body the customer already receives from the released export,
  so it carries the same attribution fields (`asset_id`,
  `evidence_envelope_id`, `evidence_ref_ids`, `source_attribution`). I-3
  adds no field and no evidence retrieval permission; signed bytes are not
  redacted. Equivalence tests: `test_ac03_*`.

### 17.12 Delivery integrity (FG-C1-PORTAL-GOVERNED-DELIVERY-INTEGRITY-001, I-3.1)

Corrective repair of #970 (findings R01–R05 of the POST-970 verification).

**One eligibility decision.** `_delivery_eligibility` is the only delivery
eligibility decision; listing, download and receipt all call it. It composes
existing authorities only: signed authorization (`AUTHORIZED`), qualification
by fingerprint, version state, `_require_production_qualified`, the canonical
release decision and exact artifact bytes (`_released_delivery_artifact`),
the export route's report-content trust gate (`_report_export_trust_gate`:
manifest re-derivation, report signature, provenance trust policy, including
STRICT refusals) and the canonical content-access decision
(`draft_access_decision`, pure), then the attempt's artifact hash, length,
report and version. Outcomes (internal, logged as
`portal.delivery_ineligible` with a reason code; never shown to customers):
`ELIGIBLE`, `NOT_CURRENTLY_ELIGIBLE`, `INTEGRITY_FAILURE`,
`AUTHORITY_UNAVAILABLE`.

**Side-effect-free.** Evaluation runs in a savepoint that is always rolled
back: no trust-enforcement audit, evidence re-verification write, download
event or receipt survives it. Operation handlers keep their own audit:
download records the access decision (`_enforce_report_content_access`,
channel `delivery:artifact`) and `portal.delivery_artifact_downloaded`;
receipt records `portal.delivery_receipt_acknowledged`. Behaviour change
from I-3: the trust gate's own WARN-mode audit rows (`trust_validation_*`)
are no longer persisted by a delivery download; the report's trust posture
is recorded by the export route and in the download's access event
(`provenance_snapshot`). A database error
inside a gate denies (fail closed, as in I-3). Any other exception from a
trust authority is `AUTHORITY_UNAVAILABLE`: the listing shows
`NOT_CURRENTLY_AVAILABLE`, download and receipt return
`503 DELIVERY_AUTHORITY_UNAVAILABLE` (never success, never `AVAILABLE`).

**Availability.** `AVAILABLE` means every condition download and receipt
enforce held when the listing was produced. It is a point-in-time statement:
a later change (for example a STRICT trust refusal) makes the next download
or receipt fail with the same generic `409`, and the portal then re-reads the
list, so the stale state and its actions disappear. Refusal copy is generic.

**Receipt and replay.** The receipt handler locks the caller's membership row
`FOR SHARE` (a concurrent revocation serializes against the receipt), then
evaluates eligibility before reading or writing any receipt. A replay of an
existing receipt while the delivery is ineligible is refused (`409`); the
historical receipt is never altered and the listing still reports it as
acknowledged. When eligible, a replay returns the existing receipt
(`created: false`). Persistence or audit failure is never reported as
success; the transaction is rolled back and a retry creates the receipt.

**Pagination.** One scoped `count(*)`, one page query
(`ORDER BY attempted_at DESC, id DESC LIMIT/OFFSET`) served by the partial
index `ix_fa_governed_delivery_attempts_portal_member` (0217), and one batched
`IN` load each for authorizations, requests, receipts and historical report
versions. Qualification, version and report-level facts are memoized per
request only (never across requests or tenants). Measured results:
evidence archive item 12.

**Database-enforced receipt provenance (0217).** The restrictive policy's
WITH CHECK additionally requires the parent attempt's report and version, the
authorization's request, outcome and recipient, the report's version and
manifest hash, an active membership of the tenant and engagement held by the
receipt's `portal_user_id`, a `correlation_id` matching
`^[A-Za-z0-9._-]{1,128}$`, and an ISO-8601 UTC `acknowledged_at` within
[database clock − 5 min, + 1 min] and not before the attempt. 0217 validates
existing receipts first (structural rules only) and aborts with a count, no
identifiers, if any is inconsistent. Lock timeout 5 s; schema compatibility
`('0217', '0214')`. 0216 is unchanged.

**Residual (structural versus actor provenance).** The database proves a
receipt is consistent with a real, current, successful, membership-bound
delivery. It cannot prove the named person acted: a compromised runtime that
holds a tenant binding can still insert a structurally consistent, fresh
receipt for an active member of that tenant. The runtime role cannot weaken
the protection (no TRUNCATE, trigger, RLS or policy changes, no guard
replacement, no `SET ROLE` to the owner). Actor provenance would need a
signed customer action; not implemented.

**R05.** A STRICT report-link trust refusal during `POST /reports` is now
`403 TRUST_ENFORCEMENT_BLOCKED` with the transaction rolled back (no report,
link or audit row), the mapping the export route already uses; previously
an unhandled `TrustEnforcementError` (500).

### 17.11 Future extension (not implemented)

The binding chain (authorization -> attempt -> receipt, keyed by artifact
hash and membership) is transport-neutral. Future work can reuse it for
recurring governance report delivery, multi-authority packages, executive and
technical deliverables, reassessments, remediation evidence, partner-managed
(MSP) delivery and procurement verification packages, each as a new
registered artifact type and route, under the same release and recipient
authorities. Receipts are exportable records owned by the customer's tenant.

## 18. Governed customer remediation (FG-C1-CUSTOMER-REMEDIATION-LOOP-001, I-4)

This subsystem is NOT standalone. It is a tenant-scoped component of the
Field Assessment Engagement Substrate. Invariant: `INV-CUSTOMER-REMEDIATION-001`.
Gap: C1-GAP-0005.

### 18.1 Authority ownership (no second remediation authority)

| Concern | Authority (reused) | I-4 addition |
|---|---|---|
| Remediation identity and state | Remediation Authority task `fa_rem_task` (0144) and `validate_transition` | `owner_id` = `portal_membership:<id>`, `reviewer_id` = verifier, `approver_id` = closure authority |
| Transitions | `fa_rem_timeline` (append-only) | `governed: true` metadata linking the ledger event |
| Verification records | `fa_rem_verification` (IN_REVIEW, APPROVED, REJECTED) | none |
| Evidence-to-task links | `fa_rem_evidence_link` | the ledger event id |
| Finding identity | `fa_normalized_findings`; customer view from the RELEASED snapshot (`choose_disclosure_snapshot`, release only) | none |
| Audit | `emit_engagement_audit_event` | `remediation.<event_type>` events |
| Closure decision | `governance_decision_svc.record_decision` (`finding_closed`) | evidence refs and ledger head |
| Decision and evidence history | — | `fa_remediation_events` (0220) |

The generic `/remediation-authority/*` routes refuse to update, transition,
assign or verify a task owned by the loop (`RemediationImmutableState`, 409).
The operator `PATCH /findings/{id}` refuses `status = remediated` for a
finding under governed remediation (`GOVERNED_REMEDIATION_ACTIVE`).

### 18.2 Lifecycle and responsibilities

| Step | Actor (server-derived) | Task state |
|---|---|---|
| Open (first action) | customer member, `evidence_submitter` | -> OPEN |
| Assign owner | member; only the current owner may hand over | OPEN -> ASSIGNED |
| Record progress | member, owner assigned | ASSIGNED -> IN_PROGRESS |
| Submit evidence | member, owner assigned; ASSIGNED or IN_PROGRESS only | -> IN_PROGRESS |
| Request verification | the owner; new evidence since the last rejection | IN_PROGRESS -> READY_FOR_REVIEW |
| Start verification | named human with `evidence.review`, never portal origin | -> VERIFYING |
| Decide | same permission; VERIFIED cites current pre-request evidence whose digests re-verify | -> APPROVED or back to IN_PROGRESS |
| Close | named human with `finding.close`, not the verifier | APPROVED -> COMPLETED; live finding `remediated` |

Viewers read; the canonical portal role `assessor` is a customer role and
never verifies. Service credentials (API keys) never decide. Bodies never
name an actor, a state or a role (`extra="forbid"`).

### 18.3 Ledger

`fa_remediation_events`: one row per material decision, with the event
type and actor kind, the state before and after, the disclosed report id,
version and manifest hash for customer events, the submitted document and its
server-computed SHA-256, internal verifier notes in a separate never-projected
column, and a per-remediation chain (`prev_event_sha256`, `event_sha256`).
ENABLE + FORCE RLS; the restrictive policy binds the parent task and finding
and, for customer events, the active membership held by the actor and the
exact disclosed report. A shape CHECK pairs events with actor kinds. UPDATE and
DELETE are refused. One remediation per finding (unique REMEDIATION_OPENED);
one event per sequence; one event per idempotency key. Every write takes the
task row lock, verifies the chain and rejects a reused key with different
content.

### 18.4 Release and history

Customer actions require the finding in the canonical RELEASED snapshot;
draft review never qualifies. The decision is evaluated side-effect free in
a savepoint, and a gate that fails at the database denies (404) rather than
answering 500. A release that lapses stops customer writes and keeps the
history. Closure changes the live finding only: issued reports, the snapshot
and the original severity are unchanged. Remediation is new lifecycle
evidence, machine-readable as the operator `assurance_record`.

### 18.5 Limits

- Evidence is structured text with customer-declared references and hashes,
  plus (I-4.1, section 18.6) attached files stored through the canonical
  artifact authority. Declared references and hashes stay unverified until a
  verifier reviews them.
- Structural, not actor, provenance at the database (as 0217): a compromised
  runtime holding the tenant binding could insert a structurally consistent
  event.
- Named-user browser acceptance (OIDC, mobile, accessibility) is V-2
  (C1-GAP-0018); this change is verified over HTTP on PostgreSQL 16 and 18
  and by portal and console checks.
- The production BFF credential's permissions are NOT_VERIFIED (C1-GAP-0002,
  C1-GAP-0005): it must hold no `finding.close` before production activation.

### 18.6 Evidence file attachments (FG-C1-CUSTOMER-REMEDIATION-CLOSEOUT-001, I-4.1)

This subsystem is NOT standalone. It is a tenant-scoped component of the
Field Assessment Engagement Substrate. Invariant:
`INV-CUSTOMER-REMEDIATION-ATTACHMENTS-001`. Migration 0221.

| Concern | Authority (reused) | I-4.1 addition |
|---|---|---|
| Stored artifact | `fa_artifacts` (0078); intake primitives `services/field_assessment/artifact_intake.py` (server SHA-256, constant-time comparison, `LocalArtifactStore`), shared with the operator upload | `artifact_type = remediation_evidence` (0221, named table-scoped CHECK) |
| Isolation | `fa_artifacts_tenant_isolation` | FORCE ROW LEVEL SECURITY on `fa_artifacts` (0221) |
| Binding | the EVIDENCE_SUBMITTED ledger event (0220) | `attachments[]`: artifact id, server SHA-256, size, content type, display name inside the hashed payload |
| Audit | `emit_engagement_audit_event` | `artifact.uploaded` / `artifact.upload_rejected` / `artifact.accessed` / `artifact.access_denied` / `remediation.attachment_integrity_failure` |

Routes: `POST .../remediation/{finding_id}/evidence-attachments` (customer,
multipart: `evidence` JSON, `files[]`, optional `expected_sha256[]`;
RELEASED_SNAPSHOT_ONLY), `GET .../remediation/{finding_id}/attachments/{artifact_id}`
(customer read-back, any named member of the engagement) and the operator-only
`GET .../remediation-queue/{remediation_id}/attachments/{artifact_id}`
(`evidence.review`, only the named human who started the verification).

Rules: an evidence-submitting member, owner assigned, task ASSIGNED or
IN_PROGRESS; at most 5 files and 4 MiB in total; content types PDF, PNG,
JPEG, text, CSV, JSON, DOCX, XLSX, each matched against the bytes; a client
digest is compared, never trusted. Rejections store nothing and are audited.
Artifact ids derive from (tenant, remediation, idempotency key, position), so
a replay is recognised and a different body under the same key is refused.
Bytes are re-verified (ledger digest, artifact row, stored bytes) on every
read, in the assessor view and at the verification decision; any mismatch is
withheld or refused and audited. Attachments never create evidence provenance
and are never served by the generic artifact route
(`GET .../artifacts/{artifact_id}` answers not found).

Limits: bytes are on the local filesystem (`FG_ARTIFACTS_DIR`); durable
production storage is a production activation prerequisite (not provisioned).
Customer reads are bounded by the engagement's named membership, not by the
submitting member. The portal BFF bound (4 MiB of files plus 256 KiB framing)
keeps requests below the serverless body limit.

I-4.1 preserves `fa_artifacts.retention_class` and `legal_hold` metadata through
idempotent submission, reads, verification and closure. No automatic artifact
purge or hold-management workflow is introduced. Files remain in the canonical
local artifact store; durable production storage remains an activation prerequisite.
