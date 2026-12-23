# Customer-One Verified Governance Roadmap

**AUTHORITY NOTICE:** This document is the Level-2 sequencing authority for all FrostGate
engineering after 2026-09-09. It supersedes
`artifacts/audits/canonical_roadmap/FROSTGATE_CANONICAL_ROADMAP.md` for sequencing decisions.
`ROADMAP.md` is the Level-3 status ledger (merged PR tracker only).

- **Date:** 2026-09-13
- **Machine-readable mirror:** `customer_one/roadmap_authority.yaml`
- **Checker:** `tools/ci/check_customer_one_roadmap.py`

---

## 1. Customer-One Goal

**Definition:** Customer-One is the first paying client engagement, evidenced by all four of
the following conditions being simultaneously true:

1. Invoice issued to a named client.
2. Invoice paid (funds received or payment committed in writing).
3. Client portal accessed by a named user at the client organization.
4. Remediation roadmap opened and reviewed with the client.

No commercial milestone short of this complete set satisfies Customer-One. Design partner
scheduled does not equal L14 complete. All four conditions must be met before declaring
Customer-One closed.

---

## 2. Freeze Law

New capability enters the critical path only if it meets at least one of the following
criteria, supported by evidence:

1. **Closes a Customer-One blocker** — the capability is on the direct critical path to
   issuing, collecting, and delivering value to the first paying client.
2. **Required by a contracted customer requirement** — a signed or countersigned document
   from the client specifies the capability as a delivery condition.
3. **Measurably reduces delivery risk or cost** — a quantified argument with evidence shows
   that adding the capability reduces the probability or cost of a Customer-One failure mode.

**Insufficient justifications:** preference, curiosity, speculative future scale,
pre-emptive compliance preparation without a named client requirement, and internal tooling
improvements that do not map to a Customer-One blocker.

The Freeze Law applies to new capabilities only. Defect repair (work class `REPAIR`) is
always authorized and requires no Freeze Law justification.

---

## 3. Precedence Model

The following five levels form a strict hierarchy for sequencing and priority decisions.
Higher-level authorities override lower-level authorities when they conflict.

| Level | Name | Sources |
|-------|------|---------|
| 1 | Safety invariants | `SPINE_INVARIANTS.md`; security regression tests; RLS enforcement gates |
| 2 | Customer-One execution authority | `docs/plans/customer_one_verified_governance_roadmap_20260910.md`; `customer_one/roadmap_authority.yaml` |
| 3 | ROADMAP.md status ledger | `ROADMAP.md` — merged PR tracker only, not a sequencing authority |
| 4 | Scoped plans | `docs/plans/`; `docs/architecture/` |
| 5 | Historical evidence | `ENTERPRISE_PLAN.md`; `AUTHZ_COMPLIANCE_PLAN.md`; `artifacts/audits/canonical_roadmap/FROSTGATE_CANONICAL_ROADMAP.md` |

**Level 5 note:** `ENTERPRISE_PLAN.md` (Phase 3+ product strategy),
`AUTHZ_COMPLIANCE_PLAN.md` (RBAC tracking), and
`artifacts/audits/canonical_roadmap/FROSTGATE_CANONICAL_ROADMAP.md` (dated 2026-07-14) are
**SUBORDINATE** to this document for sequencing decisions. They remain valid historical
records but do not authorize new work or reprioritize the sequence below.

---

## 4. Current State

**As of 2026-09-11:**

| Metric | Value |
|--------|-------|
| Revenue Gate 1 | 12 / 12 items cleared |
| MRR | $0 |
| First invoice issued | Not yet |
| Identity platform | P-113.10 + P1-01-PR1 + P1-01-PR2 complete (#690 merged df1fc85f) |
| Open engineering work | CUSTOMER-ZERO-FINAL-READINESS-001 COMPLETE (#753) → CUSTOMER-ZERO-RUN3-PREAUTH-001 (offline pre-authorization gate) → (human cost authorization) → CUSTOMER-ZERO-TRUST-003 (paid ceremony Run 3) → CUSTOMER-ZERO-ACCEPT-001; TRUST-BINDING-001 closed #731; P0 repairs closed #750/#751 |
| Open commercial work | L14 — design partner, price, packet, Stripe, founder review |

Revenue Gate 1 is fully cleared. P1-01-PR2 merged and post-merge validated (2026-09-10).
The FG_RESULT_TRUTH_GATE implementation and truth invariants are complete, but its
operational acceptance remains open. FA-ACTOR-001 is complete through #710 and #711:
material Field Assessment mutations retain canonical human authority, current capability,
tenant/engagement binding, and shared persistence/audit attribution. REPORT-QA-001 is complete (#713); PROD-QUAL-001 is complete (#724); GOV-DELIVERY-001 is complete (#726); GOV-DELIVERY-TRANSPORT-001 is complete (#728 + #729). TRUST-BINDING-001 closed in PR #731 (2026-10-01). Two Customer-Zero trust ceremony runs were attempted; both failed to prove trust due to P0 defects: DEFECT-PROVENANCE-INTEGRITY (report content not bound to manifest hash) and DEFECT-VERIFIER-CONTRACT (verify_* raised instead of returning deterministic boolean). Both defects are now repaired: PROVENANCE-INTEGRITY-001 closed in #750 (2026-10-07), VAULT-VERIFY-CONTRACT-001 closed in #751 (2026-10-07). State reconciled in #749 (CZ-RECONCILE-001). CUSTOMER-ZERO-TRUST-001 is ATTEMPTED_NOT_PROVEN and blocked. CUSTOMER-ZERO-FINAL-READINESS-001 is COMPLETE (#753, c9717807). The current NEXT prerequisite is CUSTOMER-ZERO-RUN3-PREAUTH-001 (offline pre-authorization gate — no paid infrastructure); once complete, explicit human cost authorization is required before CUSTOMER-ZERO-TRUST-003 (Run 3, paid HCP ceremony) may proceed. Completion of CUSTOMER-ZERO-FINAL-READINESS-001 alone does NOT authorize CUSTOMER-ZERO-TRUST-003; CUSTOMER-ZERO-RUN3-PREAUTH-001 must close first, then a human cost authorization decision is required. CUSTOMER-ZERO-ACCEPT-001 remains the open acceptance parent and cannot execute until CUSTOMER-ZERO-TRUST-003 closes. Machine-readable authority: `customer_one/roadmap_authority.yaml`.

---

## 5. Authorized NEXT Sequence

The following items are the only authorized engineering and commercial work on the critical
path to Customer-One. Work not on this list requires a Freeze Law justification before it
can be added.

| ID | Title | Status | Blocker Closed |
|----|-------|--------|----------------|
| FA-ACTOR-001 | Bind Field Assessment actions to canonical human actors | COMPLETED — #710/#711 | Canonical human actor authority proven for material Field Assessment mutations |
| REPORT-QA-001 | Version-bound independent report QA authority | COMPLETED — #713 | QA decisions are canonically attributable to exact report versions |
| GOV-DELIVERY-TRANSPORT-001 | Governed delivery transport evidence | COMPLETED — #728 (31c35d68) + #729 (302173ed) | Governed authorization is now bound to durable append-only transport-attempt evidence; exact artifact bytes cross the HTTP boundary; 44 adversarial tests pass |
| TRUST-BINDING-001 | Bind governance artifacts to canonical trust authority | COMPLETED — #731 (2562e875) | All three governance artifact types cryptographically bound to Vault Transit; IDENTITY (report), APPROVAL (qualification), ACCEPTANCE (delivery authorization); domain separation + 42 adversarial tests |
| CZ-RECONCILE-001 | Reconcile Customer-Zero trust ceremony state | COMPLETED — #749 | Records CUSTOMER_ZERO_TRUST_NOT_PROVEN, DEFECT-PROVENANCE-INTEGRITY, DEFECT-VERIFIER-CONTRACT; introduces ceremony_state.yaml |
| PROVENANCE-INTEGRITY-001 | Repair report/provenance verification integrity | COMPLETED — #750 (7a707cfb) | DB-level mutation of report_json without changing manifest_hash now fails deterministically; 45 adversarial tests pass |
| VAULT-VERIFY-CONTRACT-001 | Repair deterministic fail-closed verification semantics | COMPLETED — #751 (8d3dd55a) | verify_*() returns deterministic boolean; VaultKeyVersionUnavailableError added; 51 adversarial tests pass |
| CUSTOMER-ZERO-TRUST-001 | Bounded operational trust infrastructure | BLOCKED — ATTEMPTED_NOT_PROVEN | Two ceremony runs executed; trust not proven due to P0 defects now repaired. Run 3 uses CUSTOMER-ZERO-TRUST-003 (requires fresh cost authorization after $321.81 accrued) |
| CUSTOMER-ZERO-FINAL-READINESS-001 | Customer-Zero final pre-ceremony readiness checklist | COMPLETED — #753 (c9717807) | All offline prerequisites verified; no paid infrastructure required; unblocked by PROVENANCE-INTEGRITY-001 + VAULT-VERIFY-CONTRACT-001 completion |
| CUSTOMER-ZERO-RUN3-PREAUTH-001 | Customer-Zero Run 3 pre-authorization gate | COMPLETED — #755 (8de43e22) | Freezes production candidate, resource inventory, proof matrix (A–K), abort matrix, teardown contract, cost-authorization REQUEST. preauth_result=READY_FOR_HUMAN_COST_AUTHORIZATION. authorization_status=NOT_AUTHORIZED. No paid infrastructure |
| CZ-RUN3-READINESS-INTEGRATION-REPAIR-001 | Post-merge readiness integration repair | COMPLETED — #756 (49a662f9) | Repairs A2 (lifecycle-aware completed check) and J_CE3 (machine-readable simulation evidence). 35 adversarial tests. Offline readiness: READY, 0 blockers |
| CUSTOMER-ZERO-RUN3-OPERATOR-PREFLIGHT-001 | Run-3 operator checklist, candidate rebinding, and cost-authorization preparation | COMPLETED — #758 (4b945df9) | Deterministic offline preflight manifest: 16 deferred live checks catalogued, source/candidate rebinding procedure, 21-resource inventory review, 4 preserved AWS audit resources, CloudWatch/Vault audit prerequisites, cost-authorization request structure, abort conditions, teardown plan. preflight_status=PREPARED_FOR_HUMAN_REVIEW. authorization_status=NOT_AUTHORIZED. 75 adversarial tests. CLI: tools/ci/customer_zero_run3_operator_preflight.py |
| CZ-RUN3-FAILURE-PREVENTION-001 | Run-3 adversarial failure prevention and cost containment audit | COMPLETED — #760 (4ab4fe62) | Independent adversarial audit of Run-3 readiness: reconstructs Run-1/Run-2 failure modes, challenges readiness machinery for false-positive detection, audits CloudWatch integration, Terraform safety, cost model, offline rehearsal coverage, evidence completeness, teardown reliability, and governance authorization integrity. Decision: OFFLINE_AUDIT_PASS. P1 open: FP-001 (HCP pricing unverified), FP-003 (reader role protection — repaired in #761). Zero cloud spending. |
| CZ-RUN3-AUDIT-PRESERVATION-REPAIR-001 | FP-003 repair: protect audit reader role and attachment | COMPLETED — #761 (873148e8) | REPAIR PR implementing FP-003 from audit #760: adds lifecycle { prevent_destroy = true } to aws_iam_role.vault_audit_reader and aws_iam_role_policy_attachment.vault_audit_reader; adds both to ceremony_state.yaml preserved_aws_resources (6 total). 14 adversarial tests. |
| CUSTOMER-ZERO-RUN3-HUMAN-COST-REVIEW-001 | Human cost-authorization review and decision preparation | NEXT — PR #762 (OFFLINE_PREPARATION) | Pricing evidence capture procedure (FP-001 OPEN), three-scenario Decimal cost model (all PENDING), 22-condition independent verifier (BLOCKED state), authorization request (BLOCKED_PRICING_UNVERIFIED), operator watchdog (time-based, not a guaranteed dollar cap), audit-first smoke test binding (SMOKE-TEST-RUN3-001), six-resource preservation contract. 28 adversarial tests. FP-001 remains OPEN. COST_AUTHORIZATION=NOT_AUTHORIZED. |
| CUSTOMER-ZERO-TRUST-003 | Customer-Zero trust ceremony Run 3 | BLOCKED — awaiting fresh explicit human cost authorization | Third paid HCP ceremony; offline preparation complete (PREAUTH + OPERATOR-PREFLIGHT closed); outstanding: explicit human cost authorization, confirmed HCP pricing, proposed max cost/runtime, authorization identity/expiration, actual terraform plan review, HCP Vault provisioning, live ceremony execution, CloudWatch audit delivery proof, independent verification, all 16 deferred live checks, teardown and preservation evidence |
| CUSTOMER-ZERO-ACCEPT-001 | Current-SHA production acceptance evidence | OPEN — blocked on CUSTOMER-ZERO-TRUST-003 | Current-SHA proof, durable recovery, dependency security, and schema/RLS evidence must exist before production qualification; TRUST-BINDING-001 prerequisite closed in #731 |
| L14 | Customer-One Commercial Execution | NEXT (non-engineering) | No paying client; L14 cannot close until FG_RESULT_TRUTH_GATE and all mandatory production gates pass |

`FG_RESULT_TRUTH_GATE` remains the open parent acceptance objective. Its implementation
is complete, but operational acceptance is `OPEN` pending the production acceptance
evidence and downstream authorities described below.

### FGA-028 — Grounded Determination & Executive Reporting Authority

- **Status:** COMPLETED — PR #695 merged and PR #696 repair merged; synchronized main SHA `9254df5eb323e8b631cc31c4e20aea369bbbb825`.
- **Completion evidence:** PR #695 introduced grounded material claims, deterministic lineage, canonical claim fingerprinting, and executive-report truth preservation. PR #696 repaired the strict-gate mypy regression. Post-merge strict validation: repository-wide mypy clean in 2,124 source files; full pytest `22,574 passed, 92 skipped`; pip, contract, authority integration, and dependency audits clean; `==> All gates passed.`; `codex_gates rc=0`.
- **Result:** Customer-facing report claims now project from FGA-025 semantic findings, FGA-026 epistemic determinations, and FGA-027 complete evidence state without allowing AI narrative to alter canonical truth.

### FGA-027 — Complete Evidence State Authority

- **Status:** COMPLETED — PR #693, merged SHA `c8c49d14aecf2838876d3d4a8f68a25e689ee9f3`.
- **Completion evidence:** Governance-report regressions and focused tests passed; mypy passed;
  `make fg-fast` passed; strict `codex_gates.sh` passed with `22562 passed, 92 skipped`,
  `==> All gates passed.`, and `codex_gates rc=0`.
- **Result:** Report evidence population is exhaustive, deterministic, replay-safe, and
  tenant/engagement scoped; partial retrieval, duplicate identities, and scope violations
  fail closed.

### FG_RESULT_TRUTH_GATE — Expert-Approved Result Truth Release Authority

- **Implementation status:** COMPLETE — FGA-025 through FGA-028 and the result-truth
  implementation are proven by focused semantic, epistemic, complete-evidence, lineage,
  replay, and release-boundary tests.
- **Operational acceptance:** OPEN — this is the parent acceptance objective, not an
  authorized implementation item. Its immediate prerequisite is `CUSTOMER-ZERO-ACCEPT-001`.
- **Current blocker:** Current-SHA production acceptance evidence, durable recovery evidence, and
  the four production gate attestations remain missing.
- **Mandatory acceptance gates:** Production dependency security, production schema
  authority/closed-world RLS, canonical assessment proof, durable execution, and
  recovery/retention. All must pass before customer data access, report issuance, or L14
  closure.
- **Required invariants:**
  - deterministic findings, epistemic states, grounded claims, and posture are grounded in
    complete evidence and replay identically;
  - incomplete, malformed, stale, contradictory, or unsupported evidence cannot improve truth;
  - every material executive claim resolves to canonical finding/evidence lineage;
  - LLM failure or disagreement cannot alter deterministic posture.

### Next-item determination

**Reconciled 2026-10-01 (HEAD 2562e875).** TRUST-BINDING-001 is complete via #731: all three governance artifact types are cryptographically bound to the canonical Vault Transit trust authority (IDENTITY role for reports, APPROVAL for qualification decisions, ACCEPTANCE for delivery authorizations). Migrations 0193 + 0194 add trust columns to all three artifact tables; 42 adversarial tests confirm role separation, domain separation, and fail-closed behavior.

**Reconciled 2026-10-07 (HEAD 8d3dd55a).** Two Customer-Zero trust ceremony runs are ATTEMPTED_NOT_PROVEN due to two P0 defects now repaired: DEFECT-PROVENANCE-INTEGRITY (PROVENANCE-INTEGRITY-001, #750) and DEFECT-VERIFIER-CONTRACT (VAULT-VERIFY-CONTRACT-001, #751). State reconciled in CZ-RECONCILE-001 (#749). Both repairs are in `completed` in `customer_one/roadmap_authority.yaml`. CUSTOMER-ZERO-FINAL-READINESS-001 is COMPLETE (#753, c9717807). The **immediate next item** is `CUSTOMER-ZERO-RUN3-PREAUTH-001` — an offline pre-authorization gate with no paid infrastructure requirement. **Completion of CUSTOMER-ZERO-FINAL-READINESS-001 alone does NOT authorize CUSTOMER-ZERO-TRUST-003.** The required sequence is: CUSTOMER-ZERO-RUN3-PREAUTH-001 must close first, then explicit human cost authorization must be granted (prior $321.81 authorization is consumed) before `CUSTOMER-ZERO-TRUST-003` (paid HCP ceremony Run 3) may proceed. `CUSTOMER-ZERO-ACCEPT-001` remains the open acceptance parent and cannot execute until CUSTOMER-ZERO-TRUST-003 closes. Machine-readable authority: `customer_one/roadmap_authority.yaml`.

**Reconciled 2026-10-07 (HEAD current).** CUSTOMER-ZERO-FINAL-READINESS-001 COMPLETE (#753, c9717807). CUSTOMER-ZERO-RUN3-PREAUTH-001 is now the authorized NEXT item. Correct sequence: FINAL-READINESS (done) → PREAUTH → human cost authorization → TRUST-003 (paid). TRUST-003 remains BLOCKED until both PREAUTH closes and explicit cost authorization is granted.

**Reconciled 2026-10-08 (HEAD 49a662f9 — CZ-RUN3-PREAUTH-CLOSEOUT-001).** CUSTOMER-ZERO-RUN3-PREAUTH-001 COMPLETE (#755, 8de43e22). CZ-RUN3-READINESS-INTEGRATION-REPAIR-001 COMPLETE (#756, 49a662f9). Offline readiness independently verified: `customer_zero_final_readiness.py` result=READY (0 offline blockers); `customer_zero_run3_preauth.py` preauth_result=READY_FOR_HUMAN_COST_AUTHORIZATION (0 blockers). The immediate next item is `CUSTOMER-ZERO-RUN3-OPERATOR-PREFLIGHT-001` — an offline preparation activity covering the 16 deferred live checks checklist, candidate fingerprint rebinding, Terraform resource-plan review, HCP pricing confirmation, explicit cost/runtime ceilings, and human authorization preparation. This item does NOT provision infrastructure, does NOT begin Run 3, and does NOT authorize spending. TRUST-003 remains BLOCKED pending fresh explicit human cost authorization (prior $321.81 authorization consumed), live Vault/HCP ceremony execution, live CloudWatch audit proof, and all 16 deferred live checks. CUSTOMER-ZERO-ACCEPT-001 remains BLOCKED. Cost authorization = NOT_AUTHORIZED. No cloud mutations.

**Reconciled 2026-10-09 (HEAD 4b945df9 — CZ-RUN3-OPERATOR-PREFLIGHT-CLOSEOUT-001).** CUSTOMER-ZERO-RUN3-OPERATOR-PREFLIGHT-001 COMPLETE (#758, 4b945df9). CZ-RUN3-OPERATOR-PREFLIGHT-CLOSEOUT-001 governance reconciliation in progress (#759). All three offline evaluators verified post-merge: `customer_zero_final_readiness.py` result=READY (0 blockers); `customer_zero_run3_preauth.py` preauth_result=READY_FOR_HUMAN_COST_AUTHORIZATION (0 blockers); `customer_zero_run3_operator_preflight.py` preflight_status=PREPARED_FOR_HUMAN_REVIEW (0 blockers). The **immediate next item** is `CUSTOMER-ZERO-RUN3-HUMAN-COST-REVIEW-001` — prepare the human cost-authorization review package (current HCP pricing, proposed max cost/runtime, authorization identity and expiration, source/candidate binding). This item does NOT authorize spending. Actual spending requires a separate explicit human decision. TRUST-003 remains BLOCKED: offline preparation complete (#750–#758) but outstanding: explicit human cost authorization, confirmed HCP pricing, proposed max cost/runtime, authorization identity/expiration, actual terraform plan review, HCP Vault provisioning, live ceremony, CloudWatch audit delivery, independent verification, all 16 deferred live checks, teardown evidence. CUSTOMER-ZERO-ACCEPT-001 remains BLOCKED. Cost authorization = NOT_AUTHORIZED. No cloud mutations.

**Reconciled 2026-10-10 (HEAD 4ab4fe62 — CZ-RUN3-AUDIT-PRESERVATION-REPAIR-001 / PR #761).** CZ-RUN3-FAILURE-PREVENTION-001 COMPLETE (#760, 4ab4fe62). CZ-RUN3-AUDIT-PRESERVATION-REPAIR-001 (REPAIR class, always authorized) executes FP-003 from merged audit: adds `lifecycle { prevent_destroy = true }` to `aws_iam_role.vault_audit_reader` and `aws_iam_role_policy_attachment.vault_audit_reader`; extends `ceremony_state.yaml` preserved_aws_resources from 4 to 6 entries (4 WRITER + 2 READER). The **next substantive item** after this REPAIR PR is `CUSTOMER-ZERO-RUN3-HUMAN-COST-REVIEW-001`. FP-001 (HCP pricing unverified) REMAINS OPEN — not resolvable offline. TRUST-003 remains BLOCKED. ACCEPT-001 remains BLOCKED. Cost authorization = NOT_AUTHORIZED. Zero cloud mutations. Zero spending.

**Reconciled 2026-10-10 (HEAD 873148e8 — CUSTOMER-ZERO-RUN3-HUMAN-COST-REVIEW-001 / PR #762).** CZ-RUN3-AUDIT-PRESERVATION-REPAIR-001 COMPLETE (#761, 873148e8). CUSTOMER-ZERO-RUN3-HUMAN-COST-REVIEW-001 (OFFLINE_PREPARATION, PR #762) prepares the complete human cost-authorization review package: pricing evidence capture procedure (FP-001 OPEN — requires live HCP portal check, cannot be performed offline), three-scenario Decimal cost model (all PENDING until pricing confirmed), execution window optimization (Offline/Pre-provisioning/Paid/Post-teardown step classification to minimize paid window), 22-condition independent verifier (`services/governance/customer_zero_cost_review.py` — BLOCKED state confirmed, APPROVED unreachable), cost authorization request (`customer_one/run3_cost_authorization_request.json`, request_status=BLOCKED_PRICING_UNVERIFIED, canonical_source_sha=873148e84b9d9163bb13c8e3e185f5c47d43225e), runtime watchdog (`services/governance/run3_operator_watchdog.py` — time-based, explicit billing disclaimer: not a guaranteed dollar cap), audit-first smoke test binding (SMOKE-TEST-RUN3-001 from `docs/operations/customer_zero_run3_audit_smoke_test.md`), six-resource teardown preservation contract (post-PR #761 canonical list). 28 adversarial tests (COST-001–COST-028), all passing. This PR prepares the package for human review but does NOT authorize spending. FP-001 remains OPEN — the human operator must log into the HCP portal and confirm current HCP Vault Dedicated (standard_small, us-east-1) pricing before the request_status can advance from BLOCKED_PRICING_UNVERIFIED to PENDING_HUMAN_REVIEW. TRUST-003 remains BLOCKED. ACCEPT-001 remains BLOCKED. Cost authorization = NOT_AUTHORIZED. Zero cloud mutations. Zero spending.

### Run-3 operator preflight identity (post-#758 closeout)

The following values were produced by `customer_zero_run3_operator_preflight.py` evaluated at source SHA `4b945df9d712d6007ab87e8aeaa48353fabdce39` (canonical main after PR #758 merge, evaluated 2026-10-09). They are historical validation values that document the preflight package at the time of this closeout.

| Field | Value |
|-------|-------|
| Source SHA | `4b945df9d712d6007ab87e8aeaa48353fabdce39` |
| Preflight fingerprint (historical) | `61241d900f7b31243e37d07db36069886b38c4a181aa2d946b712ea3deb5730a` |
| Candidate fingerprint (historical) | `6be4bd7fa266bb5d9de72a3ecabe94a1e44095aa49db1c87e9e96937c1cf719d` |
| Infrastructure fingerprint (historical) | `303aa7d0bd8b8a864ee4900aaf2fd2cf11fa9ac6055d0a3f599ec9c2012e37dd` |
| Preflight result | `PREPARED_FOR_HUMAN_REVIEW` |
| Cost authorization | `NOT_AUTHORIZED` |
| Deferred live checks | `16` |

**Important rebinding requirement:** These are historical validation values. This closeout PR itself changes the source SHA (by adding governance files). Any future human cost authorization MUST bind to the then-current validated candidate after re-running all three evaluators on canonical main at that time. Cost authorization remains NOT_AUTHORIZED; proposed_max_cost_usd remains null.

### Run-3 validated candidate identity (post-#756 closeout)

The following values were produced by `customer_zero_run3_preauth.py` evaluated at source SHA `49a662f9240ec1733fc2c91d65fcc7661e9a3291` (canonical main after PR #756 merge, evaluated 2026-10-08). They are historical validation values that document the candidate frozen at the time of this closeout PR.

| Field | Value |
|-------|-------|
| Source SHA | `49a662f9240ec1733fc2c91d65fcc7661e9a3291` |
| Candidate fingerprint (historical) | `f7d6e1b967dcb9eefd2daa3a68125becac84bc6c5c5ba972acdf07c830fba6c3` |
| Infrastructure fingerprint (historical) | `303aa7d0bd8b8a864ee4900aaf2fd2cf11fa9ac6055d0a3f599ec9c2012e37dd` |
| Preauth result | `READY_FOR_HUMAN_COST_AUTHORIZATION` |
| Cost authorization | `NOT_AUTHORIZED` |
| Proposed max cost | `null` |

**Important rebinding requirement:** These are historical validation values. This closeout PR itself changes the source SHA (by adding governance files). Any future human cost authorization MUST bind to the then-current validated candidate after re-running `tools/ci/customer_zero_run3_preauth.py` on canonical main at that time. The historical fingerprints above document the pre-closeout candidate and are NOT valid authorization targets going forward. Cost authorization remains NOT_AUTHORIZED; proposed_max_cost_usd remains null.

**Reconciled 2026-10-09 (HEAD ec8684df — CZ-RUN3-FAILURE-PREVENTION-001 added to next_sequence).** CZ-RUN3-OPERATOR-PREFLIGHT-CLOSEOUT-001 merged (PR #759, SHA ec8684df). `CZ-RUN3-FAILURE-PREVENTION-001` has been added to `next_sequence` ahead of `CUSTOMER-ZERO-RUN3-HUMAN-COST-REVIEW-001` under **Freeze Law criterion 3** (measurably reduces delivery risk; evidence: $321.81 spent across two failed ceremonies). This item was not in `next_sequence` at PR creation — the amendment is the PR's first change, which is a re-sequencing decision distinct from the closeout documentation pattern used by PRs #757 and #759. The freeze law criterion and re-sequencing rationale are recorded in `customer_one/roadmap_authority.yaml` under the `freeze_law_criterion` field. The audit is `OFFLINE_PREPARATION` only: zero new cloud spending, no trust advancement, no cost authorization, no paid infrastructure. `CUSTOMER_ZERO_TRUST=NOT_PROVEN`, `TRUST-003=BLOCKED`, `ACCEPT-001=BLOCKED`, `THIRD_PAID_CEREMONY=NOT_AUTHORIZED`, `COST_AUTHORIZATION=NOT_AUTHORIZED`.

| Candidate | Repository evidence | Disposition |
|---|---|---|
| FGA-028 — Grounded Determination & Executive Reporting Authority | PR #695/#696 are merged and strict post-merge validated; grounded claims and executive-report truth boundary are implemented. | **COMPLETED** — reconciled after strict validation. |
| `FG_RESULT_TRUTH_GATE` operational acceptance | Truth implementation and invariants are complete; current-SHA production acceptance evidence and downstream authority chain remain open. | **OPEN PARENT OBJECTIVE** — not independently authorized implementation work. |
| `FA-ACTOR-001` | #710/#711 prove canonical, current, tenant-bound, engagement-scoped human attribution for material Field Assessment mutations. | **COMPLETED** — implementation and post-merge evidence reconciled. |
| Artifact ownership & evidence storage | Existing report/export manifests and storage-key validation provide foundations; no current evidence shows this is the immediate blocker ahead of result truth. | Deferred until result truth is release-gated. |
| Production dependency security closure | Forensic audit records critical/high dependency advisories as mandatory before external access. | **MANDATORY FG_RESULT_TRUTH_GATE ACCEPTANCE GATE** — must pass before customer data access, report issuance, or L14 closure; no independent feature authorization. |
| Production schema authority / closed-world RLS | Audit identifies `create_all()` and migration/RLS census gaps as mandatory production prerequisites. | **MANDATORY FG_RESULT_TRUTH_GATE ACCEPTANCE GATE** — migrations-only schema authority and tenant RLS proof required before L14 closure. |
| Canonical assessment proof, durable execution, recovery/retention | Audit requires a current-SHA end-to-end proof plus recoverable execution and restore/retention evidence before accepting customer data. | **MANDATORY FG_RESULT_TRUTH_GATE ACCEPTANCE GATES** — required for Customer-One closure; implementation remains separately scoped and is not performed in this documentation PR. |

### L14 — Customer-One Commercial Execution

- **Status:** NEXT — parallel to engineering work; non-engineering tasks only.
- **Required tasks (all must be complete before L14 closes):**
  1. Design partner scheduled (confirmed calendar date with named contact).
  2. Price locked at $5,000.
  3. Commercial packet complete (deck, one-pager, terms).
  4. Stripe payment flow proven (test transaction or live).
  5. Founder review complete.
  6. Invoice issued and paid (final evidence gate).

---

## 6. DEFERRED (Freeze Law — blocked until named gate)

The following items are explicitly deferred. They are not authorized for work until the
named gate condition is met. Any proposal to undefer an item requires a Freeze Law
justification filed as a PR against `customer_one/roadmap_authority.yaml`.

| ID | Title | Deferred Until |
|----|-------|----------------|
| RAG-RETRY | RAG ingestion retry endpoint (currently returns 503) | Live client requires it |
| SAML | SAML support | Client 5 or first client with SAML requirement |
| FEDRAMP | FedRAMP preparation | Signed govcon LOI |
| PCI-PLAYBOOK | PCI DSS playbook | PCI client identified |
| GOV-SERVICES | Governance orchestration / simulation / digital twin services (`services/governance_orchestration/`, `governance_simulation/`, `governance_digital_twin/`) | Live client use case with signed requirement |
| NEW-CI-LANES | New CI lanes | Engineering team exceeds 3 engineers |
| CROSS-FINDING | Cross-finding correlation | After Customer-One — portal enhancement, not a blocker |
| PORTAL-AI-GATE | Remove `portal_ai_enabled` manual gate | Cleared by P-2 (QA auto-enable); no remaining Customer-One blocker |

---

## 7. Completed (Historical Record)

All items below are fully merged and production-proven unless otherwise noted.

| ID | Title | PRs |
|----|-------|-----|
| P1-01-PR2 | Canonical Delegation — FIAP path integration + auth_scopes enforcement | #690 (df1fc85f) — focused 154/1, fg-fast 496/2/22149, strict 22555/92, rc=0 |
| P-113.1–P-113.5 | Identity administration phases 1–5 | #639, #650, #651, #652, #653, #654, #655, #656, #657 |
| P-113.6 | Platform Admin Credential Authority | #677, #678, #679 |
| P-113.7 | Console canonical platform-admin cutover (production proven) | #680 |
| P-113.8 | Canonical Invitation Acceptance (production proven) | #680 |
| P-113.9 | Seamless Identity Verification | #681 |
| P-113.10 | Invitation-Authorized Identity Enrollment | #682 |
| P1-01-PR1 | Canonical Identity Authority PR-1 (tenant lifecycle OIDC gate) | #683 |
| TENANT-LIFECYCLE-OIDC-002 | Tenant lifecycle enforcement for all OIDC providers | #684 |
| FGA-025 | Domain health scale inversion + worst-case aggregation | #686 |
| FGA-026 | Evidence Sufficiency & Epistemic Authority | #687 |
| P0-ID-CUTOVER | Runtime Identity Authority Cutover | HARD-001 #657, migration 0183 — production proven (artifacts/identity/hard-002-production-proof.json) |
| REVENUE-GATE-1 | Revenue Gate 1 — all 12 items cleared | #539, #540, #544, P-1, FA-1, FA-2, R-1, R-2, P-2 |

---

## 9. OFFER A / OFFER B Boundary — Addendum (2026-11-03, corrected)

> **Source:** `docs/plans/revenue_first_roadmap_20261103.md` (REVENUE-FIRST-ROADMAP-001)
> **Correction:** Initial draft of this addendum over-stated the OFFER A exemption. This
> version preserves all mandatory production gates and corrects the signing description.

This addendum identifies which L14 prerequisites are **exclusively** OFFER B-specific and
which apply to any client engagement.

### Mandatory Gates — Apply to ALL Offers

FG_RESULT_TRUTH_GATE defines four mandatory acceptance gates in runtime code
(`services/governance/report/result_truth_gate.py:_REQUIRED_PRODUCTION_GATES` and
`services/governance/report/qualification_authority.py:PRODUCTION_GATES`). The Level-2 doc
Section 5 states these "must pass before customer data access, report issuance, or L14
closure" — not "before OFFER B closure." All four apply regardless of offer type:

| Gate | Vault-dependent | Current status |
|------|----------------|----------------|
| `PRODUCTION_DEPENDENCY_SECURITY` | No | COMPLETE — P0-DEP-REM-001 (#786) |
| `PRODUCTION_SCHEMA_AND_RLS` | No | NOT_PROVEN — operator attestation required |
| `CANONICAL_ASSESSMENT_PROOF` | No | NOT_PROVEN — current-SHA proof required |
| `DURABLE_EXECUTION_AND_RECOVERY` | No | NOT_PROVEN — restore drill required |

Gates 2–4 are human operator attestations. They require operator verification work at
current SHA but do NOT require Vault, HCP, or infrastructure spending.

### Vault Transit — Required for ALL Offers

TRUST-BINDING-001 (PR #731) established that report generation, production qualification,
and governed delivery authorization all require Vault Transit signing. The legacy
`FG_REPORT_SIGNING_KEY` env-key path is **explicitly rejected** in the canonical production
path (`trust_binding.py:19`). Three signing domains are required:

| Signing domain | Trust role | Required for |
|----------------|-----------|--------------|
| IDENTITY | `generate_report_route` | Report generation |
| APPROVAL | `qualify_report_finalize_route` | QUALIFIED decision |
| ACCEPTANCE | `governed_delivery_route` | Delivery authorization |

**Any Vault Transit-compatible instance satisfies this requirement.** HCP Vault Dedicated is
NOT required for OFFER A. Options subject to founder approval before provisioning:
see `docs/plans/revenue_first_roadmap_20261103.md` Section 12.

### OFFER B-Specific Requirements (not required for OFFER A)

| Requirement | Why OFFER B-specific |
|-------------|----------------------|
| CUSTOMER-ZERO-TRUST-003 | HCP Vault Dedicated ceremony — required for HSM-backed key custody and independent verifiability claims |
| CUSTOMER-ZERO-ACCEPT-001 | Current-SHA production acceptance ceremony proof |
| Three-authority signing | Assessor Ed25519 + reviewer Ed25519 + FrostGate seal (requires all three trust ceremony participants) |
| Independent verifiability bundle | Offline-replayable triple-signed verification bundle for auditors |
| Key custody guarantees | HSM-backed key storage, rotation, revocation with chain-of-custody |

### Reconciled L14 Sequencing

L14 for **OFFER A** may proceed when ALL of the following are complete:

1. Vault Transit provisioned with IDENTITY, APPROVAL, ACCEPTANCE keys (any compliant
   instance — HCP Vault Dedicated not required; subject to founder approval).
2. Human attestation of `PRODUCTION_SCHEMA_AND_RLS` (operator verification, no infra cost).
3. Human attestation of `CANONICAL_ASSESSMENT_PROOF` (current-SHA proof, can run in
   pre-prod).
4. Human attestation of `DURABLE_EXECUTION_AND_RECOVERY` (restore drill at current schema).
5. `PRODUCTION_DEPENDENCY_SECURITY` already attestable (P0-DEP-REM-001 #786 complete).
6. Mode B authentication runbook executed in production (PRODAUTH-RUN-001).
7. Portal enrollment runbook executed with DELIV-001=PASS (PORTAL-RUN-001).
8. All L14 commercial conditions met (design partner, price, Stripe, invoice).

CUSTOMER-ZERO-TRUST-003 and CUSTOMER-ZERO-ACCEPT-001 are NOT prerequisites for OFFER A.

> **Superseded in part by founder decision D-2 (2026-12-15, effective on the founder-approved
> merge; program R-1 option a):** CUSTOMER-ZERO-ACCEPT-001 is retained as a mandatory
> prerequisite for every offer, including OFFER A. There is no OFFER A exemption from it. The
> ACCEPT-001 row of the OFFER B-specific table above and the matching row in
> `docs/commercial/production_delivery_boundary.md` no longer govern. ACCEPT-001's own blocker
> chain (CUSTOMER-ZERO-TRUST-003) is unchanged and is not re-decided here.

L14 for **OFFER B** additionally requires CUSTOMER-ZERO-TRUST-003 (cost NOT_AUTHORIZED)
and CUSTOMER-ZERO-ACCEPT-001.

### No Security Invariants Weakened

Production gate attestations are preserved. Vault signing requirement is preserved. The
Freeze Law is not modified. All NOT_PROVEN and NOT_AUTHORIZED status records remain
unchanged (`INTERACTIVE_AUTH_VERIFICATION`, `PORTAL_LIVE_VERIFICATION`,
`CUSTOMER_ZERO_TRUST`, `COST_AUTHORIZATION`).

---

## 8. How to Propose a New Item

If you believe a new capability must enter the critical path, follow this process:

1. **Draft a Freeze Law justification.** State which of the three criteria applies:
   - Customer-One blocker (what specific gate does this close, and how?)
   - Contracted customer requirement (attach or cite the signed document)
   - Risk/cost reduction (quantify: what failure mode, what probability change, what
     cost change?)

2. **File a PR against `customer_one/roadmap_authority.yaml`.** The PR must:
   - Add the new item to `next_sequence` (if authorized) or explain why it is not deferred.
   - Include the Freeze Law trigger in the item's `blocker_closed` field.
   - Include evidence (link to customer communication, defect report, or quantified
     risk argument) in the PR description.
   - State the Customer-One impact: what happens if this item is not done before
     Customer-One closes?

3. **Do not begin work until the PR merges.** The authority file is the gate. Starting
   work before the PR merges bypasses the Freeze Law and is not authorized.

4. **Verify your work class.** Before beginning any work, run:
   ```
   python tools/ci/check_customer_one_roadmap.py --work-class <CLASS>
   ```
   Exit 0 means authorized. Exit 1 means blocked. Work classes are `NEXT`, `REPAIR`,
   `DEFERRED`, and `UNKNOWN`. Undeclared classes are fail-closed (exit 1).

## 10. Program FG-CUSTOMER-ONE-001 — First-Client Commercial Readiness (registered 2026-12-03)

**Reconciled 2026-12-03 (HEAD fead993e9 — FG-CUSTOMER-ONE-ROADMAP-001).** Program FG-CUSTOMER-ONE-001 is registered at Level 2. It is effective only on the founder-approved merge of the registering PR.

**Where it lives:**
- Definition, phases C1-00 to C1-11, maturity, priority, lifecycle, acceptance contracts, selection and integrity rules: `customer_one/customer_one_program.yaml`.
- Gaps, capability matrix, coverage and evidence index: `customer_one/customer_one_gap_register.json` (explicitly `UNAUDITED`, no findings yet).
- Narrative, decision log and handoff: `docs/plans/customer_one_program_FG-CUSTOMER-ONE-001.md`.
- Integrity and next-work proposal: `tools/ci/check_customer_one_program.py`.

**What it changes:** this file and `roadmap_authority.yaml` remain the sequencing gate. The program adds one `next_sequence` item, `FG-FIRST-CLIENT-COMMERCIAL-ACCEPTANCE-AUDIT-001` (phase C1-02: read-only, with synthetic validation; specification `docs/plans/FG_FIRST_CLIENT_COMMERCIAL_ACCEPTANCE_AUDIT_001.md`). Its gap register will source all later Customer One implementation proposals; those are authorized only by new `next_sequence` entries.

**What it does not change:** FG_RESULT_TRUTH_GATE (operational acceptance `OPEN`), CUSTOMER-ZERO-TRUST-003 and ACCEPT-001 (blocked), L14 (C1-10), the release-authority program (Stage A #953, B #954, B.1 #955 merged; release-gate repairs #956 and #957 merged; Stage C not started) and every open security requirement. Production deployment containment and the production schema state remain unverified. The commercial gate is `NO_GO` until the audit, C1-01 and C1-09.

**Proposed next work** (`check_customer_one_program.py --next`, proposal only):
1. FG-FIRST-CLIENT-COMMERCIAL-ACCEPTANCE-AUDIT-001. (FG-RELEASE-GATE-REPAIR-001A, #957, merged as `fead993e9`; no emergency repair is in flight.)

**Reconciled 2026-12-03 (HEAD 53f9b93b9 — FG-C1-AUDIT-ACCEPTANCE-AUTHORITY-001, phase C1-03).** Effective only on the founder-approved merge. Full record: `docs/plans/FG_C1_AUDIT_ACCEPTANCE_AUTHORITY_001.md`.

**Queue reconciliation:**
- The executed C1-02 audit (#959, `53f9b93b9`) moves to `completed`. Founder receipt is RECEIVED; independent acceptance is NOT_STARTED and recorded separately.
- MSP-003 (#877, #878), MSP-007 (#892) and FG-ASSESSMENT-CONNECTOR-RLS-001 (#927, #929) move to `completed`. Their merges were verified on main; none has independent or production acceptance evidence.
- FG-C1-PORTAL-RELEASE-BOUNDARY-001 (C1-GAP-0002, P0) enters `next_sequence`.
- The C1-01 production operations (FG-C1-PRODUCTION-ACCEPTANCE-OPERATIONS-001, FG-C1-PRODUCTION-VAULT-TRANSIT-001) are registered as `blocked`, NOT_AUTHORIZED.

**Planning, held in the program file only:**
- The other proposed C1 directives (I-2…I-11, V-1…V-3), with dependencies, source gaps, effort and commercial milestones. They authorize nothing.
- The report excellence contract (RX-01…RX-14).
- Six planning reconciliations (R-1…R-6). The gap register gains C1-GAP-0027 (P1) from the audit's own evidence; no audit gap is removed or reprioritized.

**What it does not change:**
- `active_objective`, including its `immediate_prerequisite` CUSTOMER-ZERO-ACCEPT-001. The conflict with the OFFER A exemption in §9 above is unresolved (founder decision D-2), so the stricter rule governs.
- The four production gates.
- CUSTOMER-ZERO-TRUST-003 and ACCEPT-001, both blocked.
- L14.
- The release-authority program.
- Any security requirement.

The commercial gate stays NO_GO.

**Proposed next work** (`check_customer_one_program.py --next`, proposal only):
1. FG-C1-PORTAL-RELEASE-BOUNDARY-001. Authorized on merge; no emergency repair is in flight.

**Reconciled 2026-12-06 (HEAD 5a652fc9e — FG-C1-PORTAL-GOVERNED-DELIVERY-001 authorization, I-3).** Effective only on the founder-approved merge. Authority-only change: no runtime, migration, contract or workflow change.

- The founder authorized I-3 FG-C1-PORTAL-GOVERNED-DELIVERY-001 (C1-GAP-0003, P1, C1-06) on 2026-12-06. It enters `next_sequence` under Freeze Law criterion (1), with criterion (3) supporting. The evidence is the audited and re-verified HTTP 501 `TRANSPORT_NOT_IMPLEMENTED` for every non-`operator_direct` recipient.
- Scope is limited to named `portal_membership` delivery, the customer delivery routes, append-only receipts (one additive migration; 0216 is the next free number) and portal integration.
- The legacy `portal_grant` transport stays fail-closed pending founder decision D-9.
- The implementation does not merge until the acceptance evidence of #961, #965, #966 and #967 is reconciled.
- No other proposed directive is authorized. I-4, I-5, I-6 and I-7 remain BLOCKED by the checker.
- Merge is not acceptance: C1-GAP-0003 needs independent acceptance after the implementation merges.

The commercial gate stays NO_GO. Production stays NOT_VERIFIED.

**Reconciled 2026-12-08 (HEAD 5c5c7a778 — FG-C1-PRODUCTION-ACCEPTANCE-OPERATIONS-001 authorization, founder decision D-4).** Effective only on the founder-approved merge. Authority-only change: no runtime, migration, contract or workflow change.

- Production incident FG-PRODUCTION-DEPLOYMENT-INCIDENT-001: the production API has had no healthy deployment since 2026-12-05T18:58Z. Every boot is refused by the release-authority guard because Stage C is not active. Railway auto-deployed main without a health gate. Production held no database backups. The identity projection worker ran on an owner-level credential. No monitor detected the outage.
- The founder decided D-4 on 2026-12-08. FG-C1-PRODUCTION-ACCEPTANCE-OPERATIONS-001 moves from `blocked` to `next_sequence` under Freeze Law criterion (1), with criterion (3) supporting. Criterion (2) is not claimed.
- Scope is engineering, documentation and synthetic verification only:
  - incident registration and the production API smoke repair;
  - Stage C1 artifact provenance;
  - Stage C2 replay register and independent anchor;
  - dedicated migrator and restricted runtime architecture;
  - restricted worker identity and availability monitoring;
  - independent backup and restore procedures.
- Every production activation still needs its own founder authorization: elevated credentials, data extraction or restore, migrations, bootstrap, credential or role changes, deployments, rollbacks, Auth0 changes and procurement.
- Gaps:
  - C1-GAP-0013 and C1-GAP-0014 become AUTHORIZED and stay P0 security blockers.
  - New AUTHORIZED gaps: C1-GAP-0035 (worker owner credential and stale unattested image; contained), C1-GAP-0036 (backups, restore proof, independent backup and schedule capacity), C1-GAP-0037 (availability monitoring and the smoke false green), C1-GAP-0038 (FORCE RLS on two delivery tables, defense in depth) and C1-GAP-0039 (engagement_id index, performance).
  - The trust_* text/varchar drift is a benign representation difference, recorded only.
- Distinctions are preserved: implemented, contained, synthetically verified, production verified and operationally accepted. No gap closes on synthetic evidence or because a service was stopped.
- No other proposed directive is authorized. I-4 stays NOT AUTHORIZED.

The commercial gate stays NO_GO. Production stays NOT_VERIFIED.

**Reconciled 2026-12-10 (HEAD 679484e89 — FG-C1-PRODUCTION-ACCEPTANCE-OPERATIONS-001 Stage C2.3 amendment).** Effective only on the founder-approved merge. Authority-only change: no runtime, migration, contract, dependency or workflow change.

- The D-4 scope named Stage C2 "provider contracts, synthetic adapters and adversarial tests". C2.1 (#982) and C2.2 (#983) shipped under that wording. Stage C2.3 adds a real SDK dependency, real-provider adapters and migrator wiring, which the wording does not name, so the founder direction of 2026-12-10 (FG-PRODUCTION-RELEASE-AUTHORITY-001C2.3) is recorded as an amendment to the existing entry. No new directive is created.
- Authorized engineering, as separate bounded draft PRs:
  - C2.3A: DynamoDB and S3 Object Lock-compatible adapters for the existing `ReplayRegister` and `RecoveryAnchor` contracts; one reviewed, pinned boto3 dependency isolated from the API request path; non-applied Terraform specifications with synthetic identifiers.
  - C2.3B: the existing release authorities wired into the canonical schema migrator, with synthetic end-to-end, recovery, mutation and PostgreSQL 16 and 18 verification on disposable databases.
- C2.3C is NOT authorized: AWS procurement or account creation, IAM provisioning, table or bucket creation, Terraform apply, real-service testing, retention activation and any production execution.
- Freeze Law criteria (1) and (3) as for D-4: the production API stays refused until Stage C is active.
- No gap changes status. C1-GAP-0013 and C1-GAP-0014 stay P0 security blockers. I-4 stays NOT AUTHORIZED.

The commercial gate stays NO_GO. Production stays NOT_VERIFIED.

**Reconciled 2026-12-10 (HEAD 17af865f7 — FG-C1-PRODUCTION-ACCEPTANCE-OPERATIONS-001 Stage C2.3B closeout amendment).** Effective only on the founder-approved merge. Authority-only change: no runtime, migration, contract, dependency or workflow change.

- The C2.3B engineering review of PR #987 (weighted score 9.60, disposition BLOCKED) found three deficiencies outside the existing scope:
  - **D8:** execution attestations are not retained in the ledger.
  - **D9:** the AWS SDK ships in the image shared by the API and the migrator.
  - **D10:** Terraform is not statically validated.
- The founder direction of 2026-12-10 is recorded as an amendment to the existing D-4 entry. PR #987 merged on 2026-12-11 as `49aa822e0` without D8 or D9, so both are implemented in one follow-up bounded draft PR. That PR also carries the C2.3B §12 corrections (interrupted-bootstrap recovery gating and pre-ledger recovery classification):
  - **D8:** one additive migration, allocated 0219 (verified free on main and in every open pull request on 2026-12-10 and again on 2026-12-11), creating an append-only `fg_release_authority.execution_attestations`, plus historical verification. Historical migrations are unchanged.
  - **D9:** a dedicated migrator image and migrator-only SDK profile, built and verified but not published, deployed or activated. Railway configuration is unchanged. The API image built from main after merge no longer contains the SDK.
  - **D10:** non-mutating Terraform static validation only.
- Not authorized: executing 0219 or any migration in production, production image deployment or migrator activation, Railway configuration changes, AWS provisioning or real-service testing (C2.3C), and credential or role changes.
- No gap changes status. C1-GAP-0013 and C1-GAP-0014 stay P0 security blockers. I-4 stays NOT AUTHORIZED.

The commercial gate stays NO_GO. Production stays NOT_VERIFIED.


**Reconciled 2026-12-12 (HEAD 56056c8cf — FG-C1-D10-CLOSEOUT-PARALLEL-AUTHORITY-001).** Effective only on the founder-approved merge. Authority-only change: no runtime, migration, contract, dependency, workflow or production configuration change.

- **C2.3B:** the closeout merged as #989 (`56056c8cf`, tree equal to the reviewed candidate).
  - **D10 closed.** The founder ran the static validation offline on that commit: `init` and `validate` both exit 0, and the provider lock was unchanged. This proves the provider package's integrity against the committed lock, not publisher signature authenticity. A17 PASS. This is not AWS verification.
  - **Engineering disposition: 9.655, FAIL against 9.7.** D10 was never a scored deduction. There is no veto and no open defect. The remaining deductions are residual design limitations; correcting them needs a separate founder authorization (`docs/security/FG_PRODUCTION_RELEASE_AUTHORITY_001C2_3B.md` §16.7).
- **Execution lanes** (`roadmap_authority.yaml` `execution_lanes`):
  - Lane A: production recovery (C1-01, D-4).
  - Lane B: Customer One engineering on isolated synthetic environments.
  - The lanes run in parallel. The planning preference is 70% Lane B and 30% Lane A, and production security incidents take priority over both. Speculative infrastructure expansion is frozen.
- **I-4 FG-C1-CUSTOMER-REMEDIATION-LOOP-001** (C1-GAP-0005) enters `next_sequence` for **local synthetic implementation only**.
  - The program's selection rule still treats it as dependency-blocked, because C1-GAP-0002 is not independently accepted. Its merge therefore waits on that acceptance decision; the gate is not waived.
  - Production activation waits on Lane A, the production BFF credential check and V-2/C1-09.
- **Ledger reconciliation:**
  - I-2 (#966) and I-3 (#970, #974) are merged and recorded as INDEPENDENT_VALIDATION_PENDING; none is closed.
  - #970 and #974 merged while their merge precondition A33 was recorded unresolved. This merge-process deviation is recorded, not waived. Every later implementation PR must evidence its merge preconditions before merge.
- No other proposed directive is authorized. C1-GAP-0013 and C1-GAP-0014 stay P0 security blockers. C2.3C stays NOT AUTHORIZED.

The commercial gate stays NO_GO. Production stays NOT_VERIFIED. Provider operational acceptance stays NOT_VERIFIED.

**Reconciled 2026-12-12 (HEAD 35aba28ef — FG-C1-POST-I4-MERGE-RECONCILIATION-001).** Effective only on the founder-approved merge. Authority-only change: no runtime, migration, contract, dependency, workflow or production configuration change.

- **Merged:** #993 (`f5881ee7c`) recorded the scoped C1-GAP-0002 acceptance (FDR-C1-GAP-0002-I1) and authorized I-14. #992 (`35aba28ef`, tree equal to its CI-verified head) merged I-4 on the founder's instruction.
- **C1-GAP-0005:** PR_OPEN → INDEPENDENT_VALIDATION_PENDING, an existing lifecycle state, as the I-4 authority entry and the I-1, I-2 and I-3 precedent require. Independent acceptance is NOT_STARTED and is not expected to begin before the I-4 engineering closeout meets 9.700.
- **Engineering acceptance NOT MET:** 9.640 against the mandatory 9.700; the functional and testing floors are not met (no customer evidence file attachment, no recorded synthetic browser walkthrough).
- **Deviations recorded, none ratified:**
  - FG-C1-I4-MERGE-DEVIATION-001: merge below the engineering acceptance bar with no recorded exception (as with C2.3B at 9.655).
  - FG-C1-I4-MERGE-DEVIATION-002: the #992 description was not updated to evidence its merge precondition before the merge.
  - FG-C1-I4-MERGE-DEVIATION-003: the merge auto-built the portal and console to Vercel production. The remediation panels are live; their core routes are in no recorded production core deployment, so they fail closed. The Lane B statement that a merge is not a production activation holds for core but not for the Vercel frontends.
- RF-002 and the A33 deviation stay separate historical matters, preserved and not waived.
- Production activation prerequisites for I-4 are unchanged: Lane A C1-01, the production BFF credential check, I-14 (RF-001) and V-2/C1-09.
- **Founder decisions (FDR-C1-POST-I4-RECON):** D-1 approved (C1-GAP-0005 to INDEPENDENT_VALIDATION_PENDING). D-2: the 9.640 merge stays a recorded deviation; no exception to the 9.700 standard. D-3: deviations 002 and 003 acknowledged, not ratified, remediated or closed. D-4 and D-5: a read-only frontend deployment review and a read-only Railway development migration check are prepared separately; no Vercel or Railway change is authorized. D-6 and D-7: I-4.1 authorized. D-8: program test coverage correction.
- **I-4.1 FG-C1-CUSTOMER-REMEDIATION-CLOSEOUT-001** enters `next_sequence` (Lane B, local synthetic only): customer evidence file attachments through the canonical artifact authority, verifier access, migration 0221 with FORCE RLS on `fa_artifacts` only, panel verification and a reusable browser harness (V-2 not complete). Authorized, not implemented; it closes only on the founder's 16-item completion checklist.
- **Program test coverage:** `tests/tools/test_customer_one_program.py` is classified `contract`, so the program authority tests run in the required fg-fast PR gate. Before this, they ran only in the full suite, which pull requests trigger only for `tools/testing/policy/**`; #991 and #993 therefore merged with them failing.
- **Open blockers and verification limitations (not closed by this reconciliation):**
  - I-4 engineering acceptance 9.640 and C2.3B 9.655, both below 9.700.
  - Production frontend promotion: Vercel builds production on merge; governance coverage incomplete.
  - Durable artifact storage: SYSTEM.md says S3 in production, the implementation writes to the local filesystem.
  - Main full-suite status NOT_VERIFIED for `35aba28ef`; targeted passes do not establish a clean full suite.
  - Railway development migration 0220 state unknown.
  - Independent and commercial acceptance outstanding.

The commercial gate stays NO_GO. Production stays NOT_VERIFIED.


### 2026-12-13 — Parallel campaign final records reconciliation (REPAIR)

Effective only on the founder-approved merge of this bounded records repair.
Original authorization snapshots and deviations above remain historical facts.

- I-14/#995 (`2ed38aec8`) completed local engineering at 9.730; required/full CI,20/20 projection mutations and140 postmerge tests passed. RF-001 production remediation remains NOT_VERIFIED.
- I-4.1/#996 (`8b84c0eba`, tree `c78f8b7`) completed local engineering. Fresh-context read-only reviewer `/root/independent_i41_review`, who did not implement it, independently accepted the local synthetic scope at exact9.700 at2026-12-13T22:52:15Z. Every floor met; no identified in-scope technical veto. Required/full CI, PG16/18, actual browser and postmerge evidence are source-bound.
- #996 merged at21:24:36Z, before that review. FG-C1-I41-MERGE-DEVIATION-001 is recorded and not ratified; postmerge acceptance is not backdated. Original I-4 score9.640 and its three deviations remain unchanged.
- The existing ACCEPTED lifecycle is used for C1-GAP-0005 only for independently verified local synthetic engineering. Production acceptance remains NOT_STARTED. Completed implementation authorities move out of executable next_sequence without authorizing another feature.
- O-1 and O-2 completion evidence is reused, including O-2's founder-attestation limitation. O-3 domain continuity and staging of the observed three #996 builds are VERIFIED: provider readySubstate=STAGED, autoAssignCustomDomains=false and actual production alias mappings to baselines. aliasAssigned=true describes generated branch alias assignment, not production promotion. This is not production application acceptance or a future enforcement guarantee. D-5 remains OPERATOR_ACTION_REQUIRED.
- No new capability is authorized. The existing offline CUSTOMER-ZERO-RUN3-HUMAN-COST-REVIEW-001 remains authorized, without spending; the selector's I-7 proposal remains PROPOSED and requires founder authorization. Do not begin either assignment as part of this reconciliation. C2.3C stays NOT_AUTHORIZED; all production activation gates remain.

The independent scorecard,16-item dispositions, limits and evidence references are in `docs/audits/FG_C1_PARALLEL_CAMPAIGN_FINAL_RECONCILIATION_003.md`. Customer One NO_GO; production NOT_VERIFIED.


**Authorization proposed 2026-12-14 — FG-C1-C23B-ENGINEERING-ACCEPTANCE-CORRECTION-001.**
Effective only on explicit founder review and merge of the authorization PR,
required CI and merged-main checker ALLOW (F1); preparation is not effective
authority. The canonical `roadmap_authority.yaml` entry records NEW scope,
not REPAIR, beyond the ONE D8/D9 follow-up consumed by #989. Freeze Law
criteria (1) and (3): the C23B engineering gate remains unmet, and bounded
source/orchestration isolation reduces the inspection surface with measured
import/image inventories and focused regression evidence.

The follow-up is limited to proven migrator-only source exclusion from the
API image and cohesive attestation/retention extraction, including the
existing migrator COPY closure. Provider construction stays isolated. No
ORM/provider/trust/recovery redesign, checkpointing, generator, dependency,
contract, schema, migration, workflow, infrastructure or deployment config
change. Existing required approved-PR CI replay only may use positively
verified disposable isolated synthetic PG16/18 services, test credentials and
existing infrastructure. No local, operational or E1 migration authority;
backup/copy/decrypt/restore require separate explicit founder F2/F3 approval.

Root must release a separate implementation worktree after F1. At most one
authorization and one implementation PR; disclosure review before publication;
no automatic merge. Implementation acceptance requires exact commit/tree,
required CI, fresh independent non-implementer review BEFORE founder merge,
weighted >=9.700 with unchanged eight weights/floors, every floor met and no
veto. Records carry no invented runtime score. Historical C23B 9.655 FAIL,
I-4 9.640/deviations and #996 postmerge chronology remain unchanged. No gap
closes. Production NOT_VERIFIED; Customer One NO_GO; C2.3C NOT AUTHORIZED.
This protects compounding release/evidence integrity without a new commercial
activation claim.

**Reconciled 2026-12-14 (HEAD 798aff955 — FG-C1-C23B-POSTMERGE-ASSURANCE-REPAIR-001, REPAIR class).** Effective only on the founder-approved merge. Tests, policy mapping and records only: no runtime, migration, workflow, infrastructure or deployment change.

- **#1002** (C2.3B bounded source/orchestration correction) merged at 2026-12-14T21:20:14Z as `798aff955`; its tree equals the CI-verified candidate.
- **Independent review: postmerge engineering acceptance at 9.720.** Floors met, no technical veto. The review started in the merge second and completed at 21:26:59Z.
- **Deviation:** the premerge independent-review precondition was not met. FG-C1-C23B-MERGE-DEVIATION-001 is recorded and not ratified, like the #996 precedent.
- **Postmerge deficiencies repaired by this follow-up:**
  - four mypy-gate errors;
  - an unpinned `execution_attestation_missing` refusal;
  - a missing invariant mapping for `api/release_attestation_commands.py`.
- **Worker image:** the identity worker deploys from `admin_gateway/Dockerfile` and still carries the migrator-only modules. This is unchanged and not a regression; exclusion is deferred to separate authority.
- **C2.3B closure stays HOLD** until this repair passes its own premerge independent acceptance. The historical 9.655 FAIL is preserved.

Production NOT_VERIFIED; Customer One NO_GO; C2.3C NOT AUTHORIZED.

**Reconciled 2026-12-15 (HEAD 0ea84728e — FG-C1-C23B-FINAL-ACCEPTANCE-RECONCILIATION-001, REPAIR class).** Effective only on the founder-approved merge. Records and governance tests only.

- **#1003** (postmerge assurance repair) merged at 2026-12-15T10:54:14Z as `0ea84728e`. Its tree `58ea759c` equals the independently reviewed candidate `eb3f75c56`.
- **Independent review of #1003: premerge engineering acceptance at exactly 9.7375.** Floors met, no technical veto; the review (04:12:48Z–04:16:03Z) completed before the merge.
- **Authorization timing deficiency:** #1003's required CI ran the synthetic PostgreSQL 16/18 replay at 03:30–03:44Z, before the founder approval arrived. The targets were disposable CI service containers; that is safety evidence, not prior authorization. Recorded, not backdated, not ratified.
- **Canonical change:** the consumed FG-C1-C23B-ENGINEERING-ACCEPTANCE-CORRECTION-001 authorization moves from `next_sequence` to `completed`. The checker had still returned AUTHORIZED for it.
- **C2.3B technical engineering acceptance (synthetic scope): reconciled** from two separately scored candidates (#1002 postmerge 9.720; #1003 premerge 9.7375). The scores are not combined.
- **Preserved:** the historical 9.655 FAIL, FG-C1-C23B-MERGE-DEVIATION-001 and the identity-worker packaging correction. No deviation is ratified.
- **Not changed:** production acceptance. C1-GAP-0013/0014 stay open under FG-C1-PRODUCTION-ACCEPTANCE-OPERATIONS-001 (Lane A).

Production NOT_VERIFIED; Customer One NO_GO; C2.3C NOT AUTHORIZED.

**Reconciled 2026-12-15 (HEAD e2ae2146a — FDR-C1-SINGLE-FOUNDER-CONTROL-001, founder decisions D-G1, D-G4 and D-2).** Effective only on the founder-approved merge. Records and governance tests only: no runtime, migration, workflow, infrastructure or deployment change.

- **Authority:** a founder-recorded amendment to the existing D-4 entry FG-C1-PRODUCTION-ACCEPTANCE-OPERATIONS-001, the same mechanism as the Stage C2.3 amendment. It is not REPAIR and not a new directive.
- **Single-founder control (D-G1, E1 SYNTHETIC only):** FrostGate has one human; AI agents are not independent human custody. Technical compensating controls are recorded: separate least-privilege admin identities, hardware-backed authentication where available, a separate backup failure domain, encrypted off-site backups, offline recovery-key storage, retention protection, hash-bound verification evidence, non-implementing technical reviewers and automated recovery validation. Technical separation is not human independence, and independent human custody and review are not claimed.
- **Residual risks on C1-GAP-0036:** SF-R1 sole insider, SF-R2 founder incapacity, SF-R3 shared ultimate identity and control, SF-R4 self-commissioned review. The gap's acceptance criteria are unchanged. Re-evaluation triggers: a customer contract or DPA term, a regulator, SOC 2 or ISO assurance, an insurer, OFFER B or another commercial scope change. A separate custody assurance decision comes before any production extraction.
- **E1 synthetic source migration exception (D-G4):** existing canonical migrations only, applied to one positively verified empty, disposable, nonproduction PostgreSQL with synthetic data, test credentials and the approved F2 ceilings, followed by controlled teardown. Nothing runs before this amendment is effective and the target is verified. It does not authorize backup transfer, decryption, restore, production migration or restored-copy rehearsal. F3-STATE-PROOF and F3-EXECUTION stay separate.
- **D-2:** CUSTOMER-ZERO-ACCEPT-001 is retained as mandatory for every offer; there is no OFFER A exemption (see the §9 note). D-1 is not recorded here.

No gap closes. Production NOT_VERIFIED; Customer One NO_GO; C2.3C NOT AUTHORIZED.

**Reconciled 2026-12-22 (HEAD ee34eda24 — FDR-C1-OUTCOME-GAPS-001, founder registration decision).** Effective only on the founder-approved merge. Records and governance tests only.

- **Registered** (status TRIAGED, no assigned directive, placed in `unscheduled_gaps`):
  - C1-GAP-0040 (P1): client outcome measurement (baseline, improvement indicators, evidence-backed outcomes, satisfaction and willingness to recommend, verified vs estimated).
  - C1-GAP-0041 (P1): verified remediation retesting (linked evidence, objective retest criteria, independent verification, evidence-based closure, reopen on failure, preserved history). Existing I-4/I-4.1 capability (C1-GAP-0005) is mapped first.
  - C1-GAP-0042 (P0 commercial readiness): pilot delivery economics measured in Customer Zero before the D-1 price decision; missing inputs recorded as missing.
- **Activation:** each is required before commercial activation but may be met through an approved, controlled manual process. Full automation is not a launch prerequisite; C1-GAP-0040 automation is deferred to C1-11.
- **Not changed:** `next_sequence`, every proposed directive, production gates, D-1. No implementation, production operation or commercial activation is authorized.

Production NOT_VERIFIED; Customer One NO_GO.

**Reconciled 2026-12-23 (HEAD d41db4949 — FG-C1-PRODUCTION-ACCEPTANCE-OPERATIONS-001 Stage C2.3C TEST-scope amendment).** Effective only on the founder-approved merge. Authority-only change: no runtime, migration, contract, dependency, workflow or infrastructure change.

- The founder authorized Stage C2.3C for a disposable test scope (reference `FG-PRODUCTION-RELEASE-AUTHORITY-001C2.3C/TEST-20261223`; decisions D-C1 to D-C10 accepted as recommended; acceptance receipt seal `edd000ec…70f0`, an agent transcription bound by hash). This is recorded as an amendment to the existing D-4 entry, not a new directive.
- **Scope:** one disposable environment, `c23c-test`, never production, in phases C-0 to C-5. Each phase starts only after the previous one passes, and any failure stops it. Every step that changes AWS, including agent test writes, runs only while the founder is present. Every AWS session uses founder-issued temporary credentials only, with no permanent keys.
  - **C-0:** two new member accounts (register and anchor) under AWS Organizations, created by the founder, in us-east-1, with MFA on the management login.
  - **C-1:** reviewed operator roles and a test migrator role, applied by the founder.
  - **C-2:** provider publisher signature verified by the founder, then an agent runs offline init, validate and plan; the founder reviews the plan.
  - **C-3:** the founder applies the reviewed plan (no agent runs apply), with GOVERNANCE retention of 1 day and local sealed state.
  - **C-4:** real-service conformance, negative-permission, latency, error-rate and cost verification with synthetic records only.
  - **C-5:** sealed evidence; the test stack is kept, and any teardown needs its own founder authorization.
- **Spending ceiling:** notification budgets of 10 USD per month per account. Any notification stops C2.3C.
- **Not authorized:** COMPLIANCE retention, any production environment, production migrator wiring or activation, production credential or role changes, API restoration, Stage C3 to C5, production data, other spending, customer managed keys, CloudTrail data events and remote state backends.
- Earlier "C2.3C NOT AUTHORIZED" statements in completed and closure records are history; for the `c23c-test` scope the D-4 amendment governs.
- No gap changes status. C1-GAP-0013 and C1-GAP-0014 stay P0 security blockers.

Production NOT_VERIFIED; Customer One NO_GO. Successful C2.3C is not production release authorization.

**Reconciled 2026-12-23 (HEAD 98adddd71 — FG-C1-E1-SOURCE-INSTANCE-DEVIATION-001, records only).** Effective only on the founder-approved merge. No runtime, migration, contract, dependency, workflow or infrastructure change.

- The D-G4 E1 synthetic source exception names ONE disposable source instance. Three were created:
  - **Instance 1** was created 2026-12-17, exited in the 2026-12-18 host reboot, and was restarted 2026-12-22 with a fresh empty database (the requalification proof cites the PILLOW directive; no founder choice is recorded). It spanned three authorization windows, the last 22:14:10Z to 23:44:10Z, and was used in run `e1-20261222T221424Z`, which failed at founder decryption.
  - **Instance 2** was created 2026-12-23 on the founder's instruction to set up one new container. Its checks ran, but it never received QUALIFIED status, because its data directory setting differed. It was removed before instance 3 was created, 41.31 seconds later.
  - **Instance 3** was created by the agent **without a further founder instruction**; that recreation is part of the deviation. The agent states that it reported this in its next reply; no contemporaneous sealed record exists. The founder later authorized run `e1-20261223T140529Z` against its sealed state proof.
- **Restore rehearsal (agent deviation):** before run 2 the agent rehearsed the restore on two throwaway, networkless PostgreSQL containers with synthetic data, **without founder authorization**. The exception excludes restored-copy rehearsal. The run-1 loader test was founder-authorized and is not a deviation.
- All three were empty, isolated and within the F2 resource ceilings, with synthetic data and no new spending. Execution windows stayed within 5400 seconds, but instance lifetimes did not. Whether that ceiling applies to lifetime is an open question, and no compliance is claimed.
- Recorded on the D-4 entry as a deviation, **not ratified**, bound to 10 named seal digests of the private evidence (two seals created on 2026-12-23 over existing files, one of which covers an agent note written at sealing time). The exception text is unchanged. Any further E1 source instance needs an amended exception or a recorded founder exception decision first.
- No gap changes status; C1-GAP-0036 acceptance criteria are unchanged. Synthetic E1 evidence is not production recovery acceptance.

Production NOT_VERIFIED; Customer One NO_GO.

**Reconciled 2026-12-23 (HEAD 832452c99 — FG-C1-PRODUCTION-ACCEPTANCE-OPERATIONS-001 Engineering account amendment).** Effective only on the founder-approved merge. Authority-only change: no runtime, migration, contract, dependency, workflow or infrastructure change.

- The founder directed one engineering account where an agent can make the needed AWS changes without the founder doing them (reference `FG-C1-ENGINEERING-ACCOUNT-20261223`). Decisions D-E1 to D-E8 are in the sealed request (seal `4de42e1f…d1f7`, acceptance receipt `3960d7f2…c9ed`). After an independent NO_GO review, the founder accepted corrections D-E3a, D-E4a, D-E5a, D-E6a and D-E8a (seal `7902cb31…64b4`, acceptance receipt `5bca38e2…ae62`). Both receipts are agent transcriptions bound by hash. This is recorded as an amendment to the existing D-4 entry, after the C2.3C one, not a new directive.
- **Scope:** ONE extra member account, `engineering`, created by the founder in the founder-present C-0 session, in its own organizational unit. Inside it only, an agent may plan and apply changes, including terraform apply, without the founder present.
  - **Access:** a dedicated IAM Identity Center user for the agent, never the founder's user, whose only assignment is AdministratorAccess on this account, bounded by the guardrails. Each sign-in is approved by the founder; the sign-in and role sessions are each at most 4 hours. No IAM users, access keys or permanent credentials.
  - **Prerequisites before the first agent sign-in, all founder actions after non-implementer review:** Identity Center and the SCP and RCP policy types enabled; service control policies (region, IAM users and keys, identity providers, Identity Center roles, leaving the organization, the organization trail, budgets, account and billing settings, S3 public access, purchase commitments, and no role assumption or data access outside the account); a resource control policy limiting access to principals inside the organization; an organization CloudTrail trail of management events, with logs held in the management account; S3 account-level Block Public Access; the budgets.
  - **Spending ceiling:** notification budgets held in the management account: 10 USD per month for the engineering account and 10 USD per month for the trail log storage. Any notification stops agent work there, and the founder then suspends agent access.
  - **Suspension:** the founder attaches a deny-all SCP to the engineering organizational unit.
  - **Data:** no production or customer data, credentials or secrets.
- **Residual risk:** resources an agent creates can keep acting after a session ends until the founder suspends access and removes them. The controls are compensating controls, not independent human custody.
- **Unchanged:** the C2.3C rules for the `c23c-test` register and anchor accounts. Work reaches them only as reviewed Terraform under the C2.3C phases, with the founder present. Engineering work is never acceptance evidence.
- **Not authorized:** agent AWS changes outside the engineering account, cross-account access from it, any production environment, production activation, API restoration, Stage C3 to C5 and other spending.
- No gap changes status.

Production NOT_VERIFIED; Customer One NO_GO. The engineering account is never acceptance evidence and never production.

