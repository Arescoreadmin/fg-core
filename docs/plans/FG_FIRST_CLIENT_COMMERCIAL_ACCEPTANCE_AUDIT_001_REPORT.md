# FG-FIRST-CLIENT-COMMERCIAL-ACCEPTANCE-AUDIT-001 — Audit Report

**Program:** FG-CUSTOMER-ONE-001 · **Milestone:** C1-02 · **Class:** read-only discovery and synthetic validation
**Baseline:** `main` at `803771b3dacd7ee9066c9b2540f3ef972f4e1d04` (#958 merged 2026-12-03T20:44:48Z)
**Executed:** 2026-12-03 · **Authorization check:** `check_customer_one_roadmap.py --work-item FG-FIRST-CLIENT-COMMERCIAL-ACCEPTANCE-AUDIT-001` → AUTHORIZED (rc 0)
**Register:** `customer_one/customer_one_gap_register.json` (26 gaps, `audit_status: AUDITED`), validated by `check_customer_one_program.py --base origin/main` (rc 0)
**Restricted evidence:** `~/Projects/frostgate-audits/FG-FIRST-CLIENT-COMMERCIAL-ACCEPTANCE-AUDIT-001/20261203T205159Z/` (`SHA256SUMS`), cited below as `AUDIT_EVIDENCE/`
**Commercial gate:** **NO_GO** (unchanged; founder-only gate)

This audit did not access production or `~/Projects/fg-revenue-ops`. It made no change to application behavior or merged authority. Nothing in it authorizes implementation.

---

## 1. Executive summary

### 1.1 How close is FrostGate to the full first-client experience?

**Not close enough to sell the full Field Assessment as defined by the Customer One north star.**

The strongest parts are real and proven in execution:
- **Evidence truthfulness:** custody, provenance and tamper detection work.
- **Report honesty:** reports carry truthful markings, disclose coverage limitations and never claim 100%.
- **Release controls:** independent human QA works, and the result truth gate refuses synthetic or tampered evidence.
- **Isolation:** tenant and engagement isolation hold in synthetic tests.

The customer experience around that core has five weaknesses:
- **Portal:** read-only and leaks unreleased content.
- **Delivery:** cannot be completed through the platform.
- **Assessment content:** stops at automated Microsoft 365 and external-surface collection.
- **Report:** omits the assessor-led half of the assessment and attaches compliance mappings not derived from evidence.

Production cannot issue any report until the existing production gates and Vault Transit are in place.

| Dimension | Evidence-backed measure | Mandatory blockers |
|---|---|---|
| Field Assessment domains | 0/25 effective; 12/25 partially effective; 7 not verified; 5 not implemented; 1 ineffective | C1-GAP-0011 |
| Customer portal | 0/20 effective; 10 partially effective; 4 not verified; 4 not implemented; 2 ineffective | C1-GAP-0002 (P0), 0004, 0005, 0018 |
| Report deliverables | 0/7 effective; 3 partially implemented; 1 defective; 1 unverified; 2 missing | C1-GAP-0001 (P0), 0006–0010 |
| Production security | 1/4 FG_RESULT_TRUTH_GATE production gates recorded attestable; containment, Stage C and Vault unproven | C1-GAP-0013/0014/0015 (P0) |

### 1.2 Answers to the fourteen executive questions

1. **How close?**
   - The core engine is integrated and honest.
   - The customer-facing experience and deliverable package are incomplete.
   - Production issuance is blocked.
   - The bounded engineering work is estimated at 72–117 engineer-days (low confidence), plus founder production and commercial actions (§8).
2. **Already verified (local synthetic execution, not production):**
   - Engagement creation.
   - 6 of 12 collectors through production bridges.
   - Evidence custody, provenance and tamper detection.
   - Finding reconciliation (14 = 14).
   - Truthful PDF rendering.
   - Independent named-human QA and QA rejection.
   - Fail-closed qualification and delivery on synthetic data.
   - Draft-report denial for customers.
   - Cross-tenant and cross-engagement denial.
   - Portal browser read journey (development login).
   - Byte-exact PDF relay through the portal proxy.
   - Release-lane PostgreSQL tests in CI (11/11).
3. **Needs only acceptance testing:**
   - Positive release path without injected decisions (C1-GAP-0012).
   - Named-user OIDC journey, mobile and accessibility (C1-GAP-0018).
   - Evidence verification package (RD-05).
   - Operational runbooks (C1-GAP-0021).
   - Production gates (C1-GAP-0013).
4. **Genuinely needs implementation:**
   - Customer release boundary (C1-GAP-0002).
   - Domain and compliance mapping authority (C1-GAP-0001, 0010).
   - Portal governed delivery (C1-GAP-0003).
   - Customer input workflows (C1-GAP-0004).
   - Customer remediation loop (C1-GAP-0005).
   - Report field completeness and executive intelligence (C1-GAP-0006, 0007, 0008, 0025).
   - Seven-deliverable package (C1-GAP-0009).
   - Domain and control catalog after the founder decides scope (C1-GAP-0011).
   - Operator console completeness (C1-GAP-0026).
5. **Confirmed P0 and P1 gaps:**
   - **P0:** C1-GAP-0001, 0002, 0013, 0014, 0015.
   - **P1:** C1-GAP-0003 to 0012, 0016, 0017, 0018, 0021, 0026 (§6).
6. **What prevents secure customer portal access:**
   - The portal exposes unreleased findings and internal records (P0, C1-GAP-0002).
   - Customer role authorization is defective (C1-GAP-0005).
   - The named-user OIDC path is unproven in a browser (C1-GAP-0018).
   - Production auth and portal runbooks are unexecuted (PRODAUTH-RUN-001, PORTAL-RUN-001).
   - Production containment is unverified (C1-GAP-0014).
7. **What prevents exceptional verified report delivery:**
   - Domain scoring and compliance mappings are not evidence-derived (P0, C1-GAP-0001).
   - Questionnaire, interview, document and control-matrix content is missing (C1-GAP-0006).
   - Executive questions are unanswered (C1-GAP-0007).
   - Technical finding fields are missing (C1-GAP-0008).
   - There is no single-snapshot package and no presentation (C1-GAP-0009).
   - Portal delivery returns 501 (C1-GAP-0003).
   - Production Vault Transit is absent (C1-GAP-0015).
8. **Production requirements still blocked:**
   - PRODUCTION_SCHEMA_AND_RLS, CANONICAL_ASSESSMENT_PROOF and DURABLE_EXECUTION_AND_RECOVERY.
   - Deployment containment, Stage C and runtime credential separation.
   - SECURITY DEFINER, actor attribution, and billing and subscription RLS.
   - Vault Transit.
   - CUSTOMER-ZERO-TRUST-003 and ACCEPT-001 (OFFER B; see C1-GAP-0016).
9. **Shortest safe sequence:** §8.2.
10. **Estimated effort:**
    - Full P0/P1 engineering: 72–117 engineer-days.
    - Reduced first-client path: about 44–70 engineer-days.
    - Production and commercial work is founder or operator time and cannot be estimated from the repository.
11. **Parallel work:** three engineering lanes plus a founder lane (§8.3).
12. **Founder decisions and costs:** §9. Each production item needs a founder decision, and Vault hosting incurs cost. No cost was incurred by this audit.
13. **Next proposed implementation directive:** **FG-C1-PORTAL-RELEASE-BOUNDARY-001** (C1-GAP-0002).
    - It is a P0 security blocker with no dependencies, estimated at 3–5 days.
    - It is the highest-ranked engineering gap after the founder/operator production items in deterministic selection (`AUDIT_EVIDENCE/matrices/proposed_selection_order.txt`).
    - It is a proposal only.
14. **Evidence that establishes commercial GO:** §10.

---

## 2. Source authority and historical reconciliation

| Item | Verified value | Evidence |
|---|---|---|
| Baseline | `803771b3d` = `origin/main` = #958 merge commit | `gh api pulls/958` (merged=true) |
| Merged PRs | #956 `d85a36888`, #957 `fead993e9`, #958 `803771b3d` | GitHub metadata |
| Authority | audit in `next_sequence`, AUTHORIZED | validator rc 0 |
| Integrity | `docs/audits/Audit_11_18_2026` SHA-256 `5a0c7079…cedd0` unchanged; migration 0214 `398879de…2e53` unchanged | `sha256sum` |
| Run 47184553201 | `frostgate-release-images`, head `fead993e99cbe7512a92c4c982b85c117efc0ca2`, event push, branch main, conclusion success (Release Gate 19:24:03–19:47:34Z; Build and Push Images success) | `gh run view` |
| Release-lane PostgreSQL proof | release-gate artifact `fg-dbverify-20261203194536-e5a2cf43.postgres-tests.xml`: 11 tests in `tests.postgres`, 0 failures, 0 errors, 0 skipped; per-run project `fg-dbverify-20261203194536-e5a2cf43`; owner marker released | `AUDIT_EVIDENCE/evidence/run_47184553201_release_gate/` |

**Reconciliation:**
- The registration evidence recorded run 47184553201 as "in progress". It is now recorded as completed and successful, with release-specific PostgreSQL execution evidence. This was done by appending a resolution entry in `customer_one_program.yaml` (C1-00 `resolved_items`) and `EV-AUD-0000`. The original registration text is preserved, not rewritten.
- **Limitation:** the release lane runs only `tests/postgres` (11 cases). Broader PostgreSQL coverage is in the migrations-replay CI job, which this audit did not rerun.
- **Artifact review (no secret exposure):** the release-gate artifact bundle includes tracked historical T5 exports (`G1_railway_variables.txt`, `G1_vercel_portal_vars.json`). This audit confirmed they contain variable names only. No values were printed.

**Authority hygiene (C1-GAP-0023):** `next_sequence` still lists three items as NEXT although their PRs have merged:
- MSP-003 (#877);
- MSP-007 (#892);
- FG-ASSESSMENT-CONNECTOR-RLS-001 (#929).

**Authority conflict (C1-GAP-0016):**
- `active_objective.immediate_prerequisite` is CUSTOMER-ZERO-ACCEPT-001.
- The Level-2 OFFER A addendum states that ACCEPT-001 is not required for OFFER A.

---

## 3. Method and execution evidence

| Activity | Result | Evidence |
|---|---|---|
| Route inventory from the built app | 1,277 routes; 122 Field Assessment; 48 customer portal | `evidence/route_inventory.tsv` |
| Data-model inventory | 45 tables, 735 columns (FA, report, portal, remediation) | `evidence/fa_data_model_inventory.json` |
| Playbook/questionnaire inventory | 6 playbooks; 15 observation domains; 28 document classes; 10 interview roles; 41 gates; NIST AI RMF 69 controls | `evidence/fa_playbook_inventory.json` |
| Customer Zero synthetic journey (isolated SQLite, synthetic data) | 16 tests passed; matrix: 12 PASS, 8 SYNTHETIC_EXECUTED, 1 PARTIAL, 4 NOT_TESTED; 11-page PDF | `evidence/cz_journey/` |
| Portal browser acceptance (real core + real Next.js portal on 127.0.0.1, headless Chromium) | 11/11 PASS; 10 screenshots; downloaded PDF byte-intact; processes cleaned up | `evidence/browser/` |
| Portal surface probe (audit-only, outside the repository) | 23 sub-resources read as a customer; 3 writes refused; finding status PATCH 403 | `evidence/portal_surface_probe.json`, `portal_finding_patch_probe.json` |
| Targeted suites | 363 passed, 1 skipped (DELIV-001 NOT_PROVEN in simulation) in 411 s | `evidence/targeted_suites.junit.xml` |
| Report artifact review | PDF text extraction and page images; JSON export structure | `evidence/cz_journey/northstar_report.txt`, `report_export.json`, `page-*.png` |

**Synthetic-only boundary:**
- Every result above is local and synthetic.
- No production requirement is claimed as passed.
- Production-dependent items are recorded as NOT_VERIFIED, NOT_STARTED or BLOCKED.

**Execution environment:**
- Resource guard OK before heavy phases; at most one repository-wide search at a time.
- The only other servers running were pre-existing Docker containers (up 15 days), which were not touched.

---

## 4. Readiness measurement (§17)

Each measure states its numerator, denominator, acceptance definition and evidence. Mandatory blockers are listed separately and are never averaged.

| Dimension | Acceptance definition | Measure | Evidence | Mandatory blockers |
|---|---|---|---|---|
| Field Assessment domain coverage | Domain has controls, collection, evidence and report output verified end to end | **0/25 effective (0%)**; 12/25 partially effective (48%); 7/25 not verified (28%); 5/25 not implemented (20%); 1/25 ineffective (4%) | `matrices/field_assessment_domain_matrix.json` | C1-GAP-0011, 0001 |
| Field completeness (technical finding) | 13 required finding fields rendered in the deliverable | **6/13 fully (46%)**; 8/13 at least partially (62%) | `cz_journey/page-05.png`, C1-GAP-0008 | C1-GAP-0008 |
| Control coverage in deliverable | Catalogued controls with outcome rendered in the customer report | **0/69 NIST AI RMF controls (0%)**; canonical catalog exists for 0/25 domains | `northstar_report.txt` (0 occurrences) | C1-GAP-0006, 0011 |
| Assessor workflow execution | Lifecycle step executed through real routes in the synthetic journey | **20/25 steps executed (80%)** (12 PASS + 8 SYNTHETIC_EXECUTED); 0 reached FINAL/delivery positively | `cz_journey/acceptance_matrix.json` | C1-GAP-0012 |
| Assessor workflow in the console | Operator step available in console UI (static scan) | **8/15 steps (53%)** | A01 stream report | C1-GAP-0026 |
| Customer portal acceptance | Requirement met through the real portal | **0/20 effective**; 10/20 partially effective (50%) | `matrices/portal_workflow_matrix.json` | C1-GAP-0002, 0004, 0005, 0018 |
| Report deliverable completeness | Deliverable generated from one QA-approved snapshot | **0/7 (0%)**; 3 partially implemented, 1 defective, 1 unverified, 2 missing | `matrices/report_deliverable_matrix.json` | C1-GAP-0009, 0001 |
| Evidence integrity | Findings with classified provenance; tamper detected | **14/14 classified** (11 integrity-verified, 1 INVALID detected, 2 MISSING disclosed); **1/1 tamper detected**; source authenticity attested 0/14 | `cz_journey/acceptance_matrix.json` CZ-08 | C1-GAP-0013 (production) |
| Production security | FG_RESULT_TRUTH_GATE production gates proven | **1/4 recorded attestable** (dependency security; not re-verified here); containment 0/1; Stage C not started; Vault 0/1 | Level-2 plan §9 | C1-GAP-0013, 0014, 0015 |
| Operational recovery | Restore drill at current schema; runbooks executed | **0/1** drill at current schema (last 2026-07-30); **0/3** T8/T10/T13 executed; backup tooling unit tests pass | `RUNBOOK_INDEX.md`, `targeted_suites.junit.xml` | C1-GAP-0013, 0021 |
| Commercial operations | L14 commercial P0 items complete | **0/6** per in-repo record dated 2026-11-03 (current state NOT_VERIFIED) | `revenue_first_roadmap_20261103.md` | C1-GAP-0016, 0017 |
| Integrated engagement acceptance | Complete engagement from invitation to remediation through real interfaces | **0/1** complete. The 13 lifecycle stages broke down as follows: 5 executed, 2 executed fail-closed, 3 partial, 3 blocked or not reached (§5, A09) | A09 | C1-GAP-0003, 0004, 0005, 0012 |

---

## 5. Stream reports

Each stream section stands alone. The restricted evidence copies are in `AUDIT_EVIDENCE/streams/`.

### A01 — Field Assessment completeness

**Scope.** Reconcile the 25 proposed domains, fields, controls, questionnaires, templates, interviews, connectors, scanners, evidence and finding types, scoring and compliance mapping against the implementation.

**What exists, in two separate models:**
- **Field Assessment (assessor-led):**
  - 6 versioned playbooks (`services/field_assessment/playbooks.py`): ai_governance, comprehensive, hipaa, soc2, cmmc, iso27001. pci_dss, dora, fedramp and nist_800_171 fall back to comprehensive.
  - Across them: 15 observation domains, 28 document classes, 10 interview roles, 4 required scan sources and 41 blocking gates.
  - One questionnaire framework: NIST AI RMF 1.0, 69 controls (`questionnaire_framework.py`).
  - 12 connectors with production bridges: msgraph, oauth_inventory, oauth_risk, endpoint_inventory (Intune), entra_governance, sharepoint, dns_email, web_headers, network_scan, ai_tool_discovery, ai_data_access_mapping, ai_vendor_governance, plus the external_ai_risk_register runner.
  - Interviews are captured as field observations with `interview_role`; there is no interview table.
- **Tier-1 self-assessment:** 6 domains and 34 seeded questions (migration 0033), not connected to the Field Assessment.

**Trace results:** data model → validation → persistence → API → authorization → operator UI → customer UI → evidence → report.

| Input class | Persisted | API | Operator UI | Customer UI | In report proof/PDF |
|---|---|---|---|---|---|
| Scan results and findings | yes | yes | yes | read (pre-release, see A04) | yes |
| Questionnaire responses (NIST AI RMF) | yes | yes | yes | read-only | **no** |
| Document analyses | yes | yes | yes | read | **no** |
| Interviews (observations with interview_role) | yes | yes | yes | read | **no** (observations counted only) |
| Risk acceptances, exceptions, attestations, governance decisions | yes | yes | partial | read (internal exposure) | **no** |

**Defects:**
- **Domain assignment and scoring (C1-GAP-0001, P0):** findings default to `data_governance`, and health is computed as 100 minus confidence. Bridges omit the domain and map infrastructure findings to NIST AI RMF controls. FGA-025 (#686) implemented the scale inversion and worst-case aggregation as designed; the defect is in the inputs.

**Domain dispositions (25):**
- **Partially effective:**
  - Business governance (AI-scoped).
  - Identity and access management.
  - Network.
  - Endpoint (Intune only).
  - Server (banner inference only).
  - Application (headers only).
  - Email.
  - Vulnerability management (no scanner).
  - Third-party.
  - AI governance.
  - Evidence integrity.
  - Remediation effectiveness.
- **Not verified:** enterprise risk management, data security, security monitoring, incident response, business continuity, personnel, AI security and data protection.
- **Not implemented:** cloud infrastructure, database, backup and disaster recovery, physical, autonomous systems (deferred by authority).
- **Ineffective:** regulatory and compliance readiness (mappings not evidence-derived).
- No domain is EFFECTIVE, and no domain is silently omitted.

**Console (static scan of 15 operator paths):**
- **Present (8):** questionnaires, observations, document analyses, QA approve, qualification, verification bundle, invitations, interview templates.
- **Absent (7):** QA reject, governed delivery, scan authorization, risk acceptance, artifact upload, remediation roadmap, and portal-grants (the legacy grant path, superseded by invitations).
- This gives 8/15 (C1-GAP-0026).

**Commercial impact:** the sellable assessment today is an assessor-supported Microsoft 365 and external-surface review. It is not the 25-domain Field Assessment.

**Recommended disposition:**
1. Founder scope decision (C1-GAP-0011, 0016).
2. Canonical domain and control catalog.
3. Mapping authority (C1-GAP-0001).
4. Report inclusion (C1-GAP-0006).

**Limitations:**
- Bridges were executed with synthetic payloads only.
- Live tenant collection was not exercised.
- Console coverage was established by static analysis.

### A02 — Customer portal completeness and usability

**Inventory:**
- 22 pages, all through one BFF proxy (`apps/portal/app/api/core/[...path]/route.ts`). The proxy allows GET on `field-assessment/engagements/*`, `governance/assets/*` and `portal/*`.
- Proxy writes are limited to attestations, report verify and finding PATCH.
- Core `portal_scope` middleware validates grant and named-user sessions and binds them to an engagement.

**Executed:**
- Browser run (11/11 PASS): login with the development grant secret, dashboard, engagement, findings, reports, coverage, remediation, draft download denial, non-granted engagement denial, logout, byte-intact PDF relay, no console errors.
- Screenshots are in `evidence/browser/`.

**Findings:**
- **P0, C1-GAP-0002:** unreleased findings and internal records are visible to customers. The dashboard shows "2 critical findings require immediate attention" for an unreleased synthetic draft.
- **C1-GAP-0004:** customers cannot answer questionnaires, upload assessment evidence, answer evidence requests or approve scan consent. All three probed writes are refused with 403, and no pages exist for these steps.
- **C1-GAP-0005:** "update finding status" fails with 403 (`finding.close`), and the `/portal/remediation` workspace is denied to named-user sessions, which are the production path.
- **C1-GAP-0020:**
  - The dashboard uses internal labels ("Finding Authority").
  - There is no domain results page.
  - Export and verify buttons appear on drafts the backend refuses.
- **C1-GAP-0018:** OIDC named-user browser journey, mobile, accessibility and error recovery are untested, and the T10 runbook is pending.
- **Historical 501 limitation:** still current (A09, C1-GAP-0003).

**Portal requirements:**
- 0/20 effective.
- **Partially effective (10):** auth isolation, assessment progress, executive dashboard, technical findings, remediation roadmap, report viewing, report version status, audit history, session handling, cross-tenant negative tests.
- **Ineffective:** role authorization, approved evidence access.
- **Not implemented:** questionnaires, evidence submission, evidence requests, domain results.
- **Not verified:** invitations and identity lifecycle, report downloading (FINAL), mobile, accessibility.

**Commercial impact:** a customer can watch, but cannot participate, track remediation or receive governed delivery. The portal also discloses unreviewed content.

**Recommended disposition:** C1-GAP-0002, then 0003, 0005 and 0004, then the acceptance harness 0018.

**Limitations:**
- The development login path was used.
- The production BFF credential is NOT_VERIFIED: if it held `finding.close`, any customer could close findings.

### A03 — Report intelligence and deliverable quality

**Generated artifact:** the canonical renderer produced an 11-page PDF through the supported workflow (`GET /reports/{v}/export?format=pdf`) for the synthetic Northstar engagement. It was not hand-authored.

**Strengths:**
- Truthful status marking ("DRAFT — SYNTHETIC DATA — NOT VERIFIED") on every page.
- Reconciliation of 14 persisted and 14 rendered findings.
- Separate confidence and evidence classification.
- An explicit statement that coverage is not determinable, with 11 limitations and no percentage.
- Remediation priorities.
- Signed manifest hash and proof fingerprint.
- Release blockers listed.
- Clean layout with no blank pages.

**Executive questions** (P = partial, N = not answered):

| Question | Answered? | Where |
|---|---|---|
| How secure is my organization? | P | "Security Posture Interpretation" (one sentence); no domain posture |
| Biggest business risks? | N | findings are technical; no business impact |
| What if I do nothing? | N | — |
| What first? | yes | Remediation Priorities |
| Decisions needing approval? | N | — |
| What remains unknown? | P | Material Limitations, listed with scan IDs |
| How will improvement be proven? | N | — |

**Technical engineer questions:**
- **Present:** affected asset (partial), deficiency, evidence, generic severity rationale, one-line remediation.
- **Missing:** owner, effort, dependencies, verification procedure, closure evidence (C1-GAP-0008).

**Defects:**
- **C1-GAP-0001 (P0):** a JSON domain claim ("Data Governance … verified critical deficiency") and HIPAA/CMMC/SOC 2 mappings not derived from the assessed evidence.
- **C1-GAP-0010:** `confidence.control_coverage = 1.0` and `evidence_completeness = 1.0` contradict "coverage not determinable", and the JSON executive summary diverges from the PDF.
- **C1-GAP-0025:** AI prose survives unvalidated when no adverse claim exists. Prohibited terms are enforced only by the prompt.

**Deliverables (§9 classes):**

| # | Deliverable | Classification |
|---|---|---|
| 1 | Executive intelligence report | Partially implemented |
| 2 | Comprehensive technical assessment report | Partially implemented |
| 3 | Prioritized remediation roadmap | Partially implemented |
| 4 | Compliance control matrix | **Defective** |
| 5 | Evidence verification package | Existing but unverified |
| 6 | Executive presentation | **Missing** |
| 7 | Customer portal assessment snapshot | **Missing** |

All seven deliverables are also **blocked by production acceptance** for production issuance (C1-GAP-0013, 0015).
- Deliverables do not derive from one snapshot: each report type is an independent record with its own QA (C1-GAP-0009).

**Reconciliation against completed items:**

| Item | Status at HEAD |
|---|---|
| FGA-025 (#686) | Aggregation as designed; inputs defective (C1-GAP-0001) |
| FGA-026 (#687) | Epistemic states present in the export |
| FGA-027 (#693) | `evidence_population` present and reconciled |
| FGA-028 (#695/#696) | Grounded claims and the executive override present; claims inherit the C1-GAP-0001 defect |
| REPORT-QA-001 (#713) | Independent QA verified (CZ-12, 12B, 12C) |
| PROD-QUAL-001 (#724) | Refusal verified; positive path only via injection (C1-GAP-0012) |
| GOV-DELIVERY-001 (#726) and GOV-DELIVERY-TRANSPORT-001 (#728/#729) | `operator_direct` verified; portal recipient returns 501 |
| TRUST-BINDING-001 (#731) | Tests use `TrustBindingFake`; production has no Vault (C1-GAP-0015) |

**Report and portal consistency:** the portal shows unreleased findings while the report is a blocked draft (C1-GAP-0002).

**Excellence opportunities (non-mandatory):**
- A one-page board summary with posture by domain.
- Progressive disclosure: executive → domain → finding → evidence.
- Plain-language limitation statements instead of scan IDs.
- Visual severity and coverage hierarchy.

**Limitations:**
- AI provider not configured (template path).
- Synthetic content only.
- Executive readability needs a human reviewer.

### A04 — Security, privacy and tenant isolation

**Verified (synthetic):**
- Cross-engagement, missing-session, forged-session, portal-write, portal-QA and other-tenant-key requests all denied (CZ-16, 403).
- Grant-scoped engagement enumeration (CZ-18).
- Revoked grant and session denial.
- Draft denial audited.
- MODE-B scenarios D, I and J pass.
- Release-lane PostgreSQL tests pass in CI.

**Defects:**
- **C1-GAP-0002 (P0, security blocker):** customer-role over-read of unreleased and internal engagement data. The core has no customer read model.
- **C1-GAP-0005:** customer permission model for remediation. Production BFF permissions are NOT_VERIFIED.
- **C1-GAP-0022 (P3):** the lifecycle authority returns 200 without enforcing on SQLite. PostgreSQL enforcement is proven in CI.

**Open security programs, preserved and not re-scoped (C1-GAP-0014, 0013):**
- Deployment containment.
- Production schema and release-authority state.
- Stage C.
- Runtime credential separation.
- SECURITY DEFINER exposure.
- Actor attribution.
- Billing and subscription RLS.
- Scan authorization (consent receipts PostgreSQL-only, CI-tested; no UI).
- Durable connector execution (FG-ASSESSMENT-CONNECTOR-RLS-001 merged #929; production unverified).
- Backup, restore and retention.
- Production dependency security.
- FG_RESULT_TRUTH_GATE.

**Limitations:**
- No production access.
- RLS verified only through existing CI and release-lane evidence.

### A05 — Evidence integrity, provenance and QA

**Verified (synthetic):**
- 13 evidence envelopes and 38 custody events.
- Failed DNS capture fails closed.
- Provenance classification: 11 VERIFIED_INTEGRITY_ONLY, 1 INVALID (tampered host detected), 2 MISSING.
- Confidence is capped without altering severity.
- Canonical provenance for runtime scanner evidence (CZ-23).
- Independent named-human QA: assessor and QA-role keys are refused, and the reviewer is blocked while provenance fails.
- QA rejection and rework.
- Version-bound QA.
- Report and manifest fingerprints.
- Append-only audit trail (CZ-20).

**Gaps:**
- The positive path has never run end to end without injected qualification (C1-GAP-0012).
- Source authenticity is not attested; this is disclosed and consistent with OFFER A (C1-GAP-0024).
- The authority ledger is stale (C1-GAP-0023).

**Commercial impact:** this is the most mature, moat-bearing capability. Its customer value is undermined downstream by C1-GAP-0001.

### A06 — Production resilience and operational readiness

**Evidence:**
- Backup tooling unit tests pass (`tests/backup`).
- Runbook index exists.
- The last restore drill was 2026-07-30, at a pre-0214 schema.
- T8, T10 and T13 are pending execution.
- The credential-delivery runbook is stale.
- The scheduled monitoring runner is absent (C1-GAP-0019, A08).

**Production items:**
- DURABLE_EXECUTION_AND_RECOVERY, PRODUCTION_SCHEMA_AND_RLS and CANONICAL_ASSESSMENT_PROOF are NOT_PROVEN (C1-GAP-0013).
- There is no production Vault Transit (C1-GAP-0015).
- All are NOT_VERIFIED by this audit; production was not accessed.

**Recommended disposition:**
1. Refresh the runbooks and run local drills (C1-GAP-0021).
2. Founder-authorized production drills.

### A07 — Commercial operations and delivery economics

**Constraint:**
- `~/Projects/fg-revenue-ops` was not accessed.
- No founder or Codex hand-off was supplied, so the A07 evidence comes from in-repo records only and is dated.

**In-repo state** (`revenue_first_roadmap_20261103.md`):
- OFFER A is defined.
- L14 price is $5,000 (proposed, not locked).
- Design partner, packet, Stripe proof, founder review and invoice are all OPEN.
- The roadmap states "No new engineering is required". This audit contradicts that: OFFER A promises named-user portal access, remediation tracking and governed delivery, which are incomplete (C1-GAP-0003, 0005).
- Billing and entitlements were not exercised (CZ-22).

**Reconciliation:** the $5,000 design-partner price assumes OFFER A scope (Microsoft 365-centric collection plus NIST AI RMF). The Customer One north star implies a broader multi-domain assessment and a seven-deliverable package. Price, scope and offer need a founder decision (C1-GAP-0016). No pricing change is proposed.

**NOT_VERIFIED, pending a hand-off (C1-GAP-0017):**
- Delivery hours and direct cost.
- Contract, MSA and SOW.
- DPA and privacy.
- Insurance.
- Invoicing.
- Support model.
- Incident communication.
- Recurring governance conversion.

### A08 — Competitive differentiation and recurring revenue

The moat assets named in `FOUNDER_DIRECTIVE.md` were assessed against the code.

| Asset | State | Compounding mechanism at risk |
|---|---|---|
| Evidence chain | INTEGRATED; strongest asset | Value reaches customers only once mappings and portal delivery are correct |
| Governance graph | present as services; not on the Customer One path | — |
| Continuous monitoring history | **DEFINED only:** schedule registry with no runner (C1-GAP-0019) | Longitudinal drift data cannot accumulate |
| Verified remediation closure | **broken customer loop** (C1-GAP-0005) | Closure records cannot accrue |
| Cross-tenant benchmarks (CGIN) | deferred until three or more clients | — |

**Recurring conversion:** after the one-time assessment there is no operational recurring service, because there is no scheduled re-assessment and no customer remediation loop.

**[MOAT-WIDENING] items:** C1-GAP-0019, 0005, 0024 and 0001. The mapping authority feeds the governance graph.

### A09 — Integrated customer engagement lifecycle

| Stage | Result | Evidence |
|---|---|---|
| Invitation | partial: API and mock-DB only; browser OIDC NOT_TESTED | MODE-B A–C |
| Onboarding (tenant, personas, engagement) | executed (tenant via SQLite seam) | CZ-01..04 |
| Customer scan authorization | not executable on SQLite; CI PostgreSQL only; no UI | CZ-05, C1-GAP-0004 |
| Collection | executed (6 collectors) | CZ-06 |
| Questionnaire and interviews | assessor-side only; not exercised in the journey | C1-GAP-0004, 0006 |
| Evidence | executed | CZ-06/08/23 |
| Findings | executed (14 reconciled) | CZ-07 |
| QA | executed fail-closed (correct refusal on tampered synthetic evidence) | CZ-12 |
| Qualification | executed fail-closed (truth gate refuses synthetic) | CZ-13 |
| Approved report (FINAL) | **not reached** without injection | C1-GAP-0012 |
| Customer portal | executed (browser, development login) | `browser/` |
| Report receipt | **blocked:** portal delivery returns 501; DELIV-001 NOT_PROVEN | C1-GAP-0003 |
| Remediation | partial: roadmap renders; customer status update 403 | C1-GAP-0005 |

**Historical 501 limitation:**
- Re-verified at HEAD: `api/field_assessment.py:19387-19397` raises `TRANSPORT_NOT_IMPLEMENTED` for any `recipient_type` other than `operator_direct`.
- `portal_grant` recipients pass authorization but fail at execution.
- It is **not resolved**.

**C1-08 (Internal Customer Zero) execution criteria:**
1. One synthetic organization, driven only through the portal and console, with no direct API calls and no injected decisions.
2. Named-user invitation and enrollment through a local OIDC IdP.
3. Customer scan consent approved in the portal.
4. Customer questionnaire completion and evidence upload.
5. Collection across all in-scope domains of the founder-approved catalog.
6. Clean evidence passes provenance; one tampered artifact is detected and disclosed.
7. Independent QA, then qualification without injection, reaching FINAL.
8. Governed delivery to the named user with a receipt record.
9. All seven deliverables from one snapshot, matching the portal.
10. Customer proposes remediation; the assessor verifies closure; the retest is recorded.
11. Cross-tenant and pre-release negative checks pass at every stage.
12. Audit trail export reconciles every action.
13. Evidence is recorded with `SHA256SUMS`, and the run is repeated at the release SHA.

---

## 6. Gap register summary

All 26 gaps are in the register with full schema fields; status is TRIAGED and none is authorized.

| ID | P | Class | Milestone | Title | Effort |
|---|---|---|---|---|---|
| C1-GAP-0001 | P0 | Confirmed defect | C1-06 | Domain scoring and compliance mappings not derived from evidence | L 6–9 d |
| C1-GAP-0002 | P0 (security blocker) | Confirmed defect | C1-05 | Portal reads unreleased findings and internal records | M 3–5 d |
| C1-GAP-0013 | P0 (security blocker) | Production acceptance | C1-01 | FG_RESULT_TRUTH_GATE production gates not proven | operator |
| C1-GAP-0014 | P0 (security blocker) | Production acceptance | C1-01 | Containment, Stage C, credential separation unverified | operator |
| C1-GAP-0015 | P0 | Founder decision | C1-01 | No production Vault Transit | founder/cost |
| C1-GAP-0003 | P1 | Missing capability | C1-06 | Portal governed delivery returns 501 | M 4–6 d |
| C1-GAP-0004 | P1 | Missing capability | C1-05 | Customer input workflows absent | L 8–12 d |
| C1-GAP-0005 | P1 | Confirmed defect | C1-05 | Customer remediation tracking non-functional | M 4–6 d |
| C1-GAP-0006 | P1 | Partial | C1-06 | Report omits field components and control matrix | L 6–10 d |
| C1-GAP-0007 | P1 | Partial | C1-06 | Executive questions unanswered | M 4–6 d |
| C1-GAP-0008 | P1 | Partial | C1-06 | Technical finding fields missing | M 3–5 d |
| C1-GAP-0009 | P1 | Missing capability | C1-06 | Seven-deliverable single-snapshot package | XL 10–15 d |
| C1-GAP-0010 | P1 | Confirmed defect | C1-06 | Misleading JSON metrics; JSON/PDF divergence | S 1–2 d |
| C1-GAP-0011 | P1 | Founder decision + missing | C1-04 | No canonical domain/control catalog | XL 10–20 d |
| C1-GAP-0012 | P1 | Verification required | C1-08 | Positive release path never executed without injection | S 2–3 d |
| C1-GAP-0016 | P1 | Founder decision | C1-10 | Offer, scope and price unreconciled | founder |
| C1-GAP-0017 | P1 | Verification required | C1-10 | Commercial evidence unavailable to engineering | founder |
| C1-GAP-0018 | P1 | Verification required | C1-05 | OIDC browser, mobile, accessibility untested | M 4–6 d |
| C1-GAP-0021 | P1 | Verification required | C1-07 | Runbooks unexecuted or stale | S 2–4 d |
| C1-GAP-0026 | P1 | Partial | C1-04 | Assessor steps API-only in the console | M 4–6 d |
| C1-GAP-0019 | P2 | Missing capability | C1-11 | Continuous monitoring has no runner | L 6–10 d |
| C1-GAP-0020 | P2 | Partial | C1-05 | Portal executive view and dead controls | M 3–5 d |
| C1-GAP-0023 | P2 | Founder decision | C1-03 | Authority lists merged work as NEXT | XS |
| C1-GAP-0025 | P2 | Partial | C1-06 | AI narrative unvalidated without adverse claims | S 1–2 d |
| C1-GAP-0022 | P3 | Partial | C1-07 | Lifecycle authority silent no-op off PostgreSQL | XS |
| C1-GAP-0024 | P3 | Optional enhancement | C1-11 | Evidence source authenticity not attested | L |

**Deduplication:**
- Infrastructure findings mapped to NIST AI RMF are merged into C1-GAP-0001.
- Remediation-evidence submission is in C1-GAP-0004 and 0005.
- The portal 501 is one gap (C1-GAP-0003) and is referenced from A02, A03 and A09.

---

## 7. Proposed bounded PR sequence

All items are **proposals**. None is authorized until the founder adds it to `roadmap_authority.yaml` `next_sequence`. Each PR must carry the "not standalone" declaration.

### 7.1 Implementation PRs

| # | Directive (proposed) | Gaps | P | Milestone | Depends on | Effort | Competitive gap widened |
|---|---|---|---|---|---|---|---|
| I-1 | FG-C1-PORTAL-RELEASE-BOUNDARY-001 | 0002 | P0 | C1-05 | — | 3–5 d | Assessment firms: governed, release-controlled living portal |
| I-2 | FG-C1-FINDING-DOMAIN-MAPPING-AUTHORITY-001 **[MOAT-WIDENING]** | 0001, 0010 | P0 | C1-06 | founder scope (0011) for content; mechanism can start | 7–11 d | GRC and compliance automation: evidence-derived mappings |
| I-3 | FG-C1-PORTAL-GOVERNED-DELIVERY-001 | 0003 | P1 | C1-06 | I-1 | 4–6 d | Assessment firms: delivery with customer receipt |
| I-4 | FG-C1-CUSTOMER-REMEDIATION-LOOP-001 **[MOAT-WIDENING]** | 0005 | P1 | C1-05 | I-1 | 4–6 d | Verified remediation closure (compounding) |
| I-5 | FG-C1-REPORT-FIELD-COMPLETENESS-001 | 0006, 0008 | P1 | C1-06 | I-2 | 9–15 d | Assessor-led field evidence in the deliverable |
| I-6 | FG-C1-EXECUTIVE-INTELLIGENCE-001 | 0007, 0025 | P1 | C1-06 | I-2 | 5–8 d | Board-ready grounded intelligence |
| I-7 | FG-C1-CUSTOMER-INPUT-WORKFLOWS-001 (may split) | 0004 | P1 | C1-05 | I-1; founder scope | 8–12 d | Compliance automation: assessor-verified, not self-attested |
| I-8 | FG-C1-OPERATOR-CONSOLE-COMPLETENESS-001 | 0026 | P1 | C1-04 | — | 4–6 d | Operational delivery efficiency |
| I-9 | FG-C1-FA-DOMAIN-CONTROL-CATALOG-001 **[MOAT-WIDENING]** | 0011 | P1 | C1-04 | founder scope decision | 10–20 d | Governance graph breadth |
| I-10 | FG-C1-DELIVERABLE-PACKAGE-001 (likely two PRs) | 0009 | P1 | C1-06 | I-3, I-5, I-6 | 10–15 d | Assessment firms: living package, not a static PDF |

**Contract for every implementation PR:**

**Preserve:**
- Truth gate and independent QA.
- Draft-access policy.
- Custody and provenance.
- Truthful marking.
- Tenant/engagement isolation and RLS.
- Governed-delivery idempotency.
- Release-lane PostgreSQL proof.

**Acceptance criteria and tests:** as recorded per gap in the register (`acceptance_criteria`, `required_tests`). In addition, every PR must include:
- portal-origin adversarial tests;
- PostgreSQL RLS tests for new tables;
- an audit event for every mutation (audit-coverage gate).

**Evidence:**
- Regenerated synthetic run artifacts.
- Browser screenshots where the UI changes.

**Production authorization:** none in development; production enablement follows C1-01.

### 7.2 Verification-only work (test or runbook PRs, no product behavior change)

| # | Directive (proposed) | Gaps | Depends on | Effort |
|---|---|---|---|---|
| V-1 | FG-C1-POSITIVE-RELEASE-PATH-PROOF-001 | 0012 | I-3 | 2–3 d |
| V-2 | FG-C1-PORTAL-ACCEPTANCE-HARNESS-001 (local OIDC via repository Keycloak; mobile; WCAG 2.2 AA) | 0018 | I-1, I-3, I-4, I-7 | 4–6 d |
| V-3 | FG-C1-OPS-RUNBOOK-REFRESH-001 (credential delivery, T8/T13 local) | 0021 | — | 2–4 d |

### 7.3 Founder and operational decisions (no engineering PR)

| # | Decision | Gaps | Cost |
|---|---|---|---|
| F-1 | Offer (A or B), first-client domain scope, deliverable set, price; resolve the ACCEPT-001 prerequisite conflict | 0016, 0011 | none |
| F-2 | Vault Transit hosting and provisioning | 0015 | infrastructure cost (founder) |
| F-3 | Production gate attestations: schema/RLS, canonical proof, restore drill at current schema | 0013 | operator time |
| F-4 | Containment verification; Stage C authorization | 0014 | operator time; Stage C TBD |
| F-5 | Commercial evidence hand-off (Codex revenue track) | 0017 | none |
| F-6 | Authority-only PR to move merged items to completed | 0023 | none |
| F-7 | TRUST-003 cost authorization (OFFER B only) | 0016 | prior $321.81 authorization consumed; new authorization and HCP pricing required |

---

## 8. Critical path, effort and parallelism

### 8.1 Effort

| Bucket | Engineer-days |
|---|---|
| Implementation I-1…I-10 | 64–104 |
| Verification V-1…V-3 | 8–13 |
| **Total P0/P1 engineering** | **72–117** (confidence low–medium) |
| P2 follow-on (0019, 0020; 0025 is folded into I-6) | 9–15 |

### 8.2 Shortest safe commercial path (recommended)

This path assumes the founder chooses OFFER A with a reduced first-client scope at F-1:
- Microsoft 365 and external-surface collection plus an assessor-led questionnaire and interviews.
- Deliverables: an executive and technical PDF, a remediation roadmap, an evidence verification package and portal access.
- The executive presentation and full 25-domain catalog are deferred with a founder decision record.

1. **F-1 founder decision.** In parallel: F-2, F-3, F-4, F-5, F-6.
2. **I-1 portal release boundary (P0)** ∥ **I-2 mapping authority (P0)** ∥ I-8 console ∥ V-3 runbooks.
3. I-3 portal delivery ∥ I-4 remediation loop (after I-1) ∥ I-5 field completeness and I-6 executive intelligence (after I-2).
4. V-1 positive release path (after I-3) ∥ V-2 portal acceptance harness.
5. **C1-08 Internal Customer Zero**, using the criteria in §5 A09.
6. **C1-01 production containment and activation**: F-2, F-3 and F-4 complete.
7. **C1-09 independent commercial acceptance.**
8. **C1-10 first paid engagement (L14).**

**Effort for this path:** about 44–70 engineer-days, made up of I-1…I-6, I-8, V-1…V-3 and a minimal I-5. Customer self-service input (I-7) is replaced by assessor-entered questionnaires. The full catalog (I-9) and full package (I-10) are deferred.

The full north star adds I-7, I-9 and I-10, about 28–47 further days.

### 8.3 Safe parallel lanes

- **Lane A (portal/security):** I-1 → I-3 → I-4 → (I-7) → V-2.
- **Lane B (report):** I-2 → I-5 ∥ I-6 → (I-10).
- **Lane C (operations):** I-8, V-3, (I-9 after F-1).
- **Founder lane:** F-1…F-7.

Lanes A and B touch different modules: the portal and middleware for A, and report compilation and rendering for B. Both modify `api/field_assessment.py` in different regions, so merges must be serialized.

---

## 9. Founder decision register

| # | Decision | Needed before | Reference |
|---|---|---|---|
| D-1 | First offer: OFFER A or B; first-client scope; deliverable set; price (current proposal $5,000) | I-7, I-9, I-10, C1-10 | C1-GAP-0016, 0011 |
| D-2 | Resolve the FG_RESULT_TRUTH_GATE `immediate_prerequisite` (ACCEPT-001) against the OFFER A exemption | C1-01, C1-10 | C1-GAP-0016 |
| D-3 | Vault Transit hosting and cost | any production report | C1-GAP-0015 |
| D-4 | Authorize production gate attestations, containment verification and Stage C | C1-01 | C1-GAP-0013, 0014 |
| D-5 | Approve the proposed PRs into `next_sequence` (individually) | any implementation | §7 |
| D-6 | Physical-security and autonomous-systems domains: build or document an exclusion | I-9 | C1-GAP-0011 |
| D-7 | Supply the commercial hand-off for A07 | C1-10 | C1-GAP-0017 |
| D-8 | Authority hygiene PR for merged NEXT items | — | C1-GAP-0023 |
| D-9 | Confirm the C1-02 audit is received, so C1-02 can be marked complete and the audit moved to `completed` | — | spec §6 |

---

## 10. Evidence that establishes commercial GO

The gate stays NO_GO until **all** of the following hold. Then the founder decides.

1. No open P0 gap. Every P1 gap is ACCEPTED or carries a founder decision reference (validator enforced).
2. C1-01 is complete with production evidence:
   - containment verified;
   - schema/RLS, canonical assessment proof and restore drill attested at the release SHA;
   - Vault Transit provisioned;
   - Stage C as the founder requires.
3. C1-08 Internal Customer Zero passes all 13 criteria (§5 A09) with no injected decision, recorded with `SHA256SUMS`.
4. PRODAUTH-RUN-001 and PORTAL-RUN-001 are executed in production, with DELIV-001 PASS.
5. C1-09 independent commercial acceptance is recorded by someone other than the implementer.
6. The A07 matrix is populated from the commercial hand-off: signed contract and DPA, price, and the payment path proven.
7. The founder records the GO decision.

---

## 11. Quality scorecard (self-assessed; independent review required)

| Criterion | Met | Note |
|---|---|---|
| All nine streams produced | yes | §5 and `AUDIT_EVIDENCE/streams/` |
| Every contract item dispositioned (25 + 20 + 7) | yes | register `coverage`; validator rc 0 |
| Findings backed by source and execution evidence | yes | every gap cites file:line and/or an executed artifact |
| Generator output used, not hand-authored | yes | canonical renderer, browser harness |
| Historical 501 re-verified, not assumed | yes | A09 |
| Production claims avoided | yes | NOT_VERIFIED, NOT_STARTED, BLOCKED |
| Commercial stream evidence | **partial** | no hand-off; in-repo records only |
| OIDC, mobile and accessibility executed | **no** | recorded as a verification gap, not performed |
| Live connector collection | **no** | synthetic only, by restriction |
| Console coverage executed in a browser | **no** | static analysis (C1-GAP-0026 flags this limitation) |

**No numeric quality score is asserted.** The 9.7/10 target needs independent review of this report against its evidence. Four criteria above are partial or unmet, and the reasons are documented.

---

## 12. Customer One status report

| Item | Status |
|---|---|
| Current phase | C1-00 IN_PROGRESS (stabilization evidence now complete for #953–#958); C1-01 BLOCKED; **C1-02 IN_PROGRESS, audit executed and awaiting founder receipt** |
| Active roadmap authority | `customer_one/roadmap_authority.yaml` at `803771b3d` (unchanged by this audit) |
| Completed acceptance requirements | none (no gap ACCEPTED; no phase COMPLETE) |
| Outstanding P0 | C1-GAP-0001, 0002, 0013, 0014, 0015 |
| Outstanding P1 | C1-GAP-0003–0012, 0016, 0017, 0018, 0021, 0026 |
| Remaining production blockers | §1.2 item 8 |
| Commercial milestone contribution | C1-02 discovery complete; establishes the C1-03 backlog and the C1-08 criteria |
| Next eligible directive | founder receipt of this audit; first proposed engineering directive FG-C1-PORTAL-RELEASE-BOUNDARY-001 (requires `next_sequence` authorization) |
| Founder decisions | §9 |
| Evidence | `~/Projects/frostgate-audits/FG-FIRST-CLIENT-COMMERCIAL-ACCEPTANCE-AUDIT-001/20261203T205159Z/` (`SHA256SUMS`) |
