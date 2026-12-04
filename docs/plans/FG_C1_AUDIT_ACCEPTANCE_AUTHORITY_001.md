# FG-C1-AUDIT-ACCEPTANCE-AUTHORITY-001 — Customer One audit acceptance and roadmap authority

**Program:** FG-CUSTOMER-ONE-001 · **Milestone:** C1-03 · **Classification:** authority and roadmap only · **Date:** 2026-12-03

**Effect:** none until the founder merges the PR. Preparing or opening the PR authorizes nothing.

**Scope:** no product gap is implemented here, and no application behavior, migration, workflow or production state changes.

The machine-readable sources are:
- `customer_one/roadmap_authority.yaml`, the only sequencing gate.
- `customer_one/customer_one_program.yaml` (sections `implementation_roadmap`, `commercial_scope`, `planning_reconciliation` and `acceptance_contracts.report_package.commercial_acceptance_requirements`).
- `customer_one/customer_one_gap_register.json`.

This document explains them and does not override them.

## 1. Source authority (verified)

| Item | Value | How verified |
|---|---|---|
| Merged #959 baseline (`main`) | `53f9b93b99e67692b06930d739ecd1bbe65642f1` | `git rev-parse origin/main`; `gh pr view 959` (merged 2026-12-03T23:47:10Z by Arescoreadmin) |
| Final #959 PR head | `016ce61dae7f30e9d44d43a17acd29ac78b703a5` | `gh pr view 959 --json headRefOid` |
| Source tree | `7913de9b255a9e0859663cd286ab073298782805` | `git rev-parse 53f9b93b9^{tree}` = `git rev-parse 016ce61da^{tree}` |
| Author audit evidence | `~/Projects/frostgate-audits/FG-FIRST-CLIENT-COMMERCIAL-ACCEPTANCE-AUDIT-001/20261203T205159Z/` | `sha256sum -c SHA256SUMS` OK (restricted; not in the repository) |
| Private audit file | `docs/audits/Audit_11_18_2026` untracked, SHA-256 `5a0c7079…cedd0` | unchanged and never staged |

The merge tree equals the PR head tree, so the reviewed content is exactly what merged.

## 2. Independent #959 acceptance and audit receipt

These are recorded separately, and neither is overstated.

**Founder receipt: RECEIVED.**
- This directive reconciles the merged findings: 26 gaps (5 P0, 15 P1, 4 P2, 2 P3), 10 implementation proposals and 3 verification proposals.
- That meets the C1-02 completion rule (founder receipt and acknowledgement, audit specification §6).
- The acknowledgement takes effect on the founder-approved merge of this PR.
- Recorded in:
  - C1-02 `state: COMPLETE` with `founder_receipt: RECEIVED`;
  - the audit's `completed` entry (`founder_receipt`).

**Independent acceptance: NOT_STARTED.** There is no post-959 independent acceptance evidence:
- #959 has no review;
- there is no `POST-959-INDEPENDENT-ACCEPTANCE` record, unlike #954 and #955;
- the only evidence is the author's.

Recorded as `independent_acceptance: NOT_STARTED` on C1-02 and on the audit's `completed` entry. COMPLETE is not ACCEPTED, and no finding is accepted or closed.

## 3. Reconciled historical queue entries (C1-GAP-0023)

Merge state was verified through the GitHub compare API: each merge commit is `behind_by=0` relative to `53f9b93b9`. The local clone is shallow (boundary `987eb5762`), so local ancestry checks cannot answer this.

Each entry was moved verbatim from `next_sequence` to `completed`; only `status: NEXT` was replaced by the fields below.

| Item | PRs | Merge commit | Independent acceptance | Production acceptance |
|---|---|---|---|---|
| MSP-003 | #877, #878 | `f0e1533f0` (#878: `408e55659`) | NOT_EVIDENCED | NOT_EVIDENCED (migration 0208 not evidenced in production) |
| MSP-007 | #892 | `0cf8955e8` | NOT_EVIDENCED | NOT_EVIDENCED (migration 0209 not evidenced in production) |
| FG-ASSESSMENT-CONNECTOR-RLS-001 | #927 (authorization), #929 | `bfbb74ad7` | NOT_EVIDENCED | NOT_EVIDENCED (production role and RLS not verified; gates not closed) |
| FG-FIRST-CLIENT-COMMERCIAL-ACCEPTANCE-AUDIT-001 | #959 | `53f9b93b9` | NOT_STARTED | not applicable |

`next_sequence` after reconciliation:
- CUSTOMER-ZERO-RUN3-HUMAN-COST-REVIEW-001 (unchanged).
- L14 (unchanged).
- FG-C1-PORTAL-RELEASE-BOUNDARY-001 (new, §7).

The executed audit is no longer selected: `check_customer_one_program.py --next` stops proposing it once it is in `completed`.

## 4. Commercial scope

- **The full north star governs Customer One.** The reduced Microsoft 365-centric path (audit §8.2) is not substituted for it.
- **The reduced offering stays a separately documented option.** It is not the destination and takes effect only by founder decision D-1, recorded as `founder_decision_ref` on each deferred P0/P1 gap. A deferred requirement never becomes PASS.
- **Pricing is not locked.** The $5,000 L14 figure stays a founder decision.
- **The OFFER A / OFFER B conflict is not resolved by assumption.** Until the founder decides, the stricter rule governs (§5, R-1).

## 5. Planning inconsistencies and proposed reconciliation

| # | Inconsistency | Reconciliation | State |
|---|---|---|---|
| R-1 | `active_objective.immediate_prerequisite` is CUSTOMER-ZERO-ACCEPT-001 for every offer, while plan §9 and `production_delivery_boundary.md` say ACCEPT-001 is not an OFFER A prerequisite. Both are Level 2. | Interim: the stricter authority governs, so no offer treats ACCEPT-001 as waived. Founder options: (a) keep it for every offer; (b) scope it by offer through an authority PR. Under (b), OFFER A still keeps all four production gate attestations, Vault Transit, PRODAUTH-RUN-001, PORTAL-RUN-001 with DELIV-001 PASS, C1-08 and C1-09. No option removes a gate. | Founder decision D-2 |
| R-2 | V-2 depends on I-7, but the reduced path defers I-7. | The I-7 dependency is met by I-7 acceptance, or by a D-1 deferral recorded on C1-GAP-0004. With a deferral, V-2 covers the assessor-entered substitute, and the deferred surfaces are re-verified when I-7 lands. No split is justified before D-1. | Applied to plan |
| R-3 | C1-08 requires seven deliverables; the reduced path defers I-10. | C1-08 runs against the deliverable contract in force: seven under the north star. The reduced path passes C1-08 only against a founder-approved contract version that records each omitted deliverable as `DEFERRED_WITH_FOUNDER_DECISION` on C1-GAP-0009. Without that, it cannot pass. | Founder decision D-1 |
| R-4 | C1-GAP-0025 (AI narrative unvalidated without adverse claims) is P2, but affects report truth. | The audit priority is preserved. Report truth no longer depends on that priority: RX-12 makes deterministic validation of all AI text a mandatory report acceptance criterion, and the fix sits in I-6 (P1). Proposal D-10 would reclassify the gap to P1. | Proposed |
| R-5 | Domain collection and assessment are needed beyond catalog creation (I-9 is catalog only). | Registered **C1-GAP-0027** (P1, depends on 0011), drawn from the audit's own evidence: of 25 domains, 5 NOT_IMPLEMENTED, 7 NOT_VERIFIED and 1 INEFFECTIVE, with no planned path. Proposed **I-11 FG-C1-FA-DOMAIN-ASSESSMENT-METHODS-001**, to be sized and split by domain family after I-9, D-1 and D-6. | Applied to plan |
| R-6 | Production acceptance and recovery work is excluded from estimates. | 72–117 engineer-days (44–70 reduced) cover engineering PRs only. Not estimated, and no number is invented here: C1-01 operations, C1-07 drills, C1-08 execution, C1-09 acceptance, per-PR independent acceptance, I-11 and assessor content for I-9. These need operator and founder sizing before any date is committed. | Applied to plan |

No security gate, production gate or acceptance requirement is weakened by any of these.

## 6. Customer One implementation roadmap

Every directive below is a proposal except I-1. Each enters `next_sequence` individually, by founder-approved merge (D-5).

The validator now fails if:
- a proposed directive claims AUTHORIZED without being in `next_sequence`;
- a gap is AUTHORIZED without its directive in `next_sequence`;
- the directive graph has an unknown reference or a cycle;
- a gap is not placed anywhere in the roadmap.

| Ref | Directive | Source gaps | P | Milestone | Depends on | Founder decisions | Effort (eng-days) | State |
|---|---|---|---|---|---|---|---|---|
| I-1 | FG-C1-PORTAL-RELEASE-BOUNDARY-001 | 0002 | P0 | C1-05 | — | — | 3–5 | **AUTHORIZED on merge** |
| I-2 | FG-C1-FINDING-DOMAIN-MAPPING-AUTHORITY-001 | 0001, 0010 | P0 | C1-06 | — (content after D-1/D-6) | D-1, D-6 | 7–11 | Proposed |
| I-3 | FG-C1-PORTAL-GOVERNED-DELIVERY-001 | 0003 | P1 | C1-06 | I-1 | — | 4–6 | Proposed |
| I-4 | FG-C1-CUSTOMER-REMEDIATION-LOOP-001 | 0005 | P1 | C1-05 | I-1 | — | 4–6 | Proposed |
| I-5 | FG-C1-REPORT-FIELD-COMPLETENESS-001 | 0006, 0008 | P1 | C1-06 | I-2 | — | 9–15 | Proposed |
| I-6 | FG-C1-EXECUTIVE-INTELLIGENCE-001 | 0007, 0025 | P1 | C1-06 | I-2 | D-10 | 5–8 | Proposed |
| I-7 | FG-C1-CUSTOMER-INPUT-WORKFLOWS-001 | 0004 | P1 | C1-05 | I-1 | D-1 | 8–12 | Proposed |
| I-8 | FG-C1-OPERATOR-CONSOLE-COMPLETENESS-001 | 0026 | P1 | C1-04 | — | — | 4–6 | Proposed |
| I-9 | FG-C1-FA-DOMAIN-CONTROL-CATALOG-001 | 0011 | P1 | C1-04 | — | D-1, D-6 | 10–20 | Proposed |
| I-10 | FG-C1-DELIVERABLE-PACKAGE-001 | 0009 | P1 | C1-06 | I-3, I-5, I-6 | D-1 | 10–15 | Proposed |
| I-11 | FG-C1-FA-DOMAIN-ASSESSMENT-METHODS-001 (new, R-5) | 0027 | P1 | C1-04 | I-9 | D-1, D-6 | UNKNOWN | Proposed |
| V-1 | FG-C1-POSITIVE-RELEASE-PATH-PROOF-001 | 0012 | P1 | C1-08 | I-3 | — | 2–3 | Proposed |
| V-2 | FG-C1-PORTAL-ACCEPTANCE-HARNESS-001 | 0018 | P1 | C1-05 | I-1, I-3, I-4, I-7 (R-2) | D-1 | 4–6 | Proposed |
| V-3 | FG-C1-OPS-RUNBOOK-REFRESH-001 | 0021 | P1 | C1-07 | — | — | 2–4 | Proposed |

**Acceptance criteria** for each directive are the source gaps' `acceptance_criteria` and `required_tests` in the register. On top of those:
- every PR meets the shared contract (`implementation_roadmap.contract`): what to preserve, the not-standalone declaration, portal-origin adversarial tests, PostgreSQL RLS tests for new tables, and audit events for mutations;
- report directives also meet the report excellence contract (§8).

**Commercial milestone** for each directive is in `implementation_roadmap.proposed_directives[].commercial_milestone`.

**Splits:**
- I-7 and I-10 may split, as the audit noted.
- No split is justified until D-1 fixes their scope.
- I-11 is split by domain family once it is sized.

**Not engineering directives:**
- **Operational, C1-01** (registered in `roadmap_authority.yaml` `blocked`, NOT_AUTHORIZED):
  - FG-C1-PRODUCTION-ACCEPTANCE-OPERATIONS-001 (0013, 0014; D-4);
  - FG-C1-PRODUCTION-VAULT-TRANSIT-001 (0015; D-3).
- **Founder-only:** 0016 (D-1, D-2) and 0017 (D-7).
- **Authority work:** 0023 (this PR).
- **Unscheduled, P2/P3 with reasons:**
  - 0019 and 0024 (C1-11);
  - 0020 (after I-1 and I-2);
  - 0022 (eligible as a REPAIR at any time).

**Effort:**
- Implementation: 64–104 days (I-1…I-10), plus I-11 UNKNOWN.
- Verification: 8–13 days.
- Total engineering: **72–117 days plus I-11**, low–medium confidence.
- Reduced path: 44–70 days, valid only under D-1.
- Excluded from these totals: everything in R-6.

## 7. Dependency graph

```mermaid
flowchart LR
  subgraph Founder
    D1[D-1 offer/scope/price]; D2[D-2 ACCEPT-001 vs OFFER A]; D3[D-3 Vault]; D4[D-4 prod ops]; D6[D-6 domains]; D7[D-7 commercial hand-off]
  end
  I1[I-1 portal release boundary P0]:::auth --> I3[I-3 portal delivery]
  I1 --> I4[I-4 remediation loop]
  I1 --> I7[I-7 customer input]
  D1 -.-> I7
  I2[I-2 mapping authority P0] --> I5[I-5 field completeness]
  I2 --> I6[I-6 executive intelligence]
  D1 -.-> I2
  D6 -.-> I2
  I3 --> I10[I-10 deliverable package]
  I5 --> I10
  I6 --> I10
  D1 -.-> I10
  I9[I-9 domain catalog] --> I11[I-11 assessment methods]
  D1 -.-> I9
  D6 -.-> I9
  I3 --> V1[V-1 positive release path]
  I1 --> V2[V-2 portal acceptance]
  I3 --> V2
  I4 --> V2
  I7 -->|or D-1 deferral| V2
  I8[I-8 operator console]
  V3[V-3 runbooks]
  D3 -.-> OPS2[Vault Transit ops]
  D4 -.-> OPS1[Production acceptance ops]
  V1 & V2 & V3 & I8 & I10 & I11 --> C108[C1-08 Internal Customer Zero]
  OPS1 & OPS2 --> C101[C1-01 complete]
  C108 --> C109[C1-09 independent acceptance]
  C101 --> C109
  D2 -.-> C109
  C109 --> C110[C1-10 first paid engagement / L14]
  D7 -.-> C110
  classDef auth fill:#dff5e1,stroke:#2e7d32
```

The validator confirms the directive graph and the gap graph are acyclic.

Parallel lanes:
- **A (portal):** I-1 → I-3 → I-4 → I-7 → V-2.
- **B (report):** I-2 → I-5 ∥ I-6 → I-10.
- **C (operations and coverage):** I-8, V-3, I-9 → I-11.

Lanes A and B both edit `api/field_assessment.py`, so their merges are serialized.

## 8. Report excellence contract

This extends the existing `acceptance_contracts.report_package` as `commercial_acceptance_requirements` (version 1). It is an acceptance test of the canonical report authorities' output, not a second report authority:
- result truth gate;
- FGA-028 grounded determination;
- FGA-026 evidence sufficiency;
- report QA;
- production qualification;
- governed delivery.

**Executive questions:** the seven from the audit's A03 table, a superset of `executive_content`.

| ID | Requirement |
|---|---|
| RX-01 | All seven executive questions are answered from the executive pages alone. |
| RX-02 | Every applicable technical finding field is populated or explicitly dispositioned. |
| RX-03 | A one-page executive intelligence summary exists. |
| RX-04 | Domain posture and compliance mappings are derived from evidence. |
| RX-05 | Business impact and limitations are stated in plain language. |
| RX-06 | Leadership decisions are listed. |
| RX-07 | Technical corrective actions are prioritized. |
| RX-08 | Each action has an owner and its dependencies. |
| RX-09 | Verification and closure requirements are stated. |
| RX-10 | All seven deliverables are consistent with one QA-approved snapshot, and JSON and PDF agree. |
| RX-11 | Readability and visual quality pass a recorded review by someone other than the implementer. |
| RX-12 | All AI text is validated deterministically. |
| RX-13 | Nothing prohibited appears, and nothing is presented as certification. |
| RX-14 | Assessor-led components and the control matrix are included. |

**How it passes:**
- A requirement passes only on the C1-08 synthetic engagement, verified independently in C1-09.
- Missing evidence never passes.
- A requirement is waived only by a founder decision recorded on its source gap.

## 9. First proposed authorized engineering directive

**FG-C1-PORTAL-RELEASE-BOUNDARY-001** is entered in `next_sequence` and is effective only on the founder-approved merge.

| Field | Value |
|---|---|
| Source gap | C1-GAP-0002 |
| Priority | P0, security blocker |
| Milestone | C1-05 |
| Freeze Law basis | Criterion 1, with executed evidence EV-AUD-0001…0003 |
| Selection | `check_customer_one_program.py --next` proposes it first |

**Purpose:** a canonical, fail-closed, release-controlled customer read model. Customers see only released, QA-approved content. Operator-internal records and assessor identity never reach portal origin. The BFF allowlist matches core.

**Preserved:** draft review policy, tenant isolation and RLS, report QA and the truth gate, provenance, governed delivery and customer identity boundaries.

**Not authorized:** I-3, I-4, I-7, production work and spending.

**Required declaration:** "This subsystem is NOT standalone. It is a tenant-scoped component of the Field Assessment Engagement Substrate."

**Acceptance:** 11 criteria are listed in the entry. After merge, C1-GAP-0002 still needs independent acceptance.

## 10. Production security track

C1-GAP-0013, 0014 and 0015 stay open P0. 0013 and 0014 remain security blockers.

Each now depends on a `blocked`, NOT_AUTHORIZED operational item:
- FG-C1-PRODUCTION-ACCEPTANCE-OPERATIONS-001 covers gate attestations, containment, schema reconciliation, Stage C, credential separation and current restore proof.
- FG-C1-PRODUCTION-VAULT-TRANSIT-001 covers Vault Transit.

As a result, the selector stops proposing them as engineering-executable work.

These operational items still govern the commercial gate (NO_GO), C1-01 (BLOCKED) and `active_objective`, which is unchanged: four required gates, immediate prerequisite ACCEPT-001.

This directive provisioned nothing, spent nothing, accessed no production system and changed nothing in Railway.

## 11. Founder decisions still required

| ID | Decision | Unblocks |
|---|---|---|
| D-1 | Offer (A/B), first-client domain scope, deliverable set, price | I-2 content, I-7, I-9, I-10, I-11, V-2, C1-08 contract version, C1-10 |
| D-2 | ACCEPT-001 versus the OFFER A exemption (R-1) | C1-01 interpretation, C1-09, C1-10 |
| D-3 | Vault Transit hosting and cost | FG-C1-PRODUCTION-VAULT-TRANSIT-001; any production report |
| D-4 | Production gate attestations, containment verification, schema reconciliation, Stage C | FG-C1-PRODUCTION-ACCEPTANCE-OPERATIONS-001; C1-01 |
| D-5 | Approve each next directive into `next_sequence` (I-1 is proposed here) | Implementation |
| D-6 | Physical security and autonomous systems domains: build or document an exclusion | I-2 content, I-9, I-11 |
| D-7 | Commercial hand-off for A07 | C1-10 |
| D-10 | Reclassify C1-GAP-0025 to P1 (R-4) | Gate tracking of AI narrative truth |

D-8 (authority hygiene) and D-9 (audit receipt) are resolved by merging this PR.

## 12. Validation

See the PR description and the evidence directory `~/Projects/frostgate-audits/FG-C1-AUDIT-ACCEPTANCE-AUTHORITY-001/<UTC>/` (with `SHA256SUMS`) for the executed commands and outputs.
