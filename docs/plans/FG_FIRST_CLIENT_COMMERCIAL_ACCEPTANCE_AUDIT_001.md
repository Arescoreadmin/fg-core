# FG-FIRST-CLIENT-COMMERCIAL-ACCEPTANCE-AUDIT-001 — Execution specification

**Program:** FG-CUSTOMER-ONE-001, phase **C1-02** (`customer_one/customer_one_program.yaml`).
**Registered by:** FG-CUSTOMER-ONE-ROADMAP-001.
**Authorization:** `customer_one/roadmap_authority.yaml` `next_sequence`. Effective only on the founder-approved merge of the registering PR. Check it before starting:

```
python tools/ci/check_customer_one_roadmap.py --work-item FG-FIRST-CLIENT-COMMERCIAL-ACCEPTANCE-AUDIT-001
```

**Class:** read-only discovery plus synthetic validation. It does not implement capabilities.

## 1. Purpose

Establish, from actual repository inspection and executed synthetic validation, what FrostGate can and cannot do today against the Customer One north star. Then record every gap with evidence, derive the dependency graph, and propose a bounded, prioritized PR sequence for founder approval.

The audit determines the gaps. It does not assume them. No finding may be recorded without source evidence.

## 2. Boundaries

**Allowed:**
- Repository inspection.
- Local test execution.
- Disposable synthetic infrastructure: localhost-only, synthetic credentials and data.
- Synthetic end-to-end walkthroughs of the portal and console.
- Read-only GitHub metadata.

**Not allowed:**
- Production access, production database access, Railway or Vault changes.
- Deployment, image publication, spending, or real client data.
- Merging, or implementation changes.
- Any weakening of security requirements.
- Accessing or modifying `~/Projects/fg-revenue-ops`. Stream A07 obtains commercial evidence only through the founder or the Codex revenue-track handoff.

**Production-dependent findings:** recorded as `NOT_VERIFIED` with the missing evidence named. They never count as PASS.

## 3. Method

1. **Source authority.** Exact commit, tree, PR states, and the authority file state.
2. **Capability inventory.** For every capability touched by a stream, its maturity level (`MISSING` through `PRODUCTION_ACCEPTED`), using the evidence rules in the program file:
   - source alone is not TESTED;
   - a unit test alone is not INTEGRATED;
   - integration alone is not VERIFIED_END_TO_END;
   - local acceptance is not PRODUCTION_ACCEPTED.
3. **Synthetic validation.** Execute the customer lifecycle end to end where it exists, from invitation to remediation follow-up. Record every step as executed, blocked or missing, with evidence.
4. **Coverage dispositions.** Every Field Assessment domain, required field and control, every portal requirement and every report deliverable gets an explicit outcome:
   - `EFFECTIVE`;
   - `PARTIALLY_EFFECTIVE`;
   - `INEFFECTIVE`;
   - `NOT_IMPLEMENTED`;
   - `NOT_VERIFIED`;
   - `JUSTIFIED_NOT_APPLICABLE`, which requires an applicability rule.

   Missing evidence is never `EFFECTIVE`.
5. **Gap registration.** Each gap goes in `customer_one/customer_one_gap_register.json` under its schema: `C1-GAP-####`, a milestone, the audit stream, source evidence, priority P0–P4 and the full field set. `tools/ci/check_customer_one_program.py` must pass.
6. **Dependency graph and selection.** Dependencies use gap, phase or authority IDs and must be acyclic. `check_customer_one_program.py --next` produces the deterministic proposal order.
7. **Proposed PR sequence.** Bounded PRs, each with:
   - source gap IDs;
   - milestone contribution;
   - acceptance criteria;
   - required tests and evidence;
   - security and data impact;
   - estimated effort.

   The number of PRs is determined by the findings, not predetermined. Nothing is authorized until the founder adds items to `next_sequence`.

## 4. Audit streams and required outputs

Every stream produces:
- verified findings;
- existing capabilities;
- missing capabilities;
- dependencies;
- risk classifications;
- acceptance criteria;
- recommended implementation actions.

| Stream | Scope | Specific obligations |
|---|---|---|
| A01 | Field Assessment completeness | Reconcile the proposed 25-domain baseline with the actual implementation (domains, required fields, controls, questionnaires, scoring); disposition every domain |
| A02 | Customer portal completeness and usability | Verify each of the 20 portal requirements through the real portal; an API-only capability is not customer-facing; mobile, desktop and accessibility checks |
| A03 | Report intelligence and deliverable quality | The seven Verified Enterprise Assessment deliverables from one QA-approved snapshot; executive content questions; technical finding fields; prohibited-content checks; quality dimensions |
| A04 | Security, privacy and tenant isolation | Cross-tenant negative tests; RLS; identity and session lifecycle; reconciliation with open security programs (release authority, billing RLS, SECURITY DEFINER, actor attribution) |
| A05 | Evidence integrity, provenance and QA | Evidence chain, provenance, trust binding, QA authority, report versioning |
| A06 | Production resilience and operational readiness | Backup and restore, recovery, durable execution, monitoring, incident and support readiness; production items marked `NOT_VERIFIED` unless proven |
| A07 | Commercial operations and delivery economics | Pricing, contracting, invoicing, delivery cost and effort; founder or Codex handoff only |
| A08 | Competitive differentiation and recurring revenue | Moat contribution (FOUNDER_DIRECTIVE.md); conversion into recurring governance |
| A09 | Integrated customer engagement lifecycle | The traced lifecycle from invitation to remediation follow-up; feeds the Internal Customer Zero (C1-08) execution criteria |

## 5. Deliverables

- Actual current-state inventory.
- Verified capability matrix.
- Security blocker matrix.
- Assessment field and domain coverage matrix.
- Portal workflow coverage matrix.
- Report deliverable completeness matrix.
- Commercial acceptance gaps.
- Dependency graph.
- Prioritized implementation backlog.
- Proposed bounded PR sequence, with acceptance criteria and evidence requirements for every proposed PR.
- Expected commercial milestone contribution.
- The earliest safe commercial delivery path.
- Internal Customer Zero (C1-08) detailed execution criteria.
- Versioned acceptance criteria for each readiness dimension in `readiness_reporting`.

Repository outputs: the populated gap register and the audit report under `docs/plans/`. Restricted evidence goes to `~/Projects/frostgate-audits/FG-FIRST-CLIENT-COMMERCIAL-ACCEPTANCE-AUDIT-001/<UTC>/` with `SHA256SUMS`.

## 6. Completion

The audit is complete when:
- all streams have outputs;
- the register validates;
- every contract item has a disposition;
- the founder has received the proposed sequence.

Completion does not change the commercial gate: `NO_GO` remains until C1-09 and an explicit founder decision.
