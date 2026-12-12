# FG-CUSTOMER-ONE-001 — First-Client Commercial Readiness Program

**Registered by:** FG-CUSTOMER-ONE-ROADMAP-001 (2026-12-03).
**Authority level:** 2 (Customer-One execution authority), with `customer_one/roadmap_authority.yaml`, which remains the only sequencing gate.
**Effective:** only on the founder-approved merge of the registering PR.

## 1. Destination

A complete paid Field Assessment covering every applicable domain and required field, delivered through an isolated customer tenant. It runs from secure invitation through questionnaires, discovery, evidence, findings and the approved report to remediation tracking and recurring governance. The report must be:
- simple enough that executives understand the decisions required without reading the technical report;
- deep enough that technical teams can implement and verify corrective actions.

The full north star is in `customer_one/customer_one_program.yaml`.

## 2. Where everything lives (single ownership)

| Concern | Canonical artifact |
|---|---|
| Work authorization (Freeze Law, `next_sequence`, `blocked`, `deferred`, `completed`) | `customer_one/roadmap_authority.yaml` |
| Program definition: phases, dependencies, maturity, priorities, lifecycle, contracts, selection and integrity rules | `customer_one/customer_one_program.yaml` |
| Gap register, capability matrix, coverage dispositions, evidence index | `customer_one/customer_one_gap_register.json` |
| Master audit specification | `docs/plans/FG_FIRST_CLIENT_COMMERCIAL_ACCEPTANCE_AUDIT_001.md` |
| Integrity validator and next-work proposal | `tools/ci/check_customer_one_program.py` (tests: `tests/tools/test_customer_one_program.py`) |
| Merged-PR ledger (not sequencing) | `ROADMAP.md` |
| Historical roadmap (Level 5, subordinate) | `artifacts/audits/canonical_roadmap/*` |

The requested artifacts map as follows; none is a second source of truth:
- `CUSTOMER_ONE_ACCEPTANCE.yaml`, `CUSTOMER_ONE_DEPENDENCIES.json`: in the program file.
- `CUSTOMER_ONE_GAP_REGISTER.json`, `CUSTOMER_ONE_CAPABILITY_MATRIX.json`, `CUSTOMER_ONE_EVIDENCE_INDEX.json`: in the gap register.
- `CUSTOMER_ONE_PROGRAM.md`, `CUSTOMER_ONE_EXECUTION_PLAN.md`, `CUSTOMER_ONE_DECISION_LOG.md`, `CUSTOMER_ONE_HANDOFF.md`: in this document.

## 3. Phases and dependencies

```
C1-00 Engineering stabilization ─▶ C1-01 Production security containment ─┐
C1-02 Commercial acceptance audit (read-only; parallel) ─▶ C1-03 Gap planning
C1-03 ─▶ C1-04 Field Assessment ─┐
C1-03 ─▶ C1-05 Portal ───────────┼─▶ C1-08 Internal Customer Zero ─┐
C1-03 ─▶ C1-06 Report ───────────┤                                 ├─▶ C1-09 Independent commercial acceptance
C1-03 ─▶ C1-07 Ops/recovery ─────┘                C1-01 ───────────┘       ─▶ C1-10 First paid engagement (L14)
                                                                           ─▶ C1-11 Continuous governance
```

- **Parallel work:** C1-02 runs alongside C1-00 and C1-01. Read-only audits and synthetic preparation are never blocked by unrelated production authorization. C1-04, C1-05 and C1-06 can proceed in parallel locally and synthetically.
- **Production-connected work** waits for C1-01. That covers C1-07 production drills, C1-08, C1-09, C1-10 and C1-11.
- **C1-10** is the existing L14 commercial execution item. It cannot close before C1-09 and the FG_RESULT_TRUTH_GATE operational acceptance.
- **C1-08 Internal Customer Zero** is a complete synthetic engagement. It reuses the existing CUSTOMER-ZERO-* trust-ceremony items as production prerequisites rather than replacing them.

**Current state** (verified against GitHub, 2026-12-03):
- **C1-00 IN_PROGRESS:** #953, #954, #955, #956 and #957 are merged (#957 as `fead993e9`). Release-images run 47157923054 succeeded on `d85a36888`. The post-merge run for `fead993e9` (47184553201), the first to execute the release lane's PostgreSQL tests in CI, was in progress at registration.
- **C1-01 BLOCKED:** deployment containment is unverified, the production schema and authority state is unverified, Stage C has not started, and the FG_RESULT_TRUTH_GATE production gates and CUSTOMER-ZERO-TRUST-003 / ACCEPT-001 are open.
- **C1-02 REGISTERED.**
- **All others NOT_STARTED.**

## 4. Execution plan (rules)

- **Maturity:**
  - `MISSING`, `DEFINED`, `IMPLEMENTED`, `TESTED`, `INTEGRATED`, `VERIFIED_END_TO_END`, `PRODUCTION_ACCEPTED`;
  - each level needs its own evidence.
- **Priority:**
  - P0: security, legal, integrity or delivery blocker.
  - P1: mandatory assessment, portal or report deficiency.
  - P2: efficiency or usability.
  - P3: differentiation.
  - P4: speculative.
  - A security blocker is always P0. No score or effort estimate overrides it, and deferral needs a founder decision reference.
- **Lifecycle:**
  - DISCOVERED, TRIAGED, AUTHORIZED (`next_sequence`), IMPLEMENTING, PR_OPEN (`ROADMAP.md` IN_REVIEW), MERGED (`completed`), INDEPENDENT_VALIDATION_PENDING, ACCEPTED, PRODUCTION_ACCEPTANCE_PENDING, PRODUCTION_ACCEPTED, COMMERCIAL_ACCEPTED (only through C1-09).
  - Merging never closes a gap.
- **Next-work selection** (`check_customer_one_program.py --next`), in order:
  1. active emergency repairs;
  2. mandatory commercial blockers;
  3. satisfied dependencies only;
  4. security and data impact;
  5. customer impact;
  6. ROI;
  7. effort;
  8. gap ID.

  It is proposal-only: the founder approves, and authorization happens in `next_sequence`.
- **Readiness:** no percentages before the audit. Afterwards, each dimension is reported separately from versioned criteria, and critical failures are never averaged away. The commercial GO/NO-GO is an explicit founder gate; it is currently `NO_GO`.
- **Integrity:** enforced by `check_customer_one_program.py`:
  - unique IDs;
  - known, acyclic dependencies;
  - no silent removal (`--base`);
  - no unsupported acceptance;
  - no completion without evidence;
  - no production acceptance without production evidence;
  - no GO with unresolved mandatory requirements;
  - no hidden exclusions;
  - no security waiver through priority;
  - no invented findings before the audit;
  - no competing execution state.

## 5. Decision log

| Date | Decision | By | Reference |
|---|---|---|---|
| 2026-12-03 | Register program FG-CUSTOMER-ONE-001 and the master audit as the next commercial discovery directive | Founder (directive FG-CUSTOMER-ONE-ROADMAP-001); effective on merge | this PR |
| 2026-12-03 | Consolidate the suggested nine artifacts into the existing Level-2 authority plus one program file, one register and two documents (no competing roadmap) | Engineering (directive §19 permits consolidation) | this PR |
| 2026-12-03 | `EXECUTION_STATE.json` stays Level-5 historical (stale since 2026-07-15); not used as program state | Engineering (precedence model) | `roadmap_authority.yaml` precedence |
| 2026-12-03 | Commercial gate `NO_GO` until the audit, C1-01 and C1-09 | Program rule | program file |
| 2026-12-03 | C1-02 audit received (D-9); independent acceptance recorded separately as NOT_STARTED | Founder (directive FG-C1-AUDIT-ACCEPTANCE-AUTHORITY-001); effective on merge | `docs/plans/FG_C1_AUDIT_ACCEPTANCE_AUTHORITY_001.md` §2 |
| 2026-12-03 | Move merged MSP-003, MSP-007, FG-ASSESSMENT-CONNECTOR-RLS-001 and the audit to `completed` without claiming acceptance (D-8) | Founder directive; effective on merge | same, §3 |
| 2026-12-03 | Authorize FG-C1-PORTAL-RELEASE-BOUNDARY-001 (C1-GAP-0002, P0) as the first engineering directive | Founder directive §7; effective on merge | `roadmap_authority.yaml` `next_sequence` |
| 2026-12-03 | Full north star remains the destination; reduced offering is an option only by D-1; pricing not locked; ACCEPT-001 vs OFFER A unresolved (D-2), stricter rule governs | Founder directive §3, §5 | program `commercial_scope`, `planning_reconciliation` |
| 2026-12-03 | Register C1-GAP-0027 (domain assessment methods, P1) and proposed I-11 | Engineering (R-5, from audit evidence) | gap register |
| 2026-12-12 | Establish parallel execution lanes: A (production recovery, C1-01) and B (Customer One engineering, isolated synthetic environments); 70/30 planning preference; infrastructure freeze | Founder directive "Final C2.3B acceptance and Customer One reactivation" §5, §8; effective on merge | `roadmap_authority.yaml` `execution_lanes` |
| 2026-12-12 | Authorize I-4 FG-C1-CUSTOMER-REMEDIATION-LOOP-001 for local synthetic implementation; merge waits on the C1-GAP-0002 independent acceptance decision | Founder directive §6; effective on merge | `roadmap_authority.yaml` `next_sequence` |
| 2026-12-12 | Record the #970/#974 merge-process deviation (merged with A33 unresolved); not waived; merge preconditions must be evidenced in each PR before merge | Engineering reconciliation | gap register C1-GAP-0003 |

## 6. Handoff

Updated by FG-C1-AUDIT-ACCEPTANCE-AUTHORITY-001 (C1-03). The C1-02 audit is complete, and its record is in `roadmap_authority.yaml` `completed`.

The next session should:

1. **Check authorization.** Run `python tools/ci/check_customer_one_roadmap.py --work-item FG-C1-PORTAL-RELEASE-BOUNDARY-001`. It must exit 0 on `main`, which is true only after this reconciliation is merged.
2. **Implement within the entry's scope.** Satisfy the entry's acceptance list, the register's C1-GAP-0002 criteria and the shared contract (`implementation_roadmap.contract`). Include the not-standalone declaration.
3. **Validate.** `python tools/ci/check_customer_one_program.py --base origin/main` must pass.
4. **Propose next work.** Run `--next` and present the result to the founder. Every other proposed directive needs its own founder-approved `next_sequence` entry.

Founder decisions D-1 to D-4, D-6, D-7 and D-10 remain open (see the program's `implementation_roadmap.founder_decisions`).

Open security programs stay in force and are not waived by this program: release authority (Stage C), deployment containment, production schema reconciliation, billing and subscription RLS, SECURITY DEFINER remediation, actor attribution, and the FG_RESULT_TRUTH_GATE production gates.
