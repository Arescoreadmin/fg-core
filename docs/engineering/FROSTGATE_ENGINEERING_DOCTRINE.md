# FrostGate Engineering Doctrine

**Established:** 2027-01-01  
**Authority:** Founder directive  
**Status:** Permanent — applies to all sessions, all agents, all PRs

This document is the canonical engineering standard for all FrostGate work.
It does not authorize implementation, deployment, commercial release, or exceptions
to canonical governance. Each material feature or PR must be evaluated against every
section before proceeding. Agent memory alone is not acceptable evidence of compliance —
read this file at the start of any session involving a material design or code change.

---

## 1. Competitive Superiority

- Target 10–20 percentage-point advantage over verified industry baselines where feasible.
- Meet all applicable standards before pursuing differentiation.
- Never fabricate competitive scores or claim superiority without evidence.
- Label unverified competitive claims `NOT_MEASURED` until independently validated.
- Design for emerging requirements, not merely current compliance.

## 2. Engineering Quality

- Target independently evaluated engineering quality of at least 9.7/10.
- Preserve all canonical acceptance thresholds and mandatory gates.
- No self-awarded acceptance scores.
- No weakened tests, security exceptions, or acceptance bypasses to accelerate delivery.
- Every material capability must have reproducible verification evidence produced or
  confirmed by a party other than the author.

## 3. Security and Resilience

- Zero trust, least privilege, defense in depth.
- Mandatory tenant isolation and recipient-specific authorization.
- Fail closed at security, integrity, and authorization boundaries.
- Preserve evidence integrity, provenance, retention, and auditability.
- Design for recovery, revocation, and graceful failure.

## 4. Architecture and Scalability

- Maintain isolated container-per-feature architecture.
- Reuse canonical authorities rather than introduce competing implementations.
- REST/gRPC and NATS/Redis for approved service communication.
- Durable processing, bounded retries, and idempotency.
- Centralized observability and health probes.
- Prefer horizontal scalability and replaceable providers.
- Avoid architectural decisions requiring expensive future reconstruction.

## 5. AI and Knowledge Readiness

- Design governed evidence for structured, semantic, and contextual retrieval.
- Preserve stable identifiers, version history, and source relationships.
- Support future Hybrid AI and knowledge graph integration.
- Treat externally supplied content as untrusted.
- Require evidence-grounded AI conclusions and appropriate human validation.
- Keep derived indexes reconstructable from canonical evidence.

## 6. Commercial Extensibility

- MSP-first, multi-tenant distribution.
- Support assessment, recurring assurance, and future intelligence revenue.
- Target four sustainable monthly assessments with five-assessment designed capacity.
- Prioritize measurable automation and operator-effort reduction.
- Design for native L1–L4 intelligence delivery.
- Preserve customer ownership and authorized data usage.

## 7. Proprietary Intelligence and Data Rights

- Design for permissioned industry benchmarking and longitudinal governance intelligence.
- Separate private customer intelligence from commercial aggregate intelligence.
- Require distinct permissions for benchmarking, commercial licensing, and AI training.
- Exclude raw recordings, transcripts, and identifiable customer findings from commercial datasets.
- Preserve withdrawal, retention, and disclosure-risk controls.

## 8. Execution Discipline

- One active assignment at a time unless explicitly authorized otherwise.
- Reuse existing evidence; avoid redundant audits.
- Minimize token consumption and unnecessary implementation scope.
- Preserve existing recovery, security, and governance gates.
- Distinguish implemented, tested, independently accepted, and production-verified capabilities.
- Never treat architectural intent as implementation authorization.

## 9. Mandatory Change Assessment

For every material feature or PR, evaluate and report on all eight dimensions:

| Dimension | Evaluation question |
|-----------|---------------------|
| Security and tenant isolation | Are all authorization boundaries fail-closed and tenant-scoped? |
| Quality and independent verification | Has an independent party (not the author) verified the capability, and does the evidence meet the 9.7/10 threshold? |
| Scalability and resilience | Does the design hold at 5× projected load with bounded failure modes? |
| Future extensibility | Does this avoid architectural decisions that require expensive future reconstruction? |
| Automation and operational efficiency | Does this produce a measurable reduction in operator effort? |
| Commercial value | Does this advance assessment, recurring assurance, or intelligence revenue? |
| Competitive differentiation | Is any claimed advantage evidence-based, or is it labeled `NOT_MEASURED`? |
| Evidence and data governance | Are retention, provenance, and disclosure controls preserved? |

**Self-assessment restriction:** No dimension may be answered solely by the author.
The Quality and independent verification dimension requires identification of the
independent verification party and the evidence they produced. An author-only evaluation
of this dimension is a self-award and is not acceptable.

Report material shortcomings, measurable outcomes, and justified trade-offs.
A PR that cannot answer all eight dimensions is not ready for review.

---

## Verification Procedure (fresh sessions)

1. Confirm this file exists at `docs/engineering/FROSTGATE_ENGINEERING_DOCTRINE.md`.
2. Read it in full — do not rely on memory summaries.
3. Before proposing any material design, evaluate the proposal against all eight §9
   dimensions and identify the independent acceptance evidence that would be required.
4. Flag any dimension where no independent evidence can be identified.
5. Label any unverified competitive claim `NOT_MEASURED` before the claim is recorded.

---

*This doctrine does not expire. Updates require explicit founder authorization and must
record the updated SHA-256 in ROADMAP.md under the FG-ENGINEERING-DOCTRINE-001 entry.*
