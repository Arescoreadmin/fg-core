# Parallel campaign final reconciliation — 2026-12-13

**REPAIR: canonical records and governance tests only. Proposed record changes take effect only on the founder-approved merge of this PR. No automatic merge.** This record grants no new engineering capability, production access, provider configuration change, migration execution, promotion, rollback, provisioning or spending.

Baseline main: `8b84c0eba613809047233f486dcea694294810a8`, tree `c78f8b7ebf0d29e24a452e6d6576553d8521b889`. Scope derives from merged #994 (`a08240792`), existing REPAIR authority and the existing gap lifecycle; no new NEXT directive is introduced. Private operational identifiers, raw browser evidence and credentials are excluded.

## Chronology and source reconciliation

- #995/I-14 merged as `2ed38aec8d6f3cfb3b5829856eedfb9d4edeac5b`; candidate `1ae0b0fe8` has the identical tree `4491dda19be87ef6e5627f164daface5b405f8d6`. Engineering9.730, all floors met, no identified technical veto; required CI/full suite PASS,20/20 projection mutants killed,140 postmerge tests PASS. RF-001 is corrected in code; production remediation remains NOT_VERIFIED.
- #996/I-4.1 merged at **2026-12-13T21:24:36Z** as `8b84c0eba613809047233f486dcea694294810a8`. Candidate `c64d7f701753d94a9c35cef1b870b19a17ac1971` has the identical `c78f8b7` source tree.
- Independent reviewer **`/root/independent_i41_review`**, a fresh-context read-only reviewer who did not implement this change, completed review at **2026-12-13T22:52:15Z**, after the merge. The reviewer inspected source, actual #994 authorization, historical rubric, PostgreSQL assertions/results, browser JSON/screenshots, mutations, exact-tree CI and documented dependency review. No runtime tests or migrations were rerun.
- The independent decision is **ACCEPTED for local synthetic engineering only**, exact score9.700, every floor met, no identified in-scope technical veto. The reviewed source/evidence supports the score; it was not copied without review from the implementation assessment.
- **FG-C1-I41-MERGE-DEVIATION-001:** independent acceptance was not complete before #996 merged. Postmerge acceptance does not backdate item15, ratify the deviation or create an engineering-threshold exception.

## Independent engineering scorecard

Canonical rubric retained from the established I-4 acceptance record; no rounding.

| Dimension | Weight | Floor | Independent score | Evidence and retained deduction |
|---|---:|---:|---:|---|
|Security/authority integrity|.25|9.7|9.7|Named membership/verifier guards, signed delegation, hash chain, tenant RLS; structural database attribution and operational credential limitations retained.|
|Functional correctness|.15|9.7|9.8|Attachment submit/readback, assigned verifier, distinct closer, historical immutability and actual UI lifecycle.|
|Resilience/recovery|.15|9.7|9.7|Bounded pre-read screening, atomic new writes/compensation, idempotency, chain/byte refusal and hold preservation; no production durability claim.|
|Testing/verification|.15|9.7|9.8|Actual synthetic browser, PG16/18, negative authority/isolation tests,21 valid assertion-killed mutants and source-bound CI.|
|Architecture/isolation|.10|9.5|9.6|Canonical FaArtifact/remediation/disclosure authority reused; bounded0221 only; existing mirrored ledger/timeline deduction retained.|
|Performance/scalability|.10|9.5|9.5|Count/aggregate limits before screening reads and bounded BFF buffering; synthetic measurement only; linear history/queue costs remain.|
|Maintainability|.05|9.5|9.6|Typed shared primitives, scoped router and reusable harness; large service and mirrored UI/core declarations remain.|
|Auditability/evidence|.05|9.7|9.8|Server digests bound to immutable ledger, chronology and candidate/tree binding, private manifests and preserved failed attempts.|
|**Weighted**|**1.00**|**9.700**|**9.700**|Exact contributions2.425+1.470+1.455+1.470+.960+.950+.480+.490.|

## All16 canonical requirements

| Item | Requirement | Disposition |
|---:|---|---|
|1|Effective I-4.1 authorization|PASS: merged#994 D-6/D-7, bounded local synthetic scope.|
|2|Migration allocation|PASS for recorded premerge development allocation;0221 is the only added migration.|
|3|Customer attachments|PASS: upload/readback, rejection, idempotency and tamper evidence.|
|4|Canonical artifact authority|PASS: FaArtifact/shared intake; attachments never become assessment provenance.|
|5|Tenant/engagement isolation|PASS synthetic negative tests and source guards.|
|6|FORCE RLS compatibility|PASS: restricted/owner roles and existing operator behavior; scope fa_artifacts only.|
|7|Customer/assessor panels|PASS: focused behavior/type checks and actual browser.|
|8|Synthetic browser lifecycle|PASS:12 recorded steps using real local BFFs/restricted PostgreSQL core.|
|9|PostgreSQL16/18 restricted role|PASS: local47/47 each; required hosted2014/1966 cases,zero skips/failures/errors.|
|10|Historical immutability|PASS: report/manifests/versions/counts unchanged; no new assessment provenance; retention/legal hold preserved.|
|11|Engineering>=9.700|PASS at this postmerge independent review: exact9.700.|
|12|Every dimension floor|PASS; canonical weights/floors unchanged.|
|13|No engineering veto|No unresolved in-scope technical veto identified; chronology and production blockers remain explicit.|
|14|Required CI|PASS on exact candidate/tree; all5 contexts/core/PRtesting/full success and downloaded provenance verified.|
|15|Independent acceptance|Completed at 2026-12-13T22:52:15Z; NOT_MET before #996 merge.|
|16|Founder merge/reconciliation|Merge observed; reconciliation effective only on founder-approved merge of this records PR.|

Required full run49156296687:29,697 cases,2,108 skips,zero failures/errors,10-shard count/provenance and flake gates PASS. Separate required security evidence is retained; a dispatch-security skip is not represented as a pass. Postmerge main passed176 backend/security checks,27 frontend checks, actual browser and type/contract/authority checks. Historical migrations are byte-identical to #994; exactly0221 extends classification and forces RLS on fa_artifacts. No migrations were executed in this reconciliation.

## Canonical gap and historical deviation disposition

C1-GAP-0005 uses the existing **ACCEPTED** lifecycle only for independently verified local synthetic engineering, effective on founder-approved reconciliation. Production acceptance remains NOT_STARTED. The #994 snapshot is retained separately, including INDEPENDENT_VALIDATION_PENDING/NOT_STARTED and the original #992 merge SHA. The original I-4 score9.640 remains NOT_MET: deviations001 (below threshold),002 (premerge evidence) and003 (automated frontend build) are preserved and not ratified. C2.3B9.655, RF-002, A33 and unrelated gaps are not closed. Completed I-4/I-4.1/I-14 implementation scopes move out of executable next_sequence without authorizing a replacement capability.

The synthetic browser issues test sessions and uses the existing qualification helper. It does not establish V-1/V-2, real OIDC, accessibility/mobile acceptance, production BFF permissions, storage durability or production application acceptance. Development-only Playwright review records registry integrity, licenses and zero-vulnerability npm audit at implementation time; no new advisory audit is claimed here.

## O-3 release-control reconciliation

**Observed #996 staged enforcement: VERIFIED. Actual production-domain continuity: VERIFIED.** These are scoped metadata conclusions for the three observed builds, not production application acceptance or a guarantee for future deployments.

Provider documentation defines aliasAssigned as successful assignment of the aliases actually in alias[]. It does not mean that every production/custom domain was assigned. The new deployment records have `READY`, `readySubstate=STAGED`, `target=production` and only generated branch aliases assigned. Separate project records have `autoAssignCustomDomains=false`. Direct alias-resolution metadata shows all5 configured production domains and3 generated production aliases remain at baseline deployments;3 branch aliases resolve to the new staged builds. No production authentication/application request was made.

A unique deployment URL identifies one immutable build; a generated branch alias follows that branch; a stable generated production URL and a configured custom domain can be production entry points. Preview aliases and a production-target staged build are distinct concepts. `target=production` alone does not establish promotion. Provider readySubstate distinguishes STAGED, ROLLING and PROMOTED; baseline PROMOTED records are not proof of the current mapping without alias resolution. Archived alias[]/automaticAliases lists and project targets.production can be stale or include canceled builds; current alias-to-deployment metadata supplies the mapping evidence.

The previous runbook prose's requirement `aliasAssigned=false` was unsupported and overly strict. Its shell script only printed that field and checked domain continuity; its PASS did not independently establish staged enforcement. Preserve that earlier record and its NOT_VERIFIED conclusion at the time; this dated reconciliation supplies the missing provider-state/mapping evidence. No provider setting, deployment or archived script was changed.

Sources: [Vercel deployment model](https://github.com/vercel/sdk/blob/main/src/models/getdeploymentresponsebody.ts), [deployment API](https://vercel.com/docs/rest-api/deployments/get-a-deployment-by-id-or-url), [promotion states](https://vercel.com/docs/deployments/promoting-a-deployment), [generated URLs](https://vercel.com/docs/deployments/generated-urls).

## Remaining decisions and production boundary

O-1 and O-2 completion evidence is reused. O-2 remains founder-attested, with no local dashboard screenshots/tool verification. D-5 remains OPERATOR_ACTION_REQUIRED. Remaining blockers include C1-01 production gates, current production schema/RLS/restricted-role proof, governed/attested deployment and migrator activation, RF-001 production verification, production BFF credential separation, durable artifact storage, V-1/V-2/C1-09, INV-005, E1, C2.3B9.655 and separate commercial/provider-plan constraints. C2.3C remains NOT_AUTHORIZED.

The existing offline **CUSTOMER-ZERO-RUN3-HUMAN-COST-REVIEW-001** remains canonically authorized; it does not authorize spending. The selector's I-7 proposal and I-5 remain unregistered for execution and require founder authorization with their scope/Freeze Law decisions. This reconciliation does not begin any of them.

Founder action: review/merge this bounded records repair, acknowledge the preserved chronology deviation without rewriting history, and separately decide any future capability, infrastructure/cost or production acceptance authority. No automatic merge.

## Evidence and moat contribution

Independent private review manifest SHA256: `729583cd8eeba99a2a6fac70a5860326e21a7a6d17296bd06866e0a174f6ab5f`. Evidence is held in the private FG-C1-PARALLEL-CAMPAIGN-FINAL-RECONCILIATION-003 archive; raw operational identifiers, screenshots, traces, session manifests and provider responses are not published. Original recovery/bundles and prior seals are preserved and reverified.

This record preserves version-bound evidence and named-assessor remediation closure as auditable institutional history. That history compounds across engagements; this documentation repair claims no new product capability.

**Production NOT_VERIFIED. Customer One NO_GO. Trust but Verify.**
