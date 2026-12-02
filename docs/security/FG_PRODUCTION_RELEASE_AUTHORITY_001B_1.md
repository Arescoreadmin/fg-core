# FG-PRODUCTION-RELEASE-AUTHORITY-001B.1 — Restore-Resistant Trust Continuity, Legacy Schema Authority Containment, Adversarial Release Assurance

**Classification:** P0 REPAIR (`check_customer_one_roadmap.py --work-class REPAIR` → AUTHORIZED).
**Predecessor:** PR #954 (Stage B), merged `0bacd81f85a11ca12fda3f4027656403aba56f4a`, source tree `bfde5189675da5ceeb515eec4f5865de9b597bac`.
**Status:** implemented and locally validated on disposable PostgreSQL 16 and 18. **Production enforcement is NOT active.** **MERGE BLOCKED UNTIL PRODUCTION DEPLOYMENT CONTAINMENT IS INDEPENDENTLY VERIFIED AND THE FOUNDER AUTHORIZES MERGE.**

This record is additive. The Stage A (`FG_PRODUCTION_RELEASE_AUTHORITY_001A.md`) and Stage B (`FG_PRODUCTION_RELEASE_AUTHORITY_001B.md`) records are historical and unchanged; §14 reconciles the Stage B merge with what Stage B said about containment.

---

## 1. Executive summary

Stage B made schema execution require a signed release authorization, single-use across database restores **for release ids**. It left signing **authority** inside the database: a signer revocation, a trust-policy update and the active policy chain all lived only in `fg_release_authority`, and a signer revocation did not even advance the receipt chain. A point-in-time restore therefore restored the permission to use a compromised key.

Stage B.1:

1. **Restore-resistant trust continuity.** The external register is now the security-effective authority for the trust-policy chain and every revocation. Revocations, trust updates and the bootstrap policy are recorded there **first** (compare-and-set on a monotonic *security epoch*); the database holds a replica that must equal the register before anything is admitted, executed, revoked, rotated or recovered. A database that lost a revocation or policy (a restore, or an interrupted database step) is refused until `--reconcile` re-records the register's signed documents. A signed recovery can accept a restored **ledger** state; it can never accept an older **security** state.
2. **Revocation by key material.** A revoked key is refused under any id, and no trust update may reintroduce it (as a signer or a root).
3. **In-flight executions abort on a security transition.** Reservations bind the admitted security epoch; the execution re-reads it at start and immediately before commit.
4. **Legacy schema authority containment before bootstrap.** Every legacy path (API boot, ORM `create_all`, canonical runner, historical CLI by module or by path, `construct_schema`, the ungoverned dev `--apply`) refuses to change a **production-capable** never-bootstrapped database. Production-capable = `FG_ENV` not declared non-production (unset included) **and** the database not declared disposable by its creator. A compatible production boot issues **no DDL and no grants**.
5. **Bootstrap adoption conformance.** An existing empty authority schema is adopted only when structurally identical to the verified 0214 (objects, columns, constraints, indexes, triggers and their enabled state, function bodies and settings, ownership, grants, default privileges, no extra objects). Prior external security history prevents a fresh bootstrap of a restored-to-empty database.
6. **Execution authentication contract.** Receipts v2 bind the security epoch and trust-policy digest they ran under; a receipt is execution-authenticated only by a separate `execution_attestation` signed by a **dedicated** `execution_attest` key (policy validation forbids sharing that purpose). The attestor is an injected authority; none exists in production (Stage C), so receipts stay explicitly `unsigned-digest-chain`.
7. **M24 / M33 proven by measurement.** Each execution fence is shown load-bearing and individually sufficient; the postflight applied set is now also checked against the **measured** ledger.
8. **Exact PostgreSQL execution proof.** `tools/ci/check_pg_proof_junit.py` resolves exact node ids (parameters included), expands each registered function into every parametrized case through an **independent unfiltered collection**, requires PG16 and PG18 exactly once, and fails on missing, skipped, failed, erroring, malformed, empty, filtered or colliding evidence.
9. **Deployment containment evidence contract** (`tools/release/check_deployment_containment.py`): BLOCKED / INCOMPLETE / EXPIRED / STRUCTURALLY_COMPLETE_UNAUTHENTICATED — never PASS.

No migration was added. 0214 and every historical migration are byte-identical (0214: `398879de6665dc85104689b6c081fe64aa973ebe44758640b4ce7dd4b59d2e53`).

## 2. Changes in security authority (explicit)

| Authority | Stage B | Stage B.1 |
|---|---|---|
| Trust-policy chain | database (`trust_policies`), re-verified against pinned roots | **register** (security-effective), database replica must equal it |
| Signer / release revocation | database only (release id also in register) | **register first** (compare-and-set), database replica |
| Revocation scope | key id | key id **and** key material (fingerprint) |
| Trust update | executed in database with a receipt | register append first, then governed execution with a receipt; reintroducing revoked material refused |
| Recovery `accept_restored_state` | accepted the restored database's own policy and revocations | requires security continuity first; accepts only the ledger state |
| Pre-bootstrap ungoverned change | any non-prod-like `FG_ENV` (unset included) | only a declared non-production `FG_ENV` or a database declared disposable by its creator |
| Production-capable legacy boot, nothing pending | re-applied runtime grants | no DDL, no grants |
| Empty-schema adoption | zero authority rows | structural conformance with the verified 0214 + no prior external history |
| Receipts | v1, unsigned digest chain | v2 adds `security {epoch, trust_policy_digest}`; separate dedicated execution attestation |
| PG proof membership | function names, parameters stripped | exact cases from an independent collection; both majors required |

CI change (called out): `.github/workflows/ci.yml` adds `tests/test_release_trust_continuity_postgres.py` to the PG16 and PG18 proof steps; `.github/workflows/docker-ci.yml` adds one step declaring its own freshly created compose database disposable (§9). No deployment, ruleset, environment or Railway setting is changed.

## 3. Confirmed findings

Every finding was reproduced against the **accepted predecessor** (`0bacd81f`) in a disposable worktree on PG16 and PG18 (`reproduction/test_zz_b1_defect_reproduction.py` in the evidence package: 6/6 defect reproductions pass on each major — a pass means the defect is present).

| ID | Classification | Severity | Finding | Source (predecessor) | Repair | Regression proof |
|---|---|---|---|---|---|---|
| D1 | CONFIRMED_DEFECT | **P0** | A restore before a signer revocation restores the revoked signer; a **fresh** release id signed by the compromised key executes (release-id replay protection does not apply). Signer revocation never reached the register and did not advance the receipt chain, so `restore_detected` could not fire. | `api/schema_migrator.py` `_cmd_revoke`; `api/release_state.py` `revoked_signers` | register-first revocation; continuity on every admission | `test_restore_before_signer_revocation_cannot_restore_the_revoked_signer`, `…release_revocation…` |
| D2 | CONFIRMED_DEFECT | P1 | Revocation keyed by key id only: a trust update could list the revoked public key under a new id, and it signed again. | `api/release_protocol.py` `verify_signed` | fingerprint revocation; `refuse_revoked_reintroduction` | `test_revoked_key_material_cannot_return_under_another_identity`; unit `test_revocation_applies_to_key_material…` |
| D3 | CONFIRMED_DEFECT | **P0** | `accept_restored_state` recovery verified against the restored database's policy and revocations and accepted it: trust rolled back (a rotated-out approver executed). | `_cmd_recover` | continuity required before recovery | `test_restore_before_trust_update_cannot_roll_back_the_policy`, `…root_rotation…`, `test_revoked_recovery_signer…` |
| D4 | CONFIRMED_DEFECT | **P0** (deployment gap) | Before bootstrap, legacy boot / CLI applied pending migrations to a production-capable database (`FG_ENV=prod`, and with `FG_ENV` unset). | `require_governance_for_change`, `init_db`, `_cmd_apply` | `ungoverned_change_refusal` everywhere; no-DDL compatible boot | `test_pre_bootstrap_production_target_is_never_changed_by_legacy_paths[prod|staging|None|unknown-value]`, `test_compatible_production_boot…` |
| D5 | CONFIRMED_DEFECT | P1 | Bootstrap adopted an empty authority schema with a dropped append-only trigger and a runtime grant. | `_cmd_bootstrap` (row count only) | `authority_conformance` | `test_tampered_empty_authority_is_never_adopted[11 tamper cases]` |
| D6 | CONFIRMED_DEFECT | P2 | Postflight applied-set check compared the executor's own return value (Stage B M33 "not applicable"). | `_execute` | measured ledger check added | `test_postflight_detects_incomplete_or_misreported_execution[4 faults]` |
| D7 | CONFIRMED_DEFECT | P2 | Offline verifier judged historical approvals under the **latest** policy and could not represent revocation history or execution authentication. | `verify_receipt_chain` | per-approval policy version; claim-separated verdict | unit `test_historical_approval_verifies_under_its_own_policy…`, `test_offline_verifier_claims_are_bounded…` |
| D8 | CONFIRMED_DEFECT (CI) | P1 | PG proof checker stripped parameters and accepted any set of majors. | `tools/ci/check_pg_proof_junit.py` | exact-case checker | `tests/tools/test_invariant_registry.py` (4 tests) |
| C1 | CONFIRMED_CONTROL | — | Release-id single use across restore (Stage B register) | | preserved | Stage B `test_restore_cannot_resurrect_a_consumed_approval` |
| C2 | CONTAINED_BY_INDEPENDENT_CONTROL | — | Stage B M24 (initial fence removed) | | preserved; proven | §11 |
| C3 | CONFIRMED_CONTROL | — | Out-of-band policy row (DBA) | | now caught first by continuity (`security_authority_conflict`); chain verification proven independently | `test_forged_policy_in_both_database_and_register_fails_chain_verification` |

## 4. Threat model (delta)

Adversaries and failures considered, beyond Stage B §4:
- **Compromised signing key + database restore** (D1, D3): the attacker holds a revoked key and waits for (or causes) a restore.
- **Operator error**: restoring the wrong backup; re-running a revocation after a lost response; retrying an interrupted trust update.
- **External authority faults**: unavailable register, lost response after a successful write, stale compare-and-set, register reset, register rollback, an alternate policy branch written to the register.
- **Concurrency**: revocation during an in-flight execution; concurrent revocations; concurrent trust updates.
- **Legacy deployment**: an auto-deployed API with elevated credentials booting against a never-bootstrapped production database (the #954 event class, §14).
- **Tampered pre-existing authority schema** adopted by bootstrap.
- **Evidence misrepresentation**: an unsigned receipt presented as authenticated, an approval key used as an execution key, synthetic evidence presented as production, a filtered CI run presented as complete proof.

Out of scope (trust assumptions, unchanged): a PostgreSQL superuser or the operator of the external authority acting maliciously can still change state directly — this is **detected** (continuity, chain verification, receipts) where it touches governed state, not prevented. Admin Gateway and projection worker remain outside this authority (Stage B §32–33).

## 5. Trust-boundary graph

```
 offline roots ──sign──▶ trust_policy / trust_update ─┐
 operational keys (purpose-scoped) ──sign──▶ approvals, revocations, recoveries,
                                              build attestations, execution attestations
                                                      │
 pinned root fingerprints (migrator config) ──────────┤ chain must end at the pins
                                                      ▼
 EXTERNAL REGISTER (security-effective)      ┌──────────────────────────────┐
  ├─ security epoch (monotonic, CAS)        │ PostgreSQL (governed target)  │
  ├─ policy chain (signed docs)  ──replica─▶│ fg_release_authority.*        │
  ├─ revocations (signed docs)   ──replica─▶│ (must EQUAL the register)     │
  ├─ consumed release ids                   │ releases / receipts (v2)      │
  └─ receipt head (sequence, digest, epoch) │ schema_migrations, public.*   │
                                            └──────────────────────────────┘
 artifact verifier (deployment controller) ─▶ verified OCI digest / commit
 execution attestor (dedicated key) ─────────▶ execution_attestation per receipt
 offline verifier: documents + receipts + optional head/revocations/attestations
                   → per-claim verdict; never "current authority"
```

## 6. Trust continuity specification

**State held by the register per database id:** `security_epoch` (integer, starts 0), the ordered list of signed trust-policy documents (bootstrap policy first), the set of signed revocation documents. Release reservations, receipt head and receipt epoch are unchanged from Stage B.

**Database security state:** `(policy_digest by version, {revocation document_digest})` from `fg_release_authority`.

**Continuity (`api.release_state.security_continuity`)**, evaluated on every governed admission, at execution start, before commit (epoch), on revoke, trust update, recovery and reconcile:

| Database vs register | Code | Exit | Repair |
|---|---|---|---|
| equal | — | — | — |
| register holds revocations the database lacks | `revocation_rollback_detected` | 7 | `--reconcile` |
| register holds policies beyond the database (other than the one trust update being applied) | `trust_policy_rollback_detected` | 7 | `--reconcile` |
| database holds a revocation or policy the register lacks, or the chains diverge | `security_authority_conflict` | 7 | none automatic (register reset/rollback or out-of-band write) — Stage C ceremony |
| no register security state for a governed database | `security_authority_missing` | 7 | none automatic |
| register unreachable / erroring | `replay_authority_unavailable` | 6 | retry when available |

**Historical vs current.** A historically authentic document (valid signature under the policy it cites) is not current permission. Current permission = verified against the current chain **and** the current register revocation set; the offline verifier reports historical authenticity only and labels current authority `not_established`.

## 7. Revocation continuity specification

- Revocation document: Stage B format (signed by a `revoke` key, bound to environment, service and database id).
- Security-effective boundary: the register's compare-and-set append (`advance_security(expected_epoch=E)` → `E+1`). From that instant every admission, execution (start and pre-commit), recovery and trust update refuses the subject, whatever the database holds.
- Database replica written afterwards under the schema lock. Failure → exit 7 `revocation_recorded_externally`; `--reconcile` re-records it (re-verified: signed for this database by a key the chain authorized for `revoke` at issuance).
- Lost response: the retry sees the database behind (`revocation_rollback_detected`) → `--reconcile`; the revocation is never lost and never applied twice (idempotent by document).
- Stale compare-and-set: `security_state_conflict`, nothing recorded anywhere.
- Scope: key id **and** every key material ever listed under that id in any policy of the chain (`revoked_key_material`). Reinstatement: **none**. A trust update listing revoked material or a revoked id, as signer or root, is refused (`revoked_key_reintroduced`). A future reinstatement would require a separately authorized ceremony and is not implemented.

## 8. Security transition state machine

```
                ┌──── admission (lock, continuity, epoch E) ────┐
 register:  E ──┤ revocation / trust update / bootstrap policy  ├──▶ E+1   (security-effective)
                └────────────────────────────────────────────────┘
 database:  replica(E) ──(schema lock)──▶ replica(E+1)            (or lags → reconcile)

 release:  admit(E) → reserve(expected_security_epoch=E) → execute:
           [start] epoch==E? → change → [pre-commit] epoch==E? → commit + receipt(v2, epoch E)
           any mismatch → refuse security_state_changed → rollback → failed receipt
```

Transitions and their boundaries:

| Transition | Effective at | DB step fails | Lost response | Concurrent |
|---|---|---|---|---|
| bootstrap | register policy append (epoch 0→1) | bootstrap reservation pending → signed `--recover mark_failed` → retry with the **same** policy | retry: same policy accepted, different policy refused | one bootstrap (sequence 0, epoch CAS) |
| trust update | register policy append | `--reconcile` re-records it (the update's deterministic release id is consumed) | `--reconcile` | CAS / `trust_policy_stale` |
| signer / release revocation | register revocation append | exit 7, `--reconcile` | `--reconcile` | CAS conflict → retry |
| release execution | commit of the execution transaction | Stage B (failed receipt / recovery) | Stage B (`--reconcile` finalizes) | durable fence + lock + epoch |
| recovery | Stage B (register `recover`) | Stage B | Stage B | lock + epoch re-check |
| reconcile | re-records only signed register documents | retry | idempotent | schema lock |

No unbounded network wait is held under a database lock: the register is read once at execution start and once before commit (bounded by the adapter's timeout — an adapter acceptance requirement, §10); revocation and trust-update appends happen outside any database transaction.

### 8.1 Recovery authority

Restored application/database state and current security authority are separate:
- A signed `recovery_approval` (`recovery_approve` key, not revoked in the database **or** the register, bound to observed fingerprints and sequences) can `mark_failed` an interrupted release or `accept_restored_state` for the **ledger and receipt chain** (new register epoch; consumed ids stay consumed — Stage B).
- It can never roll back: the trust policy, root authority, signer or release revocations, consumed release identities, the security epoch or receipt lineage. Recovery runs only when the database security state already equals the register's; otherwise it is refused with the continuity code and the operator runs `--reconcile` first.
- Replay of a recovery approval: single-use (Stage B `release_known`). Wrong database, fingerprints or sequences: `target_mismatch` / `recovered_state_mismatch`. Security state changed between admission and recording: `security_state_changed`. Unavailable register: `replay_authority_unavailable`.
- Interrupted bootstrap (`mark_failed` before governance): the policy file must be the one the register recorded, and the register must hold no revocations.
- Multiple sequential restores: each is detected independently (sequence and security continuity); every acceptance is its own single-use signed recovery with its own receipt.

## 9. Legacy schema authority matrix

`ungoverned_change_refusal(conn, env)`: governed/unreadable → `governed_authority_required`; never-bootstrapped → permitted only if `FG_ENV ∈ {dev, development, local, test, testing, ci}` or `shobj_description(current_database) == 'frostgate:disposable-database/v1'`; else `production_target_requires_governance`. The declaration is made by the database's creator (`COMMENT ON DATABASE`, owner/superuser only); no application code writes it (statically tested).

| Path | Elevated credential | DDL / ORM tables / ledger / compat / grants | Pre-bootstrap production-capable | Governed | Authorization |
|---|---|---|---|---|---|
| API lifespan → `init_db` legacy boot | `FG_DB_MIGRATION_URL` (or runtime) | yes via `construct_schema` | **refused** if anything pending or missing; else **no DDL, no grants** | refused if anything pending (Stage B); else no DDL, no grants | governed migrator |
| `init_db` restricted mode (Stage A) | none | none | read-only verification | read-only verification | — |
| `construct_schema` direct | caller's | yes | **refused** | refused | governed token only |
| ORM `create_all` (inside `construct_schema`) | caller's | tables | **refused** when any model table is missing | refused | governed token |
| `api.db_migrations.apply_migrations` / `python -m api.db_migrations` / `python api/db_migrations.py` | `FG_DB_MIGRATION_URL`/`FG_DB_URL` | migrations | **refused** | refused | — (historical) |
| `python -m api.schema_migrator --apply` (no authorization) | `FG_DB_MIGRATION_URL` only | migrations | **governed path** → `bootstrap_required`/`authorization_missing` | governed | signed approval |
| schema_migrator governed commands | `FG_DB_MIGRATION_URL` only | yes | bootstrap only (signed) | signed | signed |
| `scripts/verify_audit_chain.py`, `verify_compliance_chain.py`, `generate_ai_plane_evidence.py` | via `init_db` | via `init_db` | same as API boot | same | — |
| runtime role (`fg_app`) | — | none on ledger, compat, authority (Stage B grants) | — | — | — |
| SQLite paths (`auth_scopes/mapping.py`, tests) | — | SQLite only | not PostgreSQL | — | — |
| `tools/patch_fg_core_tests.py` | — | source-code template, not executed | N/A | N/A | — |

Disposable construction preserved: tests (`FG_ENV=test`), CI PostgreSQL jobs (`FG_ENV=test`), and the compose CI stack (production profile, database declared disposable by `docker-ci.yml`). A developer compose stack with a persisted pre-existing volume and the default `FG_ENV=prod` is production-capable by design: declare it (`COMMENT ON DATABASE … IS 'frostgate:disposable-database/v1'`) or set a non-production `FG_ENV`.

Residual: a process that declares `FG_ENV=dev` while holding a real production migration credential can still change a never-bootstrapped production database. That requires the production credential in a mis-declared process; Stage C removes the credential from every API process (Stage A T4) and the governed bootstrap closes the window.

## 10. External authority contract (Stage C adapter acceptance)

Contract: `api.release_state.ReplayRegister` (reserve/finalize/revoke/recover from Stage B; `security_state`, `advance_security`, `expected_security_epoch` from Stage B.1). The command line constructs only `UnavailableReplayRegister`: every governed operation fails closed until a production adapter exists.

A production adapter must demonstrate, before activation:
1. **Atomic compare-and-set** for every mutation (reservation, finalization, security append) — per database id.
2. **Monotonicity**: the security epoch and the receipt sequence never decrease; documents are never removed; no API resets a database's state. Administrative deletion must be impossible for the migrator identity and separately authorized/audited for any human.
3. **Rollback resistance beyond CAS**: CAS alone does not survive restoring the register's own backup. The adapter must keep an **independently retained security anchor** (e.g. the latest `(epoch, security_state_digest, receipt head)` written to an append-only/WORM store or co-signed by an independent party) and refuse when its own state is older than the anchor. Without it, a register restore is a rollback the migrator can only detect when the database is ahead (`security_authority_conflict`).
4. **Idempotent retries** keyed by document digest / release id.
5. **Bounded calls** (timeout well below the schema lock timeout); unavailability → `replay_authority_unavailable`.
6. **Separate custody**: the migrator credential may read and append for its database only; it cannot delete, rewind or administer; key custody (signing) is separate from register administration.
7. **Audit**: every append and every administrative action logged outside the register.
8. **Replication**: linearizable writes (single leader or consensus); no multi-writer eventual consistency.

**Vault KV v2 with CAS (candidate, not accepted):** KV v2 gives per-key check-and-set and version history, which satisfies (1) and (4) for one key per database. It does **not** by itself satisfy (2) (a policy with `delete`/`destroy`/`metadata` capabilities, or a Vault snapshot restore, rewinds it) or (3). Acceptance would require: migrator policy limited to `create/update/read` on its key path (no `delete`, `destroy`, `metadata` write), audit devices enabled, snapshot-restore procedure gated by the founder, and the independent anchor of (3). Not provisioned (Stage C).

## 11. M24 / M33 proof (measured)

`tests/test_release_trust_continuity_postgres.py`:

**Fences** (`test_execution_fences_are_independent_and_each_sufficient`): the reservation's attempt id is replaced between reservation and execution (as a competing actor would). Measured per case: synthetic table present?, ledger, release rows/state, receipts, exit/code.

| Case | Outcome | Table | Ledger | Receipts | Release |
|---|---|---|---|---|---|
| both fences | 7 `lock_lost` | absent | unchanged | unchanged | `executing` (consumed; blocks until signed recovery) |
| initial fence removed (Stage B M24) | 7 `lock_lost` (final conditional transition) | absent | unchanged | unchanged | `executing` |
| final fence removed | 7 `lock_lost` (initial fence) | absent | unchanged | unchanged | `executing` |
| **both removed (compound)** | **0 — commits** | present | advanced | +1 | `succeeded` |

Each fence alone is sufficient; together they are not redundant code — removing both lets an execution that no longer owns its reservation commit. Source-level mutation results: §13 (B1-M30/31/32).

**Postflight** (`test_postflight_detects_incomplete_or_misreported_execution`):

| Fault injected in the executor | Detected by | Outcome | Effects |
|---|---|---|---|
| reports an extra version it did not apply | applied-set comparison | 5 `postflight_incompatible` | rolled back; failed receipt |
| applies nothing but reports the approved set | measured ledger (and head ≠ approved revision) | 5 | rolled back; failed receipt |
| applies an unexpected extra ledger version | measured ledger (and undeclared newer version) | 5 | rolled back; failed receipt |
| receipt persistence fails | receipt enforcement | 5 `receipt_persistence_failed` | rolled back; stays `executing` (recovery required) |

Partial SQL failure and runtime incompatibility remain covered by Stage B (`test_failed_migration_is_recorded_consumed_and_rolled_back`, `test_postflight_refuses_an_approved_migration_that_breaks_the_runtime`). Limitation: a migration whose SQL advances the ledger without its DDL is indistinguishable from the approved bytes (the executed SQL *is* the verified bytes; result fingerprints are recorded, not pre-approved).

## 12. Bootstrap and adoption proof

| Authority state | Result |
|---|---|
| absent | signed bootstrap applies 0214 (Stage B) |
| empty, conformant | adopted: `applied == []`, receipt 1 |
| empty + dropped / disabled trigger, dropped unique index, modified constraint, excess table grant, schema `USAGE` grant, default privilege, changed owner, extra table, extra function, replaced function body | `authority_schema_nonconformant` — zero effect on catalog, rows, register |
| non-empty | `authority_state_not_empty` (Stage B) |
| restored to empty with external security history | `bootstrap_already_consumed` (same or different policy) |
| wrong database / artifact / ledger | Stage B refusals |

No historical receipt is ever fabricated: adoption records only the bootstrap it performs (`applied: []`, outcome `bootstrapped`); the adopted pre-existing 0214 is observed state, not a governed execution.

## 13. Results

### PostgreSQL

Mandatory PostgreSQL proof membership (the CI `migrations_replay` and `db_postgres_verify` steps, including the new `tests/test_release_trust_continuity_postgres.py` on both majors), cleared environment, each major from a freshly created database on the accepted images (PG16 `pgvector/pgvector:pg16` 16.13, pgvector 0.8.2; PG18 `pgvector/pgvector:pg18` 18.4, pgvector 0.8.6), localhost-bound, synthetic keys only.

| Major | Passed | Failed | Skipped |
|---|---|---|---|
| PostgreSQL 16 | 1,723 | 0 | 0 |
| PostgreSQL 18 | 1,675 | 0 | 0 |

`tools/ci/check_pg_proof_junit.py 16=… 18=…` (exact, against an independent unfiltered collection): OK (16, 18).

Superseded local runs are preserved in the evidence package, not discarded: an interim pair that predates two later-added tests (the new checker refused it for exactly those two cases), and one PG16 run in which the replay test found a database already migrated by the interim run in the same long-lived container (local state; CI service databases are fresh, and the runner now recreates the database per major).

Defect reproduction on the predecessor (`0bacd81f`): D1, D2, D3, D4 (production and unset `FG_ENV`), D5 reproduced on both majors before the fix; the same tests pass after it.

Affected `fg-full` shards (10-way split, CI-equivalent, SQLite): shards 0, 1, 2, 3, 8, 9 pass with no failures; shard 6 passes except four `test_cz_run3_readiness_integration_repair_001.py` cases that fail only on stale offline-simulation evidence, which is regenerated as the final source step (results after regeneration are in the evidence package).

### Mutation campaign

48 mutations executed in isolated worktrees, one at a time, against the new and existing tests; every touched file restored and hash-verified after each mutation.

| Classification | Count |
|---|---|
| SECURITY_EFFECT_DETECTED | 31 |
| CONTROL_DEGRADATION_DETECTED | 8 |
| CONTAINED (a second independent control refuses; state-verified) | 9 (M09, M12, M15, M18, M20, M30, M31, M34, M48) |
| NOT_DETECTED | 0 |
| INVALID | 0 |
| NOT_APPLICABLE_WITH_PROOF | 1 (M49) |

Round 1 left six mutations not detected. Each was closed by strengthening a test (exact-fingerprint revocation unit test; stale-CAS race injected on `security_state`; register-side policy substitution test; continuity classification added to the M05 detector; M18 reclassified contained because the ACL embeds the owner; M38 detector corrected). No security control was weakened to make a mutation pass. Both rounds are preserved in the evidence package (`MUTATION_RESULTS.json`, `MUTATION_RESULTS_ROUND2.json`).

### Performance (synthetic, local; not an SLA)

Disposable localhost PostgreSQL 18.4, synthetic keys, medians unless stated.

| Measurement | Result |
|---|---|
| Ed25519 `verify_signed` | 0.051 ms |
| Canonical serialization | 0.004 ms |
| Manifest build | 6.4 ms |
| Trust-policy chain verification, 1 / 100 / 500 policies | 0.17 / 17.6 / 88 ms |
| Security continuity check, 1 / 100 / 1000 revocations | 3.6 / 4.2 / 10.5 ms |
| Offline receipt verification, 10,000 receipts | 134 ms |
| Exact JUnit proof check, 5,000 cases | 1.53 s |
| Bootstrap (including database clone) | 412 ms |
| Status | 78 ms |
| Governed release at 1 / 100 / 500 revocations | 200 / 222 / 276 ms (p95 203 / 223 / 286 ms) |
| Reconcile, no drift, 500 revocations | 104 ms |

Stage B governed release median was 199 ms; the continuity and epoch fences add no measurable cost at small revocation counts and grow linearly with revocation history.

### Integrated gates

| Gate | Result |
|---|---|
| `make fg-security` | 1,813 passed, 1 skipped |
| `make agent-unit` | 688 passed, 1 skipped |
| `make ci-assessment-security` | 399 passed |
| `make test-core-invariants` | 56 passed, 2 skipped |
| Light gates (fg-contract, sql-migration-percent-guard, check-core-rls, check-connectors-rls, testing-module-workflow-check, audit-coverage-check, security regression, invariant coverage, timeout hierarchy, shard validate, soc-review-sync) | all pass |
| mypy (changed files) | no errors |
| `make fg-fast-full` | passes every gate up to `verify-offline-simulation-evidence`, which requires the regenerated evidence; the post-regeneration run is recorded in the evidence package |

## 14. Production deployment event reconciliation (#954)

Stage B's record and PR said *merge blocked pending deployment containment*. PR #954 merged and a Railway deployment (`762be886-15b6-4174-ae23-6336a3ffb9b0`, created 2026-12-02 10:25:35 EST, reported SUCCESS; previous `a4d52d59-4340-4aac-b4f4-e4a2ad346810` REMOVED) appeared ~3 s later. This is strong circumstantial evidence of automatic deployment of the #954 merge commit. It does **not** establish the deployed commit, the artifact digest, who initiated it, the execution mode, whether 0214 executed, whether the authority tables are empty, or whether any schema execution was governed. Nothing here contacted production. The historical record is preserved: containment was **not** established before the #954 merge.

**Operator-controlled read-only verification plan** (each item requires separate founder authorization; none performed):
1. Railway: active deployment id, its source commit, image digest (if exposed), trigger (`source`/`manual`), creator; current auto-deploy setting for the service (read via API; record raw response digest).
2. Railway variables: **names only** of `FG_DB_MIGRATION_URL`, `FG_DB_EXECUTION_MODE`, `FG_ENV` (values never exported; `FG_ENV` value may be recorded).
3. Database, with a read-only credential (`FG_DB_STATUS_URL`) and `python -m api.schema_migrator --status` (READ ONLY transaction): database id, ledger head and fingerprint, schema fingerprint, `authority` (absent/empty/governed), pending versions.
4. If authority is present: row counts of the four authority tables; `authority_conformance` result (a bootstrap dry-run without signatures is not available — run the status plus a catalog export reviewed against §12).
5. Runtime role privileges: `has_table_privilege` for the runtime role on `schema_migrations`, `schema_compatibility`, `fg_release_authority.*`.
6. Elevated credential presence: Stage A `elevated_credential_presence` startup diagnostic (names only) from logs.

Each result is classified OBSERVED (with raw-response digest) or NOT_VERIFIED. If 0214 is present and the authority empty, the Stage C bootstrap uses the §12 adoption path; if non-empty or nonconformant, STOP.

## 15. Deployment containment contract

Separate authorities: PR approval, merge authorization, build authorization, artifact publication, deployment authorization, migration authorization, runtime activation. A passing gate is none of them.

Repository CI **cannot** prevent Railway's native source-triggered auto-deploy; only the live Railway setting can. The contract (`tools/release/check_deployment_containment.py`) requires: environment, service, observed trigger policy (`disabled`/`manual_approval_required`) and how observed, approved deployment authority, exact source revision, artifact digest (or null), digest of the raw configuration observation, observation time and expiry (≤ 24 h), founder authorization reference, external-setting verification method and verifier, remaining limitations. Results: BLOCKED (no evidence) / INCOMPLETE / EXPIRED / STRUCTURALLY_COMPLETE_UNAUTHENTICATED. There is no PASS: authenticity of the observation and of the founder authorization is not verifiable by the repository. Current status: **BLOCKED**.

## 16. Execution receipt authentication specification

Independent claims (never one `verified=true`): structural validity; digest integrity; chain continuity; approval authenticity (historical, under the cited policy version and supplied revocation history); artifact provenance (approval ↔ attestation ↔ verified artifact, at execution time); **execution authentication** (attestation); external head corroboration; current trust continuity (not offline).

`execution_attestation` payload binds: `attestation_version`, `receipt_digest`, `receipt_sequence`, `database_id`, `release_id`, `attempt_id`, `artifact_digest`, `executor {identity, run_id}`, `security {epoch, trust_policy_digest}`, `result {ledger_fingerprint, schema_fingerprint, ledger_head}`, `outcome`, `issued_at`. Signed by an `execution_attest` key of the policy the receipt names; that purpose cannot be combined with any other on a signer (policy validation), so an approval key can never attest execution. Signing happens after commit, outside every transaction and lock; failure → exit 7 `execution_attestation_failed` / `_mismatch`, result `committed`, `execution_authentication: failed` — never reported authenticated. v1 receipts (Stage B) remain valid and are reported unsigned; an attestation cannot authenticate a v1 receipt. No production execution key exists (Stage C); the root never lives in the migrator.

## 17. Offline verifier

`tools/release/verify_release_receipts.py` adds `--revocation`, `--attestation DIGEST=FILE`, `--expect-environment`. The verdict's `claims` reports each dimension; `current_authority` is always `not_established (historical evidence only)`; `signers_revoked_since_issuance` lists approvals still historically authentic whose signer was revoked later. Refusals cover: modified, missing, reordered, duplicated, truncated chains; replaced head; wrong external head; wrong artifact/database/scope; wrong or revoked execution signer; wrong signing purpose; unknown trust-policy digest; regressed security epoch; revoked signer at issuance; revoked release presented as succeeded; unsigned receipt presented as authenticated; synthetic evidence presented under another environment. Runs without database access.

## 18. Rollback and forward compatibility

- **No migration**: schema compatibility is unchanged from Stage B (0214 declared compatible with head 0213).
- **Runtime compatibility**: Stage B.1 reads Stage B databases unchanged; v1 receipts remain verifiable; v2 receipts are written from now on.
- **Release-authority compatibility**: a Stage B (#954) binary run as the migrator against a B.1-governed database would not consult the register's security state — it must not be activated as the migrator once B.1 has governed a database (operational rollback authorization, founder). The API binary is unaffected.
- **Security-epoch compatibility**: the register's security state is append-only; rolling back the migrator never rolls it back.
- **Floors**: unchanged from Stage B §31 for the API. Restoring elevated API credentials is not a rollback mechanism. Never drop release-authority tables or rewrite migration history as rollback.
- **Pre-bootstrap production effect of merging B.1**: a production API boot with **nothing pending and nothing missing** starts with no DDL and no grants; with a pending migration or a missing model table it **refuses to start** (`production_target_requires_governance`). Merge therefore remains blocked on containment and on the §14 reconciliation.

## 19. Stage C transition plan (updates Stage B §31; not executed)

| # | Phase | Preconditions | Authority | Evidence | Interruption | Stop conditions | Founder auth |
|---|---|---|---|---|---|---|---|
| 1 | Deployment containment | — | founder | containment contract document (§15), live observation | none | auto-deploy still on | **yes** |
| 2 | Active provenance + production reconciliation (§14) | 1 | founder | read-only status, raw digests | none | authority non-empty / nonconformant / unexpected ledger | **yes** |
| 3 | Signing roots (offline, separate custody); purpose-separated keys (`release_approve`, `build_attest`, `revoke`, `recovery_approve`, `execution_attest`) | — | founder | fingerprints only | none | any key exported online | **yes** |
| 4 | CI build attestation (OIDC-bound `build_attest`) | 3 | engineering + founder | signed attestations | none | attestation not reproducible | **yes** (key) |
| 5 | Deployment-controller artifact verifier | 4 | engineering | digest + attestation check | none | self-declared identity accepted | yes |
| 6 | External register + trust continuity (§10 acceptance incl. independent anchor) | — | founder | adapter acceptance tests | none | any §10 item unmet | **yes** (cost/infra) |
| 7 | Migrator service (Stage A T1), pins, no domain, manual deploys | 5, 6 | founder | service config | none | API holds migrator vars | **yes** |
| 8 | Read-only production `--status` | 7 | founder | status JSON | none | drift | **yes** |
| 9 | Signed bootstrap or signed adoption (§12) | 8 | founder roots | receipt 1, offline verification | brief lock | nonconformant authority | **yes** |
| 10 | Execution attestor (dedicated key) | 3 | founder | attested receipts | none | shared purpose | **yes** |
| 11 | Restricted API (T3), remove elevated vars (T4), enforce rejection (T5) | 9 | founder | readiness, privilege checks | restart | readiness fails | **yes** |
| 12 | Bounded authenticated runtime verification | 11 | founder | receipts + attestations verified offline | none | any refusal unexplained | yes |
| 13 | Restore and rollback rehearsal (disposable copy) | 12 | founder | restore → reconcile → recover drill | none | any rollback of security state | **yes** |
| 14 | Final production assurance | all | founder | package | none | — | **yes** |

Cost: register and anchor infrastructure and key custody may be billable — not provisioned. Commercial activation remains separately gated.

## 20. Capability matrix

| Capability | Implemented locally | Independently tested | Prod infra required | Prod activation required | Operationally proven |
|---|---|---|---|---|---|
| Signed, purpose-scoped release authorization (B) | yes | PG16/18 | keys | yes | no |
| Exact artifact + migration-byte binding (B) | yes | PG16/18 | CI attestation, verifier | yes | no |
| Restore-resistant trust continuity (B.1) | yes | PG16/18 (real restores) | external register + anchor | yes | no |
| Durable revocation (key material) (B.1) | yes | PG16/18 | register | yes | no |
| Replay-resistant execution (B) | yes | PG16/18 | register | yes | no |
| Transactional evidence, receipts v2 (B.1) | yes | PG16/18 | — | yes | no |
| Authenticated execution provenance (B.1 contract) | interface + verifier | PG16/18 (synthetic signer) | execution signer | yes | no |
| Explicit recovery authority, no security rollback (B.1) | yes | PG16/18 | register | yes | no |
| Independently verifiable assurance (offline) | yes | unit + PG | — | — | no |
| Machine-enforced refusal under incomplete evidence | yes | PG16/18, unit, mutations | — | — | no |

The defensible value is the composition — independently authorized privileged change whose authority survives restore, compromise and operator error, with refusal under incomplete evidence — demonstrated by behaviour and evidence, not by the choice of Ed25519 or PostgreSQL. No exclusivity, certification or competitor claim is made.

## 21. Remaining risk register

| Risk | Severity | Status | Owner |
|---|---|---|---|
| No production register / anchor / keys / attestor / artifact verifier | P0 (activation) | BLOCKED — Stage C | founder |
| Production schema and authority state unverified (#954 auto-deploy) | P0 | NOT_VERIFIED — §14 | founder |
| Deployment containment not established | P0 (merge) | BLOCKED | founder |
| Register restore/rollback without an independent anchor is only partially detectable | P1 | contract §10 | Stage C |
| Mis-declared `FG_ENV=dev` process holding a production migration credential (pre-bootstrap) | P2 | residual §9; closed by Stage C T4 + bootstrap | Stage C |
| Superuser / register operator acting maliciously | — | trust assumption; detected not prevented | — |
| conftest collection hooks affect the independent collection too | P3 | static coverage check remains | CI |
| Admin Gateway / projection worker outside release authority | P2 | separate directives | — |
