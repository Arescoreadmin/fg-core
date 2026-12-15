# FG-PRODUCTION-RELEASE-AUTHORITY-001C2.3B — canonical migrator integration and authenticated recovery continuity

Program: FG-C1-PRODUCTION-ACCEPTANCE-OPERATIONS-001 (founder decision D-4,
Stage C2.3 amendment, #984). Status: **implemented and synthetically
verified** on disposable PostgreSQL 16 and 18. Real AWS behaviour,
permissions, retention, latency, administrative separation and cost are NOT
verified (C2.3C, not authorized). Production remains NOT_VERIFIED.

Not standalone: this is part of FrostGate's shared release authority. It holds
no tenant or customer evidence.

## 1. What changed

| Component | Change |
|---|---|
| `api/schema_migrator.py` (the only executor) | Continuity gate before admission, recovery, reconciliation and bootstrap. Every register mutation is anchored immediately after it. Register head re-checked under the lock. Reconcile completes a one-transition anchor lag. Explicit provider construction in `run()`. |
| `api/release_continuity.py` (new) | `construct_providers` (explicit modes); `verified_ledger` (canonical signed-evidence verification); `database_evidence`; `assessment`. |
| `api/release_anchor.py` | `VerifiedLedger` / `LedgerEvidenceInvalid` types; `ledger_binding`; `catch_up_transition`; additive optional `ReconciliationInputs.ledger`; corrected `recover_accept_restored` shape. |
| `api/release_anchor_s3.py` | Bounded-concurrency exhaustive version fetch (`read_concurrency` 1–16, default 4). |
| `.github/workflows/ci.yml` | **Workflow change (additive):** `tests/test_release_continuity_postgres.py` joins the PostgreSQL 16 and 18 proof lanes. The `migrations-replay` invariant proof requires every enforcing test to run on both majors. |

No migration, no customer-facing API change, no new executor, ledger or
authority. Every new decision uses the existing contracts.

### 1.1 Contract corrections (evidenced)

1. **`recover_accept_restored` shape.** C2.2 required the adopted sequence to
   be strictly lower than the register's. The canonical migrator adopts a
   restored database by appending its own signed-recovery receipt at
   restored head + 1, which equals the register sequence when exactly one
   receipt was lost. That legitimate, signed recovery was refused. The rule is
   now: sequence ≤ the register's, epoch + 1, and a different (sequence,
   receipt) pair. Every other shape is still refused (unit tests; PostgreSQL
   `test_restore_then_signed_accept_restored_with_equal_sequence`).
2. **Anchor release ids.** C2.2 accepted only RFC 4122 version 4 ids (the
   approval grammar). The canonical executor gives a governed trust update
   the deterministic id `uuid5(NAMESPACE_URL, "fg-trust-update:" + digest)`,
   so every trust update failed at its reserve anchor record
   (`anchor_evidence_malformed`) and governed trust rotation was
   unanchorable. The anchor now accepts version 4 and version 5 ids only.
   PostgreSQL test:
   `test_trust_update_is_anchored_and_its_receipt_bound_to_the_policy_chain`.
3. **`ReconciliationInputs.ledger` (additive, default `None`).** `None` keeps
   the C2.2 behaviour for non-production callers. A production assessment
   without verified ledger evidence is `UNKNOWN`
   (`anchor_authenticity_unverified`) and never authenticated.

## 2. Call boundaries and authority dependencies

```
governed operation (apply / revoke / trust-update / recover / reconcile / bootstrap)
 1. existing checks, unchanged: credentials, runtime-role separation, ledger
    measurement, security continuity (DB == register), signed document
    verified against the CURRENT trust policy and revocations, artifact
    provenance, target and predecessor binding
 2. continuity gate (outside every database lock):
      DB read-only txn -> database evidence + verified_ledger(...)
      register.head / security_state
      anchor read (bounded, exhaustive)
      assess(...) -> decision; per-operation allowance (section 3)
 3. mutations, each "register first, anchor second":
      _before_mutation: register identity == last assessed or anchored, else refuse
      register mutation
      _anchor_after: record_transition(...), else exit 7 anchor_record_failed
 4. execution (apply/bootstrap/trust-update): unchanged single-transaction
    execution; under the advisory lock only the register head identity is
    re-checked (no anchor I/O)
 5. post-commit: register finalize -> anchor finalize -> execution attestation
```

A consistent assessment never authorizes. It is checked in addition to the
signed authorization, never instead of it. No single authority decision
substitutes for the set.

## 3. Gate allowances

| Gate | Proceeds only when |
|---|---|
| admission (apply, revoke, trust-update) | `CONSISTENT`. A trust-update retry may also show `trust_policy_rollback_detected` when the register already holds exactly the root-verified successor of this operation. |
| recover (governed) | `RECOVERY_REQUIRED` with the signed recovery approval **bound** (action, target, observed sequences), or the interrupted-release state (`release_in_progress`, with an optional `anchor_lag`) with a signed `mark_failed` |
| reconcile | `CONSISTENT`, `PENDING_TRANSITION`, or `RECOVERY_REQUIRED` whose action is `reconcile` (security re-record). It ends with a `result` gate that must be `CONSISTENT`. |
| bootstrap | Only `anchor_genesis_pending` and/or `bootstrap_required`, or the retry case where the register holds exactly this verified bootstrap policy |

Refusal codes are `recovery_continuity_<decision>`, with the reasons in
`detail`. Exit code 7 is used for pending, recovery or authorization-missing
decisions; everything else exits 6.

**Anchor requirement.** A production-capable environment always requires the
anchor, and without one it refuses (`recovery_continuity_unavailable`).
Elsewhere, a configured anchor is always enforced. Non-production processes
with no anchor keep the pre-C2.3B behaviour, so the existing Stage B test
worlds are unchanged.

Interrupted-bootstrap recovery (no ledger exists yet) is gated too
(closeout §15). The only admissible findings are those of an interrupted
bootstrap, together with a signed `mark_failed` and the root-verified
bootstrap policy.

## 4. Historical authenticity

**What is verified.** `verified_ledger` reads the ledger once, read-only:
- **Receipts:** chain, digests, continuity, environment, receipt policy and
  security epoch. Every non-trust-update receipt's authorizing document
  (release, bootstrap, recovery) is verified by `verify_receipt_chain`: under
  the trust-policy version it cites, by a key authorized for its purpose and
  not revoked **at issuance**, with the receipt scope equal to the approval.
- **Trust-update receipts:** the authorization digest must be a policy of the
  chain verified by `verify_policy_chain` against the pinned roots.
- **Revocations:** verified historically.
- **Recovery approvals:** parsed into (action, recovers release, recovers
  authorization) facts.

**How anchor records bind.** `ledger_binding` replays the anchored lineage.
An `accept_restored` record supersedes the abandoned timeline above the
restored head. Then:
- Every live receipt-producing record at or below the ledger head must equal
  the verified receipt at that sequence and carry the verified authorization
  (finalize), or a verified recovery approval of the anchored action and
  target.
- Every reservation followed by a receipt must be concluded by that receipt,
  or by a verified `mark_failed` of exactly that release.
- Every anchored security document must be a verified ledger document.

Records above the ledger head (a restored database) are the restore signal,
handled by the database/register comparison. A trailing reservation confers
nothing.

**Outcomes:**
- A tampered or untrusted signature, even with an unchanged digest, makes the
  ledger evidence invalid: `EVIDENCE_INVALID` (`ledger_evidence_invalid`).
- An anchor record not bound to verified evidence is `INCONSISTENT`
  (`anchor_*_unauthenticated`).
- A database row or matching digest alone is never accepted.

Historical authenticity is not present authorization. New operations are
still admitted only after the migrator verifies their own signed documents
against the **current** policy and revocations, and a signer revoked after
issuance is not retro-invalidated as history.

**Established in synthetic testing** (PostgreSQL 16/18):
- A forged `accept_restored` record whose digest names no signed approval
  assesses `CONSISTENT` under C2.2 alone (positive control for the gap). With
  the ledger binding it is refused (`anchor_recovery_unauthenticated`).
- A ledger document re-signed by an untrusted key with its digest unchanged
  is refused.

**Limitations (documented, fail closed):**
- **Execution attestations:** retained in the ledger since the closeout
  (section 16, migration 0219) and verified with every receipt. A database
  that predates 0219 still lists `execution_attestations_not_retained_in_ledger`;
  receipts without a retained attestation are classified `unattested`.
- **Recovery approvals:** corrected in the remediation pass (section 14).
  They are now verified under the policy their v2 receipt binds.
- **Corrected in the remediation pass (section 14):** a governed trust update
  run with an execution attestor failed `execution_attestation_failed` /
  `authorization_invalid` (reproduced on main `17af865f7`).
- **Anchor records remain unsigned.** Their authenticity now derives from
  binding to signed ledger evidence, not from a signature on the record.

## 5. Cross-system consistency

PostgreSQL, the register and the anchor share no transaction. The C2.2 order
and its one-transition lag are unchanged.

- **Anchor write fails after a register mutation:** exit 7
  `anchor_record_failed`. The register mutation is never undone or hidden.
- **Reservation not anchored:** nothing executes; the fence and the
  reservation remain.
- **Finalize not anchored:** the receipt is committed, the execution
  attestation is still produced, and the exit is 7.
- **Any later admission:** refused while the anchor lags or a release is
  pending.
- **`--reconcile`:** completes the lag from register and verified-ledger
  evidence (`catch_up_transition`). It never guesses: ambiguity refuses
  `anchor_catch_up_undecidable`. A pending reservation then still needs the
  existing signed `mark_failed`.
- **Under the advisory lock:** the register head identity is re-checked; any
  movement since the assessment refuses `recovery_continuity_changed`.

## 6. Deadlines and resource containment

- **No anchor I/O under the schema lock.** Anchor and register reads for the
  gate happen before the lock. Under the lock, only the existing register
  reads (pre-existing) plus one head-identity read happen. Each is bounded by
  the register adapter's per-operation deadline (default 10 s, maximum 30 s).
  The migrator's lock-acquisition timeout defaults to 60 s and is
  configurable from 1 to 600 s. An operator setting it below the register
  deadline shortens only the wait for the lock, not the work done under it.
  PostgreSQL test: `test_no_anchor_io_while_the_schema_lock_is_held`.
- **The anchor read deadline bounds the whole read** (C2.3A correction). No
  fetch starts after the deadline. With concurrency the elapsed bound is the
  deadline plus one in-flight fetch per worker, and each fetch is bounded by
  the per-request connect/read timeouts and attempts. PostgreSQL test:
  `test_slow_anchor_read_is_bounded_by_the_deadline` (1 s deadline, 2 workers,
  refused with no side effects).
- **Bounded retries:**
  - `record_transition`: 3 attempts by default (at most 5) with bounded backoff;
  - the S3 adapter: at most 5 attempts per call;
  - the SDKs never retry on their own.
- **Uncertain outcomes are `unknown`**, never success. They are recoverable
  through reconcile catch-up or the signed recovery protocol.

## 7. Verification scalability

| | Result |
|---|---|
| Measured locally (in-memory fake; not AWS latency), 40 versions at 20 ms simulated latency | 8 workers fetch every version, in order, with peak concurrency ≤ 8 |
| Deterministic outcome | identical across runs (lowest-index failure) |
| Deadline under concurrency | at most deadline/latency + one in-flight fetch per worker |
| Estimated, not measured: AWS small-object latency 20–100 ms, deadline 10–30 s, 4 workers | about 400–6,000 records (≈ 200–3,000 releases) before reads fail closed |

The per-write request count is unchanged: n GETs + ⌈n/1,000⌉ LISTs + 1 PUT.
Cumulative work is still O(N²). Concurrency changes latency, not cost.

**Production reliance stays blocked until real latency is measured (C2.3C).**
Authenticated checkpoints would be a separate authority: a signed
checkpoint over (scope, sequence, record digest, ledger head) by a dedicated,
purpose-separated key, verified like any signed document, and never an
unauthenticated cache. That needs its own authorization and is not
implemented.

## 8. Writer authority separation

| Authority | Holder (intended) | Can | Cannot |
|---|---|---|---|
| Release / recovery approval | founder offline keys (purpose-separated) | sign documents | write any store |
| Dedicated migrator | migrator runtime (`FG_DB_EXECUTION_MODE=migrator`) | execute verified documents; write ledger rows; assume writer roles | sign approvals; forge recovery history (fails verification) |
| Register writer | role assumable only by the migrator principal | `GetItem`, `Query`, `PutItem`, `ConditionCheckItem` | update, delete, restore, administer |
| Anchor writer | role assumable only by the migrator principal | put and read versions | delete, bypass retention, change configuration |
| Retention administration | anchor-account administrator | bucket policy and retention | must not hold register or migrator authority |
| Historical verification | anyone with the ledger, anchor and pinned roots | verify | nothing else |
| Execution attestation | dedicated execution key | sign attestations | approve releases |

**Assessment.** The C2.3A specification lets one migrator principal assume
both writer roles. A compromised migrator session can therefore write both
external authorities and the ledger, but it cannot produce signatures:
- forged history now fails ledger binding or verification (`INCONSISTENT` or
  `EVIDENCE_INVALID`);
- the remaining effect is denial of service, not concealed authority.

**Requirement for C2.3C:** separate principals for the register writer and
the anchor writer, and administrators of the two accounts and of the
organization who are not the same people. Credentials alone are not
separation. Validated synthetically:
- providers are constructible only in migrator mode;
- the API never imports them;
- emulator providers are refused in production.

Actual separation: NOT_VERIFIED.

## 9. Dependency isolation

- boto3 1.44.22, botocore 1.44.22 and s3transfer 0.19.3 are pinned exactly.
  jmespath, python-dateutil and six resolve within the SDK ranges, and
  pip-audit is clean.
- The adapters import the SDK only in `connect()`. `api.release_continuity`
  imports no SDK. The API never imports either (subprocess tests).
- **Done in the closeout (section 16.3):** the dedicated migrator profile and
  image carry the SDK and its pinned closure; the API and identity-worker
  images do not (proven on built artifacts).
- DEP-REMEDIATE-006 stays a separate proposed remediation.

## 10. Terraform

Statically validated (section 16.7): the founder ran the section 16.4
procedure on merged main `56056c8cf`; `init -backend=false` and `validate`
both exit 0. This is static validation only. No `plan`, `apply`, backend,
credential or AWS access took place, and nothing here verifies the AWS
services. A reviewed `plan` remains a C2.3C prerequisite (section 12).

## 11. Cost

The C2.3A estimates are unchanged:
- about $0.05/month expected;
- about $1.30/month elevated;
- about $3–8/month with customer managed keys.

Planning ceiling $10, warning $5. These are estimates, not billed costs.

C2.3B adds **one anchor read per gated operation** (n GETs + ⌈n/1,000⌉ LISTs)
on top of the per-append reads, so roughly 4n GETs per release instead of 3n.
That is still well under the ceiling at the modelled volumes. The read
deadline, not cost, binds first.

## 12. C2.3C prerequisites (actionable)

1. Founder authorization for procurement, accounts, budget, provisioning,
   test retention (GOVERNANCE, shortest) and real-service testing.
2. `terraform init -backend=false` offline from the reviewed provider cache,
   then `validate` and a reviewed `plan` with synthetic-free inputs.
3. Separate register-writer and anchor-writer principals; named, distinct
   administrators; evidence of who can change bucket policy, retention and
   table settings.
4. Real-service conformance runs:
   - the register suite against DynamoDB;
   - the anchor suite and the S3 adapter tests against S3 (412/409 codes,
     retention fields, delete-marker and new-version detection, denied
     deletes and bypass, `ExpectedBucketOwner`).
5. Measured GET latency and history capacity, then a decision on
   concurrency settings or checkpoint authority before production reliance.
6. Retention duration ≥ chain lifetime (until checkpoints exist) and ≥ the
   backup window plus the restore-detection window.
7. The C3 dependency profile (section 9) and execution-attestation retention
   (section 4).
8. Cost observed over a measured window against the $5 warning and the $10
   ceiling.

Provider acceptance is not production authorization. Production activation
needs C3–C5 and its own founder authorization.

## 13. Mutation and equivalent mutants

24 critical-decision mutants were run, on the unit suites plus the integrated
PostgreSQL suite. Six survived the first run:
- **Real coverage gaps, now covered by new tests:** B10 (trust-update
  receipt not bound to the policy chain), B12 (no register re-check under
  the lock), B13 (mutation start not checked) and B20 (concurrent read
  returns the highest-index failure).
- **B15, equivalent:** the recover gate accepting an unbound authorization.
  Every authorization-binding mismatch `assess` can report (action, target,
  observed sequences, recovered release) is refused earlier by the migrator's
  own recovery checks, so the gate's binding is defence in depth that no
  reachable state distinguishes.
- **B22, equivalent:** catch-up accepting ambiguity. After the
  finalize/mark-failed disambiguation, no two contract kinds share a head
  shape, so `len(kinds) != 1` and `not kinds` cannot differ.

The final-tree campaign is recorded in the evidence archive.

## 14. Remediation pass (founder HOLD, 2026-12-10)

### 14.1 Deficiency register

| # | Location | Before | After | Class | Disposition |
|---|---|---|---|---|---|
| D1 | `release_protocol` execution-attestation payload `release_id` | v4-only grammar. Every trust-update attestation failed `authorization_invalid` (the executor's id is uuid5). | `EXECUTED_RELEASE_ID` (v4 or v5) for executed releases only; approvals stay v4. The anchor reuses the same single definition. | inherited, lifecycle-blocking | **fixed**; PG `test_trust_update_with_the_execution_attestor_is_attested_and_anchored`; mutant R02 |
| D2 | `verify_receipt_chain` recovery approvals | Verified under the LATEST policy. An authorized rotation removing a recovery signer made authentic history `EVIDENCE_INVALID`. | Verified under the policy the v2 receipt binds (the policy it was admitted under), with revocations effective at issuance. Present authority unchanged. | inherited, lifecycle-blocking | **fixed**; PG `test_recovery_history_stays_authentic_after_rotation_removes_the_recoverer` (with present-authority refusal control); mutant R01 |
| D3 | `construct_providers` | One migrator credential context for both writers. | Production requires distinct register-writer and anchor-writer roles in distinct accounts (anchor writer in the bucket owner's account). Each is assumed separately (STS, 15 min, purpose-specific session name), and the two providers never share a session. The Terraform trust policies require the matching `sts:RoleSessionName`. | new | **fixed in software and spec**; unit tests, real-SDK STS Stubber test; mutants R03–R08. Actual separation: C2.3C. |
| D4 | anchor concurrent reads | Worker lifecycle after a deadline was unstated. | Pool joined before return; no fetch starts after the deadline; no thread outlives the read. | new | **verified**; `test_no_verification_work_outlives_the_read_after_a_deadline` |
| D5 | evidence diagnostics | Decisions without timing. | Gate: `ledger_verification_ms`, `assessment_ms`, `ledger_receipts`, `ledger_status`. Anchor record: `elapsed_ms`. No identifiers beyond evidence digests. | new | **fixed** |
| D6 | SDK closure | jmespath, python-dateutil and six unpinned in the image (no constraints at image build). | Pinned at the already-resolved versions (no upgrade); pip-audit clean. | new | **fixed** |
| D7 | equivalent mutants B15, B22 | Asserted, not proven. | Exhaustive head-shape enumeration (46,656 pairs) for B22. Implication test over recovery states × bound and mismatched documents for B15; the residual reconcile-action case is refused earlier by the migrator's security-continuity precheck (existing PG test). | new | **proven**; `test_b22_*`, `test_b15_*` |
| D8 | execution-attestation durability | Attestations emitted in migrator evidence only; not in the ledger. | Historical execution-authentication claims are explicitly refused (`execution_attestations_not_retained_in_ledger` on every ledger-bound assessment). Persistence needs an append-only ledger table. | inherited gap | **resolved in the closeout** (section 16.2, migration 0219) |
| D9 | image isolation | The SDK is installed in the single application image (API and migrator share it). | Import isolation tested for the API and the identity worker; providers only in migrator mode. | inherited packaging | **resolved in the closeout** (section 16.3); image built and verified, not published or activated |
| D10 | Terraform validation | `fmt` only. | The founder ran the section 16.4 procedure on merged main `56056c8cf` (tree `5fbeeb28`): offline `init` and `validate` both exit 0, provider lock unchanged (section 16.7). | environment | **closed (static validation only)**; no plan, apply, backend, credentials or AWS access |
| D11 | restricted roles | Proofs used the Stage A superuser migration identity. | A read-only evidence-verifier role (SELECT on the authority tables; 5 since 0219) verifies the full history and is refused every write (42501). The restricted runtime role is refused even reading the evidence. A non-superuser *migrator* is not the Stage A architecture (residual risk recorded there). | new | **verified**; PG `test_independent_read_only_verifier_role_verifies_but_cannot_write` |

### 14.2 Writer authority: software-enforced vs infrastructure

- **Enforced in software (tested):**
  - distinct writer roles;
  - distinct accounts;
  - the anchor writer in the anchor bucket's account;
  - separately assumed, short-lived sessions with purpose-specific names;
  - providers only in migrator mode;
  - the API and identity worker cannot import them;
  - production refuses emulators and synthetic anchors;
  - every anchor record is bound to signature-verified ledger evidence.
- **Enforced only by independently administered infrastructure (C2.3C):**
  - distinct administrators of the two accounts and of the organization;
  - the trust policies actually deployed;
  - SCPs;
  - bucket-policy change control;
  - retention mode.
- **Residual:** one migrator runtime can assume both roles. It is therefore not an independent party against its own compromise. Such a compromise without signing keys can only deny service: the ledger binding refuses forged history.

### 14.3 Smallest authorization amendments required

1. **D8, execution-attestation retention.** One additive, append-only table `fg_release_authority.execution_attestations`:
   - `receipt_digest` primary key, referencing `receipts`;
   - the attestation `document` (jsonb), its `attestation_digest` and `recorded_at`;
   - an append-only trigger and migrator-only grants, with no runtime grant;
   - written post-commit by `_attest`, and verified historically by `verify_receipt_chain(attestations=...)` from the ledger.

   It needs the next free migration allocation (0219) recorded in the D-4 entry, as I-3 recorded 0216.
2. **D9, migrator dependency isolation.** A migrator image or Dockerfile target installing a migrator profile (the SDK closure) while the API image omits it, plus the dedicated migrator service. This is C3 deployment packaging and needs its own founder authorization, because a Dockerfile change is built on merge.

### 14.4 Terraform: founder-side procedure

On an operator workstation:
1. `cp infra/release_authority_c23/*.tf <scratch>`;
2. extract the `hashicorp/aws` entry of `infra/.terraform.lock.hcl` into `<scratch>/.terraform.lock.hcl`;
3. run `terraform init -backend=false -plugin-dir=infra/.terraform/providers` (offline, checked against the lock-file hashes), then `terraform validate`.

Evidence: init and validate output with exit codes, plus the provider hash line. Until then the specification is implementation-conditional, and C2.3C provisioning stays gated on it.

### 14.5 Capacity envelope (measured locally, synthetic)

- **Integrated governed apply:** p50 0.27 s.
- **Gate assessment:** 10 ms at 20 records.
- **Ledger binding:** 0.58 ms at 2,002 records.
- **Exhaustive version reads** (200 versions at a simulated 10 ms each):
  2.0 / 0.5 / 0.25 / 0.13 s with 1 / 4 / 8 / 16 workers.
- **Supported engineering envelope:** ≤ 10,000 records (`DEFAULT_MAX_RECORDS`), ≤ 16 workers, at most one in-flight fetch per worker after the deadline. AWS capacity is not measured (C2.3C).

## 15. Closeout: residual correctness and resilience review

| Limitation | Class | Disposition |
|---|---|---|
| Interrupted-bootstrap recovery bypassed the continuity assessment | **A, engineering gap** (in scope) | **Corrected.** The recover gate now runs. It admits only `{trust_policy_rollback_detected, register_reservation_without_database_fence}` (optionally with `anchor_lag`), a signed `mark_failed`, and the root-verified bootstrap policy as pending verified security. A tampered anchor is refused. PG: `test_interrupted_bootstrap_recovery_is_gated_then_bootstrap_completes`, `test_interrupted_bootstrap_recovery_refuses_a_tampered_anchor`. |
| Ledger binding could not conclude a reservation abandoned before any ledger existed | **A, defect found by that scenario** | **Corrected.** A reservation at sequence 0, abandoned by a receipt-less `mark_failed` of exactly that release, is classified as concluded pre-ledger and listed as `pre_ledger_bootstrap_recovery_not_ledger_verifiable`, never as authenticated. A receipt-less `mark_failed` once a ledger exists is `INCONSISTENT`. Unit: `test_receiptless_mark_failed_is_classified_only_before_any_ledger`. |
| Recovery from a register rollback or divergence | **B now, C to recover** | **Safely denied:** `INCONSISTENT`, authorization `undefined_founder_ceremony`, never silently accepted. **To recover:** it needs a governed register-restoration ceremony, i.e. a new signed approval type with its own key purpose, binding the anchored head and the verified ledger. That is a protocol and authority extension requiring separate founder authorization; not implemented. |

## 16. Final engineering closeout (D8, D9, D10)

Authorized by the C2.3B closeout amendment to the D-4 entry (merged
`833583b89`). The two section 15 corrections are carried in this change
(cherry-picked with provenance from the preserved commit).

### 16.1 Register-rollback recovery (disposition unchanged)

A safely denied unsupported operation, not a correctness defect: a register
rollback or divergence assesses `INCONSISTENT` with authorization
`undefined_founder_ceremony` and is never silently accepted. Recovering it
needs a governed register-restoration ceremony (a new signed approval type
with its own key purpose, binding the anchored head and the verified ledger),
which is a protocol and authority extension requiring separate founder
authorization. Not implemented.

### 16.2 D8: durable execution attestations

**Storage.** Migration 0219 adds `fg_release_authority.execution_attestations`
to the existing ledger (not a second authority): one row per receipt at most
(primary key `receipt_digest`, a foreign key to `receipts`), with
`receipt_sequence`, `release_id`, `attempt_id`, `database_id`,
`attestation_digest`, `evidence_version` and the signed document. CHECK
constraints bind the columns to the signed payload; a BEFORE INSERT trigger
requires them to equal the referenced receipt; append-only triggers refuse
UPDATE, DELETE and TRUNCATE. Historical migrations are unchanged.

**Write path.** After the execution commits, the register is finalized and
the anchor records the transition, the migrator signs the attestation
(outside every lock), verifies it under the receipt's policy and retains it in
its own short transaction. PostgreSQL, the register and the anchor are not
atomic with each other; every partial outcome is explicit:

| Case | Outcome |
|---|---|
| attested and retained | exit 0; `execution_evidence_retention=retained` |
| no attestor configured | exit 0; `execution_authentication=unsigned`; receipt classified `unattested` |
| attestor failed or returned a mismatching document | exit 7 `execution_attestation_failed` / `_mismatch`, `result=committed`; nothing retained |
| attested, persistence failed | exit 7 `execution_attestation_not_retained` (`persistence_failed`), `result=committed`; the document is in the evidence output |
| attested, schema predates 0219 | exit 7 `execution_attestation_not_retained` (`store_absent`), `result=committed` |
| store present but unreadable | exit 7 (`store_unreadable`); never treated as empty |
| a different attestation already retained | exit 7 `execution_attestation_conflict`; never overwritten |
| interrupted finalization | no attestation is produced; reconcile completes the transition and never manufactures one |
| anchor record failed and attestation outcome | the anchor refusal decides the exit; the attestation outcome stays in the evidence |

**Recovery.** `python -m api.schema_migrator --retain-execution-attestation
--execution-attestation FILE` retains a document the migrator produced but
could not persist. It verifies the whole ledger with the candidate in place
(canonical verifier) and inserts in the same transaction. It is idempotent
(`already_retained`), refuses a conflicting document, and never signs or
back-fills.

**Historical authenticity.** `verified_ledger` reads every retained
attestation and passes it to `verify_receipt_chain`, which checks the
signature under the receipt's own (historical) trust policy by a dedicated
`execution_attest` key, every signed claim against the receipt, and two
rules added by the closeout:

- **Revocation at issuance.** A key revoked at or before the attestation's
  `issued_at` invalidates it; one revoked later is reported in
  `signers_revoked_since_issuance` and does not invalidate it. Before the
  closeout every revocation invalidated it, so a routine revocation would
  have turned retained history into `EVIDENCE_INVALID` (a defect that became
  reachable once attestations are read from the ledger).
- **Timeliness.** `issued_at` must lie within the receipt policy's clock skew
  before, and its maximum validity after, the receipt's database-clock
  `finished_at`. A key holder cannot back-fill an old receipt later.

- **Revoked key material takes its earliest revocation** (pre-existing
  defect, found while evaluating mutation C02; affects approvals and
  attestations). The fingerprint map kept the *last* revocation read, which in
  effective-time order is the latest. Material listed under two ids (an
  alias, or a rotation that relabels a key) and revoked under one id before
  issuance could sign valid-looking history until its later revocation under
  the other id. The state is reachable: recording the later-effective
  revocation first keeps the ledger valid, so the gate admits the backdated
  one. `revoked_material_times` now keeps the earliest revocation of any id
  that ever listed the material, so a revoked id always implies revoked
  material at or before the same time. Both checks are kept (defence in
  depth).

An unreadable store, a row for an unknown receipt and any verification
failure make the ledger evidence invalid (fail closed). Each receipt is
classified `attested` or `unattested`; the assessment lists
`execution_attestations_verified_historical_only` and, when any receipt is
unattested, `unattested_ledger_receipts_present`. The classification is
never an authorization input: an attestation authenticates history and
cannot admit a new execution (its document type is refused as an
authorization). A legitimate rotation does not invalidate history; the
rotation's own receipt binds the new policy, so an attestor holding only a
rotated-out key fails that one attestation explicitly.

`--status` reports `execution_attestations` coverage counts and
`--export-receipts` carries the retained documents for independent offline
verification. Bootstrap structural conformance builds its reference from
every applied authority-schema migration (0214, and 0219 once applied).

**Database authority.**

| Identity | Access |
|---|---|
| migration identity (schema owner) | insert through the migrator; UPDATE/DELETE/TRUNCATE refused by trigger |
| read-only historical verifier (operator-provisioned) | `GRANT USAGE ON SCHEMA fg_release_authority` plus `GRANT SELECT` on `trust_policies`, `releases`, `receipts`, `revocations`, `execution_attestations`; every write refused (42501). Without SELECT on `execution_attestations` verification is refused, not degraded. |
| ordinary API runtime | none (no USAGE on the schema; 42501) |
| identity worker | none |

**Privileged-administration trust assumption.** The triggers and grants do
not bind a superuser or the table owner acting deliberately (for example
`ALTER TABLE ... DISABLE TRIGGER`, or direct catalog changes). Tampering by
such an actor is detected only through signature verification (rows cannot
be forged without the execution key) and the independent anchor, not
prevented. Deleting rows is detectable only as `unattested` receipts.

### 16.3 D9: dedicated migrator image

- `requirements-migrator.txt` is the complete, exactly pinned closure of
  `python -m api.schema_migrator` (19 distributions in the built image). The
  AWS SDK and its pinned transitive packages appear only there; they left
  `requirements.txt` (API image). The identity-worker profile never had them.
  Development installs the profile through `requirements-dev.txt`;
  `make pip-audit` and the `fg-required` pip-audit step audit it.
- `Dockerfile.migrator`: digest-pinned `python:3.12-slim` base; `--no-deps`
  install plus `pip check` (an incomplete closure fails the build); only the
  migrator's import closure (including the ORM model modules
  `construct_schema` loads through `importlib`) and the migration files; no
  installer at run time; fixed unprivileged UID 10001; canonical entry point;
  `FG_DB_EXECUTION_MODE=migrator`. No web framework, ASGI server, routers or
  identity worker.
- `tests/test_migrator_image_spec.py` keeps the image sources equal to the
  import closure and proves no workflow, Make target, compose file or Railway
  configuration builds, publishes or runs it.
- **Containment.** `make docker-build`/`docker-push` and
  `release-images.yml` build only the root Dockerfile and the sidecar;
  docker-ci validates compose only. The migrator image is not published,
  deployed or activated, and Railway configuration is unchanged. Railway's
  API service builds the root Dockerfile from `main`, so after merge the API
  image no longer contains the SDK (content reduction only).
- **Artifact-level proof** (acceptance evidence): the SDK is present in the
  migrator image and absent from the API and worker images; the API starts
  and serves `/health`; the API refuses migrator mode; an API-image process
  cannot construct the release providers; the migrator image applies every
  migration through 0219 to a fresh PostgreSQL database from a read-only root
  filesystem with all capabilities dropped and refuses missing
  configuration. pip-audit of each image's installed inventory is clean. No
  OS-package CVE scanner was available; the base image digest is unchanged
  from the reviewed one.

### 16.4 D10: Terraform static validation (founder-side)

Refused twice by this session's policy (registry download, then offline
`-plugin-dir`); not repeated. Verified prerequisites: the cached provider
`registry.terraform.io/hashicorp/aws/5.100.0/linux_amd64` in the primary
checkout's `infra/.terraform/providers` hashes to the lock-file entry
`h1:edXOJWE4ORX8Fm+dpVpICzMZJat4AX0VRCAy/xkcOc0=`.

```sh
# from the repository root of the closeout commit; no AWS credentials needed
S=$(mktemp -d)
cp infra/release_authority_c23/*.tf "$S"/
awk '/^provider "registry.terraform.io\/hashicorp\/aws"/,/^}/' \
    infra/.terraform.lock.hcl > "$S/.terraform.lock.hcl"
env -u AWS_PROFILE -u AWS_ACCESS_KEY_ID -u AWS_SECRET_ACCESS_KEY \
    -u AWS_SESSION_TOKEN TF_IN_AUTOMATION=1 \
    terraform -chdir="$S" init -backend=false -input=false \
    -plugin-dir="$PWD/infra/.terraform/providers"; echo "init rc=$?"
terraform -chdir="$S" validate -no-color; echo "validate rc=$?"
grep h1: "$S/.terraform.lock.hcl"   # the provider hash line, unchanged by init
```

Evidence that closes D10: both outputs with exit codes 0, the provider hash
line, and the commit. No plan, apply, backend or credentials. Until then A17
is not met and C2.3C stays gated on it.

### 16.5 Mutation assurance (closeout)

Campaign of 57 mutants (the 32 earlier B/R mutants plus C01–C19 and D01–D06)
on `cc412cefa`, PostgreSQL 16, kill = pytest exit 1 only. Baseline 410
passed; every mutant applied once; sources restored and hash-checked;
post-restore 410 passed. **54 detected, 3 survived (B15, B22, C02)**, no
infrastructure errors.

- **B15, B22:** equivalent, as proven earlier (section 13). Their evidence
  tests still run in the suite. The recover-gate change (section 15) adds a
  branch only when the mutated condition is false and always supplies the
  recovery document, so the B15 implication still applies.
- **C02** (attestation key-id revocation check removed): **not equivalent on
  that tree**. With aliased key material and the last-write-wins mapping,
  only the id check rejected an attestation signed after its material was
  revoked. That exposed the defect corrected above. On the fixed tree
  (`d35710a96`) a supplemental run gives: C02 survives; C02b (both checks
  removed), C21 (fix reverted) and C02+C21 are detected. Source-level
  argument: the receipt policy is a chain member that lists the signing id,
  so its material fingerprint is in `revoked_material_times` at or before the
  id's revocation time; both conditions share one branch and one reason, so
  removing the id check cannot change any decision. The exhaustive test
  `test_revoked_id_implies_revoked_material_over_every_chain_shape` (1–3
  policy chains, aliasing, rotation, relabelling, root reuse, every
  revocation time and order) fails under the old rule.

Raw detection 54/57 (94.7%). Equivalence-adjusted: 54/56 = 96.4% with C02
counted as an original-tree survivor that led to a correction, or 54/54 of
non-equivalent mutants on the fixed tree (B15, B22 and C02 proven
equivalent there).

### 16.6 Local performance (synthetic)

PostgreSQL 16 on the workstation, in-memory anchor, 30 releases each. Not
AWS latency.

| Measure | With attestor | Without |
|---|---|---|
| apply p50 | 0.281 s | 0.276 s |
| attestation insert p50 / max | 0.86 / 1.26 ms | n/a |
| historical verification, 31 receipts | 42.2 ms | 26.2 ms |
| verification peak memory | 578 KiB | 431 KiB |

Retained document size is about 1.27 KB. Historical verification is linear,
about +0.52 ms per attested receipt (about +5 s per gate at 10,000
receipts). No checkpointing exists; adding it would need an evidenced
requirement and separate authorization.

### 16.7 D10 result and engineering acceptance disposition (2026-12-12)

**D10 evidence.** The founder ran the section 16.4 procedure outside the
agent session. The private evidence (five files, held outside the
repository) was inspected and is unchanged:

| Check | Result |
|---|---|
| Source identity | commit `56056c8cf696345973e50d6aa052dd52572cc52e`, tree `5fbeeb28d39a8dd31f3bf21a80d1db0bf8c5bc9a`: the #989 merge commit and main at reconciliation; its tree equals the #989 candidate tree |
| Toolchain | Terraform 1.17.1; provider `hashicorp/aws` 5.100.0 (constraint `~> 5.64`) |
| `init -backend=false` (offline, `-plugin-dir`) | exit 0 |
| `validate` | exit 0, "The configuration is valid" |
| Lock file | before and after byte-identical; equal to the provider block of the committed `infra/.terraform.lock.hcl` at `56056c8cf`; `h1:edXOJWE4ORX8Fm+dpVpICzMZJat4AX0VRCAy/xkcOc0=` |
| Provider package | the cached package recomputes to the same `h1:` value (independent recomputation over its two files) |
| Applicability | `infra/release_authority_c23` last changed in #987; #989 did not touch `infra/`, so the validated configuration is the final C2.3B specification |
| Protected audit | checksum verified |

**Integrity versus authenticity.** Terraform reported the provider as
"(unauthenticated)". Installing from a local `-plugin-dir` skips the
publisher-signature check. What this run proves is integrity: the
installed package matches the hash recorded in the reviewed, committed lock
file. It does not prove publisher authenticity. The lock's `zh:` entries came
from an earlier registry installation; no signature verification evidence
from that installation is retained. A signature-verified provider
installation is therefore a C2.3C prerequisite, alongside the reviewed
`plan`. The Terraform update notice (1.17.3 available) is not a defect, and
no upgrade was made.

**A17: PASS (static validation).** It is not AWS verification. Provider
operational acceptance stays NOT_VERIFIED.

**Engineering reassessment.** The closeout scorecard recorded D10 under
testing and verification as "not deducted here: environment-blocked, tracked
as A17". The D10 evidence therefore changes no scored deduction. The weights,
floors and method are unchanged. **Weighted score: 9.655, unchanged; required
9.700; A29 NOT_MET.**

One other unscored deduction is now resolved: the "remote CI not yet
observed" deduction. CI on the candidate and on main `56056c8cf` completed
green, except `prod-auth-smoke`. That check fails because the production API
is down (FG-PRODUCTION-DEPLOYMENT-INCIDENT-001), and it fails the same way
on every main commit since 2026-12-05. Even if this resolution were credited,
the score could not reach 9.700: the shortfall (0.045 weighted) sits in
dimensions scored at their floors. Those are architecture 9.5 (the API image
still carries migrator source, the ORM-model closure coupling and the manual
COPY list), performance 9.5 (linear historical verification without
checkpoints) and maintainability 9.5 (`api/schema_migrator.py`, about 2,950
lines).

**Disposition: FAIL against the 9.7 standard.** There is no veto, every floor
is met, and no substantive correctness or security defect is outstanding.
The remaining deductions are residual design limitations, not defects. The
smallest corrective work that could reach 9.7 would be a bounded,
behaviour-preserving refactor:
- exclude migrator-only sources from the API image;
- extract the attestation and retention commands from
  `api/schema_migrator.py`.

That is new scope and needs founder authorization. Checkpointing is
infrastructure expansion and is frozen.


### 16.8 Bounded engineering correction authorization (2026-12-14)

FG-C1-C23B-ENGINEERING-ACCEPTANCE-CORRECTION-001 is a NEW scope entry in
`customer_one/roadmap_authority.yaml`, under the founder's
FG-C1-RECOVERY-QUALIFICATION-AND-RELEASE-ENGINEERING-CLOSURE-001 directive.
It becomes effective only after explicit founder review and merge of the
separate authorization PR and merged-main checker ALLOW (F1). Preparing or
opening that PR does not authorize implementation. The ONE D8/D9 follow-up
was consumed by #989; it is not reopened. Section 16.7's historical 9.655
FAIL, all weights/floors, and the checkpointing freeze remain unchanged.

The bounded follow-up excludes only proven migrator-only source from the
API image and extracts cohesive attestation/retention orchestration from
`api/schema_migrator.py`, preserving behavior, CLI, evidence, refusal and
transaction semantics and the deterministic migrator COPY closure. Provider
construction stays in `release_continuity`. No ORM, provider, trust or
recovery redesign, generator, checkpointing, dependency, contract, schema,
migration, workflow, infrastructure or deployment configuration change.

Only existing required C23B approved-PR CI replay on positively verified,
disposable isolated synthetic PG16/18 services, using test credentials and
existing infrastructure, is permitted. No local migrations or operational/E1
migration authority. Backup/copy/decrypt/restore require separate explicit
founder F2/F3 approval with exact objectives, retention, custody, source,
target and resources. No production, provider operation, credentials,
spending, publication of images, activation or automatic merge is authorized.

Implementation needs a fresh root ownership release after F1, exact
commit/tree evidence, required CI and independent non-implementer review
before founder merge: exact weighted >=9.700, unchanged eight weights and
floors, every floor met and no veto. No runtime acceptance score is assigned
to these authorization records. Production NOT_VERIFIED; Customer One NO_GO;
C2.3C NOT AUTHORIZED. Preserving a smaller governed release surface protects
the compounding integrity of the institutional evidence history.

### 16.9 Bounded correction implementation (2026-12-14; acceptance pending)

FG-C1-C23B-ENGINEERING-ACCEPTANCE-CORRECTION-001 proceeds from effective
F1 main `1fb2e8e7` (tree `d28c794e`), with explicit founder continuation and
separate implementation ownership. The original authorization review HOLD
and later postmerge governance acceptance chronology remain preserved; no
historical acceptance is backdated. Section 16.7's 9.655 FAIL is unchanged.

The root API image copies from a filtered intermediate source stage.
Only six modules are excluded: `schema_migrator`,
`release_attestation_commands`, `release_continuity`, `release_anchor`,
`release_anchor_s3` and `release_register_dynamodb` under `api/`. Filtering
before the final runtime COPY prevents their bytes entering final image
layers. Existing API and identity-worker imports, parent packages, lazy
imports and conservative existing module-string references are inventoried
statically; exclusions must be disjoint from both runtime closures and a
subset of the migrator closure. Shared `release_protocol` and `release_state`
remain available. Both runtime closures remain SDK-free.
The identity worker uses the unchanged `admin_gateway/Dockerfile`; its
source packaging is not changed by this API-only exclusion.

Attestation signing and retention orchestration live cohesively in
`api/release_attestation_commands.py`. Per-invocation immutable helper
bindings preserve the canonical migrator refusal type, exit codes,
configuration helpers and patchable persistence seams without a runtime
circular import. CLI registration and old helper entry points remain in
`schema_migrator`; the migrator image's exact COPY closure includes the new
module. SQL, signature verification, historical-policy/ledger binding,
postcommit signing and short retention transactions remain unchanged.

Focused pure tests cover valid/absent/unavailable/changed-claim/wrong-key
signing, persistence failure after commit, transaction separation,
idempotency, conflicting documents and pre-0219 absence. PostgreSQL proof
remains the existing required approved-PR disposable synthetic PG16/18 CI;
no local migration execution. Image artifact validation and fresh
independent exact-tree engineering acceptance remain required before founder
merge; source tests alone do not establish either. No score uplift is
claimed here. Manual COPY/ORM-model coupling and linear historical
verification remain; no checkpointing, redesign, new migration, provider
operation or deployment configuration change. Production NOT_VERIFIED;
Customer One NO_GO; C2.3C NOT AUTHORIZED. The narrower release surface
protects compounding institutional evidence integrity.

### Postmerge disposition of #1002 (FG-C1-C23B-POSTMERGE-ASSURANCE-REPAIR-001)

- **Merge:** #1002 merged at 2026-12-14T21:20:14Z as `798aff955`. Its tree `66575d58` equals the
  CI-verified candidate `a6b17bf94`. Required CI: 35 passed, one conditional skip; PG16 replay 2014
  and PG18 replay 1966 passed.
- **Independent engineering review: POSTMERGE ENGINEERING ACCEPTANCE at 9.720.** Weights and floors
  unchanged; every floor met; no technical veto. Started 21:20:14Z, completed 21:26:59Z.
  - The precondition "independent review before founder merge" was **not met**. This is recorded as
    FG-C1-C23B-MERGE-DEVIATION-001, neither ratified nor waived.
  - The acceptance is not backdated, grants no threshold exception, and is not production
    acceptance.
- **Postmerge findings, repaired by REPAIR follow-up FG-C1-C23B-POSTMERGE-ASSURANCE-REPAIR-001:**
  - 4 mypy-gate errors (3 in this PR's new test code, 1 from #998);
  - the `execution_attestation_missing` refusal was not pinned by a test;
  - `api/release_attestation_commands.py` had no invariant mapping.
- **Correction (F5):** the identity worker deploys from `admin_gateway/Dockerfile`, which copies
  `api/`, so the six migrator-only modules remain in that image.
  - This is unchanged by #1002 and not a regression.
  - The earlier validation-record statement that they never enter worker image layers was wrong; it
    is preserved alongside its dated correction in the private evidence.
  - Worker-image exclusion is not authorized; it is deferred to separately scoped authority.
- **Status:** C2.3B overall closure stays HOLD until the REPAIR follow-up passes its own premerge
  independent acceptance. The historical 9.655 FAIL remains preserved.
