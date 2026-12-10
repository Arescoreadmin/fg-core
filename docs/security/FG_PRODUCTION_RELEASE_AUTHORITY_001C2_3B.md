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

Interrupted-bootstrap recovery (no ledger exists yet) is the one transition
not gated by an assessment. The register and the signed recovery govern it,
and the anchor records it.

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
- **Execution attestations are not retained in the ledger.** They are emitted
  in the migrator evidence only, so historical execution authentication
  cannot be re-verified from the database. A bounded corrective authority
  (persisting attestations) belongs to C3. Until then the assessment lists
  `execution_attestations_not_retained_in_ledger`.
- **Recovery approvals** are verified by the canonical verifier under the
  latest policy, not the policy at issuance (the existing
  `verify_receipt_chain` semantics). After a rotation that removes a
  recovery signer, older recovery history would fail closed as
  `EVIDENCE_INVALID`. A bounded correction would extend the canonical
  historical verification to recovery approvals; not changed here.
- **Pre-existing, not changed here:** a governed trust update run with an
  execution attestor fails `execution_attestation_failed` /
  `authorization_invalid`. This reproduces on main `17af865f7`. Registered
  for a separate bounded repair; the trust update itself and its anchoring
  are unaffected.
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
- **C3 activation prerequisite:** a dedicated migrator dependency profile or
  image with the SDK and its transitive closure pinned (a constraints file
  applied at image build), and the API image without the SDK. This is not
  done in C2.3B, because it changes image packaging and deployment.
- DEP-REMEDIATE-006 stays a separate proposed remediation.

## 10. Terraform

Not validated. `terraform init`/`validate` stay refused in this session,
including offline from the reviewed provider cache. This is a **mandatory
C2.3C prerequisite**, using the offline procedure in the C2.3A document
§6. Formatting is not validation.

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
