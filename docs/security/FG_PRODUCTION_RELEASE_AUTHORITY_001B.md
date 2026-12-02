# FG-PRODUCTION-RELEASE-AUTHORITY-001B — signed release authorization and replay-resistant schema execution

**Classification:** P0 REPAIR. Stage B of the combined program:
- FG-PRODUCTION-RELEASE-AUTHORITY-001;
- FG-RUNTIME-ELEVATED-CREDENTIALS-001.

**Authorization:**
- `check_customer_one_roadmap.py --work-class REPAIR` → AUTHORIZED.
- No repository rule requires separate founder approval for a migration under REPAIR (searched: `FOUNDER_DIRECTIVE.md`, `BLUEPRINT_STAGED.md`, the roadmap authority and the plans).
- Migration **0214** was therefore written and tested **on disposable PostgreSQL only**.

**Merge is BLOCKED.** Railway auto-deploys `main`, and the historical API boot would apply 0214 ungoverned (§25), until the founder approves and verifies deployment containment. Production execution is not authorized.

**Base:** `main` `c28a7a678` (#953 squash; tree-identical to the accepted head `45cdba030`).

## 1. Executive summary

Stage B turns the dedicated migrator into a governed schema authority, anchored in the database:
- **Bootstrap.** A database becomes *governed* when a signed bootstrap records a trust policy.
- **Authorization.** From then on, every schema change requires a signed `release_approval` bound to:
  - the exact repository and commit;
  - an independently verified artifact digest and a signed build attestation;
  - the migration manifest of the exact bytes executed;
  - the predecessor ledger and schema fingerprints;
  - the target environment, service and database identity;
  - the runtime role, the trust policy version and a bounded validity window.
- **Admission** is single-use, serialized, revocable and recoverable.
- **Execution** happens in one transaction together with its receipt.
- **Legacy entrypoints** can no longer change a governed database.
- **Receipts** verify offline.

Stage B is engineering only. Production remains in the Stage A state until Stage C (§31):
- **External dependencies:** production has no replay register and no artifact-identity verifier yet. The command line therefore *refuses* every governed mutation (`replay_authority_unavailable`, `artifact_unverified`).
- **Keys:** no production key exists.

## 2. Accepted baseline

| Item | Value |
|---|---|
| Stage A | PR #953, squash `c28a7a678` |
| Stage A evidence | Manifest re-verified; `/tmp/post-953-*.log` left untouched |
| PostgreSQL images | `pgvector/pgvector:pg16` = `sha256:8ed31923…`; `pg18` = `sha256:a44ed2ef…` (identical to the accepted IDs) |
| PostgreSQL versions | PG 16.13 with pgvector 0.8.2; PG 18.4 with pgvector 0.8.6 |

## 3. Current production limitations (unchanged by this PR)

The API still holds elevated credentials and runs the legacy boot (DDL at startup). Also not yet in place:
- deployment containment;
- verified active-artifact provenance;
- a production signing trust root;
- an artifact attestation verifier;
- a restore-independent replay register.

Admin Gateway provenance and projection worker authority also remain open (C2).

## 4. Threat model

| # | Threat | Control | Class |
|---|---|---|---|
| 1 | Unauthorized artifact | The runtime artifact digest comes from an injected verifier (never self-declared) and must equal both the attestation's and the approval's | crypto + **external** (verifier is Stage C) |
| 2 | Unauthorized source revision | Commit bound by approval = attestation = verified artifact | crypto |
| 3 | Tampered migration bytes | The manifest is computed from the bytes read once; the attestation and the approval bind its digest | crypto |
| 4–8 | Approval reused for another artifact, environment, database, service or operation | All are signed claims; the database identity is *measured* (system identifier + datname) | crypto + database |
| 9 | Forged approval | Ed25519 by a key in the trust policy chain | crypto |
| 10 | Stolen, expired approval | Validity window on the database clock; skew bounded by the signed policy | crypto + clock |
| 11 | Replayed approval | Release id and digest unique in the database, **and** consumed globally in the external register | database + external |
| 12 | Concurrent use | Durable `executing` fence (unique partial index) + transaction advisory lock + register compare-and-set | database |
| 13 | Revoked signer | Signed signer revocation (database) and trust-policy rotation | crypto + database |
| 14 | Revoked release | Signed release revocation (database + register); re-checked inside the execution transaction | database + external |
| 15 | Compromised API runtime | The runtime role has no USAGE on the authority schema and no write on the ledger | database |
| 16 | Arbitrary environment changes | No variable selects an authority or satisfies a check; roots are pinned **and** must equal the database chain; the environment/service labels are subordinate to the measured database identity | design |
| 17 | Modified release-state records | Append-only and transition triggers; tampering by the owner is detected by chain re-verification and receipt continuity | database + reconciliation |
| 18 | Stale compatibility evidence | The predecessor is re-measured inside the execution transaction | database |
| 19 | Restore resurrects a consumed approval | Register head > database head → `restore_detected`; ids stay consumed | **external** |
| 20–22 | Interrupted construction, restart after commit, receipt lost | One transaction: commit is atomic with the receipt; register finalization is reconcilable; an uncertain outcome stays `executing` until a signed recovery | database + external |
| 23 | Legacy migration invocation | `apply_migrations` / `construct_schema` refuse changes to a governed database without a live governed capability | database |
| 24 | Advisory lock connection loss | The lock is transaction-scoped on the execution connection: losing it aborts the transaction | database |
| 25 | Schema drift without ledger change | The structural fingerprint is in the predecessor; receipt continuity breaks on out-of-band DDL | reconciliation |
| 26 | Malformed documents | Strict parser: size and depth bounds, duplicate and float refusal, unknown-field refusal, canonical base64 | crypto |
| 27 | Signing-key substitution | Key ids resolve only through the policy; roots are pinned by fingerprint | crypto |
| 28 | Artifact self-attestation | The attestation signer is a separate purpose key; the runtime identity comes from outside the artifact | crypto + external |
| 29 | Partial release execution | Single transaction; postflight checks the exact applied set and the target revision before commit | database |
| 30 | Deployment without migration | The Stage A restricted runtime refuses an incompatible ledger | runtime |

**Outside the local enforcement boundary (stated, not solved):**
- **The database superuser** can execute DDL directly. That is detected (receipt continuity, fingerprints, chain), not prevented.
- **The operator of the migrator's configuration** chooses the root pins at bootstrap time.
- **The production replay register and artifact verifier** are trusted infrastructure (Stage C).

## 5. Trust-boundary graph

```
  roots (offline, pinned by fingerprint in migrator config) ──signs──▶ trust_policy v1 ─┐
                                                              └─signs─▶ trust_update vN ─┼─▶ fg_release_authority.trust_policies
  policy signers by purpose:                                                             │   (re-verified as a chain each run)
    build_attest ──▶ build_attestation(commit, artifact, manifest)                       │
    release_approve ──▶ release_approval(all bindings) ◀── bootstrap_approval (roots) ───┘
    revoke ──▶ revocation      recovery_approve ──▶ recovery_approval
  deployment controller (Stage C) ──▶ verified runtime artifact digest ──▶ migrator
  migrator ──▶ PostgreSQL (migration identity) ──▶ receipts (digest chain) ──▶ replay register head (external)
  API runtime (fg_app) ──✗──▶ fg_release_authority, schema_migrations writes
```

## 6. Schema-authority graph (Stage B delta over Stage A §4)

| Path | Stage B behaviour on a governed database |
|---|---|
| `python -m api.schema_migrator --apply` (governed) | Full admission, then one-transaction execution |
| `--apply` ungoverned | Only when `FG_ENV` is non-production **and** the database was never bootstrapped |
| `api.db.init_db` (legacy boot) | ORM tables missing or migrations pending → `governed_authority_required`; nothing pending → starts (transition safety) |
| `api.db_migrations main --apply` (historical CLI; the `FG_DB_URL` fallback is verified present) | Pending migrations → refused |
| Direct `apply_migrations` / `construct_schema` calls | Same guard (the canonical boundary) |
| `--status` / `--export-receipts` | `READ ONLY` transaction, no lock, optional `FG_DB_STATUS_URL` |
| Admin Gateway Alembic, projection worker | Out of scope (§32–33) |

## 7. Authorization protocol

```
{"protocol": "frostgate.release-authority", "version": 1, "type": <type>,
 "payload": {...}, "signatures": [{"key_id", "alg": "ed25519", "sig": <canonical base64, 64 bytes>}]}
signed bytes = b"FG-RELEASE-AUTHORITY/v1\n" + type + b"\n" + canonical_json(payload)
```

| Type | Signed by | Payload binds |
|---|---|---|
| `trust_policy` / `trust_update` | root threshold (an update: the current roots) | version, roots, root threshold, signers (purposes, environments, services, not_before/not_after), per-purpose thresholds, max validity (≤ 7 d), max skew (≤ 300 s), previous digest |
| `build_attestation` | `build_attest` | repository, commit, artifact digest, manifest digest, builder, built_at |
| `bootstrap_approval` | root threshold | all release bindings + `trust_policy_digest` + `bootstrap_migration{version, sha256}`, operation `schema_bootstrap` |
| `release_approval` | `release_approve` (threshold) | release id; repository; commit; artifact{digest, attestation_digest}; migration_manifest{digest, ordered apply list}; predecessor{ledger, schema, ledger head}; target{environment, service, database_id, schema_revision}; operation `schema_apply`; runtime role; approver; trust policy version; issued_at / not_before / expires_at; supersedes |
| `revocation` | `revoke` | id, kind (release or signer), subject, target, reason, issued_at, effective_at |
| `recovery_approval` | `recovery_approve` | recovery id; the original release id and digest; action (`mark_failed` or `accept_restored_state`); observed fingerprints and database/register sequences; target; window |

## 8. Canonical serialization

- `api.signed_artifacts.canonical_json` (existing authority): sorted keys, compact separators, UTF-8, NaN refused.
- The parser refuses floats, so no numeric ambiguity remains. Timestamps are `YYYY-MM-DDTHH:MM:SSZ` only, and digests are `sha256:<64 lowercase hex>`.

## 9. Signature algorithm

- **Ed25519 only**, from `cryptography==50.0.2`, which is already pinned and already used by `api/signed_artifacts.py` and `services/cgin`.
- There is no algorithm field negotiation: any other `alg` returns `unsupported_algorithm`.
- No custom cryptography.

## 10. Signer trust model

- **The anchor is root fingerprints** (`FG_RELEASE_ROOT_KEYS_SHA256`) configured on the migrator only.
- **At bootstrap,** the supplied policy's roots must equal the pins exactly, and a root threshold must have signed it.
- **After bootstrap,** the database chain is authoritative: re-verified on every run, with the *latest* roots required to equal the pins. A substituted pin, a substituted database row, or a policy signed by unknown roots is refused.
- **Signers** are trusted only for their purposes, environments and services, and only within `not_before`/`not_after`.
- **A key inside a document is never trusted.**

## 11. Key rotation and revocation

- **Rotation:** `--trust-update` with a successor signed by a threshold of the current roots, a higher version, and chained to the current digest. Overlap is achieved by listing both the old and the new signer.
- **Retirement:** `not_after`.
- **Immediate compromise response:** a signed `revocation` of kind `signer` (database), followed by a trust update.
- **Root rotation:** the operator updates the pins after the update is recorded. Until then, the migrator fails closed (`trust_root_mismatch`).

## 12. Artifact provenance

**Repository state (verified):**
- `release-images.yml` pushes tag-triggered GHCR images, with no attestation and no signing.
- Railway builds `api` from source itself.

**The migrator verifies:**
1. a signed `build_attestation` whose manifest digest equals the manifest computed **from the bytes this process will execute**;
2. that the attestation's commit and artifact equal the approval's;
3. a **runtime artifact identity from an injected `ArtifactIdentityVerifier`**, which must equal both.

**Limits:**
- A process cannot verify its own image. The verified identity must come from a deployment controller that checked the OCI digest and attestation before starting the migrator (Stage C).
- The command line constructs only `UnavailableArtifactVerifier`, so a governed apply is refused with `artifact_unverified`.
- No environment variable is read for artifact identity (tested).

**Production artifact identity verification: BLOCKED (Stage C).**

## 13. Migration manifest authority

`build_manifest()` uses the canonical loader (`_load_migrations`). For each file in order, it records the version, relative path, SHA-256 and size.
- **Refused:** symlinks, paths outside the directory, non-UTF-8 bytes, and duplicate versions (the loader's existing refusal).
- **Digest:** `sha256("FG-MIGRATION-MANIFEST/v1\n" + canonical_json(document))`.
- **TOCTOU guarantee:** `apply_migrations(snapshot=…)` executes the snapshot's in-memory bytes, so a file changed after verification is never executed. This is tested by swapping the file mid-execution.
- **Limit:** ORM `create_all` is code, not manifest bytes. It is covered by the artifact digest.

## 14. Predecessor fingerprints

| Fingerprint | Scope |
|---|---|
| `ledger_fingerprint` v1 | sorted applied versions |
| `schema_fingerprint` v1 | sha256 over sorted catalog lines for schemas `public` and `fg_release_authority`: relations (kind, owner, RLS, FORCE, ACL); columns (type, NOT NULL, default, identity, generated, ACL); index definitions and validity; constraints and validation; policies (permissive, roles, cmd, qual, check); triggers and enabled state; functions (identity args, result, **hash** of body, SECURITY DEFINER, volatility, language, owner, ACL, **hash** of configuration); schema owners and ACLs; default ACLs; extensions; attributes and memberships of the roles involved |

- No row data, no passwords, and function bodies and configuration are never exported.
- **Production drift is not normalized away.** The approval binds the predecessor *measured* by `--status` against the actual target, so real drift must be reviewed by the approver, not hidden by the fingerprint.
- **Stage A review:** Stage A accepted any newer schema. Stage B accepts it only when every unknown version is declared in `public.schema_compatibility` (written by its governed migration) with `min_artifact_head` ≤ this artifact's head. Otherwise the result is `schema_ahead_undeclared` (refused). 0214 declares `0214 → 0213`.

## 15. Release-state schema (`migrations/postgres/0214_release_authority.sql`)

The schema is `fg_release_authority`, owned by the migration identity, with all access revoked from PUBLIC.

| Table | Contents and rules |
|---|---|
| `trust_policies` | versioned chain; append-only |
| `releases` | Unique release id, authorization digest and attempt id. Admitted as `executing`; exactly one transition to `succeeded`, `failed` or `abandoned` (trigger). Claims immutable. No delete or truncate. One `executing` per database (unique partial index: the durable fence). |
| `receipts` | sequence-chained digests; append-only |
| `revocations` | append-only |

Also created: `public.schema_compatibility`.

Every percent sign is doubled, following the canonical runner's convention. The migration is forward-only with `lock_timeout` 5 s.

## 16. Database privilege model

| Actor | Authority schema | `schema_migrations` / `schema_compatibility` |
|---|---|---|
| Migration identity (owner) | owns; triggers still enforce append-only and transitions | write |
| Runtime role (`fg_app`) | **no USAGE** (outside `public`, so the blanket grants never reach it) | **read only**: the grant routine now revokes INSERT/UPDATE/DELETE/TRUNCATE after its blanket grant |
| Status credential (optional) | SELECT if granted; otherwise status reports `unknown` (fail closed) | SELECT |

Proven on PostgreSQL: 10 runtime attempts were all denied with SQLSTATE 42501, and the owner's tampering attempts were refused by triggers.

## 17. Replay prevention

The checks run in this order:
1. Database uniqueness (id and digest).
2. A durable `executing` fence.
3. An external register reservation, compare-and-set on the database's receipt-chain sequence.
4. Register finalization with the receipt digest.

A consumed id is never reusable: not after failure, abandonment, recovery or restore.

## 18. Restore resistance

- **Detection:** a point-in-time restore resurrects an unconsumed-looking row set. The register head is then ahead of the database head, giving `restore_detected` for every approval, old or new.
- **Recovery:** only a signed `recovery_approval` with `accept_restored_state`, bound to the observed fingerprints and both sequences, starts a new epoch. Previously consumed ids remain consumed.
- **Fail closed:** with no register available, the result is `replay_authority_unavailable`.
- **Production:** the restore-independent register does not exist yet. It is BLOCKED (Stage C; candidate: Vault KV v2 with check-and-set, existing infrastructure).

## 19. Bootstrap ceremony

**Inputs:** a root-signed `bootstrap_approval`, the `trust_policy`, and the `build_attestation`.

**Preconditions:**
- the authority is absent, or empty with zero rows (legacy may have applied 0214);
- the register head for this database is 0 with no pending reservation.

**Bindings:** artifact, manifest, 0214's own SHA-256, target database, predecessor, policy digest.

**Order:**
1. The external single-use reservation, which provides replay resistance before any table exists.
2. One transaction: lock, re-measure, construct (applies 0214 if pending), record the policy, record the release, write receipt #1.
3. Register finalization.

**Recovery:** an interrupted bootstrap leaves nothing in the database and a pending register reservation. It needs a signed `recovery_approval` (`mark_failed`, verified with the supplied policy), after which a *new* bootstrap id is required.

**Production bootstrap readiness: BLOCKED** on the register, the verifier and the root keys (Stage C).

## 20. Concurrency and locking

| Mechanism | Detail |
|---|---|
| Lock | `LOCK_KEY 0x4647534348454D41` (Stage A), now `pg_try_advisory_xact_lock`, polled with a bounded deadline |
| Reservation | its own transaction under the lock |
| Execution | one connection and one transaction under the lock, with fence re-check (state + attempt id), revocation re-check and predecessor re-measure |
| Stage A defect fixed | The session lock was held on a *separate* connection from the construction engine. Losing that connection released the lock while construction continued. Now the lock dies with the execution transaction (tested with `pg_terminate_backend`). |

Distinct releases from the same predecessor serialize; the second fails its predecessor or migration-set binding.

## 21. Expiration semantics

- **Admission:** issued ≤ not_before < expires; lifetime ≤ the policy maximum; issued and not_before ≤ now + skew; now < expires. The admission clock is the database clock, and a host clock beyond the skew is refused (`clock_untrusted`).
- **No mid-execution expiry:** a transaction that has started is not aborted at expiry. The admission check is the boundary, and execution is bounded by its own transaction.
- **Revocations cannot interleave:** they need the same lock (tested: `lock_timeout` while a release executes). A revocation after commit is recorded but cannot undo committed DDL.

## 22. Recovery state machine

```
admitted ─▶ executing ─┬─▶ succeeded   (commit with receipt; register finalize, or --reconcile)
                       ├─▶ failed      (rolled back; failure receipt; register finalized 'failed')
                       └─▶ abandoned   (register refused the reservation, or signed recovery 'mark_failed')
executing with an unknown outcome blocks the database (release_busy / recovery_required)
                       until a signed recovery bound to the observed state.
```

**Transaction boundaries (actual):**
1. Reservation transaction.
2. Register reservation (external).
3. Execution transaction: ORM construction, SQL migrations, ledger, grants, receipt and state, atomic together.
4. Register finalization (external).
5. On failure, a separate failure-recording transaction.

## 23. Execution receipt

The receipt fields are `RECEIPT_FIELDS` in `api/release_protocol.py`. They include the authorization digest, signer ids, commit, artifact, manifest, target, the predecessor and result fingerprints, the applied set, attempt id, times, outcome and recovery reference.

- **Digest:** `sha256(DOMAIN + "execution_receipt\n" + canonical_json(receipt))`, chained by `previous_receipt_digest`.
- **Authentication: `unsigned-digest-chain`.** Integrity holds relative to the externally recorded head digest. Authorization holds relative to the signed approvals. Receipts do not prove the migrator executed as claimed; no execution-signing key exists (Stage C).
- **Offline verification:**
  - `tools/release/verify_release_receipts.py` (or `api.release_protocol.verify_receipt_chain`).
  - It checks structure, sequence, digests and links; approval signatures against the pinned chain; scope equality; **continuity** (each predecessor equals the previous result, so out-of-band DDL is detected, as tested); and the head against the register.
  - It needs no database access.

## 24. Status and apply semantics

- `--status` is read-only: a `READ ONLY` transaction, no lock, no reservation. It reports the database id, both fingerprints, pending versions, manifest digest, authority state, receipt head and executing release.
- `--apply` is governed per §6.
- Exit codes: 0 ok, 2 configuration, 3 lock timeout, 4 ledger refused, 5 migration failed or interrupted (rolled back), 6 authorization refused, 7 recovery or reconciliation required.

## 25. Legacy execution authority

The production API still boots in legacy mode (Stage A, transitional).

**If this branch were deployed by the current auto-deploy,** the legacy boot would apply **0214** to production at API start. That is ungoverned, but harmless in effect: it creates an empty authority and the compatibility table, and makes ledger writes read-only for `fg_app`. Production then becomes `empty`, not governed.

**This is the merge blocker.** Containment must be in place first. After bootstrap, the legacy boot cannot apply further migrations.

## 26. PostgreSQL proof

**Environment.** Disposable, localhost-bound, tmpfs containers:
- `pgvector/pgvector:pg16` (`sha256:8ed3192326bb…`): PostgreSQL 16.13 with vector 0.8.2;
- `pgvector/pgvector:pg18` (`sha256:a44ed2ef4beb…`): PostgreSQL 18.4 with vector 0.8.6.

The image IDs equal the accepted Stage A identities.

**New module `tests/test_release_authority_postgres.py`:** 27 tests, passing **27/27 on PG16 and 27/27 on PG18**. It covers:
- a valid release, its receipt, and offline verification (in-process and as a separate process);
- out-of-band DDL detection;
- **36 invalid authorizations each refused with zero effect** on catalog, authority rows and register;
- independent artifact identity (environment self-assertion ignored);
- bytes changed after approval;
- **verified bytes = executed bytes** (file swapped mid-execution);
- trust-root substitution (environment pins and an out-of-band policy row);
- rotation and signer revocation;
- release revocation (database + register);
- clone target mismatch;
- **restore cannot resurrect a consumed approval** (with and without the register);
- **three concurrent processes, at most one executes**;
- bounded lock;
- **lock-connection loss** (`pg_terminate_backend`) aborts with nothing applied;
- revocation cannot interleave;
- immutable records and single transitions (10 owner tampering attempts refused);
- bootstrap: signed, bound, single-use, interrupted then recovered;
- bootstrap after a legacy-applied empty authority, and refusal when the authority is non-empty;
- production-like environments governed before bootstrap;
- a failed migration recorded, consumed and rolled back;
- commit without register finalization, then reconciled;
- a lost outcome needing a bound signed recovery (5 wrong recoveries refused);
- **SIGKILL crash** recoverable only by signature;
- runtime role denied 10 ways (42501);
- legacy boot and CLI refused on a governed database;
- read-only status, including with a read-only and an unprivileged credential;
- newer-schema compatibility declarations.

**Mandatory suites** (the modules exactly as the committed workflow lists them: 13 on PG16, 12 on PG18), each major on a fresh database:

| Major | Passed | Failed | Baseline |
|---|---|---|---|
| PG16 | **1,671** | 0 | 1,644 + 27 |
| PG18 | **1,623** | 0 | 1,596 + 27 |

`tools/ci/check_pg_proof_junit.py 16=… 18=…` → `PostgreSQL proof JUnit check: OK (16, 18)`.

**Stage A module** `tests/test_schema_authority_postgres.py`: 16/16 on both majors, after updates for 0214 (applied sets, gap semantics, declared-compatibility semantics, injected-failure location).

## 27. Mutation evidence

| ID | Mutation | File | Result | Detected by | Restored |
|---|---|---|---|---|---|
| M01 | remove signature verification | `api/release_protocol.py` | DETECTED | unit+static, postgres16 | yes `bb09eda9801e` |
| M02 | accept an untrusted signer | `api/release_protocol.py` | DETECTED | unit+static, postgres16 | yes `bb09eda9801e` |
| M03 | accept a revoked signer | `api/release_protocol.py` | DETECTED | unit+static, postgres16 | yes `bb09eda9801e` |
| M04 | ignore protocol domain separation | `api/release_protocol.py` | DETECTED | unit+static, postgres16 (passed) | yes `bb09eda9801e` |
| M05 | ignore repository binding | `api/schema_migrator.py` | DETECTED | postgres16 | yes `af6c7d8fdd02` |
| M06 | ignore commit binding | `api/schema_migrator.py` | DETECTED | postgres16 | yes `e3047963c534` |
| M07 | ignore artifact binding | `api/schema_migrator.py` | DETECTED | postgres16 | yes `e3047963c534` |
| M08 | trust self-declared artifact identity | `api/schema_migrator.py` | DETECTED | postgres16 | yes `af6c7d8fdd02` |
| M09 | ignore migration manifest binding | `api/schema_migrator.py` | DETECTED | postgres16 | yes `af6c7d8fdd02` |
| M10 | reopen migration bytes after verification | `api/db.py` | DETECTED | postgres16 | yes `487c23204305` |
| M11 | ignore environment binding | `api/schema_migrator.py` | DETECTED | postgres16 | yes `af6c7d8fdd02` |
| M12 | ignore target database identity | `api/schema_migrator.py` | DETECTED | postgres16 | yes `af6c7d8fdd02` |
| M13 | ignore service binding | `api/schema_migrator.py` | DETECTED | postgres16 | yes `af6c7d8fdd02` |
| M14 | ignore operation binding | `api/release_protocol.py` | DETECTED | unit+static (passed), postgres16 | yes `bb09eda9801e` |
| M15 | ignore runtime-role binding | `api/schema_migrator.py` | DETECTED | postgres16 | yes `af6c7d8fdd02` |
| M16 | ignore predecessor ledger | `api/schema_migrator.py` | DETECTED | postgres16 | yes `af6c7d8fdd02` |
| M17 | ignore predecessor structural fingerprint | `api/schema_migrator.py` | DETECTED | postgres16 | yes `af6c7d8fdd02` |
| M18 | accept expired approval | `api/release_protocol.py` | DETECTED | unit+static, postgres16 | yes `bb09eda9801e` |
| M19 | accept not-yet-valid approval | `api/release_protocol.py` | DETECTED | unit+static, postgres16 | yes `bb09eda9801e` |
| M20 | permit excessive validity | `api/release_protocol.py` | DETECTED | unit+static, postgres16 | yes `bb09eda9801e` |
| M21 | remove release uniqueness | `api/schema_migrator.py` | DETECTED | postgres16 | yes `af6c7d8fdd02` |
| M22 | remove atomic reservation (no durable fence) | `migrations/postgres/0214_release_authority.sql` | DETECTED | postgres16 | yes `398879de6665` |
| M23 | remove concurrency protection (no execution lock) | `api/schema_migrator.py` | DETECTED | postgres16 | yes `af6c7d8fdd02` |
| M24 | permit execution after lock/fence loss | `api/schema_migrator.py` | CONTAINED | postgres16 (passed) | yes `e3047963c534` |
| M25 | ignore release revocation | `api/schema_migrator.py` | DETECTED | postgres16 | yes `af6c7d8fdd02` |
| M26 | reset failed release to unused (database replay check ignores failed releases) | `api/release_state.py` | DETECTED | postgres16 | yes `f489c9512748` |
| M27 | permit repeated successful execution | `migrations/postgres/0214_release_authority.sql` | DETECTED | postgres16 | yes `398879de6665` |
| M28 | allow API mutation of release-state records | `migrations/postgres/0214_release_authority.sql` | DETECTED | postgres16 | yes `398879de6665` |
| M29 | permit unsigned bootstrap | `api/schema_migrator.py` | DETECTED | postgres16 | yes `af6c7d8fdd02` |
| M30 | permit repeated bootstrap | `api/schema_migrator.py` | DETECTED | postgres16 | yes `af6c7d8fdd02` |
| M31 | accept ambiguous recovery state | `api/schema_migrator.py` | DETECTED | postgres16 | yes `af6c7d8fdd02` |
| M32 | mark successful before postflight | `api/schema_migrator.py` | DETECTED | postgres16 | yes `e3047963c534` |
| M33 | execute despite invalid postflight applied set | `api/schema_migrator.py` | NOT APPLICABLE | postgres16 (passed) | yes `e3047963c534` |
| M34 | suppress receipt persistence failure | `api/schema_migrator.py` | DETECTED | postgres16 | yes `af6c7d8fdd02` |
| M35 | expose secret-bearing errors | `api/schema_migrator.py` | DETECTED | unit+static (passed), postgres16 | yes `e3047963c534` |
| M36 | permit legacy migration bypass | `api/release_state.py` | DETECTED | postgres16 | yes `f489c9512748` |
| M37 | status mutates schema | `api/schema_migrator.py` | DETECTED | postgres16 | yes `af6c7d8fdd02` |
| M38 | status consumes authorization | `api/schema_migrator.py` | DETECTED | postgres16 | yes `af6c7d8fdd02` |
| M39 | remove mandatory PG16 proof membership | `.github/workflows/ci.yml` | DETECTED | invariant-coverage, unit+static | yes `44183df7d73a` |
| M40 | remove mandatory PG18 proof membership | `.github/workflows/ci.yml` | DETECTED | invariant-coverage, unit+static | yes `44183df7d73a` |
| M41 | remove canonical JUnit execution-proof enforcement | `.github/workflows/ci.yml` | DETECTED | junit-step-guard | yes `44183df7d73a` |
| M42 | remove invariant registration | `tools/testing/policy/invariants.yaml` | DETECTED | unit+static, invariant-coverage (passed) | yes `fc4a8637a765` |
| M43 | weaken runtime tenant binding (per-transaction re-bind) | `api/db.py` | DETECTED | runtime-postgres16 | yes `487c23204305` |
| M44 | reintroduce elevated credential fallback | `api/db.py` | DETECTED | unit+static | yes `487c23204305` |
| M45 | accept unknown future schema without approved compatibility | `api/schema_authority.py` | DETECTED | postgres16 | yes `4694610fb261` |
| M46 | treat restored history as trustworthy | `api/schema_migrator.py` | DETECTED | postgres16 | yes `af6c7d8fdd02` |

**Result:**
- **44/46 detected; M24 independently contained; M33 not applicable.**
- Every mutation was executed in a disposable worktree, and every file was restored and SHA-256-verified.

**First run: 36/46.** Ten mutations were initially undetected. Each was analysed rather than weakened:
- **Test gaps closed:**
  - M06/M07: an attestation for another commit or artifact while the runtime verifier is honest. New test.
  - M10: file swapped after verification and before the read. Strengthened test.
  - M22/M27: database-level uniqueness of the fence and the digest.
  - M32: an approved migration that breaks the runtime. New test.
  - M35: no driver message in the evidence.
  - M43: tenant re-binding after commit. **A pre-existing coverage gap in the #948–#950 tenant binding**, now tested on a governed database.
- **M24:** contained (see the row).
- **M33:** not applicable (see the row).

The affected tests were re-run on the final source on PG16 and PG18.

- M24: **INDEPENDENTLY CONTAINED.** Without the fence check, execution still refuses `lock_lost` and rolls everything back, because the final conditional transition (`WHERE state='executing' AND attempt_id=…`) is a second fence. The test (`test_execution_requires_its_own_live_reservation`) observed the same safe outcome.
- M33: **NOT APPLICABLE (redundant by construction).** The applied set equals the pending set. That set is bound in the approval (`migration_set_mismatch`) and re-measured inside the execution transaction (`predecessor_mismatch`), so no reachable state makes the applied set differ. The check stays as defence in depth.

## 28. Performance observations

PostgreSQL 18.4, disposable:

| Measurement | Result |
|---|---|
| Ed25519 verification | 0.052 ms median (0.060 p95) |
| Canonical serialization | 0.004 ms |
| Manifest build (214 files, read once) | 5.4 ms |
| Ledger fingerprint | 0.16 ms |
| Structural fingerprint | 46 ms |
| `--status` | 82 ms |
| Signed bootstrap (applies 0214) | 244 ms |
| **Governed release end to end with 500 prior releases in history** | 199 ms median, 204 ms max |
| Replay lookup (unique indexes) | 0.35 ms |
| Chain-head lookup | 0.011 ms |
| `--reconcile` | 81 ms |
| Fresh construction through 0213 | 2.0 s |

- Growth is bounded by indexed lookups; the export of 506 receipts was verified.
- Release authorization is control-plane only: nothing is added to the API request path, and no new service dependency is introduced.

## 29. Acceptance matrix

| AC | Status | Evidence |
|---|---|---|
| AC01 | PASS | check_customer_one_roadmap.py --work-class REPAIR → AUTHORIZED |
| AC02 | PASS | c28a7a678 = main; tree-identical to accepted head 45cdba030 |
| AC03 | PASS | C0/C1/C2 and Stage A manifests verified; C1 drift reviewed for fingerprint policy |
| AC04 | PASS | Stage A evidence manifest verified; /tmp/post-953-* untouched |
| AC05 | PASS | record §6 |
| AC06 | PASS | record §5 |
| AC07 | PASS | SHA-256 5a0c7079…cedd0 before/after; never staged |
| AC08 | PASS | validation worktrees 948–953 untouched (disposable mutation worktree used) |
| AC09 | PASS | fg-revenue-ops never opened |
| AC10 | PASS | no production connection, deployment or configuration change |
| AC11 | PASS | protocol/version/type envelope; unsupported_version tested |
| AC12 | PASS | api.signed_artifacts.canonical_json; floats refused |
| AC13 | PASS | Ed25519 (cryptography 50.0.2) only; unsupported_algorithm tested |
| AC14 | PASS | per-type domain; cross-type signature refused (unit + PG type confusion) |
| AC15 | PASS | strict parser, unknown fields, bounds (unit + 36 PG refusals) |
| AC16 | PASS | duplicate keys refused (unit + PG) |
| AC17 | PASS | signed trust policy chain, purposes/scopes/windows |
| AC18 | PASS | signer_untrusted / signature_invalid (PG16+PG18 tests/test_release_authority_postgres.py) |
| AC19 | PASS | signer_revoked (PG16+PG18 tests/test_release_authority_postgres.py test_key_rotation_and_signer_revocation) |
| AC20 | PASS | trust_update rotation; old key refused, new key accepted |
| AC21 | PASS | static: no private key type in product code |
| AC22 | PASS | migrator verifies only; static guard |
| AC23 | PASS | pin mismatch and out-of-band policy row refused |
| AC24 | PASS | sanitized evidence asserted (no password/URL/driver message) |
| AC25 | PASS | repository_mismatch tested |
| AC26 | PASS | commit_mismatch (approval, attestation, runtime) tested |
| AC27 | PASS | artifact digest bound across approval, attestation and verified identity (synthetic verifier) — production verification BLOCKED (Stage C) |
| AC28 | PASS | ArtifactIdentityVerifier contract; CLI default refuses artifact_unverified |
| AC29 | PASS | environment self-assertion ignored → artifact_unverified |
| AC30 | PASS | manifest digest bound (approval + attestation) |
| AC31 | PASS | changed bytes after approval → manifest_mismatch |
| AC32 | PASS | snapshot execution; file swapped before read → never executed (M10 detected) |
| AC33 | PASS | target_mismatch environment |
| AC34 | PASS | target_mismatch service |
| AC35 | PASS | measured database identity; clone refused |
| AC36 | PASS | operation_mismatch (approval vs bootstrap) |
| AC37 | PASS | runtime_role_mismatch |
| AC38 | PASS | predecessor ledger |
| AC39 | PASS | predecessor structural fingerprint |
| AC40 | PASS | schema_ahead_undeclared unless declared in schema_compatibility (M45 detected) |
| AC41 | PASS | 0214 releases/receipts/revocations/trust_policies |
| AC42 | PASS | trigger: claims immutable (owner attempts refused) |
| AC43 | PASS | reservation txn + unique executing fence (M22 detected) |
| AC44 | PASS | unique release id + digest + register (M21/M27 detected) |
| AC45 | PASS | 3 concurrent processes → 1 execution |
| AC46 | PASS | distinct release from same predecessor refused |
| AC47 | PASS | runtime role denied (42501) on authority + ledger |
| AC48 | PASS | runtime delete denied; owner delete/truncate refused by trigger |
| AC49 | PASS | lock_timeout bounded, nothing reserved |
| AC50 | PASS | pg_terminate_backend during execution → rolled back, consumed, failed |
| AC51 | PASS | release revocation (DB + register), cannot interleave |
| AC52 | PASS | authorization_expired |
| AC53 | PASS | authorization_not_yet_valid |
| AC54 | PASS | authorization_validity_excessive (policy-bounded) |
| AC55 | PASS | restore detected; consumed id never revived (synthetic external register); production register BLOCKED |
| AC56 | PASS | replay_authority_unavailable (restore + bootstrap) |
| AC57 | PASS | root-signed bootstrap_approval |
| AC58 | PASS | non-root bootstrap refused (M29 detected) |
| AC59 | PASS | artifact, manifest and 0214 SHA-256 bound |
| AC60 | PASS | bootstrap target_mismatch |
| AC61 | PASS | external register reservation before any table exists |
| AC62 | PASS | bootstrap replay refused (M30 detected) |
| AC63 | PASS | interrupted bootstrap → recovery_approval → new id |
| AC64 | PASS | executing preserved after crash/lost outcome |
| AC65 | PASS | register_finalize_failed → --reconcile |
| AC66 | PASS | wrong original id/digest refused |
| AC67 | PASS | wrong observed fingerprint/sequence refused |
| AC68 | PASS | consumed ids never reusable (M26 detected) |
| AC69 | PASS | record §22 |
| AC70 | PASS | recovery tests pass on PG16 and PG18 |
| AC71 | PASS | construct_schema reused; no second engine (static) |
| AC72 | PASS | governed apply requires authorization |
| AC73 | PASS | every refusal leaves catalog, rows and register unchanged |
| AC74 | PASS | READ ONLY txn; state unchanged (M37 detected) |
| AC75 | PASS | no reservation by status (M38 detected) |
| AC76 | PASS | static guard: no bypass flags or variables |
| AC77 | PASS | legacy boot and historical CLI refused on governed DB |
| AC78 | PASS | Stage A restricted runtime proof 16/16 on both majors |
| AC79 | PASS | Stage A credential separation unchanged |
| AC80 | PASS | PG suites + tenant re-binding regression (M43 detected) |
| AC81 | PASS | risk lifecycle in Stage A proof and mandatory suites |
| AC82 | PASS | existing audit-atomicity tests in mandatory suites |
| AC83 | PASS | RECEIPT_FIELDS canonical, digest-chained |
| AC84 | PASS | authorization digest in receipt; offline verifier |
| AC85 | PASS | applied set, target, artifact, manifest |
| AC86 | PASS | result ledger + structural fingerprints |
| AC87 | PASS | tamper → receipt_digest_mismatch; out-of-band DDL → continuity broken |
| AC88 | PASS | authentication = unsigned-digest-chain (stated) |
| AC89 | PASS | receipt failure rolls back; lost outcome → recovery (M34 detected) |
| AC90 | PASS | stable codes, class + SQLSTATE only (M35 detected) |
| AC91 | PASS | no production provenance claimed |
| AC92 | PASS | tools/release/verify_release_receipts.py (separate process) |
| AC93 | PASS | PG16 1,671 passed |
| AC94 | PASS | PG18 1,623 passed |
| AC95 | PASS | new module in both CI steps; JUnit check OK |
| AC96 | PASS | 12→13 PG16 / 11→12 PG18 modules; none removed |
| AC97 | PASS | check_pg_proof_junit.py OK (16, 18) |
| AC98 | PASS | INV-RELEASE-AUTHORITY-001 |
| AC99 | PASS | 46 executed: 44 detected, 1 contained, 1 N/A |
| AC100 | PASS | 46/46 restored and hash-verified |
| AC101 | PASS | 77/77 |
| AC102 | PASS | 0 exceptions |
| AC103 | PASS | make fg-contract |
| AC104 | PASS | gates green (record §15 equivalent in PR) |
| AC105 | PASS | fg_full_shard --validate |
| AC106 | PASS | regenerated by run_offline_ceremony_simulation.py; verified GREEN |
| AC107 | PASS | no frontend or lockfile change |
| AC108 | PASS | containers, databases, roles and worktrees removed |
| AC109 | PASS | record §31 (prepared, not executed) |
| AC110 | PASS | record §19, §30 |
| AC111 | PASS | merge BLOCKED pending containment |
| AC112 | PASS | production merge unauthorized |
| AC113 | PASS | record §32 |
| AC114 | PASS | record §33 |
| AC115 | PASS | Stage A T3 remains separately authorized |
| AC116 | PASS | commercial activation remains gated |

Every PASS above is **engineering or local-enforcement** evidence. Operational status is separate:

| Area | Status |
|---|---|
| Production enforcement | **NOT ACTIVE** |
| Production artifact identity | **BLOCKED** |
| Production replay register | **BLOCKED** |
| Production keys | **BLOCKED** |
| Deployment containment | **BLOCKED** (founder) |
| Restricted runtime activation | **not started** |

## 30. Remaining operational dependencies

| Dependency | Status |
|---|---|
| Founder deployment containment (Stage A §16) | BLOCKED: founder decision |
| Production root keys and signer keys (offline, separate custody) | BLOCKED: Stage C |
| Restore-independent replay register (candidate: Vault KV v2 with CAS) | BLOCKED |
| Artifact identity verifier (deployment controller, OCI digest + attestation) | BLOCKED |
| Build attestation signing in CI | BLOCKED |
| Dedicated `schema-migrator` service (Stage A T1) | BLOCKED |

## 31. Stage C production transition (prepared, not executed)

The safe order, derived from the constraints:
1. **Containment first**, so no auto-deploy can apply 0214 ungoverned.
2. **Verify active provenance:** record which commit is live.
3. **Signing trust:** generate root and signer keys offline in separate custody, and pin the root fingerprints on the migrator service only.
4. **CI build attestation:** sign the OCI digest, commit and manifest with the `build_attest` key, held in CI only.
5. **Deployment-controller verifier:** checks the image digest and attestation, then starts the migrator with the verified identity.
6. **Replay register** (Vault KV v2 with CAS) for the production database id.
7. **Migrator service** (Stage A T1): holds `FG_DB_MIGRATION_URL` and the pins; no domain; manual deploys.
8. **`--status`** against production: record the predecessor fingerprints and review the C1 drift.
9. **Signed bootstrap** (applies 0214), then `--status` and `--export-receipts`, verified offline.
10. **Restricted API** (Stage A T3), then **remove the elevated variables** (T4) and **enforce rejection** (T5).
11. **Legacy containment:** after T4 the API cannot perform DDL at all.
12. **Readiness:** healthcheck `/health/ready`.
13. **Bounded runtime checks** (C2 G1), a **receipt verification**, and a **rollback rehearsal**.
14. **Final assurance.**

**Rollback floor:**
- Before T4: an application ≥ `d87b60985` when 0213 is applied.
- With 0214 applied: the #953 application is compatible (0214 is declared compatible with head 0213, and #953 accepts a newer schema).
- After T4: the Stage A merge commit or later.
- Restoring elevated API credentials is not a rollback mechanism.

## 32. Admin Gateway boundary

The Alembic authority is unchanged. The future contract:
- a `release_approval` with `service: "admin-gateway"`;
- an Alembic head set in place of the SQL manifest;
- its own register namespace;
- receipts in the same chain.

`target.service` and the signer `services` scopes already separate it.

## 33. Projection worker boundary

Unchanged (C2 / Stage A §22). It holds no schema authority, and governance does not apply to its DML.

## 34. Residual risk register

| Risk | Severity |
|---|---|
| Elevated credentials still in production `api` | P0 |
| Auto-deploy without CI; merge would apply 0214 ungoverned | P0 |
| Production register, verifier and keys absent; governed apply is impossible, not unsafe | P0 for Stage C |
| Receipts unsigned (integrity only relative to the external head) | P1 |
| Superuser DDL detectable but not preventable | accepted (by design) |
| A signer revocation could be lost to a restore without a trust update (the register tracks releases, not signers) | P2 |
| The historical CLI's `FG_DB_URL` fallback remains (it cannot change a governed database) | P3 |
