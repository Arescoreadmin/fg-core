# FG-PRODUCTION-RELEASE-AUTHORITY-001C2.3A — AWS provider adapters

Program: FG-C1-PRODUCTION-ACCEPTANCE-OPERATIONS-001 (founder decision D-4,
Stage C2.3 amendment merged in #984). Status: implemented and synthetically
verified. **Real-service behaviour, retention, permissions, administrative
separation and cost are NOT verified.** Nothing is provisioned. The migrator
still constructs no provider (C2.3B).

## 1. Scope and boundaries

| Stage | Content | Status |
|---|---|---|
| C2.3A (this) | S3 Object Lock anchor adapter, C2.1 DynamoDB adapter hardening, pinned boto3, Terraform specification, cost model | Implemented, synthetic |
| C2.3B | Canonical migrator integration and synthetic end-to-end proof | Not started |
| C2.3C | Procurement, provisioning, real-service tests, retention activation | **Not authorized** |

No contract changes: `ReplayRegister` (C2.1) and `RecoveryAnchor` (C2.2) are
implemented as they are. No migration, workflow or contract-file change.

## 2. Architecture

```
dedicated migrator (C2.3B wiring)          API runtime
   |  assumes writer roles only             (never imports boto3,
   |                                         never assumes a writer role)
   +--> register account: DynamoDB table  -- api/release_register_dynamodb.py (C2.1)
   +--> anchor account:   S3 bucket, Versioning + Object Lock
                                            -- api/release_anchor_s3.py (C2.3A)
PostgreSQL ledger (per database)            -- api/schema_migrator.py (unchanged)
```

Write order stays C2.2's: database fence, register reserve, anchor record,
database execute and receipt, register finalize, anchor record. The three
stores share no transaction and no atomicity is claimed.

### 2.1 S3 anchor adapter (`api/release_anchor_s3.py`)

- Key: `<prefix><scope digest hex>/<sequence, 19 digits>.rec`. The key is
  never trusted; each record binds its scope and is verified by digest chain.
- `append`: `PutObject` with `If-None-Match: *`, `ObjectLockMode`,
  `ObjectLockRetainUntilDate` (now + configured days), `ChecksumAlgorithm=SHA256`
  (AWS requires Content-MD5 or an SDK checksum with retention) and
  `ExpectedBucketOwner`.
  - `412`: the key exists. The current bytes are read and compared: identical
    gives `already_recorded`, different gives `conflict`.
  - `409 ConditionalRequestConflict`, `SlowDown` and 503 are retried (AWS: "On a
    409 failure you should retry the upload").
  - A transport failure or 5xx may have landed, so it is `ambiguous` unless a
    later attempt in the same call settles it (a `412` with identical bytes).
  - A refusal after an ambiguous attempt stays `ambiguous`; never success.
- `read`: `ListObjectVersions` over the scope prefix, then `GetObject` for
  **every version**:
  - any delete marker gives `ambiguous` (`anchor_delete_marker_present`);
  - a key outside the record pattern, or a `null` version (written while
    versioning was off), gives `ambiguous` (`anchor_foreign_object`);
  - every version must carry the configured lock mode, an unexpired
    retain-until date and a matching SHA-256 checksum;
  - all versions are returned in sequence order, so a second version of a
    record key reaches `verify_chain` and the chain is `invalid`
    (`EVIDENCE_INVALID` in `assess`).
- Bounds: per-request timeouts, at most 5 attempts, records at most 64 KiB,
  history at most the caller's bound plus one page, and a per-operation
  deadline (at most 30 s) that bounds the **whole** read: it is checked before
  every list page and every version fetch (`anchor_deadline_exceeded`, fail
  closed). (Review correction: the deadline previously bounded only retries,
  so a slow but healthy provider could hold the caller for history length ×
  latency.)
- Identity: `with_client(...)` (any injected client) and loopback emulator
  endpoints are **synthetic** and never retention-verified, so production
  refuses them (`anchor_synthetic_prohibited`). Only `connect()` against a
  non-emulator endpoint may set `retention_verified`, and only after
  `GetBucketVersioning` returns `Enabled` and `GetObjectLockConfiguration`
  returns the configured mode with at least the configured duration.
  Otherwise production refuses it (`anchor_retention_unverified`).
- The SDK is imported only in `connect()`. The SDK never retries on its own
  (`total_max_attempts: 1`). Request and response checksums are `when_supported`.

### 2.2 C2.1 DynamoDB adapter hardening

- **Defect fixed:** `connect()` passed `retries={"max_attempts": 1}`. botocore
  reads client-config `max_attempts` as **retries**, so it resolved to
  `total_max_attempts: 2` (verified on botocore 1.44.22). That allowed one
  silent SDK retry before the adapter's own reconciliation, contrary to the
  adapter's documented "the adapter owns retries" bound. Writes carried a
  `ClientRequestToken`, so a duplicate transaction was idempotent at
  DynamoDB; the defect affected attempt and time bounds, not state integrity.
  It is now `total_max_attempts: 1`, with a test against a real built client.
- The register conformance suite gains a provider that validates every
  request against the pinned DynamoDB service model.
- A real-client test (botocore Stubber) proves `CancellationReasons` arrive
  where the C2.1 classifier reads them.

## 3. Documented provider behaviour relied on (AWS documentation, read 2026-12-10)

| Behaviour | Source | Used for |
|---|---|---|
| `If-None-Match: *` fails with 412 if the object exists; 409 on a conflicting concurrent operation, retry | S3 conditional writes; PutObject API | create-if-absent |
| `If-None-Match` applies to the current version only; succeeds when the current version is a delete marker | S3 conditional writes | read every version |
| Delete markers are not WORM-protected; retention does not prevent new versions | S3 Object Lock | detect, never assume prevention |
| Object Lock requires Versioning; cannot be disabled once enabled; compliance retention cannot be shortened, including by root | S3 Object Lock | retention design |
| Governance retention can be bypassed with `s3:BypassGovernanceRetention` plus the bypass header | S3 Object Lock | bucket policy deny; admin separation |
| Retention uploads need Content-MD5 or an SDK checksum algorithm | PutObject API; managing Object Lock | `ChecksumAlgorithm=SHA256` |
| `ExpectedBucketOwner` mismatch is 403 | PutObject API | confused-deputy protection |
| Strong read-after-write for PUT, DELETE and LIST; bucket configuration is eventually consistent | S3 consistency model | reads; retention check is configuration evidence only |
| `ListObjectVersions` paginates with key and version-id markers, up to 1,000 per page | ListObjectVersions API | pagination |

**Not confirmed:** the error *code* string for 412 (the adapter matches the
status or `PreconditionFailed`), and an S3 bucket-policy condition key for
`If-None-Match`. The spec does not rely on the latter. Both are C2.3C checks.

## 4. Trust assumptions (explicit)

1. Object existence is not authenticity. Records are verified by the C2.2
   digest chain and the signed documents they bind. Records are unsigned
   (C2.2 residual).
2. Retention protects stored versions only. A principal with `s3:PutObject`
   can add versions; a principal with `s3:DeleteObject` can add delete
   markers. The bucket policy denies deletion, and both are **detected** on
   read; neither is assumed impossible.
3. Governance mode is bypassable by any principal allowed
   `s3:BypassGovernanceRetention` (denied by bucket policy, but an
   administrator can change the policy). Compliance mode is irreversible and
   needs separate founder approval.
4. Two AWS accounts are not administrative separation by themselves. Separation
   holds only if the register administrator, anchor administrator, migrator
   operator and organization management account are controlled by different
   people or approval paths. Shared organization administrators, a shared
   SSO admin role, shared root credentials or shared Terraform credentials
   defeat it. **Not verified.**
5. Retention must outlast the chain. Records whose retention has lapsed fail
   closed (`anchor_retention_lapsed`), so retention must exceed the chain's
   lifetime until anchor checkpointing exists (C2.2 residual), not only the
   backup window.
6. The synthetic client and the botocore Stubber prove adapter logic and
   request shape for the pinned SDK. They prove nothing about S3 or DynamoDB
   semantics, latency, permissions or retention.

## 5. Dependency review

| Package | Version | Role | License | pip-audit |
|---|---|---|---|---|
| boto3 | 1.44.22 (exact) | direct | Apache-2.0 | clean |
| botocore | 1.44.22 (exact) | direct pin, lockstep | Apache-2.0 | clean |
| s3transfer | 0.19.3 (exact) | boto3 dependency | Apache-2.0 | clean |
| jmespath | 1.1.0 | transitive | MIT | clean |
| python-dateutil | 2.9.0.post0 | transitive | dual (Apache-2.0/BSD) | clean |
| six | 1.17.0 | transitive | MIT | clean |
| urllib3 | ≥ 2.8.0 (existing floor) | shared | MIT | clean |

- Footprint: about 36 MB installed (botocore 33 MB of service data) in the
  single application image (the migrator runs from the same image). The SDK is
  never imported by `api.main` (tested in a subprocess).
- Pins are exact in `requirements.txt` because the image installs without
  `constraints.txt`.
- Provenance: PyPI, the official `boto` GitHub organization projects. No
  install-time scripts beyond wheel installation.

### 5.1 Default-branch Dependabot alerts (2026-12-10, read-only)

Classified with the canonical `tools/ci/dependency_alert_inventory.py`: all 5
are `DEVELOPMENT_ONLY`, npm, transitive. None is Python, none is
production-reachable, and none touches the SDK closure.

| Alert | Package | Manifest | Installed | Patched | Severity | Path |
|---|---|---|---|---|---|---|
| #196 | glob (GHSA-c6wh-w8c3-cv3g) | apps/console/package-lock.json | 7.2.3 | 14.0.6 | moderate | eslint, file-entry-cache, flat-cache, rimraf@3 |
| #198 | glob (GHSA-c6wh-w8c3-cv3g) | apps/portal/package-lock.json | 7.2.3 | 14.0.6 | moderate | same |
| #197 | minimatch (GHSA-3924-r96c-gp9w) | apps/console/package-lock.json | 11.0.8 | 11.0.10 | low | eslint-config-next, @typescript-eslint/typescript-estree (override) |
| #199 | minimatch (GHSA-3924-r96c-gp9w) | apps/portal/package-lock.json | 11.0.8 | 11.0.10 | low | same |
| #200 | minimatch (GHSA-3924-r96c-gp9w) | package-lock.json | 11.0.8 | 11.0.10 | low | markdownlint-cli (root override `^11.0.8`) |

- Consistent with the gates: the frontend gate blocks critical and high only;
  pip-audit on `requirements.txt` + `requirements-dev.txt` is clean before and
  after this change.
- glob 7 to 14 is a major jump under `rimraf@3`, not a lockfile refresh.
- Registered for separate bounded remediation as **DEP-REMEDIATE-006
  (proposed, not started)**. No alert dismissed, no gate changed, no unrelated
  upgrade made here.

## 6. Infrastructure specification (`infra/release_authority_c23/`)

Specification only: no backend, no state, never applied. Planning needs a
`provisioning_authorization` reference to a C2.3C founder authorization.
Both providers pin `allowed_account_ids`. Register and anchor accounts must
differ.

- **Register:** on-demand table `pk`/`sk`, deletion protection,
  `prevent_destroy`, point-in-time recovery, AWS-owned encryption key. The
  writer role (assumable only by the migrator principal) may `GetItem`,
  `Query`, `PutItem` and `ConditionCheckItem`. Update, delete, batch writes,
  table changes, backup changes, restores and PartiQL writes are explicitly
  denied.
- **Anchor:** bucket with Object Lock at creation, Versioning `Enabled`,
  default retention (GOVERNANCE default; COMPLIANCE needs
  `compliance_mode_authorization`), public access fully blocked,
  `BucketOwnerEnforced`, SSE-S3.
  - The bucket policy denies non-TLS access; deleting objects or versions;
    bypassing governance; changing retention or legal hold or lifecycle; and
    any write without an Object Lock mode.
  - The writer role may only put and get objects, get versions and retention,
    list versions and read the bucket versioning and lock configuration.
- **Budgets:** a monthly cost budget per account at the $10 planning ceiling,
  notifying at 50/80/100% actual and 100% forecast. Budgets notify; they do not
  stop spending.
- **Validation performed:** `terraform fmt -check` (pass) and static safety
  tests (`tests/test_release_authority_c23_terraform_spec.py`).
  `terraform init`/`validate` were **not run**. Two attempts were refused by
  the session's permission policy: a registry download, and an offline init
  from the reviewed local provider cache (`hashicorp/aws` 5.100.0 under
  `infra/.terraform`, verified against the committed `infra/.terraform.lock.hcl`
  hashes) with `-plugin-dir`, no backend and checkpoint disabled. The offline
  procedure is the recommended operator step; validation is **required before
  C2.3C**. The specification is accepted only as implementation-conditional:
  formatting and static checks are not Terraform acceptance.
- **Not specified as resources:** CloudTrail data events, CloudWatch alarms,
  monitoring dashboards, backup copies of the anchor, cross-region
  replication. These are documented requirements for C2.3C (section 8), with
  cost in section 7.

## 7. Scaling and cost model (us-east-1)

### 7.1 Prices (official AWS Price List offer files, 2026-12-10)

| Item | Price | Source |
|---|---|---|
| S3 Standard storage (first 50 TB) | $0.023/GB-month | AmazonS3 offer, us-east-1, publication 2026-12-10 |
| S3 PUT/COPY/POST/LIST | $0.005 per 1,000 | same |
| S3 GET and other requests | $0.0004 per 1,000 | same |
| DynamoDB on-demand writes / reads | $0.625 / $0.125 per million units; transactional writes 2 WRU per KB | AmazonDynamoDB offer, publication 2026-11-25; on-demand pricing page |
| DynamoDB storage | $0.25/GB-month (25 GB free tier) | pricing page |
| DynamoDB PITR | $0.20/GB-month | DynamoDB offer |
| DynamoDB on-demand backup / restore | $0.10/GB-month / $0.15 per GB | DynamoDB offer |
| KMS customer managed key | $1/key-month (+$1 for each of the first two rotations); requests $0.03 per 10,000 (20,000 free) | KMS pricing page |
| CloudTrail | first management-event copy free; data events $0.10 per 100,000 | CloudTrail pricing page |
| CloudWatch standard alarm | $0.10/month (10 free) | CloudWatch pricing page |
| AWS Budgets | monitoring and notifications free | Budgets pricing page |
| Internet egress | first 100 GB/month free (all services); next-tier rate **not confirmed** | S3 pricing page |

These are list prices, not billed costs or a billing forecast.

### 7.2 Request complexity (measured locally, synthetic)

Measured through `record_transition` on the S3 adapter over the in-memory
fake, for one write at history length n:

| n | GETs | LISTs | PUTs | Local time |
|---|---|---|---|---|
| 10 | 10 | 1 | 1 | 1 ms |
| 100 | 100 | 1 | 1 | 7 ms |
| 1,000 | 1,000 | 1 | 1 | 73 ms |
| 5,000 | 5,000 | 5 | 1 | 0.55 s |

- Per write: n GETs + ⌈n/1,000⌉ LISTs + 1 PUT. Each `assess` costs the same
  read. Local compute is O(n); cumulative work over a history of N records is
  O(N²).
- A governed release adds two records (reserve, finalize). With one `assess`
  at admission, a release at history H costs about 3H GETs.
- Storage: about 2 KB per record, retained for the retention period. Locked
  versions cannot be deleted early. Negligible.

### 7.3 Latency and the binding limit (estimated, NOT measured)

Real per-GET latency is not measured. AWS performance guidance describes
small-object first-byte latencies of roughly 100–200 ms; this is unverified
for this workload. The adapter fetches versions sequentially, and the
per-operation deadline (default 10 s, maximum 30 s) now bounds the whole
read. Estimated ceilings before every anchor read fails closed with
`anchor_deadline_exceeded`:

| Assumed GET latency | 10 s deadline | 30 s deadline |
|---|---|---|
| 20 ms | about 500 records (≈ 250 releases) | about 1,500 records (≈ 750 releases) |
| 100 ms | about 100 records (≈ 50 releases) | about 300 records (≈ 150 releases) |

Failure is fail-closed (governed release blocked), never a weaker check. At
expected FrostGate release frequency this limit, not cost, is the first one
reached. It is an **operational blocker to resolve before production
reliance** (section 10.5), not a cost problem.

### 7.4 Complete monthly estimate (illustrative)

Includes register, anchor, retention, monitoring, logging, encryption and
recovery. Assumes the specification as written (AWS-owned and SSE-S3
encryption, no customer managed keys) plus optional CloudTrail data events on
the anchor bucket.

| Scenario | Releases/month | History H | Register (requests, storage, PITR) | Anchor (requests, storage) | Logging/monitoring | Encryption | Estimate |
|---|---|---|---|---|---|---|---|
| Low | 5 | ≤ 100 | < $0.01 | < $0.01 | $0 (free tiers) | $0 | **< $0.05** |
| Expected | 20 | ≤ 500 | < $0.01 | ≈ $0.01 | ≈ $0.03 data events | $0 | **≈ $0.05** |
| Elevated | 200 | ≤ 1,500 | ≈ $0.01 | ≈ $0.36 (≈ 900k GETs) | ≈ $0.9 data events | $0 | **≈ $1.30** |
| Elevated with customer managed keys | 200 | ≤ 1,500 | | | | 2 keys ≈ $2–6 with rotations | **≈ $3–8** |

- Recovery: a PITR restore of a register under 1 MB costs well under $0.01. A
  restore is an incident action, not a monthly cost.
- The $10/month planning ceiling is plausible for this architecture. The
  elevated rows assume the deadline limit (7.3) is resolved first; above
  about 1,500 records the read deadline, not cost, is binding.
- Unconfirmed: internet egress beyond the free 100 GB (irrelevant at these
  volumes: about 60 MB/month expected), SNS email delivery, CloudTrail trail
  log storage (S3 rates apply).
- Budgets notify; they do not cap spending. The ceiling is not procurement
  authorization.

## 8. C2.3C actual-provider verification plan (not executed)

Founder decisions required first:
- AWS account ownership (register account and anchor account);
- named administrators for each, and evidence of separation;
- approved operating budget;
- provisioning authorization;
- test retention mode and duration (GOVERNANCE, short);
- real-service test authorization;
- later, production retention and COMPLIANCE approval;
- operational recovery requirements.

Then verify against the real services, with evidence:
1. `terraform init`/`validate`/`plan` reviewed, then apply only as authorized.
2. Register conformance suite against the real table (conditional
   transactions, cancellation reasons, consistent reads, idempotency token,
   throttling).
3. Anchor conformance and adapter suites against the real bucket, including:
   412/409 codes; retention fields returned to the writer role; delete-marker
   and new-version detection; denied delete and bypass; and `ExpectedBucketOwner`.
4. Effective permissions: the writer roles cannot do anything denied; the API
   runtime cannot assume them. Use IAM Access Analyzer or policy simulation
   plus negative calls.
5. Administrative separation evidence (who can change bucket policy, retention
   and table configuration).
6. Cross-system reconciliation on restored synthetic databases (C2.2
   scenarios) against the real providers.
7. Latency, error rates and actual cost over a measured window.
8. Teardown limits: governance-mode objects persist until retention expires
   unless bypass is authorized, so the test bucket must use the shortest
   approved retention.

Successful provisioning is not production release authorization. Production
activation still needs C2.3B, C3–C5 and separate founder authorization.

## 9. Residual risks

- Records are unsigned; authenticity rests on the chain plus provider custody
  (C2.2).
- Retention lapse makes old records unverifiable until checkpointing exists.
- A delete marker fails closed as `UNKNOWN`, not `EVIDENCE_INVALID`: the
  `RecoveryAnchor` read contract has no "provider-detected tampering" status.
  Fail-closed either way; a contract amendment would sharpen the decision.
  Candidate, not done here.
- Real S3 and DynamoDB semantics, latency and permissions are unverified.
- `terraform validate` was not run (section 6).
- Anchor reads are sequential: with realistic latency the read deadline
  bounds usable history to hundreds of records (section 7.3). Fail closed;
  operational blocker before production reliance.
- Historical anchored authorization and recovery digests are not yet resolved
  against signed ledger documents (section 10.1, verdict B): mandatory in
  C2.3B.

## 10. Acceptance review (2026-12-10)

### 10.1 Anchor authenticity

What an anchor record establishes today, property by property:

| Property | Established by | Status |
|---|---|---|
| Content integrity | canonical encoding, record digest, predecessor digest chain; SHA-256 checksum per version (accidental corruption only) | implemented; a checksum authenticates nothing |
| Retention | Object Lock on stored versions; verified bucket configuration; per-version mode and retain-until checks | implemented; real retention NOT_VERIFIED |
| Historical continuity | contiguous sequence, digest links, contract-limited transitions, every version read; delete markers and second versions detected | implemented |
| Authorized origin | IAM: only the anchor writer role may put objects. Not cryptographic. The specification lets the same migrator principal assume both the register writer and the anchor writer | specified, NOT_VERIFIED; single principal |
| Cryptographic authenticity of the record | none: records are unsigned | **not established** |
| Current release authorization | never conferred by the anchor. `CONSISTENT` is only eligibility; execution still requires the signed `release_approval` verified by the migrator under the current trust policy and revocations (Stage B/B.1) | established elsewhere |

How `assess` uses anchor content today:
- only the **latest** anchored head is compared with the register head;
- anchored security-document digests must be held by the register;
- the authorization, receipt and recovery-authorization digests inside
  **historical** records are not resolved against any signed document.

Consequences:
- A forged record cannot grant authority, and a forged or removed record
  otherwise fails closed (`INCONSISTENT`, `EVIDENCE_INVALID` or `UNKNOWN`).
- Concealing a register rollback needs a record that moves the anchored head to
  the restored state. The only contract transitions that move a head
  "backwards" is `recover_accept_restored` (lower sequence, epoch + 1), which
  carries a `recovery_authorization_digest`. An actor that can roll back the
  register, write its recovery epoch (register writer) **and** append anchor
  records (anchor writer) could append a well-formed `recover_accept_restored`
  record whose digest names no real signed approval. Nothing would detect it
  today. Today both writer roles trust the same migrator principal.
- So the contract relies on an **authorized-origin assumption**: only a
  migrator that has verified the signed approval appends recovery records.
  IAM alone carries that assumption; no signature does.

The canonical signed evidence already exists. The PostgreSQL ledger keeps:
- every admitted signed authorization document
  (`fg_release_authority.releases.authorization_document`, kinds `release`,
  `recovery`, `bootstrap`, `trust_update`; append-only);
- every receipt (`receipts`);
- every trust policy and revocation.

These are signed with the existing purpose-separated keys (release approval,
recovery approval, trust policy, revocation) and verified under the trust
policy. Binding each authority-bearing anchor transition to these documents
gives derived cryptographic authenticity for everything that matters,
without a new key purpose or new cryptography.

**Verdict: B — implementation acceptance conditional on C2.3B integration.**
- #985 wires the anchor into no decision path, so unsigned records have no
  runtime effect in this PR.
- A corrective change in #985 would have to change `assess` inputs, which is
  C2.3B's integration surface.
- The binding is a mandatory C2.3B requirement (10.5, item 7). The anchor
  must not be relied on in production without it.

### 10.2 Provider integrity evidence

| Safeguard | Implementation | Evidence (tests; mutants killed) |
|---|---|---|
| Expected owner | `ExpectedBucketOwner` on every request; config requires it | `test_append_request_carries_every_protection`, `test_bucket_owner_mismatch_is_refused_by_the_request`; M17 |
| Versioned retrieval | `ListObjectVersions` + `GetObject(VersionId)` for every version | `test_rewrite_over_delete_marker_is_detected_as_invalid_evidence`, `test_privileged_new_version_is_detected`; M07 |
| Retention verification | bucket: versioning, lock mode, duration; version: mode, unexpired retain-until | `test_bucket_retention_mismatches_are_unverified`, `test_every_version_must_carry_live_retention_and_checksum`; M08, M09, M13, M14, M23 |
| Checksum | SHA-256 on write; compared on read when returned | retention/checksum test; M10 |
| Conflicting evidence | 412 → byte comparison; delete marker → `UNKNOWN`; second version → `EVIDENCE_INVALID` | `test_real_client_412_is_parsed_and_compared`, `test_delete_marker_fails_closed`; M02, M06 |
| Idempotence | create-if-absent; identical retry → `already_recorded` | conformance suite; `test_lost_response_is_resolved_inside_the_call`; M01, M22 |
| Authoritative discovery | strong read-after-write for PUT/LIST (AWS); full version listing; foreign and `null` versions fail closed | `test_foreign_objects_under_the_scope_fail_closed`, `test_unversioned_null_version_fails_closed`; M19, M20 |
| Bounded pagination | progressing markers required; bound + one page | `test_non_progressing_pagination_fails_closed`, `test_repeating_pagination_markers_fail_closed`, `test_pagination_reads_past_one_page_in_order`; M24 |
| Bounded failures | timeouts, attempts, a deadline over the whole operation; ambiguity never success | `test_deadline_bounds_the_attempts`, `test_read_deadline_bounds_total_latency_not_only_retries`, `test_ambiguity_survives_a_later_refusal`; M05, M21, M25 |
| Synthetic prohibition | injected client and emulator always synthetic | `test_injected_client_is_always_synthetic_and_refused_in_production`, `test_connect_emulator_is_synthetic_and_never_calls_out`; M11, M12 |

Actual AWS behaviour remains NOT_VERIFIED.

### 10.3 DynamoDB retry correction

- `connect()` builds the client with `retries={"total_max_attempts": 1,
  "mode": "standard"}`.
- `test_dynamodb_connect_disables_sdk_retries` asserts the resolved
  `client.meta.config.retries` on a real botocore client built offline
  (synthetic credentials, sockets refused). Mutant M16, which restores the old
  setting, is killed.
- Unchanged: explicit timeouts, adapter-level reconciliation through `LOG#`
  records, the `ClientRequestToken` on every transaction, the classifier, and
  the conformance suite (now also service-model-validated).
- This verifies client configuration, not DynamoDB service behaviour.

### 10.4 Dependency isolation

- The pins are exact for boto3, botocore and s3transfer. jmespath,
  python-dateutil and six resolve within boto3's and botocore's declared
  ranges, and the existing pip-audit gates cover them.
- The image installs `requirements.txt` without `constraints.txt`, so those
  three can float within range. Recommendation: pin them in the C3 packaging
  change, not here.
- `api.main` imports neither the adapters nor the SDK (subprocess test), and
  `connect()` is the only place a client is created.
- Deployment-specific packaging (a migrator-only image or extra) belongs to C3
  with the dedicated migrator service. C2.3B should keep the lazy-import
  boundary and add no SDK import to any API module.
- DEP-REMEDIATE-006 stays a separate proposed remediation, and no alert is
  dismissed.

### 10.5 C2.3B integration contract

C2.3B changes only the existing `api/schema_migrator.py` execution path. It
adds no second executor.

1. **Provider configuration.** Explicit, validated modes:
   - synthetic verification;
   - non-production integration;
   - production restricted execution;
   - dedicated migration execution.

   Absent configuration means `UnavailableReplayRegister` and
   `UnavailableRecoveryAnchor` (fail closed), never a default provider.
   Provider configuration (`FG_RELEASE_REGISTER_DYNAMODB_*`,
   `FG_RELEASE_ANCHOR_S3_*`) is read only by the migrator command line. The API
   runtime never reads it.
2. **Production refusal.** For a production-capable environment, construct
   providers only through `connect()` and require
   `anchor_permission_refusal(...) is None`. Synthetic, emulator and
   retention-unverified anchors are refused. The register gets the same
   endpoint rule: no endpoint override in production.
3. **Artifact verification.** Keep the existing `ArtifactIdentityVerifier`
   (Stage C1 attestation) admission check unchanged.
4. **Signed release authorization, trust policy and revocations.** Keep Stage
   B and B.1 verification unchanged. A consistent anchor assessment is checked
   in addition to these, never instead of them.
5. **Register.** Keep the existing reserve, finalize, recover, revoke and
   advance-security calls in their current order.
6. **Anchor.** Call `record_transition` immediately after every successful
   register mutation (register first, anchor second). An `unknown` or
   `unavailable` outcome blocks the next admission until `--reconcile`
   anchors it. Run `assess` before admission, recovery and reconcile, and
   write its evidence (`assessment_id`) into the migrator output.
7. **Anchor authenticity (from 10.1, mandatory).** Before relying on any
   anchor decision, every anchored
   `authorization_digest` (reserve, finalize, recover) and
   `recovery_authorization_digest` must resolve to an admitted, signature-valid
   document in `fg_release_authority.releases`, and every finalize
   `receipt_digest` to a row in `receipts`, at or before the database's
   ledger head. Digests above a restored database head are the restore signal
   already handled by `_database_vs_register`. An unresolved digest at or
   below the head is `INCONSISTENT`. This extends `DatabaseEvidence` and
   `assess`; it reuses the existing signed documents, keys and
   trust-policy verification.
8. **Database execution authority.** Keep the restricted runtime, the
   dedicated migrator role, the fence and the advisory locks unchanged. Anchor
   I/O must not run while holding the schema advisory lock beyond its timeout
   budget (read deadline 7.3).
9. **Receipts and attestation.** Keep the execution receipt chain and
   execution attestation unchanged. The anchor records the receipt digest only.
10. **Failure containment.** Every provider outcome other than an established
    success blocks governed execution with a stable code. Never retry outside
    the adapters.
11. **Separate writer identities (recommended for C2.3C).** Give the register
    writer and the anchor writer distinct principals, so one compromised
    session cannot write both authorities.
12. **Read deadline before production reliance.** Measure real GET latency in
    C2.3C. If the history ceiling (7.3) is within the expected release
    lifetime, add bounded-concurrency exhaustive retrieval, which keeps full
    verification and simplicity. Use authenticated checkpoints only if that is
    insufficient. Never weaken full-chain verification for performance.
13. **Verification.** Synthetic end-to-end runs on disposable PostgreSQL 16 and
    18 databases, recovery scenarios through the migrator, mutation of the new
    integration decisions.
