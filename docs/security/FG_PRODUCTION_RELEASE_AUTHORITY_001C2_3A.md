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
- Bounds: per-request timeouts, at most 5 attempts, a per-operation deadline
  (at most 30 s), records at most 64 KiB, history at most the caller's bound
  plus one page.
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
  `terraform init`/`validate` were **not run**: provider download was not
  permitted in this session. They are required before C2.3C.
- **Not specified as resources:** CloudTrail data events, CloudWatch alarms,
  monitoring dashboards, backup copies of the anchor, cross-region
  replication. These are documented requirements for C2.3C (section 8), with
  cost in section 7.

## 7. Cost model (us-east-1, list prices read 2026-12-10)

Confirmed on AWS pricing pages: DynamoDB on-demand $0.625 per million WRU and
$0.125 per million RRU, with transactional writes at 2 WRU per KB; DynamoDB
storage $0.25/GB-month (25 GB free tier); S3 GET $0.0004 per 1,000; KMS
$1/key-month (none used); CloudTrail first management-event copy free and
data events $0.10 per 100,000; CloudWatch standard alarm $0.10/month (10 free);
AWS Budgets monitoring and notifications free.

**Not confirmed** (the pricing tables did not render):
- S3 Standard storage and PUT/LIST rates; historical values of $0.023/GB-month
  and $0.005 per 1,000 are used and marked;
- DynamoDB point-in-time recovery, backup and restore rates; the page examples
  imply $0.20/GB-month, $0.10/GB-month and $0.15/GB;
- SNS email delivery;
- data transfer out to a migrator running outside AWS.

Unit assumptions per governed release:
- About 20 WRU and 10 RRU on the register.
- Two anchor appends. Each append re-reads the whole chain (one LIST per
  1,000 versions and one GET per record) because chain verification is linear.

| Scenario | Releases/month | Chain length | DynamoDB | S3 requests | Storage | Estimate |
|---|---|---|---|---|---|---|
| Low | 10 | ≤ 100 | < $0.01 | ≈ $0.001 | ≈ $0 | **< $0.05** |
| Expected | 100 | ≤ 1,000 | ≈ $0.002 | ≈ $0.09 | ≈ $0 | **≈ $0.10–0.40** with optional CloudTrail data events |
| Elevated | 1,000 | ≤ 10,000 | ≈ $0.02 | ≈ $8.10 (20M GETs) | < $0.01 | **≈ $8–9**, near the ceiling |

- Minimum unavoidable recurring charge with this specification: **$0**. No
  customer managed key, free budgets, no alarms, storage within free tiers.
- The elevated scenario is dominated by linear chain re-reads. Anchor
  checkpointing (a C2.2 residual) is the cost control, not a bigger budget. The
  chain also fails closed above `DEFAULT_MAX_RECORDS` (10,000).
- Retention overhead: locked versions are billed as storage until retention
  ends and cannot be deleted early. Records are about 2 KB, so this is
  negligible at these volumes.
- Cross-account access in one region has no request surcharge. Transfer out
  of AWS to an external migrator is not confirmed.
- The $10/month figure is a **planning ceiling, not procurement
  authorization**, and a budget alarm is not a spending cap.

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
- `terraform validate` was not run.
