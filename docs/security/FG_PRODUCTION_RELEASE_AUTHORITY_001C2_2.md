# FG-PRODUCTION-RELEASE-AUTHORITY-001C2.2 — Independent recovery anchor and governed state reconciliation

Program: FG-C1-PRODUCTION-ACCEPTANCE-OPERATIONS-001 (founder decision D-4). Gaps: C1-GAP-0013, C1-GAP-0014.
Status: implementation (synthetic). Production activation: NOT AUTHORIZED. Operational acceptance: NOT_VERIFIED.

This subsystem is NOT standalone. It is a component of FrostGate's shared production release-governance
authority (`api.release_protocol`, `api.release_state`, `api.schema_migrator`). Release state is
infrastructure-wide, so it has no tenant boundary.

Code: `api/release_anchor.py`. Tests: `tests/test_release_anchor_identity.py`,
`tests/test_release_anchor_conformance.py`, `tests/test_release_anchor_reconciliation.py`.

## 1. Authority boundaries

| Authority | Holds | Decides | Never does |
|---|---|---|---|
| PostgreSQL release ledger (`fg_release_authority`, 0214) | releases, receipts, policies, revocations | what executed, atomically with the schema change | prove it was not restored |
| External replay register (`ReplayRegister`, C2.1) | head (sequence, receipt, pending, epoch, security epoch), consumed and revoked ids, security documents | single use, exclusion, compare-and-set | prove it was not restored or rewritten |
| Independent recovery anchor (this stage) | one record per register head: head identity, transition, binding digests, chain link | nothing — it is a witness | store documents or receipts; authorize; execute |
| Signed release / recovery authorization | `release_approval`, `recovery_approval`, `bootstrap_approval`, `trust_update`, `revocation` | permission for one identified operation | — |
| Execution attestation | `execution_attestation` signed by the execution key | evidence of what completed | — |
| Recovery reconciliation (`assess`) | nothing (pure function) | whether the independent evidence permits normal signed admission, and which recovery class is required | execute recovery; grant authority |

None substitutes for another. A `CONSISTENT` assessment only makes a database eligible for the normal signed
admission; a bound recovery authorization is executed only by the existing `--recover` ceremony.

## 2. Threat model (bounded, defensive)

Assumptions under which the anchor adds independent evidence:

* A1. The anchor store is written only by an anchor-writer identity that cannot delete, overwrite or shorten
  retention, and is not administered by the release executor, the migrator, the runtime API or worker, or the
  register administrator (section 7).
* A2. Records are retained write-once for at least the retention period (section 8), verified against the
  actual provider before reliance (C2.3).
* A3. At least one of {database, register, anchor} was not rolled back or rewritten by the same actor at the
  same time.

| Threat | Disposition |
|---|---|
| Database restored to earlier state | register ahead → `restore_detected` → signed `accept_restored_state` (existing) |
| Register restored / rewritten | anchor holds a later head or the register regressed → `register_rollback_detected` (INCONSISTENT; no automatic repair) |
| Database and register restored together | internally consistent but older than the anchor → `register_rollback_detected` |
| Register substituted (other history at same position) | `anchor_register_divergence` |
| Register security state rolled back or forged | `anchor_security_document_unknown` / rollback detection |
| Partial persistence across systems | register first, anchor second; one-step lag is `PENDING_TRANSITION`, larger gaps INCONSISTENT |
| Interrupted release | existing fence / pending / finalize states classified (section 5) |
| Provider unavailable or ambiguous | `AUTHORITY_UNAVAILABLE` / `UNKNOWN`; never approval |
| Concurrent anchoring | provider create-if-absent per position; exactly one record per position; no fork |
| Anchor record tampered, deleted, reordered, re-encoded, version-bumped | chain verification refuses the whole chain (`EVIDENCE_INVALID`) |
| Anchor history lost while register has state | `anchor_evidence_missing` (INCONSISTENT) |
| Synthetic anchor active in production | `anchor_synthetic_prohibited` |
| Retention not verified | `anchor_retention_unverified` in a production-capable process |
| Stale / revoked trust in a recovery document | signatures verified by the migrator against the CURRENT policy and revocations; reconciliation refuses an unverified document |
| Compromised runtime credentials | runtime identities have no anchor or register write permission (section 7) |

Not claimed: protection when every administrative trust domain (database, register, anchor, release keys) is
compromised together; protection beyond the provider's actual retention and access model; authenticity of an
anchor record beyond provider custody (records are unsigned in C2.2, section 4).

## 3. Canonical register-head identity

`RegisterHeadIdentity` (`head_version` 1, namespace `frostgate.release-authority/register-head`). Every field
exists in the Stage B / B.1 contract; none is invented:

| Field | Source |
|---|---|
| environment, service, database_id | release target (`FG_RELEASE_ENVIRONMENT`, `FG_RELEASE_SERVICE`, `database_identity`) |
| register_id | configured identity of the register instance (binds the chain to one register) |
| sequence, receipt_digest, epoch, security_epoch, pending_release_id, pending_authorization_digest | `RegisterHead` |
| security_state_digest | `SecurityState.digest` (`security_state_digest` of the policy chain and revocations) |

Encoding: `sha256("FG-REGISTER-HEAD/v1\n" || canonical_json(head))`, where `canonical_json` is the reviewed
`api.signed_artifacts` encoder (sorted keys, compact separators, UTF-8, no NaN). Optional values are explicit
`null`. Malformed values (wrong type, bool as integer, out of range, half-set pending pair, receipt without
sequence or the reverse, wrong digest / UUIDv4 grammar) and unsupported versions are refused. A golden digest
and an independent recomputation are pinned in the tests.

A digest proves equality against a trusted reference only — not authenticity, authority or chronology.

## 4. Anchor record and interface

Record (`record_version` 1, namespace `frostgate.release-authority/recovery-anchor`):

| Field | Role |
|---|---|
| scope (environment, service, database_id, register_id) | scope; also bound inside `head` |
| anchor_sequence, predecessor_record_digest | continuity (contiguous from 1; genesis has no predecessor) |
| head, head_digest | continuity (state witnessed) |
| transition.kind | continuity (which contract transition) |
| transition.release_id, authorization_digest, receipt_digest, recovery_authorization_digest, security_document_digest | binding to signed documents / committed evidence (verifiable against register and ledger) |
| retention_policy_id | informational until the provider's retention is verified |

No timestamp: order comes from the chain, never from clocks, object names or mutable metadata. Records are
canonical bytes; any alternative encoding is refused. Record digest:
`sha256("FG-ANCHOR-RECORD/v1\n" || canonical_json(record))`. Records are unsigned in C2.2: introducing an anchor
signing key would need a new key purpose in the trust policy (a protocol change requiring founder approval).
Authenticity therefore derives from provider custody (A1, A2) plus the binding digests.

Transition kinds and their head rules (exactly the `ReplayRegister` contract):

| Kind | Head change | Bound |
|---|---|---|
| genesis | empty head, first record only | — |
| reserve | pending set; nothing else | release_id, authorization_digest = new pending |
| finalize | pending cleared; sequence +1; receipt set | release, authorization (= old pending), receipt |
| recover_mark_failed | pending cleared; sequence unchanged, or +1 with receipt | release, authorization, recovery_authorization, receipt iff advanced |
| recover_accept_restored | sequence lower; epoch +1; no pending | recovery_authorization, receipt (= restored) |
| advance_security | security epoch +1; security digest changes | security_document_digest (must remain in the register) |

Provider contract (`RecoveryAnchor`): `append(scope, anchor_sequence, bytes)` is create-if-absent (identical
bytes → `already_recorded`; different → `conflict`; never overwrite or delete; `unavailable` when the write
certainly did not happen, `ambiguous` when it may have); `read(scope, max_records)` returns all records in order
(at most `max_records + 1`) or `empty` / `unavailable` / `ambiguous`; `provider_identity()` declares provider,
`synthetic`, `retention_policy_id`, `retention_verified`. Expected conditions are results, never exceptions; any
exception is contained as unavailable. `UnavailableRecoveryAnchor` is the only anchor production code constructs.

## 5. Cross-system consistency model and state machine

There is no transaction across the database, the register and the anchor. Write order per release (existing
B/B.1 order plus the anchor step):

```
1 DB  releases(state=executing)          durable fence
2 REG reserve                            (CAS: sequence, security epoch, single use)
3 ANC reserve record                     (witness)
4 DB  execute + receipt + succeeded      one transaction
5 REG finalize                           (CAS: pending, sequence+1)
6 ANC finalize record                    (witness)
```

Security transitions: `REG advance_security` → `ANC advance_security` → DB replica (existing `--reconcile`).

Why register first, anchor second: the register is the compare-and-set authority that excludes concurrent and
replayed execution; writing the anchor first would witness a transition that might then be refused. The anchor
is allowed to lag the register by exactly one valid transition; that lag is a known, recoverable pending state
(`anchor_lag` → `anchor_catch_up`, which re-appends evidence only and needs no authorization). Anything else is
not a lag.

States assessed (`assess`, deterministic, pure):

| Evidence | Decision | Reason | Required |
|---|---|---|---|
| all three agree; bootstrapped | CONSISTENT | — | normal signed admission (not authority) |
| fresh database, empty anchor | PENDING_TRANSITION | anchor_genesis_pending, bootstrap_required | genesis; `bootstrap_approval` |
| anchor one valid step behind register | PENDING_TRANSITION | anchor_lag | anchor_catch_up |
| register returned to an earlier anchored head by one shape-valid step | UNKNOWN | anchor_lag_ambiguous | investigate |
| DB fence and register pending, same release, same head | PENDING_TRANSITION | release_in_progress | await completion or signed mark_failed |
| register pending, DB committed (sequence +1) | PENDING_TRANSITION | register_finalize_pending | existing `--reconcile` |
| register pending, no DB fence | RECOVERY_* | register_reservation_without_database_fence | `recovery_approval:mark_failed` |
| DB fence, no register reservation | RECOVERY_* | database_fence_without_register_reservation | `recovery_approval:mark_failed` |
| register ahead of DB, no pending | RECOVERY_* | restore_detected | `recovery_approval:accept_restored_state` |
| DB security behind register | RECOVERY_REQUIRED | revocation/trust_policy_rollback_detected | existing `--reconcile` |
| register regressed or equals an older anchored head | INCONSISTENT | register_rollback_detected | undefined founder ceremony |
| register at another history | INCONSISTENT | anchor_register_divergence | undefined founder ceremony |
| register state, no anchor history | INCONSISTENT | anchor_evidence_missing | undefined founder ceremony |
| anchored security document missing from register | INCONSISTENT | anchor_security_document_unknown | investigate |
| DB/register sequence or receipt divergence, fence conflict | INCONSISTENT | register_behind, receipt_divergence, ledger_divergence, execution_fence_conflict | investigate |
| any authority unavailable | AUTHORITY_UNAVAILABLE | database/register/anchor_unavailable, anchor_not_configured | restore availability |
| ambiguous read, bound exceeded, torn register read | UNKNOWN | — | investigate |
| tampered / malformed / unsupported anchor evidence; synthetic or unverified anchor in production | EVIDENCE_INVALID | — | — |

`RECOVERY_*`: `RECOVERY_AUTHORIZATION_MISSING` without a document; `RECOVERY_DENIED` when the document is
unverified, malformed or bound to another action, target, observed sequence or release; `RECOVERY_REQUIRED`
(authorization `bound`) when it matches — still executed only by the existing migrator ceremony, which also
binds ledger and schema fingerprints.

Severity (least → most): CONSISTENT, PENDING_TRANSITION, RECOVERY_REQUIRED, RECOVERY_AUTHORIZATION_MISSING,
RECOVERY_DENIED, UNKNOWN, AUTHORITY_UNAVAILABLE, INCONSISTENT, EVIDENCE_INVALID. A known inconsistency is never
masked by a concurrent outage. Every finding is reported; the decision is the most severe.

## 6. Failure containment and availability trade-off

Explicit bounds: `max_attempts` 1–5, exponential backoff 0–5 s, history bound (default 10,000 records, hard
1,000,000). A lost or ambiguous write is resolved by re-reading the chain; a write that may have landed is never
reported as absent (`unknown`). No provider fallback, no polling loop, no exception converted to success.
Integrity is preferred over availability: while any authority is unavailable or uncertain, governed execution
stops. Uninterrupted release availability during an anchor outage is not claimed.

## 7. Administrative separation (production requirement, C2.3)

| Identity | Anchor | Register | Database |
|---|---|---|---|
| Runtime API, runtime worker | none | none | restricted runtime roles (001A) |
| Release executor / migrator | read, append (create-if-absent only) via anchor-writer | conditional writes | migration authority |
| Anchor evidence reader (assessors, reviewers) | read | read | read status |
| Retention administrator | configure retention only; no append; break-glass logged | none | none |
| Register administrator | none | table administration | none |
| Recovery approver | none | none | none (signs `recovery_approval` offline) |
| Independent reviewer | read | read | read |

Required: the anchor-writer cannot delete objects, change retention, disable versioning or administer the
account; the retention administrator cannot write records; no single identity administers both the register and
the anchor. Separate account identifiers are not sufficient: shared organization administrators, shared SSO
roles or shared recovery credentials collapse the separation and must be evidenced absent (C2.3 acceptance
evidence: identity and policy inventory reviewed by the independent reviewer).

## 8. Retention and continuity

Proposed for disposable testing: governance-mode object lock (removable by a privileged identity). Production
compliance-mode retention is irreversible and requires separate founder authorization; nothing here enables it.
Minimum retention must exceed the longest database backup retention plus the restore-detection window (a
restore older than retained anchor history cannot be detected). `retention_policy_id` names the policy each
record was written under and must equal the configured expectation; `retention_verified` may only be asserted
by an adapter after verification against the actual service. Current-state discovery is the chain itself (all
records of a scope in order), not object versions; C2.3 must define listing completeness for the provider
(strongly consistent listing, pagination) and checkpointing beyond the history bound.

## 9. Provider independence

The interface is three operations over opaque canonical bytes keyed by `(scope.key, anchor_sequence)`. An
object store with conditional create (`If-None-Match`-style) and write-once retention satisfies it; so would a
transparency log. Provider code must not interpret records; verification is provider-independent. Synthetic
adapters live in `tests/` and declare `synthetic=True`, which `assess` refuses for a production-capable process
(`FG_ENV` unset or not a declared non-production value).

## 10. C2.3 integration contract

C2.3 (separately authorized) must, without changing this authority model:

1. Implement a provider adapter (planned: object store with object lock under a separately administered
   identity) and register it in `tests/test_release_anchor_conformance.py::PROVIDERS`; pass the suite unchanged.
2. Add the SDK dependency with constraints pin, `pip-audit`, lazy import (as C2.1), and run real-service tests
   for create-if-absent, conflict, listing completeness, retention enforcement (delete and overwrite refused
   for the writer), and unavailability.
3. Wire the migrator: after every register transition call `record_transition` with the head before and after
   and the transition's binding digests; before admission, recovery and reconcile call `assess` and refuse
   unless the decision permits the command; emit `assessment.evidence()` into the migrator's existing evidence
   output. `--recover` must require a matching `RECOVERY_REQUIRED`/`bound` assessment; `--reconcile` gains
   anchor catch-up.
4. Decide anchor adoption for databases whose register already has state (genesis is defined only for the
   empty head; adoption needs a founder-approved signed ceremony — not designed here).
5. Provision (after approval) identities per section 7, verify retention against the provider, record the
   policy inventory, and produce cost evidence. Planning ceiling $10/month is an unverified planning constraint,
   not a measured cost or procurement authorization.
6. Cross-system recovery tests on a restored disposable copy: database restore, register restore, both, anchor
   outage, interrupted transitions — each with the expected decision from section 5.
7. Production activation evidence: provider conformance on the real service, retention verification, identity
   separation review, restored-copy drill, founder authorization.

## 11. Residual risks

* Anchor records are unsigned; authenticity relies on provider custody (A1, A2), unverified until C2.3.
* `anchor_lag_ambiguous` cannot distinguish an un-anchored `mark_failed` (no receipt) from a register restore;
  it blocks and requires investigation.
* Recovery from register rollback, divergence or missing anchor history has no defined ceremony
  (`undefined_founder_ceremony`); the system safely denies but cannot recover.
* Finalize receipt digests are not cross-checked against the database receipt list (only the head).
* Chain verification is linear in history length; checkpointing is a C2.3 requirement.
* Everything is synthetic: no provider, no retention, no identities exist.
