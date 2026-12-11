"""Independent recovery anchor and governed state reconciliation
(FG-PRODUCTION-RELEASE-AUTHORITY-001C2.2, under FG-C1-PRODUCTION-ACCEPTANCE-
OPERATIONS-001, founder decision D-4).

This module is NOT standalone. It is a component of FrostGate's shared
production release-governance authority (``api.release_protocol``,
``api.release_state``, ``api.schema_migrator``); release state is
infrastructure-wide, so it carries no tenant boundary. It adds no release
authorization, no execution ledger and no audit authority of its own.

Five authorities stay separate:

* PostgreSQL release ledger (``fg_release_authority``): what executed.
* External replay register (``ReplayRegister``): single use, exclusion,
  sequence / epoch / security-epoch compare-and-set.
* Independent recovery anchor (this module): an append-only, independently
  retained witness of every register head, chained by digest. It holds heads
  and binding digests only — never documents, receipts or authority.
* Signed release / recovery authorization (``api.release_protocol``).
* Execution attestation (``execution_attestation`` documents).

What a digest here proves: equality of canonical state against a trusted
reference. It does not prove authenticity, authority or chronology. Anchor
records are not signed; their authenticity comes from (a) the provider's
custody — write-once retention under an identity the release executor cannot
administer (Stage C2.3, unverified) — and (b) the signed documents their
binding digests name, which the register and the database hold.

Consistency model: the database, the register and the anchor share no
transaction. Every register transition is anchored AFTER the register accepts
it (register first, anchor second). The permitted lag is exactly one valid
register transition; anything else blocks governed execution. ``assess``
compares independently read evidence and returns a typed decision; a
consistent state is only eligible for the normal signed admission, it never
authorizes anything. Recovery actions remain the migrator's signed
``recovery_approval`` ceremony; this module never executes them.

Production activation is not implemented here: the command line still
constructs only unavailable authorities. Synthetic anchors are refused for a
production-capable process (``FG_ENV`` unset or not a declared
non-production value). No SDK is imported.
"""

from __future__ import annotations

import hashlib
import re
import time
from dataclasses import dataclass
from typing import Any, Callable, Mapping, Protocol, Sequence

from api.release_protocol import (
    EXECUTED_RELEASE_ID,
    RECOVERY_APPROVAL,
    ReleaseAuthorityError,
    parse_document,
    parse_envelope,
    security_state_digest,
)
from api.release_state import (
    NON_PRODUCTION_ENVIRONMENTS,
    ChainHead,
    RegisterHead,
    SecurityState,
    security_comparison,
)
from api.signed_artifacts import canonical_json

HEAD_NAMESPACE = "frostgate.release-authority/register-head"
RECORD_NAMESPACE = "frostgate.release-authority/recovery-anchor"
ASSESSMENT_NAMESPACE = "frostgate.release-authority/recovery-assessment"
HEAD_VERSION = 1
RECORD_VERSION = 1
ASSESSMENT_VERSION = 1
_HEAD_DOMAIN = b"FG-REGISTER-HEAD/v1\n"
_RECORD_DOMAIN = b"FG-ANCHOR-RECORD/v1\n"
_SCOPE_DOMAIN = b"FG-ANCHOR-SCOPE/v1\n"
_ASSESSMENT_DOMAIN = b"FG-RECOVERY-ASSESSMENT/v1\n"
MAX_SEQUENCE = 2**62
DEFAULT_MAX_RECORDS = 10_000
HARD_MAX_RECORDS = 1_000_000

# Same grammar as api.release_protocol (asserted equal by the tests).
DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
# Release ids as the canonical executor records them (single definition in
# ``release_protocol``): approval v4 ids and the trust-update v5 id.
UUID_RE = EXECUTED_RELEASE_ID
IDENT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:@/+-]{0,127}$")

GENESIS = "genesis"
RESERVE = "reserve"
FINALIZE = "finalize"
RECOVER_MARK_FAILED = "recover_mark_failed"
RECOVER_ACCEPT_RESTORED = "recover_accept_restored"
ADVANCE_SECURITY = "advance_security"
TRANSITION_KINDS = (
    GENESIS,
    RESERVE,
    FINALIZE,
    RECOVER_MARK_FAILED,
    RECOVER_ACCEPT_RESTORED,
    ADVANCE_SECURITY,
)
_OPERATION_FIELDS = (
    "release_id",
    "authorization_digest",
    "receipt_digest",
    "recovery_authorization_digest",
    "security_document_digest",
)
# (required, optional) operation fields per transition; every other field
# must be null.
_KIND_FIELDS: Mapping[str, tuple[frozenset[str], frozenset[str]]] = {
    GENESIS: (frozenset(), frozenset()),
    RESERVE: (frozenset({"release_id", "authorization_digest"}), frozenset()),
    FINALIZE: (
        frozenset({"release_id", "authorization_digest", "receipt_digest"}),
        frozenset(),
    ),
    RECOVER_MARK_FAILED: (
        frozenset(
            {"release_id", "authorization_digest", "recovery_authorization_digest"}
        ),
        frozenset({"receipt_digest"}),
    ),
    RECOVER_ACCEPT_RESTORED: (
        frozenset({"recovery_authorization_digest"}),
        frozenset({"receipt_digest"}),
    ),
    ADVANCE_SECURITY: (frozenset({"security_document_digest"}), frozenset()),
}


class AnchorEvidenceError(ReleaseAuthorityError):
    """Evidence that cannot be used, with a stable reason code."""


def _bad(code: str, detail: str = "") -> AnchorEvidenceError:
    return AnchorEvidenceError(code, detail)


def _sha(domain: bytes, obj: Any) -> str:
    return "sha256:" + hashlib.sha256(domain + canonical_json(obj)).hexdigest()


def _s(v: Any, where: str, pattern: re.Pattern[str]) -> str:
    if not isinstance(v, str) or not pattern.match(v):
        raise _bad("anchor_evidence_malformed", where)
    return v


def _os(v: Any, where: str, pattern: re.Pattern[str]) -> str | None:
    return None if v is None else _s(v, where, pattern)


def _i(v: Any, where: str, lo: int = 0, hi: int = MAX_SEQUENCE) -> int:
    if not isinstance(v, int) or isinstance(v, bool) or not lo <= v <= hi:
        raise _bad("anchor_evidence_malformed", where)
    return v


def _exact(v: Any, where: str, keys: Sequence[str]) -> dict[str, Any]:
    if not isinstance(v, dict) or set(v) != set(keys):
        raise _bad("anchor_evidence_malformed", where)
    return v


# ---------------------------------------------------------------------------
# Scope and canonical register-head identity
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class AnchorScope:
    """Which register head history an anchor chain witnesses: one release
    environment, service, governed database and register instance."""

    environment: str
    service: str
    database_id: str
    register_id: str

    def __post_init__(self) -> None:
        _s(self.environment, "scope.environment", IDENT_RE)
        _s(self.service, "scope.service", IDENT_RE)
        _s(self.database_id, "scope.database_id", DIGEST_RE)
        _s(self.register_id, "scope.register_id", IDENT_RE)

    def canonical(self) -> dict[str, Any]:
        return {
            "environment": self.environment,
            "service": self.service,
            "database_id": self.database_id,
            "register_id": self.register_id,
        }

    @property
    def key(self) -> str:
        """A provider storage key. Never trusted: every record binds its
        scope in its content and is re-verified on read."""
        return _sha(_SCOPE_DOMAIN, {"namespace": RECORD_NAMESPACE, **self.canonical()})


_HEAD_FIELDS = (
    "head_version",
    "namespace",
    "environment",
    "service",
    "database_id",
    "register_id",
    "sequence",
    "receipt_digest",
    "epoch",
    "security_epoch",
    "security_state_digest",
    "pending_release_id",
    "pending_authorization_digest",
)


@dataclass(frozen=True)
class RegisterHeadIdentity:
    """Deterministic, versioned identity of one register head. Every field
    exists in the Stage B / B.1 contract (``RegisterHead`` plus the
    ``SecurityState`` digest and the release target); none is invented."""

    scope: AnchorScope
    sequence: int
    receipt_digest: str | None
    epoch: int
    security_epoch: int
    security_state_digest: str
    pending_release_id: str | None
    pending_authorization_digest: str | None

    def __post_init__(self) -> None:
        _i(self.sequence, "head.sequence")
        _os(self.receipt_digest, "head.receipt_digest", DIGEST_RE)
        _i(self.epoch, "head.epoch")
        _i(self.security_epoch, "head.security_epoch")
        _s(self.security_state_digest, "head.security_state_digest", DIGEST_RE)
        _os(self.pending_release_id, "head.pending_release_id", UUID_RE)
        _os(
            self.pending_authorization_digest,
            "head.pending_authorization_digest",
            DIGEST_RE,
        )
        if (self.pending_release_id is None) != (
            self.pending_authorization_digest is None
        ):
            raise _bad("anchor_evidence_malformed", "head.pending")
        if (self.sequence == 0) != (self.receipt_digest is None):
            raise _bad("anchor_evidence_malformed", "head.receipt_digest")

    def canonical(self) -> dict[str, Any]:
        return {
            "head_version": HEAD_VERSION,
            "namespace": HEAD_NAMESPACE,
            **self.scope.canonical(),
            "sequence": self.sequence,
            "receipt_digest": self.receipt_digest,
            "epoch": self.epoch,
            "security_epoch": self.security_epoch,
            "security_state_digest": self.security_state_digest,
            "pending_release_id": self.pending_release_id,
            "pending_authorization_digest": self.pending_authorization_digest,
        }

    @property
    def digest(self) -> str:
        return _sha(_HEAD_DOMAIN, self.canonical())


def parse_head(obj: Any) -> RegisterHeadIdentity:
    if isinstance(obj, dict) and obj.get("head_version") != HEAD_VERSION:
        raise _bad("anchor_unsupported_version", "head_version")
    h = _exact(obj, "head", _HEAD_FIELDS)
    if h["namespace"] != HEAD_NAMESPACE:
        raise _bad("anchor_namespace_mismatch", "head")
    return RegisterHeadIdentity(
        scope=AnchorScope(
            h["environment"], h["service"], h["database_id"], h["register_id"]
        ),
        sequence=h["sequence"],
        receipt_digest=h["receipt_digest"],
        epoch=h["epoch"],
        security_epoch=h["security_epoch"],
        security_state_digest=h["security_state_digest"],
        pending_release_id=h["pending_release_id"],
        pending_authorization_digest=h["pending_authorization_digest"],
    )


def head_identity(
    scope: AnchorScope, head: RegisterHead, security: SecurityState
) -> RegisterHeadIdentity:
    """The identity of a register head and its security state. The two are
    separate register reads; differing security epochs mean the register
    changed between them (``anchor_register_read_inconsistent``: read again)."""
    if head.security_epoch != security.epoch:
        raise _bad("anchor_register_read_inconsistent")
    return RegisterHeadIdentity(
        scope=scope,
        sequence=head.sequence,
        receipt_digest=head.receipt_digest,
        epoch=head.epoch,
        security_epoch=head.security_epoch,
        security_state_digest=security.digest,
        pending_release_id=head.pending_release_id,
        pending_authorization_digest=head.pending_authorization_digest,
    )


def empty_head(scope: AnchorScope) -> RegisterHeadIdentity:
    """The head of a database the register has never seen."""
    return RegisterHeadIdentity(
        scope=scope,
        sequence=0,
        receipt_digest=None,
        epoch=0,
        security_epoch=0,
        security_state_digest=security_state_digest([], []),
        pending_release_id=None,
        pending_authorization_digest=None,
    )


# ---------------------------------------------------------------------------
# Transitions and anchor records
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Transition:
    """Which register transition produced a head, bound to the signed
    documents that authorized or evidenced it (by digest only)."""

    kind: str
    release_id: str | None = None
    authorization_digest: str | None = None
    receipt_digest: str | None = None
    recovery_authorization_digest: str | None = None
    security_document_digest: str | None = None

    def __post_init__(self) -> None:
        if self.kind not in TRANSITION_KINDS:
            raise _bad("anchor_evidence_malformed", "transition.kind")
        _os(self.release_id, "transition.release_id", UUID_RE)
        for name in _OPERATION_FIELDS[1:]:
            _os(getattr(self, name), f"transition.{name}", DIGEST_RE)
        required, optional = _KIND_FIELDS[self.kind]
        for name in _OPERATION_FIELDS:
            present = getattr(self, name) is not None
            if name in required and not present:
                raise _bad("anchor_evidence_malformed", f"transition.{name} missing")
            if present and name not in required | optional:
                raise _bad("anchor_evidence_malformed", f"transition.{name} forbidden")

    def canonical(self) -> dict[str, Any]:
        return {"kind": self.kind, **{n: getattr(self, n) for n in _OPERATION_FIELDS}}


def parse_transition(obj: Any) -> Transition:
    t = _exact(obj, "transition", ("kind",) + _OPERATION_FIELDS)
    return Transition(**t)


def _same_except(
    prev: RegisterHeadIdentity, cur: RegisterHeadIdentity, *changed: str
) -> bool:
    fields = (
        "scope",
        "sequence",
        "receipt_digest",
        "epoch",
        "security_epoch",
        "security_state_digest",
        "pending_release_id",
        "pending_authorization_digest",
    )
    return all(getattr(prev, f) == getattr(cur, f) for f in fields if f not in changed)


def _shape_ok(kind: str, prev: RegisterHeadIdentity, cur: RegisterHeadIdentity) -> bool:
    """Whether ``cur`` can follow ``prev`` by one ``kind`` transition of the
    ReplayRegister contract (head shape only)."""
    if kind == RESERVE:
        return (
            prev.pending_release_id is None
            and cur.pending_release_id is not None
            and _same_except(
                prev, cur, "pending_release_id", "pending_authorization_digest"
            )
        )
    if kind == FINALIZE:
        return (
            prev.pending_release_id is not None
            and cur.pending_release_id is None
            and cur.sequence == prev.sequence + 1
            and _same_except(
                prev,
                cur,
                "sequence",
                "receipt_digest",
                "pending_release_id",
                "pending_authorization_digest",
            )
        )
    if kind == RECOVER_MARK_FAILED:
        if prev.pending_release_id is None or cur.pending_release_id is not None:
            return False
        moved = "pending_release_id", "pending_authorization_digest"
        if cur.sequence == prev.sequence:
            return _same_except(prev, cur, *moved)
        return cur.sequence == prev.sequence + 1 and _same_except(
            prev, cur, "sequence", "receipt_digest", *moved
        )
    if kind == RECOVER_ACCEPT_RESTORED:
        return (
            prev.pending_release_id is None
            and cur.pending_release_id is None
            and cur.epoch == prev.epoch + 1
            # C2.3B: the canonical migrator adopts the restored database by
            # appending its own signed-recovery receipt at database head + 1,
            # which equals the register sequence when exactly one receipt was
            # lost (C2.2 required strictly lower and refused that recovery).
            and cur.sequence <= prev.sequence
            and (cur.sequence, cur.receipt_digest)
            != (prev.sequence, prev.receipt_digest)
            and _same_except(prev, cur, "sequence", "receipt_digest", "epoch")
        )
    if kind == ADVANCE_SECURITY:
        return (
            cur.security_epoch == prev.security_epoch + 1
            and cur.security_state_digest != prev.security_state_digest
            and _same_except(prev, cur, "security_epoch", "security_state_digest")
        )
    return False


def one_step_kinds(
    prev: RegisterHeadIdentity, cur: RegisterHeadIdentity
) -> tuple[str, ...]:
    return tuple(k for k in TRANSITION_KINDS[1:] if _shape_ok(k, prev, cur))


def transition_refusal(
    prev: RegisterHeadIdentity | None, cur: RegisterHeadIdentity, t: Transition
) -> str | None:
    """None when ``t`` validly moves ``prev`` to ``cur`` and its binding
    digests match the head; else ``anchor_transition_invalid``."""
    bad = "anchor_transition_invalid"
    if t.kind == GENESIS:
        return None if prev is None and cur == empty_head(cur.scope) else bad
    if prev is None or prev.scope != cur.scope or not _shape_ok(t.kind, prev, cur):
        return bad
    if t.kind == RESERVE:
        ok = (
            t.release_id == cur.pending_release_id
            and t.authorization_digest == cur.pending_authorization_digest
        )
    elif t.kind == FINALIZE:
        ok = (
            t.release_id == prev.pending_release_id
            and t.authorization_digest == prev.pending_authorization_digest
            and t.receipt_digest == cur.receipt_digest
        )
    elif t.kind == RECOVER_MARK_FAILED:
        ok = (
            t.release_id == prev.pending_release_id
            and t.authorization_digest == prev.pending_authorization_digest
            and t.receipt_digest
            == (cur.receipt_digest if cur.sequence != prev.sequence else None)
        )
    elif t.kind == RECOVER_ACCEPT_RESTORED:
        ok = t.receipt_digest == cur.receipt_digest
    else:  # ADVANCE_SECURITY: the document digest is checked against the
        # register's security state by the caller that holds the documents
        ok = True
    return None if ok else bad


_RECORD_FIELDS = (
    "record_version",
    "namespace",
    "scope",
    "anchor_sequence",
    "predecessor_record_digest",
    "transition",
    "head",
    "head_digest",
    "retention_policy_id",
)


@dataclass(frozen=True)
class AnchorRecord:
    """One anchored register head.

    Continuity: ``anchor_sequence``, ``predecessor_record_digest``, ``head``,
    ``head_digest``, ``transition.kind``. Binding to authority (verifiable
    against the signed documents the register / database hold):
    ``transition`` digests. Scope: ``scope`` and the head's scope fields.
    ``retention_policy_id`` names the provider retention policy the record
    was written under; it is evidence only once the provider's retention has
    been verified (C2.3). There is no timestamp: ordering comes from the
    chain, never from clocks or object metadata."""

    scope: AnchorScope
    anchor_sequence: int
    predecessor_record_digest: str | None
    transition: Transition
    head: RegisterHeadIdentity
    retention_policy_id: str

    def __post_init__(self) -> None:
        _i(self.anchor_sequence, "anchor_sequence", 1)
        _os(self.predecessor_record_digest, "predecessor_record_digest", DIGEST_RE)
        _s(self.retention_policy_id, "retention_policy_id", IDENT_RE)
        if (self.anchor_sequence == 1) != (self.predecessor_record_digest is None):
            raise _bad("anchor_evidence_malformed", "predecessor_record_digest")
        if (self.anchor_sequence == 1) != (self.transition.kind == GENESIS):
            raise _bad("anchor_transition_invalid", "genesis position")
        if self.head.scope != self.scope:
            raise _bad("anchor_scope_mismatch", "head")

    def canonical(self) -> dict[str, Any]:
        return {
            "record_version": RECORD_VERSION,
            "namespace": RECORD_NAMESPACE,
            "scope": self.scope.canonical(),
            "anchor_sequence": self.anchor_sequence,
            "predecessor_record_digest": self.predecessor_record_digest,
            "transition": self.transition.canonical(),
            "head": self.head.canonical(),
            "head_digest": self.head.digest,
            "retention_policy_id": self.retention_policy_id,
        }

    def encode(self) -> bytes:
        return canonical_json(self.canonical())

    @property
    def digest(self) -> str:
        return _sha(_RECORD_DOMAIN, self.canonical())


def parse_record(raw: bytes) -> AnchorRecord:
    try:
        obj = parse_document(raw)
    except AnchorEvidenceError:
        raise
    except ReleaseAuthorityError:
        raise _bad("anchor_evidence_malformed", "document") from None
    if obj.get("record_version") != RECORD_VERSION:
        raise _bad("anchor_unsupported_version", "record_version")
    r = _exact(obj, "record", _RECORD_FIELDS)
    if r["namespace"] != RECORD_NAMESPACE:
        raise _bad("anchor_namespace_mismatch", "record")
    sc = _exact(
        r["scope"], "scope", ("environment", "service", "database_id", "register_id")
    )
    head = parse_head(r["head"])
    if r["head_digest"] != head.digest:
        raise _bad("anchor_head_digest_mismatch")
    record = AnchorRecord(
        scope=AnchorScope(**sc),
        anchor_sequence=r["anchor_sequence"],
        predecessor_record_digest=r["predecessor_record_digest"],
        transition=parse_transition(r["transition"]),
        head=head,
        retention_policy_id=r["retention_policy_id"],
    )
    if record.encode() != raw:
        # one canonical encoding per record: no alternative byte forms
        raise _bad("anchor_evidence_malformed", "non-canonical encoding")
    return record


# ---------------------------------------------------------------------------
# Provider contract
# ---------------------------------------------------------------------------

RECORDED = "recorded"
ALREADY_RECORDED = "already_recorded"
CONFLICT = "conflict"
UNAVAILABLE = "unavailable"
AMBIGUOUS = "ambiguous"
PRESENT = "present"
EMPTY = "empty"
WRITE_STATUSES = frozenset(
    {RECORDED, ALREADY_RECORDED, CONFLICT, UNAVAILABLE, AMBIGUOUS}
)
READ_STATUSES = frozenset({PRESENT, EMPTY, UNAVAILABLE, AMBIGUOUS})


@dataclass(frozen=True)
class AnchorProviderIdentity:
    """Declared by the adapter. ``retention_verified`` may only be true when
    the provider's write-once retention was verified against the actual
    service (C2.3); a synthetic adapter is never retention-verified."""

    provider: str
    synthetic: bool
    retention_policy_id: str
    retention_verified: bool

    def __post_init__(self) -> None:
        _s(self.provider, "provider", IDENT_RE)
        _s(self.retention_policy_id, "retention_policy_id", IDENT_RE)
        if not isinstance(self.synthetic, bool) or not isinstance(
            self.retention_verified, bool
        ):
            raise _bad("anchor_misconfigured", "provider identity")
        if self.synthetic and self.retention_verified:
            raise _bad("anchor_misconfigured", "synthetic retention")


@dataclass(frozen=True)
class AppendResult:
    status: str
    reason: str | None = None


@dataclass(frozen=True)
class ReadResult:
    status: str
    records: tuple[bytes, ...] = ()
    reason: str | None = None


class RecoveryAnchor(Protocol):
    """Provider contract (conformance: tests/test_release_anchor_conformance).

    * ``append``: create-if-absent of ``record`` at ``(scope.key,
      anchor_sequence)``; identical bytes already there -> ``already_recorded``
      (a retry after a lost response); different bytes -> ``conflict``; never
      overwrites, never deletes. ``unavailable`` when the write certainly did
      not happen, ``ambiguous`` when it may have.
    * ``read``: every record of the scope in anchor-sequence order, at most
      ``max_records + 1`` of them (the caller detects excess); ``empty`` when
      none exist; ``unavailable`` / ``ambiguous`` instead of a partial or
      stale answer.
    * ``provider_identity``: what the adapter is.
    Expected conditions are results, never exceptions; any exception is
    treated as ``unavailable`` by the callers in this module.
    """

    def provider_identity(self) -> AnchorProviderIdentity: ...

    def append(
        self, scope: AnchorScope, anchor_sequence: int, record: bytes
    ) -> AppendResult: ...

    def read(self, scope: AnchorScope, *, max_records: int) -> ReadResult: ...


UNCONFIGURED_PROVIDER = "unavailable"


class UnavailableRecoveryAnchor:
    """The only anchor production code constructs until C2.3: every
    operation reports the anchor as unavailable (fail closed)."""

    def provider_identity(self) -> AnchorProviderIdentity:
        return AnchorProviderIdentity(UNCONFIGURED_PROVIDER, False, "none", False)

    def append(
        self, scope: AnchorScope, anchor_sequence: int, record: bytes
    ) -> AppendResult:
        return AppendResult(UNAVAILABLE, "anchor_not_configured")

    def read(self, scope: AnchorScope, *, max_records: int) -> ReadResult:
        return ReadResult(UNAVAILABLE, (), "anchor_not_configured")


def production_capable(env: Mapping[str, str]) -> bool:
    """Same rule as ``ungoverned_change_refusal``: only a declared
    non-production ``FG_ENV`` is non-production; unset is production."""
    return (env.get("FG_ENV") or "").strip().lower() not in NON_PRODUCTION_ENVIRONMENTS


def anchor_permission_refusal(
    identity: AnchorProviderIdentity,
    *,
    production: bool,
    expected_retention_policy_id: str,
) -> str | None:
    """Whether this anchor may be relied on by this process."""
    if identity.synthetic and production:
        return "anchor_synthetic_prohibited"
    if identity.retention_policy_id != expected_retention_policy_id:
        return "anchor_retention_mismatch"
    if production and not identity.retention_verified:
        return "anchor_retention_unverified"
    return None


def _safe_identity(anchor: RecoveryAnchor) -> AnchorProviderIdentity | None:
    try:
        ident = anchor.provider_identity()
    except Exception:
        return None
    return ident if isinstance(ident, AnchorProviderIdentity) else None


def read_records(
    anchor: RecoveryAnchor, scope: AnchorScope, max_records: int
) -> ReadResult:
    """A provider read with every exception and malformed answer contained."""
    try:
        res = anchor.read(scope, max_records=max_records)
    except Exception:
        return ReadResult(UNAVAILABLE, (), "anchor_unavailable")
    if not isinstance(res, ReadResult) or res.status not in READ_STATUSES:
        return ReadResult(AMBIGUOUS, (), "anchor_response_invalid")
    if res.status == EMPTY and res.records:
        return ReadResult(AMBIGUOUS, (), "anchor_response_invalid")
    if res.status == PRESENT and (
        not res.records or not all(isinstance(r, bytes) for r in res.records)
    ):
        return ReadResult(AMBIGUOUS, (), "anchor_response_invalid")
    return res


# ---------------------------------------------------------------------------
# Chain verification
# ---------------------------------------------------------------------------

CHAIN_VALID = "valid"
CHAIN_EMPTY = "empty"
CHAIN_INVALID = "invalid"
CHAIN_UNSUPPORTED = "unsupported"
CHAIN_EXCEEDS_BOUND = "exceeds_bound"


@dataclass(frozen=True)
class ChainVerification:
    status: str
    reason: str | None
    records: tuple[AnchorRecord, ...] = ()

    @property
    def latest(self) -> AnchorRecord | None:
        return self.records[-1] if self.records else None


def verify_chain(
    scope: AnchorScope,
    raw: Sequence[bytes],
    *,
    expected_retention_policy_id: str,
    max_records: int = DEFAULT_MAX_RECORDS,
) -> ChainVerification:
    """Verify a complete anchor chain from genesis: canonical records, one
    scope, contiguous sequence, digest links, valid transitions, one
    retention policy. Any defect invalidates the whole chain."""
    if not 1 <= max_records <= HARD_MAX_RECORDS:
        raise _bad("anchor_misconfigured", "max_records")
    if len(raw) > max_records:
        return ChainVerification(CHAIN_EXCEEDS_BOUND, "anchor_history_exceeds_bound")
    if not raw:
        return ChainVerification(CHAIN_EMPTY, None)
    out: list[AnchorRecord] = []
    prev: AnchorRecord | None = None
    try:
        for i, b in enumerate(raw, start=1):
            r = parse_record(b)
            if r.scope != scope:
                raise _bad("anchor_scope_mismatch")
            if r.anchor_sequence != i:
                raise _bad("anchor_sequence_gap")
            if r.predecessor_record_digest != (prev.digest if prev else None):
                raise _bad("anchor_chain_broken")
            if r.retention_policy_id != expected_retention_policy_id:
                raise _bad("anchor_retention_mismatch")
            code = transition_refusal(prev.head if prev else None, r.head, r.transition)
            if code:
                raise _bad(code)
            out.append(r)
            prev = r
    except AnchorEvidenceError as exc:
        status = (
            CHAIN_UNSUPPORTED
            if exc.code == "anchor_unsupported_version"
            else CHAIN_INVALID
        )
        return ChainVerification(status, exc.code)
    return ChainVerification(CHAIN_VALID, None, tuple(out))


# ---------------------------------------------------------------------------
# Write protocol (register first, anchor second)
# ---------------------------------------------------------------------------

ANCHORED = "anchored"
ALREADY_ANCHORED = "already_anchored"
REFUSED = "refused"
UNKNOWN_OUTCOME = "unknown"


@dataclass(frozen=True)
class AnchorWriteOutcome:
    status: str
    reason: str | None = None
    record_digest: str | None = None


def record_transition(
    anchor: RecoveryAnchor,
    scope: AnchorScope,
    *,
    previous: RegisterHeadIdentity | None,
    current: RegisterHeadIdentity,
    transition: Transition,
    retention_policy_id: str,
    max_attempts: int = 3,
    backoff_s: float = 0.2,
    max_records: int = DEFAULT_MAX_RECORDS,
    sleep: Callable[[float], None] = time.sleep,
) -> AnchorWriteOutcome:
    """Anchor one register transition the register already accepted.

    Refuses (never writes) unless the verified chain's latest head equals
    ``previous`` (``None``: the chain is empty and ``transition`` is genesis)
    and ``transition`` validly yields ``current``. Idempotent: the same
    transition anchored again returns ``already_anchored``. A lost or
    ambiguous write is resolved by re-reading the chain, within
    ``max_attempts``; a different record at the same position is a conflict.
    Never succeeds on uncertainty."""
    if not 1 <= max_attempts <= 5 or not 0 <= backoff_s <= 5:
        raise _bad("anchor_misconfigured", "retry bounds")
    if current.scope != scope:
        return AnchorWriteOutcome(REFUSED, "anchor_scope_mismatch")
    code = transition_refusal(previous, current, transition)
    if code:
        return AnchorWriteOutcome(REFUSED, code)
    # (status, reason) of the last unresolved attempt; a write that may have
    # landed keeps the outcome UNKNOWN even if a later attempt is unavailable
    last = (UNAVAILABLE, "anchor_unavailable")
    write_uncertain = False
    for attempt in range(max_attempts):
        if attempt:
            sleep(backoff_s * (2 ** (attempt - 1)))
        res = read_records(anchor, scope, max_records)
        if res.status == UNAVAILABLE:
            last = (UNAVAILABLE, res.reason or "anchor_unavailable")
            continue
        if res.status == AMBIGUOUS:
            last = (UNKNOWN_OUTCOME, res.reason or "anchor_read_ambiguous")
            continue
        chain = verify_chain(
            scope,
            res.records,
            expected_retention_policy_id=retention_policy_id,
            max_records=max_records,
        )
        if chain.status in (CHAIN_INVALID, CHAIN_UNSUPPORTED, CHAIN_EXCEEDS_BOUND):
            return AnchorWriteOutcome(REFUSED, chain.reason)
        latest = chain.latest
        if latest is not None and latest.head == current:
            if latest.transition == transition:
                return AnchorWriteOutcome(ALREADY_ANCHORED, None, latest.digest)
            return AnchorWriteOutcome(REFUSED, "anchor_conflict")
        if (latest.head if latest else None) != previous:
            return AnchorWriteOutcome(REFUSED, "anchor_predecessor_mismatch")
        record = AnchorRecord(
            scope=scope,
            anchor_sequence=(latest.anchor_sequence + 1) if latest else 1,
            predecessor_record_digest=latest.digest if latest else None,
            transition=transition,
            head=current,
            retention_policy_id=retention_policy_id,
        )
        try:
            w = anchor.append(scope, record.anchor_sequence, record.encode())
        except Exception:
            w = AppendResult(AMBIGUOUS, "anchor_write_ambiguous")
        if not isinstance(w, AppendResult) or w.status not in WRITE_STATUSES:
            w = AppendResult(AMBIGUOUS, "anchor_response_invalid")
        if w.status in (RECORDED, ALREADY_RECORDED):
            return AnchorWriteOutcome(ANCHORED, None, record.digest)
        if w.status == CONFLICT:
            # someone else wrote this position: re-read decides (it may be
            # an identical concurrent anchoring of the same transition)
            last = (REFUSED, "anchor_conflict")
            continue
        if w.status == AMBIGUOUS:
            write_uncertain = True
            last = (UNKNOWN_OUTCOME, w.reason or "anchor_write_ambiguous")
        else:
            last = (UNAVAILABLE, w.reason or "anchor_unavailable")
    status, reason = last
    if write_uncertain and status == UNAVAILABLE:
        status = UNKNOWN_OUTCOME
    return AnchorWriteOutcome(status, reason)


# ---------------------------------------------------------------------------
# Recovery reconciliation
# ---------------------------------------------------------------------------

CONSISTENT = "CONSISTENT"
PENDING_TRANSITION = "PENDING_TRANSITION"
RECOVERY_REQUIRED = "RECOVERY_REQUIRED"
RECOVERY_AUTHORIZATION_MISSING = "RECOVERY_AUTHORIZATION_MISSING"
RECOVERY_DENIED = "RECOVERY_DENIED"
UNKNOWN = "UNKNOWN"
AUTHORITY_UNAVAILABLE = "AUTHORITY_UNAVAILABLE"
INCONSISTENT = "INCONSISTENT"
EVIDENCE_INVALID = "EVIDENCE_INVALID"
# Least to most severe. A known inconsistency or invalid evidence is never
# masked by a concurrent outage: the outage clearing would not resolve it.
DECISION_ORDER = (
    CONSISTENT,
    PENDING_TRANSITION,
    RECOVERY_REQUIRED,
    RECOVERY_AUTHORIZATION_MISSING,
    RECOVERY_DENIED,
    UNKNOWN,
    AUTHORITY_UNAVAILABLE,
    INCONSISTENT,
    EVIDENCE_INVALID,
)
AUTH_PROTOCOL = "none_protocol_completion"
AUTH_MARK_FAILED = "recovery_approval:mark_failed"
AUTH_ACCEPT_RESTORED = "recovery_approval:accept_restored_state"
AUTH_UNDEFINED = "undefined_founder_ceremony"
AUTH_BOOTSTRAP = "bootstrap_approval"


@dataclass(frozen=True)
class AuthorityUnavailable:
    code: str


@dataclass(frozen=True)
class DatabaseEvidence:
    head: ChainHead
    policy_digests: tuple[str, ...]
    revocation_digests: frozenset[str]
    executing_release_id: str | None
    executing_authorization_digest: str | None


@dataclass(frozen=True)
class RegisterEvidence:
    head: RegisterHead
    security: SecurityState


@dataclass(frozen=True)
class RecoveryAuthorizationEvidence:
    """A ``recovery_approval`` envelope and whether the caller verified its
    signatures against the CURRENT trust policy and revocations
    (``api.release_protocol.verify_signed``). Reconciliation never verifies
    signatures itself and never treats an unverified document as present."""

    document: Mapping[str, Any]
    signature_verified: bool


@dataclass(frozen=True)
class LedgerReceipt:
    """One execution receipt of the database ledger whose chain, digest and
    authorizing document were verified by ``verify_receipt_chain``."""

    sequence: int
    receipt_digest: str
    release_id: str
    authorization_digest: str
    kind: str
    outcome: str
    # D8: "attested" when a retained execution_attestation verified against
    # this receipt under its historical trust policy; "unattested" when the
    # ledger retains none (pre-0219 executions, failure and recovery receipts,
    # attestor unavailable); "not_assessed" when the caller did not check.
    # Historical classification only: never an authorization input.
    execution_evidence: str = "not_assessed"


@dataclass(frozen=True)
class LedgerRecovery:
    """A verified ``recovery_approval`` (by its document digest)."""

    action: str
    recovers_release_id: str
    recovers_authorization_digest: str


@dataclass(frozen=True)
class VerifiedLedger:
    """Ledger evidence the CALLER verified with the canonical signed-evidence
    model (C2.3B, ``api.release_continuity.verified_ledger``): the receipt
    chain and every receipt's authorizing document under the historical trust
    policy and the revocations effective at issuance, trust-update receipts
    against the root-verified policy chain, recovery approvals, and every
    trust policy and revocation. Reconciliation never verifies signatures
    itself; it binds anchor records to this evidence. A matching digest that
    is not in a ``VerifiedLedger`` authenticates nothing."""

    head: ChainHead
    receipts: Mapping[int, LedgerReceipt]
    recoveries: Mapping[str, LedgerRecovery]
    security_documents: frozenset[str]
    verified_by: str
    # D8: "present" when the ledger's execution_attestations table (0219)
    # exists and was read; "absent" when the schema predates it
    attestation_store: str = "absent"


@dataclass(frozen=True)
class LedgerEvidenceInvalid:
    """The ledger's signed evidence failed canonical verification."""

    code: str


@dataclass(frozen=True)
class ReconciliationInputs:
    scope: AnchorScope
    production: bool
    expected_retention_policy_id: str
    anchor_provider: AnchorProviderIdentity | None
    anchor: ReadResult
    database: DatabaseEvidence | AuthorityUnavailable
    register: RegisterEvidence | AuthorityUnavailable
    recovery_authorization: RecoveryAuthorizationEvidence | None = None
    max_records: int = DEFAULT_MAX_RECORDS
    # C2.3B (additive): canonical signed ledger evidence. None keeps the C2.2
    # behaviour for non-production callers; a production assessment without
    # it is never authenticated (UNKNOWN, fail closed).
    ledger: VerifiedLedger | LedgerEvidenceInvalid | AuthorityUnavailable | None = None


@dataclass(frozen=True)
class Finding:
    decision: str
    reason: str
    action: str | None = None
    authorization: str | None = None


LIMITATIONS = (
    "consistency_is_not_release_authorization",
    "no_cross_system_atomicity",
    "anchor_records_unsigned_authenticity_from_provider_custody",
    "ledger_and_schema_fingerprints_bound_by_migrator_not_assessment",
    "recovery_signatures_verified_by_caller",
)


@dataclass(frozen=True)
class RecoveryAssessment:
    decision: str
    findings: tuple[Finding, ...]
    required_action: str | None
    required_authorization: str | None
    authorization_status: str
    register_head_digest: str | None
    anchor_latest_record_digest: str | None
    anchor_record_count: int
    database_head: ChainHead | None
    verification_class: str
    limitations: tuple[str, ...]
    scope: AnchorScope

    @property
    def admission_eligible(self) -> bool:
        """Eligible for the normal signed admission only; never authority."""
        return self.decision == CONSISTENT

    @property
    def reasons(self) -> tuple[str, ...]:
        return tuple(f.reason for f in self.findings)

    def evidence_body(self) -> dict[str, Any]:
        dbh = self.database_head
        return {
            "assessment_version": ASSESSMENT_VERSION,
            "namespace": ASSESSMENT_NAMESPACE,
            "scope": self.scope.canonical(),
            "decision": self.decision,
            "admission_eligible": self.admission_eligible,
            "reasons": list(self.reasons),
            "required_action": self.required_action,
            "required_authorization": self.required_authorization,
            "authorization_status": self.authorization_status,
            "register_head_digest": self.register_head_digest,
            "anchor_latest_record_digest": self.anchor_latest_record_digest,
            "anchor_record_count": self.anchor_record_count,
            "database_head": None
            if dbh is None
            else {"sequence": dbh.sequence, "receipt_digest": dbh.receipt_digest},
            "verification_class": self.verification_class,
            "limitations": list(self.limitations),
        }

    @property
    def assessment_id(self) -> str:
        """Deterministic: equal evidence, equal identity."""
        return _sha(_ASSESSMENT_DOMAIN, self.evidence_body())

    def evidence(self, verified_at: str | None = None) -> dict[str, Any]:
        """Machine-readable evidence for the migrator's existing evidence
        output; ``verified_at`` is informational and outside the digest."""
        return {
            "assessment_id": self.assessment_id,
            "body": self.evidence_body(),
            "verified_at": verified_at,
        }


def _register_vs_anchor(
    reg: RegisterHeadIdentity, chain: ChainVerification, scope: AnchorScope
) -> Finding | None:
    latest = chain.latest
    if latest is None:
        if reg == empty_head(scope):
            return Finding(
                PENDING_TRANSITION,
                "anchor_genesis_pending",
                "anchor_catch_up",
                AUTH_PROTOCOL,
            )
        return Finding(
            INCONSISTENT, "anchor_evidence_missing", "investigate", AUTH_UNDEFINED
        )
    h = latest.head
    if h == reg:
        return None
    earlier = any(r.head == reg for r in chain.records[:-1])
    if one_step_kinds(h, reg):
        if earlier:
            # e.g. an un-anchored mark_failed without receipt returns the
            # register to an earlier head; a register restore looks the same
            return Finding(
                UNKNOWN, "anchor_lag_ambiguous", "investigate", AUTH_UNDEFINED
            )
        return Finding(
            PENDING_TRANSITION, "anchor_lag", "anchor_catch_up", AUTH_PROTOCOL
        )
    regressed = (
        reg.security_epoch < h.security_epoch
        or reg.epoch < h.epoch
        or (reg.epoch == h.epoch and reg.sequence < h.sequence)
    )
    if earlier or regressed:
        return Finding(
            INCONSISTENT, "register_rollback_detected", "investigate", AUTH_UNDEFINED
        )
    return Finding(
        INCONSISTENT, "anchor_register_divergence", "investigate", AUTH_UNDEFINED
    )


def _database_vs_register(db: DatabaseEvidence, reg: RegisterEvidence) -> list[Finding]:
    out: list[Finding] = []
    if not db.policy_digests and not reg.security.policies:
        # never bootstrapped in either authority: only the existing signed
        # bootstrap ceremony may govern it
        out.append(
            Finding(
                PENDING_TRANSITION, "bootstrap_required", "bootstrap", AUTH_BOOTSTRAP
            )
        )
        code = None
    else:
        code = security_comparison(
            list(db.policy_digests),
            db.revocation_digests,
            reg.security.policy_digests,
            reg.security.revocation_digests,
        )
    if code in ("revocation_rollback_detected", "trust_policy_rollback_detected"):
        # existing --reconcile re-records the register's signed documents
        out.append(Finding(RECOVERY_REQUIRED, code, "reconcile", AUTH_PROTOCOL))
    elif code:
        out.append(Finding(INCONSISTENT, code, "investigate", AUTH_UNDEFINED))
    rh, dh = reg.head, db.head
    pend, exe = rh.pending_release_id, db.executing_release_id
    same = dh.sequence == rh.sequence and dh.receipt_digest == rh.receipt_digest
    if pend is not None and exe is not None:
        if pend != exe:
            out.append(
                Finding(
                    INCONSISTENT,
                    "execution_fence_conflict",
                    "investigate",
                    AUTH_UNDEFINED,
                )
            )
        elif same:
            out.append(
                Finding(
                    PENDING_TRANSITION,
                    "release_in_progress",
                    "await_completion_or_recover_mark_failed",
                )
            )
        else:
            out.append(
                Finding(
                    INCONSISTENT, "ledger_divergence", "investigate", AUTH_UNDEFINED
                )
            )
    elif pend is not None:
        if dh.sequence == rh.sequence + 1:
            out.append(
                Finding(
                    PENDING_TRANSITION,
                    "register_finalize_pending",
                    "reconcile",
                    AUTH_PROTOCOL,
                )
            )
        elif dh.sequence <= rh.sequence:
            out.append(
                Finding(
                    RECOVERY_REQUIRED,
                    "register_reservation_without_database_fence",
                    "recover_mark_failed",
                    AUTH_MARK_FAILED,
                )
            )
        else:
            out.append(
                Finding(
                    INCONSISTENT, "ledger_divergence", "investigate", AUTH_UNDEFINED
                )
            )
    elif exe is not None:
        out.append(
            Finding(
                RECOVERY_REQUIRED,
                "database_fence_without_register_reservation",
                "recover_mark_failed",
                AUTH_MARK_FAILED,
            )
        )
    elif rh.sequence > dh.sequence:
        out.append(
            Finding(
                RECOVERY_REQUIRED,
                "restore_detected",
                "recover_accept_restored_state",
                AUTH_ACCEPT_RESTORED,
            )
        )
    elif rh.sequence < dh.sequence:
        out.append(
            Finding(INCONSISTENT, "register_behind", "investigate", AUTH_UNDEFINED)
        )
    elif not same:
        out.append(
            Finding(INCONSISTENT, "receipt_divergence", "investigate", AUTH_UNDEFINED)
        )
    return out


def _authorization_problems(
    ra: RecoveryAuthorizationEvidence,
    required: str,
    scope: AnchorScope,
    db: DatabaseEvidence,
    reg: RegisterEvidence,
) -> list[str]:
    if ra.signature_verified is not True:
        return ["recovery_authorization_unverified"]
    try:
        p = parse_envelope(ra.document, RECOVERY_APPROVAL).payload
    except ReleaseAuthorityError:
        return ["recovery_authorization_malformed"]
    problems: list[str] = []
    action = required.split(":", 1)[1]
    if p["action"] != action:
        problems.append("recovery_action_mismatch")
    t = p["target"]
    if (t["environment"], t["service"], t["database_id"]) != (
        scope.environment,
        scope.service,
        scope.database_id,
    ):
        problems.append("recovery_target_mismatch")
    o = p["observed"]
    if (o["database_sequence"], o["register_sequence"]) != (
        db.head.sequence,
        reg.head.sequence,
    ):
        problems.append("recovered_state_mismatch")
    if action == "mark_failed":
        rid = reg.head.pending_release_id or db.executing_release_id
        adig = (
            reg.head.pending_authorization_digest or db.executing_authorization_digest
        )
        if (p["recovers"]["release_id"], p["recovers"]["authorization_digest"]) != (
            rid,
            adig,
        ):
            problems.append("recovery_target_mismatch")
    return sorted(set(problems))


def _unauth(reason: str) -> Finding:
    return Finding(INCONSISTENT, reason, "investigate", AUTH_UNDEFINED)


def ledger_binding(chain: ChainVerification, ledger: VerifiedLedger) -> list[Finding]:
    """Bind every security-relevant anchor record to verified ledger evidence.

    The anchored lineage is replayed: an ``accept_restored`` record (canonical
    migrator semantics: its own recovery receipt at restored head + 1)
    supersedes the abandoned timeline above the restored head. Then, for every
    live receipt-producing record at or below the ledger head, the ledger's
    verified receipt at that sequence must be the anchored receipt and must
    carry the anchored authorization (finalize) or a verified recovery
    approval of the anchored action and target (recovery kinds). Every
    reservation followed by a ledger receipt must be concluded by that
    receipt or by a verified mark_failed recovery of exactly that release.
    Every anchored security document must be a verified ledger document.
    Records above the ledger head (a restored database) are the restore
    signal handled by the database/register comparison, not authenticated
    here; a trailing reservation confers nothing and is not required."""
    out: list[Finding] = []
    live: dict[int, AnchorRecord] = {}
    reserves: list[AnchorRecord] = []
    pre_ledger: set[tuple[str, str | None]] = set()
    for r in chain.records:
        t = r.transition
        if t.kind == RECOVER_ACCEPT_RESTORED:
            if t.receipt_digest is None:
                out.append(_unauth("anchor_recovery_unauthenticated"))
                continue
            restored = r.head.sequence - 1
            for s in [s for s in live if s > restored]:
                del live[s]
            reserves = [x for x in reserves if x.head.sequence < restored]
            live[r.head.sequence] = r
        elif t.kind == FINALIZE:
            live[r.head.sequence] = r
        elif t.kind == RECOVER_MARK_FAILED and t.receipt_digest is not None:
            live[r.head.sequence] = r
        elif t.kind == RECOVER_MARK_FAILED:
            # receipt-less: only an interrupted BOOTSTRAP (no ledger yet) is
            # recovered without a receipt; anywhere else it is unexplained
            if r.head.sequence == 0 and t.release_id is not None:
                pre_ledger.add((t.release_id, t.authorization_digest))
            else:
                out.append(_unauth("anchor_recovery_unauthenticated"))
        elif t.kind == RESERVE:
            reserves.append(r)
        elif t.kind == ADVANCE_SECURITY:
            if t.security_document_digest not in ledger.security_documents:
                out.append(_unauth("anchor_security_document_unauthenticated"))
    covered = ledger.head.sequence
    for seq in sorted(live):
        if seq > covered:
            continue
        r = live[seq]
        t = r.transition
        lr = ledger.receipts.get(seq)
        if lr is None or lr.receipt_digest != t.receipt_digest:
            out.append(_unauth("anchor_receipt_unauthenticated"))
            continue
        if t.kind == FINALIZE:
            if (lr.release_id, lr.authorization_digest) != (
                t.release_id,
                t.authorization_digest,
            ) or lr.kind == "recovery":
                out.append(_unauth("anchor_authorization_unauthenticated"))
            continue
        rec = ledger.recoveries.get(t.recovery_authorization_digest or "")
        want = (
            "mark_failed" if t.kind == RECOVER_MARK_FAILED else "accept_restored_state"
        )
        if (
            rec is None
            or lr.kind != "recovery"
            or lr.authorization_digest != t.recovery_authorization_digest
            or rec.action != want
            or (
                want == "mark_failed"
                and (rec.recovers_release_id, rec.recovers_authorization_digest)
                != (t.release_id, t.authorization_digest)
            )
        ):
            out.append(_unauth("anchor_recovery_unauthenticated"))
    for r in reserves:
        t = r.transition
        if (
            r.head.sequence == 0
            and (t.release_id, t.authorization_digest) in pre_ledger
        ):
            continue  # concluded before any ledger existed (classified below)
        nxt = r.head.sequence + 1
        if nxt > covered:
            continue  # trailing reservation: confers nothing
        lr = ledger.receipts.get(nxt)
        ok = lr is not None and (
            (lr.release_id, lr.authorization_digest)
            == (t.release_id, t.authorization_digest)
            and lr.kind != "recovery"
        )
        if not ok and lr is not None and lr.kind == "recovery":
            rec = ledger.recoveries.get(lr.authorization_digest)
            ok = (
                rec is not None
                and rec.action == "mark_failed"
                and (rec.recovers_release_id, rec.recovers_authorization_digest)
                == (t.release_id, t.authorization_digest)
            )
        if not ok:
            out.append(_unauth("anchor_reservation_unauthenticated"))
    # one finding per reason (deterministic, order-independent)
    seen: dict[str, Finding] = {}
    for x in out:
        seen.setdefault(x.reason, x)
    return [seen[k] for k in sorted(seen)]


def catch_up_transition(
    anchored: RegisterHeadIdentity,
    current: RegisterHeadIdentity,
    *,
    anchored_security_documents: frozenset[str],
    register_security_documents: frozenset[str],
    ledger: VerifiedLedger,
) -> Transition | None:
    """The single contract transition that takes the anchored head to the
    current register head (the permitted one-transition anchor lag), with its
    bound documents derived from the register and the VERIFIED ledger. None
    when it is not exactly one unambiguous transition or a bound document
    cannot be derived: catch-up never guesses."""
    kinds = one_step_kinds(anchored, current)
    if set(kinds) == {FINALIZE, RECOVER_MARK_FAILED}:
        # same head shape: the verified ledger receipt says which it was
        lr = ledger.receipts.get(current.sequence)
        if lr is None:
            return None
        kinds = (RECOVER_MARK_FAILED if lr.kind == "recovery" else FINALIZE,)
    if len(kinds) != 1:
        return None
    kind = kinds[0]
    try:
        if kind == RESERVE:
            t = Transition(
                RESERVE,
                release_id=current.pending_release_id,
                authorization_digest=current.pending_authorization_digest,
            )
        elif kind == FINALIZE:
            t = Transition(
                FINALIZE,
                release_id=anchored.pending_release_id,
                authorization_digest=anchored.pending_authorization_digest,
                receipt_digest=current.receipt_digest,
            )
        elif kind == ADVANCE_SECURITY:
            new = register_security_documents - anchored_security_documents
            if len(new) != 1:
                return None
            t = Transition(ADVANCE_SECURITY, security_document_digest=next(iter(new)))
        else:
            lr = ledger.receipts.get(current.sequence)
            if (
                lr is None
                or lr.kind != "recovery"
                or lr.receipt_digest != current.receipt_digest
            ):
                return None
            if kind == RECOVER_MARK_FAILED:
                t = Transition(
                    RECOVER_MARK_FAILED,
                    release_id=anchored.pending_release_id,
                    authorization_digest=anchored.pending_authorization_digest,
                    receipt_digest=current.receipt_digest
                    if current.sequence != anchored.sequence
                    else None,
                    recovery_authorization_digest=lr.authorization_digest,
                )
            else:
                t = Transition(
                    RECOVER_ACCEPT_RESTORED,
                    receipt_digest=current.receipt_digest,
                    recovery_authorization_digest=lr.authorization_digest,
                )
    except AnchorEvidenceError:
        return None
    return None if transition_refusal(anchored, current, t) else t


def assess(inputs: ReconciliationInputs) -> RecoveryAssessment:
    """Deterministic recovery assessment from independently read evidence.
    Pure: performs no I/O and changes nothing."""
    scope = inputs.scope
    f: list[Finding] = []
    ident = inputs.anchor_provider
    db, reg, an = inputs.database, inputs.register, inputs.anchor
    if (
        ident == UnavailableRecoveryAnchor().provider_identity()
        and isinstance(an, ReadResult)
        and an.status == UNAVAILABLE
    ):
        pass  # the unconfigured anchor: reported by its read as unavailable
    elif ident is None:
        f.append(
            Finding(
                EVIDENCE_INVALID,
                "anchor_provider_unidentified",
                "configure_operational_anchor",
            )
        )
    else:
        code = anchor_permission_refusal(
            ident,
            production=inputs.production,
            expected_retention_policy_id=inputs.expected_retention_policy_id,
        )
        if code:
            f.append(Finding(EVIDENCE_INVALID, code, "configure_operational_anchor"))
    if isinstance(db, AuthorityUnavailable):
        f.append(
            Finding(
                AUTHORITY_UNAVAILABLE,
                "database_unavailable",
                "restore_authority_availability",
            )
        )
    if isinstance(reg, AuthorityUnavailable):
        f.append(
            Finding(
                AUTHORITY_UNAVAILABLE,
                "register_unavailable",
                "restore_authority_availability",
            )
        )
    chain: ChainVerification | None = None
    if not isinstance(an, ReadResult) or an.status not in READ_STATUSES:
        f.append(Finding(UNKNOWN, "anchor_response_invalid", "investigate"))
    elif an.status == UNAVAILABLE:
        f.append(
            Finding(
                AUTHORITY_UNAVAILABLE,
                an.reason or "anchor_unavailable",
                "restore_authority_availability",
            )
        )
    elif an.status == AMBIGUOUS:
        f.append(Finding(UNKNOWN, an.reason or "anchor_read_ambiguous", "investigate"))
    else:
        chain = verify_chain(
            scope,
            an.records,
            expected_retention_policy_id=inputs.expected_retention_policy_id,
            max_records=inputs.max_records,
        )
        if chain.status == CHAIN_EXCEEDS_BOUND:
            f.append(
                Finding(
                    UNKNOWN,
                    chain.reason or "anchor_history_exceeds_bound",
                    "investigate",
                )
            )
            chain = None
        elif chain.status in (CHAIN_INVALID, CHAIN_UNSUPPORTED):
            f.append(
                Finding(
                    EVIDENCE_INVALID,
                    chain.reason or "anchor_chain_invalid",
                    "investigate",
                    AUTH_UNDEFINED,
                )
            )
            chain = None
    reg_id: RegisterHeadIdentity | None = None
    if isinstance(reg, RegisterEvidence):
        try:
            reg_id = head_identity(scope, reg.head, reg.security)
        except AnchorEvidenceError as exc:
            kind = (
                UNKNOWN
                if exc.code == "anchor_register_read_inconsistent"
                else EVIDENCE_INVALID
            )
            f.append(Finding(kind, exc.code, "investigate"))
    if reg_id is not None and chain is not None:
        rf = _register_vs_anchor(reg_id, chain, scope)
        if rf:
            f.append(rf)
    if isinstance(reg, RegisterEvidence) and chain is not None:
        # security never shrinks: every anchored security document must still
        # be in the register (a forged record or a register security rollback)
        anchored = {
            r.transition.security_document_digest
            for r in chain.records
            if r.transition.kind == ADVANCE_SECURITY
        }
        held = set(reg.security.policy_digests) | reg.security.revocation_digests
        if anchored - held:
            f.append(
                Finding(
                    INCONSISTENT,
                    "anchor_security_document_unknown",
                    "investigate",
                    AUTH_UNDEFINED,
                )
            )
    ledger = inputs.ledger
    if isinstance(ledger, LedgerEvidenceInvalid):
        f.append(
            Finding(
                EVIDENCE_INVALID,
                "ledger_evidence_invalid",
                "investigate",
                AUTH_UNDEFINED,
            )
        )
    elif isinstance(ledger, AuthorityUnavailable):
        f.append(
            Finding(
                AUTHORITY_UNAVAILABLE,
                "ledger_evidence_unavailable",
                "restore_authority_availability",
            )
        )
    elif isinstance(ledger, VerifiedLedger):
        if chain is not None:
            f.extend(ledger_binding(chain, ledger))
    elif inputs.production:
        f.append(
            Finding(UNKNOWN, "anchor_authenticity_unverified", "verify_ledger_evidence")
        )
    if isinstance(db, DatabaseEvidence) and isinstance(reg, RegisterEvidence):
        f.extend(_database_vs_register(db, reg))

    auth_status = "not_required"
    top = max(f, key=lambda x: DECISION_ORDER.index(x.decision)) if f else None
    ra = inputs.recovery_authorization
    if (
        top is not None
        and top.decision == RECOVERY_REQUIRED
        and top.authorization in (AUTH_MARK_FAILED, AUTH_ACCEPT_RESTORED)
        and isinstance(db, DatabaseEvidence)
        and isinstance(reg, RegisterEvidence)
    ):
        if ra is None:
            auth_status = "missing"
            f.append(
                Finding(
                    RECOVERY_AUTHORIZATION_MISSING,
                    "recovery_authorization_missing",
                    top.action,
                    top.authorization,
                )
            )
        else:
            problems = _authorization_problems(ra, top.authorization, scope, db, reg)
            if problems:
                auth_status = (
                    "unverified"
                    if problems == ["recovery_authorization_unverified"]
                    else "mismatch"
                )
                f.extend(
                    Finding(RECOVERY_DENIED, p, top.action, top.authorization)
                    for p in problems
                )
            else:
                auth_status = "bound"
    elif ra is not None:
        auth_status = "not_applicable"
    decision = max(
        (x.decision for x in f), key=DECISION_ORDER.index, default=CONSISTENT
    )
    lead = next((x for x in f if x.decision == decision), None)
    if ident is None:
        vclass = "unidentified"
    elif ident.synthetic:
        vclass = "synthetic"
    elif ident.retention_verified:
        vclass = "operational_retention_verified"
    else:
        vclass = "operational_unverified"
    limitations = LIMITATIONS + (
        ("synthetic_provider",) if vclass == "synthetic" else ()
    )
    if isinstance(ledger, VerifiedLedger):
        limitations += ("anchor_records_bound_to_verified_ledger_evidence",)
        if ledger.attestation_store != "present":
            limitations += ("execution_attestations_not_retained_in_ledger",)
        else:
            limitations += ("execution_attestations_verified_historical_only",)
            if any(
                r.execution_evidence != "attested" for r in ledger.receipts.values()
            ):
                # pre-0219, failure and recovery receipts carry no attestation;
                # classified, never reported as execution-authenticated
                limitations += ("unattested_ledger_receipts_present",)
        if chain is not None and any(
            r.transition.kind == RECOVER_MARK_FAILED
            and r.transition.receipt_digest is None
            and r.head.sequence == 0
            for r in chain.records
        ):
            # an interrupted bootstrap was abandoned before any ledger existed:
            # classified, never reported as ledger-authenticated
            limitations += ("pre_ledger_bootstrap_recovery_not_ledger_verifiable",)
    return RecoveryAssessment(
        decision=decision,
        findings=tuple(f),
        required_action=lead.action if lead else None,
        required_authorization=lead.authorization if lead else None,
        authorization_status=auth_status,
        register_head_digest=reg_id.digest if reg_id else None,
        anchor_latest_record_digest=chain.latest.digest
        if chain and chain.latest
        else None,
        anchor_record_count=len(chain.records) if chain else 0,
        database_head=db.head if isinstance(db, DatabaseEvidence) else None,
        verification_class=vclass,
        limitations=limitations,
        scope=scope,
    )
