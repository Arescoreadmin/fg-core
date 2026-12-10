"""Stage C2.2 test support: a synthetic recovery anchor and a synthetic
three-authority world (database ledger model, the real ``FileReplayRegister``
contract implementation, and an anchor) for reconciliation scenarios.

Everything here is synthetic. The anchor declares ``synthetic=True`` and is
refused for a production-capable process by ``api.release_anchor``. Nothing
here says anything about a real object store.
"""

from __future__ import annotations

import copy
import hashlib
import threading
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from api import release_protocol as rp
from api.release_anchor import (
    ADVANCE_SECURITY,
    ALREADY_RECORDED,
    AMBIGUOUS,
    CONFLICT,
    EMPTY,
    FINALIZE,
    GENESIS,
    PRESENT,
    RECORDED,
    RECOVER_ACCEPT_RESTORED,
    RECOVER_MARK_FAILED,
    RESERVE,
    UNAVAILABLE,
    AnchorProviderIdentity,
    AnchorScope,
    AnchorWriteOutcome,
    AppendResult,
    AuthorityUnavailable,
    DatabaseEvidence,
    ReadResult,
    ReconciliationInputs,
    RecoveryAssessment,
    RecoveryAuthorizationEvidence,
    RegisterEvidence,
    RegisterHeadIdentity,
    Transition,
    assess,
    head_identity,
    read_records,
    record_transition,
)
from api.release_state import ChainHead
from tests.release_authority_support import FileReplayRegister, Trust

SYNTHETIC_RETENTION = "synthetic-no-retention"
REGISTER_ID = "synthetic-file:release-register"


def d(label: str) -> str:
    return "sha256:" + hashlib.sha256(label.encode()).hexdigest()


DB_ID = d("database-a")
OTHER_DB_ID = d("database-b")


class SyntheticRecoveryAnchor:
    """In-memory create-if-absent record store with fault injection.

    ``fail``: operations ("read", "append") reported unavailable.
    ``lost_response``: the next N appends land but report ambiguous.
    ``timeout_before``: the next N appends do not land and report ambiguous.
    ``raise_on``: operations that raise an arbitrary exception.
    ``before_append``: hook to force interleavings in concurrency tests.
    """

    def __init__(self, *, provider: str = "synthetic-memory") -> None:
        self._store: dict[str, dict[int, bytes]] = {}
        self._lock = threading.Lock()
        self._provider = provider
        self.fail: set[str] = set()
        self.raise_on: set[str] = set()
        self.lost_response = 0
        self.timeout_before = 0
        self.calls: dict[str, int] = {"read": 0, "append": 0}
        self.before_append: Callable[[], object] | None = None

    def provider_identity(self) -> AnchorProviderIdentity:
        return AnchorProviderIdentity(self._provider, True, SYNTHETIC_RETENTION, False)

    def append(
        self, scope: AnchorScope, anchor_sequence: int, record: bytes
    ) -> AppendResult:
        self.calls["append"] += 1
        if self.before_append:
            self.before_append()
        if "append" in self.raise_on:
            raise RuntimeError("synthetic transport failure")
        if "append" in self.fail:
            return AppendResult(UNAVAILABLE, "anchor_unavailable")
        with self._lock:
            if self.timeout_before:
                self.timeout_before -= 1
                return AppendResult(AMBIGUOUS, "anchor_write_ambiguous")
            chain = self._store.setdefault(scope.key, {})
            existing = chain.get(anchor_sequence)
            if existing is not None:
                return AppendResult(
                    ALREADY_RECORDED if existing == record else CONFLICT
                )
            chain[anchor_sequence] = bytes(record)
            if self.lost_response:
                self.lost_response -= 1
                return AppendResult(AMBIGUOUS, "anchor_write_ambiguous")
            return AppendResult(RECORDED)

    def read(self, scope: AnchorScope, *, max_records: int) -> ReadResult:
        self.calls["read"] += 1
        if "read" in self.raise_on:
            raise RuntimeError("synthetic transport failure")
        if "read" in self.fail:
            return ReadResult(UNAVAILABLE, (), "anchor_unavailable")
        with self._lock:
            chain = self._store.get(scope.key, {})
            recs = tuple(chain[k] for k in sorted(chain))[: max_records + 1]
        return ReadResult(PRESENT, recs) if recs else ReadResult(EMPTY)

    # -- test-only administrative failures (what C2.3 retention must prevent)
    def raw(self, scope: AnchorScope) -> dict[int, bytes]:
        return self._store.setdefault(scope.key, {})

    def snapshot(self) -> dict[str, dict[int, bytes]]:
        return copy.deepcopy(self._store)

    def restore(self, snap: dict[str, dict[int, bytes]]) -> None:
        self._store = copy.deepcopy(snap)


@dataclass
class World:
    """One governed database across three authorities, driven through the
    contract operations in protocol order (register first, anchor second)."""

    tmp: Path
    environment: str = "test-env"
    service: str = "schema-migrator"
    trust: Trust = field(default_factory=Trust)
    anchor: SyntheticRecoveryAnchor = field(default_factory=SyntheticRecoveryAnchor)

    def __post_init__(self) -> None:
        self.reg = FileReplayRegister(self.tmp / "register.json")
        self.scope = AnchorScope(self.environment, self.service, DB_ID, REGISTER_ID)
        self.db_head = ChainHead(0, None)
        self.db_policies: list[str] = []
        self.db_revocations: set[str] = set()
        self.executing: tuple[str, str] | None = None
        self.counter = 0
        self.last_outcome: AnchorWriteOutcome | None = None

    # -- authorities -------------------------------------------------------
    def ident(self) -> RegisterHeadIdentity:
        return head_identity(
            self.scope, self.reg.head(DB_ID), self.reg.security_state(DB_ID)
        )

    def anchor_step(self, prev: RegisterHeadIdentity | None, t: Transition) -> None:
        out = record_transition(
            self.anchor,
            self.scope,
            previous=prev,
            current=self.ident(),
            transition=t,
            retention_policy_id=SYNTHETIC_RETENTION,
            sleep=lambda _s: None,
        )
        self.last_outcome = out
        assert out.status in ("anchored", "already_anchored"), out

    def genesis(self) -> None:
        self.anchor_step(None, Transition(GENESIS))

    def _label(self, prefix: str) -> str:
        self.counter += 1
        return f"{prefix}-{self.counter}"

    def advance_security(
        self, kind: str = "trust_policy", *, anchor: bool = True
    ) -> str:
        doc = {"payload": {"label": self._label(kind)}}
        prev = self.ident()
        self.reg.advance_security(
            database_id=DB_ID,
            expected_epoch=prev.security_epoch,
            kind=kind,
            document=doc,
        )
        dg = rp.digest(
            rp.TRUST_POLICY if kind == "trust_policy" else rp.REVOCATION, doc["payload"]
        )
        if kind == "trust_policy":
            self.db_policies.append(dg)
        else:
            self.db_revocations.add(dg)
        if anchor:
            self.anchor_step(
                prev, Transition(ADVANCE_SECURITY, security_document_digest=dg)
            )
        return dg

    def bootstrap(self) -> None:
        self.genesis()
        self.advance_security()

    def release(self, *, stop_after: str | None = None) -> tuple[str, str]:
        """Full governed release in protocol order. ``stop_after`` simulates
        an interruption after: db_fence | reserve | reserve_anchor |
        db_commit | finalize."""
        rid, adig = str(uuid.uuid4()), d(self._label("authorization"))
        self.executing = (rid, adig)
        if stop_after == "db_fence":
            return rid, adig
        prev = self.ident()
        self.reg.reserve(
            database_id=DB_ID,
            release_id=rid,
            authorization_digest=adig,
            expected_sequence=prev.sequence,
            expected_security_epoch=prev.security_epoch,
        )
        if stop_after == "reserve":
            return rid, adig
        self.anchor_step(
            prev, Transition(RESERVE, release_id=rid, authorization_digest=adig)
        )
        if stop_after == "reserve_anchor":
            return rid, adig
        receipt = d(self._label("receipt"))
        self.db_head = ChainHead(self.db_head.sequence + 1, receipt)
        self.executing = None
        if stop_after == "db_commit":
            return rid, adig
        prev = self.ident()
        self.reg.finalize(
            database_id=DB_ID,
            release_id=rid,
            sequence=self.db_head.sequence,
            receipt_digest=receipt,
            outcome="succeeded",
        )
        if stop_after == "finalize":
            return rid, adig
        self.anchor_step(
            prev,
            Transition(
                FINALIZE,
                release_id=rid,
                authorization_digest=adig,
                receipt_digest=receipt,
            ),
        )
        return rid, adig

    def recover_mark_failed(self, recovery_digest: str) -> None:
        """Interrupted reservation abandoned by a signed recovery (no receipt)."""
        prev = self.ident()
        rid, adig = prev.pending_release_id, prev.pending_authorization_digest
        assert rid is not None and adig is not None
        self.reg.recover(
            database_id=DB_ID,
            release_id=rid,
            action="mark_failed",
            sequence=0,
            receipt_digest=None,
        )
        self.executing = None
        self.anchor_step(
            prev,
            Transition(
                RECOVER_MARK_FAILED,
                release_id=rid,
                authorization_digest=adig,
                recovery_authorization_digest=recovery_digest,
            ),
        )

    def recover_accept_restored(self, recovery_digest: str) -> None:
        prev = self.ident()
        self.reg.recover(
            database_id=DB_ID,
            release_id=str(uuid.uuid4()),
            action="accept_restored_state",
            sequence=self.db_head.sequence,
            receipt_digest=self.db_head.receipt_digest,
        )
        self.anchor_step(
            prev,
            Transition(
                RECOVER_ACCEPT_RESTORED,
                receipt_digest=self.db_head.receipt_digest,
                recovery_authorization_digest=recovery_digest,
            ),
        )

    # -- database snapshots (synthetic restore) -----------------------------
    def db_snapshot(self) -> dict[str, Any]:
        return copy.deepcopy(
            {
                "head": self.db_head,
                "policies": self.db_policies,
                "revocations": self.db_revocations,
                "executing": self.executing,
            }
        )

    def db_restore(self, snap: dict[str, Any]) -> None:
        s = copy.deepcopy(snap)
        self.db_head = s["head"]
        self.db_policies = s["policies"]
        self.db_revocations = s["revocations"]
        self.executing = s["executing"]

    # -- evidence ----------------------------------------------------------
    def database_evidence(self) -> DatabaseEvidence:
        return DatabaseEvidence(
            head=self.db_head,
            policy_digests=tuple(self.db_policies),
            revocation_digests=frozenset(self.db_revocations),
            executing_release_id=self.executing[0] if self.executing else None,
            executing_authorization_digest=self.executing[1]
            if self.executing
            else None,
        )

    def register_evidence(self) -> RegisterEvidence:
        return RegisterEvidence(self.reg.head(DB_ID), self.reg.security_state(DB_ID))

    def recovery_document(self, action: str, **over: Any) -> dict[str, Any]:
        rh = self.reg.head(DB_ID)
        rid = rh.pending_release_id or (
            self.executing[0] if self.executing else str(uuid.uuid4())
        )
        adig = rh.pending_authorization_digest or (
            self.executing[1] if self.executing else d("none")
        )
        return self.trust.recovery(
            recovers=rid,
            recovers_digest=adig,
            action=action,
            status={
                "ledger_fingerprint": d("ledger"),
                "schema_fingerprint": d("schema"),
                "database_id": DB_ID,
            },
            database_sequence=over.pop("database_sequence", self.db_head.sequence),
            register_sequence=over.pop("register_sequence", rh.sequence),
            **over,
        )

    def assess(
        self,
        *,
        production: bool = False,
        database: Any = None,
        register: Any = None,
        anchor_read: ReadResult | None = None,
        recovery: RecoveryAuthorizationEvidence | None = None,
        provider: AnchorProviderIdentity | None | str = "default",
        expected_retention: str = SYNTHETIC_RETENTION,
        max_records: int = 10_000,
    ) -> RecoveryAssessment:
        return assess(
            ReconciliationInputs(
                scope=self.scope,
                production=production,
                expected_retention_policy_id=expected_retention,
                anchor_provider=self.anchor.provider_identity()
                if provider == "default"
                else provider,  # type: ignore[arg-type]
                anchor=anchor_read
                if anchor_read is not None
                else read_records(self.anchor, self.scope, max_records),
                database=database if database is not None else self.database_evidence(),
                register=register if register is not None else self.register_evidence(),
                recovery_authorization=recovery,
                max_records=max_records,
            )
        )


UNAVAILABLE_AUTHORITY = AuthorityUnavailable("unavailable")
