"""Stage C2.1: provider-independent ReplayRegister conformance suite.

FG-C1-PRODUCTION-ACCEPTANCE-OPERATIONS-001 (D-4), Stage C2 replay register.
Encodes every required semantic of ``api.release_state.ReplayRegister`` as an
executable contract. Any persistence provider adapter (whatever backs the
compare-and-set state) must pass this suite unchanged before it can be
considered; the governed migrator's PostgreSQL tests then prove the
cross-system protocol on top of it.

Scope boundaries kept separate on purpose:

* this suite: the register state machine only (single-use, sequence and
  epoch compare-and-set, revocation, recovery, security high-water mark);
* provider persistence: an adapter's own durability and atomicity tests;
* the independent recovery anchor and the cross-system recovery protocol:
  not covered here, and nothing here proves cross-system atomicity.

Registered: the synthetic ``FileReplayRegister`` and the Stage C2.1 DynamoDB
adapter driven by a synthetic client. Passing this suite is not production
evidence and says nothing about the real DynamoDB service.
"""

from __future__ import annotations

import hashlib
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from api.release_protocol import ReleaseAuthorityError
from api.release_register_dynamodb import DynamoDBRegisterConfig, DynamoDBReplayRegister
from api.release_state import ReplayRegister
from tests.aws_model_validation import ModelValidatingClient
from tests.dynamodb_register_fake import FakeDynamoDB
from tests.release_authority_support import FileReplayRegister

pytestmark = pytest.mark.security

Factory = Callable[[Path], ReplayRegister]

# Every provider adapter under consideration is added here.
PROVIDERS: dict[str, Factory] = {
    "synthetic-file": lambda tmp: FileReplayRegister(tmp / "register.json"),
    # The DynamoDB adapter over a synthetic client: proves the adapter's
    # state machine, not the real service (see test_release_register_dynamodb).
    "dynamodb-synthetic-client": lambda tmp: DynamoDBReplayRegister(
        FakeDynamoDB(),
        DynamoDBRegisterConfig(table_name="fg-release-register", region="us-east-1"),
        sleep=lambda _s: None,
    ),  # C2.3A: the same adapter with every request validated against the
    # pinned botocore DynamoDB service model (tests/aws_model_validation.py).
    "dynamodb-model-validated-client": lambda tmp: DynamoDBReplayRegister(
        ModelValidatingClient(FakeDynamoDB(), "dynamodb"),
        DynamoDBRegisterConfig(table_name="fg-release-register", region="us-east-1"),
        sleep=lambda _s: None,
    ),
}

DB = "db-a"
OTHER_DB = "db-b"


def _d(label: str) -> str:
    return "sha256:" + hashlib.sha256(label.encode()).hexdigest()


def _policy(n: int) -> dict[str, Any]:
    return {"payload": {"kind": "trust_policy", "n": n}, "signature": f"sig-{n}"}


def _revocation(n: int) -> dict[str, Any]:
    return {"payload": {"kind": "revocation", "n": n}, "signature": f"rev-{n}"}


@pytest.fixture(params=sorted(PROVIDERS))
def reg(request: pytest.FixtureRequest, tmp_path: Path) -> ReplayRegister:
    return PROVIDERS[request.param](tmp_path)


def _code(fn: Callable[[], Any]) -> str:
    with pytest.raises(ReleaseAuthorityError) as ei:
        fn()
    return ei.value.code


def _reserve(
    reg: ReplayRegister, rid: str, *, db: str = DB, seq: int = 0, sec: int = 0
) -> None:
    reg.reserve(
        database_id=db,
        release_id=rid,
        authorization_digest=_d(rid),
        expected_sequence=seq,
        expected_security_epoch=sec,
    )


def _finalize(reg: ReplayRegister, rid: str, seq: int, *, db: str = DB) -> None:
    reg.finalize(
        database_id=db,
        release_id=rid,
        sequence=seq,
        receipt_digest=_d(f"receipt-{rid}"),
        outcome="applied",
    )


# --- head and reads -------------------------------------------------------


def test_unknown_database_has_an_empty_head(reg: ReplayRegister) -> None:
    h = reg.head(DB)
    assert (h.sequence, h.receipt_digest, h.pending_release_id) == (0, None, None)
    assert (h.epoch, h.security_epoch, h.pending_authorization_digest) == (0, 0, None)
    s = reg.security_state(DB)
    assert (s.epoch, s.policies, s.revocations) == (0, (), ())


def test_reads_never_create_or_change_state(reg: ReplayRegister) -> None:
    reg.head(DB)
    reg.security_state(DB)
    _reserve(reg, "r1")  # expected sequence 0 still holds after reads
    assert reg.head(DB).pending_release_id == "r1"


# --- reserve / finalize ---------------------------------------------------


def test_reserve_then_finalize_advances_exactly_one(reg: ReplayRegister) -> None:
    _reserve(reg, "r1")
    h = reg.head(DB)
    assert h.pending_release_id == "r1"
    assert h.pending_authorization_digest == _d("r1")
    assert h.sequence == 0
    _finalize(reg, "r1", 1)
    h = reg.head(DB)
    assert (h.sequence, h.receipt_digest, h.pending_release_id) == (
        1,
        _d("receipt-r1"),
        None,
    )
    assert h.pending_authorization_digest is None


def test_release_id_is_single_use_across_databases(reg: ReplayRegister) -> None:
    _reserve(reg, "r1")
    _finalize(reg, "r1", 1)
    assert _code(lambda: _reserve(reg, "r1", seq=1)) == "release_replayed"
    assert _code(lambda: _reserve(reg, "r1", db=OTHER_DB)) == "release_replayed"


def test_pending_reservation_blocks_further_reservations(reg: ReplayRegister) -> None:
    _reserve(reg, "r1")
    assert _code(lambda: _reserve(reg, "r2")) == "recovery_required"


def test_sequence_mismatch_is_a_detected_restore(reg: ReplayRegister) -> None:
    _reserve(reg, "r1")
    _finalize(reg, "r1", 1)
    assert _code(lambda: _reserve(reg, "r2", seq=0)) == "restore_detected"
    assert _code(lambda: _reserve(reg, "r3", seq=2)) == "restore_detected"
    _reserve(reg, "r4", seq=1)


def test_security_epoch_mismatch_refuses_reservation(reg: ReplayRegister) -> None:
    reg.advance_security(
        database_id=DB, expected_epoch=0, kind="trust_policy", document=_policy(1)
    )
    assert _code(lambda: _reserve(reg, "r1", sec=0)) == "security_state_changed"
    _reserve(reg, "r1", sec=1)


def test_refused_reservations_consume_nothing(reg: ReplayRegister) -> None:
    reg.advance_security(
        database_id=DB, expected_epoch=0, kind="trust_policy", document=_policy(1)
    )
    _code(lambda: _reserve(reg, "r1", sec=0))
    _code(lambda: _reserve(reg, "r1", seq=5, sec=1))
    _reserve(reg, "r1", sec=1)  # the id was never consumed by the refusals


@pytest.mark.parametrize(
    "rid, seq", [("other", 1), ("r1", 0), ("r1", 2)], ids=["wrong-id", "same", "skip"]
)
def test_finalize_only_the_pending_release_at_next_sequence(
    reg: ReplayRegister, rid: str, seq: int
) -> None:
    _reserve(reg, "r1")
    assert _code(lambda: _finalize(reg, rid, seq)) == "register_conflict"
    assert reg.head(DB).pending_release_id == "r1"


def test_finalize_twice_is_a_conflict(reg: ReplayRegister) -> None:
    _reserve(reg, "r1")
    _finalize(reg, "r1", 1)
    assert _code(lambda: _finalize(reg, "r1", 2)) == "register_conflict"
    assert reg.head(DB).sequence == 1


def test_finalize_without_reservation_is_a_conflict(reg: ReplayRegister) -> None:
    assert _code(lambda: _finalize(reg, "r1", 1)) == "register_conflict"


# --- revocation -----------------------------------------------------------


def test_revoked_release_cannot_be_reserved(reg: ReplayRegister) -> None:
    reg.revoke(release_id="r1")
    reg.revoke(release_id="r1")  # idempotent
    assert _code(lambda: _reserve(reg, "r1")) == "release_revoked"
    assert _code(lambda: _reserve(reg, "r1", db=OTHER_DB)) == "release_revoked"
    _reserve(reg, "r2")


# --- recovery -------------------------------------------------------------


def test_mark_failed_resolves_only_the_pending_release(reg: ReplayRegister) -> None:
    _reserve(reg, "r1")
    code = _code(
        lambda: reg.recover(
            database_id=DB,
            release_id="r2",
            action="mark_failed",
            sequence=0,
            receipt_digest=None,
        )
    )
    assert code == "recovery_target_mismatch"
    reg.recover(
        database_id=DB,
        release_id="r1",
        action="mark_failed",
        sequence=0,
        receipt_digest=None,
    )
    assert reg.head(DB).pending_release_id is None
    # Recovery never makes a consumed id reusable.
    assert _code(lambda: _reserve(reg, "r1")) == "release_replayed"
    _reserve(reg, "r2")


def test_accept_restored_state_opens_a_new_epoch(reg: ReplayRegister) -> None:
    _reserve(reg, "r1")
    _finalize(reg, "r1", 1)
    reg.recover(
        database_id=DB,
        release_id="r-restore",
        action="accept_restored_state",
        sequence=0,
        receipt_digest=None,
    )
    h = reg.head(DB)
    assert (h.sequence, h.epoch, h.pending_release_id) == (0, 1, None)
    assert _code(lambda: _reserve(reg, "r1")) == "release_replayed"
    _reserve(reg, "r2", seq=0)


@pytest.mark.parametrize("action", ["mark_failed", "accept_restored_state"])
def test_recovery_never_changes_the_security_state(
    reg: ReplayRegister, action: str
) -> None:
    reg.advance_security(
        database_id=DB, expected_epoch=0, kind="trust_policy", document=_policy(1)
    )
    reg.advance_security(
        database_id=DB, expected_epoch=1, kind="revocation", document=_revocation(1)
    )
    before = reg.security_state(DB)
    _reserve(reg, "r1", sec=2)
    reg.recover(
        database_id=DB, release_id="r1", action=action, sequence=0, receipt_digest=None
    )
    after = reg.security_state(DB)
    assert (after.epoch, after.policies, after.revocations) == (
        before.epoch,
        before.policies,
        before.revocations,
    )
    assert reg.head(DB).security_epoch == 2


def test_unknown_recovery_action_is_refused(reg: ReplayRegister) -> None:
    """An adapter must not rely on the caller having validated the action."""
    _reserve(reg, "r1")
    for action in ("", "accept", "reset", "MARK_FAILED"):
        code = _code(
            lambda a=action: reg.recover(  # type: ignore[misc]
                database_id=DB,
                release_id="r1",
                action=a,
                sequence=0,
                receipt_digest=None,
            )
        )
        assert code == "authorization_invalid"
    h = reg.head(DB)
    assert (h.pending_release_id, h.epoch, h.sequence) == ("r1", 0, 0)


# --- security high-water mark ---------------------------------------------


def test_advance_security_is_compare_and_set(reg: ReplayRegister) -> None:
    assert (
        reg.advance_security(
            database_id=DB, expected_epoch=0, kind="trust_policy", document=_policy(1)
        )
        == 1
    )
    code = _code(
        lambda: reg.advance_security(
            database_id=DB, expected_epoch=0, kind="trust_policy", document=_policy(2)
        )
    )
    assert code == "security_state_conflict"
    assert reg.security_state(DB).epoch == 1


def test_advance_security_retry_is_idempotent(reg: ReplayRegister) -> None:
    reg.advance_security(
        database_id=DB, expected_epoch=0, kind="revocation", document=_revocation(1)
    )
    # A retry after a lost response, even with the stale expected epoch.
    again = reg.advance_security(
        database_id=DB, expected_epoch=0, kind="revocation", document=_revocation(1)
    )
    s = reg.security_state(DB)
    assert again == s.epoch == 1
    assert s.revocations == (_revocation(1),)


def test_security_state_is_monotonic_and_per_database(reg: ReplayRegister) -> None:
    epoch = 0
    for n in range(1, 4):
        epoch = reg.advance_security(
            database_id=DB,
            expected_epoch=epoch,
            kind="trust_policy",
            document=_policy(n),
        )
    epoch = reg.advance_security(
        database_id=DB, expected_epoch=epoch, kind="revocation", document=_revocation(1)
    )
    s = reg.security_state(DB)
    assert s.epoch == epoch == 4
    assert s.policies == (_policy(1), _policy(2), _policy(3))
    assert s.revocations == (_revocation(1),)
    other = reg.security_state(OTHER_DB)
    assert (other.epoch, other.policies, other.revocations) == (0, (), ())


def test_unknown_security_document_kind_is_refused(reg: ReplayRegister) -> None:
    code = _code(
        lambda: reg.advance_security(
            database_id=DB, expected_epoch=0, kind="policy", document=_policy(1)
        )
    )
    assert code == "authorization_invalid"
    assert reg.security_state(DB).epoch == 0
