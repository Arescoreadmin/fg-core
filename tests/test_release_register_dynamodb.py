"""Stage C2.1: DynamoDB replay register adapter (synthetic client).

The provider-independent contract is in
``tests/test_release_replay_register_conformance.py`` (this adapter is
registered there). These tests cover what only an adapter has: compare-and-set
under concurrency, ambiguous-write reconciliation, bounded retries and
deadlines, fail-closed provider errors, configuration validation, audit
records and the absence of import-time AWS coupling.

Every test drives ``tests.dynamodb_register_fake.FakeDynamoDB``. None of this
establishes the behaviour of the real DynamoDB service; production provider
acceptance stays NOT_VERIFIED until an authorized real-service test exists.
"""

from __future__ import annotations

import hashlib
import subprocess
import sys
import threading
from pathlib import Path
from typing import Any

import pytest

from api.release_protocol import ReleaseAuthorityError
from api.release_register_dynamodb import (
    DynamoDBRegisterConfig,
    DynamoDBReplayRegister,
    connect,
)
from tests.dynamodb_register_fake import FakeDynamoDB

pytestmark = pytest.mark.security

REPO = Path(__file__).resolve().parents[1]
TABLE = "fg-release-register"
DB = "sha256:" + "a" * 64
OTHER_DB = "sha256:" + "b" * 64


def _d(label: str) -> str:
    return "sha256:" + hashlib.sha256(label.encode()).hexdigest()


def _cfg(**kw: Any) -> DynamoDBRegisterConfig:
    return DynamoDBRegisterConfig(table_name=TABLE, region="us-east-1", **kw)


class Clock:
    def __init__(self) -> None:
        self.t = 0.0

    def __call__(self) -> float:
        return self.t


def _reg(fake: FakeDynamoDB, **kw: Any) -> DynamoDBReplayRegister:
    sleeps: list[float] = []
    reg = DynamoDBReplayRegister(fake, kw.pop("cfg", _cfg()), sleep=sleeps.append, **kw)
    reg.sleeps = sleeps  # type: ignore[attr-defined]
    return reg


def _reserve(
    reg: DynamoDBReplayRegister, rid: str, *, db: str = DB, seq: int = 0, sec: int = 0
) -> None:
    reg.reserve(
        database_id=db,
        release_id=rid,
        authorization_digest=_d(rid),
        expected_sequence=seq,
        expected_security_epoch=sec,
    )


def _code(fn: Any) -> str:
    with pytest.raises(ReleaseAuthorityError) as ei:
        fn()
    return ei.value.code


def _logs(fake: FakeDynamoDB, db: str = DB) -> list[dict[str, Any]]:
    return [
        v
        for (pk, sk), v in fake.items.items()
        if pk == f"DB#{db}" and sk.startswith("LOG#")
    ]


@pytest.fixture
def fake() -> FakeDynamoDB:
    return FakeDynamoDB(TABLE)


# --- write discipline -----------------------------------------------------


def test_every_read_is_strongly_consistent_and_every_write_conditional(
    fake: FakeDynamoDB,
) -> None:
    reg = _reg(fake)
    reg.advance_security(
        database_id=DB, expected_epoch=0, kind="trust_policy", document={"p": 1}
    )
    _reserve(reg, "r1", sec=1)
    reg.finalize(
        database_id=DB,
        release_id="r1",
        sequence=1,
        receipt_digest=_d("x"),
        outcome="succeeded",
    )
    reg.revoke(release_id="r9")
    reg.recover(
        database_id=DB,
        release_id="rx",
        action="accept_restored_state",
        sequence=1,
        receipt_digest=_d("x"),
    )
    reg.security_state(DB)
    reg.head(DB)
    assert fake.inconsistent_reads == 0
    # The fake raises on any unconditional write; check the shapes explicitly too.
    for name, kw in fake.calls:
        if name == "transact_write_items":
            for entry in kw["TransactItems"]:
                ((_kind, op),) = entry.items()
                assert op["ConditionExpression"] in (
                    "attribute_not_exists(pk)",
                    "#v = :v",
                )
        if name == "put_item":
            assert kw["ConditionExpression"] == "attribute_not_exists(pk)"
    assert {n for n, _ in fake.calls} <= {
        "get_item",
        "query",
        "put_item",
        "transact_write_items",
    }


def test_adapter_source_never_deletes_or_updates_in_place() -> None:
    src = (REPO / "api" / "release_register_dynamodb.py").read_text()
    for forbidden in (
        "delete_item",
        '"Delete"',
        '"Update"',
        "update_item",
        "UpdateExpression",
        "batch_write",
    ):
        assert forbidden not in src, forbidden


def test_each_mutation_increments_version_once_and_writes_one_audit_record(
    fake: FakeDynamoDB,
) -> None:
    reg = _reg(fake)
    versions = []
    for step in (
        lambda: reg.advance_security(
            database_id=DB, expected_epoch=0, kind="trust_policy", document={"p": 1}
        ),
        lambda: _reserve(reg, "r1", sec=1),
        lambda: reg.finalize(
            database_id=DB,
            release_id="r1",
            sequence=1,
            receipt_digest=_d("x"),
            outcome="succeeded",
        ),
    ):
        step()
        versions.append(int(fake.items[(f"DB#{DB}", "HEAD")]["version"]["N"]))
    assert versions == [1, 2, 3]
    logs = sorted(_logs(fake), key=lambda i: int(i["from_version"]["N"]))
    assert [(int(i["from_version"]["N"]), int(i["to_version"]["N"])) for i in logs] == [
        (0, 1),
        (1, 2),
        (2, 3),
    ]
    assert [i["operation"]["S"] for i in logs] == [
        "advance_security:trust_policy",
        "reserve",
        "finalize:succeeded",
    ]
    before = dict(fake.items)
    reg.head(DB)
    reg.security_state(DB)
    assert fake.items == before, "reads must not write"


# --- concurrency (compare-and-set) ---------------------------------------


def _race(n: int, fn: Any) -> list[str]:
    barrier = threading.Barrier(n)
    out: list[str] = [""] * n

    def run(i: int) -> None:
        barrier.wait()
        try:
            fn(i)
            out[i] = "ok"
        except ReleaseAuthorityError as exc:
            out[i] = exc.code

    threads = [threading.Thread(target=run, args=(i,)) for i in range(n)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(10)
    return out


def test_concurrent_reservations_admit_exactly_one(fake: FakeDynamoDB) -> None:
    reg = _reg(fake, cfg=_cfg(max_attempts=5))
    out = _race(8, lambda i: _reserve(reg, f"r{i}"))
    assert out.count("ok") == 1
    assert set(out) - {"ok"} <= {"recovery_required", "replay_authority_unavailable"}
    winner = f"r{out.index('ok')}"
    assert reg.head(DB).pending_release_id == winner
    assert [k for k in fake.items if k[0].startswith("REL#")] == [
        (f"REL#{winner}", "REL")
    ]


def test_same_release_id_on_two_databases_concurrently_is_single_use(
    fake: FakeDynamoDB,
) -> None:
    reg = _reg(fake, cfg=_cfg(max_attempts=5))
    out = _race(2, lambda i: _reserve(reg, "shared", db=(DB, OTHER_DB)[i]))
    assert sorted(out) == ["ok", "release_replayed"]


def test_concurrent_security_advances_are_compare_and_set(fake: FakeDynamoDB) -> None:
    reg = _reg(fake, cfg=_cfg(max_attempts=5))
    out = _race(
        6,
        lambda i: reg.advance_security(
            database_id=DB, expected_epoch=0, kind="revocation", document={"r": i}
        ),
    )
    assert out.count("ok") == 1
    assert set(out) - {"ok"} <= {
        "security_state_conflict",
        "replay_authority_unavailable",
    }
    state = reg.security_state(DB)
    assert state.epoch == 1 and len(state.revocations) == 1


# --- ambiguous writes -----------------------------------------------------


def test_lost_response_after_apply_is_reconciled_without_double_apply(
    fake: FakeDynamoDB,
) -> None:
    reg = _reg(fake)
    fake.inject("transact_write_items", "lost_response")
    _reserve(reg, "r1")
    assert reg.head(DB).pending_release_id == "r1"
    assert fake.count("transact_write_items") == 1
    assert len(_logs(fake)) == 1


def test_internal_error_after_apply_is_reconciled(fake: FakeDynamoDB) -> None:
    reg = _reg(fake)
    fake.inject("transact_write_items", "internal_error_applied")
    epoch = reg.advance_security(
        database_id=DB, expected_epoch=0, kind="trust_policy", document={"p": 1}
    )
    assert epoch == 1
    assert reg.security_state(DB).epoch == 1
    assert len(_logs(fake)) == 1


def test_write_that_lands_late_is_recognised_as_this_calls_own(
    fake: FakeDynamoDB,
) -> None:
    # The first attempt is in flight when the client gives up and lands just
    # after; the next read sees this call's own reservation. Without
    # reconciliation by operation id the call would refuse its own release
    # as release_replayed.
    reg = _reg(fake)
    fake.inject("transact_write_items", "delayed")
    _reserve(reg, "r1")
    assert reg.head(DB).pending_release_id == "r1"
    assert len(_logs(fake)) == 1
    assert fake.count("transact_write_items") == 1


def test_late_security_append_returns_its_own_epoch(fake: FakeDynamoDB) -> None:
    reg = _reg(fake)
    fake.inject("transact_write_items", "delayed")
    assert (
        reg.advance_security(
            database_id=DB, expected_epoch=0, kind="trust_policy", document={"p": 1}
        )
        == 1
    )


def test_write_lost_before_apply_is_retried_once_and_applies_once(
    fake: FakeDynamoDB,
) -> None:
    reg = _reg(fake)
    fake.inject("transact_write_items", "timeout_before")
    _reserve(reg, "r1")
    assert fake.count("transact_write_items") == 2
    assert len(_logs(fake)) == 1


def test_ambiguous_revoke_is_reconciled(fake: FakeDynamoDB) -> None:
    reg = _reg(fake)
    fake.inject("put_item", "lost_response")
    reg.revoke(release_id="r1")
    assert _code(lambda: _reserve(reg, "r1")) == "release_revoked"
    reg.revoke(release_id="r1")  # idempotent


# --- bounded retries, deadlines, fail-closed --------------------------------


def test_throttling_is_retried_within_bound(fake: FakeDynamoDB) -> None:
    reg = _reg(fake, cfg=_cfg(max_attempts=3))
    fake.inject("transact_write_items", "throttle", "throttle")
    _reserve(reg, "r1")
    assert fake.count("transact_write_items") == 3
    assert len(reg.sleeps) == 2 and all(0 < s <= 0.5 for s in reg.sleeps)  # type: ignore[attr-defined]


def test_persistent_throttling_fails_closed_after_bound(fake: FakeDynamoDB) -> None:
    reg = _reg(fake, cfg=_cfg(max_attempts=3))
    fake.inject("transact_write_items", *["throttle"] * 10)
    assert _code(lambda: _reserve(reg, "r1")) == "replay_authority_unavailable"
    assert fake.count("transact_write_items") == 3
    assert (f"DB#{DB}", "HEAD") not in fake.items


def test_persistent_transport_failure_fails_closed_without_state(
    fake: FakeDynamoDB,
) -> None:
    reg = _reg(fake, cfg=_cfg(max_attempts=2))
    fake.inject("transact_write_items", "timeout_before", "timeout_before")
    assert _code(lambda: _reserve(reg, "r1")) == "replay_authority_unavailable"
    assert not [k for k in fake.items if k[0].startswith("REL#")]


@pytest.mark.parametrize("op", ["get_item", "transact_write_items"])
def test_access_denied_fails_closed_immediately(fake: FakeDynamoDB, op: str) -> None:
    reg = _reg(fake)
    fake.inject(op, "access_denied")
    assert _code(lambda: _reserve(reg, "r1")) == "replay_authority_unavailable"
    assert fake.count("transact_write_items") <= 1


def test_wrong_table_fails_closed(fake: FakeDynamoDB) -> None:
    reg = DynamoDBReplayRegister(
        fake, DynamoDBRegisterConfig(table_name="other-table", region="us-east-1")
    )
    assert _code(lambda: reg.head(DB)) == "replay_authority_unavailable"


def test_read_unavailability_fails_closed_after_bound(fake: FakeDynamoDB) -> None:
    reg = _reg(fake, cfg=_cfg(max_attempts=2))
    fake.inject("get_item", "unavailable", "unavailable")
    assert _code(lambda: reg.head(DB)) == "replay_authority_unavailable"
    assert fake.count("get_item") == 2


def test_operation_deadline_is_enforced(fake: FakeDynamoDB) -> None:
    clock = Clock()
    reg = _reg(fake, clock=clock, cfg=_cfg(max_attempts=5, operation_deadline_s=5.0))
    original = fake.get_item

    def slow(**kw: Any) -> dict[str, Any]:
        clock.t += 3.0
        return original(**kw)

    fake.get_item = slow  # type: ignore[method-assign]
    assert _code(lambda: _reserve(reg, "r1")) == "replay_authority_unavailable"
    assert fake.count("transact_write_items") == 0


# --- stored-state integrity -------------------------------------------------


def test_malformed_head_fails_closed(fake: FakeDynamoDB) -> None:
    reg = _reg(fake)
    _reserve(reg, "r1")
    fake.items[(f"DB#{DB}", "HEAD")]["sequence"] = {"S": "1"}
    assert _code(lambda: reg.head(DB)) == "replay_authority_unavailable"


def test_missing_security_document_fails_closed(fake: FakeDynamoDB) -> None:
    reg = _reg(fake)
    for n in range(3):
        reg.advance_security(
            database_id=DB, expected_epoch=n, kind="trust_policy", document={"p": n}
        )
    del fake.items[(f"DB#{DB}", "SEC#000000000002")]
    assert _code(lambda: reg.security_state(DB)) == "replay_authority_unavailable"


def test_security_chain_is_read_across_pages_in_order(fake: FakeDynamoDB) -> None:
    fake.page_size = 2
    reg = _reg(fake)
    for n in range(5):
        kind = "trust_policy" if n % 2 == 0 else "revocation"
        reg.advance_security(
            database_id=DB, expected_epoch=n, kind=kind, document={"n": n}
        )
    s = reg.security_state(DB)
    assert s.epoch == 5
    assert [d["n"] for d in s.policies] == [0, 2, 4]
    assert [d["n"] for d in s.revocations] == [1, 3]


def test_security_documents_beyond_the_head_epoch_are_ignored(
    fake: FakeDynamoDB,
) -> None:
    reg = _reg(fake)
    reg.advance_security(
        database_id=DB, expected_epoch=0, kind="trust_policy", document={"p": 1}
    )
    fake.items[(f"DB#{DB}", "SEC#000000000002")] = {
        "pk": {"S": f"DB#{DB}"},
        "sk": {"S": "SEC#000000000002"},
        "kind": {"S": "revocation"},
        "document": {"S": "{}"},
    }
    assert reg.security_state(DB).epoch == 1
    assert reg.security_state(DB).revocations == ()


# --- input and configuration validation ------------------------------------


@pytest.mark.parametrize("bad", ["", "has space", "x" * 513, "tab\there", None, 5])
def test_identifiers_are_validated(fake: FakeDynamoDB, bad: Any) -> None:
    reg = _reg(fake)
    assert (
        _code(
            lambda: reg.reserve(
                database_id=DB,
                release_id=bad,
                authorization_digest=_d("r1"),
                expected_sequence=0,
                expected_security_epoch=0,
            )
        )
        == "authorization_invalid"
    )
    assert fake.calls == []


@pytest.mark.parametrize("outcome", ["", "Succeeded", "a b", "x" * 40, None])
def test_finalize_outcome_is_validated(fake: FakeDynamoDB, outcome: Any) -> None:
    reg = _reg(fake)
    _reserve(reg, "r1")
    assert (
        _code(
            lambda: reg.finalize(
                database_id=DB,
                release_id="r1",
                sequence=1,
                receipt_digest=_d("x"),
                outcome=outcome,
            )
        )
        == "authorization_invalid"
    )


@pytest.mark.parametrize(
    "kw",
    [
        {"table_name": "ab"},
        {"table_name": "bad name"},
        {"region": "useast1"},
        {"region": ""},
        {"connect_timeout_s": 0},
        {"read_timeout_s": 60},
        {"operation_deadline_s": 0.5},
        {"operation_deadline_s": 120},
        {"max_attempts": 0},
        {"max_attempts": 6},
        {"max_attempts": True},
        {"endpoint_url": "http://dynamodb.example.com"},
        {"endpoint_url": "https://user:pw@dynamodb.example.com"},
        {"endpoint_url": "ftp://localhost"},
        {"endpoint_url": "https://dynamodb.example.com/?x=1"},
    ],
)
def test_invalid_configuration_is_refused(kw: dict[str, Any]) -> None:
    base: dict[str, Any] = {"table_name": TABLE, "region": "us-east-1"}
    with pytest.raises(ReleaseAuthorityError) as ei:
        DynamoDBRegisterConfig(**{**base, **kw})
    assert ei.value.code == "replay_authority_misconfigured"


@pytest.mark.parametrize(
    "endpoint",
    [
        None,
        "https://dynamodb.us-east-1.amazonaws.com",
        "http://localhost:8000",
        "http://127.0.0.1:8000",
    ],
)
def test_valid_configuration_is_accepted(endpoint: str | None) -> None:
    cfg = DynamoDBRegisterConfig(
        table_name=TABLE, region="us-gov-west-1", endpoint_url=endpoint
    )
    assert cfg.operation_deadline_s < 60  # well below the default schema lock timeout


def test_configuration_from_env_requires_table_and_region() -> None:
    with pytest.raises(ReleaseAuthorityError):
        DynamoDBRegisterConfig.from_env({})
    cfg = DynamoDBRegisterConfig.from_env(
        {
            "FG_RELEASE_REGISTER_DYNAMODB_TABLE": TABLE,
            "FG_RELEASE_REGISTER_DYNAMODB_REGION": "eu-west-1",
        }
    )
    assert (cfg.table_name, cfg.region, cfg.endpoint_url) == (TABLE, "eu-west-1", None)


# --- dependency isolation and wiring -----------------------------------------


def test_importing_the_adapter_does_not_import_the_aws_sdk() -> None:
    code = (
        "import sys, api.release_register_dynamodb, api.release_state, api.schema_migrator;"
        "print(sorted(m for m in sys.modules if m.split('.')[0] in ('boto3','botocore')))"
    )
    out = subprocess.run(
        [sys.executable, "-c", code],
        cwd=REPO,
        capture_output=True,
        text=True,
        check=True,
        timeout=120,
    )
    assert out.stdout.strip() == "[]"


def test_connect_without_the_sdk_fails_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(sys.modules, "boto3", None)
    with pytest.raises(ReleaseAuthorityError) as ei:
        connect(_cfg())
    assert ei.value.code == "replay_authority_unavailable"


def test_migrator_still_constructs_only_the_unavailable_register() -> None:
    src = (REPO / "api" / "schema_migrator.py").read_text()
    assert "release_register_dynamodb" not in src
    assert "DynamoDBReplayRegister" not in src
    assert "UnavailableReplayRegister" in src
