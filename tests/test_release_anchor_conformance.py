"""Stage C2.2: provider-independent RecoveryAnchor conformance suite and the
anchoring write protocol (FG-PRODUCTION-RELEASE-AUTHORITY-001C2.2).

Every anchor provider adapter must pass this suite unchanged before it can
be considered (C2.3 registers its real-service adapter here). Registered
now: the synthetic in-memory anchor and (C2.3A) the S3 adapter over a
synthetic client. Passing it is synthetic evidence
about the contract, never evidence about an object store's retention,
durability or access control.
"""

from __future__ import annotations

import threading
import uuid
from collections.abc import Callable

import pytest

from api import release_anchor as ra
from tests.release_anchor_support import (
    DB_ID,
    OTHER_DB_ID,
    REGISTER_ID,
    SYNTHETIC_RETENTION,
    SyntheticRecoveryAnchor,
    d,
)
from tests.s3_anchor_fake import S3HarnessAnchor

pytestmark = pytest.mark.security

PROVIDERS: dict[str, Callable[[], SyntheticRecoveryAnchor]] = {
    "synthetic-memory": SyntheticRecoveryAnchor,
    # C2.3A: the S3 Object Lock adapter over a synthetic, model-validated
    # client (tests/s3_anchor_fake.py). Same fault-injection surface; proves
    # the adapter against the contract, not the real service.
    "aws-s3-synthetic-client": S3HarnessAnchor,  # type: ignore[dict-item]
}

SCOPE = ra.AnchorScope("test-env", "schema-migrator", DB_ID, REGISTER_ID)
OTHER = ra.AnchorScope("test-env", "schema-migrator", OTHER_DB_ID, REGISTER_ID)


@pytest.fixture(params=sorted(PROVIDERS))
def anchor(request: pytest.FixtureRequest) -> SyntheticRecoveryAnchor:
    return PROVIDERS[request.param]()


def genesis_record(scope: ra.AnchorScope = SCOPE) -> ra.AnchorRecord:
    return ra.AnchorRecord(
        scope,
        1,
        None,
        ra.Transition(ra.GENESIS),
        ra.empty_head(scope),
        SYNTHETIC_RETENTION,
    )


def write(anchor: ra.RecoveryAnchor, **k: object) -> ra.AnchorWriteOutcome:
    return ra.record_transition(
        anchor,
        SCOPE,
        retention_policy_id=SYNTHETIC_RETENTION,
        sleep=lambda _s: None,
        **k,  # type: ignore[arg-type]
    )


def reserved(
    prev: ra.RegisterHeadIdentity, rid: str, adig: str
) -> ra.RegisterHeadIdentity:
    return ra.RegisterHeadIdentity(
        prev.scope,
        prev.sequence,
        prev.receipt_digest,
        prev.epoch,
        prev.security_epoch,
        prev.security_state_digest,
        rid,
        adig,
    )


# -- raw provider contract ---------------------------------------------------


def test_empty_scope_reads_empty(anchor: SyntheticRecoveryAnchor) -> None:
    assert anchor.read(SCOPE, max_records=10) == ra.ReadResult(ra.EMPTY)


def test_append_is_create_if_absent_and_never_overwrites(
    anchor: SyntheticRecoveryAnchor,
) -> None:
    rec = genesis_record().encode()
    assert anchor.append(SCOPE, 1, rec).status == ra.RECORDED
    assert anchor.append(SCOPE, 1, rec).status == ra.ALREADY_RECORDED
    assert anchor.append(SCOPE, 1, rec + b" ").status == ra.CONFLICT
    assert anchor.read(SCOPE, max_records=10).records == (rec,)


def test_scopes_are_isolated(anchor: SyntheticRecoveryAnchor) -> None:
    anchor.append(SCOPE, 1, genesis_record().encode())
    assert anchor.read(OTHER, max_records=10).status == ra.EMPTY


def test_read_is_ordered_and_bounded(anchor: SyntheticRecoveryAnchor) -> None:
    for i in (3, 1, 2):
        anchor.append(SCOPE, i, str(i).encode())
    assert anchor.read(SCOPE, max_records=10).records == (b"1", b"2", b"3")
    assert len(anchor.read(SCOPE, max_records=1).records) == 2  # bound + 1


def test_provider_identity_is_declared(anchor: SyntheticRecoveryAnchor) -> None:
    ident = anchor.provider_identity()
    assert ident.synthetic is True and ident.retention_verified is False


def test_unconfigured_anchor_is_unavailable() -> None:
    u = ra.UnavailableRecoveryAnchor()
    assert u.read(SCOPE, max_records=1).status == ra.UNAVAILABLE
    assert u.append(SCOPE, 1, b"x").status == ra.UNAVAILABLE
    out = write(
        u,
        previous=None,
        current=ra.empty_head(SCOPE),
        transition=ra.Transition(ra.GENESIS),
    )
    assert out.status == ra.UNAVAILABLE


def test_synthetic_identity_cannot_claim_verified_retention() -> None:
    with pytest.raises(ra.AnchorEvidenceError) as exc:
        ra.AnchorProviderIdentity("synthetic-memory", True, SYNTHETIC_RETENTION, True)
    assert exc.value.code == "anchor_misconfigured"


@pytest.mark.parametrize(
    "ident,production,code",
    [
        (
            ra.AnchorProviderIdentity("p", True, "r", False),
            True,
            "anchor_synthetic_prohibited",
        ),
        (
            ra.AnchorProviderIdentity("p", False, "other", True),
            True,
            "anchor_retention_mismatch",
        ),
        (
            ra.AnchorProviderIdentity("p", False, "r", False),
            True,
            "anchor_retention_unverified",
        ),
        (ra.AnchorProviderIdentity("p", True, "r", False), False, None),
        (ra.AnchorProviderIdentity("p", False, "r", True), True, None),
    ],
)
def test_anchor_permission(
    ident: ra.AnchorProviderIdentity, production: bool, code: str | None
) -> None:
    assert (
        ra.anchor_permission_refusal(
            ident, production=production, expected_retention_policy_id="r"
        )
        == code
    )


@pytest.mark.parametrize(
    "env,expected",
    [
        ({}, True),
        ({"FG_ENV": ""}, True),
        ({"FG_ENV": "production"}, True),
        ({"FG_ENV": "staging"}, True),
        ({"FG_ENV": "Prod"}, True),
        ({"FG_ENV": "test"}, False),
        ({"FG_ENV": " CI "}, False),
    ],
)
def test_production_capable_defaults_to_production(
    env: dict[str, str], expected: bool
) -> None:
    assert ra.production_capable(env) is expected


# -- write protocol ----------------------------------------------------------


def test_genesis_reserve_finalize_chain(anchor: SyntheticRecoveryAnchor) -> None:
    g = ra.empty_head(SCOPE)
    assert (
        write(
            anchor, previous=None, current=g, transition=ra.Transition(ra.GENESIS)
        ).status
        == ra.ANCHORED
    )
    rid, adig = str(uuid.uuid4()), d("auth")
    r = reserved(g, rid, adig)
    t = ra.Transition(ra.RESERVE, release_id=rid, authorization_digest=adig)
    assert write(anchor, previous=g, current=r, transition=t).status == ra.ANCHORED
    v = ra.verify_chain(
        SCOPE,
        anchor.read(SCOPE, max_records=10).records,
        expected_retention_policy_id=SYNTHETIC_RETENTION,
    )
    assert v.status == ra.CHAIN_VALID and v.latest and v.latest.head == r


def test_rewriting_the_same_transition_is_idempotent(
    anchor: SyntheticRecoveryAnchor,
) -> None:
    g = ra.empty_head(SCOPE)
    first = write(
        anchor, previous=None, current=g, transition=ra.Transition(ra.GENESIS)
    )
    again = write(
        anchor, previous=None, current=g, transition=ra.Transition(ra.GENESIS)
    )
    assert (
        again.status == ra.ALREADY_ANCHORED
        and again.record_digest == first.record_digest
    )
    assert len(anchor.raw(SCOPE)) == 1


def test_predecessor_mismatch_refused_without_write(
    anchor: SyntheticRecoveryAnchor,
) -> None:
    g = ra.empty_head(SCOPE)
    write(anchor, previous=None, current=g, transition=ra.Transition(ra.GENESIS))
    rid = str(uuid.uuid4())
    stale_prev = reserved(g, rid, d("x"))  # not what the anchor holds
    cur = ra.RegisterHeadIdentity(
        SCOPE, 1, d("r1"), 0, 0, g.security_state_digest, None, None
    )
    t = ra.Transition(
        ra.FINALIZE, release_id=rid, authorization_digest=d("x"), receipt_digest=d("r1")
    )
    out = write(anchor, previous=stale_prev, current=cur, transition=t)
    assert out == ra.AnchorWriteOutcome(ra.REFUSED, "anchor_predecessor_mismatch")
    assert len(anchor.raw(SCOPE)) == 1


def test_invalid_transition_refused_before_any_io(
    anchor: SyntheticRecoveryAnchor,
) -> None:
    g = ra.empty_head(SCOPE)
    bad = ra.RegisterHeadIdentity(
        SCOPE, 1, d("r1"), 0, 0, g.security_state_digest, None, None
    )
    out = write(
        anchor,
        previous=g,
        current=bad,
        transition=ra.Transition(ra.ADVANCE_SECURITY, security_document_digest=d("s")),
    )
    assert out == ra.AnchorWriteOutcome(ra.REFUSED, "anchor_transition_invalid")
    assert anchor.calls == {"read": 0, "append": 0}


def test_scope_mismatch_refused(anchor: SyntheticRecoveryAnchor) -> None:
    out = write(
        anchor,
        previous=None,
        current=ra.empty_head(OTHER),
        transition=ra.Transition(ra.GENESIS),
    )
    assert out == ra.AnchorWriteOutcome(ra.REFUSED, "anchor_scope_mismatch")


def test_lost_response_resolved_by_reread(anchor: SyntheticRecoveryAnchor) -> None:
    anchor.lost_response = 1
    out = write(
        anchor,
        previous=None,
        current=ra.empty_head(SCOPE),
        transition=ra.Transition(ra.GENESIS),
    )
    assert out.status == ra.ALREADY_ANCHORED
    assert len(anchor.raw(SCOPE)) == 1


def test_write_lost_before_landing_is_retried(anchor: SyntheticRecoveryAnchor) -> None:
    anchor.timeout_before = 1
    out = write(
        anchor,
        previous=None,
        current=ra.empty_head(SCOPE),
        transition=ra.Transition(ra.GENESIS),
    )
    assert out.status == ra.ANCHORED and anchor.calls["append"] == 2


def test_persistent_unavailability_is_bounded(anchor: SyntheticRecoveryAnchor) -> None:
    anchor.fail = {"read"}
    slept: list[float] = []
    out = ra.record_transition(
        anchor,
        SCOPE,
        previous=None,
        current=ra.empty_head(SCOPE),
        transition=ra.Transition(ra.GENESIS),
        retention_policy_id=SYNTHETIC_RETENTION,
        max_attempts=3,
        backoff_s=0.1,
        sleep=slept.append,
    )
    assert out == ra.AnchorWriteOutcome(ra.UNAVAILABLE, "anchor_unavailable")
    assert anchor.calls["read"] == 3 and slept == [0.1, 0.2]


def test_persistent_ambiguity_is_unknown_never_success(
    anchor: SyntheticRecoveryAnchor,
) -> None:
    anchor.timeout_before = 10
    out = write(
        anchor,
        previous=None,
        current=ra.empty_head(SCOPE),
        transition=ra.Transition(ra.GENESIS),
    )
    assert out == ra.AnchorWriteOutcome(ra.UNKNOWN_OUTCOME, "anchor_write_ambiguous")
    assert anchor.raw(SCOPE) == {}


@pytest.mark.parametrize("op", ["read", "append"])
def test_provider_exceptions_are_contained(
    anchor: SyntheticRecoveryAnchor, op: str
) -> None:
    anchor.raise_on = {op}
    out = write(
        anchor,
        previous=None,
        current=ra.empty_head(SCOPE),
        transition=ra.Transition(ra.GENESIS),
    )
    assert out.status in (ra.UNAVAILABLE, ra.UNKNOWN_OUTCOME)
    assert out.status != ra.ANCHORED


@pytest.mark.parametrize("attempts,backoff", [(0, 0.1), (6, 0.1), (3, -1.0), (3, 6.0)])
def test_retry_bounds_are_validated(attempts: int, backoff: float) -> None:
    with pytest.raises(ra.AnchorEvidenceError):
        ra.record_transition(
            SyntheticRecoveryAnchor(),
            SCOPE,
            previous=None,
            current=ra.empty_head(SCOPE),
            transition=ra.Transition(ra.GENESIS),
            retention_policy_id=SYNTHETIC_RETENTION,
            max_attempts=attempts,
            backoff_s=backoff,
        )


def test_tampered_chain_refuses_further_writes(anchor: SyntheticRecoveryAnchor) -> None:
    g = ra.empty_head(SCOPE)
    write(anchor, previous=None, current=g, transition=ra.Transition(ra.GENESIS))
    anchor.raw(SCOPE)[1] = genesis_record().encode().replace(b'"genesis"', b'"reserve"')
    rid = str(uuid.uuid4())
    out = write(
        anchor,
        previous=g,
        current=reserved(g, rid, d("a")),
        transition=ra.Transition(
            ra.RESERVE, release_id=rid, authorization_digest=d("a")
        ),
    )
    assert out.status == ra.REFUSED and out.reason == "anchor_evidence_malformed"


def test_concurrent_identical_anchoring_produces_one_record(
    anchor: SyntheticRecoveryAnchor,
) -> None:
    barrier = threading.Barrier(8)
    anchor.before_append = lambda: barrier.wait(timeout=5)
    outs: list[ra.AnchorWriteOutcome] = []
    lock = threading.Lock()

    def run() -> None:
        o = write(
            anchor,
            previous=None,
            current=ra.empty_head(SCOPE),
            transition=ra.Transition(ra.GENESIS),
        )
        with lock:
            outs.append(o)

    threads = [threading.Thread(target=run) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(anchor.raw(SCOPE)) == 1
    assert {o.status for o in outs} <= {ra.ANCHORED, ra.ALREADY_ANCHORED}
    assert len({o.record_digest for o in outs}) == 1


def test_concurrent_competing_transitions_never_fork(
    anchor: SyntheticRecoveryAnchor,
) -> None:
    g = ra.empty_head(SCOPE)
    write(anchor, previous=None, current=g, transition=ra.Transition(ra.GENESIS))
    barrier = threading.Barrier(6)
    anchor.before_append = lambda: barrier.wait(timeout=5)
    outs: list[ra.AnchorWriteOutcome] = []
    lock = threading.Lock()

    def run(i: int) -> None:
        rid = str(uuid.UUID(int=i + 1, version=4))
        o = write(
            anchor,
            previous=g,
            current=reserved(g, rid, d(f"a{i}")),
            transition=ra.Transition(
                ra.RESERVE, release_id=rid, authorization_digest=d(f"a{i}")
            ),
        )
        with lock:
            outs.append(o)

    threads = [threading.Thread(target=run, args=(i,)) for i in range(6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert [o.status for o in outs].count(ra.ANCHORED) == 1
    assert all(o.status == ra.REFUSED for o in outs if o.status != ra.ANCHORED)
    v = ra.verify_chain(
        SCOPE,
        anchor.read(SCOPE, max_records=10).records,
        expected_retention_policy_id=SYNTHETIC_RETENTION,
    )
    assert v.status == ra.CHAIN_VALID and len(v.records) == 2


@pytest.mark.parametrize(
    "res",
    [
        ra.ReadResult("bogus"),
        ra.ReadResult(ra.EMPTY, (b"x",)),
        ra.ReadResult(ra.PRESENT, ()),
        ra.ReadResult(ra.PRESENT, ("text",)),  # type: ignore[arg-type]
        "not a result",
    ],
)
def test_malformed_provider_reads_are_ambiguous(res: object) -> None:
    class Bad(SyntheticRecoveryAnchor):
        def read(self, scope: ra.AnchorScope, *, max_records: int) -> ra.ReadResult:
            return res  # type: ignore[return-value]

    assert ra.read_records(Bad(), SCOPE, 10).status == ra.AMBIGUOUS


def test_ambiguous_write_then_outage_stays_unknown() -> None:
    """A write that may have landed is never reported as certainly absent."""

    class Flaky(SyntheticRecoveryAnchor):
        def append(
            self, scope: ra.AnchorScope, anchor_sequence: int, record: bytes
        ) -> ra.AppendResult:
            r = super().append(scope, anchor_sequence, record)
            self.fail = {"read"}  # storage lost after the ambiguous write
            return r

    a = Flaky()
    a.lost_response = 1
    out = write(
        a,
        previous=None,
        current=ra.empty_head(SCOPE),
        transition=ra.Transition(ra.GENESIS),
    )
    assert out.status == ra.UNKNOWN_OUTCOME
