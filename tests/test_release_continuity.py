"""Stage C2.3B: pure decision logic of the recovery-continuity integration
(FG-PRODUCTION-RELEASE-AUTHORITY-001C2.3): the accept-restored shape
correction, ledger binding (historical authenticity), the additive ledger
input of ``assess``, anchor catch-up derivation and provider construction.
Synthetic; the PostgreSQL integration lives in
tests/test_release_continuity_postgres.py.
"""

from __future__ import annotations

import dataclasses
import socket
from pathlib import Path
from typing import Any

import pytest

from api import release_anchor as ra
from api import release_continuity as rc
from api.release_state import ChainHead
from tests.release_anchor_support import DB_ID, World, d

pytestmark = pytest.mark.security


# -- helpers ------------------------------------------------------------------


def _chain(w: World) -> ra.ChainVerification:
    res = ra.read_records(w.anchor, w.scope, 1000)
    c = ra.verify_chain(
        w.scope,
        res.records,
        expected_retention_policy_id=w.anchor.provider_identity().retention_policy_id,
    )
    assert c.status == ra.CHAIN_VALID
    return c


def _ledger_from(w: World, **over: Any) -> ra.VerifiedLedger:
    """A ledger consistent with the anchored history (as verification of the
    real ledger would produce): receipts from anchored finalize records."""
    c = _chain(w)
    receipts: dict[int, ra.LedgerReceipt] = {}
    for r in c.records:
        t = r.transition
        if t.kind == ra.FINALIZE:
            receipts[r.head.sequence] = ra.LedgerReceipt(
                r.head.sequence,
                t.receipt_digest or "",
                t.release_id or "",
                t.authorization_digest or "",
                "release",
                "succeeded",
            )
    sec = frozenset(
        r.transition.security_document_digest or ""
        for r in c.records
        if r.transition.kind == ra.ADVANCE_SECURITY
    )
    base = ra.VerifiedLedger(w.db_head, receipts, {}, sec, rc.LEDGER_VERIFIER)
    return dataclasses.replace(base, **over)


@pytest.fixture
def w(tmp_path: Path) -> World:
    world = World(tmp_path)
    world.bootstrap()
    world.release()
    world.release()
    return world


# -- accept_restored shape (C2.2 correction) ----------------------------------


def _h(seq: int, receipt: str | None, epoch: int = 0) -> ra.RegisterHeadIdentity:
    scope = ra.AnchorScope("e", "s", DB_ID, "r")
    return ra.RegisterHeadIdentity(scope, seq, receipt, epoch, 1, d("sec"), None, None)


def test_accept_restored_allows_the_migrator_recovery_receipt_at_equal_sequence() -> (
    None
):
    prev, cur = _h(3, d("r3")), _h(3, d("recovery-receipt"), epoch=1)
    t = ra.Transition(
        ra.RECOVER_ACCEPT_RESTORED,
        receipt_digest=d("recovery-receipt"),
        recovery_authorization_digest=d("rec"),
    )
    assert ra.transition_refusal(prev, cur, t) is None


@pytest.mark.parametrize(
    "cur",
    [
        _h(3, d("r3"), epoch=1),  # nothing adopted
        _h(4, d("r4"), epoch=1),  # ahead of the register
        _h(2, d("r2"), epoch=0),  # no new epoch
        _h(2, d("r2"), epoch=2),  # epoch jump
    ],
)
def test_accept_restored_still_refuses_invalid_shapes(
    cur: ra.RegisterHeadIdentity,
) -> None:
    t = ra.Transition(
        ra.RECOVER_ACCEPT_RESTORED,
        receipt_digest=cur.receipt_digest,
        recovery_authorization_digest=d("rec"),
    )
    assert ra.transition_refusal(_h(3, d("r3")), cur, t) == "anchor_transition_invalid"


# -- ledger binding -----------------------------------------------------------


def test_matching_verified_ledger_binds_every_record(w: World) -> None:
    assert ra.ledger_binding(_chain(w), _ledger_from(w)) == []


def test_receipt_mismatch_is_unauthenticated(w: World) -> None:
    led = _ledger_from(w)
    r2 = led.receipts[2]
    bad = dict(led.receipts) | {2: dataclasses.replace(r2, receipt_digest=d("forged"))}
    reasons = [
        f.reason
        for f in ra.ledger_binding(_chain(w), dataclasses.replace(led, receipts=bad))
    ]
    assert "anchor_receipt_unauthenticated" in reasons


def test_authorization_mismatch_is_unauthenticated(w: World) -> None:
    led = _ledger_from(w)
    bad = dict(led.receipts) | {
        1: dataclasses.replace(led.receipts[1], authorization_digest=d("other"))
    }
    reasons = [
        f.reason
        for f in ra.ledger_binding(_chain(w), dataclasses.replace(led, receipts=bad))
    ]
    assert "anchor_authorization_unauthenticated" in reasons
    assert "anchor_reservation_unauthenticated" in reasons


def test_unverified_security_document_is_unauthenticated(w: World) -> None:
    led = _ledger_from(w, security_documents=frozenset())
    f = ra.ledger_binding(_chain(w), led)
    assert [x.reason for x in f] == ["anchor_security_document_unauthenticated"]
    assert f[0].decision == ra.INCONSISTENT


def test_records_above_the_ledger_head_are_not_authenticated_here(w: World) -> None:
    led = _ledger_from(w)
    behind = dataclasses.replace(
        led,
        head=ChainHead(1, led.receipts[1].receipt_digest),
        receipts={1: led.receipts[1]},
    )
    assert ra.ledger_binding(_chain(w), behind) == []


def test_trailing_reservation_confers_nothing_and_is_not_required(
    tmp_path: Path,
) -> None:
    world = World(tmp_path)
    world.bootstrap()
    world.release()
    world.release(stop_after="reserve_anchor")
    assert ra.ledger_binding(_chain(world), _ledger_from(world)) == []


def test_mark_failed_recovery_must_be_a_verified_approval(tmp_path: Path) -> None:
    world = World(tmp_path)
    world.bootstrap()
    rid, adig = world.release(stop_after="reserve_anchor")
    # the canonical migrator writes a recovery receipt; model it in the register
    prev = world.ident()
    receipt = d("recovery-receipt")
    world.reg.recover(
        database_id=DB_ID,
        release_id=rid,
        action="mark_failed",
        sequence=1,
        receipt_digest=receipt,
    )
    world.db_head = ChainHead(1, receipt)
    world.executing = None
    world.anchor_step(
        prev,
        ra.Transition(
            ra.RECOVER_MARK_FAILED,
            release_id=rid,
            authorization_digest=adig,
            receipt_digest=receipt,
            recovery_authorization_digest=d("rec"),
        ),
    )
    ok_receipt = ra.LedgerReceipt(
        1, receipt, "rec-id", d("rec"), "recovery", "succeeded"
    )
    good = _ledger_from(
        world,
        receipts={1: ok_receipt},
        recoveries={d("rec"): ra.LedgerRecovery("mark_failed", rid, adig)},
    )
    assert ra.ledger_binding(_chain(world), good) == []
    for recoveries in (
        {},
        {d("rec"): ra.LedgerRecovery("accept_restored_state", rid, adig)},
        {d("rec"): ra.LedgerRecovery("mark_failed", "other", adig)},
    ):
        bad = dataclasses.replace(good, recoveries=recoveries)
        reasons = {f.reason for f in ra.ledger_binding(_chain(world), bad)}
        assert "anchor_recovery_unauthenticated" in reasons, recoveries


def test_binding_is_deterministic_and_deduplicated(w: World) -> None:
    led = _ledger_from(w, security_documents=frozenset(), receipts={})
    a = ra.ledger_binding(_chain(w), led)
    b = ra.ledger_binding(_chain(w), led)
    assert a == b and len({x.reason for x in a}) == len(a)


# -- additive assess input ----------------------------------------------------


def test_production_without_ledger_evidence_is_never_authenticated(w: World) -> None:
    base = w.assess()
    assert base.decision == ra.CONSISTENT  # C2.2 behaviour unchanged
    inputs = ra.ReconciliationInputs(
        scope=w.scope,
        production=True,
        expected_retention_policy_id="synthetic-no-retention",
        anchor_provider=w.anchor.provider_identity(),
        anchor=ra.read_records(w.anchor, w.scope, 1000),
        database=w.database_evidence(),
        register=w.register_evidence(),
    )
    assert "anchor_authenticity_unverified" in ra.assess(inputs).reasons


@pytest.mark.parametrize(
    "ledger,decision,reason",
    [
        (
            ra.LedgerEvidenceInvalid("signer_untrusted"),
            ra.EVIDENCE_INVALID,
            "ledger_evidence_invalid",
        ),
        (
            ra.AuthorityUnavailable("x"),
            ra.AUTHORITY_UNAVAILABLE,
            "ledger_evidence_unavailable",
        ),
    ],
)
def test_ledger_failure_fails_closed(
    w: World, ledger: Any, decision: str, reason: str
) -> None:
    inputs = ra.ReconciliationInputs(
        scope=w.scope,
        production=False,
        expected_retention_policy_id="synthetic-no-retention",
        anchor_provider=w.anchor.provider_identity(),
        anchor=ra.read_records(w.anchor, w.scope, 1000),
        database=w.database_evidence(),
        register=w.register_evidence(),
        ledger=ledger,
    )
    a = ra.assess(inputs)
    assert a.decision == decision and reason in a.reasons


def test_verified_ledger_is_reported_in_limitations(w: World) -> None:
    inputs = ra.ReconciliationInputs(
        scope=w.scope,
        production=False,
        expected_retention_policy_id="synthetic-no-retention",
        anchor_provider=w.anchor.provider_identity(),
        anchor=ra.read_records(w.anchor, w.scope, 1000),
        database=w.database_evidence(),
        register=w.register_evidence(),
        ledger=_ledger_from(w),
    )
    a = ra.assess(inputs)
    assert a.decision == ra.CONSISTENT
    assert "anchor_records_bound_to_verified_ledger_evidence" in a.limitations
    assert "execution_attestations_not_retained_in_ledger" in a.limitations


# -- catch-up derivation --------------------------------------------------------


def _mk(p: Path) -> Path:
    p.mkdir(parents=True, exist_ok=True)
    return p


def _catch(w: World) -> ra.Transition | None:
    c = _chain(w)
    assert c.latest is not None
    sec = w.reg.security_state(DB_ID)
    return ra.catch_up_transition(
        c.latest.head,
        w.ident(),
        anchored_security_documents=frozenset(
            r.transition.security_document_digest or ""
            for r in c.records
            if r.transition.kind == ra.ADVANCE_SECURITY
        ),
        register_security_documents=frozenset(sec.policy_digests)
        | frozenset(sec.revocation_digests),
        ledger=_ledger_from(w),
    )


def test_catch_up_derives_reserve_finalize_and_security(tmp_path: Path) -> None:
    world = World(tmp_path)
    world.bootstrap()
    rid, adig = world.release(stop_after="reserve")
    t = _catch(world)
    assert t == ra.Transition(ra.RESERVE, release_id=rid, authorization_digest=adig)
    world2 = World(_mk(tmp_path / "b"))
    world2.bootstrap()
    rid2, adig2 = world2.release(stop_after="finalize")
    assert _catch(world2) is None  # the ledger receipt is required: no guessing
    db = world2.db_head
    led = _ledger_from(
        world2,
        receipts={
            1: ra.LedgerReceipt(
                1, db.receipt_digest or "", rid2, adig2, "release", "succeeded"
            )
        },
    )
    c = _chain(world2)
    assert c.latest is not None
    t2 = ra.catch_up_transition(
        c.latest.head,
        world2.ident(),
        anchored_security_documents=frozenset(),
        register_security_documents=frozenset(),
        ledger=led,
    )
    assert t2 == ra.Transition(
        ra.FINALIZE,
        release_id=rid2,
        authorization_digest=adig2,
        receipt_digest=db.receipt_digest,
    )
    world3 = World(_mk(tmp_path / "c"))
    world3.bootstrap()
    dg = world3.advance_security("revocation", anchor=False)
    assert _catch(world3) == ra.Transition(
        ra.ADVANCE_SECURITY, security_document_digest=dg
    )


def test_catch_up_refuses_more_than_one_step(tmp_path: Path) -> None:
    world = World(tmp_path)
    world.bootstrap()
    world.advance_security("revocation", anchor=False)
    world.advance_security("revocation", anchor=False)
    assert _catch(world) is None


# -- provider construction ------------------------------------------------------


@pytest.fixture
def no_network(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    for name in ("AWS_PROFILE", "AWS_DEFAULT_PROFILE", "AWS_SESSION_TOKEN"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("AWS_CONFIG_FILE", str(tmp_path / "absent"))
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(tmp_path / "absent2"))
    monkeypatch.setenv("AWS_EC2_METADATA_DISABLED", "true")
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "SYNTHETIC-NOT-AN-ACCESS-KEY")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "synthetic-not-a-secret")

    def refuse(*_a: Any, **_k: Any) -> Any:
        raise AssertionError("network access attempted")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)


AWS_ENV = {
    "FG_RELEASE_PROVIDERS": "aws",
    "FG_DB_EXECUTION_MODE": "migrator",
    "FG_RELEASE_REGISTER_ID": "fg-release-register/test",
    "FG_RELEASE_REGISTER_DYNAMODB_TABLE": "fg-release-register",
    "FG_RELEASE_REGISTER_DYNAMODB_REGION": "us-east-1",
    "FG_RELEASE_REGISTER_DYNAMODB_ENDPOINT": "http://127.0.0.1:8000",
    "FG_RELEASE_ANCHOR_S3_BUCKET": "fg-synthetic-release-anchor",
    "FG_RELEASE_ANCHOR_S3_REGION": "us-east-1",
    "FG_RELEASE_ANCHOR_S3_EXPECTED_BUCKET_OWNER": "000000000000",
    "FG_RELEASE_ANCHOR_S3_RETENTION_POLICY_ID": "anchor-governance-test",
    "FG_RELEASE_ANCHOR_S3_RETENTION_MODE": "GOVERNANCE",
    "FG_RELEASE_ANCHOR_S3_RETENTION_DAYS": "1",
    "FG_RELEASE_ANCHOR_S3_ENDPOINT": "http://127.0.0.1:4566",
    "FG_ENV": "test",
}


def test_unset_configuration_is_unavailable_never_synthetic() -> None:
    from api.release_state import UnavailableReplayRegister

    p = rc.construct_providers({"FG_ENV": "test"})
    assert isinstance(p.register, UnavailableReplayRegister) and p.anchor is None
    p = rc.construct_providers({})  # unset FG_ENV is production-capable
    assert isinstance(p.anchor, ra.UnavailableRecoveryAnchor)
    assert p.status["status"] == "unavailable"


@pytest.mark.parametrize(
    "over,code",
    [
        ({"FG_RELEASE_PROVIDERS": "synthetic"}, "providers_misconfigured"),
        ({"FG_DB_EXECUTION_MODE": "restricted"}, "providers_require_migrator_mode"),
        ({"FG_DB_EXECUTION_MODE": ""}, "providers_require_migrator_mode"),
        ({"FG_RELEASE_REGISTER_ID": ""}, "register_id_misconfigured"),
        ({"FG_RELEASE_ANCHOR_S3_RETENTION_DAYS": ""}, "anchor_misconfigured"),
        ({"FG_RELEASE_REGISTER_DYNAMODB_TABLE": ""}, "replay_authority_misconfigured"),
        ({"FG_ENV": "prod"}, "provider_endpoint_override_prohibited"),
    ],
)
def test_invalid_or_misplaced_configuration_is_unavailable(
    no_network: None, over: dict[str, str], code: str
) -> None:
    env = {k: v for k, v in (AWS_ENV | over).items() if v != ""}
    p = rc.construct_providers(env)
    assert p.status["status"] == "unavailable" and p.status.get("code") == code, (
        p.status
    )
    assert p.register_id is None


def test_integration_mode_builds_synthetic_emulator_providers_without_network(
    no_network: None,
) -> None:
    p = rc.construct_providers(AWS_ENV)
    assert p.status["status"] == "constructed"
    assert (
        p.status["anchor_synthetic"] is True
        and p.status["anchor_retention_verified"] is False
    )
    assert p.register_id == "fg-release-register/test"
    assert (
        ra.anchor_permission_refusal(
            p.anchor.provider_identity(),
            production=True,
            expected_retention_policy_id="anchor-governance-test",
        )
        == "anchor_synthetic_prohibited"
    )


def test_api_runtime_never_imports_the_continuity_providers() -> None:
    import json
    import subprocess
    import sys

    code = (
        "import json, sys\nimport api.main\n"
        "print(json.dumps(sorted(m for m in sys.modules if m in ("
        "'api.release_continuity', 'api.release_anchor_s3', 'api.release_register_dynamodb')"
        " or m.split('.')[0] in ('boto3', 'botocore'))))"
    )
    out = subprocess.run(
        [sys.executable, "-c", code],
        cwd=Path(__file__).resolve().parents[1],
        capture_output=True,
        text=True,
        timeout=180,
        env={"FG_ENV": "test", "PATH": "/usr/bin:/bin"},
    )
    assert out.returncode == 0, out.stderr[-2000:]
    assert json.loads(out.stdout.strip().splitlines()[-1]) == []
