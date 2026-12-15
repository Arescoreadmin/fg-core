"""Stage C2.3B: pure decision logic of the recovery-continuity integration
(FG-PRODUCTION-RELEASE-AUTHORITY-001C2.3): the accept-restored shape
correction, ledger binding (historical authenticity), the additive ledger
input of ``assess``, anchor catch-up derivation and provider construction.
Synthetic; the PostgreSQL integration lives in
tests/test_release_continuity_postgres.py.
"""

from __future__ import annotations

import argparse
import dataclasses
import socket
from pathlib import Path
from typing import Any, cast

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


def _assess_with(w: World, ledger: ra.VerifiedLedger) -> ra.RecoveryAssessment:
    return ra.assess(
        ra.ReconciliationInputs(
            scope=w.scope,
            production=False,
            expected_retention_policy_id="synthetic-no-retention",
            anchor_provider=w.anchor.provider_identity(),
            anchor=ra.read_records(w.anchor, w.scope, 1000),
            database=w.database_evidence(),
            register=w.register_evidence(),
            ledger=ledger,
        )
    )


@pytest.mark.parametrize(
    "evidence,expected,absent",
    [
        (
            "attested",
            {"execution_attestations_verified_historical_only"},
            {
                "unattested_ledger_receipts_present",
                "execution_attestations_not_retained_in_ledger",
            },
        ),
        (
            "unattested",
            {
                "execution_attestations_verified_historical_only",
                "unattested_ledger_receipts_present",
            },
            {"execution_attestations_not_retained_in_ledger"},
        ),
    ],
)
def test_retained_attestations_are_classified_not_authorizing(
    w: World, evidence: str, expected: set[str], absent: set[str]
) -> None:
    """D8: a present attestation store reports per-receipt classification as
    a limitation only; the decision is the same with or without it."""
    base = _ledger_from(w)
    ledger = dataclasses.replace(
        base,
        attestation_store="present",
        receipts={
            k: dataclasses.replace(r, execution_evidence=evidence)
            for k, r in base.receipts.items()
        },
    )
    a = _assess_with(w, ledger)
    assert a.decision == _assess_with(w, base).decision == ra.CONSISTENT
    assert expected <= set(a.limitations)
    assert not absent & set(a.limitations)


class _FakeEngine:
    def __init__(self) -> None:
        self.entered = 0

    def begin(self) -> Any:
        import contextlib

        @contextlib.contextmanager
        def cm() -> Any:
            self.entered += 1
            yield object()

        return cm()


@pytest.mark.parametrize(
    "outcome,code,detail,retention",
    [
        (
            "store_absent",
            "execution_attestation_not_retained",
            "store_absent",
            "store_absent",
        ),
        (
            RuntimeError("lost"),
            "execution_attestation_not_retained",
            "persistence_failed",
            "failed",
        ),
        ("retained", None, None, "retained"),
        ("already_retained", None, None, "already_retained"),
    ],
)
def test_attestation_retention_outcomes_are_explicit(
    monkeypatch: pytest.MonkeyPatch,
    outcome: Any,
    code: Any,
    detail: Any,
    retention: str,
) -> None:
    import api.schema_migrator as sm

    def insert(*_a: Any) -> str:
        if isinstance(outcome, Exception):
            raise outcome
        return outcome

    monkeypatch.setattr(sm, "_insert_attestation", insert)
    ctx = sm.Ctx({}, None, sm.Authorities(), {"result": "ok"}, engine=_FakeEngine())  # type: ignore[arg-type]
    if code is None:
        sm._retain_after_commit(ctx, None, {}, "sha256:" + "0" * 64)
        assert ctx.evidence["result"] == "ok"
    else:
        with pytest.raises(sm.MigratorRefusal) as exc:
            sm._retain_after_commit(ctx, None, {}, "sha256:" + "0" * 64)
        assert (exc.value.exit_code, exc.value.code, exc.value.detail) == (
            sm.EXIT_RECOVERY,
            code,
            detail,
        )
        assert ctx.evidence["result"] == "committed"
    assert ctx.evidence["execution_evidence_retention"] == retention


def test_unreadable_attestation_store_is_never_treated_as_empty(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import api.schema_migrator as sm

    monkeypatch.setattr(rc, "attestation_store", lambda _c: rc.STORE_UNREADABLE)
    with pytest.raises(sm.MigratorRefusal) as exc:
        sm._insert_attestation(object(), None, {}, "sha256:" + "0" * 64)
    assert (exc.value.code, exc.value.detail) == (
        "execution_attestation_not_retained",
        "store_unreadable",
    )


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


# -- writer authority separation (C2.3B remediation) ----------------------------

PROD_AWS = {
    k: v
    for k, v in (
        AWS_ENV
        | {
            "FG_ENV": "prod",
            "FG_RELEASE_REGISTER_DYNAMODB_ENDPOINT": "",
            "FG_RELEASE_ANCHOR_S3_ENDPOINT": "",
            "FG_RELEASE_ANCHOR_S3_EXPECTED_BUCKET_OWNER": "222222222222",
            "FG_RELEASE_REGISTER_ROLE_ARN": "arn:aws:iam::111111111111:role/fg-register-writer",
            "FG_RELEASE_ANCHOR_ROLE_ARN": "arn:aws:iam::222222222222:role/fg-anchor-writer",
        }
    ).items()
    if v != ""
}


class _Session:
    def __init__(self, arn: str, name: str) -> None:
        self.arn, self.name = arn, name


@pytest.fixture
def separated(monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    """Records which session each provider was built with (no SDK, no STS)."""
    from api import release_anchor_s3 as s3a
    from api import release_register_dynamodb as ddb

    seen: dict[str, Any] = {"assumed": []}

    def assume(arn: str, name: str, region: str) -> _Session:
        seen["assumed"].append((arn, name))
        return _Session(arn, name)

    class _Anchor:
        def provider_identity(self) -> ra.AnchorProviderIdentity:
            return ra.AnchorProviderIdentity(
                "aws-s3-object-lock", False, "anchor-governance-test", True
            )

    def reg_connect(cfg: Any, *, session: Any = None) -> object:
        seen["register_session"] = session
        return object()

    def anc_connect(cfg: Any, *, session: Any = None) -> _Anchor:
        seen["anchor_session"] = session
        return _Anchor()

    monkeypatch.setattr(rc, "_assume_role_session", assume)
    monkeypatch.setattr(ddb, "connect", reg_connect)
    monkeypatch.setattr(s3a, "connect", anc_connect)
    return seen


def test_production_providers_use_distinct_separately_assumed_writer_roles(
    separated: dict[str, Any],
) -> None:
    p = rc.construct_providers(PROD_AWS)
    assert p.status["status"] == "constructed" and p.status["writer_roles_separated"]
    assert separated["assumed"] == [
        ("arn:aws:iam::111111111111:role/fg-register-writer", rc.REGISTER_SESSION),
        ("arn:aws:iam::222222222222:role/fg-anchor-writer", rc.ANCHOR_SESSION),
    ]
    rs, as_ = separated["register_session"], separated["anchor_session"]
    assert (
        rs is not as_
        and rs.name == rc.REGISTER_SESSION
        and as_.name == rc.ANCHOR_SESSION
    )
    # the evidence never carries role ARNs or account ids
    assert "111111111111" not in str(p.status) and "222222222222" not in str(p.status)


@pytest.mark.parametrize(
    "over,code",
    [
        (
            {"FG_RELEASE_REGISTER_ROLE_ARN": "", "FG_RELEASE_ANCHOR_ROLE_ARN": ""},
            "writer_roles_required",
        ),
        ({"FG_RELEASE_ANCHOR_ROLE_ARN": ""}, "writer_roles_incomplete"),
        (
            {"FG_RELEASE_REGISTER_ROLE_ARN": "fg-register-writer"},
            "writer_role_misconfigured",
        ),
        (
            {
                "FG_RELEASE_REGISTER_ROLE_ARN": "arn:aws:iam::222222222222:role/fg-anchor-writer"
            },
            "writer_roles_not_distinct",
        ),
        (
            {
                "FG_RELEASE_REGISTER_ROLE_ARN": "arn:aws:iam::222222222222:role/fg-register-writer"
            },
            "writer_accounts_not_distinct",
        ),
        (
            {"FG_RELEASE_ANCHOR_S3_EXPECTED_BUCKET_OWNER": "333333333333"},
            "anchor_writer_account_mismatch",
        ),
    ],
)
def test_production_refuses_shared_or_misplaced_writer_authority(
    separated: dict[str, Any], over: dict[str, str], code: str
) -> None:
    env = {k: v for k, v in (PROD_AWS | over).items() if v != ""}
    p = rc.construct_providers(env)
    assert (p.status["status"], p.status.get("code")) == ("unavailable", code)
    assert separated["assumed"] == []  # nothing assumed, nothing built
    assert isinstance(p.anchor, ra.UnavailableRecoveryAnchor)


def test_failed_role_assumption_is_unavailable(
    separated: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    def fail(*_a: Any) -> Any:
        raise RuntimeError("sts unavailable")

    monkeypatch.setattr(rc, "_assume_role_session", fail)
    p = rc.construct_providers(PROD_AWS)
    assert p.status.get("code") == "writer_role_assumption_failed"
    assert "register_session" not in separated


def test_non_production_writer_roles_are_all_or_nothing(no_network: None) -> None:
    env = AWS_ENV | {"FG_RELEASE_REGISTER_ROLE_ARN": "arn:aws:iam::111111111111:role/r"}
    assert rc.construct_providers(env).status.get("code") == "writer_roles_incomplete"


def test_assume_role_session_uses_only_the_assumed_credentials(
    no_network: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    import datetime as _dt

    import boto3
    from botocore.stub import Stubber

    sts = boto3.session.Session(region_name="us-east-1").client("sts")
    stub = Stubber(sts)
    stub.add_response(
        "assume_role",
        {
            "Credentials": {
                "AccessKeyId": "ASSUMED-SYNTHETIC-KEY",
                "SecretAccessKey": "assumed-synthetic-secret",
                "SessionToken": "assumed-synthetic-token",
                "Expiration": _dt.datetime(2030, 1, 1, tzinfo=_dt.UTC),
            }
        },
        {
            "RoleArn": "arn:aws:iam::111111111111:role/fg-register-writer",
            "RoleSessionName": rc.REGISTER_SESSION,
            "DurationSeconds": rc.WRITER_SESSION_SECONDS,
        },
    )
    monkeypatch.setattr(boto3, "client", lambda *_a, **_k: sts)
    with stub:
        s = rc._assume_role_session(
            "arn:aws:iam::111111111111:role/fg-register-writer",
            rc.REGISTER_SESSION,
            "us-east-1",
        )
    stub.assert_no_pending_responses()
    creds = s.get_credentials().get_frozen_credentials()
    assert (creds.access_key, creds.token) == (
        "ASSUMED-SYNTHETIC-KEY",
        "assumed-synthetic-token",
    )


def test_identity_worker_never_imports_the_sdk_or_release_providers() -> None:
    import json
    import subprocess
    import sys

    code = (
        "import json, sys\nimport admin_gateway.identity.worker_main\n"
        "print(json.dumps(sorted(m for m in sys.modules if m.startswith('api.release_')"
        " or m.split('.')[0] in ('boto3', 'botocore', 's3transfer'))))"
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


_SDK = ("boto3", "botocore", "s3transfer", "jmespath", "python-dateutil", "six")


def _pins(path: str) -> dict[str, str]:
    import re

    out: dict[str, str] = {}
    root = Path(__file__).resolve().parents[1]
    for line in (root / path).read_text().splitlines():
        line = line.split("#", 1)[0].strip()
        m = re.match(r"^([A-Za-z0-9_.-]+)(\[[^\]]*\])?\s*([=<>!~].*)?$", line)
        if line and not line.startswith("-") and m:
            out[re.sub(r"[-_.]+", "-", m.group(1)).lower()] = (m.group(3) or "").strip()
    return out


def test_sdk_closure_is_pinned_exactly_in_the_migrator_profile_only() -> None:
    """D9: the AWS SDK closure is pinned exactly in requirements-migrator.txt
    and appears in no API or identity-worker runtime profile."""
    mig = _pins("requirements-migrator.txt")
    for pin in (
        "boto3==1.44.22",
        "botocore==1.44.22",
        "s3transfer==0.19.3",
        "jmespath==1.1.0",
        "python-dateutil==2.9.0.post0",
        "six==1.17.0",
    ):
        name, version = pin.split("==")
        assert mig[name] == f"=={version}", pin
    for runtime in (
        "requirements.txt",
        "requirements-shared.txt",
        "admin_gateway/requirements.txt",
    ):
        assert not set(_SDK) & set(_pins(runtime)), runtime


def test_migrator_profile_is_a_complete_exactly_pinned_closure() -> None:
    """Every entry is an exact pin (the image installs with --no-deps and
    runs pip check), and no application-server package is present."""
    mig = _pins("requirements-migrator.txt")
    assert mig and all(v.startswith("==") and "," not in v for v in mig.values()), mig
    assert not {"fastapi", "starlette", "uvicorn", "gunicorn", "httpx"} & set(mig)


def test_migrator_profile_matches_shared_pins() -> None:
    """No drift between the migrator image and the platform pins it shares."""
    mig, shared = _pins("requirements-migrator.txt"), _pins("requirements-shared.txt")
    for name in set(mig) & set(shared):
        assert mig[name] == shared[name], name


# -- equivalent-mutant evidence (C2.3B mutation B22, B15) -------------------------


def test_b22_no_two_contract_kinds_share_a_head_shape_except_finalize_mark_failed() -> (
    None
):
    """Exhaustive over the head-shape space that ``_shape_ok`` reads: apart
    from the finalize / mark_failed pair (disambiguated by the verified
    ledger before the guard), ``one_step_kinds`` never yields more than one
    kind, so ``len(kinds) != 1`` and ``not kinds`` cannot differ (B22)."""
    import itertools

    scope = ra.AnchorScope("e", "s", DB_ID, "r")
    rid, adig = "00000000-0000-4000-8000-000000000001", d("a")
    seqs, receipts = (2, 3, 4), (d("r2"), d("r3"), d("x"))
    epochs, sec_epochs = (0, 1, 2), (1, 2)
    sec_digests, pendings = (d("s1"), d("s2")), ((None, None), (rid, adig))
    heads = [
        ra.RegisterHeadIdentity(scope, s, r, e, se, sd, p[0], p[1])
        for s, r, e, se, sd, p in itertools.product(
            seqs, receipts, epochs, sec_epochs, sec_digests, pendings
        )
    ]
    multi = set()
    checked = 0
    for prev, cur in itertools.product(heads, heads):
        kinds = ra.one_step_kinds(prev, cur)
        checked += 1
        if len(kinds) > 1:
            multi.add(frozenset(kinds))
    assert checked == len(heads) ** 2 > 40_000
    assert multi <= {frozenset({ra.FINALIZE, ra.RECOVER_MARK_FAILED})}, multi


def _recovery_states(tmp_path: Path) -> list[tuple[str, World]]:
    out = []
    a = World(_mk(tmp_path / "restore"))
    a.bootstrap()
    snap = a.db_snapshot()
    a.release()
    a.db_restore(snap)  # register ahead of the database: accept_restored
    out.append(("accept_restored_state", a))
    b = World(_mk(tmp_path / "pending"))
    b.bootstrap()
    b.release(stop_after="reserve_anchor")
    b.executing = None  # reservation without database fence: mark_failed
    out.append(("mark_failed", b))
    return out


def test_b15_recovery_required_with_a_supplied_document_implies_bound(
    tmp_path: Path,
) -> None:
    """For every recovery-approval state and every supplied document (bound
    or mismatched), RECOVERY_REQUIRED implies authorization_status == bound:
    any mismatch adds RECOVERY_DENIED, which outranks it. The gate's
    ``bound`` conjunct is therefore implied (B15 equivalent); it is kept as
    explicit defence in depth."""
    seen_bound = seen_denied = 0
    for required, w in _recovery_states(tmp_path):
        other = "mark_failed" if required != "mark_failed" else "accept_restored_state"
        docs = [
            (w.recovery_document(required), True),
            (w.recovery_document(other), True),
            (w.recovery_document(required, database_sequence=99), True),
            (w.recovery_document(required, register_sequence=99), True),
            (w.recovery_document(required), False),
        ]
        for doc, verified in docs:
            a = w.assess(recovery=ra.RecoveryAuthorizationEvidence(doc, verified))
            if a.decision == ra.RECOVERY_REQUIRED:
                assert a.authorization_status == "bound", (required, a.findings)
                seen_bound += 1
            else:
                assert a.decision == ra.RECOVERY_DENIED, (required, a.findings)
                seen_denied += 1
    assert seen_bound == 2 and seen_denied == 8


def test_receiptless_mark_failed_is_classified_only_before_any_ledger(
    tmp_path: Path,
) -> None:
    pre = World(_mk(tmp_path / "pre"))
    pre.bootstrap()
    pre.release(stop_after="reserve_anchor")
    pre.recover_mark_failed(d("rec"))  # interrupted bootstrap: no ledger yet
    pre.release()
    assert ra.ledger_binding(_chain(pre), _ledger_from(pre)) == []
    post = World(_mk(tmp_path / "post"))
    post.bootstrap()
    post.release()  # a ledger receipt exists
    post.release(stop_after="reserve_anchor")
    post.recover_mark_failed(d("rec"))  # receipt-less AFTER the ledger: unexplained
    reasons = {f.reason for f in ra.ledger_binding(_chain(post), _ledger_from(post))}
    assert "anchor_recovery_unauthenticated" in reasons


# -- C02 equivalence evidence: revoked key id implies revoked key material --------


def test_revoked_id_implies_revoked_material_over_every_chain_shape() -> None:
    """Exhaustive over chains of 1-3 policies in which two key ids each hold
    nothing, signer material K1 or K2, or root material K1 (aliasing,
    rotation, relabelling and root reuse across policy transitions), every
    revocation-time assignment and both insertion orders. For every policy of
    the chain (the receipt policy, the cited release policy and the recovery
    policy are all chain members) and every evaluation time t: a signer id
    revoked at or before t has its material revoked at or before t. That is
    the condition under which removing verify_signed's key-id check (mutation
    C02) cannot change any decision; the material time is exactly the
    earliest revocation of any id that listed it, independent of order."""
    import itertools
    from datetime import UTC, datetime, timedelta

    from api import release_protocol as rp

    t0 = datetime(2026, 1, 1, tzinfo=UTC)
    k1, k2 = b"\x01" * 32, b"\x02" * 32
    ids = ("a", "b")
    options = (None, ("signer", k1), ("signer", k2), ("root", k1))

    def policy(assign: tuple[Any, ...]) -> rp.TrustPolicy:
        signers, roots = {}, {}
        for kid, opt in zip(ids, assign):
            if opt is None:
                continue
            if opt[0] == "signer":
                signers[kid] = rp.Signer(
                    kid,
                    opt[1],
                    frozenset({"execution_attest"}),
                    frozenset({"e"}),
                    frozenset({"s"}),
                    t0,
                    None,
                )
            else:
                roots[kid] = opt[1]
        return rp.TrustPolicy(
            1, "sha256:" + "0" * 64, roots, 1, signers, {}, 86400, 120, None, {}
        )

    shapes = [policy(a) for a in itertools.product(options, repeat=len(ids))]
    times = (None, 1, 2, 3)
    checked = 0
    for n in (1, 2, 3):
        for chain in itertools.product(shapes, repeat=n):
            for revs in itertools.product(times, repeat=len(ids)):
                revoked = {
                    kid: t0 + timedelta(hours=t)
                    for kid, t in zip(ids, revs)
                    if t is not None
                }
                out = rp.revoked_material_times(chain, revoked)
                assert out == rp.revoked_material_times(
                    chain, dict(reversed(list(revoked.items())))
                )
                for fp, when in out.items():
                    holders = {
                        kid
                        for p in chain
                        for kid, s in p.signers.items()
                        if rp.key_fingerprint(s.public_key) == fp
                    } | {
                        kid
                        for p in chain
                        for kid, pub in p.roots.items()
                        if rp.key_fingerprint(pub) == fp
                    }
                    assert when == min(revoked[k] for k in holders if k in revoked)
                for p in chain:
                    for kid, s in p.signers.items():
                        fp = rp.key_fingerprint(s.public_key)
                        for t in range(0, 5):
                            at = t0 + timedelta(hours=t)
                            if kid in revoked and revoked[kid] <= at:
                                assert fp in out and out[fp] <= at
                                checked += 1
    assert checked > 10_000


@pytest.mark.parametrize(
    "mode,expected_code,expected_authentication",
    [
        ("valid", None, "attested"),
        ("unsigned", None, "unsigned"),
        ("signer_unavailable", "execution_attestation_failed", "failed"),
        ("payload_changed", "execution_attestation_mismatch", "failed"),
        ("wrong_key", "execution_attestation_failed", "failed"),
        ("retention_failed", "execution_attestation_not_retained", "attested"),
    ],
)
def test_attestation_command_preserves_signature_and_transaction_boundary(
    monkeypatch: pytest.MonkeyPatch,
    mode: str,
    expected_code: str | None,
    expected_authentication: str,
) -> None:
    """Real synthetic signatures; signing outside the separate retention txn."""
    import contextlib
    import uuid
    from types import SimpleNamespace

    from api import release_protocol as rp
    from api import schema_migrator as sm
    from tests.release_authority_support import (
        Key,
        SyntheticExecutionAttestor,
        Trust,
        now,
    )

    trust = Trust()
    clock = now()
    policy = rp.verify_policy_chain(
        [trust.policy()], pinned_root_fingerprints=frozenset({trust.root.fingerprint})
    )
    receipt = {
        "sequence": 1,
        "target": {"database_id": d("database")},
        "release_id": str(uuid.uuid4()),
        "attempt_id": str(uuid.uuid4()),
        "artifact_digest": d("artifact"),
        "security": {"epoch": 1, "trust_policy_digest": policy.digest},
        "result": {
            "ledger_fingerprint": d("ledger"),
            "schema_fingerprint": d("schema"),
            "ledger_head": "0219",
        },
        "outcome": "succeeded",
    }
    events: list[str] = []

    class Engine:
        active = False

        @contextlib.contextmanager
        def begin(self) -> Any:
            assert not self.active
            self.active = True
            events.append("begin_retention")
            try:
                yield self
            finally:
                self.active = False
                events.append("end_retention")

    engine = Engine()

    class Attestor(SyntheticExecutionAttestor):
        def attest(self, payload: dict[str, Any]) -> dict[str, Any]:
            assert not engine.active
            events.append("sign")
            return super().attest(payload)

    attestor = Attestor(
        Key(trust.executor.key_id) if mode == "wrong_key" else trust.executor,
        fail=mode == "signer_unavailable",
        tamper=mode == "payload_changed",
    )
    ctx = sm.Ctx(
        {},
        argparse.Namespace(),  # attest never reads ctx.args
        sm.Authorities(
            attestor=None if mode == "unsigned" else attestor, host_clock=lambda: clock
        ),
        {"result": "ok"},
        engine=engine,
    )

    def insert(conn: Any, env: Any, doc: Any, digest: str) -> str:
        assert conn is engine and engine.active
        assert digest == rp.receipt_digest(receipt)
        assert env.payload == rp.execution_attestation_payload(
            receipt, digest, executor=attestor.identity(), issued_at=clock
        )
        assert doc == ctx.evidence["execution_attestation"]
        events.append("insert")
        if mode == "retention_failed":
            raise RuntimeError("synthetic persistence failure")
        return "retained"

    monkeypatch.setattr(sm, "_insert_attestation", insert)
    # attest reads only plan.policy and plan.identity.{environment,service}; this
    # minimal stand-in is declared as the Plan it replaces for the type checker.
    plan = cast(
        "sm.Plan",
        SimpleNamespace(
            policy=policy,
            identity=SimpleNamespace(
                environment=trust.environment, service=trust.service
            ),
        ),
    )
    if expected_code:
        with pytest.raises(sm.MigratorRefusal) as exc:
            sm._attest(ctx, plan, receipt, rp.receipt_digest(receipt))
        assert (exc.value.exit_code, exc.value.code) == (
            sm.EXIT_RECOVERY,
            expected_code,
        )
        assert ctx.evidence["result"] == "committed"
    else:
        sm._attest(ctx, plan, receipt, rp.receipt_digest(receipt))
    assert ctx.evidence["execution_authentication"] == expected_authentication
    if mode in {"valid", "retention_failed"}:
        assert events == ["sign", "begin_retention", "insert", "end_retention"]
        assert ctx.evidence["execution_evidence_retention"] == (
            "failed" if mode == "retention_failed" else "retained"
        )
    elif mode == "unsigned":
        assert events == []
    else:
        assert events == ["sign"]  # never retain unverified or changed claims
        assert "execution_attestation" not in ctx.evidence


@pytest.mark.parametrize("state", ["inserted", "identical", "conflict", "absent"])
def test_attestation_insert_preserves_idempotency_and_conflict_refusal(
    monkeypatch: pytest.MonkeyPatch, state: str
) -> None:
    from types import SimpleNamespace

    from api import schema_migrator as sm

    monkeypatch.setattr(
        rc,
        "attestation_store",
        lambda _c: rc.STORE_ABSENT if state == "absent" else rc.STORE_PRESENT,
    )
    statements: list[tuple[str, dict[str, Any]]] = []
    digest = d("signed-document")
    env = SimpleNamespace(
        digest=digest,
        payload={
            "receipt_sequence": 1,
            "release_id": "release",
            "attempt_id": "attempt",
            "database_id": d("database"),
        },
    )

    class Connection:
        def execute(self, sql: Any, params: dict[str, Any]) -> Any:
            statements.append((str(sql), params))
            return SimpleNamespace(
                first=lambda: (digest,) if state == "inserted" else None,
                scalar=lambda: digest if state == "identical" else d("other"),
            )

    if state == "conflict":
        with pytest.raises(sm.MigratorRefusal) as exc:
            sm._insert_attestation(Connection(), env, {"signed": "doc"}, d("receipt"))
        assert (exc.value.exit_code, exc.value.code) == (
            7,
            "execution_attestation_conflict",
        )
    else:
        result = sm._insert_attestation(
            Connection(), env, {"signed": "doc"}, d("receipt")
        )
        assert (
            result
            == {
                "inserted": sm.RETAINED,
                "identical": sm.ALREADY_RETAINED,
                "absent": sm.STORE_ABSENT,
            }[state]
        )
    if state == "absent":
        assert statements == []
    else:
        assert statements[0][1]["d"] == d("receipt")
        assert statements[0][1]["ad"] == digest
        assert "ON CONFLICT (receipt_digest) DO NOTHING" in statements[0][0]
        assert all("UPDATE" not in sql and "DELETE" not in sql for sql, _ in statements)
        assert len(statements) == (1 if state == "inserted" else 2)


@pytest.mark.parametrize("path", [None, ""])
def test_retain_without_attestation_refuses_before_any_database_access(
    monkeypatch: pytest.MonkeyPatch, path: str | None
) -> None:
    """FG-C1-C23B-POSTMERGE-ASSURANCE-REPAIR-001 (independent finding F3): the
    recovery retain refuses a missing attestation path with
    execution_attestation_missing / EXIT_REFUSED through the canonical migrator
    wiring, before loading a document, resolving an identity or opening an
    engine, and without recording a result."""
    from api import schema_migrator as sm

    def unreachable(*_a: Any, **_k: Any) -> Any:
        raise AssertionError("retain must refuse before this step")

    monkeypatch.setattr(sm, "_load", unreachable)
    monkeypatch.setattr(sm, "_identity", unreachable)
    monkeypatch.setattr(sm, "_engine", unreachable)
    monkeypatch.setattr(sm, "_insert_attestation", unreachable)
    ctx = sm.Ctx(
        {},
        argparse.Namespace(execution_attestation=path),
        sm.Authorities(),
        {},
    )
    with pytest.raises(sm.MigratorRefusal) as exc:
        sm._cmd_retain(ctx, None)
    assert (exc.value.exit_code, exc.value.code) == (
        sm.EXIT_REFUSED,
        "execution_attestation_missing",
    )
    assert exc.value.detail == ""
    assert ctx.engine is None
    assert "result" not in ctx.evidence
    assert "execution_evidence_retention" not in ctx.evidence
