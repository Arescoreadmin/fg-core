"""Stage C2.2: recovery reconciliation scenarios and state-machine tests
(FG-PRODUCTION-RELEASE-AUTHORITY-001C2.2).

Every scenario drives the real ``FileReplayRegister`` contract
implementation, a synthetic database ledger and the synthetic anchor through
protocol-ordered operations, then asserts the exact decision, reasons,
required action and authorization class. All data is synthetic; no
production restore or provider is involved.
"""

from __future__ import annotations

import random
from pathlib import Path
from collections.abc import Mapping
from typing import Any

import pytest

from api import release_anchor as ra
from api import release_protocol as rp
from tests.release_anchor_support import (
    UNAVAILABLE_AUTHORITY,
    SyntheticRecoveryAnchor,
    World,
)

pytestmark = pytest.mark.security


@pytest.fixture
def w(tmp_path: Path) -> World:
    world = World(tmp_path)
    world.bootstrap()
    return world


def recovery(
    w: World, action: str, *, verified: bool = True, **over: Any
) -> ra.RecoveryAuthorizationEvidence:
    return ra.RecoveryAuthorizationEvidence(
        w.recovery_document(action, **over), verified
    )


def doc_digest(doc: Mapping[str, Any]) -> str:
    return rp.parse_envelope(doc, rp.RECOVERY_APPROVAL).digest


# -- 1. normal operation -----------------------------------------------------


def test_consistent_state_is_only_admission_eligible(w: World) -> None:
    w.release()
    w.release()
    a = w.assess()
    assert a.decision == ra.CONSISTENT and a.reasons == ()
    assert a.admission_eligible is True
    assert a.required_authorization is None and a.authorization_status == "not_required"
    assert "consistency_is_not_release_authorization" in a.limitations
    assert a.verification_class == "synthetic"


def test_fresh_database_requires_genesis_anchoring(tmp_path: Path) -> None:
    w = World(tmp_path)
    a = w.assess()
    assert (a.decision, a.reasons) == (
        ra.PENDING_TRANSITION,
        ("anchor_genesis_pending", "bootstrap_required"),
    )
    assert a.admission_eligible is False


# -- 2-4. restores -------------------------------------------------------------


def test_database_restore_requires_signed_accept_restored(w: World) -> None:
    w.release()
    snap = w.db_snapshot()
    w.release()
    w.db_restore(snap)
    a = w.assess()
    assert a.decision == ra.RECOVERY_AUTHORIZATION_MISSING
    assert "restore_detected" in a.reasons
    assert a.required_action == "recover_accept_restored_state"
    assert a.required_authorization == ra.AUTH_ACCEPT_RESTORED
    assert a.admission_eligible is False


def test_register_restore_is_detected_by_the_anchor(w: World) -> None:
    w.release()
    snap = w.reg.snapshot()
    w.release()
    w.reg.overwrite(snap)
    a = w.assess()
    assert a.decision == ra.INCONSISTENT
    assert "register_rollback_detected" in a.reasons
    assert a.required_authorization == ra.AUTH_UNDEFINED


def test_database_and_register_restored_together_are_not_accepted(w: World) -> None:
    """Internally consistent older state: without the anchor this would look
    healthy. The anchor's later head denies it."""
    w.release()
    db_snap, reg_snap = w.db_snapshot(), w.reg.snapshot()
    w.release()
    w.release()
    w.db_restore(db_snap)
    w.reg.overwrite(reg_snap)
    a = w.assess()
    assert a.decision == ra.INCONSISTENT
    assert a.reasons == ("register_rollback_detected",)
    assert a.admission_eligible is False


def test_security_rollback_in_register_is_detected(w: World) -> None:
    snap = w.reg.snapshot()
    w.advance_security("revocation")
    w.reg.overwrite(snap)
    w.db_revocations.clear()
    a = w.assess()
    assert a.decision == ra.INCONSISTENT and "register_rollback_detected" in a.reasons


def test_database_security_rollback_needs_reconcile_not_recovery(w: World) -> None:
    db = w.db_snapshot()
    w.advance_security("revocation")
    w.db_restore(db)
    a = w.assess()
    assert a.decision == ra.RECOVERY_REQUIRED
    assert a.reasons == ("revocation_rollback_detected",)
    assert (a.required_action, a.required_authorization) == (
        "reconcile",
        ra.AUTH_PROTOCOL,
    )


# -- 5-7, 12. unavailability --------------------------------------------------


@pytest.mark.parametrize(
    "which,reason",
    [
        ("anchor", "anchor_unavailable"),
        ("register", "register_unavailable"),
        ("database", "database_unavailable"),
    ],
)
def test_unavailable_authority_blocks(w: World, which: str, reason: str) -> None:
    w.release()
    if which == "anchor":
        w.anchor.fail = {"read"}
        a = w.assess()
    else:
        kw: dict[str, Any] = {which: UNAVAILABLE_AUTHORITY}
        a = w.assess(**kw)
    assert a.decision == ra.AUTHORITY_UNAVAILABLE and reason in a.reasons
    assert a.required_action == "restore_authority_availability"
    assert a.admission_eligible is False


def test_loss_of_anchor_access_blocks_writes_and_admission(w: World) -> None:
    w.anchor.fail = {"read", "append"}
    prev = w.ident()
    w.reg.advance_security(
        database_id=w.scope.database_id,
        expected_epoch=prev.security_epoch,
        kind="trust_policy",
        document={"payload": {"x": 1}},
    )
    out = ra.record_transition(
        w.anchor,
        w.scope,
        previous=prev,
        current=w.ident(),
        transition=ra.Transition(
            ra.ADVANCE_SECURITY,
            security_document_digest=rp.digest(rp.TRUST_POLICY, {"x": 1}),
        ),
        retention_policy_id="synthetic-no-retention",
        sleep=lambda _s: None,
    )
    assert out.status == ra.UNAVAILABLE
    assert w.assess().decision == ra.AUTHORITY_UNAVAILABLE


def test_unconfigured_production_anchor_is_unavailable(w: World) -> None:
    u = ra.UnavailableRecoveryAnchor()
    a = w.assess(
        production=True,
        provider=u.provider_identity(),
        anchor_read=ra.read_records(u, w.scope, 10),
        expected_retention="none",
    )
    assert a.decision == ra.AUTHORITY_UNAVAILABLE
    assert a.reasons[0] == "anchor_not_configured"


def test_outage_never_masks_known_inconsistency(w: World) -> None:
    w.release()
    snap = w.reg.snapshot()
    w.release()
    w.reg.overwrite(snap)
    a = w.assess(database=UNAVAILABLE_AUTHORITY)
    assert a.decision == ra.INCONSISTENT
    assert {"database_unavailable", "register_rollback_detected"} <= set(a.reasons)


# -- 8. interrupted transitions ----------------------------------------------


@pytest.mark.parametrize(
    "stop,decision,reason,action",
    [
        (
            "db_fence",
            ra.RECOVERY_AUTHORIZATION_MISSING,
            "database_fence_without_register_reservation",
            "recover_mark_failed",
        ),
        ("reserve", ra.PENDING_TRANSITION, "anchor_lag", "anchor_catch_up"),
        (
            "reserve_anchor",
            ra.PENDING_TRANSITION,
            "release_in_progress",
            "await_completion_or_recover_mark_failed",
        ),
        (
            "db_commit",
            ra.PENDING_TRANSITION,
            "register_finalize_pending",
            "reconcile",
        ),
        ("finalize", ra.PENDING_TRANSITION, "anchor_lag", "anchor_catch_up"),
    ],
)
def test_interrupted_release(
    w: World, stop: str, decision: str, reason: str, action: str
) -> None:
    w.release()
    w.release(stop_after=stop)
    a = w.assess()
    assert a.decision == decision
    assert reason in a.reasons
    assert a.required_action == action or action in {f.action for f in a.findings}
    assert a.admission_eligible is False


def test_interrupted_reservation_resolved_by_signed_mark_failed(w: World) -> None:
    w.release(stop_after="reserve_anchor")
    w.executing = None  # the database row was lost (e.g. restore before commit)
    a = w.assess()
    assert a.decision == ra.RECOVERY_AUTHORIZATION_MISSING
    assert a.reasons[-2:] == (
        "register_reservation_without_database_fence",
        "recovery_authorization_missing",
    )
    ev = recovery(w, "mark_failed")
    bound = w.assess(recovery=ev)
    assert (bound.decision, bound.authorization_status) == (
        ra.RECOVERY_REQUIRED,
        "bound",
    )
    assert bound.admission_eligible is False  # bound authorization is not execution
    w.recover_mark_failed(doc_digest(ev.document))  # the migrator's ceremony
    after = w.assess()
    assert after.decision == ra.CONSISTENT


# -- 9-11. conflicting, missing and unsupported evidence ----------------------


def test_tampered_anchor_record_is_invalid_evidence(w: World) -> None:
    w.release()
    raw = w.anchor.raw(w.scope)
    raw[2] = raw[2].replace(b'"security_epoch":1', b'"security_epoch":7')
    a = w.assess()
    assert a.decision == ra.EVIDENCE_INVALID
    assert a.reasons == ("anchor_head_digest_mismatch",)
    assert a.anchor_record_count == 0


def test_forked_register_history_is_inconsistent(w: World) -> None:
    """Same position, different history: a substituted or forked register.
    Neither a lag nor a rollback; the anchor proves the divergence."""
    w.release()
    snap = w.reg.snapshot()
    snap["databases"][w.scope.database_id]["receipt_digest"] = "sha256:" + "f" * 64
    w.reg.overwrite(snap)
    a = w.assess()
    assert a.decision == ra.INCONSISTENT
    assert a.reasons == ("anchor_register_divergence", "receipt_divergence")


def test_missing_anchor_history_is_inconsistent(w: World) -> None:
    w.release()
    w.anchor.restore({})
    a = w.assess()
    assert (a.decision, a.reasons) == (ra.INCONSISTENT, ("anchor_evidence_missing",))


def test_deleted_anchor_record_is_invalid(w: World) -> None:
    w.release()
    del w.anchor.raw(w.scope)[2]
    assert w.assess().reasons == ("anchor_sequence_gap",)


def test_truncated_anchor_tail_is_detected(w: World) -> None:
    w.release()
    w.release()
    raw = w.anchor.raw(w.scope)
    for k in sorted(raw)[-2:]:
        del raw[k]
    a = w.assess()
    assert a.decision == ra.INCONSISTENT  # register is ahead by more than one step
    assert a.reasons == ("anchor_register_divergence",)


def test_unsupported_record_version_is_invalid(w: World) -> None:
    raw = w.anchor.raw(w.scope)
    raw[1] = raw[1].replace(b'"record_version":1', b'"record_version":2')
    a = w.assess()
    assert (a.decision, a.reasons) == (
        ra.EVIDENCE_INVALID,
        ("anchor_unsupported_version",),
    )


def test_history_beyond_bound_is_unknown(w: World) -> None:
    w.release()
    a = w.assess(max_records=2)
    assert (a.decision, a.reasons) == (ra.UNKNOWN, ("anchor_history_exceeds_bound",))


def test_ambiguous_anchor_read_is_unknown(w: World) -> None:
    a = w.assess(anchor_read=ra.ReadResult(ra.AMBIGUOUS, (), "anchor_read_ambiguous"))
    assert a.decision == ra.UNKNOWN and a.admission_eligible is False


def test_anchor_lag_after_unanchored_mark_failed_is_ambiguous(w: World) -> None:
    """A register returned to an earlier head: a legitimate un-anchored
    mark_failed or a register restore. The evidence cannot distinguish them,
    so the decision is UNKNOWN, never a benign lag."""
    w.release(stop_after="reserve_anchor")
    rid = w.reg.head(w.scope.database_id).pending_release_id
    assert rid is not None
    w.reg.recover(
        database_id=w.scope.database_id,
        release_id=rid,
        action="mark_failed",
        sequence=0,
        receipt_digest=None,
    )
    w.executing = None
    a = w.assess()
    assert a.decision == ra.UNKNOWN and "anchor_lag_ambiguous" in a.reasons


# -- 13-15. recovery authorization -------------------------------------------


def test_recovery_authorization_absent(w: World) -> None:
    w.release()
    snap = w.db_snapshot()
    w.release()
    w.db_restore(snap)
    a = w.assess()
    assert a.authorization_status == "missing"
    assert a.reasons[-1] == "recovery_authorization_missing"


@pytest.mark.parametrize(
    "kwargs,verified,reason",
    [
        ({}, False, "recovery_authorization_unverified"),
        ({"register_sequence": 0}, True, "recovered_state_mismatch"),
        ({"database_sequence": 9}, True, "recovered_state_mismatch"),
    ],
)
def test_recovery_authorization_invalid(
    w: World, kwargs: dict[str, Any], verified: bool, reason: str
) -> None:
    w.release()
    snap = w.db_snapshot()
    w.release()
    w.db_restore(snap)
    a = w.assess(
        recovery=recovery(w, "accept_restored_state", verified=verified, **kwargs)
    )
    assert a.decision == ra.RECOVERY_DENIED
    assert reason in a.reasons
    assert a.admission_eligible is False


def test_recovery_authorization_wrong_action_or_target(w: World) -> None:
    w.release()
    snap = w.db_snapshot()
    w.release()
    w.db_restore(snap)
    wrong_action = w.assess(recovery=recovery(w, "mark_failed"))
    assert "recovery_action_mismatch" in wrong_action.reasons
    other = w.recovery_document("accept_restored_state")
    other["payload"]["target"]["database_id"] = "sha256:" + "0" * 64
    t = w.assess(recovery=ra.RecoveryAuthorizationEvidence(other, True))
    assert "recovery_target_mismatch" in t.reasons
    assert t.decision == ra.RECOVERY_DENIED


def test_malformed_recovery_document_is_denied(w: World) -> None:
    w.release()
    snap = w.db_snapshot()
    w.release()
    w.db_restore(snap)
    a = w.assess(
        recovery=ra.RecoveryAuthorizationEvidence({"type": "release_approval"}, True)
    )
    assert a.reasons[-1] == "recovery_authorization_malformed"
    assert a.decision == ra.RECOVERY_DENIED


def test_authorization_presented_when_not_required_confers_nothing(w: World) -> None:
    a = w.assess(recovery=recovery(w, "accept_restored_state"))
    assert a.decision == ra.CONSISTENT and a.authorization_status == "not_applicable"


def test_recovery_with_verified_continuity_restores_consistency(w: World) -> None:
    w.release()
    snap = w.db_snapshot()
    w.release()
    w.db_restore(snap)
    ev = recovery(w, "accept_restored_state")
    assert w.assess(recovery=ev).decision == ra.RECOVERY_REQUIRED
    w.recover_accept_restored(doc_digest(ev.document))
    a = w.assess()
    assert a.decision == ra.CONSISTENT
    # genesis, policy, 2x (reserve, finalize), accept_restored
    assert a.anchor_record_count == 7


def test_recovery_requirement_does_not_disappear_on_reassessment(w: World) -> None:
    w.release()
    snap = w.db_snapshot()
    w.release()
    w.db_restore(snap)
    first = w.assess()
    for _ in range(3):
        again = w.assess()
        assert again.assessment_id == first.assessment_id
        assert again.decision == ra.RECOVERY_AUTHORIZATION_MISSING


# -- provider and production guards ------------------------------------------


def test_synthetic_anchor_refused_in_production(w: World) -> None:
    a = w.assess(production=True)
    assert a.decision == ra.EVIDENCE_INVALID
    assert a.reasons[0] == "anchor_synthetic_prohibited"
    assert a.admission_eligible is False


def test_unidentified_provider_is_invalid(w: World) -> None:
    a = w.assess(provider=None)
    assert (a.decision, a.reasons[0]) == (
        ra.EVIDENCE_INVALID,
        "anchor_provider_unidentified",
    )


def test_retention_policy_mismatch_is_invalid(w: World) -> None:
    a = w.assess(expected_retention="governance-30d")
    assert a.decision == ra.EVIDENCE_INVALID
    assert a.reasons[0] == "anchor_retention_mismatch"


def test_operational_unverified_retention_refused_in_production(w: World) -> None:
    ident = ra.AnchorProviderIdentity(
        "object-store", False, "synthetic-no-retention", False
    )
    a = w.assess(production=True, provider=ident)
    assert (
        "anchor_retention_unverified" in a.reasons and a.decision == ra.EVIDENCE_INVALID
    )


# -- determinism and evidence -------------------------------------------------


def test_assessment_is_deterministic_and_evidence_is_scoped(w: World) -> None:
    w.release()
    a, b = w.assess(), w.assess()
    assert a == b and a.assessment_id == b.assessment_id
    ev = a.evidence("2026-12-10T00:00:00Z")
    assert ev["assessment_id"] == a.assessment_id
    assert ev["body"]["decision"] == ra.CONSISTENT
    text = str(ev)
    for forbidden in ("'sig'", "private", "public_key", "founder@", "'payload'"):
        assert forbidden not in text
    other = w.assess(production=True)
    assert other.assessment_id != a.assessment_id


def test_verified_at_is_outside_the_identity(w: World) -> None:
    a = w.assess()
    assert (
        a.evidence("2026-01-01T00:00:00Z")["assessment_id"]
        == a.evidence(None)["assessment_id"]
    )


# -- model-based state machine walk ------------------------------------------

OPS = (
    "release",
    "security",
    "revocation",
    "interrupt",
    "restore_db",
    "restore_register",
    "restore_both",
)


@pytest.mark.parametrize("seed", range(40))
def test_random_walk_never_confers_admission_on_divergence(
    tmp_path: Path, seed: int
) -> None:
    """Oracle: after only completed, anchored operations the state is
    CONSISTENT; after any interruption or restore it is never admission
    eligible, and the decision is stable on re-assessment."""
    rng = random.Random(seed)
    w = World(tmp_path)
    w.bootstrap()
    healthy = True
    for _ in range(rng.randint(3, 8)):
        if not healthy:
            break
        op = rng.choice(OPS)
        if op == "release":
            w.release()
        elif op in ("security", "revocation"):
            w.advance_security("trust_policy" if op == "security" else "revocation")
        elif op == "interrupt":
            w.release(
                stop_after=rng.choice(
                    ["db_fence", "reserve", "reserve_anchor", "db_commit", "finalize"]
                )
            )
            healthy = False
        else:
            db, reg = w.db_snapshot(), w.reg.snapshot()
            w.release()
            if op in ("restore_db", "restore_both"):
                w.db_restore(db)
            if op in ("restore_register", "restore_both"):
                w.reg.overwrite(reg)
            healthy = False
        a = w.assess()
        assert a == w.assess()  # deterministic
        if healthy:
            assert a.decision == ra.CONSISTENT, (seed, op, a.reasons)
        else:
            assert a.decision != ra.CONSISTENT and not a.admission_eligible, (seed, op)
    v = ra.verify_chain(
        w.scope,
        ra.read_records(w.anchor, w.scope, 10_000).records,
        expected_retention_policy_id="synthetic-no-retention",
    )
    assert v.status == ra.CHAIN_VALID


def test_anchor_does_not_store_documents_or_receipts(w: World) -> None:
    """The anchor is a witness of heads, not a second ledger."""
    w.release()
    blob = b"".join(w.anchor.raw(w.scope).values())
    for forbidden in (b'"payload"', b'"signatures"', b'"document"', b'"outcome"'):
        assert forbidden not in blob


def test_separate_anchor_instance_is_independent_state(tmp_path: Path) -> None:
    w = World(tmp_path, anchor=SyntheticRecoveryAnchor(provider="synthetic-memory-b"))
    w.bootstrap()
    assert w.assess().decision == ra.CONSISTENT


def test_misnamed_synthetic_anchor_cannot_pass_as_unconfigured(w: World) -> None:
    """Only the exact unconfigured identity with an unavailable read is
    exempt from the provider checks; a name is not an identity."""
    ident = ra.AnchorProviderIdentity(
        ra.UNCONFIGURED_PROVIDER, True, "synthetic-no-retention", False
    )
    a = w.assess(production=True, provider=ident)
    assert a.decision == ra.EVIDENCE_INVALID
    assert "anchor_synthetic_prohibited" in a.reasons
    unconfigured = ra.UnavailableRecoveryAnchor().provider_identity()
    b = w.assess(production=True, provider=unconfigured, expected_retention="none")
    assert b.decision == ra.EVIDENCE_INVALID  # its read returned records
    assert "anchor_retention_unverified" in b.reasons


def test_anchored_security_document_must_remain_in_register(w: World) -> None:
    w.advance_security("revocation")
    snap = w.reg.snapshot()
    snap["databases"][w.scope.database_id]["revocations"] = [{"payload": {"forged": 1}}]
    w.reg.overwrite(snap)
    a = w.assess()
    assert a.decision == ra.INCONSISTENT
    assert "anchor_security_document_unknown" in a.reasons


def test_migrator_wires_the_anchor_only_through_canonical_construction() -> None:
    """C2.3B wires the anchor into the canonical migrator. Providers are built
    only by ``release_continuity.construct_providers`` (never by importing a
    module), and importing the migrator and its continuity layer loads no
    cloud SDK (C2.2 asserted no wiring at all; C2.3B replaces that)."""
    import subprocess
    import sys

    root = Path(__file__).parents[1]
    src = (root / "api" / "schema_migrator.py").read_text()
    assert "construct_providers(e)" in src
    assert src.count("connect(") == src.count("ctx.engine.connect(")
    assert "release_anchor_s3" not in src and "release_register_dynamodb" not in src
    code = (
        "import sys, api.release_anchor, api.release_continuity, api.schema_migrator; "
        "print(sorted(m for m in sys.modules if m.split('.')[0] in "
        "('boto3','botocore','aiobotocore','google','azure')))"
    )
    out = subprocess.run(
        [sys.executable, "-c", code],
        capture_output=True,
        text=True,
        check=True,
        cwd=root,
    )
    assert out.stdout.strip() == "[]"


def test_misnamed_synthetic_anchor_with_unavailable_read_is_still_invalid(
    w: World,
) -> None:
    ident = ra.AnchorProviderIdentity(
        ra.UNCONFIGURED_PROVIDER, True, "synthetic-no-retention", False
    )
    w.anchor.fail = {"read"}
    a = w.assess(production=True, provider=ident)
    assert a.decision == ra.EVIDENCE_INVALID
    assert a.reasons[0] == "anchor_synthetic_prohibited"
