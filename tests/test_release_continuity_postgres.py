"""Stage C2.3B: canonical migrator integration of the recovery continuity
authorities, on real PostgreSQL (16 and 18)
(FG-PRODUCTION-RELEASE-AUTHORITY-001C2.3, D-4 Stage C2.3 amendment).

Every operation runs through ``api.schema_migrator.run`` (the only executor)
with the reviewed Stage B/B.1 signing fixtures, the synthetic artifact
verifier, the file replay register and the C2.3A S3 Object Lock adapter over
its synthetic, service-model-validated client (``tests.s3_anchor_fake``).
Nothing is injected as an approval decision: authorizations are signed
documents verified by the migrator. Restores are REAL database copies. All
keys and providers are synthetic; no AWS, no production.

Skips without FG_DB_URL; fails when FG_EXPECT_PG_MAJOR is set and differs.
"""

from __future__ import annotations

import contextlib
import json
import time
import uuid
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.pool import NullPool

from api import release_anchor as ra
from api import release_continuity as rc
from api import release_protocol as rp
from api.schema_migrator import LOCK_KEY, Authorities, run
from tests import test_release_authority_postgres as _base
from tests.release_anchor_support import SYNTHETIC_RETENTION
from tests.release_authority_support import (
    NEXT,
    FileReplayRegister,
    SyntheticArtifactVerifier,
    SyntheticExecutionAttestor,
    Trust,
    sign,
)
from tests.s3_anchor_fake import S3HarnessAnchor
from tests.test_release_authority_postgres import SYN, Gov, migration
from tests.test_release_trust_continuity_postgres import snapshot

pytestmark = [pytest.mark.postgres, pytest.mark.security]

world = _base.world
REGISTER_ID = "fg-release-register/test-env"
NEXT2 = f"{int(NEXT) + 1:04d}"


@dataclass
class AGov(Gov):
    """A governed database whose migrator holds an independent anchor."""

    anchor: S3HarnessAnchor = field(default_factory=S3HarnessAnchor)
    attest: bool = True
    # the database identity is fixed at bootstrap (status refuses while a
    # later synthetic migration is applied but not in the artifact)
    db_identity: str = ""
    applied: list[str] = field(default_factory=list)

    @contextlib.contextmanager
    def migrations(self, version: str | None = None) -> Iterator[None]:
        """The artifact: every synthetic migration applied so far, plus
        ``version`` (status refuses a database ahead of its artifact)."""
        with contextlib.ExitStack() as stack:
            for v in self.applied + ([version] if version else []):
                stack.enter_context(migration(self.mig, v, SYN(v)))
            yield

    def restore(self, snap: str, applied: list[str]) -> None:
        """REAL restore under the same name (same database identity)."""
        with self.cl.admin.connect() as c:
            c.execute(
                text(
                    "SELECT pg_terminate_backend(pid) FROM pg_stat_activity"
                    " WHERE datname = :d AND pid <> pg_backend_pid()"
                ),
                {"d": self.db},
            )
            c.execute(text(f"DROP DATABASE {self.db}"))
            c.execute(text(f"CREATE DATABASE {self.db} TEMPLATE {snap}"))
        self.applied = list(applied)
        with self.migrations():
            assert self.status()["database_id"] == self.db_identity

    def auth(self, **kw: Any) -> Authorities:
        kw.setdefault("register", self.register)
        kw.setdefault("artifact", SyntheticArtifactVerifier())
        kw.setdefault("anchor", self.anchor)
        kw.setdefault("register_id", REGISTER_ID)
        kw.setdefault("anchor_retention_policy_id", SYNTHETIC_RETENTION)
        if self.attest:
            kw.setdefault("attestor", SyntheticExecutionAttestor(self.trust.executor))
        return Authorities(**kw)

    @property
    def database_id(self) -> str:
        return self.db_identity

    def scope(self) -> ra.AnchorScope:
        return ra.AnchorScope(
            self.trust.environment, self.trust.service, self.database_id, REGISTER_ID
        )

    def records(self) -> list[ra.AnchorRecord]:
        res = self.anchor.read(self.scope(), max_records=1000)
        return (
            [] if res.status == ra.EMPTY else [ra.parse_record(b) for b in res.records]
        )

    def assess(self, *, ledger: bool = True, production: bool = False):
        eng = create_engine(self.cl.su(self.db), poolclass=NullPool, future=True)
        try:
            with eng.connect() as c:
                db_ev = rc.database_evidence(c, self.database_id)
                led = (
                    rc.verified_ledger(
                        c,
                        pinned_root_fingerprints=frozenset(
                            {self.trust.root.fingerprint}
                        ),
                        environment=self.trust.environment,
                    )
                    if ledger
                    else None
                )
        finally:
            eng.dispose()
        cc = rc.ContinuityContext(
            self.scope(), self.anchor, production, SYNTHETIC_RETENTION
        )
        if ledger:
            return rc.assessment(cc, database=db_ev, ledger=led, register=self.register)  # type: ignore[arg-type]
        return ra.assess(
            ra.ReconciliationInputs(
                scope=cc.scope,
                production=production,
                expected_retention_policy_id=SYNTHETIC_RETENTION,
                anchor_provider=self.anchor.provider_identity(),
                anchor=self.anchor.read(cc.scope, max_records=1000),
                database=db_ev,
                register=ra.RegisterEvidence(
                    self.register.head(self.database_id),
                    self.register.security_state(self.database_id),
                ),
            )
        )

    def recover(self, doc: dict[str, Any], **kw: Any) -> tuple[int, dict[str, Any]]:
        return run(
            ["--recover", "--authorization", self.file("rec.json", doc)],
            kw.pop("env", None) or self.env(),
            kw.pop("auth", None) or self.auth(),
        )

    def reconcile(self, **kw: Any) -> tuple[int, dict[str, Any]]:
        return run(["--reconcile"], kw.pop("env", None) or self.env(), self.auth())

    def revoke(self, doc: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        return run(
            ["--revoke", "--authorization", self.file("rev.json", doc)],
            self.env(),
            self.auth(),
        )

    def release_next(self, version: str = NEXT) -> tuple[int, dict[str, Any]]:
        with self.migrations(version):
            appr, att, _ = self.release()
            code, ev = self.apply(appr, att)
        if code == 0:
            self.applied.append(version)
        return code, ev


def anchored_bootstrap(
    world: dict[str, Any],
    tmp: Path,
    *,
    attest: bool = True,
    extra_signers: list[dict[str, Any]] | None = None,
    trust: Trust | None = None,
) -> AGov:
    cl = world["cluster"]
    db = cl.create_db(template=world["t0213"])
    trust = trust or Trust()
    reg = FileReplayRegister(tmp / f"register-{db}.json")
    policy = trust.policy(extra_signers=extra_signers)
    g = AGov(world, db, trust, reg, tmp, policy, attest=attest)
    st = g.status()
    g.db_identity = st["database_id"]
    att = trust.attestation(st["migration_manifest_digest"])
    boot = trust.bootstrap(
        status=st,
        attestation=att,
        runtime_role=cl.role,
        policy_digest=rp.digest(rp.TRUST_POLICY, policy["payload"]),
    )
    code, ev = run(
        [
            "--bootstrap",
            "--authorization",
            g.file("b.json", boot),
            "--attestation",
            g.file("a.json", att),
            "--trust-policy",
            g.file("p.json", policy),
        ],
        g.env(),
        g.auth(),
    )
    assert code == 0 and ev["receipt_sequence"] == 1, ev
    assert [r["kind"] for r in ev["anchor_records"]] == [
        ra.GENESIS,
        ra.ADVANCE_SECURITY,
        ra.RESERVE,
        ra.FINALIZE,
    ], ev["anchor_records"]
    assert ev["recovery_assessments"][0]["body"]["reasons"] == [
        "anchor_genesis_pending",
        "bootstrap_required",
    ]
    return g


@pytest.fixture
def agov(world, tmp_path) -> AGov:
    return anchored_bootstrap(world, tmp_path)


def _status(g: AGov) -> dict[str, Any]:
    with g.migrations():
        return g.status()


def _consistent(g: AGov) -> ra.RecoveryAssessment:
    a = g.assess()
    assert a.decision == ra.CONSISTENT, a.findings
    assert "anchor_records_bound_to_verified_ledger_evidence" in a.limitations
    return a


# ─────────────────────────────────────────────────────────────────────────────
# Positive integrated lifecycle
# ─────────────────────────────────────────────────────────────────────────────


def test_integrated_release_lifecycle_is_anchored_attested_and_consistent(
    agov: AGov,
) -> None:
    code, ev = agov.release_next()
    assert code == 0, ev
    # every mandatory authority participated, the anchor only in addition
    assert ev["release_authorization"] == "verified"
    assert ev["execution_authentication"] == "attested"
    gate = ev["recovery_assessments"][0]
    assert (gate["gate"], gate["body"]["decision"]) == ("admission", ra.CONSISTENT)
    assert [(r["kind"], r["status"]) for r in ev["anchor_records"]] == [
        (ra.RESERVE, ra.ANCHORED),
        (ra.FINALIZE, ra.ANCHORED),
    ]
    a = _consistent(agov)
    assert a.anchor_record_count == 6 and a.database_head is not None
    assert a.database_head.sequence == 2
    kinds = [r.transition.kind for r in agov.records()]
    assert kinds == [
        ra.GENESIS,
        ra.ADVANCE_SECURITY,
        ra.RESERVE,
        ra.FINALIZE,
        ra.RESERVE,
        ra.FINALIZE,
    ]
    # the anchored finalize carries exactly the committed receipt
    assert agov.records()[-1].transition.receipt_digest == ev["receipt_digest"]
    # the provider is the C2.3A S3 adapter (synthetic client, validated requests)
    assert {"PutObject", "ListObjectVersions", "GetObject"} <= set(
        agov.anchor.client.validated
    )


def test_revocation_is_anchored_and_bound_to_the_verified_ledger(agov: AGov) -> None:
    rev = agov.trust.revocation(
        kind="release", subject=str(uuid.uuid4()), database_id=agov.database_id
    )
    code, ev = agov.revoke(rev)
    assert code == 0, ev
    assert [(r["kind"], r["status"]) for r in ev["anchor_records"]] == [
        (ra.ADVANCE_SECURITY, ra.ANCHORED)
    ]
    _consistent(agov)
    code, ev = agov.release_next()
    assert code == 0, ev


def test_restore_then_signed_accept_restored_with_equal_sequence(agov: AGov) -> None:
    """A restore that lost exactly one receipt: the migrator's recovery
    receipt lands at the register's sequence (C2.2 refused this shape)."""
    snap, before_applied = snapshot(agov), list(agov.applied)
    code, ev = agov.release_next()
    assert code == 0, ev
    agov.restore(snap, before_applied)
    a = agov.assess()
    # without a signed recovery supplied the assessment says exactly that
    assert (a.decision, a.required_action) == (
        ra.RECOVERY_AUTHORIZATION_MISSING,
        "recover_accept_restored_state",
    ), a.findings
    assert "restore_detected" in a.reasons
    with agov.migrations(NEXT):
        appr, att, _ = agov.release()
        before = agov.state()
        code, ev = agov.apply(appr, att)
    assert (code, ev["code"]) == (7, "restore_detected") or ev["code"].startswith(
        "recovery_continuity_"
    ), ev
    assert agov.state() == before
    rh = agov.register.head(agov.database_id)
    with agov.migrations():
        st = agov.status()
    rec = agov.trust.recovery(
        recovers=str(uuid.uuid4()),
        recovers_digest="sha256:" + "5" * 64,
        action="accept_restored_state",
        status=st,
        database_sequence=1,
        register_sequence=rh.sequence,
    )
    code, ev = agov.recover(rec)
    assert code == 0, ev
    assert ev["recovery_assessments"][0]["body"]["authorization_status"] == "bound"
    last = agov.records()[-1]
    assert last.transition.kind == ra.RECOVER_ACCEPT_RESTORED
    assert last.head.sequence == rh.sequence  # equal, not lower
    _consistent(agov)
    code, ev = agov.release_next()
    assert code == 0, ev
    _consistent(agov)


def test_interrupted_finalize_is_completed_by_reconcile(agov: AGov) -> None:
    agov.register.fail_on.add("finalize")
    code, ev = agov.release_next()
    assert (code, ev["code"]) == (7, "register_finalize_failed"), ev
    agov.register.fail_on.clear()
    a = agov.assess()
    assert (
        a.decision == ra.PENDING_TRANSITION and "register_finalize_pending" in a.reasons
    )
    code, ev = agov.reconcile()
    assert (code, ev["reconciled"]) == (0, 1), ev
    assert ev["anchor_records"][-1]["kind"] == ra.FINALIZE
    assert ev["recovery_assessments"][-1]["gate"] == "result"
    a = _consistent(agov)
    # D8: the interrupted execution was never attested; reconcile completes
    # the transition but never manufactures an attestation
    led = _ledger(agov)
    assert led.receipts[2].execution_evidence == "unattested"
    assert "unattested_ledger_receipts_present" in a.limitations


def test_lost_anchor_write_blocks_admission_until_reconcile(agov: AGov) -> None:
    agov.anchor.fail = {"append"}
    code, ev = agov.release_next()
    # the reservation could not be anchored: nothing executed
    assert (code, ev["code"]) == (7, "anchor_record_failed"), ev
    assert "receipt_digest" not in ev
    agov.anchor.fail = set()
    a = agov.assess()
    assert "anchor_lag" in a.reasons
    # a new admission is refused while the anchor lags or a release is pending
    code, ev2 = agov.release_next(NEXT2)
    assert code == 7 and ev2["code"].startswith("recovery_continuity_"), ev2
    # reconcile completes the anchor lag; the pending reservation then needs
    # the existing signed mark_failed recovery
    code, ev3 = agov.reconcile()
    assert ev3.get("anchor_caught_up") == ra.RESERVE, ev3
    rh = agov.register.head(agov.database_id)
    assert rh.pending_release_id and rh.pending_authorization_digest
    rec = agov.trust.recovery(
        recovers=rh.pending_release_id,
        recovers_digest=rh.pending_authorization_digest,
        action="mark_failed",
        status=_status(agov),
        database_sequence=1,
        register_sequence=rh.sequence,
    )
    code, ev4 = agov.recover(rec)
    assert code == 0, ev4
    assert agov.records()[-1].transition.kind == ra.RECOVER_MARK_FAILED
    _consistent(agov)


# ─────────────────────────────────────────────────────────────────────────────
# Historical authenticity
# ─────────────────────────────────────────────────────────────────────────────


def test_forged_recovery_record_is_unauthenticated(agov: AGov) -> None:
    """An actor able to roll back the register, write its recovery epoch and
    append to the anchor forges a well-formed accept_restored record whose
    recovery digest names no signed approval. Without the ledger binding the
    state assesses CONSISTENT (the C2.2 gap, positive control); the migrator
    refuses it."""
    reg_snap = agov.register.snapshot()
    db_snap, before_applied = snapshot(agov), list(agov.applied)
    code, ev = agov.release_next()
    assert code == 0, ev
    prev = ra.head_identity(
        agov.scope(),
        agov.register.head(agov.database_id),
        agov.register.security_state(agov.database_id),
    )
    agov.restore(db_snap, before_applied)
    agov.register.overwrite(reg_snap)
    h1 = agov.register.head(agov.database_id)
    agov.register.recover(
        database_id=agov.database_id,
        release_id=str(uuid.uuid4()),
        action="accept_restored_state",
        sequence=h1.sequence,
        receipt_digest=h1.receipt_digest,
    )
    cur = ra.head_identity(
        agov.scope(),
        agov.register.head(agov.database_id),
        agov.register.security_state(agov.database_id),
    )
    forged = ra.record_transition(
        agov.anchor,
        agov.scope(),
        previous=prev,
        current=cur,
        transition=ra.Transition(
            ra.RECOVER_ACCEPT_RESTORED,
            receipt_digest=h1.receipt_digest,
            recovery_authorization_digest="sha256:" + "6" * 64,
        ),
        retention_policy_id=SYNTHETIC_RETENTION,
        sleep=lambda _s: None,
    )
    assert forged.status == ra.ANCHORED
    assert agov.assess(ledger=False).decision == ra.CONSISTENT  # the gap
    a = agov.assess()
    assert a.decision == ra.INCONSISTENT
    assert "anchor_recovery_unauthenticated" in a.reasons
    with agov.migrations(NEXT2):
        appr, att, _ = agov.release()
        before = agov.state()
        code, ev = agov.apply(appr, att)
    assert (code, ev["code"]) == (6, "recovery_continuity_inconsistent"), ev
    assert "anchor_recovery_unauthenticated" in ev["detail"]
    assert agov.state() == before


def test_matching_digest_with_untrusted_signature_is_invalid_evidence(
    agov: AGov,
) -> None:
    """Digest resolution alone confers nothing: the ledger document keeps its
    payload (same digest) but is signed by an untrusted key."""
    code, ev = agov.release_next()
    assert code == 0, ev
    _consistent(agov)
    rid = ev["release_id"]
    doc = json.loads(
        agov.cl.sql(
            agov.db,
            "SELECT authorization_document::text FROM fg_release_authority.releases"
            " WHERE release_id = CAST(:r AS uuid)",
            r=rid,
        )[0][0]
    )
    from tests.release_authority_support import Key

    forged = sign(doc["type"], doc["payload"], Key("attacker-approver"))
    assert (
        rp.parse_envelope(forged, doc["type"]).digest
        == rp.parse_envelope(doc, doc["type"]).digest
    )
    # a privileged database actor bypasses the append-only trigger
    agov.cl.sql(
        agov.db, "ALTER TABLE fg_release_authority.releases DISABLE TRIGGER USER"
    )
    agov.cl.sql(
        agov.db,
        "UPDATE fg_release_authority.releases SET authorization_document ="
        " CAST(:d AS jsonb) WHERE release_id = CAST(:r AS uuid)",
        d=json.dumps(forged),
        r=rid,
    )
    agov.cl.sql(
        agov.db, "ALTER TABLE fg_release_authority.releases ENABLE TRIGGER USER"
    )
    a = agov.assess()
    assert (a.decision, a.reasons[0]) == (
        ra.EVIDENCE_INVALID,
        "ledger_evidence_invalid",
    )
    with agov.migrations(NEXT2):
        appr, att, _ = agov.release()
        before = agov.state()
        code, ev = agov.apply(appr, att)
    assert (code, ev["code"]) == (6, "recovery_continuity_evidence_invalid"), ev
    assert agov.state() == before


# ─────────────────────────────────────────────────────────────────────────────
# Fail-closed availability, production and resource containment
# ─────────────────────────────────────────────────────────────────────────────


def test_unavailable_anchor_refuses_admission_without_side_effects(agov: AGov) -> None:
    agov.anchor.fail = {"read"}
    with agov.migrations(NEXT):
        appr, att, _ = agov.release()
        before = agov.state()
        code, ev = agov.apply(appr, att)
    assert (code, ev["code"]) == (6, "recovery_continuity_authority_unavailable"), ev
    assert agov.state() == before


def test_unavailable_register_refuses_admission(agov: AGov) -> None:
    agov.register.fail_on.update({"head", "security_state"})
    with agov.migrations(NEXT):
        appr, att, _ = agov.release()
        code, ev = agov.apply(appr, att)
    assert code == 6 and ev["code"] != "ok", ev


def test_production_refuses_a_synthetic_anchor(agov: AGov) -> None:
    with agov.migrations(NEXT):
        appr, att, _ = agov.release()
        before = agov.state()
        code, ev = agov.apply(appr, att, env=agov.env(FG_ENV="prod"))
    assert code == 6 and ev["code"].startswith("recovery_continuity_"), ev
    assert "anchor_synthetic_prohibited" in ev.get("detail", ""), ev
    assert agov.state() == before


def test_production_without_an_anchor_is_unavailable(agov: AGov) -> None:
    with agov.migrations(NEXT):
        appr, att, _ = agov.release()
        code, ev = agov.apply(
            appr,
            att,
            env=agov.env(FG_ENV="prod"),
            auth=Authorities(
                register=agov.register, artifact=SyntheticArtifactVerifier()
            ),
        )
    assert (code, ev["code"]) == (6, "recovery_continuity_unavailable"), ev


def test_no_anchor_io_while_the_schema_lock_is_held(agov: AGov) -> None:
    """External waits never happen under the database advisory lock."""
    admin = create_engine(agov.cl.su(agov.db), poolclass=NullPool, future=True)
    seen: list[int] = []

    def probe() -> None:
        with admin.connect() as c:
            seen.append(
                c.execute(
                    text(
                        "SELECT count(*) FROM pg_locks WHERE locktype = 'advisory'"
                        " AND objid = :lo"
                    ),
                    {"lo": LOCK_KEY & 0xFFFFFFFF},
                ).scalar_one()
            )

    orig_read = agov.anchor.read

    def read(scope: ra.AnchorScope, *, max_records: int) -> ra.ReadResult:
        probe()
        return orig_read(scope, max_records=max_records)

    agov.anchor.read = read  # type: ignore[method-assign]
    agov.anchor.before_append = probe
    try:
        code, ev = agov.release_next()
    finally:
        admin.dispose()
    assert code == 0, ev
    assert seen and set(seen) == {0}, seen


def test_slow_anchor_read_is_bounded_by_the_deadline(agov: AGov) -> None:
    from tests.s3_anchor_fake import harness_config

    h = agov.anchor
    # 4 anchored records, 2 workers, 1.1 s per fetch: the second batch would
    # start after the 1 s deadline. Under concurrency the bound is the
    # deadline plus one in-flight fetch per worker (itself bounded by the
    # per-request timeout); a fetch is never started after the deadline.
    h.adapter._cfg = harness_config(
        max_attempts=1, operation_deadline_s=1.0, read_concurrency=2
    )

    def slow(res: dict[str, Any]) -> dict[str, Any]:
        time.sleep(1.1)
        return res

    h.fake.get_hook = slow
    with agov.migrations(NEXT):
        appr, att, _ = agov.release()
        before = agov.state()
        t0 = time.monotonic()
        code, ev = agov.apply(appr, att)
        elapsed = time.monotonic() - t0
    assert (code, ev["code"]) == (6, "recovery_continuity_authority_unavailable"), ev
    assert "anchor_deadline_exceeded" in ev["detail"]
    assert elapsed < 10.0
    assert agov.state() == before


# ─────────────────────────────────────────────────────────────────────────────
# Mutation-driven coverage (C2.3B campaign survivors B10, B12, B13)
# ─────────────────────────────────────────────────────────────────────────────


def test_trust_update_is_anchored_and_its_receipt_bound_to_the_policy_chain(
    agov: AGov,
) -> None:
    from tests.test_release_trust_continuity_postgres import (
        signed_update,
        successor,
    )

    update = signed_update(agov, successor(agov, 2, agov.policy))
    # no execution attestor: a trust-update execution attestation fails on
    # main as well (pre-existing Stage B.1 defect, registered separately)
    code, ev = run(
        ["--trust-update", "--authorization", agov.file("u.json", update)],
        agov.env(),
        agov.auth(attestor=None),
    )
    assert (code, ev.get("trust_policy_version")) == (0, 2), ev.get("code")
    assert [r["kind"] for r in ev["anchor_records"]] == [
        ra.ADVANCE_SECURITY,
        ra.RESERVE,
        ra.FINALIZE,
    ]
    _consistent(agov)
    # a privileged database actor rewrites the trust-update receipt to name a
    # policy outside the root-verified chain (digest chain recomputed)
    row = agov.cl.sql(
        agov.db,
        "SELECT sequence, receipt::text FROM fg_release_authority.receipts"
        " ORDER BY sequence DESC LIMIT 1",
    )[0]
    receipt = json.loads(row[1])
    assert receipt["kind"] == "trust_update"
    receipt["authorization_digest"] = "sha256:" + "7" * 64
    agov.cl.sql(
        agov.db, "ALTER TABLE fg_release_authority.receipts DISABLE TRIGGER USER"
    )
    agov.cl.sql(
        agov.db,
        "UPDATE fg_release_authority.receipts SET receipt = CAST(:r AS jsonb),"
        " receipt_digest = :d WHERE sequence = :s",
        r=json.dumps(receipt),
        d=rp.receipt_digest(receipt),
        s=row[0],
    )
    agov.cl.sql(
        agov.db, "ALTER TABLE fg_release_authority.receipts ENABLE TRIGGER USER"
    )
    a = agov.assess()
    assert a.decision == ra.EVIDENCE_INVALID, a.findings
    assert "ledger_evidence_invalid" in a.reasons


def _bump_epoch_after_first_read(g: AGov) -> list[int]:
    """After the gate has read the register, an external actor moves the
    register head (a new recovery epoch) — something the migrator's own
    admission checks do not inspect."""
    calls: list[int] = []
    orig = g.anchor.read

    def read(scope: ra.AnchorScope, *, max_records: int) -> ra.ReadResult:
        res = orig(scope, max_records=max_records)
        calls.append(1)
        if len(calls) == 1:
            state = g.register.snapshot()
            state["databases"][g.database_id]["epoch"] += 1
            g.register.overwrite(state)
        return res

    g.anchor.read = read  # type: ignore[method-assign]
    return calls


def test_register_moved_after_assessment_is_refused_under_the_lock(agov: AGov) -> None:
    _bump_epoch_after_first_read(agov)
    count = (
        "SELECT (SELECT count(*) FROM fg_release_authority.receipts),"
        " (SELECT count(*) FROM fg_release_authority.releases)"
    )
    with agov.migrations(NEXT):
        appr, att, _ = agov.release()
        before_rows = tuple(agov.cl.sql(agov.db, count)[0])
        code, ev = agov.apply(appr, att)
    assert (code, ev["code"]) == (6, "recovery_continuity_changed"), ev
    # refused UNDER THE LOCK before the durable fence: no release row is
    # written (a later check would write it and then abandon it, consuming
    # the release id)
    assert tuple(agov.cl.sql(agov.db, count)[0]) == before_rows
    assert agov.register.head(agov.database_id).pending_release_id is None


def test_register_moved_before_a_mutation_is_refused(agov: AGov) -> None:
    _bump_epoch_after_first_read(agov)
    sec_before = agov.register.security_state(agov.database_id).epoch
    rev = agov.trust.revocation(
        kind="release", subject=str(uuid.uuid4()), database_id=agov.database_id
    )
    code, ev = agov.revoke(rev)
    assert (code, ev["code"]) == (6, "recovery_continuity_changed"), ev
    assert agov.register.security_state(agov.database_id).epoch == sec_before


# ─────────────────────────────────────────────────────────────────────────────
# C2.3B remediation: trust-update attestation, historical recovery semantics,
# independent read-only verification
# ─────────────────────────────────────────────────────────────────────────────


def _rotate(g: AGov, *, drop: str, add: tuple[str, str]) -> tuple[int, dict[str, Any]]:
    from tests.release_authority_support import Key
    from tests.test_release_trust_continuity_postgres import signed_update

    T = g.trust
    payload = T.policy_payload(
        policy_version=2, previous=rp.digest(rp.TRUST_POLICY, g.policy["payload"])
    )
    payload["signers"] = [s for s in payload["signers"] if s["key_id"] != drop] + [
        T.signer(Key(add[0]), add[1])
    ]
    return run(
        [
            "--trust-update",
            "--authorization",
            g.file("u.json", signed_update(g, payload)),
        ],
        g.env(),
        g.auth(),  # WITH the execution attestor
    )


def test_trust_update_with_the_execution_attestor_is_attested_and_anchored(
    agov: AGov,
) -> None:
    """The executor's v5 trust-update release id is a valid executed release
    id: the attestation verifies (it failed with authorization_invalid)."""
    code, ev = _rotate(agov, drop="approver-1", add=("approver-2", "release_approve"))
    assert (code, ev.get("trust_policy_version")) == (0, 2), ev.get("code")
    assert ev["execution_authentication"] == "attested"
    assert ev["execution_attestation"]["payload"]["release_id"] == ev["release_id"]
    assert ev["release_id"][14] == "5"  # the deterministic v5 id
    assert [r["kind"] for r in ev["anchor_records"]][-1] == ra.FINALIZE
    _consistent(agov)


def test_recovery_history_stays_authentic_after_rotation_removes_the_recoverer(
    agov: AGov,
) -> None:
    snap, before_applied = snapshot(agov), list(agov.applied)
    code, ev = agov.release_next()
    assert code == 0, ev
    agov.restore(snap, before_applied)
    rh = agov.register.head(agov.database_id)
    rec = agov.trust.recovery(
        recovers=str(uuid.uuid4()),
        recovers_digest="sha256:" + "8" * 64,
        action="accept_restored_state",
        status=_status(agov),
        database_sequence=1,
        register_sequence=rh.sequence,
    )
    code, ev = agov.recover(rec)
    assert code == 0, ev
    _consistent(agov)
    # authorized rotation: recoverer-1 leaves the policy
    code, ev = _rotate(
        agov, drop="recoverer-1", add=("recoverer-2", "recovery_approve")
    )
    assert code == 0, ev
    # the historical recovery is still authentic under the policy it was
    # admitted under (verifying it under the LATEST policy failed closed)
    a = _consistent(agov)
    assert a.decision == ra.CONSISTENT
    # ...but historical authenticity is not present authority: a NEW recovery
    # signed by the removed key is refused under the current policy
    new = agov.trust.recovery(
        recovers=str(uuid.uuid4()),
        recovers_digest="sha256:" + "9" * 64,
        action="accept_restored_state",
        status=_status(agov),
        database_sequence=agov.register.head(agov.database_id).sequence,
        register_sequence=agov.register.head(agov.database_id).sequence,
    )
    code, ev = agov.recover(new)
    assert code == 6 and ev["code"] in (
        "signer_untrusted",
        "signer_purpose_mismatch",
    ), ev


def test_independent_read_only_verifier_role_verifies_but_cannot_write(
    agov: AGov,
) -> None:
    code, ev = agov.release_next()
    assert code == 0, ev
    verifier, pw = agov.cl.create_role()
    tables = ("releases", "receipts", "trust_policies", "revocations")
    agov.cl.sql(agov.db, f"GRANT USAGE ON SCHEMA fg_release_authority TO {verifier}")
    for t in tables:
        agov.cl.sql(agov.db, f"GRANT SELECT ON fg_release_authority.{t} TO {verifier}")
    roots = frozenset({agov.trust.root.fingerprint})
    eng = create_engine(
        agov.cl.rt(agov.db, verifier, pw), poolclass=NullPool, future=True
    )
    try:
        # D8: a verifier that cannot read the retained attestations is refused,
        # never treated as "no attestations" (fail closed)
        with eng.connect() as c:
            led = rc.verified_ledger(
                c, pinned_root_fingerprints=roots, environment=agov.trust.environment
            )
            assert led == ra.LedgerEvidenceInvalid("ledger_attestations_unreadable")
            c.rollback()
        agov.cl.sql(
            agov.db,
            f"GRANT SELECT ON fg_release_authority.execution_attestations TO {verifier}",
        )
        with eng.connect() as c:
            led = rc.verified_ledger(
                c, pinned_root_fingerprints=roots, environment=agov.trust.environment
            )
            assert isinstance(led, ra.VerifiedLedger) and len(led.receipts) == 2
            assert led.attestation_store == "present"
            assert led.receipts[2].execution_evidence == "attested"
            c.rollback()
        for sql in (
            "UPDATE fg_release_authority.receipts SET receipt_digest = receipt_digest",
            "DELETE FROM fg_release_authority.releases",
            "INSERT INTO fg_release_authority.revocations (revocation_id) VALUES (gen_random_uuid())",
            "INSERT INTO fg_release_authority.execution_attestations (receipt_digest)"
            " VALUES ('x')",
            "UPDATE fg_release_authority.execution_attestations SET evidence_version = 1",
            "DELETE FROM fg_release_authority.execution_attestations",
        ):
            with eng.connect() as c:
                with pytest.raises(Exception) as exc:
                    c.exec_driver_sql(sql)
                assert getattr(exc.value.orig, "sqlstate", None) == "42501", sql  # type: ignore[attr-defined]
    finally:
        eng.dispose()
    # the restricted RUNTIME role cannot even read the evidence
    rt = create_engine(agov.cl.rt(agov.db), poolclass=NullPool, future=True)
    try:
        with rt.connect() as c, pytest.raises(Exception) as exc:
            rc.verified_ledger(
                c, pinned_root_fingerprints=roots, environment=agov.trust.environment
            )
        assert getattr(exc.value.orig, "sqlstate", None) == "42501"  # type: ignore[attr-defined]
    finally:
        rt.dispose()


# ─────────────────────────────────────────────────────────────────────────────
# Interrupted bootstrap: the non-governed recovery is gated (remediation §12)
# ─────────────────────────────────────────────────────────────────────────────


def _interrupted_bootstrap(
    world: dict[str, Any], tmp: Path
) -> tuple[AGov, dict[str, Any]]:
    cl = world["cluster"]
    db = cl.create_db(template=world["t0213"])
    trust = Trust()
    reg = FileReplayRegister(tmp / f"register-{db}.json")
    policy = trust.policy()
    g = AGov(world, db, trust, reg, tmp, policy)
    with migration(g.mig, NEXT, "SELECT 1/0;\n"):  # the bootstrap execution fails
        st = g.status()
        g.db_identity = st["database_id"]
        att = trust.attestation(st["migration_manifest_digest"])
        boot = trust.bootstrap(
            status=st,
            attestation=att,
            runtime_role=cl.role,
            policy_digest=rp.digest(rp.TRUST_POLICY, policy["payload"]),
        )
        code, ev = run(
            [
                "--bootstrap",
                "--authorization",
                g.file("b.json", boot),
                "--attestation",
                g.file("a.json", att),
                "--trust-policy",
                g.file("p.json", policy),
            ],
            g.env(),
            g.auth(),
        )
    assert code == 5, ev
    assert [r.transition.kind for r in g.records()] == [
        ra.GENESIS,
        ra.ADVANCE_SECURITY,
        ra.RESERVE,
    ]
    rh = g.register.head(g.database_id)
    assert rh.pending_release_id is not None and rh.sequence == 0
    st = g.status()
    rec = trust.recovery(
        recovers=rh.pending_release_id,
        recovers_digest=rh.pending_authorization_digest or "",
        action="mark_failed",
        status=st,
        database_sequence=0,
        register_sequence=0,
    )
    return g, {"rec": rec, "policy": policy}


def _recover_bootstrap(
    g: AGov, rec: dict[str, Any], policy: dict[str, Any]
) -> tuple[int, dict[str, Any]]:
    return run(
        [
            "--recover",
            "--authorization",
            g.file("rec.json", rec),
            "--trust-policy",
            g.file("p.json", policy),
        ],
        g.env(),
        g.auth(),
    )


def test_interrupted_bootstrap_recovery_is_gated_then_bootstrap_completes(
    world: dict[str, Any], tmp_path: Path
) -> None:
    g, docs = _interrupted_bootstrap(world, tmp_path)
    code, ev = _recover_bootstrap(g, docs["rec"], docs["policy"])
    assert code == 0, ev
    gate = ev["recovery_assessments"][0]
    assert gate["gate"] == "recover"
    assert set(gate["body"]["reasons"]) == {
        "trust_policy_rollback_detected",
        "register_reservation_without_database_fence",
    }
    assert g.records()[-1].transition.kind == ra.RECOVER_MARK_FAILED
    # the bootstrap can now complete under the same register and anchor
    st = g.status()
    att = g.trust.attestation(st["migration_manifest_digest"])
    boot = g.trust.bootstrap(
        status=st,
        attestation=att,
        runtime_role=g.cl.role,
        policy_digest=rp.digest(rp.TRUST_POLICY, docs["policy"]["payload"]),
    )
    code, ev = run(
        [
            "--bootstrap",
            "--authorization",
            g.file("b2.json", boot),
            "--attestation",
            g.file("a2.json", att),
            "--trust-policy",
            g.file("p.json", docs["policy"]),
        ],
        g.env(),
        g.auth(),
    )
    assert code == 0, ev
    a = _consistent(g)
    # the pre-ledger recovery is classified, never reported as authenticated
    assert "pre_ledger_bootstrap_recovery_not_ledger_verifiable" in a.limitations


def test_interrupted_bootstrap_recovery_refuses_a_tampered_anchor(
    world: dict[str, Any], tmp_path: Path
) -> None:
    g, docs = _interrupted_bootstrap(world, tmp_path)
    g.anchor.raw(g.scope())[3] = g.anchor.raw(g.scope())[3]  # a second version
    before = g.register.snapshot()
    code, ev = _recover_bootstrap(g, docs["rec"], docs["policy"])
    assert (code, ev["code"]) == (6, "recovery_continuity_evidence_invalid"), ev
    assert g.register.snapshot() == before


# ─────────────────────────────────────────────────────────────────────────────
# D8: durable execution attestations (migration 0219)
# ─────────────────────────────────────────────────────────────────────────────


def _parse_ts(v: str) -> datetime:
    return datetime.strptime(v, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)


def _ledger(g: AGov, url: str | None = None) -> ra.VerifiedLedger:
    eng = create_engine(url or g.cl.su(g.db), poolclass=NullPool, future=True)
    try:
        with eng.connect() as c:
            led = rc.verified_ledger(
                c,
                pinned_root_fingerprints=frozenset({g.trust.root.fingerprint}),
                environment=g.trust.environment,
            )
            c.rollback()
    finally:
        eng.dispose()
    assert isinstance(led, ra.VerifiedLedger), led
    return led


def _rows(g: AGov) -> list[tuple[Any, ...]]:
    eng = create_engine(g.cl.su(g.db), poolclass=NullPool, future=True)
    try:
        with eng.connect() as c:
            return list(
                c.execute(
                    text(
                        "SELECT receipt_sequence, receipt_digest, attestation_digest,"
                        " release_id::text, attempt_id::text, database_id, document"
                        " FROM fg_release_authority.execution_attestations"
                        " ORDER BY receipt_sequence"
                    )
                )
            )
    finally:
        eng.dispose()


def _authority_state(g: AGov) -> dict[str, Any]:
    """Every authority the retain operation must leave untouched."""
    eng = create_engine(g.cl.su(g.db), poolclass=NullPool, future=True)
    try:
        with eng.connect() as c:
            state: dict[str, Any] = {
                t: c.execute(
                    text(
                        f"SELECT md5(coalesce(string_agg(x::text, '|' ORDER BY x::text), ''))"
                        f" FROM fg_release_authority.{t} x"
                    )
                ).scalar()
                for t in ("releases", "receipts", "revocations", "trust_policies")
            }
            state["execution_attestations"] = c.execute(
                text("SELECT count(*) FROM fg_release_authority.execution_attestations")
            ).scalar()
            state["schema_migrations"] = c.execute(
                text("SELECT count(*) FROM schema_migrations")
            ).scalar()
    finally:
        eng.dispose()
    state["register_head"] = g.register.head(g.database_id)
    state["register_security"] = g.register.security_state(g.database_id)
    state["anchor_records"] = [r.digest for r in g.records()]
    return state


def _retain(g: AGov, doc: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    with g.migrations():
        return run(
            [
                "--retain-execution-attestation",
                "--execution-attestation",
                g.file("exec-att.json", doc),
            ],
            g.env(),
            g.auth(),
        )


def _export(g: AGov) -> dict[str, Any]:
    with g.migrations():
        code, ev = run(["--export-receipts"], g.env(), g.auth())
    assert code == 0, ev
    return ev


def test_successful_execution_retains_a_verified_attestation(agov: AGov) -> None:
    code, ev = agov.release_next()
    assert code == 0, ev
    assert ev["execution_authentication"] == "attested"
    assert ev["execution_evidence_retention"] == "retained"
    doc = ev["execution_attestation"]
    rows = _rows(agov)
    assert [r[0] for r in rows] == [1, 2]  # the bootstrap execution too
    seq, rd, ad, rel, att, dbid, stored = rows[1]
    assert (rd, rel, att, dbid) == (
        ev["receipt_digest"],
        ev["release_id"],
        ev["attempt_id"],
        agov.database_id,
    )
    assert ad == rp.parse_envelope(doc, rp.EXECUTION_ATTESTATION).digest
    assert dict(stored) == doc
    led = _ledger(agov)
    assert led.attestation_store == "present"
    assert {r.execution_evidence for r in led.receipts.values()} == {"attested"}
    a = _consistent(agov)
    assert "execution_attestations_verified_historical_only" in a.limitations
    assert "unattested_ledger_receipts_present" not in a.limitations
    assert "execution_attestations_not_retained_in_ledger" not in a.limitations
    st = _status(agov)
    assert st["execution_attestations"] == {
        "store": "present",
        "receipts": 2,
        "retained": 2,
        "unattested": 0,
    }
    # independently verifiable offline from the export alone
    ex = _export(agov)
    verdict = rp.verify_receipt_chain(
        ex["receipts"],
        policy_chain=[agov.policy],
        pinned_root_fingerprints=frozenset({agov.trust.root.fingerprint}),
        attestations=ex["execution_attestations"],
    )
    assert verdict["claims"]["execution_authentication"] == "2/2 receipts attested"
    assert verdict["claims"]["current_authority"].startswith("not_established")


def test_attestation_persistence_failure_is_explicit_and_recoverable(
    agov: AGov, monkeypatch: pytest.MonkeyPatch
) -> None:
    import api.schema_migrator as sm

    real = sm._insert_attestation

    def lost(*a: Any, **k: Any) -> str:
        raise RuntimeError("connection lost")

    monkeypatch.setattr(sm, "_insert_attestation", lost)
    code, ev = agov.release_next()
    assert (code, ev["code"], ev.get("detail")) == (
        7,
        "execution_attestation_not_retained",
        "persistence_failed",
    ), ev
    assert ev["result"] == "committed"
    assert ev["execution_authentication"] == "attested"
    assert ev["execution_evidence_retention"] == "failed"
    agov.applied.append(NEXT)  # the execution committed and was finalized
    monkeypatch.setattr(sm, "_insert_attestation", real)
    assert [r[0] for r in _rows(agov)] == [1]
    led = _ledger(agov)
    assert led.receipts[2].execution_evidence == "unattested"  # never implied
    a = _consistent(agov)  # continuity is unaffected: register and anchor agree
    assert "unattested_ledger_receipts_present" in a.limitations
    doc = ev["execution_attestation"]
    before = _authority_state(agov)
    code, rv = _retain(agov, doc)
    assert (code, rv["execution_evidence_retention"]) == (0, "retained"), rv
    # authority boundary: exactly one evidence row; nothing else changes
    after = _authority_state(agov)
    assert (
        after.pop("execution_attestations") == before.pop("execution_attestations") + 1
    )
    assert after == before
    code, rv = _retain(agov, doc)  # idempotent
    assert (code, rv["execution_evidence_retention"]) == (0, "already_retained"), rv
    assert [r[0] for r in _rows(agov)] == [1, 2]
    assert _ledger(agov).receipts[2].execution_evidence == "attested"


def test_conflicting_or_forged_attestations_are_never_retained(agov: AGov) -> None:
    code, ev = agov.release_next()
    assert code == 0, ev
    doc = ev["execution_attestation"]
    before = _rows(agov)
    payload = dict(doc["payload"])
    # a second, validly signed attestation for the same receipt: conflict
    later = dict(
        payload,
        issued_at=rp.utc(_parse_ts(payload["issued_at"]) + timedelta(seconds=5)),
    )
    other = sign(rp.EXECUTION_ATTESTATION, later, agov.trust.executor)
    code, rv = _retain(agov, other)
    assert (code, rv["code"]) == (7, "execution_attestation_conflict"), rv
    # each layer refuses the conflict on its own: the canonical verifier...
    eng = create_engine(agov.cl.su(agov.db), poolclass=NullPool, future=True)
    try:
        with eng.connect() as c:
            led = rc.verified_ledger(
                c,
                pinned_root_fingerprints=frozenset({agov.trust.root.fingerprint}),
                environment=agov.trust.environment,
                candidate_attestations={ev["receipt_digest"]: other},
            )
            assert led == ra.LedgerEvidenceInvalid("execution_attestation_conflict")
            # ...and the insert, which never overwrites a retained document
            import api.schema_migrator as sm

            with pytest.raises(sm.MigratorRefusal) as exc:
                sm._insert_attestation(
                    c,
                    rp.parse_envelope(other, rp.EXECUTION_ATTESTATION),
                    other,
                    ev["receipt_digest"],
                )
            assert exc.value.code == "execution_attestation_conflict"
            c.rollback()
    finally:
        eng.dispose()
    # signed long after the execution it claims to witness (a back-fill)
    late = dict(
        payload,
        issued_at=rp.utc(_parse_ts(payload["issued_at"]) + timedelta(days=2)),
    )
    code, rv = _retain(agov, sign(rp.EXECUTION_ATTESTATION, late, agov.trust.executor))
    assert (code, rv["code"]) == (6, "execution_attestation_untimely"), rv
    # or dated before the execution finished (beyond the policy clock skew)
    early = dict(
        payload,
        issued_at=rp.utc(_parse_ts(payload["issued_at"]) - timedelta(hours=1)),
    )
    code, rv = _retain(agov, sign(rp.EXECUTION_ATTESTATION, early, agov.trust.executor))
    assert (code, rv["code"]) == (6, "execution_attestation_untimely"), rv
    # signed by a key without the execution_attest purpose
    code, rv = _retain(
        agov, sign(rp.EXECUTION_ATTESTATION, payload, agov.trust.approver)
    )
    assert code == 6 and rv["code"] in (
        "signer_purpose_mismatch",
        "signer_untrusted",
    ), rv
    # an execution claim that differs from the ledger receipt
    lie = dict(payload, outcome="failed")
    code, rv = _retain(agov, sign(rp.EXECUTION_ATTESTATION, lie, agov.trust.executor))
    assert (code, rv["code"]) == (6, "execution_attestation_mismatch"), rv
    # a receipt the ledger does not hold
    ghost = dict(payload, receipt_digest="sha256:" + "a" * 64)
    code, rv = _retain(agov, sign(rp.EXECUTION_ATTESTATION, ghost, agov.trust.executor))
    assert (code, rv["code"]) == (6, "ledger_attestation_orphaned"), rv
    assert _rows(agov) == before
    # historical evidence never authorizes a new execution
    with agov.migrations(NEXT):
        code, rv = run(
            [
                "--apply",
                "--authorization",
                agov.file("x.json", doc),
                "--attestation",
                agov.file("y.json", doc),
            ],
            agov.env(),
            agov.auth(),
        )
    assert code != 0 and rv["result"] == "refused", rv


def test_unavailable_attestor_is_classified_unattested(agov: AGov) -> None:
    agov.attest = False
    code, ev = agov.release_next()
    assert code == 0, ev
    assert ev["execution_authentication"] == "unsigned"
    assert "execution_evidence_retention" not in ev
    led = _ledger(agov)
    assert led.receipts[1].execution_evidence == "attested"
    assert led.receipts[2].execution_evidence == "unattested"
    assert "unattested_ledger_receipts_present" in _consistent(agov).limitations
    assert _status(agov)["execution_attestations"]["unattested"] == 1


@contextlib.contextmanager
def _artifact_without_0219(world: dict[str, Any]) -> Iterator[None]:
    """An artifact whose migration head is 0218: 0219 and every later
    migration are held back, so the upgrade below applies them in order."""
    mig: Path = world["mig"]
    later = sorted(
        f for f in mig.glob("*.sql") if f.name[:4].isdigit() and f.name[:4] >= "0219"
    )
    assert later and later[0].name.startswith("0219_")
    held = world["base"] / "held-0219"
    held.mkdir(exist_ok=True)
    for f in later:
        f.rename(held / f.name)
    try:
        yield
    finally:
        for f in later:
            (held / f.name).rename(mig / f.name)


def test_history_before_0219_stays_classified_after_upgrade(world, tmp_path) -> None:
    with _artifact_without_0219(world):
        g = anchored_bootstrap(world, tmp_path, attest=False)
        led = _ledger(g)
        assert led.attestation_store == "absent"
        assert (
            "execution_attestations_not_retained_in_ledger"
            in _consistent(g).limitations
        )
        assert _status(g)["execution_attestations"]["store"] == "absent"
        # a valid attestation cannot be retained before 0219 exists: refused,
        # never silently dropped
        ex = _export(g)
        assert ex["execution_attestation_store"] == "absent"
        r1 = ex["receipts"][0]
        doc = sign(
            rp.EXECUTION_ATTESTATION,
            rp.execution_attestation_payload(
                r1["receipt"],
                r1["receipt_digest"],
                executor={"identity": "synthetic-migrator", "run_id": "run-1"},
                issued_at=_parse_ts(r1["receipt"]["finished_at"]),
            ),
            g.trust.executor,
        )
        code, rv = _retain(g, doc)
        assert (code, rv["code"], rv.get("detail")) == (
            6,
            "execution_attestation_not_retained",
            "store_absent",
        ), rv
    # the next governed release applies 0219 and retains its own attestation;
    # the earlier execution keeps no attestation and is never back-filled
    g.attest = True
    code, ev = g.release_next()
    assert code == 0 and "0219" in ev["applied"], ev
    assert ev["execution_evidence_retention"] == "retained"
    led = _ledger(g)
    assert led.attestation_store == "present"
    assert led.receipts[1].execution_evidence == "unattested"
    assert led.receipts[2].execution_evidence == "attested"
    assert "unattested_ledger_receipts_present" in _consistent(g).limitations


def test_execution_key_revoked_after_issuance_keeps_history_authentic(
    agov: AGov,
) -> None:
    code, ev = agov.release_next()
    assert code == 0, ev
    time.sleep(2)  # the revocation takes effect strictly after the attestation
    t = rp.utc(
        _parse_ts(ev["execution_attestation"]["payload"]["issued_at"])
        + timedelta(seconds=1)
    )
    with agov.migrations():
        code, rv = agov.revoke(
            agov.trust.revocation(
                kind="signer",
                subject=agov.trust.executor.key_id,
                database_id=agov.database_id,
                issued_at=t,
                effective_at=t,
            )
        )
    assert code == 0, rv
    led = _ledger(agov)  # was LedgerEvidenceInvalid before the D8 correction
    assert led.receipts[2].execution_evidence == "attested"
    ex = _export(agov)
    with agov.migrations():
        st = agov.status()
    assert st["receipt_head"]["sequence"] == 2
    eng = create_engine(agov.cl.su(agov.db), poolclass=NullPool, future=True)
    try:
        with eng.connect() as c:
            revs = [
                dict(r[0])
                for r in c.execute(
                    text("SELECT document FROM fg_release_authority.revocations")
                )
            ]
    finally:
        eng.dispose()
    verdict = rp.verify_receipt_chain(
        ex["receipts"],
        policy_chain=[agov.policy],
        pinned_root_fingerprints=frozenset({agov.trust.root.fingerprint}),
        revocations=revs,
        attestations=ex["execution_attestations"],
    )
    assert any(
        s.endswith(":execution_attest")
        for s in verdict["claims"]["signers_revoked_since_issuance"]
    ), verdict["claims"]


def test_execution_key_rotated_out_keeps_history_authentic(agov: AGov) -> None:
    code, ev = agov.release_next()
    assert code == 0, ev
    with agov.migrations():
        code, ev = _rotate(
            agov, drop="executor-1", add=("executor-2", "execution_attest")
        )
    # the rotation commits; its own receipt binds policy 2, which no longer
    # lists the attestor's key, so that attestation fails explicitly
    assert (code, ev["code"], ev["result"]) == (
        7,
        "execution_attestation_failed",
        "committed",
    ), ev
    assert ev["execution_authentication"] == "failed"
    # history attested under policy 1 stays authentic after the rotation
    led = _ledger(agov)
    assert [led.receipts[i].execution_evidence for i in (1, 2, 3)] == [
        "attested",
        "attested",
        "unattested",
    ]
    assert "unattested_ledger_receipts_present" in _consistent(agov).limitations


def test_ledger_rejects_unbound_or_mutated_attestation_rows(agov: AGov) -> None:
    rows = _rows(agov)
    assert len(rows) == 1
    doc = dict(rows[0][6])
    other = str(uuid.uuid4())
    doc["payload"] = dict(doc["payload"], attempt_id=other)
    eng = create_engine(agov.cl.su(agov.db), poolclass=NullPool, future=True)
    try:
        for sql, params, state in (
            (  # describes a different attempt than the receipt it references
                "INSERT INTO fg_release_authority.execution_attestations"
                " (receipt_digest, receipt_sequence, release_id, attempt_id,"
                " database_id, attestation_digest, evidence_version, document)"
                " VALUES (:d, 1, CAST(:r AS uuid), CAST(:a AS uuid), :db, :ad, 1,"
                " CAST(:doc AS jsonb))",
                {
                    "d": rows[0][1],
                    "r": rows[0][3],
                    "a": other,
                    "db": rows[0][5],
                    "ad": "sha256:" + "b" * 64,
                    "doc": json.dumps(doc),
                },
                "23514",
            ),
            (
                "UPDATE fg_release_authority.execution_attestations SET evidence_version = 1",
                {},
                "42501",
            ),
            ("DELETE FROM fg_release_authority.execution_attestations", {}, "42501"),
            ("TRUNCATE fg_release_authority.execution_attestations", {}, "42501"),
        ):
            with eng.connect() as c:  # even the owning superuser is refused
                with pytest.raises(Exception) as exc:
                    c.execute(text(sql), params)
                assert getattr(exc.value.orig, "sqlstate", None) == state, sql  # type: ignore[attr-defined]
    finally:
        eng.dispose()
    rt = create_engine(agov.cl.rt(agov.db), poolclass=NullPool, future=True)
    try:
        with rt.connect() as c, pytest.raises(Exception) as exc:
            c.exec_driver_sql(
                "SELECT 1 FROM fg_release_authority.execution_attestations"
            )
        assert getattr(exc.value.orig, "sqlstate", None) == "42501"  # type: ignore[attr-defined]
    finally:
        rt.dispose()
    assert _rows(agov) == rows


def test_execution_key_revoked_before_issuance_invalidates_the_ledger(
    agov: AGov,
) -> None:
    """The historical rule's other side: an attestation signed by a key that
    was already revoked when it signed is invalid evidence (fail closed)."""
    code, ev = agov.release_next()
    assert code == 0, ev
    t = rp.utc(
        _parse_ts(ev["execution_attestation"]["payload"]["issued_at"])
        - timedelta(seconds=30)
    )
    with agov.migrations():
        code, rv = agov.revoke(
            agov.trust.revocation(
                kind="signer",
                subject=agov.trust.executor.key_id,
                database_id=agov.database_id,
                issued_at=t,
                effective_at=t,
            )
        )
    assert code == 0, rv
    eng = create_engine(agov.cl.su(agov.db), poolclass=NullPool, future=True)
    try:
        with eng.connect() as c:
            led = rc.verified_ledger(
                c,
                pinned_root_fingerprints=frozenset({agov.trust.root.fingerprint}),
                environment=agov.trust.environment,
            )
    finally:
        eng.dispose()
    assert isinstance(led, ra.LedgerEvidenceInvalid), led
    a = agov.assess()
    assert a.decision != ra.CONSISTENT


def test_anchor_refusal_decides_the_exit_when_attestation_also_fails(
    agov: AGov, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Finalize anchoring and the attestation both fail after commit: the
    continuity refusal decides the exit (reconcile is required) and the
    attestation outcome stays explicit in the evidence."""
    import api.schema_migrator as sm

    real, calls = sm._anchor_after, []

    def anchor_after(*a: Any, **k: Any) -> Any:
        calls.append(1)
        if len(calls) == 2:  # 1: reservation (before execution), 2: finalize
            raise sm.MigratorRefusal(sm.EXIT_RECOVERY, "anchor_record_failed")
        return real(*a, **k)

    monkeypatch.setattr(sm, "_anchor_after", anchor_after)
    with agov.migrations(NEXT):
        appr, att, _ = agov.release()
        code, ev = agov.apply(
            appr,
            att,
            auth=agov.auth(
                attestor=SyntheticExecutionAttestor(agov.trust.executor, fail=True)
            ),
        )
    assert (code, ev["code"], ev["result"]) == (
        7,
        "anchor_record_failed",
        "committed",
    ), ev
    assert ev["execution_attestation_code"] == "execution_attestation_failed"
    assert ev["execution_authentication"] == "failed"


# Key material listed under two ids (an alias, or a rotation that relabels a
# key). Revocation applies to the id AND to the material; the material's
# revocation time is the EARLIEST revocation of any id that listed it.


def _aliased(world: dict[str, Any], tmp: Path) -> AGov:
    from tests.release_authority_support import Key

    trust = Trust()
    alias = Key("executor-alias", private=trust.executor.private)
    assert alias.fingerprint == trust.executor.fingerprint
    return anchored_bootstrap(
        world,
        tmp,
        trust=trust,
        extra_signers=[trust.signer(alias, "execution_attest")],
    )


def _revoke_signer(g: AGov, subject: str, at: datetime) -> None:
    t = rp.utc(at)
    with g.migrations():
        code, rv = g.revoke(
            g.trust.revocation(
                kind="signer",
                subject=subject,
                database_id=g.database_id,
                issued_at=t,
                effective_at=t,
            )
        )
    assert code == 0, (subject, rv.get("code"), rv.get("detail"))


def _ledger_verdict(g: AGov) -> Any:
    eng = create_engine(g.cl.su(g.db), poolclass=NullPool, future=True)
    try:
        with eng.connect() as c:
            return rc.verified_ledger(
                c,
                pinned_root_fingerprints=frozenset({g.trust.root.fingerprint}),
                environment=g.trust.environment,
            )
    finally:
        eng.dispose()


def test_material_revoked_under_an_alias_before_issuance_invalidates(
    world, tmp_path
) -> None:
    """The alias holding the executor's key material is revoked BEFORE the
    attestation was signed; the executor id itself only after. The material
    was revoked at issuance, so the attestation is invalid evidence. (The
    revoked-material map kept the LATEST revocation time per fingerprint, so
    this was accepted.)"""
    g = _aliased(world, tmp_path)
    code, ev = g.release_next()
    assert code == 0, ev
    issued = _parse_ts(ev["execution_attestation"]["payload"]["issued_at"])
    time.sleep(2)
    # recorded in the opposite order to their effective times: the later one
    # first (history stays valid), then the backdated one (admitted because
    # the ledger was valid before it); verification reads them by effective_at
    _revoke_signer(g, g.trust.executor.key_id, issued + timedelta(seconds=1))
    assert isinstance(_ledger_verdict(g), ra.VerifiedLedger)
    _revoke_signer(g, "executor-alias", issued - timedelta(seconds=30))
    assert isinstance(_ledger_verdict(g), ra.LedgerEvidenceInvalid)


def test_executor_id_revoked_before_issuance_is_refused_by_both_checks(
    world, tmp_path
) -> None:
    """The executor id is revoked before issuance and the alias of the same
    material after. Both revocation checks must refuse the attestation on
    their own: the id check, and the material check at the earliest time
    (mutation C02 removes the id check)."""
    g = _aliased(world, tmp_path)
    code, ev = g.release_next()
    assert code == 0, ev
    issued = _parse_ts(ev["execution_attestation"]["payload"]["issued_at"])
    time.sleep(2)
    _revoke_signer(g, "executor-alias", issued + timedelta(seconds=1))
    assert isinstance(_ledger_verdict(g), ra.VerifiedLedger)
    _revoke_signer(g, g.trust.executor.key_id, issued - timedelta(seconds=30))
    assert isinstance(_ledger_verdict(g), ra.LedgerEvidenceInvalid)
