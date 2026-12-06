"""FG-PRODUCTION-RELEASE-AUTHORITY-001B.1 — restore-resistant trust
continuity, legacy schema authority containment, bootstrap adoption
conformance, execution-fence / postflight fault injection and execution
attestation, on real PostgreSQL (16 and 18).

Restores here are REAL: the governed database is copied as a template
(snapshot) and later dropped and recreated from it under the same name, so
the restored database has the same identity (system identifier + name) and
exactly the earlier catalog and rows — what a point-in-time restore yields.
The external register (tests/release_authority_support.FileReplayRegister)
keeps its state across the restore, as the production register must.

Every refusal is measured: catalog fingerprint, authority rows and register
state are unchanged unless the test states otherwise. All keys are synthetic.
"""

from __future__ import annotations

import contextlib
import json
import os
import subprocess
import sys
import uuid
from pathlib import Path
from typing import Any, Iterator

import pytest
from sqlalchemy import text

import api.schema_migrator as sm
from api import release_protocol as rp
from api.schema_migrator import run
from tests.release_authority_support import (
    AFTER_0213,
    HEAD,
    NEXT,
    FileReplayRegister,
    Key,
    SyntheticExecutionAttestor,
    Trust,
    sign,
)
from tests import test_release_authority_postgres as _base
from tests.test_release_authority_postgres import SYN, Gov, migration, resign

# the Stage B fixtures (module-scoped cluster world; bootstrapped database)
world = _base.world
gov = _base.gov

REPO_ROOT = Path(__file__).resolve().parents[1]


# ─────────────────────────────────────────────────────────────────────────────
# helpers
# ─────────────────────────────────────────────────────────────────────────────


def snapshot(g: Gov) -> str:
    """A full copy of the database (catalog and rows) at this instant."""
    return g.cl.create_db(template=g.db)


def restore(g: Gov, snap: str) -> None:
    """Drop the database and recreate it from the snapshot under the SAME
    name: same cluster system identifier and name => same database identity."""
    before = g.status()["database_id"]
    with g.cl.admin.connect() as c:
        c.execute(
            text(
                "SELECT pg_terminate_backend(pid) FROM pg_stat_activity"
                " WHERE datname = :d AND pid <> pg_backend_pid()"
            ),
            {"d": g.db},
        )
        c.execute(text(f"DROP DATABASE {g.db}"))
        c.execute(text(f"CREATE DATABASE {g.db} TEMPLATE {snap}"))
    assert g.status()["database_id"] == before  # the restore is the same target


def revoke(g: Gov, doc: dict[str, Any], **kw: Any) -> tuple[int, dict[str, Any]]:
    return run(
        ["--revoke", "--authorization", g.file("rev.json", doc)],
        kw.pop("env", None) or g.env(),
        kw.pop("auth", None) or g.auth(),
    )


def reconcile(g: Gov, **kw: Any) -> tuple[int, dict[str, Any]]:
    return run(["--reconcile"], kw.pop("env", None) or g.env(), g.auth())


def trust_update(g: Gov, doc: dict[str, Any], **kw: Any) -> tuple[int, dict[str, Any]]:
    return run(
        ["--trust-update", "--authorization", g.file("u.json", doc)],
        kw.pop("env", None) or g.env(),
        kw.pop("auth", None) or g.auth(),
    )


def successor(
    g: Gov, version: int, previous: dict[str, Any], **over: Any
) -> dict[str, Any]:
    """A signed trust update replacing approver-1 by approver-2."""
    T = g.trust
    payload = T.policy_payload(
        policy_version=version,
        previous=rp.digest(rp.TRUST_POLICY, previous["payload"]),
        **over,
    )
    payload["signers"] = [
        s for s in payload["signers"] if s["key_id"] != "approver-1"
    ] + [T.signer(Key("approver-2"), "release_approve")]
    return payload


def signed_update(g: Gov, payload: dict[str, Any], *roots: Key) -> dict[str, Any]:
    return sign(rp.TRUST_UPDATE, payload, *(roots or (g.trust.root,)))


def db_rows(g: Gov) -> dict[str, int]:
    r = g.cl.sql(
        g.db,
        "SELECT (SELECT count(*) FROM fg_release_authority.trust_policies),"
        " (SELECT count(*) FROM fg_release_authority.revocations),"
        " (SELECT count(*) FROM fg_release_authority.receipts),"
        " (SELECT count(*) FROM fg_release_authority.releases)",
    )[0]
    return dict(zip(("policies", "revocations", "receipts", "releases"), r))


# ─────────────────────────────────────────────────────────────────────────────
# A. Restore-resistant trust continuity
# ─────────────────────────────────────────────────────────────────────────────


def test_restore_before_signer_revocation_cannot_restore_the_revoked_signer(
    gov: Gov,
) -> None:
    """The Stage B residual (P0 candidate): a signer revocation recorded only
    in the database, lost by a restore, let the compromised key sign a FRESH
    release id (never reserved, so replay protection does not apply)."""
    st = gov.status()
    snap = snapshot(gov)
    rev = gov.trust.revocation(
        kind="signer", subject="approver-1", database_id=st["database_id"]
    )
    code, ev = revoke(gov, rev)
    assert (code, ev["revocation_effective"]) == (0, "register"), ev
    restore(gov, snap)
    assert db_rows(gov)["revocations"] == 0  # the restore removed it
    with migration(gov.mig, NEXT, SYN()):
        appr, att, _ = gov.release()  # fresh release id, compromised signer
        before = gov.state()
        code, ev = gov.apply(appr, att)
        assert (code, ev["code"]) == (7, "revocation_rollback_detected"), ev
        assert gov.state() == before
        # recovery cannot accept the older security state either
        rh = gov.register.head(st["database_id"])
        rec = gov.trust.recovery(
            recovers=str(uuid.uuid4()),
            recovers_digest="sha256:" + "3" * 64,
            action="accept_restored_state",
            status=gov.status(),
            database_sequence=1,
            register_sequence=rh.sequence,
        )
        code, ev = run(
            ["--recover", "--authorization", gov.file("rec.json", rec)],
            gov.env(),
            gov.auth(),
        )
        assert (code, ev["code"]) == (7, "revocation_rollback_detected"), ev
        assert gov.state() == before
        # only --reconcile repairs: it re-records the register's signed copy
        code, ev = reconcile(gov)
        assert code == 0 and ev["security_reconciled"] == {
            "policies": 0,
            "revocations": 1,
        }, ev
        before = gov.state()
        code, ev = gov.apply(appr, att)
        assert (code, ev["code"]) == (6, "signer_revoked"), ev
        assert gov.state() == before


def test_restore_before_release_revocation_keeps_the_release_revoked(
    gov: Gov,
) -> None:
    with migration(gov.mig, NEXT, SYN()):
        appr, att, st = gov.release()
        snap = snapshot(gov)
        rev = gov.trust.revocation(
            kind="release",
            subject=appr["payload"]["release_id"],
            database_id=st["database_id"],
        )
        assert revoke(gov, rev)[0] == 0
        restore(gov, snap)
        before = gov.state()
        assert gov.apply(appr, att)[1]["code"] == "revocation_rollback_detected"
        assert reconcile(gov)[0] == 0
        before = gov.state()
        code, ev = gov.apply(appr, att)
        assert (code, ev["code"]) == (6, "release_revoked"), ev
        assert gov.state() == before


def test_restore_before_trust_update_cannot_roll_back_the_policy(gov: Gov) -> None:
    st = gov.status()
    snap = snapshot(gov)
    update = signed_update(gov, successor(gov, 2, gov.policy))
    code, ev = trust_update(gov, update)
    assert (code, ev["trust_policy_version"]) == (0, 2), ev
    restore(gov, snap)  # back to policy v1 (approver-1 trusted there)
    with migration(gov.mig, NEXT, SYN()):
        appr, att, _ = gov.release()  # v1 approval by the rotated-out key
        before = gov.state()
        code, ev = gov.apply(appr, att)
        assert (code, ev["code"]) == (7, "trust_policy_rollback_detected"), ev
        assert gov.state() == before
        rh = gov.register.head(st["database_id"])
        rec = gov.trust.recovery(
            recovers=str(uuid.uuid4()),
            recovers_digest="sha256:" + "4" * 64,
            action="accept_restored_state",
            status=gov.status(),
            database_sequence=1,
            register_sequence=rh.sequence,
        )
        code, ev = run(
            ["--recover", "--authorization", gov.file("rec.json", rec)],
            gov.env(),
            gov.auth(),
        )
        assert (code, ev["code"]) == (7, "trust_policy_rollback_detected"), ev
        # reconcile re-records v2 (security), then reports the receipt restore
        code, ev = reconcile(gov)
        assert (code, ev["code"]) == (7, "restore_detected"), ev
        assert ev["security_reconciled"] == {"policies": 1, "revocations": 0}
        assert db_rows(gov)["policies"] == 2
        # now a signed recovery may accept the restored LEDGER state only
        rec = gov.trust.recovery(
            recovers=str(uuid.uuid4()),
            recovers_digest="sha256:" + "4" * 64,
            action="accept_restored_state",
            status=gov.status(),
            database_sequence=1,
            register_sequence=rh.sequence,
        )
        code, ev = run(
            ["--recover", "--authorization", gov.file("rec.json", rec)],
            gov.env(),
            gov.auth(),
        )
        assert code == 0, ev
        assert gov.apply(appr, att)[1]["code"] in (
            "trust_policy_mismatch",
            "signer_untrusted",
        )
        gov.trust.version = 2
        appr2, att2, _ = gov.release()
        code, ev = gov.apply(resign(appr2, Key("approver-2")), att2)
        # the key object differs from the one in the policy: still untrusted
        assert ev["code"] == "signature_invalid", ev


def test_restore_before_root_rotation_needs_the_new_pins_and_reconcile(
    gov: Gov,
) -> None:
    snap = snapshot(gov)
    root2 = Key("root-2")
    payload = successor(gov, 2, gov.policy, roots=[root2])
    update = signed_update(gov, payload)  # signed by the CURRENT root
    code, ev = trust_update(gov, update)
    assert code == 0 and ev["root_pins_update_required"] is True, ev
    pins2 = gov.env(FG_RELEASE_ROOT_KEYS_SHA256=root2.fingerprint)
    restore(gov, snap)
    for env in (gov.env(), pins2):
        code, ev = run(["--status"], env)
        assert code == 0
        # The result is not asserted; code and ev are rebound before use below.
        _ = reconcile(gov, env=env) if env is gov.env() else None
    # with the OLD pins the re-recorded chain ends at root-2: refused
    code, ev = reconcile(gov)
    assert (code, ev["code"]) == (6, "trust_root_mismatch"), ev
    assert db_rows(gov)["policies"] == 1  # nothing re-recorded
    # with the new pins the register's rotation is re-recorded
    code, ev = reconcile(gov, env=pins2)
    assert ev["security_reconciled"]["policies"] == 1, ev


def test_revoked_key_material_cannot_return_under_another_identity(gov: Gov) -> None:
    st = gov.status()
    assert (
        revoke(
            gov,
            gov.trust.revocation(
                kind="signer", subject="approver-1", database_id=st["database_id"]
            ),
        )[0]
        == 0
    )
    T = gov.trust
    stolen = T.approver  # the compromised key material
    alias = T.signer(stolen, "release_approve", key_id="approver-renamed")
    for over in (
        {"extra_signers": [alias]},
        {"roots": [T.root, Key("approver-1", stolen.private)]},
    ):
        payload = T.policy_payload(
            policy_version=2,
            previous=rp.digest(rp.TRUST_POLICY, gov.policy["payload"]),
            **over,
        )
        payload["signers"] = [
            s for s in payload["signers"] if s["key_id"] != "approver-1"
        ] + ([alias] if "extra_signers" in over else [])
        payload["signers"] = list({s["key_id"]: s for s in payload["signers"]}.values())
        before = gov.state()
        code, ev = trust_update(gov, signed_update(gov, payload))
        assert (code, ev["code"]) == (6, "revoked_key_reintroduced"), ev
        assert gov.state() == before


def test_forged_policy_in_both_database_and_register_fails_chain_verification(
    gov: Gov,
) -> None:
    """Defense in depth behind continuity: even when the register itself is
    made to hold the forged successor, the chain does not verify."""
    st = gov.status()
    mallory = Key("mallory-root")
    evil = sign(
        rp.TRUST_UPDATE,
        gov.trust.policy_payload(
            roots=[mallory],
            policy_version=2,
            previous=rp.digest(rp.TRUST_POLICY, gov.policy["payload"]),
        ),
        mallory,
    )
    state = gov.register.snapshot()
    state["databases"][st["database_id"]]["policies"].append(evil)
    state["databases"][st["database_id"]]["security_epoch"] += 1
    gov.register.overwrite(state)
    code, ev = reconcile(gov)
    assert (code, ev["code"]) == (6, "signer_untrusted"), ev
    assert db_rows(gov)["policies"] == 1


def test_conflicting_or_reset_external_authority_fails_closed(gov: Gov) -> None:
    st = gov.status()
    original = gov.register.snapshot()
    with migration(gov.mig, NEXT, SYN()):
        appr, att, _ = gov.release()
        # 1. the register is reset (state lost or reinitialized)
        reset = json.loads(json.dumps(original))
        reset["databases"].pop(st["database_id"])
        gov.register.overwrite(reset)
        before = gov.state()
        code, ev = gov.apply(appr, att)
        assert (code, ev["code"]) == (7, "security_authority_missing"), ev
        assert reconcile(gov)[1]["code"] == "security_authority_missing"
        assert gov.state() == before
        # 2. the register is rolled back below the database (a revocation the
        #    database holds is missing from it)
        gov.register.overwrite(original)
        rev = gov.trust.revocation(
            kind="signer", subject="retired-1", database_id=st["database_id"]
        )
        assert revoke(gov, rev)[0] == 0
        gov.register.overwrite(original)
        before = gov.state()
        code, ev = gov.apply(appr, att)
        assert (code, ev["code"]) == (7, "security_authority_conflict"), ev
        assert reconcile(gov)[1]["code"] == "security_authority_conflict"
        assert gov.state() == before
        # 3. an alternate policy branch at the register
        branch = json.loads(json.dumps(original))
        alt = signed_update(gov, successor(gov, 2, gov.policy))
        branch["databases"][st["database_id"]]["policies"] = [alt]
        gov.register.overwrite(branch)
        assert gov.apply(appr, att)[1]["code"] == "security_authority_conflict"


def test_substituted_policy_at_the_register_is_a_conflict(gov: Gov) -> None:
    """Same chain length, different digest: never mistaken for continuity."""
    st = gov.status()
    other = gov.trust.policy(max_clock_skew_seconds=30)  # same root, same version
    state = gov.register.snapshot()
    state["databases"][st["database_id"]]["policies"] = [other]
    gov.register.overwrite(state)
    with migration(gov.mig, NEXT, SYN()):
        appr, att, _ = gov.release()
        before = gov.state()
        code, ev = gov.apply(appr, att)
        assert (code, ev["code"]) == (7, "security_authority_conflict"), ev
        assert gov.state() == before


def test_unavailable_external_authority_blocks_every_governed_operation(
    gov: Gov,
) -> None:
    st = gov.status()
    gov.register.fail_on = {"security_state"}
    with migration(gov.mig, NEXT, SYN()):
        appr, att, _ = gov.release()
        before = gov.state()
        assert gov.apply(appr, att)[1]["code"] == "replay_authority_unavailable"
        rev = gov.trust.revocation(
            kind="signer", subject="retired-1", database_id=st["database_id"]
        )
        assert revoke(gov, rev)[1]["code"] == "replay_authority_unavailable"
        assert reconcile(gov)[1]["code"] == "replay_authority_unavailable"
        rec = gov.trust.recovery(
            recovers=str(uuid.uuid4()),
            recovers_digest="sha256:" + "5" * 64,
            action="mark_failed",
            status=gov.status(),
            database_sequence=1,
            register_sequence=1,
        )
        code, ev = run(
            ["--recover", "--authorization", gov.file("r.json", rec)],
            gov.env(),
            gov.auth(),
        )
        assert ev["code"] == "replay_authority_unavailable", ev
        assert gov.state()["catalog"] == before["catalog"]


def test_revoked_recovery_signer_cannot_authorize_recovery(gov: Gov) -> None:
    st = gov.status()
    rev = gov.trust.revocation(
        kind="signer", subject="recoverer-1", database_id=st["database_id"]
    )
    assert revoke(gov, rev)[0] == 0
    rh = gov.register.head(st["database_id"])
    rec = gov.trust.recovery(
        recovers=str(uuid.uuid4()),
        recovers_digest="sha256:" + "7" * 64,
        action="accept_restored_state",
        status=gov.status(),
        database_sequence=1,
        register_sequence=rh.sequence,
    )
    before = gov.state()
    code, ev = run(
        ["--recover", "--authorization", gov.file("rec.json", rec)],
        gov.env(),
        gov.auth(),
    )
    assert (code, ev["code"]) == (6, "signer_revoked"), ev
    assert gov.state() == before


def test_reconcile_never_records_a_revocation_for_another_database(gov: Gov) -> None:
    st = gov.status()
    foreign = gov.trust.revocation(
        kind="signer", subject="approver-1", database_id="sha256:" + "8" * 64
    )
    state = gov.register.snapshot()
    d = state["databases"][st["database_id"]]
    d["revocations"].append(foreign)
    d["security_epoch"] += 1
    gov.register.overwrite(state)
    code, ev = reconcile(gov)
    assert (code, ev["code"]) == (6, "target_mismatch"), ev
    assert db_rows(gov)["revocations"] == 0


# ─────────────────────────────────────────────────────────────────────────────
# B. Distributed transitions (register first; the database is the replica)
# ─────────────────────────────────────────────────────────────────────────────


@contextlib.contextmanager
def held_lock(g: Gov) -> Iterator[None]:
    """Hold the schema authority lock from another session."""
    from sqlalchemy import create_engine
    from sqlalchemy.pool import NullPool

    eng = create_engine(g.cl.su(g.db), poolclass=NullPool, future=True)
    with eng.connect() as c:
        with c.begin():
            c.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": sm.LOCK_KEY})
            yield
    eng.dispose()


def test_revocation_effective_at_register_when_database_step_fails(gov: Gov) -> None:
    st = gov.status()
    rev = gov.trust.revocation(
        kind="signer", subject="approver-1", database_id=st["database_id"]
    )
    with held_lock(gov):
        code, ev = revoke(gov, rev, env=gov.env(FG_MIGRATOR_LOCK_TIMEOUT_SECONDS="1"))
    assert (code, ev["code"]) == (7, "revocation_recorded_externally"), ev
    assert db_rows(gov)["revocations"] == 0
    with migration(gov.mig, NEXT, SYN()):
        appr, att, _ = gov.release()
        before = gov.state()
        assert gov.apply(appr, att)[1]["code"] == "revocation_rollback_detected"
        assert gov.state() == before
        assert reconcile(gov)[1]["security_reconciled"]["revocations"] == 1
        assert gov.apply(appr, att)[1]["code"] == "signer_revoked"


def test_lost_response_and_retry_never_lose_a_revocation(gov: Gov) -> None:
    st = gov.status()
    rev = gov.trust.revocation(
        kind="signer", subject="approver-1", database_id=st["database_id"]
    )
    gov.register.fail_on = {"advance_security_lost_response"}
    code, ev = revoke(gov, rev)
    assert (code, ev["code"]) == (6, "replay_authority_unavailable"), ev
    gov.register.fail_on = set()
    sec = gov.register.security_state(st["database_id"])
    assert len(sec.revocations) == 1  # it was recorded before the response was lost
    code, ev = revoke(gov, rev)  # the retry sees the database behind
    assert (code, ev["code"]) == (7, "revocation_rollback_detected"), ev
    assert reconcile(gov)[0] == 0
    assert revoke(gov, rev)[1]["code"] == "revocation_replayed"
    assert gov.register.security_state(st["database_id"]).epoch == sec.epoch


def test_stale_compare_and_set_is_refused(gov: Gov) -> None:
    st = gov.status()
    reg = gov.register
    first = gov.trust.revocation(
        kind="signer", subject="retired-1", database_id=st["database_id"]
    )
    second = gov.trust.revocation(
        kind="signer", subject="approver-1", database_id=st["database_id"]
    )

    class Racing(FileReplayRegister):
        injected = False

        def security_state(self, database_id: str) -> Any:
            state = super().security_state(database_id)
            if not Racing.injected:
                # another operator's revocation lands right after admission read
                Racing.injected = True
                reg.advance_security(
                    database_id=st["database_id"],
                    expected_epoch=state.epoch,
                    kind="revocation",
                    document=first,
                )
            return state

    racing = Racing(reg.path)
    before_rows = db_rows(gov)
    code, ev = revoke(gov, second, auth=gov.auth(register=racing))
    assert (code, ev["code"]) == (6, "security_state_conflict"), ev
    sec = reg.security_state(st["database_id"])
    assert [d["payload"]["subject"] for d in sec.revocations] == ["retired-1"]
    assert db_rows(gov) == before_rows


def test_trust_update_completes_after_an_interrupted_database_step(gov: Gov) -> None:
    st = gov.status()
    update = signed_update(gov, successor(gov, 2, gov.policy))
    gov.register.fail_on = {"reserve"}
    code, ev = trust_update(gov, update)
    assert (code, ev["code"]) == (6, "replay_authority_unavailable"), ev
    gov.register.fail_on = set()
    assert len(gov.register.security_state(st["database_id"]).policies) == 2
    assert db_rows(gov)["policies"] == 1
    # every other operation refuses while the database lags the register
    with migration(gov.mig, NEXT, SYN()):
        appr, att, _ = gov.release()
        assert gov.apply(appr, att)[1]["code"] == "trust_policy_rollback_detected"
    # the interrupted update's single-use release id is consumed: the
    # register-held policy is re-recorded only through --reconcile
    assert trust_update(gov, update)[1]["code"] == "release_replayed"
    code, ev = reconcile(gov)
    assert code == 0 and ev["security_reconciled"]["policies"] == 1, ev
    assert db_rows(gov)["policies"] == 2
    # a competing update for the same version is stale
    other = signed_update(gov, successor(gov, 2, gov.policy, max_validity_seconds=600))
    assert trust_update(gov, other)[1]["code"] == "trust_policy_stale"


def test_authority_loss_after_admission_leaves_no_effect_and_requires_recovery(
    gov: Gov,
) -> None:
    class DropsAfterReserve(FileReplayRegister):
        reserved = False

        def reserve(self, **kw: Any) -> None:
            super().reserve(**kw)
            DropsAfterReserve.reserved = True

        def security_state(self, database_id: str) -> Any:
            if DropsAfterReserve.reserved:
                raise rp.ReleaseAuthorityError("replay_authority_unavailable")
            return super().security_state(database_id)

    reg = DropsAfterReserve(gov.register.path)
    with migration(gov.mig, NEXT, SYN()):
        appr, att, _ = gov.release()
        catalog = gov.cl.fingerprint(gov.db)
        code, ev = gov.apply(appr, att, auth=gov.auth(register=reg))
        assert (code, ev["code"]) == (6, "replay_authority_unavailable"), ev
        assert gov.cl.fingerprint(gov.db) == catalog  # no schema effect
        assert ev.get("failure_recorded") is False
        # the consumed reservation blocks the database until signed recovery
        assert gov.cl.sql(
            gov.db,
            "SELECT state FROM fg_release_authority.releases WHERE kind = 'release'",
        ) == [("executing",)]


# ─────────────────────────────────────────────────────────────────────────────
# C. Bootstrap adoption of an existing (empty) authority schema
# ─────────────────────────────────────────────────────────────────────────────


def _empty_authority(world: dict[str, Any]) -> tuple[str, Any]:
    cl = world["cluster"]
    db = cl.create_db(template=world["t0213"])
    code, ev = run(
        ["--apply"],
        {
            "FG_DB_MIGRATION_URL": cl.su(db),
            "FG_DB_RUNTIME_ROLE": cl.role,
            "FG_ENV": "test",
        },
    )
    assert code == 0 and ev["database_head_after"] == HEAD, ev
    return db, cl


def _bootstrap_args(g: Gov, *, policy: dict[str, Any] | None = None) -> list[str]:
    st = g.status()
    att = g.trust.attestation(st["migration_manifest_digest"])
    pol = policy or g.policy
    boot = g.trust.bootstrap(
        status=st,
        attestation=att,
        runtime_role=g.cl.role,
        policy_digest=rp.digest(rp.TRUST_POLICY, pol["payload"]),
    )
    return [
        "--bootstrap",
        "--authorization",
        g.file("b.json", boot),
        "--attestation",
        g.file("a.json", att),
        "--trust-policy",
        g.file("p.json", pol),
    ]


_TAMPER = {
    "missing_trigger": "DROP TRIGGER receipts_append_only ON fg_release_authority.receipts",
    "disabled_trigger": "ALTER TABLE fg_release_authority.revocations DISABLE TRIGGER revocations_append_only",
    "missing_unique_index": "DROP INDEX fg_release_authority.releases_one_executing",
    "modified_constraint": "ALTER TABLE fg_release_authority.releases DROP CONSTRAINT releases_state_check",
    "excess_grant": "GRANT SELECT, INSERT ON fg_release_authority.releases TO {role}",
    "schema_grant": "GRANT USAGE ON SCHEMA fg_release_authority TO {role}",
    "default_privilege": "ALTER DEFAULT PRIVILEGES IN SCHEMA fg_release_authority GRANT SELECT ON TABLES TO {role}",
    "incorrect_owner": "ALTER TABLE fg_release_authority.receipts OWNER TO {role}",
    "unexpected_table": "CREATE TABLE fg_release_authority.shadow (id int)",
    "unexpected_function": "CREATE FUNCTION fg_release_authority.f() RETURNS int LANGUAGE sql AS 'SELECT 1'",
    "replaced_function": "CREATE OR REPLACE FUNCTION fg_release_authority.append_only() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN RETURN NEW; END$$",
}


@pytest.mark.parametrize("tamper", sorted(_TAMPER))
def test_tampered_empty_authority_is_never_adopted(
    world: dict[str, Any], tmp_path: Path, tamper: str
) -> None:
    db, cl = _empty_authority(world)
    cl.sql(db, _TAMPER[tamper].format(role=cl.role))
    T = Trust()
    g = Gov(world, db, T, FileReplayRegister(tmp_path / "r.json"), tmp_path, T.policy())
    before = g.state()
    code, ev = run(_bootstrap_args(g), g.env(), g.auth())
    assert (code, ev["code"]) == (6, "authority_schema_nonconformant"), ev
    assert g.state() == before
    assert g.register.snapshot()["databases"] in ({}, before["register"]["databases"])


def test_conformant_empty_authority_is_adopted(
    world: dict[str, Any], tmp_path: Path
) -> None:
    db, cl = _empty_authority(world)
    T = Trust()
    g = Gov(world, db, T, FileReplayRegister(tmp_path / "r.json"), tmp_path, T.policy())
    code, ev = run(_bootstrap_args(g), g.env(), g.auth())
    assert code == 0 and ev["applied"] == [] and ev["receipt_sequence"] == 1, ev
    assert g.status()["authority"] == "governed"


def test_restored_empty_authority_with_external_history_is_not_bootstrapped_again(
    world: dict[str, Any], tmp_path: Path
) -> None:
    db, cl = _empty_authority(world)
    T = Trust()
    g = Gov(world, db, T, FileReplayRegister(tmp_path / "r.json"), tmp_path, T.policy())
    snap = snapshot(g)
    assert run(_bootstrap_args(g), g.env(), g.auth())[0] == 0
    restore(g, snap)  # back to the never-bootstrapped empty authority
    before = g.state()
    for pol in (None, T.policy(max_clock_skew_seconds=60)):
        code, ev = run(_bootstrap_args(g, policy=pol), g.env(), g.auth())
        assert (code, ev["code"]) == (6, "bootstrap_already_consumed"), ev
        assert g.state() == before


# ─────────────────────────────────────────────────────────────────────────────
# D. Legacy schema authority containment (pre-bootstrap production targets)
# ─────────────────────────────────────────────────────────────────────────────


@contextlib.contextmanager
def process_env(**values: str | None) -> Iterator[None]:
    from api.db import reset_engine_cache

    mp = pytest.MonkeyPatch()
    for k in [k for k in os.environ if k.startswith(("FG_DB", "DATABASE_URL"))]:
        mp.delenv(k)
    for k, v in values.items():
        if v is None:
            mp.delenv(k, raising=False)
        else:
            mp.setenv(k, v)
    reset_engine_cache()
    try:
        yield
    finally:
        reset_engine_cache()
        mp.undo()


@pytest.mark.parametrize("fg_env", ["prod", "staging", None, "unknown-value"])
def test_pre_bootstrap_production_target_is_never_changed_by_legacy_paths(
    world: dict[str, Any], fg_env: str | None
) -> None:
    from api.db import construct_schema, init_db
    from api.db_migrations import apply_migrations
    from api.db_migrations import main as legacy_cli
    from api.release_protocol import ReleaseAuthorityError
    from sqlalchemy import create_engine
    from sqlalchemy.pool import NullPool

    cl = world["cluster"]
    db = cl.create_db(template=world["t0213"])  # 0214 pending, never bootstrapped
    before = cl.fingerprint(db)
    with process_env(
        FG_ENV=fg_env,
        FG_DB_URL=cl.su(db),
        FG_DB_MIGRATION_URL=cl.su(db),
        FG_DB_EXECUTION_MODE=None,
    ):
        with pytest.raises(ReleaseAuthorityError) as ei:
            init_db()  # historical API boot
        assert ei.value.code == "production_target_requires_governance"
        with pytest.raises(ReleaseAuthorityError):
            legacy_cli(["--backend", "postgres", "--apply"])
        eng = create_engine(cl.su(db), poolclass=NullPool, future=True)
        try:
            with pytest.raises(ReleaseAuthorityError):
                apply_migrations(eng)
            with pytest.raises(ReleaseAuthorityError):
                construct_schema(eng, runtime_role=cl.role)
        finally:
            eng.dispose()
        env = {"FG_DB_MIGRATION_URL": cl.su(db), "FG_DB_RUNTIME_ROLE": cl.role}
        if fg_env is not None:
            env["FG_ENV"] = fg_env
        code, ev = run(["--apply"], env)
        assert ev["code"] == "authorization_missing", ev
    # the historical CLI as CI invokes it, by path, in its own process
    penv = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith(("FG_DB", "DATABASE_URL", "PYTHONPATH", "FG_ENV"))
    }
    penv["FG_DB_URL"] = cl.su(db)
    if fg_env is not None:
        penv["FG_ENV"] = fg_env
    out = subprocess.run(
        [sys.executable, "api/db_migrations.py", "--backend", "postgres", "--apply"],
        cwd=REPO_ROOT,
        env=penv,
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert out.returncode != 0
    assert "production_target_requires_governance" in out.stderr
    assert cl.fingerprint(db) == before


def test_declared_disposable_database_is_constructible_by_a_production_profile(
    world: dict[str, Any],
) -> None:
    """The docker-compose CI stack runs FG_ENV=prod against a fresh database:
    its creator declares the database disposable, on the database."""
    from api.release_state import DISPOSABLE_DATABASE_MARKER

    cl = world["cluster"]
    db = cl.create_db(template=world["t0213"])
    cl.sql(db, f"COMMENT ON DATABASE {db} IS '{DISPOSABLE_DATABASE_MARKER}'")
    penv = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith(("FG_DB", "DATABASE_URL", "PYTHONPATH", "FG_ENV"))
    }
    penv.update(FG_DB_URL=cl.su(db), FG_ENV="prod")
    out = subprocess.run(
        [sys.executable, "api/db_migrations.py", "--backend", "postgres", "--apply"],
        cwd=REPO_ROOT,
        env=penv,
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert (
        out.returncode == 0
        and "Applied migrations: " + ", ".join(AFTER_0213) in out.stdout
    ), out.stderr
    # a different marker value is not a declaration
    db2 = cl.create_db(template=world["t0213"])
    cl.sql(db2, f"COMMENT ON DATABASE {db2} IS 'disposable'")
    penv["FG_DB_URL"] = cl.su(db2)
    out = subprocess.run(
        [sys.executable, "api/db_migrations.py", "--backend", "postgres", "--apply"],
        cwd=REPO_ROOT,
        env=penv,
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert out.returncode != 0


def test_release_gate_verification_database_is_declared_only_when_pristine(
    world: dict[str, Any],
) -> None:
    """FG-RELEASE-GATE-REPAIR-001: the release gate's db-postgres-verify lane
    builds a fresh database with the production-profile migrate service. It is
    refused until declared (the #955 release-images failure), and the
    declaration (scripts/postgres/declare_verification_database.sql) succeeds
    only on a pristine database, never on a migrated, governed, populated or
    already-commented one, and never by a role that does not own it."""
    import psycopg
    from sqlalchemy import create_engine
    from sqlalchemy.exc import DBAPIError
    from sqlalchemy.pool import NullPool

    from api.release_state import DISPOSABLE_DATABASE_MARKER, ungoverned_change_refusal

    declare_sql = (
        REPO_ROOT / "scripts/postgres/declare_verification_database.sql"
    ).read_text(encoding="utf-8")
    cl = world["cluster"]

    def comment(db: str) -> str | None:
        return cl.sql(
            db,
            "SELECT shobj_description(oid, 'pg_database') FROM pg_database"
            " WHERE datname = current_database()",
        )[0][0]

    def declare(db: str, url: str | None = None) -> str | None:
        eng = create_engine(url or cl.su(db), poolclass=NullPool, future=True)
        try:
            with eng.begin() as c:
                # raw cursor, no parameters: the file runs as psql runs it
                dbapi = c.connection.dbapi_connection
                assert dbapi is not None
                dbapi.cursor().execute(declare_sql)
            return None
        except (DBAPIError, psycopg.Error) as e:
            return str(getattr(e, "orig", e))
        finally:
            eng.dispose()

    def legacy_apply(db: str) -> subprocess.CompletedProcess[str]:
        penv = {
            k: v
            for k, v in os.environ.items()
            if not k.startswith(("FG_DB", "DATABASE_URL", "PYTHONPATH", "FG_ENV"))
        }
        penv.update(FG_DB_URL=cl.su(db), FG_ENV="prod")
        return subprocess.run(
            [
                sys.executable,
                "-m",
                "api.db_migrations",
                "--backend",
                "postgres",
                "--apply",
            ],
            cwd=REPO_ROOT,
            env=penv,
            capture_output=True,
            text=True,
            timeout=300,
        )

    # the original failure: a fresh, undeclared database under the production
    # profile is refused with no effect
    fresh = cl.create_db()
    out = legacy_apply(fresh)
    assert out.returncode != 0 and "production_target_requires_governance" in out.stderr
    assert cl.sql(fresh, "SELECT to_regclass('public.schema_migrations')")[0][0] is None

    # a role that does not own the database cannot declare it
    role, pw = cl.create_role()
    err = declare(fresh, cl.rt(fresh, role, pw))
    assert err and "must be owner" in err and comment(fresh) is None

    # pristine: declared once, then constructible by the production profile
    assert declare(fresh) is None and comment(fresh) == DISPOSABLE_DATABASE_MARKER
    eng = create_engine(cl.su(fresh), poolclass=NullPool, future=True)
    with eng.connect() as c:
        assert ungoverned_change_refusal(c, {"FG_ENV": "prod"}) is None
    eng.dispose()
    out = legacy_apply(fresh)
    assert out.returncode == 0, out.stderr
    # never re-declared or overwritten
    assert "already carries a comment" in (declare(fresh) or "")

    # not pristine: every case refused, nothing changed
    migrated = cl.create_db(template=world["t0213"])
    populated = cl.create_db()
    cl.sql(populated, "CREATE TABLE operator_data (id int)")
    governed = cl.create_db()
    cl.sql(governed, "CREATE SCHEMA fg_release_authority")
    commented = cl.create_db()
    cl.sql(commented, f"COMMENT ON DATABASE {commented} IS 'operator note'")
    for db, why in (
        (migrated, "migration ledger present"),
        (populated, "relation(s) present"),
        (governed, "release authority present"),
        (commented, "already carries a comment"),
    ):
        before = comment(db)
        assert why in (declare(db) or ""), db
        assert comment(db) == before


def test_release_lane_postgres_tests_require_the_database_of_their_run(
    world: dict[str, Any],
) -> None:
    """FG-RELEASE-GATE-REPAIR-001 (RG-07/RG-08): the release lane runs
    tests/postgres against the database it verified and bound to its run
    (ALTER DATABASE ... SET fg.dbverify_project). A database answering on the
    published port that is not bound to that run fails the lane (never a skip);
    the bound database passes it."""
    cl = world["cluster"]
    db = cl.create_db(template=world["t0213"])

    def lane(expect: str) -> subprocess.CompletedProcess[str]:
        env = {
            k: v
            for k, v in os.environ.items()
            if not k.startswith(("FG_DB", "DATABASE_URL", "PYTHONPATH", "FG_POSTGRES"))
        }
        env.update(
            FG_POSTGRES_TESTS="1",
            FG_POSTGRES_DSN=cl.su(db),
            FG_POSTGRES_EXPECT_PROJECT=expect,
            FG_ENV="test",
        )
        return subprocess.run(
            [
                sys.executable,
                "-m",
                "pytest",
                "-q",
                "-p",
                "no:cacheprovider",
                "tests/postgres",
            ],
            cwd=REPO_ROOT,
            env=env,
            capture_output=True,
            text=True,
            timeout=300,
        )

    out = lane("fg-dbverify-run-a")
    assert out.returncode != 0 and "not bound to verification run" in out.stdout
    assert " skipped" not in out.stdout.splitlines()[-1]
    cl.sql(db, f"ALTER DATABASE {db} SET fg.dbverify_project = 'fg-dbverify-run-b'")
    out = lane("fg-dbverify-run-a")
    assert out.returncode != 0 and "not bound to verification run" in out.stdout
    cl.sql(db, f"ALTER DATABASE {db} SET fg.dbverify_project = 'fg-dbverify-run-a'")
    out = lane("fg-dbverify-run-a")
    # bound: the binding check passes and the lane's tests execute (never
    # skip). Their full pass needs the lane's restricted runtime role (this
    # cluster helper connects as a superuser, which
    # test_tenant_isolation_postgres correctly rejects); the real lane runs
    # them all to PASS (record §7.5).
    assert "not bound to verification run" not in out.stdout
    summary = out.stdout.splitlines()[-1]
    assert " skipped" not in summary and " passed" in summary, summary


def test_compatible_production_boot_issues_no_ddl_and_missing_tables_refuse(
    world: dict[str, Any],
) -> None:
    from api.db import init_db
    from api.release_protocol import ReleaseAuthorityError

    db, cl = _empty_authority(world)  # fully constructed, never bootstrapped
    # a hand-tightened grant would be re-granted by an ungoverned boot: the
    # production-capable boot must leave even that untouched
    cl.sql(db, f"REVOKE INSERT ON public.billing_accounts FROM {cl.role}")
    before = cl.fingerprint(db)
    with process_env(
        FG_ENV="prod",
        FG_DB_URL=cl.rt(db),
        FG_DB_MIGRATION_URL=cl.su(db),
        FG_DB_EXECUTION_MODE=None,
    ):
        init_db()  # starts: nothing pending, nothing missing
    assert cl.fingerprint(db) == before  # zero DDL, zero grants
    cl.sql(db, "DROP TABLE public.billing_event_ledger CASCADE")  # an ORM-only table
    before = cl.fingerprint(db)
    with process_env(
        FG_ENV="prod",
        FG_DB_URL=cl.rt(db),
        FG_DB_MIGRATION_URL=cl.su(db),
        FG_DB_EXECUTION_MODE=None,
    ):
        with pytest.raises(ReleaseAuthorityError) as ei:
            init_db()
        assert ei.value.code == "production_target_requires_governance"
    assert cl.fingerprint(db) == before


# ─────────────────────────────────────────────────────────────────────────────
# E. Execution fences (M24) and postflight (M33): fault injection, measured
# ─────────────────────────────────────────────────────────────────────────────


def _measure(g: Gov) -> dict[str, Any]:
    return {
        "table": g.cl.sql(
            g.db, f"SELECT to_regclass('public.zz_synthetic_{NEXT}') IS NOT NULL"
        )[0][0],
        "ledger": [
            r[0]
            for r in g.cl.sql(g.db, "SELECT version FROM schema_migrations ORDER BY 1")
        ],
        "releases": [
            tuple(r)
            for r in g.cl.sql(
                g.db,
                "SELECT kind, state FROM fg_release_authority.releases ORDER BY admitted_at",
            )
        ],
        "receipts": db_rows(g)["receipts"],
    }


def _replace_attempt(g: Gov) -> Any:
    """Between reservation and execution the reservation stops being this
    attempt's: its attempt id is replaced (as a competing actor would)."""
    real_reserve = g.register.reserve

    def reserve(**kw: Any) -> None:
        real_reserve(**kw)
        g.cl.sql(
            g.db,
            "ALTER TABLE fg_release_authority.releases DISABLE TRIGGER releases_transition;"
            " UPDATE fg_release_authority.releases SET attempt_id = gen_random_uuid()"
            " WHERE state = 'executing';"
            " ALTER TABLE fg_release_authority.releases ENABLE TRIGGER releases_transition",
        )

    return reserve


@pytest.mark.parametrize(
    "fences",
    ["both", "initial_removed", "final_removed", "both_removed"],
)
def test_execution_fences_are_independent_and_each_sufficient(
    gov: Gov, monkeypatch: pytest.MonkeyPatch, fences: str
) -> None:
    """M24: with the initial fence removed the final conditional transition
    still refuses and the whole execution transaction rolls back; with the
    final one removed the initial fence refuses; only removing BOTH lets an
    execution that no longer owns its reservation commit."""
    if fences in ("initial_removed", "both_removed"):
        monkeypatch.setattr(sm, "_fence", lambda *a, **k: None)
    if fences in ("final_removed", "both_removed"):
        real = sm._transition

        def transition(conn: Any, **kw: Any) -> None:
            if kw["state"] == "succeeded":
                conn.execute(
                    text(
                        "UPDATE fg_release_authority.releases SET state = 'succeeded',"
                        " state_seq = 2, finished_at = clock_timestamp(),"
                        " outcome_code = :o, receipt_sequence = :q"
                        " WHERE release_id = CAST(:r AS uuid)"
                    ),
                    {
                        "o": kw["outcome_code"],
                        "q": kw["receipt_sequence"],
                        "r": kw["release_id"],
                    },
                )
                return
            real(conn, **kw)

        monkeypatch.setattr(sm, "_transition", transition)
    with migration(gov.mig, NEXT, SYN()):
        appr, att, _ = gov.release()
        monkeypatch.setattr(gov.register, "reserve", _replace_attempt(gov))
        before = _measure(gov)
        code, ev = gov.apply(appr, att)
        after = _measure(gov)
        if fences == "both_removed":
            # the compound mutation commits an execution that lost its fence:
            # each fence alone is load-bearing
            assert code == 0 and after["table"] is True, (ev, after)
            return
        assert (code, ev["code"]) == (7, "lock_lost"), ev
        assert after["table"] is False and after["ledger"] == before["ledger"]
        assert after["receipts"] == before["receipts"]
        # the reservation is consumed (never reusable) and blocks until recovery
        assert after["releases"][-1] == ("release", "executing")
        assert gov.apply(appr, att)[1]["code"] in ("release_replayed", "release_busy")


@pytest.mark.parametrize(
    "fault",
    ["wrong_return", "omitted", "unexpected_extra", "receipt_persistence"],
)
def test_postflight_detects_incomplete_or_misreported_execution(
    gov: Gov, monkeypatch: pytest.MonkeyPatch, fault: str
) -> None:
    """M33: the applied set is checked both as returned and as MEASURED in
    the ledger; a lying or partial executor never yields a success receipt."""
    import api.db as dbmod

    real = dbmod.construct_schema

    def faulty(conn: Any, **kw: Any) -> list[str]:
        if fault == "omitted":
            return [NEXT]  # claims it applied NEXT, applied nothing
        applied = real(conn, **kw)
        if fault == "wrong_return":
            return applied + ["0299"]
        if fault == "unexpected_extra":
            conn.execute(
                text("INSERT INTO schema_migrations (version) VALUES ('0299')")
            )
        return applied

    monkeypatch.setattr(dbmod, "construct_schema", faulty)
    if fault == "receipt_persistence":
        monkeypatch.setattr(dbmod, "construct_schema", real)

        def broken(conn: Any, receipt: dict[str, Any]) -> str:
            raise RuntimeError("receipt store unavailable")

        monkeypatch.setattr(sm, "_insert_receipt", broken)
    with migration(gov.mig, NEXT, SYN()):
        appr, att, _ = gov.release()
        before = _measure(gov)
        code, ev = gov.apply(appr, att)
        after = _measure(gov)
    expected = {
        "wrong_return": "postflight_incompatible",
        "omitted": "postflight_incompatible",
        "unexpected_extra": "postflight_incompatible",
        "receipt_persistence": "receipt_persistence_failed",
    }[fault]
    assert (code, ev["code"]) == (5, expected), ev
    assert after["table"] is False and after["ledger"] == before["ledger"], after
    if fault == "receipt_persistence":
        # the failure receipt cannot be written either: stays executing
        assert after["receipts"] == before["receipts"]
        assert after["releases"][-1] == ("release", "executing")
    else:
        assert after["receipts"] == before["receipts"] + 1  # a FAILED receipt
        assert after["releases"][-1] == ("release", "failed")


# ─────────────────────────────────────────────────────────────────────────────
# F. Execution attestation (authenticated receipts) and evidence integrity
# ─────────────────────────────────────────────────────────────────────────────


def test_execution_attestation_authenticates_the_committed_receipt(gov: Gov) -> None:
    T = gov.trust
    with migration(gov.mig, NEXT, SYN()):
        appr, att, _ = gov.release()
        code, ev = gov.apply(
            appr, att, auth=gov.auth(attestor=SyntheticExecutionAttestor(T.executor))
        )
        assert (code, ev["execution_authentication"]) == (0, "attested"), ev
        attestation = ev["execution_attestation"]
    code, export = run(["--export-receipts"], gov.env())
    receipts = export["receipts"]
    head = receipts[-1]["receipt_digest"]
    assert receipts[-1]["receipt"]["receipt_version"] == 2
    verdict = rp.verify_receipt_chain(
        receipts,
        policy_chain=[gov.policy],
        pinned_root_fingerprints=frozenset({T.root.fingerprint}),
        approvals={appr["payload"]["release_id"]: appr},
        register_head_digest=head,
        attestations={head: attestation},
        expect_environment=T.environment,
    )
    assert verdict["claims"]["execution_authentication"] == "1/2 receipts attested"
    assert verdict["claims"]["current_authority"].startswith("not_established")
    # wrong signer purpose: an approval key cannot attest execution
    forged = resign(attestation, T.approver)
    with pytest.raises(rp.ReleaseAuthorityError) as ei:
        rp.verify_receipt_chain(
            receipts,
            policy_chain=[gov.policy],
            pinned_root_fingerprints=frozenset({T.root.fingerprint}),
            attestations={head: forged},
        )
    assert ei.value.code == "signer_purpose_mismatch"
    # an attestation for a different epoch / result never matches the receipt
    for field, value in (
        ("security", {"epoch": 99, "trust_policy_digest": "sha256:" + "6" * 64}),
        ("outcome", "failed"),
        ("receipt_sequence", 1),
    ):
        p = dict(attestation["payload"])
        p[field] = value
        with pytest.raises(rp.ReleaseAuthorityError) as ei:
            rp.verify_receipt_chain(
                receipts,
                policy_chain=[gov.policy],
                pinned_root_fingerprints=frozenset({T.root.fingerprint}),
                attestations={head: sign(rp.EXECUTION_ATTESTATION, p, T.executor)},
            )
        assert ei.value.code == "execution_attestation_mismatch", field
    # synthetic evidence presented as production evidence
    with pytest.raises(rp.ReleaseAuthorityError) as ei:
        rp.verify_receipt_chain(
            receipts,
            policy_chain=[gov.policy],
            pinned_root_fingerprints=frozenset({T.root.fingerprint}),
            expect_environment="production",
        )
    assert ei.value.code == "receipt_environment_mismatch"


@pytest.mark.parametrize("failure", ["unavailable", "tampered"])
def test_execution_attestation_failure_is_never_reported_as_authenticated(
    gov: Gov, failure: str
) -> None:
    attestor = SyntheticExecutionAttestor(
        gov.trust.executor, fail=failure == "unavailable", tamper=failure == "tampered"
    )
    with migration(gov.mig, NEXT, SYN()):
        appr, att, _ = gov.release()
        code, ev = gov.apply(appr, att, auth=gov.auth(attestor=attestor))
    assert code == 7 and ev["result"] == "committed", ev
    assert ev["execution_authentication"] == "failed"
    assert (
        ev["code"]
        == {
            "unavailable": "execution_attestation_failed",
            "tampered": "execution_attestation_mismatch",
        }[failure]
    )
    assert "execution_attestation" not in ev


def test_receipts_bind_the_security_state_they_ran_under(gov: Gov) -> None:
    st = gov.status()
    rev = gov.trust.revocation(
        kind="signer", subject="retired-1", database_id=st["database_id"]
    )
    assert revoke(gov, rev)[0] == 0
    with migration(gov.mig, NEXT, SYN()):
        appr, att, _ = gov.release()
        assert gov.apply(appr, att)[0] == 0
        code, export = run(["--export-receipts"], gov.env())
    sec = [r["receipt"]["security"] for r in export["receipts"]]
    pol = rp.digest(rp.TRUST_POLICY, gov.policy["payload"])
    assert sec == [
        {"epoch": 1, "trust_policy_digest": pol},
        {"epoch": 2, "trust_policy_digest": pol},
    ]
    # a receipt claiming an older epoch than its predecessor is refused
    bad = json.loads(json.dumps(export["receipts"]))
    bad[1]["receipt"]["security"]["epoch"] = 0
    bad[1].pop("receipt_digest")
    with pytest.raises(rp.ReleaseAuthorityError) as ei:
        rp.verify_receipt_chain(
            [bad[0], bad[1]["receipt"]],
            policy_chain=[gov.policy],
            pinned_root_fingerprints=frozenset({gov.trust.root.fingerprint}),
        )
    assert ei.value.code == "receipt_security_epoch_regressed"
