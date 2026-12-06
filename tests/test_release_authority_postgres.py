"""FG-PRODUCTION-RELEASE-AUTHORITY-001B — governed release authorization on
real PostgreSQL (16 and 18).

Every governed scenario clones a database built through 0213 (the production
predecessor) and bootstraps it with its own signed bootstrap approval, so each
has its own database identity, authority state and register state. The
migrator runs through ``api.schema_migrator.run`` with synthetic ephemeral
keys, a synthetic artifact verifier and a file-backed replay register
(tests/release_authority_support.py); concurrency, crash and lock-loss cases
run it in separate processes. Every refusal also proves that nothing changed:
catalog fingerprint, authority rows and register state.

Skips without FG_DB_URL (PostgreSQL); fails when FG_EXPECT_PG_MAJOR is set
and the server differs. All keys, tenants and documents are synthetic.
"""

from __future__ import annotations

import base64
import contextlib
import json
import os
import shutil
import signal
import subprocess
import sys
import time
import uuid
from dataclasses import dataclass
from datetime import timedelta
from pathlib import Path
from typing import Any, Iterator

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.pool import NullPool

from api import release_protocol as rp
from api.schema_migrator import Authorities, run
from tests.release_authority_support import (
    AFTER_0213,
    ARTIFACT,
    NEXT,
    NEXT2,
    COMMIT,
    FileReplayRegister,
    Key,
    SyntheticArtifactVerifier,
    Trust,
    now,
    sign,
    ts,
)
from tests.test_schema_authority_postgres import Cluster, _base_url

REPO_ROOT = Path(__file__).resolve().parents[1]
SLOW = "SELECT pg_sleep(6);\n"


@pytest.fixture(scope="module")
def world(tmp_path_factory) -> Iterator[dict[str, Any]]:
    """Cluster, a private migrations directory (real files, mutable per test)
    and a template database built through 0213."""
    import api.db_migrations as dbm
    from tests.test_rls_fail_closed_postgres import assert_expected_pg_major

    url = _base_url()
    admin = create_engine(
        url, future=True, poolclass=NullPool, isolation_level="AUTOCOMMIT"
    )
    assert_expected_pg_major(admin)
    cl = Cluster(admin, url, "", "")
    cl.role, cl.password = cl.create_role()
    base = tmp_path_factory.mktemp("release-authority")
    mig = base / "migrations"
    mig.mkdir()
    for f in (REPO_ROOT / "migrations" / "postgres").glob("*.sql"):
        shutil.copy(f, mig / f.name)
    held = base / "held"
    held.mkdir()
    later = [f for f in mig.glob("*.sql") if f.name.split("_", 1)[0] in AFTER_0213]
    mp = pytest.MonkeyPatch()
    mp.setattr(dbm, "_migrations_dir", lambda: mig)
    try:
        for f in later:  # build the template through 0213
            f.rename(held / f.name)
        t0213 = cl.create_db()
        code, ev = run(
            ["--apply"],
            {
                "FG_DB_MIGRATION_URL": cl.su(t0213),
                "FG_DB_RUNTIME_ROLE": cl.role,
                "FG_ENV": "test",
            },
        )
        assert code == 0 and ev["database_head_after"] == "0213", ev
        for f in held.glob("*.sql"):
            f.rename(mig / f.name)
        yield {"cluster": cl, "mig": mig, "base": base, "t0213": t0213}
    finally:
        mp.undo()
        with admin.connect() as c:
            for db in cl.dbs:
                c.execute(
                    text(
                        "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = :d AND pid <> pg_backend_pid()"
                    ),
                    {"d": db},
                )
                c.execute(text(f"DROP DATABASE IF EXISTS {db}"))
            for role in reversed(cl.roles):
                c.execute(text(f"DROP ROLE IF EXISTS {role}"))
        admin.dispose()


@dataclass
class Gov:
    """A bootstrapped (governed) disposable database."""

    world: dict[str, Any]
    db: str
    trust: Trust
    register: FileReplayRegister
    tmp: Path
    policy: dict[str, Any]

    @property
    def cl(self) -> Cluster:
        return self.world["cluster"]

    @property
    def mig(self) -> Path:
        return self.world["mig"]

    def env(self, **extra: str) -> dict[str, str]:
        return self.trust.env(self.cl.su(self.db), self.cl.role, **extra)

    def auth(self, **kw: Any) -> Authorities:
        kw.setdefault("register", self.register)
        kw.setdefault("artifact", SyntheticArtifactVerifier())
        return Authorities(**kw)

    def status(self) -> dict[str, Any]:
        code, st = run(["--status"], self.env())
        assert code == 0, st
        return st

    def file(self, name: str, doc: Any) -> str:
        p = self.tmp / f"{uuid.uuid4().hex[:6]}-{name}"
        p.write_text(doc if isinstance(doc, str) else json.dumps(doc))
        return str(p)

    def apply(
        self, approval: Any, attestation: Any, **kw: Any
    ) -> tuple[int, dict[str, Any]]:
        args = ["--apply", "--authorization", self.file("approval.json", approval)]
        if attestation is not None:
            args += ["--attestation", self.file("attestation.json", attestation)]
        return run(
            args, kw.pop("env", None) or self.env(), kw.pop("auth", None) or self.auth()
        )

    def release(
        self, **over: Any
    ) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
        st = self.status()
        att = self.trust.attestation(st["migration_manifest_digest"])
        appr = self.trust.approval(
            status=st, attestation=att, runtime_role=self.cl.role, **over
        )
        return appr, att, st

    def state(self) -> dict[str, Any]:
        """Everything a refused operation must leave unchanged."""
        rows = self.cl.sql(
            self.db,
            "SELECT (SELECT count(*) FROM fg_release_authority.releases),"
            " (SELECT count(*) FROM fg_release_authority.receipts),"
            " (SELECT count(*) FROM fg_release_authority.revocations),"
            " (SELECT count(*) FROM fg_release_authority.trust_policies)",
        )[0]
        return {
            "catalog": self.cl.fingerprint(self.db),
            "rows": tuple(rows),
            "register": self.register.snapshot(),
        }


@contextlib.contextmanager
def migration(mig: Path, version: str, sql: str) -> Iterator[None]:
    p = mig / f"{version}_synthetic.sql"
    p.write_text(sql)
    try:
        yield
    finally:
        p.unlink(missing_ok=True)


def SYN(n: str = NEXT) -> str:
    return (
        f"CREATE TABLE public.zz_synthetic_{n} (id int);\n"
        f"INSERT INTO public.schema_compatibility (version, min_artifact_head) VALUES ('{n}', '0213');\n"
    )


def bootstrap(
    world: dict[str, Any],
    tmp: Path,
    trust: Trust | None = None,
    register: FileReplayRegister | None = None,
) -> Gov:
    cl = world["cluster"]
    db = cl.create_db(template=world["t0213"])
    trust = trust or Trust()
    reg = register or FileReplayRegister(tmp / f"register-{db}.json")
    policy = trust.policy(
        extra_signers=[
            trust.signer(
                Key("retired-1"),
                "release_approve",
                not_after=ts(now() - timedelta(hours=1)),
                not_before=ts(now() - timedelta(days=2)),
            ),
        ]
    )
    g = Gov(world, db, trust, reg, tmp, policy)
    st = g.status()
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
    assert code == 0 and ev["applied"] == AFTER_0213 and ev["receipt_sequence"] == 1, ev
    return g


@pytest.fixture
def gov(world, tmp_path) -> Gov:
    return bootstrap(world, tmp_path)


def resign(doc: dict[str, Any], key: Key, kind: str | None = None) -> dict[str, Any]:
    return sign(kind or doc["type"], doc["payload"], key)


def with_payload(doc: dict[str, Any], key: Key, **over: Any) -> dict[str, Any]:
    p = json.loads(json.dumps(doc["payload"]))
    for k, v in over.items():
        cur = p
        parts = k.split("__")
        for part in parts[:-1]:
            cur = cur[part]
        cur[parts[-1]] = v
    return sign(doc["type"], p, key)


# ─────────────────────────────────────────────────────────────────────────────
# Valid governed release, receipts and offline verification
# ─────────────────────────────────────────────────────────────────────────────


def test_valid_signed_release_executes_once_with_a_verifiable_receipt(gov: Gov) -> None:
    with migration(gov.mig, NEXT, SYN()):
        appr, att, st = gov.release()
        assert st["pending_versions"] == [NEXT] and st["authority"] == "governed"
        code, ev = gov.apply(appr, att)
        assert (
            code,
            ev["applied"],
            ev["receipt_sequence"],
            ev["release_authorization"],
        ) == (0, [NEXT], 2, "verified"), ev
        assert gov.cl.sql(
            gov.db, f"SELECT to_regclass('public.zz_synthetic_{NEXT}') IS NOT NULL"
        ) == [(True,)]
        rows = gov.cl.sql(
            gov.db,
            "SELECT kind, state, state_seq, receipt_sequence FROM fg_release_authority.releases ORDER BY receipt_sequence",
        )
        assert [tuple(r) for r in rows] == [
            ("bootstrap", "succeeded", 2, 1),
            ("release", "succeeded", 2, 2),
        ]
        reg = gov.register.snapshot()["databases"][st["database_id"]]
        code, export = run(["--export-receipts"], gov.env())
        assert (
            reg["sequence"] == 2
            and reg["receipt_digest"] == export["receipts"][-1]["receipt_digest"]
        )
        verdict = rp.verify_receipt_chain(
            export["receipts"],
            policy_chain=[gov.policy],
            pinned_root_fingerprints=frozenset({gov.trust.root.fingerprint}),
            approvals={appr["payload"]["release_id"]: appr},
            register_head_digest=reg["receipt_digest"],
        )
        assert (
            verdict["verified"]
            and verdict["receipts"] == 2
            and "2:authorized" in verdict["checks"]
        )
        # the offline tool, as a separate process, reaches the same verdict
        exp = gov.file("export.json", export)
        out = subprocess.run(
            [
                sys.executable,
                str(REPO_ROOT / "tools/release/verify_release_receipts.py"),
                "--receipts",
                exp,
                "--policy",
                gov.file("policy.json", gov.policy),
                "--root-fingerprints",
                gov.trust.root.fingerprint,
                "--approval",
                gov.file("appr.json", appr),
                "--register-head",
                reg["receipt_digest"],
            ],
            capture_output=True,
            text=True,
            timeout=60,
        )
        assert out.returncode == 0 and json.loads(out.stdout)["verified"] is True, (
            out.stdout
        )
        # tampering with any receipt breaks verification
        bad = json.loads(json.dumps(export["receipts"]))
        bad[1]["receipt"]["applied"] = []
        with pytest.raises(rp.ReleaseAuthorityError) as ei:
            rp.verify_receipt_chain(
                bad,
                policy_chain=[gov.policy],
                pinned_root_fingerprints=frozenset({gov.trust.root.fingerprint}),
            )
        assert ei.value.code == "receipt_digest_mismatch"
        # the consumed approval can never run again
        assert gov.apply(appr, att)[0] != 0


def test_out_of_band_schema_change_breaks_receipt_continuity(gov: Gov) -> None:
    gov.cl.sql(gov.db, "CREATE TABLE public.zz_out_of_band (id int)")  # DBA bypass
    with migration(gov.mig, NEXT, SYN()):
        appr, att, _ = gov.release()
        assert gov.apply(appr, att)[0] == 0
    code, export = run(["--export-receipts"], gov.env())
    with pytest.raises(rp.ReleaseAuthorityError) as ei:
        rp.verify_receipt_chain(
            export["receipts"],
            policy_chain=[gov.policy],
            pinned_root_fingerprints=frozenset({gov.trust.root.fingerprint}),
        )
    assert ei.value.code == "receipt_continuity_broken"


# ─────────────────────────────────────────────────────────────────────────────
# A/B/C: refusals change nothing
# ─────────────────────────────────────────────────────────────────────────────


def _refusals(
    g: Gov, appr: dict[str, Any], att: dict[str, Any], st: dict[str, Any]
) -> dict[str, tuple[Any, Any, str]]:
    T, A = g.trust, g.trust.approver
    sig = appr["signatures"][0]
    flipped = dict(
        appr,
        signatures=[
            dict(
                sig,
                sig=base64.b64encode(
                    bytes([base64.b64decode(sig["sig"])[0] ^ 1])
                    + base64.b64decode(sig["sig"])[1:]
                ).decode(),
            )
        ],
    )
    tampered = json.loads(json.dumps(appr))
    tampered["payload"]["approver"]["identity"] = "mallory@example.com"
    raw = json.dumps(appr)
    dup = raw[:-1] + ', "type": "release_approval"}'
    t = now()
    cases: dict[str, tuple[Any, Any, str]] = {
        # A. authorization validity
        "missing approval": ("", att, "authorization_missing"),
        "invalid signature": (flipped, att, "signature_invalid"),
        "tampered payload": (tampered, att, "signature_invalid"),
        "unknown signer": (resign(appr, Key("approver-1")), att, "signature_invalid"),
        "untrusted key id": (resign(appr, Key("mallory-1")), att, "signer_untrusted"),
        "retired signer": (resign(appr, Key("retired-1")), att, "signer_inactive"),
        "wrong purpose key": (
            sign(rp.RELEASE_APPROVAL, appr["payload"], T.builder),
            att,
            "signer_purpose_mismatch",
        ),
        "wrong algorithm": (
            dict(appr, signatures=[dict(sig, alg="rsa-pss")]),
            att,
            "unsupported_algorithm",
        ),
        "unknown version": (dict(appr, version=2), att, "unsupported_version"),
        "duplicate field": (dup, att, "authorization_invalid"),
        "oversized": (
            raw[:-1] + ', "pad": "' + "x" * 70_000 + '"}',
            att,
            "authorization_invalid",
        ),
        "invalid digest": (
            with_payload(appr, A, artifact__digest="sha256:XYZ"),
            att,
            "authorization_invalid",
        ),
        "invalid timestamp": (
            with_payload(appr, A, issued_at="2026-12-01 10:00:00"),
            att,
            "authorization_invalid",
        ),
        "type confusion": (
            sign(rp.REVOCATION, appr["payload"], A),
            att,
            "authorization_type_mismatch",
        ),
        # B. binding
        "wrong repository": (
            with_payload(appr, A, repository="evil/fg-core"),
            att,
            "repository_mismatch",
        ),
        "wrong commit": (
            with_payload(appr, A, commit="0" * 40),
            att,
            "commit_mismatch",
        ),
        "wrong artifact": (
            with_payload(appr, A, artifact__digest="sha256:" + "1" * 64),
            att,
            "artifact_mismatch",
        ),
        "no attestation": (appr, None, "authorization_missing"),
        "untrusted attestation": (
            appr,
            resign(att, Key("builder-1")),
            "signature_invalid",
        ),
        "attestation for other manifest": (
            appr,
            T.attestation("sha256:" + "2" * 64),
            "attestation_mismatch",
        ),
        "wrong manifest": (
            with_payload(appr, A, migration_manifest__digest="sha256:" + "3" * 64),
            att,
            "manifest_mismatch",
        ),
        "wrong migration set": (
            with_payload(appr, A, migration_manifest__apply=[]),
            att,
            "migration_set_mismatch",
        ),
        "unordered migration set": (
            with_payload(appr, A, migration_manifest__apply=[NEXT2, NEXT]),
            att,
            "authorization_invalid",
        ),
        "wrong environment": (
            with_payload(appr, A, target__environment="other-env"),
            att,
            "target_mismatch",
        ),
        "wrong service": (
            with_payload(appr, A, target__service="admin-gateway"),
            att,
            "target_mismatch",
        ),
        "wrong database": (
            with_payload(appr, A, target__database_id="sha256:" + "4" * 64),
            att,
            "target_mismatch",
        ),
        "wrong revision": (
            with_payload(appr, A, target__schema_revision="0299"),
            att,
            "target_mismatch",
        ),
        "wrong operation": (
            with_payload(appr, A, operation="schema_bootstrap"),
            att,
            "operation_mismatch",
        ),
        "wrong runtime role": (
            with_payload(appr, A, runtime_role="postgres"),
            att,
            "runtime_role_mismatch",
        ),
        "wrong predecessor ledger": (
            with_payload(appr, A, predecessor__ledger_fingerprint="sha256:" + "5" * 64),
            att,
            "predecessor_mismatch",
        ),
        "wrong predecessor schema": (
            with_payload(appr, A, predecessor__schema_fingerprint="sha256:" + "6" * 64),
            att,
            "predecessor_mismatch",
        ),
        "wrong trust policy version": (
            with_payload(appr, A, trust_policy_version=9),
            att,
            "trust_policy_mismatch",
        ),
        # C. time
        "expired": (
            with_payload(
                appr,
                A,
                issued_at=ts(t - timedelta(hours=3)),
                not_before=ts(t - timedelta(hours=3)),
                expires_at=ts(t - timedelta(hours=2)),
            ),
            att,
            "authorization_expired",
        ),
        "not yet valid": (
            with_payload(
                appr,
                A,
                not_before=ts(t + timedelta(hours=1)),
                expires_at=ts(t + timedelta(hours=2)),
            ),
            att,
            "authorization_not_yet_valid",
        ),
        "excessive validity": (
            with_payload(appr, A, expires_at=ts(t + timedelta(days=3))),
            att,
            "authorization_validity_excessive",
        ),
        "future issuance": (
            with_payload(
                appr,
                A,
                issued_at=ts(t + timedelta(hours=1)),
                not_before=ts(t + timedelta(hours=1)),
                expires_at=ts(t + timedelta(hours=2)),
            ),
            att,
            "authorization_issued_in_future",
        ),
    }
    return cases


def test_every_invalid_authorization_is_refused_without_any_effect(gov: Gov) -> None:
    with migration(gov.mig, NEXT, SYN()):
        appr, att, st = gov.release()
        before = gov.state()
        results = {}
        for name, (doc, attestation, expected) in _refusals(gov, appr, att, st).items():
            code, ev = gov.apply(doc, attestation)
            results[name] = (code, ev.get("code"))
            assert (code, ev.get("code")) == (6, expected), (name, ev)
            assert "fg_password" not in json.dumps(
                ev
            ) and gov.cl.password not in json.dumps(ev)
        assert gov.state() == before, "a refused authorization changed state"
        assert len(results) >= 36
        # the untouched approval still works afterwards
        assert gov.apply(appr, att)[0] == 0


def test_artifact_identity_must_be_independently_verified(gov: Gov) -> None:
    with migration(gov.mig, NEXT, SYN()):
        appr, att, _ = gov.release()
        before = gov.state()
        # self-asserted identity (environment) is never read: default verifier refuses
        env = gov.env(
            FG_ARTIFACT_DIGEST=ARTIFACT,
            FG_GIT_COMMIT=COMMIT,
            FG_RELEASE_ARTIFACT_DIGEST=ARTIFACT,
        )
        code, ev = gov.apply(
            appr, att, env=env, auth=Authorities(register=gov.register)
        )
        assert (code, ev["code"]) == (6, "artifact_unverified")
        code, ev = gov.apply(
            appr,
            att,
            auth=gov.auth(
                artifact=SyntheticArtifactVerifier(digest="sha256:" + "7" * 64)
            ),
        )
        assert (code, ev["code"], ev["detail"]) == (
            6,
            "artifact_mismatch",
            "runtime artifact",
        )
        code, ev = gov.apply(
            appr,
            att,
            auth=gov.auth(artifact=SyntheticArtifactVerifier(commit="f" * 40)),
        )
        assert (code, ev["code"]) == (6, "commit_mismatch")
        assert gov.state() == before


def test_migration_bytes_changed_after_approval_are_refused(gov: Gov) -> None:
    with migration(gov.mig, NEXT, SYN()):
        appr, att, _ = gov.release()
        (gov.mig / f"{NEXT}_synthetic.sql").write_text(
            SYN() + "DROP TABLE public.tenants CASCADE;\n"
        )
        before = gov.state()
        code, ev = gov.apply(appr, att)
        assert (code, ev["code"]) == (6, "manifest_mismatch")
        assert gov.state() == before


def test_verified_bytes_are_the_executed_bytes(gov: Gov, monkeypatch) -> None:
    """TOCTOU: the file is swapped after the manifest snapshot was verified;
    the canonical runner executes the verified snapshot, never the new file."""
    import api.db_migrations as dbm

    with migration(gov.mig, NEXT, SYN()):
        appr, att, _ = gov.release()
        real = dbm._apply_sql
        swapped: list[bool] = []

        import api.db as api_db

        real_guard = api_db._require_governance_for_orm

        def swap_before_execution(*a, **k):
            # after admission verified the manifest, before any SQL is read
            if not swapped:
                (gov.mig / f"{NEXT}_synthetic.sql").write_text(
                    "CREATE TABLE public.zz_swapped (id int);\n"
                )
                swapped.append(True)
            return real_guard(*a, **k)

        monkeypatch.setattr(
            api_db, "_require_governance_for_orm", swap_before_execution
        )
        assert real is dbm._apply_sql
        assert gov.apply(appr, att)[0] == 0
        assert swapped
    assert gov.cl.sql(
        gov.db,
        f"SELECT to_regclass('public.zz_synthetic_{NEXT}') IS NOT NULL, to_regclass('public.zz_swapped') IS NULL",
    ) == [(True, True)]


# ─────────────────────────────────────────────────────────────────────────────
# C: trust policy, rotation and revocation
# ─────────────────────────────────────────────────────────────────────────────


def test_trust_root_substitution_is_refused(gov: Gov) -> None:
    with migration(gov.mig, NEXT, SYN()):
        appr, att, _ = gov.release()
        before = gov.state()
        code, ev = gov.apply(
            appr,
            att,
            env=gov.env(FG_RELEASE_ROOT_KEYS_SHA256=Key("attacker-root").fingerprint),
        )
        assert (code, ev["code"]) == (6, "trust_root_mismatch")
        # a policy row inserted out of band (DBA) breaks the verified chain
        mallory = Key("mallory-root")
        evil = sign(
            rp.TRUST_POLICY,
            gov.trust.policy_payload(
                roots=[mallory],
                policy_version=2,
                previous=rp.digest(rp.TRUST_POLICY, gov.policy["payload"]),
            ),
            mallory,
        )
        gov.cl.sql(
            gov.db,
            "INSERT INTO fg_release_authority.trust_policies (policy_version, policy_digest, root_fingerprints,"
            " document, activated_by) VALUES (2, :d, ARRAY[:f], CAST(:doc AS jsonb), gen_random_uuid())",
            d=rp.digest(rp.TRUST_POLICY, evil["payload"]),
            f=mallory.fingerprint,
            doc=json.dumps(evil),
        )
        code, ev = gov.apply(appr, att)
        # 001B.1: the out-of-band row is first caught by trust continuity
        # (the register never recorded it); chain verification refusing the
        # same forged policy when the register holds it too is proven in
        # tests/test_release_trust_continuity_postgres.py
        assert (code, ev["code"]) == (7, "security_authority_conflict"), ev
        assert gov.state()["catalog"] == before["catalog"]


def test_key_rotation_and_signer_revocation(gov: Gov) -> None:
    T = gov.trust
    approver2 = Key("approver-2")
    successor_payload = T.policy_payload(
        policy_version=2, previous=rp.digest(rp.TRUST_POLICY, gov.policy["payload"])
    )
    successor_payload["signers"] = [
        s for s in successor_payload["signers"] if s["key_id"] != "approver-1"
    ] + [T.signer(approver2, "release_approve")]
    update = sign(rp.TRUST_UPDATE, successor_payload, T.root)
    # an update signed by a non-root key is refused
    code, ev = run(
        [
            "--trust-update",
            "--authorization",
            gov.file("u.json", sign(rp.TRUST_UPDATE, successor_payload, Key("root-1"))),
        ],
        gov.env(),
        gov.auth(),
    )
    assert (code, ev["code"]) == (6, "signer_untrusted")
    code, ev = run(
        ["--trust-update", "--authorization", gov.file("u.json", update)],
        gov.env(),
        gov.auth(),
    )
    assert (code, ev["trust_policy_version"]) == (0, 2), ev
    code, ev = run(
        ["--trust-update", "--authorization", gov.file("u.json", update)],
        gov.env(),
        gov.auth(),
    )
    assert (code, ev["code"]) == (6, "trust_policy_stale")
    T.version = 2
    with migration(gov.mig, NEXT, SYN()):
        appr, att, _ = gov.release()
        before = gov.state()
        code, ev = gov.apply(appr, att)  # signed by the rotated-out key
        assert (code, ev["code"]) == (6, "signer_untrusted")
        assert gov.state() == before
        appr2 = resign(appr, approver2)
        # revoke the successor key: immediate, durable
        st = gov.status()
        rev = T.revocation(
            kind="signer", subject="approver-2", database_id=st["database_id"]
        )
        code, ev = run(
            ["--revoke", "--authorization", gov.file("rev.json", rev)],
            gov.env(),
            gov.auth(),
        )
        assert code == 0, ev
        code, ev = run(
            ["--revoke", "--authorization", gov.file("rev.json", rev)],
            gov.env(),
            gov.auth(),
        )
        assert (code, ev["code"]) == (6, "revocation_replayed")
        before = gov.state()
        code, ev = gov.apply(appr2, att)
        assert (code, ev["code"]) == (6, "signer_revoked")
        assert gov.state() == before


def test_revoked_release_is_refused_and_recorded_externally(gov: Gov) -> None:
    with migration(gov.mig, NEXT, SYN()):
        appr, att, st = gov.release()
        rev = gov.trust.revocation(
            kind="release",
            subject=appr["payload"]["release_id"],
            database_id=st["database_id"],
        )
        assert (
            run(
                ["--revoke", "--authorization", gov.file("r.json", rev)],
                gov.env(),
                gov.auth(),
            )[0]
            == 0
        )
        assert appr["payload"]["release_id"] in gov.register.snapshot()["revoked"]
        before = gov.state()
        code, ev = gov.apply(appr, att)
        assert (code, ev["code"]) == (6, "release_revoked")
        assert gov.state() == before
        wrong_db = gov.trust.revocation(
            kind="release", subject=str(uuid.uuid4()), database_id="sha256:" + "8" * 64
        )
        assert (
            run(
                ["--revoke", "--authorization", gov.file("w.json", wrong_db)],
                gov.env(),
                gov.auth(),
            )[1]["code"]
            == "target_mismatch"
        )


# ─────────────────────────────────────────────────────────────────────────────
# D: replay, restore, clone, concurrency and locking
# ─────────────────────────────────────────────────────────────────────────────


def test_cloned_database_is_a_different_target(world, gov: Gov) -> None:
    with migration(gov.mig, NEXT, SYN()):
        appr, att, _ = gov.release()
        clone = gov.cl.create_db(template=gov.db)
        g2 = Gov(world, clone, gov.trust, gov.register, gov.tmp, gov.policy)
        before = g2.state()
        code, ev = g2.apply(appr, att)
        # 001B.1: the clone has no external security state of its own
        assert ev["code"] in (
            "target_mismatch",
            "register_behind",
            "security_authority_missing",
        ), ev
        assert g2.state()["catalog"] == before["catalog"]


def _restore_to_before(g: Gov, release_id: str) -> None:
    """Simulate a point-in-time restore of the SAME database to just before a
    release: as the DBA, remove its schema change, ledger entry and authority
    rows (triggers disabled), restoring the predecessor catalog exactly."""
    g.cl.sql(
        g.db,
        "ALTER TABLE fg_release_authority.receipts DISABLE TRIGGER USER;"
        " ALTER TABLE fg_release_authority.releases DISABLE TRIGGER USER;"
        f" DELETE FROM fg_release_authority.receipts WHERE release_id = '{release_id}';"
        f" DELETE FROM fg_release_authority.releases WHERE release_id = '{release_id}';"
        " ALTER TABLE fg_release_authority.receipts ENABLE TRIGGER USER;"
        " ALTER TABLE fg_release_authority.releases ENABLE TRIGGER USER;"
        f" DROP TABLE public.zz_synthetic_{NEXT};"
        f" DELETE FROM public.schema_compatibility WHERE version = '{NEXT}';"
        f" DELETE FROM schema_migrations WHERE version = '{NEXT}';",
    )


def test_restore_cannot_resurrect_a_consumed_approval(gov: Gov) -> None:
    with migration(gov.mig, NEXT, SYN()):
        appr, att, st_before = gov.release()
        assert gov.apply(appr, att)[0] == 0
        _restore_to_before(gov, appr["payload"]["release_id"])
        st = gov.status()
        assert (st["ledger_fingerprint"], st["schema_fingerprint"]) == (
            st_before["ledger_fingerprint"],
            st_before["schema_fingerprint"],
        )
        before = gov.state()
        code, ev = gov.apply(appr, att)  # every binding matches again
        assert (code, ev["code"]) == (7, "restore_detected"), ev
        assert gov.state() == before
        # without the external authority the same restored state fails closed
        code, ev = gov.apply(
            appr, att, auth=Authorities(artifact=SyntheticArtifactVerifier())
        )
        assert (code, ev["code"]) == (6, "replay_authority_unavailable")
        # even a fresh approval for the restored database is refused until a
        # signed recovery accepts the restored state; the old id stays consumed
        fresh_appr, fresh_att, _ = gov.release()
        assert gov.apply(fresh_appr, fresh_att)[1]["code"] == "restore_detected"
        rh = gov.register.head(st["database_id"])
        rec = gov.trust.recovery(
            recovers=appr["payload"]["release_id"],
            recovers_digest=rp.digest(rp.RELEASE_APPROVAL, appr["payload"]),
            action="accept_restored_state",
            status=st,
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
            "release_replayed",
            "predecessor_mismatch",
            "migration_set_mismatch",
        )
        appr3, att3, _ = gov.release()
        code, ev = gov.apply(appr3, att3)
        assert code == 0, ev


_DRIVER = r"""
import json, os, sys
sys.path.insert(0, {repo!r})
import api.db_migrations as dbm
from pathlib import Path
dbm._migrations_dir = lambda: Path({mig!r})
from api.schema_migrator import Authorities, run
from tests.release_authority_support import FileReplayRegister, SyntheticArtifactVerifier
env = json.loads(os.environ["FG_TEST_MIGRATOR_ENV"])
code, ev = run(json.loads(os.environ["FG_TEST_MIGRATOR_ARGS"]), env,
               Authorities(register=FileReplayRegister(Path({reg!r})), artifact=SyntheticArtifactVerifier()))
print(json.dumps({{"code": code, "ev": ev}}, default=str))
"""


def _spawn(g: Gov, args: list[str], **env_extra: str) -> subprocess.Popen[str]:
    driver = _DRIVER.format(
        repo=str(REPO_ROOT), mig=str(g.mig), reg=str(g.register.path)
    )
    e = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith(("FG_DB", "DATABASE_URL"))
    }
    e["FG_TEST_MIGRATOR_ENV"] = json.dumps(g.env(**env_extra))
    e["FG_TEST_MIGRATOR_ARGS"] = json.dumps(args)
    return subprocess.Popen(
        [sys.executable, "-I", "-c", driver],
        env=e,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )


def _result(p: subprocess.Popen[str]) -> dict[str, Any]:
    out, _ = p.communicate(timeout=180)
    return json.loads(out.strip().splitlines()[-1])


def test_concurrent_identical_and_distinct_releases_execute_at_most_once(
    gov: Gov,
) -> None:
    with migration(gov.mig, NEXT, SLOW + SYN()):
        appr, att, _ = gov.release()
        appr_b = gov.trust.approval(
            status=gov.status(), attestation=att, runtime_role=gov.cl.role
        )

        def args(a: dict[str, Any]) -> list[str]:
            return [
                "--apply",
                "--authorization",
                gov.file("c.json", a),
                "--attestation",
                gov.file("a.json", att),
            ]

        procs = [
            _spawn(gov, args(appr)),
            _spawn(gov, args(appr)),
            _spawn(gov, args(appr_b)),
        ]
        results = [_result(p) for p in procs]
    ok = [r for r in results if r["code"] == 0]
    assert len(ok) == 1, results
    refused = {r["ev"]["code"] for r in results if r["code"] != 0}
    assert refused <= {
        "release_replayed",
        "release_busy",
        "recovery_required",
        "predecessor_mismatch",
        "migration_set_mismatch",
        "lock_timeout",
    }, results
    assert gov.cl.sql(
        gov.db, f"SELECT count(*) FROM schema_migrations WHERE version = '{NEXT}'"
    ) == [(1,)]
    assert gov.cl.sql(
        gov.db,
        "SELECT count(*) FROM fg_release_authority.releases WHERE state = 'succeeded' AND kind = 'release'",
    ) == [(1,)]


def test_lock_acquisition_is_bounded_and_reserves_nothing(gov: Gov) -> None:
    from api.schema_migrator import LOCK_KEY

    with migration(gov.mig, NEXT, SYN()):
        appr, att, _ = gov.release()
        before = gov.state()
        holder = create_engine(
            gov.cl.su(gov.db), poolclass=NullPool, isolation_level="AUTOCOMMIT"
        )
        try:
            with holder.connect() as c:
                c.execute(text("SELECT pg_advisory_lock(:k)"), {"k": LOCK_KEY})
                t0 = time.monotonic()
                code, ev = gov.apply(
                    appr, att, env=gov.env(FG_MIGRATOR_LOCK_TIMEOUT_SECONDS="1")
                )
                elapsed = time.monotonic() - t0
                c.execute(text("SELECT pg_advisory_unlock(:k)"), {"k": LOCK_KEY})
        finally:
            holder.dispose()
        assert (code, ev["code"]) == (3, "lock_timeout") and elapsed < 15
        assert gov.state() == before


def _wait_for_sleep(g: Gov) -> int:
    for _ in range(100):
        rows = g.cl.sql(
            g.db,
            "SELECT pid FROM pg_stat_activity WHERE datname = current_database()"
            " AND application_name = 'fg-schema-migrator' AND query LIKE 'SELECT pg_sleep%%'",
        )
        if rows:
            return int(rows[0][0])
        time.sleep(0.1)
    raise AssertionError("migrator never reached the slow statement")


def test_lock_connection_loss_aborts_execution_and_consumes_the_release(
    gov: Gov,
) -> None:
    with migration(gov.mig, NEXT, SLOW + SYN()):
        appr, att, _ = gov.release()
        p = _spawn(
            gov,
            [
                "--apply",
                "--authorization",
                gov.file("x.json", appr),
                "--attestation",
                gov.file("a.json", att),
            ],
        )
        pid = _wait_for_sleep(gov)
        gov.cl.sql(gov.db, f"SELECT pg_terminate_backend({pid})")
        r = _result(p)
    assert r["code"] == 5 and r["ev"]["code"] == "execution_interrupted", r
    assert gov.cl.sql(
        gov.db,
        f"SELECT to_regclass('public.zz_synthetic_{NEXT}') IS NULL,"
        f" NOT EXISTS (SELECT 1 FROM schema_migrations WHERE version = '{NEXT}')",
    ) == [(True, True)]
    rid = appr["payload"]["release_id"]
    assert gov.cl.sql(
        gov.db,
        f"SELECT state FROM fg_release_authority.releases WHERE release_id = '{rid}'",
    ) == [("failed",)]
    with migration(gov.mig, NEXT, SYN()):
        assert gov.apply(appr, att)[1]["code"] in (
            "release_replayed",
            "manifest_mismatch",
            "attestation_mismatch",
        )


def test_revocation_cannot_interleave_with_execution(gov: Gov) -> None:
    with migration(gov.mig, NEXT, SLOW + SYN()):
        appr, att, st = gov.release()
        p = _spawn(
            gov,
            [
                "--apply",
                "--authorization",
                gov.file("x.json", appr),
                "--attestation",
                gov.file("a.json", att),
            ],
        )
        _wait_for_sleep(gov)
        rev = gov.trust.revocation(
            kind="release",
            subject=appr["payload"]["release_id"],
            database_id=st["database_id"],
        )
        code, ev = run(
            ["--revoke", "--authorization", gov.file("r.json", rev)],
            gov.env(FG_MIGRATOR_LOCK_TIMEOUT_SECONDS="1"),
            gov.auth(),
        )
        # 001B.1: register first — the revocation is effective at once; only
        # its database replica waits for the execution's lock
        assert (code, ev["code"]) == (7, "revocation_recorded_externally"), ev
        # the in-flight execution re-reads the security epoch before commit
        # and rolls back: it can never commit after the revocation
        r = _result(p)
        assert (r["code"], r["ev"]["code"]) == (6, "security_state_changed"), r
        assert gov.cl.sql(
            gov.db, f"SELECT to_regclass('public.zz_synthetic_{NEXT}') IS NULL"
        ) == [(True,)]
        # the database replica catches up only through --reconcile
        code, ev = run(
            ["--revoke", "--authorization", gov.file("r.json", rev)],
            gov.env(),
            gov.auth(),
        )
        assert (code, ev["code"]) == (7, "revocation_rollback_detected"), ev
        code, ev = run(["--reconcile"], gov.env(), gov.auth())
        assert code == 0 and ev["security_reconciled"]["revocations"] == 1, ev
        code, ev = run(
            ["--revoke", "--authorization", gov.file("r.json", rev)],
            gov.env(),
            gov.auth(),
        )
        assert (code, ev["code"]) == (6, "revocation_replayed"), ev
    assert gov.cl.sql(
        gov.db, "SELECT state FROM fg_release_authority.releases WHERE kind = 'release'"
    ) == [("failed",)]


def test_release_records_are_immutable_and_transitions_are_single(gov: Gov) -> None:
    with migration(gov.mig, NEXT, SYN()):
        appr, att, _ = gov.release()
        assert gov.apply(appr, att)[0] == 0
    rid = appr["payload"]["release_id"]
    from sqlalchemy.exc import DBAPIError

    for sql in (
        f"UPDATE fg_release_authority.releases SET state = 'failed', state_seq = 3 WHERE release_id = '{rid}'",
        f"UPDATE fg_release_authority.releases SET state = 'executing', state_seq = 1, finished_at = NULL WHERE release_id = '{rid}'",
        f"UPDATE fg_release_authority.releases SET authorization_digest = 'sha256:{'9' * 64}' WHERE release_id = '{rid}'",
        f"DELETE FROM fg_release_authority.releases WHERE release_id = '{rid}'",
        "UPDATE fg_release_authority.receipts SET receipt = '{}'::jsonb",
        "DELETE FROM fg_release_authority.receipts",
        "TRUNCATE fg_release_authority.receipts CASCADE",
        "TRUNCATE fg_release_authority.releases CASCADE",
        "UPDATE fg_release_authority.trust_policies SET root_fingerprints = ARRAY['x']",
        "INSERT INTO fg_release_authority.releases (release_id, kind, authorization_digest, authorization_document,"
        " signer_key_ids, database_id, attempt_id, admitted_at, state, state_seq, finished_at)"
        f" VALUES (gen_random_uuid(), 'release', 'sha256:{'a' * 64}', '{{}}', '{{}}', 'sha256:{'b' * 64}',"
        " gen_random_uuid(), now(), 'succeeded', 2, now())",
    ):
        with pytest.raises(DBAPIError):
            gov.cl.sql(gov.db, sql)
    # the database itself enforces one executing release per database and a
    # unique authorization digest (not only the migrator's checks)
    dbid = run(["--status"], gov.env())[1]["database_id"]
    ins = (
        "INSERT INTO fg_release_authority.releases (release_id, kind, authorization_digest,"
        " authorization_document, signer_key_ids, database_id, attempt_id, admitted_at, state)"
        " VALUES (gen_random_uuid(), 'release', :d, '{}', '{}', :target, gen_random_uuid(), now(), 'executing')"
    )
    gov.cl.sql(gov.db, ins, d="sha256:" + "c" * 64, target=dbid)
    with pytest.raises(DBAPIError) as ei:
        gov.cl.sql(gov.db, ins, d="sha256:" + "d" * 64, target=dbid)
    assert "releases_one_executing" in str(ei.value)
    other = "sha256:" + "e" * 64
    with pytest.raises(DBAPIError) as ei:
        gov.cl.sql(gov.db, ins, d="sha256:" + "c" * 64, target=other)
    assert "authorization_digest" in str(ei.value)


def test_execution_requires_its_own_live_reservation(gov: Gov) -> None:
    """Fencing: if the reservation is resolved underneath the migrator (e.g.
    a signed recovery abandoned it) between reservation and execution, the
    execution refuses and changes nothing."""

    class Interloper(FileReplayRegister):
        def reserve(self, **kw):
            super().reserve(**kw)
            gov.cl.sql(
                gov.db,
                "UPDATE fg_release_authority.releases SET state = 'abandoned', state_seq = 2,"
                " finished_at = now(), outcome_code = 'recovered_abandoned'"
                " WHERE release_id = CAST(:r AS uuid)",
                r=kw["release_id"],
            )

    with migration(gov.mig, NEXT, SYN()):
        appr, att, _ = gov.release()
        catalog = gov.cl.fingerprint(gov.db)
        reg = Interloper(gov.register.path)
        code, ev = gov.apply(appr, att, auth=gov.auth(register=reg))
        assert (code, ev["code"]) == (7, "lock_lost"), ev
        assert gov.cl.fingerprint(gov.db) == catalog
        assert gov.cl.sql(
            gov.db, f"SELECT to_regclass('public.zz_synthetic_{NEXT}') IS NULL"
        ) == [(True,)]


def test_postflight_refuses_an_approved_migration_that_breaks_the_runtime(
    gov: Gov,
) -> None:
    """An approved, correctly signed migration that leaves the schema
    unusable for the runtime is rolled back by the postflight check."""
    with migration(gov.mig, NEXT, "DROP TABLE public.tenant_credentials CASCADE;\n"):
        appr, att, _ = gov.release()
        catalog = gov.cl.fingerprint(gov.db)
        code, ev = gov.apply(appr, att)
        assert (code, ev["code"]) == (5, "postflight_incompatible"), ev
        assert gov.cl.fingerprint(gov.db) == catalog
        assert gov.apply(appr, att)[1]["code"] == "release_replayed"


def test_attestation_must_cover_the_approved_commit_and_artifact(gov: Gov) -> None:
    """Even with an honest runtime verifier, a build attestation for another
    commit or artifact never authorizes this approval."""
    with migration(gov.mig, NEXT, SYN()):
        st = gov.status()
        T = gov.trust
        for over, code_ in (
            ({"commit": "1" * 40}, "commit_mismatch"),
            ({"artifact_digest": "sha256:" + "2" * 64}, "artifact_mismatch"),
        ):
            att = T.attestation(st["migration_manifest_digest"], **over)
            appr = T.approval(status=st, attestation=att, runtime_role=gov.cl.role)
            before = gov.state()
            code, ev = gov.apply(appr, att)
            assert (code, ev["code"], ev.get("detail")) == (6, code_, "attestation"), ev
            assert gov.state() == before


# ─────────────────────────────────────────────────────────────────────────────
# E: bootstrap
# ─────────────────────────────────────────────────────────────────────────────


def test_bootstrap_is_signed_bound_and_single_use(world, tmp_path) -> None:
    cl = world["cluster"]
    T = Trust()
    db = cl.create_db(template=world["t0213"])
    reg = FileReplayRegister(tmp_path / "reg.json")
    g = Gov(world, db, T, reg, tmp_path, T.policy())
    st = g.status()
    assert st["authority"] == "absent" and st["pending_versions"] == AFTER_0213
    att = T.attestation(st["migration_manifest_digest"])
    pdig = rp.digest(rp.TRUST_POLICY, g.policy["payload"])
    good = T.bootstrap(
        status=st, attestation=att, runtime_role=cl.role, policy_digest=pdig
    )
    before = cl.fingerprint(db)

    def boot(doc, *, policy=None, env=None, auth=None):
        return run(
            [
                "--bootstrap",
                "--authorization",
                g.file("b.json", doc),
                "--attestation",
                g.file("a.json", att),
                "--trust-policy",
                g.file("p.json", policy or g.policy),
            ],
            env or g.env(),
            auth or g.auth(),
        )

    cases = {
        "missing": (
            [
                "--bootstrap",
                "--attestation",
                g.file("a.json", att),
                "--trust-policy",
                g.file("p.json", g.policy),
            ],
            "authorization_missing",
        ),
    }
    assert (
        run(cases["missing"][0], g.env(), g.auth())[1]["code"]
        == "authorization_missing"
    )
    for name, (doc, code_) in {
        "not root signed": (resign(good, T.approver), "signature_invalid"),
        "wrong migration digest": (
            with_payload(
                good, T.root, bootstrap_migration__sha256="sha256:" + "c" * 64
            ),
            "manifest_mismatch",
        ),
        "wrong target": (
            with_payload(good, T.root, target__database_id="sha256:" + "d" * 64),
            "target_mismatch",
        ),
        "wrong policy": (
            with_payload(good, T.root, trust_policy_digest="sha256:" + "e" * 64),
            "trust_policy_mismatch",
        ),
        "wrong operation": (
            with_payload(good, T.root, operation="schema_apply"),
            "operation_mismatch",
        ),
        "release type": (
            sign(rp.RELEASE_APPROVAL, good["payload"], T.root),
            "authorization_type_mismatch",
        ),
    }.items():
        code, ev = boot(doc)
        assert ev["code"] == code_, (name, ev)
    assert (
        boot(good, env=g.env(FG_RELEASE_ROOT_KEYS_SHA256=Key("x").fingerprint))[1][
            "code"
        ]
        == "trust_root_mismatch"
    )
    assert (
        boot(good, auth=Authorities(artifact=SyntheticArtifactVerifier()))[1]["code"]
        == "replay_authority_unavailable"
    )
    assert cl.fingerprint(db) == before and reg.snapshot()["releases"] == {}
    # interrupted bootstrap: the execution fails after the external reservation
    import api.schema_migrator as sm

    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(
            sm,
            "_insert_receipt",
            lambda *a, **k: (_ for _ in ()).throw(RuntimeError("disk full")),
        )
        code, ev = boot(good)
    assert (code, ev["code"]) == (5, "receipt_persistence_failed"), ev
    assert cl.fingerprint(db) == before  # nothing committed, not even 0214
    assert boot(good)[1]["code"] == "recovery_required"
    rh = reg.head(st["database_id"])
    rec = T.recovery(
        recovers=good["payload"]["release_id"],
        recovers_digest=rp.digest(rp.BOOTSTRAP_APPROVAL, good["payload"]),
        action="mark_failed",
        status=st,
        database_sequence=0,
        register_sequence=rh.sequence,
    )
    args = [
        "--recover",
        "--authorization",
        g.file("r.json", rec),
        "--trust-policy",
        g.file("p.json", g.policy),
    ]
    assert run(args, g.env(), g.auth())[0] == 0
    assert (
        run(args, g.env(), g.auth())[1]["code"] == "recovery_target_mismatch"
    )  # duplicate recovery
    assert (
        boot(good)[1]["code"] == "release_replayed"
    )  # the interrupted id stays consumed
    fresh = T.bootstrap(
        status=st, attestation=att, runtime_role=cl.role, policy_digest=pdig
    )
    code, ev = boot(fresh)
    assert (code, ev["applied"]) == (0, AFTER_0213), ev
    assert (
        boot(
            T.bootstrap(
                status=g.status(),
                attestation=att,
                runtime_role=cl.role,
                policy_digest=pdig,
            )
        )[1]["code"]
        == "bootstrap_already_complete"
    )


def test_bootstrap_after_legacy_created_the_empty_authority(world, tmp_path) -> None:
    """Production path when an ungoverned (legacy) boot applied 0214 before
    the bootstrap: the empty authority is adopted; non-empty is refused."""
    cl = world["cluster"]
    T = Trust()
    db = cl.create_db(template=world["t0213"])
    assert (
        run(
            ["--apply"],
            {
                "FG_DB_MIGRATION_URL": cl.su(db),
                "FG_DB_RUNTIME_ROLE": cl.role,
                "FG_ENV": "test",
            },
        )[0]
        == 0
    )
    g = Gov(world, db, T, FileReplayRegister(tmp_path / "r.json"), tmp_path, T.policy())
    st = g.status()
    assert st["authority"] == "empty" and st["pending_versions"] == []
    att = T.attestation(st["migration_manifest_digest"])
    boot = T.bootstrap(
        status=st,
        attestation=att,
        runtime_role=cl.role,
        policy_digest=rp.digest(rp.TRUST_POLICY, g.policy["payload"]),
        migration_manifest={"digest": st["migration_manifest_digest"], "apply": []},
    )
    cl.sql(
        db,
        "INSERT INTO fg_release_authority.revocations (revocation_id, kind, subject, document_digest, document,"
        f" effective_at) VALUES (gen_random_uuid(), 'signer', 'x', 'sha256:{'f' * 64}', '{{}}', now())",
    )
    args = [
        "--bootstrap",
        "--authorization",
        g.file("b.json", boot),
        "--attestation",
        g.file("a.json", att),
        "--trust-policy",
        g.file("p.json", g.policy),
    ]
    assert run(args, g.env(), g.auth())[1]["code"] == "authority_state_not_empty"
    db2 = cl.create_db(template=world["t0213"])
    assert (
        run(
            ["--apply"],
            {
                "FG_DB_MIGRATION_URL": cl.su(db2),
                "FG_DB_RUNTIME_ROLE": cl.role,
                "FG_ENV": "test",
            },
        )[0]
        == 0
    )
    g2 = Gov(
        world, db2, T, FileReplayRegister(tmp_path / "r2.json"), tmp_path, g.policy
    )
    st2 = g2.status()
    boot2 = T.bootstrap(
        status=st2,
        attestation=att,
        runtime_role=cl.role,
        policy_digest=rp.digest(rp.TRUST_POLICY, g.policy["payload"]),
        migration_manifest={"digest": st2["migration_manifest_digest"], "apply": []},
    )
    code, ev = run(
        [
            "--bootstrap",
            "--authorization",
            g2.file("b.json", boot2),
            "--attestation",
            g2.file("a.json", att),
            "--trust-policy",
            g2.file("p.json", g.policy),
        ],
        g2.env(),
        g2.auth(),
    )
    assert (code, ev["applied"]) == (0, []), ev


def test_production_like_environment_is_governed_before_bootstrap(world) -> None:
    cl = world["cluster"]
    db = cl.create_db(template=world["t0213"])
    before = cl.fingerprint(db)
    env = {
        "FG_DB_MIGRATION_URL": cl.su(db),
        "FG_DB_RUNTIME_ROLE": cl.role,
        "FG_ENV": "prod",
    }
    assert run(["--apply"], env)[1]["code"] == "authorization_missing"
    assert cl.fingerprint(db) == before


# ─────────────────────────────────────────────────────────────────────────────
# F: recovery
# ─────────────────────────────────────────────────────────────────────────────


def test_failed_migration_is_recorded_consumed_and_rolled_back(gov: Gov) -> None:
    with migration(gov.mig, NEXT, SYN() + "SELECT 1 / 0;\n"):
        appr, att, _ = gov.release()
        before_catalog = gov.cl.fingerprint(gov.db)
        code, ev = gov.apply(appr, att)
        assert (code, ev["code"], ev.get("sqlstate")) == (
            5,
            "migration_failed",
            "22012",
        ), ev
        assert ev["failure_recorded"]["receipt_sequence"] == 2
        blob = json.dumps(ev).lower()
        assert "by zero" not in blob and '"message"' not in blob  # class name only
        assert (
            gov.cl.fingerprint(gov.db) == before_catalog
        )  # rolled back: only authority rows changed
        assert gov.cl.sql(
            gov.db, f"SELECT to_regclass('public.zz_synthetic_{NEXT}') IS NULL"
        ) == [(True,)]
        assert (
            gov.apply(appr, att)[1]["code"] == "release_replayed"
        )  # never reset to unused


def test_commit_without_register_finalization_is_reconciled(gov: Gov) -> None:
    with migration(gov.mig, NEXT, SYN()):
        appr, att, st = gov.release()
        gov.register.fail_on = {"finalize"}
        code, ev = gov.apply(appr, att)
        assert (code, ev["code"], ev["result"]) == (
            7,
            "register_finalize_failed",
            "committed",
        ), ev
        gov.register.fail_on = set()
        with migration(gov.mig, NEXT2, SYN(NEXT2)):
            nxt_appr, nxt_att, _ = gov.release()
            assert gov.apply(nxt_appr, nxt_att)[1]["code"] == "recovery_required"
            code, ev = run(["--reconcile"], gov.env(), gov.auth())
            assert (code, ev["reconciled"]) == (0, 1), ev
            assert gov.register.head(st["database_id"]).sequence == 2
            assert gov.apply(nxt_appr, nxt_att)[0] == 0


def test_lost_outcome_requires_a_bound_signed_recovery(gov: Gov) -> None:
    import api.schema_migrator as sm

    with migration(gov.mig, NEXT, SYN()):
        appr, att, st = gov.release()
        with pytest.MonkeyPatch.context() as mp:
            mp.setattr(
                sm,
                "_insert_receipt",
                lambda *a, **k: (_ for _ in ()).throw(RuntimeError("disk full")),
            )
            code, ev = gov.apply(appr, att)
        assert (code, ev["code"], ev["failure_recorded"]) == (
            5,
            "receipt_persistence_failed",
            False,
        ), ev
        rid = appr["payload"]["release_id"]
        assert gov.cl.sql(
            gov.db,
            f"SELECT state FROM fg_release_authority.releases WHERE release_id = '{rid}'",
        ) == [("executing",)]
        assert gov.cl.sql(
            gov.db, f"SELECT to_regclass('public.zz_synthetic_{NEXT}') IS NULL"
        ) == [(True,)]
        blocked_appr, blocked_att, st2 = gov.release()
        assert gov.apply(blocked_appr, blocked_att)[1]["code"] in (
            "release_busy",
            "recovery_required",
        )
        rh = gov.register.head(st2["database_id"])
        digest = rp.digest(rp.RELEASE_APPROVAL, appr["payload"])
        T = gov.trust

        def recover(doc):
            return run(
                ["--recover", "--authorization", gov.file("rec.json", doc)],
                gov.env(),
                gov.auth(),
            )

        base = dict(
            recovers=rid,
            recovers_digest=digest,
            action="mark_failed",
            status=st2,
            database_sequence=1,
            register_sequence=rh.sequence,
        )
        assert (
            recover(T.recovery(**{**base, "recovers": str(uuid.uuid4())}))[1]["code"]
            == "recovery_target_mismatch"
        )
        assert (
            recover(T.recovery(**{**base, "recovers_digest": "sha256:" + "0" * 64}))[1][
                "code"
            ]
            == "recovery_target_mismatch"
        )
        wrong_fp = dict(st2, schema_fingerprint="sha256:" + "1" * 64)
        assert (
            recover(T.recovery(**{**base, "status": wrong_fp}))[1]["code"]
            == "recovered_state_mismatch"
        )
        assert (
            recover(T.recovery(**{**base, "database_sequence": 5}))[1]["code"]
            == "recovered_state_mismatch"
        )
        assert (
            recover(resign(T.recovery(**base), T.approver))[1]["code"]
            == "signer_purpose_mismatch"
        )
        good = T.recovery(**base)
        code, ev = recover(good)
        assert code == 0, ev
        assert recover(good)[1]["code"] in (
            "recovery_target_mismatch",
            "recovered_state_mismatch",
            "release_replayed",
        )
        assert gov.cl.sql(
            gov.db,
            f"SELECT state FROM fg_release_authority.releases WHERE release_id = '{rid}'",
        ) == [("abandoned",)]
        assert gov.apply(appr, att)[1]["code"] in (
            "release_replayed",
            "predecessor_mismatch",
        )
        new_appr, new_att, _ = gov.release()
        assert gov.apply(new_appr, new_att)[0] == 0


def test_process_crash_during_execution_is_recoverable_only_by_signature(
    gov: Gov,
) -> None:
    with migration(gov.mig, NEXT, SLOW + SYN()):
        appr, att, st = gov.release()
        p = _spawn(
            gov,
            [
                "--apply",
                "--authorization",
                gov.file("x.json", appr),
                "--attestation",
                gov.file("a.json", att),
            ],
        )
        _wait_for_sleep(gov)
        p.send_signal(signal.SIGKILL)
        p.communicate(timeout=30)
        for _ in range(50):  # the server notices the dead client and rolls back
            if not gov.cl.sql(
                gov.db,
                "SELECT 1 FROM pg_stat_activity WHERE application_name = 'fg-schema-migrator'",
            ):
                break
            time.sleep(0.2)
        rid = appr["payload"]["release_id"]
        assert gov.cl.sql(
            gov.db,
            f"SELECT state FROM fg_release_authority.releases WHERE release_id = '{rid}'",
        ) == [("executing",)]
        assert gov.cl.sql(
            gov.db, f"SELECT to_regclass('public.zz_synthetic_{NEXT}') IS NULL"
        ) == [(True,)]
        nxt, natt, st2 = gov.release()
        assert gov.apply(nxt, natt)[1]["code"] in ("release_busy", "recovery_required")
        rh = gov.register.head(st2["database_id"])
        rec = gov.trust.recovery(
            recovers=rid,
            recovers_digest=rp.digest(rp.RELEASE_APPROVAL, appr["payload"]),
            action="mark_failed",
            status=st2,
            database_sequence=1,
            register_sequence=rh.sequence,
        )
        assert (
            run(
                ["--recover", "--authorization", gov.file("r.json", rec)],
                gov.env(),
                gov.auth(),
            )[0]
            == 0
        )


# ─────────────────────────────────────────────────────────────────────────────
# G: database privileges
# ─────────────────────────────────────────────────────────────────────────────


def test_runtime_role_cannot_touch_release_authority_or_the_ledger(gov: Gov) -> None:
    from sqlalchemy.exc import DBAPIError

    rt = create_engine(gov.cl.rt(gov.db), poolclass=NullPool)
    denied = []
    try:
        for sql in (
            "SELECT count(*) FROM fg_release_authority.releases",
            "INSERT INTO fg_release_authority.revocations (revocation_id, kind, subject, document_digest, document, effective_at)"
            f" VALUES (gen_random_uuid(), 'release', 'x', 'sha256:{'2' * 64}', '{{}}', now())",
            "UPDATE fg_release_authority.releases SET state = 'failed'",
            "DELETE FROM fg_release_authority.receipts",
            "UPDATE fg_release_authority.trust_policies SET document = '{}'",
            "INSERT INTO schema_migrations (version) VALUES ('0999')",
            "DELETE FROM schema_migrations WHERE version = '0213'",
            "INSERT INTO schema_compatibility (version, min_artifact_head) VALUES ('0999', '0001')",
            "SET ROLE fg_user",
            "CREATE TABLE fg_release_authority.zz (id int)",
        ):
            with rt.connect() as c:
                try:
                    c.exec_driver_sql(sql)
                except DBAPIError as exc:
                    c.rollback()
                    denied.append(getattr(exc.orig, "sqlstate", None))
                    continue
                c.rollback()
            raise AssertionError(f"runtime role was allowed: {sql}")
        with rt.connect() as c:
            assert (
                c.execute(text("SELECT count(*) FROM schema_migrations")).scalar_one()
                > 200
            )  # read stays allowed
            assert (
                c.execute(
                    text(
                        "SELECT has_schema_privilege(current_user, 'fg_release_authority', 'USAGE')"
                    )
                ).scalar()
                is False
            )
    finally:
        rt.dispose()
    assert set(denied) <= {"42501"}, denied


# ─────────────────────────────────────────────────────────────────────────────
# Legacy entrypoints, status and the runtime
# ─────────────────────────────────────────────────────────────────────────────


def test_legacy_schema_paths_cannot_change_a_governed_database(gov: Gov) -> None:
    from api.db import init_db, reset_engine_cache
    from api.db_migrations import main as legacy_cli
    from api.release_protocol import ReleaseAuthorityError

    with migration(gov.mig, NEXT, SYN()):
        before = gov.state()
        with pytest.MonkeyPatch.context() as mp:
            mp.delenv("FG_DB_EXECUTION_MODE", raising=False)
            mp.setenv("FG_DB_URL", gov.cl.rt(gov.db))
            mp.setenv("FG_DB_MIGRATION_URL", gov.cl.su(gov.db))
            reset_engine_cache()
            try:
                with pytest.raises(ReleaseAuthorityError) as ei:
                    init_db()  # historical API boot
                assert ei.value.code == "governed_authority_required"
                with pytest.raises(ReleaseAuthorityError):
                    legacy_cli(["--backend", "postgres", "--apply"])  # historical CLI
            finally:
                reset_engine_cache()
        assert (
            run(["--apply"], gov.env(), gov.auth())[1]["code"]
            == "authorization_missing"
        )
        assert gov.state() == before
    # with nothing pending the historical boot still starts (transition safety)
    with pytest.MonkeyPatch.context() as mp:
        mp.delenv("FG_DB_EXECUTION_MODE", raising=False)
        mp.setenv("FG_DB_URL", gov.cl.rt(gov.db))
        mp.setenv("FG_DB_MIGRATION_URL", gov.cl.su(gov.db))
        reset_engine_cache()
        try:
            init_db()
        finally:
            reset_engine_cache()


def test_legacy_cli_invoked_by_path_reaches_the_governance_guard(world) -> None:
    """CI runs ``python api/db_migrations.py`` by path (sys.path[0] == api/);
    the guard's ``api.*`` import must resolve when migrations are pending."""
    cl = world["cluster"]
    db = cl.create_db(template=world["t0213"])  # 0214 pending, never governed
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith(("FG_DB", "DATABASE_URL", "PYTHONPATH"))
    }
    env.update({"FG_DB_URL": cl.su(db), "FG_ENV": "test"})
    out = subprocess.run(
        [sys.executable, "api/db_migrations.py", "--backend", "postgres", "--apply"],
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert out.returncode == 0, out.stderr
    assert "Applied migrations: " + ", ".join(AFTER_0213) in out.stdout


def test_status_is_read_only_and_needs_no_write_authority(gov: Gov) -> None:
    with migration(gov.mig, NEXT, SYN()):
        before = gov.state()
        st = gov.status()
        assert st["pending_versions"] == [NEXT] and st["authority"] == "governed"
        assert gov.state() == before
        reader, pw = gov.cl.create_role()
        gov.cl.sql(
            gov.db,
            f"GRANT USAGE ON SCHEMA fg_release_authority TO {reader};"
            f" GRANT SELECT ON ALL TABLES IN SCHEMA fg_release_authority TO {reader};"
            f" GRANT SELECT ON schema_migrations TO {reader}",
        )
        st = gov.status()  # the grants are security-relevant catalog state
        code, st2 = run(
            ["--status"], gov.env(FG_DB_STATUS_URL=gov.cl.rt(gov.db, reader, pw))
        )
        assert code == 0 and st2["schema_fingerprint"] == st["schema_fingerprint"], st2
        assert (
            gov.cl.password not in json.dumps(st2)
            and pw not in json.dumps(st2)
            and "@" not in json.dumps(st2)
        )
        # a role that cannot read the authority still gets a fail-closed report
        nobody, pw2 = gov.cl.create_role()
        gov.cl.sql(gov.db, f"GRANT SELECT ON schema_migrations TO {nobody}")
        code, st3 = run(
            ["--status"], gov.env(FG_DB_STATUS_URL=gov.cl.rt(gov.db, nobody, pw2))
        )
        assert (code, st3["authority"]) == (0, "unknown")


def test_restricted_runtime_requires_declared_compatibility_for_newer_schemas(
    gov: Gov,
) -> None:
    from api.schema_authority import verify_restricted_runtime

    with migration(gov.mig, NEXT, SYN()):
        appr, att, _ = gov.release()
        assert gov.apply(appr, att)[0] == 0
    rt = create_engine(gov.cl.rt(gov.db), poolclass=NullPool)
    try:
        # this artifact (repository head) on a schema with the declared NEXT: accepted
        assert verify_restricted_runtime(rt, {}).analysis.code == "schema_ahead"
        gov.cl.sql(
            gov.db, "INSERT INTO schema_migrations (version) VALUES (:v)", v=NEXT2
        )
        from api.schema_authority import SchemaAuthorityError

        with pytest.raises(SchemaAuthorityError) as ei:
            verify_restricted_runtime(rt, {})
        assert ei.value.detail.startswith("schema_ahead_undeclared")
    finally:
        rt.dispose()


def test_tenant_binding_survives_a_commit_within_the_session(gov: Gov) -> None:
    """Existing runtime behaviour on a governed database: the canonical
    tenant_session re-binds app.tenant_id at the start of every transaction
    of the Session, so a second transaction after commit still sees exactly
    the bound tenant's rows (FORCE RLS) and nothing of another tenant."""
    from api.db import reset_engine_cache, tenant_session
    from api.db_models_field_assessment import FaEngagement

    tenants = [f"syn-rb-{uuid.uuid4().hex[:8]}" for _ in range(2)]
    for t in tenants:
        gov.cl.sql(
            gov.db,
            "INSERT INTO tenants (tenant_id, display_name, lifecycle_state) VALUES (:t, :n, 'active')",
            t=t,
            n=t,
        )
    stamp = "2026-12-02T00:00:00+00:00"
    with pytest.MonkeyPatch.context() as mp:
        mp.setenv("FG_DB_URL", gov.cl.rt(gov.db))
        mp.delenv("FG_DB_EXECUTION_MODE", raising=False)
        reset_engine_cache()
        try:
            for t in tenants:
                with tenant_session(t) as s:
                    s.add(
                        FaEngagement(
                            id=uuid.uuid4().hex,
                            tenant_id=t,
                            client_name="Syn",
                            assessor_id="syn",
                            assessment_type="security",
                            status="in_progress",
                            engagement_metadata={},
                            created_at=stamp,
                            updated_at=stamp,
                        )
                    )
                    s.commit()
                    # second transaction of the same Session, after commit
                    assert (
                        s.execute(text("SELECT count(*) FROM fa_engagements")).scalar()
                        == 1
                    )
                    s.commit()
                    assert (
                        s.execute(
                            text(
                                "SELECT count(*) FROM fa_engagements WHERE tenant_id <> :t"
                            ),
                            {"t": t},
                        ).scalar()
                        == 0
                    )
        finally:
            reset_engine_cache()
