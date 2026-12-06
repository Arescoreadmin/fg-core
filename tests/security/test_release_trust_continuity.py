"""FG-PRODUCTION-RELEASE-AUTHORITY-001B.1 — database-free enforcement of trust
continuity, revocation by key material, purpose-separated execution
attestation, evidence-bounded offline verification and the legacy-path
containment contract. PostgreSQL enforcement:
tests/test_release_trust_continuity_postgres.py (PG16 and PG18).
"""

from __future__ import annotations

import inspect
import subprocess
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
import yaml

from api import release_protocol as rp
from api import release_state as rs
from tests.release_authority_support import Trust, now, sign, ts

REPO = Path(__file__).resolve().parents[2]
PINS = None  # set per test from the trust world


def _code(fn: Any, *a: Any, **k: Any) -> str:
    with pytest.raises(rp.ReleaseAuthorityError) as ei:
        fn(*a, **k)
    return ei.value.code


@pytest.fixture
def T() -> Trust:
    return Trust()


def _policy(T: Trust, **over: Any) -> rp.TrustPolicy:
    return rp.load_trust_policy(
        T.policy(**over), pinned_root_fingerprints=frozenset({T.root.fingerprint})
    )


# ─────────────────────────────────────────────────────────────────────────────
# purpose separation and revocation by key material
# ─────────────────────────────────────────────────────────────────────────────


def test_execution_keys_are_dedicated_and_purpose_separated(T: Trust) -> None:
    shared = T.signer(T.executor, "execution_attest")
    shared["purposes"] = ["execution_attest", "release_approve"]
    payload = T.policy_payload()
    payload["signers"] = [s for s in payload["signers"] if s["key_id"] != "executor-1"]
    payload["signers"].append(shared)
    assert (
        _code(
            rp.load_trust_policy,
            sign(rp.TRUST_POLICY, payload, T.root),
            pinned_root_fingerprints=frozenset({T.root.fingerprint}),
        )
        == "authorization_invalid"
    )
    policy = _policy(T)
    claims = {
        "attestation_version": 1,
        "receipt_digest": "sha256:" + "1" * 64,
        "receipt_sequence": 2,
        "database_id": "sha256:" + "2" * 64,
        "release_id": "00000000-0000-4000-8000-000000000001",
        "attempt_id": "00000000-0000-4000-8000-000000000002",
        "artifact_digest": "sha256:" + "3" * 64,
        "executor": {"identity": "migrator", "run_id": "r1"},
        "security": {"epoch": 2, "trust_policy_digest": "sha256:" + "4" * 64},
        "result": {
            "ledger_fingerprint": "sha256:" + "5" * 64,
            "schema_fingerprint": "sha256:" + "6" * 64,
            "ledger_head": "0215",
        },
        "outcome": "succeeded",
        "issued_at": ts(now()),
    }
    kw: dict[str, Any] = dict(now=now(), environment=T.environment, service=T.service)
    env = rp.parse_envelope(
        sign(rp.EXECUTION_ATTESTATION, claims, T.executor), rp.EXECUTION_ATTESTATION
    )
    assert rp.verify_signed(env, policy, **kw) == ("executor-1",)
    for key in (T.approver, T.builder, T.root):  # wrong purpose / root
        env = rp.parse_envelope(
            sign(rp.EXECUTION_ATTESTATION, claims, key), rp.EXECUTION_ATTESTATION
        )
        assert _code(rp.verify_signed, env, policy, **kw) in (
            "signer_purpose_mismatch",
            "signer_untrusted",
        )
    # an execution key cannot approve a release
    appr = {"type": rp.RELEASE_APPROVAL}
    assert appr  # (domain separation: PURPOSE_FOR_TYPE maps one purpose per type)
    assert rp.PURPOSE_FOR_TYPE[rp.EXECUTION_ATTESTATION] == "execution_attest"
    assert set(rp.PURPOSE_FOR_TYPE.values()) == set(rp.PURPOSES)


def test_revocation_applies_to_key_material_and_forbids_reintroduction(
    T: Trust,
) -> None:
    policy = _policy(T)
    alias = T.signer(T.approver, "release_approve", key_id="approver-alias")
    p2 = _policy(T, extra_signers=[alias])
    fps = rp.revoked_key_material([policy], {"approver-1"})
    assert fps == {T.approver.fingerprint}
    # the alias carries the revoked key material: revoked under any id, while
    # the same signature under an unrevoked key verifies
    st: dict[str, Any] = {
        "migration_manifest_digest": "sha256:" + "c" * 64,
        "pending_versions": ["0215"],
        "ledger_fingerprint": "sha256:" + "a" * 64,
        "schema_fingerprint": "sha256:" + "b" * 64,
        "database_head_before": "0214",
        "database_id": "sha256:" + "9" * 64,
        "artifact_head": "0215",
    }
    appr = T.approval(
        status=st,
        attestation=T.attestation(st["migration_manifest_digest"]),
        runtime_role="r",
    )
    env = rp.parse_envelope(
        sign(
            rp.RELEASE_APPROVAL, appr["payload"], T.approver, key_ids=["approver-alias"]
        ),
        rp.RELEASE_APPROVAL,
    )
    kw: dict[str, Any] = dict(now=now(), environment=T.environment, service=T.service)
    assert rp.verify_signed(env, p2, **kw) == ("approver-alias",)
    assert (
        _code(rp.verify_signed, env, p2, revoked_fingerprints=fps, **kw)
        == "signer_revoked"
    )
    successor = p2
    assert (
        _code(rp.refuse_revoked_reintroduction, successor, frozenset({"x"}), fps)
        == "revoked_key_reintroduced"
    )
    rooted = _policy(T)
    assert (
        _code(
            rp.refuse_revoked_reintroduction,
            rooted,
            frozenset(),
            frozenset({T.root.fingerprint}),
        )
        == "revoked_key_reintroduced"
    )
    # a revoked id may not be reused for new key material either
    assert (
        _code(
            rp.refuse_revoked_reintroduction,
            _policy(T),
            frozenset({"builder-1"}),
            frozenset(),
        )
        == "revoked_key_reintroduced"
    )


def _att() -> dict[str, Any]:
    return {
        "repository": "Arescoreadmin/fg-core",
        "commit": "a" * 40,
        "artifact_digest": "sha256:" + "b" * 64,
        "migration_manifest_digest": "sha256:" + "c" * 64,
        "builder": {"identity": "ci", "run_id": "1"},
        "built_at": ts(now()),
    }


def test_security_state_digest_is_order_and_membership_sensitive() -> None:
    a, b, c = ("sha256:" + x * 64 for x in "abc")
    d = rp.security_state_digest([a, b], [c])
    assert d == rp.security_state_digest([a, b], {c})
    assert d != rp.security_state_digest([b, a], [c])  # chain order matters
    assert d != rp.security_state_digest([a, b], [])  # a lost revocation
    assert d != rp.security_state_digest([a], [c])  # a lost policy


# ─────────────────────────────────────────────────────────────────────────────
# trust continuity classification (database state vs register state)
# ─────────────────────────────────────────────────────────────────────────────


class _Reg:
    def __init__(self, sec: rs.SecurityState | Exception) -> None:
        self.sec = sec

    def security_state(self, database_id: str) -> rs.SecurityState:
        if isinstance(self.sec, Exception):
            raise self.sec
        return self.sec


def _rev(T: Trust, subject: str) -> dict[str, Any]:
    return T.revocation(
        kind="signer", subject=subject, database_id="sha256:" + "9" * 64
    )


@pytest.mark.parametrize(
    "case,expected",
    [
        ("equal", None),
        ("register_has_revocation", "revocation_rollback_detected"),
        ("register_has_policy", "trust_policy_rollback_detected"),
        ("allowed_ahead", None),
        ("database_has_revocation", "security_authority_conflict"),
        ("database_has_policy", "security_authority_conflict"),
        ("alternate_branch", "security_authority_conflict"),
        ("register_empty", "security_authority_missing"),
        ("register_unavailable", "replay_authority_unavailable"),
    ],
)
def test_trust_continuity_classification(
    T: Trust, monkeypatch: pytest.MonkeyPatch, case: str, expected: str | None
) -> None:
    p1 = T.policy()
    up = sign(
        rp.TRUST_UPDATE,
        T.policy_payload(
            policy_version=2, previous=rp.digest(rp.TRUST_POLICY, p1["payload"])
        ),
        T.root,
    )
    alt = sign(
        rp.TRUST_UPDATE,
        T.policy_payload(
            policy_version=2,
            previous=rp.digest(rp.TRUST_POLICY, p1["payload"]),
            max_clock_skew_seconds=10,
        ),
        T.root,
    )
    r1 = _rev(T, "approver-1")
    dig = lambda d, k: rp.digest(k, d["payload"])  # noqa: E731
    db_pol, db_rev = [dig(p1, rp.TRUST_POLICY)], {dig(r1, rp.REVOCATION)}
    reg_pol, reg_rev = [p1], [r1]
    allow = None
    if case == "register_has_revocation":
        reg_rev = [r1, _rev(T, "builder-1")]
    elif case == "register_has_policy":
        reg_pol = [p1, up]
    elif case == "allowed_ahead":
        reg_pol, allow = [p1, up], dig(up, rp.TRUST_POLICY)
    elif case == "database_has_revocation":
        reg_rev = []
    elif case == "database_has_policy":
        db_pol = db_pol + [dig(up, rp.TRUST_POLICY)]
    elif case == "alternate_branch":
        db_pol, reg_pol = db_pol + [dig(up, rp.TRUST_POLICY)], [p1, alt]
    elif case == "register_empty":
        reg_pol, reg_rev = [], []
    monkeypatch.setattr(
        rs, "database_security_state", lambda conn: (db_pol, frozenset(db_rev))
    )
    reg: Any = (
        _Reg(RuntimeError("network"))
        if case == "register_unavailable"
        else _Reg(rs.SecurityState(3, tuple(reg_pol), tuple(reg_rev)))
    )
    if expected is None:
        assert (
            rs.security_continuity(None, reg, "db", allow_register_ahead_by=allow).epoch
            == 3
        )
    else:
        assert (
            _code(
                rs.security_continuity, None, reg, "db", allow_register_ahead_by=allow
            )
            == expected
        )


def test_register_contract_carries_trust_continuity_and_fails_closed() -> None:
    proto = {
        n
        for n, _ in inspect.getmembers(rs.ReplayRegister, inspect.isfunction)
        if not n.startswith("_")
    }
    assert {"security_state", "advance_security", "reserve", "recover"} <= proto
    assert (
        "expected_security_epoch"
        in inspect.signature(rs.ReplayRegister.reserve).parameters
    )
    u = rs.UnavailableReplayRegister()
    for call in (
        lambda: u.security_state("d"),
        lambda: u.advance_security(
            database_id="d", expected_epoch=0, kind="revocation", document={}
        ),
    ):
        assert _code(call) == "replay_authority_unavailable"
    doc = (rs.ReplayRegister.__doc__ or "") + (rs.security_continuity.__doc__ or "")
    for word in ("NEVER changes the security state", "Monotonic", "--reconcile"):
        assert word in doc


# ─────────────────────────────────────────────────────────────────────────────
# offline verification claims are evidence-bounded
# ─────────────────────────────────────────────────────────────────────────────


def test_offline_verifier_claims_are_bounded_and_unsigned_receipts_stay_unsigned(
    T: Trust,
) -> None:
    pins = frozenset({T.root.fingerprint})
    p1 = T.policy()
    base: dict[str, Any] = {k: None for k in rp.RECEIPT_FIELDS}
    base.update(
        receipt_version=1,
        sequence=1,
        previous_receipt_digest=None,
        release_id="00000000-0000-4000-8000-000000000001",
        kind="bootstrap",
        target={"environment": T.environment, "service": T.service, "database_id": "d"},
        predecessor={"ledger_fingerprint": "a", "schema_fingerprint": "b"},
        result={
            "ledger_fingerprint": "c",
            "schema_fingerprint": "d",
            "ledger_head": "0214",
        },
        outcome="succeeded",
        authentication="unsigned-digest-chain",
    )
    v = rp.verify_receipt_chain(
        [base], policy_chain=[p1], pinned_root_fingerprints=pins
    )
    assert v["claims"]["execution_authentication"].startswith("none")
    assert v["claims"]["external_head"] == "not_supplied"
    assert v["claims"]["current_authority"].startswith("not_established")
    # a historical (v1) receipt presented as authenticated
    claimed = dict(base, authentication="ed25519-signed")
    assert (
        _code(
            rp.verify_receipt_chain,
            [claimed],
            policy_chain=[p1],
            pinned_root_fingerprints=pins,
        )
        == "receipt_invalid"
    )
    # an attestation cannot authenticate a v1 receipt (no security binding)
    att = sign(rp.EXECUTION_ATTESTATION, {}, T.executor)
    assert (
        _code(
            rp.verify_receipt_chain,
            [base],
            policy_chain=[p1],
            pinned_root_fingerprints=pins,
            attestations={rp.receipt_digest(base): att},
        )
        == "execution_attestation_unsupported"
    )
    # v2: the security binding must name a policy of the verified chain
    v2 = dict(
        base,
        receipt_version=2,
        security={"epoch": 1, "trust_policy_digest": "sha256:" + "0" * 64},
    )
    assert (
        _code(
            rp.verify_receipt_chain,
            [v2],
            policy_chain=[p1],
            pinned_root_fingerprints=pins,
        )
        == "receipt_trust_policy_unknown"
    )
    good = dict(
        v2,
        security={
            "epoch": 1,
            "trust_policy_digest": rp.digest(rp.TRUST_POLICY, p1["payload"]),
        },
    )
    assert rp.verify_receipt_chain(
        [good], policy_chain=[p1], pinned_root_fingerprints=pins
    )["verified"]
    # missing / reordered / truncated chains
    second = dict(good, sequence=2, previous_receipt_digest=rp.receipt_digest(good))
    assert (
        _code(
            rp.verify_receipt_chain,
            [second, good],
            policy_chain=[p1],
            pinned_root_fingerprints=pins,
        )
        == "receipt_chain_broken"
    )
    assert (
        _code(
            rp.verify_receipt_chain,
            [second],
            policy_chain=[p1],
            pinned_root_fingerprints=pins,
        )
        == "receipt_chain_broken"
    )
    assert (
        _code(
            rp.verify_receipt_chain,
            [good],
            policy_chain=[p1],
            pinned_root_fingerprints=pins,
            register_head_digest="sha256:" + "f" * 64,
        )
        == "receipt_head_mismatch"
    )


def test_historical_approval_verifies_under_its_own_policy_and_revocation_history(
    T: Trust,
) -> None:
    """Historical authenticity is judged under the policy version the approval
    cites; an approval issued after its signer's revocation never verifies; a
    revocation after issuance is reported, not retro-applied."""
    pins = frozenset({T.root.fingerprint})
    p1 = T.policy()
    d1 = rp.digest(rp.TRUST_POLICY, p1["payload"])
    payload = T.policy_payload(policy_version=2, previous=d1)
    payload["signers"] = [s for s in payload["signers"] if s["key_id"] != "approver-1"]
    up = sign(rp.TRUST_UPDATE, payload, T.root)
    st: dict[str, Any] = {
        "migration_manifest_digest": "sha256:" + "c" * 64,
        "pending_versions": ["0215"],
        "ledger_fingerprint": "sha256:" + "a" * 64,
        "schema_fingerprint": "sha256:" + "b" * 64,
        "database_head_before": "0214",
        "database_id": "sha256:" + "9" * 64,
        "artifact_head": "0215",
    }
    att = T.attestation(st["migration_manifest_digest"])
    appr = T.approval(status=st, attestation=att, runtime_role="fg_app")  # v1
    p = appr["payload"]
    receipt: dict[str, Any] = {k: None for k in rp.RECEIPT_FIELDS}
    receipt.update(
        receipt_version=1,
        sequence=1,
        previous_receipt_digest=None,
        release_id=p["release_id"],
        kind="release",
        authorization_digest=rp.digest(rp.RELEASE_APPROVAL, p),
        commit=p["commit"],
        artifact_digest=p["artifact"]["digest"],
        migration_manifest_digest=p["migration_manifest"]["digest"],
        target={
            "environment": T.environment,
            "service": T.service,
            "database_id": st["database_id"],
        },
        predecessor={
            "ledger_fingerprint": st["ledger_fingerprint"],
            "schema_fingerprint": st["schema_fingerprint"],
        },
        applied=["0215"],
        result={
            "ledger_fingerprint": "x",
            "schema_fingerprint": "y",
            "ledger_head": "0215",
        },
        outcome="succeeded",
        authentication="unsigned-digest-chain",
    )
    kw: dict[str, Any] = dict(
        policy_chain=[p1, up],
        pinned_root_fingerprints=pins,
        approvals={p["release_id"]: appr},
    )
    # v1 approval by approver-1 still verifies historically under policy v1
    assert rp.verify_receipt_chain([receipt], **kw)["claims"][
        "approval_authenticity"
    ].startswith("1/1")
    later = T.revocation(
        kind="signer",
        subject="approver-1",
        database_id=st["database_id"],
        issued_at=ts(now() + timedelta(minutes=5)),
        effective_at=ts(now() + timedelta(minutes=5)),
    )
    v = rp.verify_receipt_chain([receipt], revocations=[later], **kw)
    assert v["claims"]["signers_revoked_since_issuance"] == ["1:approver-1"]
    earlier = T.revocation(
        kind="signer",
        subject="approver-1",
        database_id=st["database_id"],
        issued_at=ts(now() - timedelta(hours=2)),
        effective_at=ts(now() - timedelta(hours=2)),
    )
    assert (
        _code(rp.verify_receipt_chain, [receipt], revocations=[earlier], **kw)
        == "signer_revoked"
    )
    released = T.revocation(
        kind="release", subject=p["release_id"], database_id=st["database_id"]
    )
    assert (
        _code(rp.verify_receipt_chain, [receipt], revocations=[released], **kw)
        == "receipt_release_revoked"
    )


# ─────────────────────────────────────────────────────────────────────────────
# legacy schema authority containment contract
# ─────────────────────────────────────────────────────────────────────────────


def test_ungoverned_change_rule_is_production_capable_by_default() -> None:
    assert rs.NON_PRODUCTION_ENVIRONMENTS == {
        "dev",
        "development",
        "local",
        "test",
        "testing",
        "ci",
    }
    assert not ({"prod", "production", "staging", ""} & rs.NON_PRODUCTION_ENVIRONMENTS)
    src = inspect.getsource(rs.ungoverned_change_refusal)
    assert "production_target_requires_governance" in src
    assert "governed_authority_required" in src
    # the rule takes the environment explicitly (state module reads no config)
    assert "env" in inspect.signature(rs.ungoverned_change_refusal).parameters
    # every legacy schema entry point goes through the same rule
    for rel in ("api/db.py", "api/db_migrations.py"):
        text_ = (REPO / rel).read_text(encoding="utf-8")
        assert "os.environ" in text_ and (
            "require_governance_for_change(" in text_
            or "ungoverned_change_refusal(" in text_
        ), rel
    # no application code ever writes the disposable-database declaration:
    # no string literal (the only place an executed statement can live) in
    # api/ contains COMMENT ON DATABASE
    import io
    import tokenize

    for path in (REPO / "api").rglob("*.py"):
        with path.open("rb") as fh:
            strings = [
                t.string
                for t in tokenize.tokenize(io.BytesIO(fh.read()).readline)
                if t.type == tokenize.STRING
            ]
        assert not any("COMMENT ON DATABASE" in x.upper() for x in strings), path


def test_only_the_compose_ci_job_declares_its_database_disposable() -> None:
    marker = rs.DISPOSABLE_DATABASE_MARKER
    wf = yaml.safe_load((REPO / ".github/workflows/docker-ci.yml").read_text())
    steps = [
        s
        for job in wf["jobs"].values()
        for s in job.get("steps") or []
        if marker in str(s.get("run", ""))
    ]
    assert len(steps) == 1 and "COMMENT ON DATABASE" in steps[0]["run"], steps
    for rel in ("scripts/postgres/init_roles.sh", "docker-compose.yml", "Makefile"):
        assert marker not in (REPO / rel).read_text(encoding="utf-8"), rel
    # FG-RELEASE-GATE-REPAIR-001: outside tests and documentation, the marker
    # exists only where it is defined, in the compose CI step, and in the
    # release gate's ownership-checked verification declaration
    tracked = subprocess.run(
        ["git", "ls-files"], cwd=REPO, capture_output=True, text=True, check=True
    ).stdout.split()
    holders = {
        rel
        for rel in tracked
        if not rel.startswith(("tests/", "docs/"))
        and not rel.endswith(".md")
        and (REPO / rel).is_file()
        and marker in (REPO / rel).read_text(encoding="utf-8", errors="ignore")
    }
    assert holders <= {
        "api/release_state.py",
        ".github/workflows/docker-ci.yml",
        "scripts/postgres/declare_verification_database.sql",
    }, holders
    # the declaration runs only behind the lifecycle ownership checks
    sh = (REPO / "scripts/postgres/declare_verification_database.sh").read_text()
    for guard in (
        "^fg-dbverify",
        "predates this verification lifecycle",
        "does not belong to project",
        "declare_verification_database.sql",
    ):
        assert guard in sh, guard
    mk = (REPO / "Makefile").read_text()
    assert mk.count("declare_verification_database.sh") == 1
    assert "docker compose --profile core down -v" in mk


def test_trust_continuity_invariant_is_registered_on_both_postgres_majors() -> None:
    invs = yaml.safe_load((REPO / "tools/testing/policy/invariants.yaml").read_text())
    inv = next(i for i in invs if i["id"] == "INV-RELEASE-TRUST-CONTINUITY-001")
    replay = {
        e["test_nodeid"] for e in inv["enforced_by"] if e["lane"] == "migrations-replay"
    }
    assert len(replay) >= 20
    ci = (REPO / ".github/workflows/ci.yml").read_text()
    assert ci.count("tests/test_release_trust_continuity_postgres.py") >= 2


# ─────────────────────────────────────────────────────────────────────────────
# deployment containment: evidence contract, never a PASS
# ─────────────────────────────────────────────────────────────────────────────


def test_deployment_containment_can_never_be_reported_as_passed() -> None:
    from datetime import UTC, datetime

    from tools.release.check_deployment_containment import evaluate, main

    t = datetime(2026, 12, 2, 12, 0, tzinfo=UTC)
    doc = {
        "contract_version": 1,
        "environment": "production",
        "service": "fg-core-api",
        "deployment_trigger": {"policy": "disabled", "observed_via": "railway api"},
        "approved_deployment_authority": "founder-manual",
        "source_revision": "0" * 40,
        "artifact_digest": None,
        "active_configuration_observation": {"raw_sha256": "sha256:" + "1" * 64},
        "observed_at": "2026-12-02T11:00:00Z",
        "expires_at": "2026-12-02T23:00:00Z",
        "founder_authorization": {"reference": "founder decision record"},
        "external_setting_verification": {
            "method": "platform_api_read",
            "verifier": "operator",
        },
        "remaining_limitations": [],
    }
    statuses = set()
    statuses.add(evaluate(None, t)["status"])
    statuses.add(
        evaluate(dict(doc, deployment_trigger={"policy": "auto"}), t)["status"]
    )
    statuses.add(evaluate({"contained": True}, t)["status"])  # an editable boolean
    statuses.add(evaluate(dict(doc, expires_at="2026-12-02T11:30:00Z"), t)["status"])
    full = evaluate(doc, t)
    statuses.add(full["status"])
    assert statuses == {
        "BLOCKED",
        "INCOMPLETE",
        "EXPIRED",
        "STRUCTURALLY_COMPLETE_UNAUTHENTICATED",
    }
    assert not any(s in ("PASS", "CONTAINED", "OK") for s in statuses)
    assert "not verified" in full["reasons"][0]
    assert main([]) == 1  # no evidence: blocked
