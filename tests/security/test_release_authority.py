"""FG-PRODUCTION-RELEASE-AUTHORITY-001B — protocol, trust and static guards.

Database-free. Persistence, concurrency, replay and recovery are proven on
PostgreSQL 16 and 18 by tests/test_release_authority_postgres.py.
"""

from __future__ import annotations

import ast
import base64
import json
import os
from datetime import timedelta
from pathlib import Path

import pytest
import yaml

from api import release_protocol as rp
from tests.release_authority_support import Key, Trust, now, sign, ts

REPO = Path(__file__).resolve().parents[2]


def _src(rel: str) -> str:
    return (REPO / rel).read_text(encoding="utf-8")


def _code(fn, *a, **k) -> str:
    with pytest.raises(rp.ReleaseAuthorityError) as ei:
        fn(*a, **k)
    return ei.value.code


def _noncanonical(sig: str) -> str:
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    body = sig.rstrip("=")
    last = alphabet.index(body[-1])
    variant = body[:-1] + alphabet[last ^ 0b1111 & 0b1111 | (last & ~0b1111)]
    if variant == body:
        variant = body[:-1] + alphabet[last | 1]
    assert (
        base64.b64decode(variant + "==") == base64.b64decode(sig)
        and variant + "==" != sig
    )
    return variant + "=="


@pytest.fixture
def T() -> Trust:
    return Trust()


def _policy(T: Trust) -> rp.TrustPolicy:
    return rp.load_trust_policy(
        T.policy(), pinned_root_fingerprints=frozenset({T.root.fingerprint})
    )


def _attestation_payload() -> dict:
    return {
        "repository": "Arescoreadmin/fg-core",
        "commit": "a" * 40,
        "artifact_digest": "sha256:" + "b" * 64,
        "migration_manifest_digest": "sha256:" + "c" * 64,
        "builder": {"identity": "ci", "run_id": "1"},
        "built_at": ts(now()),
    }


def test_strict_parser_refuses_ambiguous_documents(T: Trust) -> None:
    good = json.dumps(T.policy()).encode()
    assert rp.parse_document(good)["type"] == "trust_policy"
    bad = {
        b"": "authorization_missing",
        b'{"a": 1, "a": 2}': "authorization_invalid",
        b'{"a": 1.5}': "authorization_invalid",
        b'{"a": NaN}': "authorization_invalid",
        b'{"a": Infinity}': "authorization_invalid",
        b"[1, 2]": "authorization_invalid",
        b"\xff\xfe": "authorization_invalid",
        b'{"a": ' + b"[" * 20 + b"]" * 20 + b"}": "authorization_invalid",
        b'{"pad": "' + b"x" * rp.MAX_DOCUMENT_BYTES + b'"}': "authorization_invalid",
    }
    for raw, code in bad.items():
        assert _code(rp.parse_document, raw) == code, raw[:40]
    doc = T.policy()
    for mutate, code in (
        (lambda d: d.update(extra=1), "authorization_invalid"),
        (lambda d: d["payload"].update(extra=1), "authorization_invalid"),
        (lambda d: d["payload"].pop("roots"), "authorization_invalid"),
        (lambda d: d.update(version=2), "unsupported_version"),
        (lambda d: d.update(version=True), "unsupported_version"),
        (lambda d: d.update(protocol="other"), "authorization_invalid"),
        (lambda d: d["signatures"][0].update(alg="ES256"), "unsupported_algorithm"),
        (lambda d: d["signatures"][0].update(sig="AAAA"), "authorization_invalid"),
        (
            # non-canonical base64: same 64 bytes, non-zero padding bits
            lambda d: d["signatures"][0].update(
                sig=_noncanonical(d["signatures"][0]["sig"])
            ),
            "authorization_invalid",
        ),
        (
            lambda d: d["signatures"].append(dict(d["signatures"][0])),
            "authorization_invalid",
        ),
        (
            lambda d: d["payload"].update(issued_at="2026-12-01T10:00:00+00:00"),
            "authorization_invalid",
        ),
        (
            lambda d: d["payload"].update(issued_at="2026-13-01T10:00:00Z"),
            "authorization_invalid",
        ),
        (lambda d: d["payload"].update(policy_version="1"), "authorization_invalid"),
        (
            lambda d: d["payload"]["signers"][0].update(
                purposes=["release_approve", "release_approve"]
            ),
            "authorization_invalid",
        ),
        (
            lambda d: d["payload"]["signers"][0].update(purposes=["superuser"]),
            "authorization_invalid",
        ),
        (
            lambda d: d["payload"].update(max_validity_seconds=10**9),
            "authorization_invalid",
        ),
    ):
        d = json.loads(json.dumps(doc))
        mutate(d)
        assert _code(rp.parse_envelope, d, rp.TRUST_POLICY) == code


def test_domain_separation_prevents_cross_purpose_signatures(T: Trust) -> None:
    payload = _attestation_payload()
    msgs = {k: rp.signing_bytes(k, payload) for k in rp.SIGNED_TYPES}
    assert len(set(msgs.values())) == len(rp.SIGNED_TYPES)
    assert all(m.startswith(b"FG-RELEASE-AUTHORITY/v1\n") for m in msgs.values())
    for other in (
        b"FG_GOVERNANCE_EXECUTION_V1",
        b"FG_GOVERNANCE_SIMULATION_V1",
        b"FG-MIGRATION-MANIFEST/v1",
    ):
        assert not rp.DOMAIN.startswith(other) and not other.startswith(rp.DOMAIN)
    # a signature made for one type never verifies as another
    policy = _policy(T)
    as_revocation = sign(rp.REVOCATION, payload, T.builder)
    forged = dict(as_revocation, type=rp.BUILD_ATTESTATION)
    env = rp.parse_envelope(forged, rp.BUILD_ATTESTATION)
    assert (
        _code(
            rp.verify_signed,
            env,
            policy,
            now=now(),
            environment=T.environment,
            service=T.service,
        )
        == "signature_invalid"
    )
    good = rp.parse_envelope(
        sign(rp.BUILD_ATTESTATION, payload, T.builder), rp.BUILD_ATTESTATION
    )
    assert rp.verify_signed(
        good, policy, now=now(), environment=T.environment, service=T.service
    ) == ("builder-1",)
    assert rp.digest(rp.RELEASE_APPROVAL, payload) != rp.digest(
        rp.BOOTSTRAP_APPROVAL, payload
    )


def test_trust_comes_only_from_pinned_roots(T: Trust) -> None:
    pins = frozenset({T.root.fingerprint})
    assert (
        _code(rp.load_trust_policy, T.policy(), pinned_root_fingerprints=frozenset())
        == "trust_root_mismatch"
    )
    assert (
        _code(
            rp.load_trust_policy,
            T.policy(),
            pinned_root_fingerprints=frozenset({"0" * 64}),
        )
        == "trust_root_mismatch"
    )
    # self-consistent policy signed by a different key that claims the root id
    assert (
        _code(
            rp.load_trust_policy,
            sign(rp.TRUST_POLICY, T.policy_payload(), Key("root-1")),
            pinned_root_fingerprints=pins,
        )
        == "signature_invalid"
    )
    policy = _policy(T)
    # a key embedded in a document is never trusted: unknown key ids are refused
    mallory = Key("mallory-1")
    env = rp.parse_envelope(
        sign(rp.BUILD_ATTESTATION, _attestation_payload(), mallory),
        rp.BUILD_ATTESTATION,
    )
    assert (
        _code(
            rp.verify_signed,
            env,
            policy,
            now=now(),
            environment=T.environment,
            service=T.service,
        )
        == "signer_untrusted"
    )
    # scope, purpose, activity and revocation
    env = rp.parse_envelope(
        sign(rp.BUILD_ATTESTATION, _attestation_payload(), T.builder),
        rp.BUILD_ATTESTATION,
    )
    assert (
        _code(
            rp.verify_signed,
            env,
            policy,
            now=now(),
            environment="prod",
            service=T.service,
        )
        == "signer_scope_mismatch"
    )
    assert (
        _code(
            rp.verify_signed,
            env,
            policy,
            now=now() - timedelta(days=5),
            environment=T.environment,
            service=T.service,
        )
        == "signer_inactive"
    )
    assert (
        _code(
            rp.verify_signed,
            env,
            policy,
            now=now(),
            environment=T.environment,
            service=T.service,
            revoked_keys=frozenset({"builder-1"}),
        )
        == "signer_revoked"
    )
    approver_as_builder = rp.parse_envelope(
        sign(rp.BUILD_ATTESTATION, _attestation_payload(), T.approver),
        rp.BUILD_ATTESTATION,
    )
    assert (
        _code(
            rp.verify_signed,
            approver_as_builder,
            policy,
            now=now(),
            environment=T.environment,
            service=T.service,
        )
        == "signer_purpose_mismatch"
    )
    # root-signed types cannot be verified as operational messages and vice versa
    boot = rp.parse_envelope(
        sign(
            rp.TRUST_UPDATE,
            T.policy_payload(policy_version=2, previous=policy.digest),
            T.root,
        ),
        rp.TRUST_UPDATE,
    )
    assert (
        _code(
            rp.verify_signed,
            boot,
            policy,
            now=now(),
            environment=T.environment,
            service=T.service,
        )
        == "authorization_type_mismatch"
    )


def test_rotation_chain_and_thresholds(T: Trust) -> None:
    pins = frozenset({T.root.fingerprint})
    v1 = T.policy()
    policy = rp.load_trust_policy(v1, pinned_root_fingerprints=pins)
    root2 = Key("root-2")
    v2p = T.policy_payload(
        policy_version=2,
        previous=policy.digest,
        roots=[T.root, root2],
        root_threshold=2,
    )
    v2 = sign(rp.TRUST_UPDATE, v2p, T.root)
    assert rp.apply_trust_update(policy, v2).version == 2
    assert (
        _code(rp.apply_trust_update, policy, sign(rp.TRUST_UPDATE, v2p, root2))
        == "signer_untrusted"
    )
    assert (
        _code(
            rp.apply_trust_update,
            policy,
            sign(
                rp.TRUST_UPDATE,
                dict(v2p, previous_policy_digest="sha256:" + "9" * 64),
                T.root,
            ),
        )
        == "trust_policy_chain_mismatch"
    )
    assert (
        _code(
            rp.apply_trust_update,
            policy,
            sign(rp.TRUST_UPDATE, dict(v2p, policy_version=1), T.root),
        )
        == "trust_policy_stale"
    )
    both = frozenset({T.root.fingerprint, root2.fingerprint})
    p2 = rp.verify_policy_chain([v1, v2], pinned_root_fingerprints=both)
    assert p2.root_threshold == 2
    assert (
        _code(rp.verify_policy_chain, [v1, v2], pinned_root_fingerprints=pins)
        == "trust_root_mismatch"
    )
    assert (
        _code(rp.verify_policy_chain, [v2], pinned_root_fingerprints=both)
        == "authorization_type_mismatch"
    )
    # 2-of-2 roots now required for the next update
    v3p = T.policy_payload(
        policy_version=3, previous=p2.digest, roots=[T.root, root2], root_threshold=2
    )
    assert (
        _code(rp.apply_trust_update, p2, sign(rp.TRUST_UPDATE, v3p, T.root))
        == "signer_untrusted"
    )
    assert (
        rp.apply_trust_update(p2, sign(rp.TRUST_UPDATE, v3p, T.root, root2)).version
        == 3
    )
    # k-of-n operational threshold (separation of duties)
    approver2 = Key("approver-2")
    p = rp.load_trust_policy(
        sign(
            rp.TRUST_POLICY,
            T.policy_payload(
                extra_signers=[T.signer(approver2, "build_attest")],
                thresholds={"build_attest": 2},
            ),
            T.root,
        ),
        pinned_root_fingerprints=pins,
    )
    one = rp.parse_envelope(
        sign(rp.BUILD_ATTESTATION, _attestation_payload(), T.builder),
        rp.BUILD_ATTESTATION,
    )
    assert (
        _code(
            rp.verify_signed,
            one,
            p,
            now=now(),
            environment=T.environment,
            service=T.service,
        )
        == "signature_threshold_unmet"
    )
    two = rp.parse_envelope(
        sign(rp.BUILD_ATTESTATION, _attestation_payload(), T.builder, approver2),
        rp.BUILD_ATTESTATION,
    )
    assert rp.verify_signed(
        two, p, now=now(), environment=T.environment, service=T.service
    ) == ("approver-2", "builder-1")


def test_validity_window_rules(T: Trust) -> None:
    policy = _policy(T)
    t = now()

    def w(i, n, e):
        return {"issued_at": ts(i), "not_before": ts(n), "expires_at": ts(e)}

    rp.check_validity(
        w(t - timedelta(minutes=1), t - timedelta(minutes=1), t + timedelta(hours=1)),
        policy,
        t,
    )
    assert (
        _code(
            rp.check_validity,
            w(t - timedelta(hours=2), t - timedelta(hours=2), t - timedelta(seconds=1)),
            policy,
            t,
        )
        == "authorization_expired"
    )
    assert (
        _code(
            rp.check_validity,
            w(t, t + timedelta(hours=1), t + timedelta(hours=2)),
            policy,
            t,
        )
        == "authorization_not_yet_valid"
    )
    assert (
        _code(rp.check_validity, w(t, t, t + timedelta(days=2)), policy, t)
        == "authorization_validity_excessive"
    )
    assert (
        _code(
            rp.check_validity,
            w(t + timedelta(hours=1), t + timedelta(hours=1), t + timedelta(hours=2)),
            policy,
            t,
        )
        == "authorization_issued_in_future"
    )
    assert _code(rp.check_validity, w(t, t, t), policy, t) == "authorization_invalid"
    # skew is bounded by the signed policy: within 120 s of not_before is accepted
    rp.check_validity(
        w(t, t + timedelta(seconds=60), t + timedelta(hours=1)), policy, t
    )


def test_manifest_is_a_snapshot_of_the_canonical_directory(
    tmp_path: Path, monkeypatch
) -> None:
    import api.db_migrations as dbm

    m = rp.build_manifest()
    assert m.versions() == [x.version for x in dbm._load_migrations()]
    assert m.digest == rp.build_manifest().digest and m.digest.startswith("sha256:")
    mig = tmp_path / "m"
    mig.mkdir()
    (mig / "0001_a.sql").write_text("SELECT 1;\n")
    monkeypatch.setattr(dbm, "_migrations_dir", lambda: mig)
    one = rp.build_manifest()
    (mig / "0001_a.sql").write_text("SELECT 2;\n")
    assert rp.build_manifest().digest != one.digest  # any byte changes the manifest
    outside = tmp_path / "evil.sql"
    outside.write_text("DROP TABLE x;\n")
    (mig / "0002_link.sql").symlink_to(outside)
    assert _code(rp.build_manifest) == "manifest_invalid"
    (mig / "0002_link.sql").unlink()
    (mig / "0002_bin.sql").write_bytes(b"\xff\xfe")
    assert _code(rp.build_manifest) == "manifest_invalid"
    (mig / "0002_bin.sql").unlink()
    (mig / "0001_dup.sql").write_text("SELECT 3;\n")
    with pytest.raises(RuntimeError):  # canonical loader: duplicate version
        rp.build_manifest()


def test_no_governance_bypass_exists() -> None:
    """No flag, variable or code path substitutes for authorization."""
    sources = {
        rel: _src(rel)
        for rel in (
            "api/schema_migrator.py",
            "api/release_protocol.py",
            "api/release_state.py",
        )
    }
    banned = (
        "skip-auth",
        "skip_auth",
        "force-unsigned",
        "force_unsigned",
        "ALLOW_UNVERIFIED",
        "DISABLE_RELEASE",
        "--force",
        "--unsafe",
        "--no-verify",
        "insecure",
    )
    for rel, src in sources.items():
        for word in banned:
            assert word.lower() not in src.lower(), (rel, word)
    tree = ast.parse(sources["api/schema_migrator.py"])
    flags = {
        a.value
        for n in ast.walk(tree)
        if isinstance(n, ast.Call) and getattr(n.func, "attr", "") == "add_argument"
        for a in n.args
        if isinstance(a, ast.Constant) and isinstance(a.value, str)
    }
    flags |= {
        "--" + op.replace("_", "-")
        for op in (
            "status",
            "apply",
            "bootstrap",
            "revoke",
            "recover",
            "reconcile",
            "trust_update",
            "export_receipts",
            # C2.3B closeout D8: evidence only. It inserts an execution
            # attestation after canonical verification of the whole ledger;
            # it never executes, signs or authorizes anything.
            "retain_execution_attestation",
        )
    }
    from api.schema_migrator import _OPS

    assert {"--" + o.replace("_", "-") for o in _OPS} | {
        "--authorization",
        "--attestation",
        "--trust-policy",
        "--execution-attestation",
    } == flags
    # configuration read by the migrator: credentials, identity labels, pins and
    # bounds only; nothing names an artifact, commit, digest or approval
    env_keys = {
        a.value
        for n in ast.walk(tree)
        if isinstance(n, ast.Call) and getattr(n.func, "attr", "") == "get"
        for a in n.args[:1]
        if isinstance(a, ast.Constant)
        and isinstance(a.value, str)
        and a.value.isupper()
    }
    consts = {
        n.targets[0].id: n.value.value
        for n in tree.body
        if isinstance(n, ast.Assign)
        and isinstance(n.value, ast.Constant)
        and isinstance(n.value.value, str)
        and isinstance(n.targets[0], ast.Name)
    }
    env_keys |= {
        consts[n.args[0].id]
        for n in ast.walk(tree)
        if isinstance(n, ast.Call)
        and getattr(n.func, "attr", "") == "get"
        and n.args
        and isinstance(n.args[0], ast.Name)
        and n.args[0].id in consts
    }
    assert env_keys <= {
        "FG_DB_MIGRATION_URL",
        "FG_DB_URL",
        "FG_DB_RUNTIME_ROLE",
        "FG_DB_STATUS_URL",
        "FG_MIGRATOR_LOCK_TIMEOUT_SECONDS",
        "FG_RELEASE_ROOT_KEYS_SHA256",
        "FG_RELEASE_ENVIRONMENT",
        "FG_RELEASE_SERVICE",
    }, env_keys
    for rel in ("api/release_protocol.py", "api/release_state.py"):
        assert "os.environ" not in sources[rel] and "getenv" not in sources[rel]
    # no private key is ever loaded by product code
    for rel, src in sources.items():
        assert "Ed25519PrivateKey" not in src and "private_bytes" not in src, rel


def test_command_line_constructs_only_unavailable_authorities() -> None:
    from api.release_state import UnavailableArtifactVerifier, UnavailableReplayRegister
    from api.schema_migrator import Authorities

    a = Authorities()
    assert isinstance(a.register, UnavailableReplayRegister) and isinstance(
        a.artifact, UnavailableArtifactVerifier
    )
    assert (
        _code(a.register.head, "sha256:" + "0" * 64) == "replay_authority_unavailable"
    )
    assert _code(a.artifact.verified_identity) == "artifact_unverified"
    main = ast.unparse(
        next(
            n
            for n in ast.walk(ast.parse(_src("api/schema_migrator.py")))
            if isinstance(n, ast.FunctionDef) and n.name == "main"
        )
    )
    assert "run(argv)" in main  # the CLI never injects authorities
    for path in (REPO / "api").rglob("*.py"):
        assert "release_authority_support" not in path.read_text(encoding="utf-8"), path


def test_governed_capability_cannot_be_forged_by_construction() -> None:
    from api.release_state import GovernedExecution, governed_scope, is_governed

    assert not is_governed(GovernedExecution("r", "a"))
    assert not is_governed(object()) and not is_governed(None)
    with governed_scope("r") as token:
        assert is_governed(token)
    assert not is_governed(token)


def test_receipt_digest_is_domain_separated_and_canonical() -> None:
    r = {k: None for k in rp.RECEIPT_FIELDS}
    d1 = rp.receipt_digest(r)
    assert d1 == rp.receipt_digest(json.loads(json.dumps(r, sort_keys=False)))
    r2 = dict(r, sequence=1)
    assert rp.receipt_digest(r2) != d1
    assert rp.receipt_digest(r) != rp.digest(rp.RELEASE_APPROVAL, r)


def test_signing_material_is_never_in_the_repository() -> None:
    from tests import release_authority_support as s

    assert "PRIVATE KEY" not in _src("api/release_protocol.py")
    assert hasattr(s, "Key")  # keys are generated per test run
    assert base64 and os  # keep imports explicit


def test_release_authority_invariant_is_registered_on_both_postgres_majors() -> None:
    invs = yaml.safe_load(_src("tools/testing/policy/invariants.yaml"))
    inv = next(i for i in invs if i["id"] == "INV-RELEASE-AUTHORITY-001")
    replay = {
        e["test_nodeid"] for e in inv["enforced_by"] if e["lane"] == "migrations-replay"
    }
    assert len(replay) >= 25
    ci = _src(".github/workflows/ci.yml")
    assert ci.count("tests/test_release_authority_postgres.py") >= 2


_RETAIN_FORBIDDEN = (
    "register",
    "anchor",
    "attestor",
    "_execute",
    "_gate",
    "_acquire_xact_lock",
    "_insert_receipt",
    "_insert_release",
    "_transition",
    "_insert_policy",
    "_insert_revocation",
    "apply_migrations",
    "_anchor_after",
    "_before_mutation",
)


def _top_fn(rel: str, name: str) -> tuple[ast.FunctionDef, str]:
    source = _src(rel)
    fn = next(
        n
        for n in ast.parse(source).body
        if isinstance(n, ast.FunctionDef) and n.name == name
    )
    return fn, ast.get_source_segment(source, fn) or ""


def _names(fn: ast.FunctionDef) -> set[str]:
    return {n.id for n in ast.walk(fn) if isinstance(n, ast.Name)} | {
        n.attr for n in ast.walk(fn) if isinstance(n, ast.Attribute)
    }


def test_retain_execution_attestation_is_evidence_retention_only() -> None:
    """C2.3B closeout D8: the retain operation verifies and inserts one
    execution attestation. It never touches the register, the anchor, the
    schema lock, migrations, releases, receipts or any signing path.

    After the C2.3B engineering-acceptance correction the operation lives in
    api/release_attestation_commands.py and the migrator binds its insert
    through MigratorBindings; every hop of that chain is pinned here so the
    D8 property is still checked where the code now runs."""
    # 1. The migrator command only delegates to the canonical retain.
    cmd, cmd_src = _top_fn("api/schema_migrator.py", "_cmd_retain")
    for forbidden in _RETAIN_FORBIDDEN:
        assert forbidden not in _names(cmd), forbidden
    assert "retain(ctx, bindings=_attestation_bindings())" in " ".join(cmd_src.split())

    # 2. The bindings route insert to the attestation-only insert.
    bind, _ = _top_fn("api/schema_migrator.py", "_attestation_bindings")
    insert_kw = [
        k
        for c in ast.walk(bind)
        if isinstance(c, ast.Call)
        for k in c.keywords
        if k.arg == "insert"
    ]
    assert len(insert_kw) == 1
    assert isinstance(insert_kw[0].value, ast.Name)
    assert insert_kw[0].value.id == "_insert_attestation"
    hop, hop_src = _top_fn("api/schema_migrator.py", "_insert_attestation")
    assert "insert_attestation(" in hop_src
    for forbidden in _RETAIN_FORBIDDEN:
        assert forbidden not in _names(hop), forbidden

    # 3. The insert writes only the execution-attestation ledger.
    ins, ins_src = _top_fn("api/release_attestation_commands.py", "insert_attestation")
    for forbidden in _RETAIN_FORBIDDEN:
        assert forbidden not in _names(ins), forbidden
    upper = ins_src.upper()
    assert upper.count("INSERT INTO") == 1
    assert "INSERT INTO FG_RELEASE_AUTHORITY.EXECUTION_ATTESTATIONS" in upper
    assert "UPDATE " not in upper and "DELETE " not in upper

    # 4. Retain verifies the whole ledger before the insert, in one transaction.
    fn, src = _top_fn("api/release_attestation_commands.py", "retain")
    for forbidden in _RETAIN_FORBIDDEN:
        assert forbidden not in _names(fn), forbidden
    calls = {
        n.func.id
        for n in ast.walk(fn)
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)
    }
    attr_calls = {
        (n.func.value.id, n.func.attr)
        for n in ast.walk(fn)
        if isinstance(n, ast.Call)
        and isinstance(n.func, ast.Attribute)
        and isinstance(n.func.value, ast.Name)
    }
    assert "verified_ledger" in calls
    assert ("bindings", "insert") in attr_calls
    assert src.index("verified_ledger(") < src.index("bindings.insert(")
    assert src.count("ctx.engine.begin()") == 1
