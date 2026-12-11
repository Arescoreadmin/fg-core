"""Stage C2.3A: S3 Object Lock recovery-anchor adapter
(FG-PRODUCTION-RELEASE-AUTHORITY-001C2.3, D-4 Stage C2.3 amendment).

Adapter-specific behaviour beyond the provider-independent conformance suite
(tests/test_release_anchor_conformance.py runs it as "aws-s3-synthetic-
client"): bounded internal retries, ambiguity, documented S3 tampering paths
that Object Lock does NOT prevent (delete markers, new versions), per-version
retention checks, configuration validation, the real SDK request/response
path (botocore Stubber, no network, synthetic credentials) and import
isolation. Synthetic evidence only: nothing here touches AWS.
"""

from __future__ import annotations

import io
import json
import socket
import subprocess
import sys
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from api import release_anchor as ra
from api import release_anchor_s3 as s3a
from api.release_protocol import ReleaseAuthorityError
from tests.release_anchor_support import (
    DB_ID,
    REGISTER_ID,
    SYNTHETIC_RETENTION,
    World,
)
from tests.s3_anchor_fake import (
    BUCKET,
    OWNER,
    FakeS3,
    ModelValidatingClient,
    S3HarnessAnchor,
    client_error,
    harness_config,
    timeout,
)

pytestmark = pytest.mark.security

ROOT = Path(__file__).resolve().parents[1]
SCOPE = ra.AnchorScope("test-env", "schema-migrator", DB_ID, REGISTER_ID)


def genesis() -> bytes:
    return ra.AnchorRecord(
        SCOPE,
        1,
        None,
        ra.Transition(ra.GENESIS),
        ra.empty_head(SCOPE),
        SYNTHETIC_RETENTION,
    ).encode()


class Scripted:
    """A FakeS3 whose next put/get/list calls raise scripted errors first."""

    def __init__(self, fake: FakeS3 | None = None) -> None:
        self.fake = fake or FakeS3()
        self.script: dict[str, list[BaseException | str]] = {
            "put_object": [],
            "get_object": [],
            "list_object_versions": [],
        }

    def _run(self, name: str, kw: dict[str, Any]) -> Any:
        queue = self.script[name]
        if queue:
            item = queue.pop(0)
            if item == "land_then_timeout":
                getattr(self.fake, name)(**kw)
                raise timeout()
            assert isinstance(item, BaseException)
            raise item
        return getattr(self.fake, name)(**kw)

    def put_object(self, **kw: Any) -> Any:
        return self._run("put_object", kw)

    def get_object(self, **kw: Any) -> Any:
        return self._run("get_object", kw)

    def list_object_versions(self, **kw: Any) -> Any:
        return self._run("list_object_versions", kw)

    def __getattr__(self, name: str) -> Any:
        return getattr(self.fake, name)


def adapter(
    client: Any, *, clock: Any = None, slept: list[float] | None = None, **cfg: Any
) -> s3a.S3RecoveryAnchor:
    kw: dict[str, Any] = {
        "sleep": (slept.append if slept is not None else (lambda _s: None))
    }
    if clock is not None:
        kw["clock"] = clock
    return s3a.with_client(
        ModelValidatingClient(client, "s3"), harness_config(**cfg), **kw
    )


# -- configuration -------------------------------------------------------------


@pytest.mark.parametrize(
    "field,value",
    [
        ("bucket", "Bad_Bucket"),
        ("bucket", "xn--bucket"),
        ("bucket", "a..b"),
        ("region", "useast1"),
        ("expected_bucket_owner", "12345"),
        ("expected_bucket_owner", ""),
        ("retention_policy_id", " bad"),
        ("retention_mode", "governance"),
        ("retention_mode", "NONE"),
        ("retention_days", 0),
        ("retention_days", 36_501),
        ("retention_days", True),
        ("prefix", "no-trailing-slash"),
        ("prefix", "/leading/"),
        ("prefix", "UPPER/"),
        ("max_attempts", 0),
        ("max_attempts", 6),
        ("operation_deadline_s", 0.5),
        ("connect_timeout_s", 11.0),
        ("endpoint_url", "http://s3.example.com"),
        ("endpoint_url", "https://user:pw@s3.example.com"),
        ("endpoint_url", "https://s3.example.com/?x=1"),
        ("endpoint_url", "ftp://localhost"),
    ],
)
def test_misconfiguration_is_refused(field: str, value: Any) -> None:
    with pytest.raises(ReleaseAuthorityError) as exc:
        harness_config(**{field: value})
    assert exc.value.code == s3a.MISCONFIGURED and exc.value.detail == field


def test_from_env_requires_every_value_and_never_defaults_retention() -> None:
    env = {
        "FG_RELEASE_ANCHOR_S3_BUCKET": BUCKET,
        "FG_RELEASE_ANCHOR_S3_REGION": "us-east-1",
        "FG_RELEASE_ANCHOR_S3_EXPECTED_BUCKET_OWNER": OWNER,
        "FG_RELEASE_ANCHOR_S3_RETENTION_POLICY_ID": "anchor-governance-30d",
        "FG_RELEASE_ANCHOR_S3_RETENTION_MODE": "GOVERNANCE",
        "FG_RELEASE_ANCHOR_S3_RETENTION_DAYS": "30",
    }
    cfg = s3a.S3AnchorConfig.from_env(env)
    assert cfg.retention_days == 30 and cfg.prefix == "fg-release-anchor/v1/"
    assert cfg.endpoint_url is None and not cfg.emulator
    for name in env:
        partial = {k: v for k, v in env.items() if k != name}
        with pytest.raises(ReleaseAuthorityError):
            s3a.S3AnchorConfig.from_env(partial)
    with pytest.raises(ReleaseAuthorityError):
        s3a.S3AnchorConfig.from_env(
            {**env, "FG_RELEASE_ANCHOR_S3_RETENTION_DAYS": "-1"}
        )


def test_loopback_endpoint_is_an_emulator() -> None:
    assert harness_config(endpoint_url="http://127.0.0.1:4566").emulator
    assert harness_config(endpoint_url="http://localhost:9000").emulator
    assert not harness_config(
        endpoint_url="https://s3.us-east-1.amazonaws.com"
    ).emulator


# -- identity --------------------------------------------------------------------


def test_injected_client_is_always_synthetic_and_refused_in_production() -> None:
    a = adapter(FakeS3())
    ident = a.provider_identity()
    assert ident.synthetic is True and ident.retention_verified is False
    assert ident.provider == s3a.SYNTHETIC_PROVIDER
    assert (
        ra.anchor_permission_refusal(
            ident, production=True, expected_retention_policy_id=SYNTHETIC_RETENTION
        )
        == "anchor_synthetic_prohibited"
    )


def test_synthetic_adapter_cannot_claim_verified_retention() -> None:
    with pytest.raises(ra.AnchorEvidenceError):
        s3a.S3RecoveryAnchor(
            FakeS3(), harness_config(), synthetic=True, retention_verified=True
        )


def test_key_layout_is_scoped_padded_and_prefixed() -> None:
    a = adapter(FakeS3())
    key = a.key(SCOPE, 7)
    assert key.startswith("fg-release-anchor/v1/")
    assert key.endswith("/0000000000000000007.rec")
    assert SCOPE.key.removeprefix("sha256:") in key
    other = ra.AnchorScope("test-env", "other", DB_ID, REGISTER_ID)
    assert a.key(other, 7) != key


# -- append ------------------------------------------------------------------------


def test_append_request_carries_every_protection() -> None:
    seen: list[dict[str, Any]] = []

    class Recording(FakeS3):
        def put_object(self, **kw: Any) -> dict[str, Any]:
            seen.append(kw)
            return super().put_object(**kw)

    now = datetime(2026, 12, 10, tzinfo=UTC)
    a = s3a.with_client(
        ModelValidatingClient(Recording(), "s3"),
        harness_config(retention_days=30),
        wall_clock=lambda: now,
    )
    assert a.append(SCOPE, 1, genesis()).status == ra.RECORDED
    kw = seen[0]
    assert kw["IfNoneMatch"] == "*"
    assert kw["ExpectedBucketOwner"] == OWNER
    assert kw["ChecksumAlgorithm"] == "SHA256"
    assert kw["ObjectLockMode"] == "GOVERNANCE"
    assert kw["ObjectLockRetainUntilDate"] == now + timedelta(days=30)


def test_409_conflict_and_throttling_are_retried_within_bounds() -> None:
    c = Scripted()
    c.script["put_object"] = [
        client_error("ConditionalRequestConflict", 409),
        client_error("SlowDown", 503),
    ]
    slept: list[float] = []
    a = adapter(c, slept=slept, max_attempts=3)
    assert a.append(SCOPE, 1, genesis()).status == ra.RECORDED
    assert slept == [0.05, 0.1]


def test_exhausted_retries_without_ambiguity_are_unavailable() -> None:
    c = Scripted()
    c.script["put_object"] = [client_error("SlowDown", 503)] * 3
    a = adapter(c, max_attempts=3)
    assert a.append(SCOPE, 1, genesis()) == ra.AppendResult(
        ra.UNAVAILABLE, "anchor_unavailable"
    )
    assert c.fake.objects == {}


def test_lost_response_is_resolved_inside_the_call() -> None:
    c = Scripted()
    c.script["put_object"] = ["land_then_timeout"]
    a = adapter(c, max_attempts=2)
    assert a.append(SCOPE, 1, genesis()).status == ra.ALREADY_RECORDED
    (versions,) = c.fake.objects.values()
    assert len(versions) == 1


def test_ambiguity_survives_a_later_refusal() -> None:
    c = Scripted()
    c.script["put_object"] = [timeout(), client_error("AccessDenied", 403)]
    a = adapter(c, max_attempts=3)
    assert a.append(SCOPE, 1, genesis()) == ra.AppendResult(
        ra.AMBIGUOUS, "anchor_write_ambiguous"
    )


def test_refusal_without_prior_ambiguity_is_unavailable() -> None:
    c = Scripted()
    c.script["put_object"] = [client_error("AccessDenied", 403)]
    assert adapter(c).append(SCOPE, 1, genesis()) == ra.AppendResult(
        ra.UNAVAILABLE, "anchor_request_refused"
    )


def test_bucket_owner_mismatch_is_refused_by_the_request() -> None:
    fake = FakeS3(owner="111111111111")
    assert adapter(fake).append(SCOPE, 1, genesis()).reason == "anchor_request_refused"
    assert fake.objects == {}


def test_internal_error_is_ambiguous_not_failure() -> None:
    c = Scripted()
    c.script["put_object"] = [client_error("InternalError", 500)]
    assert adapter(c, max_attempts=1).append(SCOPE, 1, genesis()).status == ra.AMBIGUOUS


def test_comparison_after_412_that_cannot_read_is_never_success() -> None:
    c = Scripted()
    a = adapter(c, max_attempts=1)
    assert a.append(SCOPE, 1, genesis()).status == ra.RECORDED
    c.script["get_object"] = [client_error("SlowDown", 503, "GetObject")]
    assert a.append(SCOPE, 1, genesis()) == ra.AppendResult(
        ra.UNAVAILABLE, "anchor_unavailable"
    )


def test_deadline_bounds_the_attempts() -> None:
    t = [0.0]

    def clock() -> float:
        t[0] += 6.0
        return t[0]

    c = Scripted()
    c.script["put_object"] = [client_error("SlowDown", 503)] * 5
    a = adapter(c, clock=clock, max_attempts=5, operation_deadline_s=10.0)
    assert a.append(SCOPE, 1, genesis()).status == ra.UNAVAILABLE
    assert len(c.script["put_object"]) >= 3  # stopped early by the deadline


@pytest.mark.parametrize("seq", [0, -1, True, 2**62 + 1])
def test_invalid_sequence_is_refused_before_io(seq: Any) -> None:
    fake = FakeS3()
    assert adapter(fake).append(SCOPE, seq, b"x").reason == "anchor_request_invalid"
    assert fake.calls == []


def test_oversized_record_is_refused_before_io() -> None:
    fake = FakeS3()
    res = adapter(fake).append(SCOPE, 1, b"x" * (s3a.MAX_RECORD_BYTES + 1))
    assert res == ra.AppendResult(ra.UNAVAILABLE, "anchor_record_too_large")
    assert fake.calls == []


# -- read: tampering that Object Lock does not prevent ------------------------------


def _anchored_world(tmp_path: Path) -> tuple[World, S3HarnessAnchor]:
    h = S3HarnessAnchor()
    w = World(tmp_path, anchor=h)  # type: ignore[arg-type]
    w.bootstrap()
    w.release()
    return w, h


def test_s3_lifecycle_is_consistent(tmp_path: Path) -> None:
    w, h = _anchored_world(tmp_path)
    a = w.assess()
    assert a.decision == ra.CONSISTENT, a.findings
    assert set(h.client.validated) >= {"PutObject", "ListObjectVersions", "GetObject"}


def test_delete_marker_fails_closed(tmp_path: Path) -> None:
    w, h = _anchored_world(tmp_path)
    key = h.adapter.key(w.scope, 2)
    h.fake.admin_delete_marker(key)
    res = h.read(w.scope, max_records=100)
    assert res == ra.ReadResult(ra.AMBIGUOUS, (), "anchor_delete_marker_present")
    a = w.assess()
    assert a.decision == ra.UNKNOWN and a.findings[0].reason == res.reason


def test_rewrite_over_delete_marker_is_detected_as_invalid_evidence(
    tmp_path: Path,
) -> None:
    """AWS: If-None-Match succeeds when the current version is a delete
    marker, and retention does not prevent new versions. The forged record
    becomes a second version of the same key; the adapter returns every
    version, so the chain verifier refuses the duplicate."""
    w, h = _anchored_world(tmp_path)
    key = h.adapter.key(w.scope, 2)
    original = h.raw(w.scope)[2]
    h.fake.admin_delete_marker(key)
    forged = original.replace(b'"reserve"', b'"finalize"')
    # Writer path: the conditional write now succeeds.
    put = h.fake.put_object(
        Bucket=BUCKET,
        Key=key,
        Body=forged,
        IfNoneMatch="*",
        ExpectedBucketOwner=OWNER,
        ChecksumAlgorithm="SHA256",
        ObjectLockMode="GOVERNANCE",
        ObjectLockRetainUntilDate=datetime.now(UTC) + timedelta(days=1),
    )
    assert put["VersionId"]
    # The delete marker is no longer current, but is still listed.
    assert h.read(w.scope, max_records=100).reason == "anchor_delete_marker_present"
    # Even if the marker itself were removed, both versions are returned.
    h.fake.objects[key] = [v for v in h.fake.objects[key] if not v["dm"]]
    res = h.read(w.scope, max_records=100)
    assert (
        res.status == ra.PRESENT and original in res.records and forged in res.records
    )
    chain = ra.verify_chain(
        w.scope, res.records, expected_retention_policy_id=SYNTHETIC_RETENTION
    )
    assert chain.status == ra.CHAIN_INVALID
    assert w.assess().decision == ra.EVIDENCE_INVALID


def test_privileged_new_version_is_detected(tmp_path: Path) -> None:
    w, h = _anchored_world(tmp_path)
    h.raw(w.scope)[1] = h.raw(w.scope)[1]  # identical bytes, new version
    assert w.assess().decision == ra.EVIDENCE_INVALID


@pytest.mark.parametrize(
    "mutate,reason",
    [
        (lambda v: v.update(mode=None, until=None), "anchor_retention_missing"),
        (lambda v: v.update(mode="COMPLIANCE"), "anchor_retention_missing"),
        (
            lambda v: v.update(until=datetime.now(UTC) - timedelta(seconds=1)),
            "anchor_retention_lapsed",
        ),
        (lambda v: v.update(sum="AAAA"), "anchor_checksum_mismatch"),
    ],
)
def test_every_version_must_carry_live_retention_and_checksum(
    tmp_path: Path, mutate: Any, reason: str
) -> None:
    w, h = _anchored_world(tmp_path)
    (first,) = h.fake.objects[h.adapter.key(w.scope, 1)]
    mutate(first)
    res = h.read(w.scope, max_records=100)
    assert res == ra.ReadResult(ra.AMBIGUOUS, (), reason)
    a = w.assess()
    assert a.decision == ra.UNKNOWN and a.findings[0].reason == res.reason


@pytest.mark.parametrize(
    "suffix",
    ["0000000000000000009.json", "notes/readme.rec", "1.rec"],
)
def test_foreign_objects_under_the_scope_fail_closed(
    tmp_path: Path, suffix: str
) -> None:
    w, h = _anchored_world(tmp_path)
    prefix = h.adapter.key(w.scope, 1)[: -len("0000000000000000001.rec")]
    h.fake.admin_new_version(prefix + suffix, b"{}")
    assert h.read(w.scope, max_records=100).reason == "anchor_foreign_object"


def test_unversioned_null_version_fails_closed(tmp_path: Path) -> None:
    w, h = _anchored_world(tmp_path)
    (first,) = h.fake.objects[h.adapter.key(w.scope, 1)]
    first["vid"] = "null"
    assert h.read(w.scope, max_records=100).reason == "anchor_foreign_object"


def test_non_progressing_pagination_fails_closed() -> None:
    fake = FakeS3()
    a = adapter(fake)
    assert a.append(SCOPE, 1, genesis()).status == ra.RECORDED

    def stuck(res: dict[str, Any]) -> dict[str, Any]:
        return {**res, "IsTruncated": True, "NextKeyMarker": None}

    fake.list_hook = stuck
    assert a.read(SCOPE, max_records=10).reason == "anchor_response_invalid"


def test_pagination_reads_past_one_page_in_order() -> None:
    fake = FakeS3()
    a = adapter(fake)
    n = 1_005
    for i in range(1, n + 1):
        assert a.append(SCOPE, i, str(i).encode()).status == ra.RECORDED
    res = a.read(SCOPE, max_records=n)
    assert res.status == ra.PRESENT
    assert [int(r) for r in res.records] == list(range(1, n + 1))
    assert len(a.read(SCOPE, max_records=10).records) == 11  # bound + 1


def test_oversized_or_mismatched_object_response_is_ambiguous() -> None:
    fake = FakeS3()
    a = adapter(fake)
    a.append(SCOPE, 1, genesis())
    fake.get_hook = lambda r: {**r, "ContentLength": s3a.MAX_RECORD_BYTES + 1}
    assert a.read(SCOPE, max_records=10).reason == "anchor_response_invalid"
    fake.get_hook = lambda r: {**r, "VersionId": "other"}
    assert a.read(SCOPE, max_records=10).reason == "anchor_response_invalid"


def test_read_outages_are_unavailable_never_empty() -> None:
    c = Scripted()
    c.script["list_object_versions"] = [timeout()] * 3
    assert adapter(c, max_attempts=3).read(SCOPE, max_records=5) == ra.ReadResult(
        ra.UNAVAILABLE, (), "anchor_unavailable"
    )
    c.script["list_object_versions"] = [client_error("AccessDenied", 403, "List")]
    assert adapter(c).read(SCOPE, max_records=5).reason == "anchor_request_refused"


# -- bucket retention verification ---------------------------------------------------


@pytest.mark.parametrize(
    "versioning,lock,reason",
    [
        ("Suspended", None, "versioning_not_enabled"),
        ("", None, "versioning_not_enabled"),
        ("Enabled", {"ObjectLockEnabled": "Disabled"}, "object_lock_not_enabled"),
        (
            "Enabled",
            {
                "ObjectLockEnabled": "Enabled",
                "Rule": {"DefaultRetention": {"Mode": "COMPLIANCE", "Days": 30}},
            },
            "retention_mode_mismatch",
        ),
        (
            "Enabled",
            {
                "ObjectLockEnabled": "Enabled",
                "Rule": {"DefaultRetention": {"Mode": "GOVERNANCE", "Days": 29}},
            },
            "retention_duration_short",
        ),
        (
            "Enabled",
            {"ObjectLockEnabled": "Enabled"},
            "retention_mode_mismatch",
        ),
    ],
)
def test_bucket_retention_mismatches_are_unverified(
    versioning: str, lock: dict[str, Any] | None, reason: str
) -> None:
    fake = FakeS3(versioning=versioning, lock=lock or {"ObjectLockEnabled": "Disabled"})
    ok, why = s3a.verify_bucket_retention(fake, harness_config(retention_days=30))
    assert ok is False and why == reason


def test_bucket_retention_years_and_missing_config() -> None:
    fake = FakeS3(
        lock={
            "ObjectLockEnabled": "Enabled",
            "Rule": {"DefaultRetention": {"Mode": "GOVERNANCE", "Years": 1}},
        }
    )
    assert s3a.verify_bucket_retention(fake, harness_config(retention_days=365)) == (
        True,
        None,
    )
    fake.lock = None  # type: ignore[assignment]
    assert s3a.verify_bucket_retention(fake, harness_config()) == (
        False,
        "retention_unverifiable",
    )


# -- the real SDK path (botocore Stubber; synthetic credentials; no network) ----------


@pytest.fixture
def isolated_aws(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """No developer or host AWS identity can be resolved, and any socket
    connection fails the test."""
    for name in (
        "AWS_PROFILE",
        "AWS_DEFAULT_PROFILE",
        "AWS_SESSION_TOKEN",
        "AWS_ROLE_ARN",
        "AWS_WEB_IDENTITY_TOKEN_FILE",
        "AWS_CONTAINER_CREDENTIALS_FULL_URI",
        "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI",
        "AWS_ENDPOINT_URL",
        "AWS_ENDPOINT_URL_S3",
        "AWS_ENDPOINT_URL_DYNAMODB",
    ):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("AWS_CONFIG_FILE", str(tmp_path / "absent-config"))
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(tmp_path / "absent-creds"))
    monkeypatch.setenv("AWS_EC2_METADATA_DISABLED", "true")
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "SYNTHETIC-NOT-AN-ACCESS-KEY")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "synthetic-not-a-secret")

    def refuse(*_a: Any, **_k: Any) -> Any:
        raise AssertionError("network access attempted")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)


def _stubbed(service: str) -> tuple[Any, Any]:
    import boto3
    from botocore.config import Config
    from botocore.stub import Stubber

    client = boto3.session.Session(region_name="us-east-1").client(
        service, config=Config(retries={"total_max_attempts": 1, "mode": "standard"})
    )
    return client, Stubber(client)


def _streaming(data: bytes) -> Any:
    from botocore.response import StreamingBody

    return StreamingBody(io.BytesIO(data), len(data))


def test_real_client_412_is_parsed_and_compared(isolated_aws: None) -> None:
    client, stub = _stubbed("s3")
    rec = genesis()
    stub.add_client_error(
        "put_object", service_error_code="PreconditionFailed", http_status_code=412
    )
    stub.add_response(
        "get_object", {"Body": _streaming(rec), "ContentLength": len(rec)}
    )
    stub.add_client_error(
        "put_object", service_error_code="PreconditionFailed", http_status_code=412
    )
    stub.add_response("get_object", {"Body": _streaming(b"other"), "ContentLength": 5})
    with stub:
        a = s3a.with_client(client, harness_config())
        assert a.append(SCOPE, 1, rec).status == ra.ALREADY_RECORDED
        assert a.append(SCOPE, 1, rec).status == ra.CONFLICT
    stub.assert_no_pending_responses()


def test_real_client_409_then_success(isolated_aws: None) -> None:
    client, stub = _stubbed("s3")
    stub.add_client_error(
        "put_object",
        service_error_code="ConditionalRequestConflict",
        http_status_code=409,
    )
    stub.add_response("put_object", {"VersionId": "v1"})
    with stub:
        a = s3a.with_client(client, harness_config(), sleep=lambda _s: None)
        assert a.append(SCOPE, 1, genesis()).status == ra.RECORDED
    stub.assert_no_pending_responses()


def test_real_client_read_checks_lock_fields(isolated_aws: None) -> None:
    client, stub = _stubbed("s3")
    rec = genesis()
    a = s3a.with_client(client, harness_config())
    key = a.key(SCOPE, 1)
    stub.add_response(
        "list_object_versions",
        {
            "IsTruncated": False,
            "Versions": [{"Key": key, "VersionId": "v1", "IsLatest": True}],
        },
    )
    stub.add_response(
        "get_object",
        {
            "Body": _streaming(rec),
            "ContentLength": len(rec),
            "VersionId": "v1",
            "ObjectLockMode": "GOVERNANCE",
            "ObjectLockRetainUntilDate": datetime.now(UTC) + timedelta(days=1),
        },
    )
    with stub:
        assert a.read(SCOPE, max_records=10).records == (rec,)
    stub.assert_no_pending_responses()


def test_real_dynamodb_cancellation_reasons_reach_the_c21_classifier(
    isolated_aws: None,
) -> None:
    from api import release_register_dynamodb as ddb

    client, stub = _stubbed("dynamodb")
    stub.add_client_error(
        "transact_write_items",
        service_error_code="TransactionCanceledException",
        http_status_code=400,
        modeled_fields={"CancellationReasons": [{"Code": "ConditionalCheckFailed"}]},
    )
    reg = ddb.DynamoDBReplayRegister(
        client,
        ddb.DynamoDBRegisterConfig(
            table_name="fg-release-register", region="us-east-1"
        ),
    )
    from botocore.exceptions import ClientError

    with stub, pytest.raises(ClientError) as exc:
        client.transact_write_items(
            TransactItems=[{"Put": {"TableName": "t", "Item": {"pk": {"S": "a"}}}}],
            ClientRequestToken="t",
        )
    assert exc.value.response["CancellationReasons"] == [
        {"Code": "ConditionalCheckFailed"}
    ]
    assert type(reg._classify(exc.value)).__name__ == "_Conflict"


def test_connect_emulator_is_synthetic_and_never_calls_out(isolated_aws: None) -> None:
    a = s3a.connect(harness_config(endpoint_url="http://127.0.0.1:4566"))
    ident = a.provider_identity()
    assert ident.synthetic is True and ident.retention_verified is False
    built: Any = a._c
    assert built.meta.config.retries == {"total_max_attempts": 1, "mode": "standard"}


@pytest.mark.parametrize(
    "lock_rule,verified",
    [
        ({"Mode": "GOVERNANCE", "Days": 30}, True),
        ({"Mode": "GOVERNANCE", "Days": 1}, False),
    ],
)
def test_connect_verifies_bucket_retention_through_the_sdk(
    isolated_aws: None,
    monkeypatch: pytest.MonkeyPatch,
    lock_rule: dict[str, Any],
    verified: bool,
) -> None:
    import boto3

    client, stub = _stubbed("s3")
    stub.add_response("get_bucket_versioning", {"Status": "Enabled"})
    stub.add_response(
        "get_object_lock_configuration",
        {
            "ObjectLockConfiguration": {
                "ObjectLockEnabled": "Enabled",
                "Rule": {"DefaultRetention": lock_rule},
            }
        },
    )
    built: dict[str, Any] = {}

    def fake_client(service: str, **kw: Any) -> Any:
        built.update(kw, service=service)
        return client

    monkeypatch.setattr(boto3, "client", fake_client)
    with stub:
        a = s3a.connect(
            harness_config(retention_days=30, retention_policy_id="anchor-gov-30d")
        )
    ident = a.provider_identity()
    assert ident.synthetic is False and ident.provider == s3a.PROVIDER
    assert ident.retention_verified is verified
    assert built["config"].retries == {"total_max_attempts": 1, "mode": "standard"}
    refusal = ra.anchor_permission_refusal(
        ident, production=True, expected_retention_policy_id="anchor-gov-30d"
    )
    assert refusal == (None if verified else "anchor_retention_unverified")


def test_missing_sdk_fails_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(sys.modules, "boto3", None)
    with pytest.raises(ReleaseAuthorityError) as exc:
        s3a.connect(harness_config())
    assert (
        exc.value.code == "anchor_unavailable" and exc.value.detail == "aws_sdk_missing"
    )


def test_dynamodb_connect_disables_sdk_retries(
    isolated_aws: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    """C2.3A defect fix: ``retries={"max_attempts": 1}`` is one RETRY in
    botocore (total 2 attempts); the adapter must own every retry."""
    from api import release_register_dynamodb as ddb

    reg = ddb.connect(
        ddb.DynamoDBRegisterConfig(
            table_name="fg-release-register",
            region="us-east-1",
            endpoint_url="http://127.0.0.1:8000",
        )
    )
    built: Any = reg._c
    assert built.meta.config.retries == {"total_max_attempts": 1, "mode": "standard"}


# -- import isolation ------------------------------------------------------------------


def test_adapters_and_api_import_without_the_aws_sdk() -> None:
    code = (
        "import sys, api.release_anchor_s3, api.release_register_dynamodb, "
        "api.release_anchor, api.schema_migrator\n"
        "bad = sorted(m for m in sys.modules if m.split('.')[0] in "
        "('boto3', 'botocore', 's3transfer'))\n"
        "print(json.dumps(bad))"
    )
    out = subprocess.run(
        [sys.executable, "-c", "import json\n" + code],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=120,
        check=True,
    )
    assert json.loads(out.stdout.strip().splitlines()[-1]) == []


def test_api_application_does_not_import_the_anchor_or_sdk() -> None:
    code = (
        "import json, sys\n"
        "import api.main\n"
        "bad = sorted(m for m in sys.modules if m.split('.')[0] in "
        "('boto3', 'botocore', 's3transfer') or m in "
        "('api.release_anchor_s3', 'api.release_register_dynamodb'))\n"
        "print(json.dumps(bad))"
    )
    env = {"FG_ENV": "test", "PATH": "/usr/bin:/bin"}
    out = subprocess.run(
        [sys.executable, "-c", code],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=180,
        env=env,
    )
    assert out.returncode == 0, out.stderr[-2000:]
    assert json.loads(out.stdout.strip().splitlines()[-1]) == []


def test_c21_register_writes_are_valid_for_the_pinned_dynamodb_model() -> None:
    """The C2.1 adapter's mutating requests pass botocore's own validation
    against the DynamoDB service model (not only reads)."""
    import uuid as _uuid

    from api import release_register_dynamodb as ddb
    from tests.aws_model_validation import ModelValidatingClient as MVC
    from tests.dynamodb_register_fake import FakeDynamoDB

    c = MVC(FakeDynamoDB(), "dynamodb")
    reg = ddb.DynamoDBReplayRegister(
        c,
        ddb.DynamoDBRegisterConfig(
            table_name="fg-release-register", region="us-east-1"
        ),
        sleep=lambda _s: None,
    )
    reg.advance_security(
        database_id="db-a",
        expected_epoch=0,
        kind="trust_policy",
        document={"payload": {"kind": "trust_policy", "n": 1}, "signature": "s"},
    )
    reg.reserve(
        database_id="db-a",
        release_id=str(_uuid.uuid4()),
        authorization_digest="sha256:" + "a" * 64,
        expected_sequence=0,
        expected_security_epoch=1,
    )
    assert {"TransactWriteItems", "GetItem"} <= set(c.validated)


def test_repeating_pagination_markers_fail_closed() -> None:
    """A page whose next markers equal the request's would re-list the same
    versions forever (or until the bound) and surface duplicates."""
    fake = FakeS3()
    a = adapter(fake)
    assert a.append(SCOPE, 1, genesis()).status == ra.RECORDED
    key = a.key(SCOPE, 1)
    (version,) = fake.objects[key]

    def repeat(res: dict[str, Any]) -> dict[str, Any]:
        return {
            **res,
            "IsTruncated": True,
            "NextKeyMarker": key,
            "NextVersionIdMarker": version["vid"],
        }

    fake.list_hook = repeat
    assert a.read(SCOPE, max_records=10).reason == "anchor_response_invalid"


def test_read_deadline_bounds_total_latency_not_only_retries() -> None:
    """A healthy but slow provider: every call succeeds, the clock advances
    per call. The read stops at the deadline (fail closed) instead of taking
    history length x latency."""
    fake = FakeS3()
    t = [0.0]

    def clock() -> float:
        return t[0]

    def slow(res: dict[str, Any]) -> dict[str, Any]:
        t[0] += 1.0  # one second per GetObject
        return res

    a = adapter(fake, clock=clock, operation_deadline_s=5.0, read_concurrency=1)
    for i in range(1, 21):
        assert a.append(SCOPE, i, str(i).encode()).status == ra.RECORDED
    fake.get_hook = slow
    fake.calls.clear()
    res = a.read(SCOPE, max_records=100)
    assert res == ra.ReadResult(ra.UNAVAILABLE, (), "anchor_deadline_exceeded")
    assert fake.calls.count("get_object") <= 6


# -- C2.3B: bounded-concurrency exhaustive retrieval ------------------------------


def _filled(n: int, **cfg: Any) -> tuple[FakeS3, s3a.S3RecoveryAnchor]:
    fake = FakeS3()
    a = adapter(fake, **cfg)
    for i in range(1, n + 1):
        assert a.append(SCOPE, i, str(i).encode()).status == ra.RECORDED
    return fake, a


def test_concurrent_read_is_exhaustive_ordered_and_bounded() -> None:
    import threading

    fake, a = _filled(40, read_concurrency=8)
    live, peak = [0], [0]
    lock = threading.Lock()

    def slow(res: dict[str, Any]) -> dict[str, Any]:
        with lock:
            live[0] += 1
            peak[0] = max(peak[0], live[0])
        time.sleep(0.02)
        with lock:
            live[0] -= 1
        return res

    fake.get_hook = slow
    fake.calls.clear()
    res = a.read(SCOPE, max_records=100)
    assert res.status == ra.PRESENT
    assert [int(r) for r in res.records] == list(range(1, 41))  # complete, ordered
    assert fake.calls.count("get_object") == 40  # every version fetched
    assert 1 < peak[0] <= 8  # bounded worker pool, actually concurrent


def test_concurrent_read_failure_is_deterministic_lowest_index() -> None:
    fake, a = _filled(12, read_concurrency=6)
    low, high = a.key(SCOPE, 5), a.key(SCOPE, 9)
    versions = {v["vid"]: k for k, vs in fake.objects.items() for v in vs}

    def corrupt(res: dict[str, Any]) -> dict[str, Any]:
        key = versions[res["VersionId"]]
        if key == low:  # lower index: checksum mismatch
            return {**res, "ChecksumSHA256": "AAAA"}
        if key == high:  # higher index: a DIFFERENT failure
            return {k: v for k, v in res.items() if k != "ObjectLockMode"}
        return res

    fake.get_hook = corrupt
    for _ in range(5):  # the lowest-index failure decides, every time
        assert a.read(SCOPE, max_records=100) == ra.ReadResult(
            ra.AMBIGUOUS, (), "anchor_checksum_mismatch"
        )


def test_concurrent_read_respects_the_deadline() -> None:
    t = [0.0]
    fake, a = _filled(30, read_concurrency=4, operation_deadline_s=5.0)
    a._clock = lambda: t[0]  # type: ignore[method-assign]

    def tick(res: dict[str, Any]) -> dict[str, Any]:
        t[0] += 1.0
        return res

    fake.get_hook = tick
    fake.calls.clear()
    res = a.read(SCOPE, max_records=100)
    assert res == ra.ReadResult(ra.UNAVAILABLE, (), "anchor_deadline_exceeded")
    # at most deadline/latency + one in-flight fetch per worker
    assert fake.calls.count("get_object") <= 5 + 4


@pytest.mark.parametrize("value", [0, 17, True])
def test_read_concurrency_is_validated(value: Any) -> None:
    with pytest.raises(ReleaseAuthorityError) as exc:
        harness_config(read_concurrency=value)
    assert exc.value.detail == "read_concurrency"


def test_no_verification_work_outlives_the_read_after_a_deadline() -> None:
    """A deadline does not kill in-flight work by itself: the pool is shut
    down (and joined) before read() returns, so no fetch is outstanding and
    no worker thread survives; fetches not started before the deadline never
    start."""
    import threading

    t = [0.0]
    fake, a = _filled(24, read_concurrency=4, operation_deadline_s=2.0)
    a._clock = lambda: t[0]  # type: ignore[method-assign]
    started: list[float] = []

    def slow(res: dict[str, Any]) -> dict[str, Any]:
        started.append(t[0])
        time.sleep(0.01)
        t[0] += 0.5
        return res

    fake.get_hook = slow
    res = a.read(SCOPE, max_records=100)
    assert res.reason == "anchor_deadline_exceeded"
    assert not [
        th for th in threading.enumerate() if th.name.startswith("fg-anchor-read")
    ]
    n = len(started)
    time.sleep(0.05)
    assert len(started) == n  # nothing ran after read() returned
    assert n < 24  # the history was not fully fetched (no partial PRESENT)
