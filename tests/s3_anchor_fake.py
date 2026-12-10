"""Stage C2.3A test support: a synthetic S3 client and the conformance harness
for ``api.release_anchor_s3``.

``FakeS3`` models the documented S3 behaviour the adapter relies on
(docs.aws.amazon.com, 2026-12-10): versioned keys; ``If-None-Match: *``
evaluated against the CURRENT version only, so a write over a delete marker
succeeds; delete markers are not WORM-protected; Object Lock parameters must
come in pairs with a checksum; ``ExpectedBucketOwner`` mismatch is 403;
``ListObjectVersions`` lists keys in ascending order with each key's
versions newest first, paginated by key and version-id markers. Errors are
real ``botocore`` exception classes with the parsed-response shape.

It is synthetic evidence about the adapter, never about the service.
Every request is checked against the pinned SDK's S3 service model
(``ModelValidatingClient``), so a parameter the real API would reject fails
the test instead of passing silently.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import io
import threading
import uuid
from collections.abc import Callable, Iterator, MutableMapping
from datetime import UTC, datetime, timedelta
from typing import Any

from botocore.exceptions import ClientError, ReadTimeoutError

from api.release_anchor import AnchorScope, AppendResult, ReadResult
from api.release_anchor_s3 import S3AnchorConfig, S3RecoveryAnchor, with_client
from tests.aws_model_validation import ModelValidatingClient
from tests.release_anchor_support import SYNTHETIC_RETENTION

__all__ = ["ModelValidatingClient"]

OWNER = "000000000000"  # synthetic account id (documentation range style)
BUCKET = "fg-synthetic-release-anchor"


def client_error(code: str, status: int, op: str = "PutObject") -> ClientError:
    return ClientError(
        {
            "Error": {"Code": code, "Message": code},
            "ResponseMetadata": {"HTTPStatusCode": status},
        },
        op,
    )


def timeout() -> ReadTimeoutError:
    return ReadTimeoutError(endpoint_url="https://s3.synthetic.invalid")


class _Body:
    def __init__(self, data: bytes) -> None:
        self._b = io.BytesIO(data)

    def read(self, n: int = -1) -> bytes:
        return self._b.read(n)


class FakeS3:
    def __init__(
        self,
        *,
        owner: str = OWNER,
        bucket: str = BUCKET,
        versioning: str = "Enabled",
        lock: dict[str, Any] | None = None,
        now: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        self.owner = owner
        self.bucket = bucket
        self.versioning = versioning
        self.lock = (
            lock
            if lock is not None
            else {
                "ObjectLockEnabled": "Enabled",
                "Rule": {"DefaultRetention": {"Mode": "GOVERNANCE", "Days": 1}},
            }
        )
        self.now = now
        # key -> versions, oldest first; a version is a dict.
        self.objects: dict[str, list[dict[str, Any]]] = {}
        self._lock = threading.Lock()
        self.calls: list[str] = []
        self.list_hook: Callable[[dict[str, Any]], dict[str, Any]] | None = None
        self.get_hook: Callable[[dict[str, Any]], dict[str, Any]] | None = None

    # -- access checks -------------------------------------------------------
    def _check(self, kw: dict[str, Any], op: str) -> None:
        if kw.get("Bucket") != self.bucket:
            raise client_error("NoSuchBucket", 404, op)
        if kw.get("ExpectedBucketOwner") not in (None, self.owner):
            raise client_error("AccessDenied", 403, op)

    @staticmethod
    def _current(versions: list[dict[str, Any]]) -> dict[str, Any] | None:
        return versions[-1] if versions else None

    # -- S3 API subset ----------------------------------------------------------
    def put_object(self, **kw: Any) -> dict[str, Any]:
        self.calls.append("put_object")
        self._check(kw, "PutObject")
        mode, until = kw.get("ObjectLockMode"), kw.get("ObjectLockRetainUntilDate")
        if (mode is None) != (until is None):
            raise client_error("InvalidRequest", 400)
        if mode is not None and not (
            kw.get("ChecksumAlgorithm") or kw.get("ContentMD5")
        ):
            raise client_error("InvalidRequest", 400)
        body = kw["Body"]
        with self._lock:
            versions = self.objects.setdefault(kw["Key"], [])
            cur = self._current(versions)
            if kw.get("IfNoneMatch") == "*" and cur is not None and not cur["dm"]:
                raise client_error("PreconditionFailed", 412)
            v = self._version(body, mode, until)
            versions.append(v)
            return {"VersionId": v["vid"], "ChecksumSHA256": v["sum"]}

    def _version(self, body: bytes, mode: Any, until: Any) -> dict[str, Any]:
        return {
            "vid": uuid.uuid4().hex,
            "body": bytes(body),
            "mode": mode,
            "until": until,
            "dm": False,
            "sum": base64.b64encode(hashlib.sha256(body).digest()).decode(),
        }

    def get_object(self, **kw: Any) -> dict[str, Any]:
        self.calls.append("get_object")
        self._check(kw, "GetObject")
        with self._lock:
            versions = self.objects.get(kw["Key"], [])
            if "VersionId" in kw:
                match = [v for v in versions if v["vid"] == kw["VersionId"]]
                v = match[0] if match else None
            else:
                v = self._current(versions)
            if v is None or v["dm"]:
                raise client_error("NoSuchKey", 404, "GetObject")
            res: dict[str, Any] = {
                "Body": _Body(v["body"]),
                "ContentLength": len(v["body"]),
                "VersionId": v["vid"],
            }
            if v["mode"] is not None:
                res["ObjectLockMode"] = v["mode"]
                res["ObjectLockRetainUntilDate"] = v["until"]
            if kw.get("ChecksumMode") == "ENABLED":
                res["ChecksumSHA256"] = v["sum"]
        return self.get_hook(res) if self.get_hook else res

    def list_object_versions(self, **kw: Any) -> dict[str, Any]:
        self.calls.append("list_object_versions")
        self._check(kw, "ListObjectVersions")
        prefix = kw.get("Prefix", "")
        page = int(kw.get("MaxKeys", 1000))
        entries: list[tuple[str, dict[str, Any], bool]] = []
        with self._lock:
            for key in sorted(self.objects):
                if not key.startswith(prefix):
                    continue
                vs = self.objects[key]
                for i, v in enumerate(reversed(vs)):  # newest first
                    entries.append((key, v, i == 0))
        start = 0
        if "KeyMarker" in kw:
            km, vm = kw["KeyMarker"], kw.get("VersionIdMarker")
            start = len(entries)
            for i, (k, v, _l) in enumerate(entries):
                if vm is not None and (k, v["vid"]) == (km, vm):
                    start = i + 1
                    break
                if vm is None and k > km:
                    start = i
                    break
        chunk = entries[start : start + page]
        res: dict[str, Any] = {
            "IsTruncated": start + page < len(entries),
            "Versions": [
                {"Key": k, "VersionId": v["vid"], "IsLatest": latest}
                for k, v, latest in chunk
                if not v["dm"]
            ],
        }
        dms = [
            {"Key": k, "VersionId": v["vid"], "IsLatest": latest}
            for k, v, latest in chunk
            if v["dm"]
        ]
        if dms:
            res["DeleteMarkers"] = dms
        if res["IsTruncated"]:
            last_k, last_v, _ = chunk[-1]
            res["NextKeyMarker"] = last_k
            res["NextVersionIdMarker"] = last_v["vid"]
        return self.list_hook(res) if self.list_hook else res

    def get_bucket_versioning(self, **kw: Any) -> dict[str, Any]:
        self._check(kw, "GetBucketVersioning")
        return {"Status": self.versioning} if self.versioning else {}

    def get_object_lock_configuration(self, **kw: Any) -> dict[str, Any]:
        self._check(kw, "GetObjectLockConfiguration")
        if self.lock is None:
            raise client_error(
                "ObjectLockConfigurationNotFoundError",
                404,
                "GetObjectLockConfiguration",
            )
        return {"ObjectLockConfiguration": copy.deepcopy(self.lock)}

    # -- privileged / administrative actions (what Object Lock does NOT stop)
    def admin_delete_marker(self, key: str) -> None:
        with self._lock:
            self.objects.setdefault(key, []).append(
                {
                    "vid": uuid.uuid4().hex,
                    "dm": True,
                    "body": b"",
                    "mode": None,
                    "until": None,
                    "sum": "",
                }
            )

    def admin_new_version(
        self,
        key: str,
        body: bytes,
        *,
        mode: str | None = "GOVERNANCE",
        until: datetime | None = None,
    ) -> None:
        with self._lock:
            self.objects.setdefault(key, []).append(
                self._version(
                    body,
                    mode,
                    until
                    if until is not None or mode is None
                    else self.now() + timedelta(days=1),
                )
            )


def harness_config(**overrides: Any) -> S3AnchorConfig:
    base: dict[str, Any] = {
        "bucket": BUCKET,
        "region": "us-east-1",
        "expected_bucket_owner": OWNER,
        "retention_policy_id": SYNTHETIC_RETENTION,
        "retention_mode": "GOVERNANCE",
        "retention_days": 1,
    }
    base.update(overrides)
    return S3AnchorConfig(**base)


class _FaultyClient:
    """Client-level fault injection driven by the harness counters."""

    def __init__(self, fake: FakeS3, h: S3HarnessAnchor) -> None:
        self._f = fake
        self._h = h

    def put_object(self, **kw: Any) -> dict[str, Any]:
        h = self._h
        if "append" in h.raise_on:
            raise RuntimeError("synthetic transport failure")
        if "append" in h.fail:
            raise client_error("SlowDown", 503)
        with h.fault_lock:
            if h.timeout_before:
                h.timeout_before -= 1
                raise timeout()
            lose = h.lost_response > 0
            if lose:
                h.lost_response -= 1
        res = self._f.put_object(**kw)
        if lose:
            raise timeout()
        return res

    def list_object_versions(self, **kw: Any) -> dict[str, Any]:
        if "read" in self._h.raise_on:
            raise RuntimeError("synthetic transport failure")
        if "read" in self._h.fail:
            raise client_error("SlowDown", 503, "ListObjectVersions")
        return self._f.list_object_versions(**kw)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._f, name)


class _RawView(MutableMapping[int, bytes]):
    """``SyntheticRecoveryAnchor.raw`` semantics over the fake bucket: an
    assignment is a privileged new version (Object Lock does not prevent
    it), a deletion is a delete marker."""

    def __init__(self, h: S3HarnessAnchor, scope: AnchorScope) -> None:
        self._h = h
        self._scope = scope

    def _key(self, seq: int) -> str:
        return self._h.adapter.key(self._scope, seq)

    def _seqs(self) -> list[int]:
        prefix = self._h.adapter.key(self._scope, 1)[: -len("0000000000000000001.rec")]
        out = []
        for k, vs in self._h.fake.objects.items():
            if k.startswith(prefix) and vs and not vs[-1]["dm"]:
                out.append(int(k[len(prefix) :].split(".")[0]))
        return sorted(out)

    def __getitem__(self, seq: int) -> bytes:
        vs = self._h.fake.objects.get(self._key(seq)) or []
        if not vs or vs[-1]["dm"]:
            raise KeyError(seq)
        return bytes(vs[-1]["body"])

    def __setitem__(self, seq: int, value: bytes) -> None:
        self._h.fake.admin_new_version(self._key(seq), value)

    def __delitem__(self, seq: int) -> None:
        self._h.fake.admin_delete_marker(self._key(seq))

    def __iter__(self) -> Iterator[int]:
        return iter(self._seqs())

    def __len__(self) -> int:
        return len(self._seqs())


class S3HarnessAnchor:
    """The S3 adapter over ``FakeS3`` with the fault-injection surface of
    ``SyntheticRecoveryAnchor`` so the C2.2 conformance suite runs unchanged.
    The adapter's own retries are disabled (``max_attempts=1``) so the
    suite's attempt and backoff accounting stays that of ``record_transition``;
    adapter-level retries are tested in ``test_release_anchor_s3``."""

    def __init__(self) -> None:
        self.fake = FakeS3()
        self.fail: set[str] = set()
        self.raise_on: set[str] = set()
        self.lost_response = 0
        self.timeout_before = 0
        self.calls: dict[str, int] = {"read": 0, "append": 0}
        self.before_append: Callable[[], object] | None = None
        self.fault_lock = threading.Lock()
        self.client = ModelValidatingClient(_FaultyClient(self.fake, self), "s3")
        self.adapter: S3RecoveryAnchor = with_client(
            self.client, harness_config(max_attempts=1), sleep=lambda _s: None
        )

    def provider_identity(self) -> Any:
        return self.adapter.provider_identity()

    def append(
        self, scope: AnchorScope, anchor_sequence: int, record: bytes
    ) -> AppendResult:
        self.calls["append"] += 1
        if self.before_append:
            self.before_append()
        return self.adapter.append(scope, anchor_sequence, record)

    def read(self, scope: AnchorScope, *, max_records: int) -> ReadResult:
        self.calls["read"] += 1
        return self.adapter.read(scope, max_records=max_records)

    def raw(self, scope: AnchorScope) -> _RawView:
        return _RawView(self, scope)
