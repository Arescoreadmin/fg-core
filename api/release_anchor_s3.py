"""Stage C2.3A: S3 Object Lock adapter for the C2.2 ``RecoveryAnchor`` contract.

FG-PRODUCTION-RELEASE-AUTHORITY-001C2.3 (FG-C1-PRODUCTION-ACCEPTANCE-OPERATIONS-001,
D-4 Stage C2.3 amendment). Implements ``api.release_anchor.RecoveryAnchor``
unchanged; the record format, chain verification, write protocol and
reconciliation stay in ``api.release_anchor``.

Not wired into any command: ``api.schema_migrator`` still constructs no
anchor (C2.3B). Nothing here provisions AWS resources, reads credentials or
falls back to a synthetic anchor. ``boto3`` is imported only by
:func:`connect`; importing this module needs no AWS SDK and opens no
connection.

Layout: one object per anchor record at
``<prefix><scope digest hex>/<anchor_sequence, 19 digits>.rec`` in a bucket
with S3 Versioning and Object Lock enabled.

* ``append``: ``PutObject`` with ``If-None-Match: *`` (create-if-absent),
  explicit Object Lock mode and retain-until date, a SHA-256 checksum and the
  expected bucket owner. ``412`` means the key exists: the current bytes are
  compared (identical -> ``already_recorded``, different -> ``conflict``).
  ``409 ConditionalRequestConflict`` and throttling are retried. A transport
  failure or 5xx may have landed, so it is reported ``ambiguous`` unless a
  later attempt in the same call establishes the outcome.
* ``read``: ``ListObjectVersions`` over the scope prefix, then
  ``GetObject`` of every VERSION (never only the current object). AWS
  documents that ``If-None-Match`` applies to the current version only,
  that a write succeeds when the current version is a delete marker, that
  delete markers are not WORM-protected and that retention does not prevent
  new versions. So a second version of a record key, or a delete marker, is
  never hidden: every version is returned (the chain verifier then refuses
  the duplicate sequence) and a delete marker makes the read ``ambiguous``
  (fail closed). Every version must carry the configured Object Lock mode
  and an unexpired retain-until date.
* ``provider_identity``: ``retention_verified`` is true only for an adapter
  built by :func:`connect` against a non-emulator endpoint whose bucket
  reported Versioning ``Enabled`` and an Object Lock default retention of the
  configured mode and at least the configured duration. An adapter around an
  injected client (:func:`with_client`) or an emulator endpoint is always
  ``synthetic`` and never retention-verified, so production refuses it
  (``anchor_permission_refusal``).

Trust assumptions (documented, not provable here): object existence does not
establish authenticity (records are re-verified by digest chain and their
signed documents); Object Lock does not stop a principal with
``s3:PutObject`` from adding versions or with ``s3:DeleteObject`` from adding
delete markers (both detected on read, neither prevented); governance mode
can be bypassed by ``s3:BypassGovernanceRetention``; separate accounts are
not administrative separation unless their administrators are separate
people (see ``docs/security/FG_PRODUCTION_RELEASE_AUTHORITY_001C2_3A.md``).
Real-service behaviour is NOT verified: tests drive a synthetic client and
the pinned SDK's request validation.
"""

from __future__ import annotations

import base64
import hashlib
import re
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from ipaddress import ip_address
from typing import Any, Protocol
from urllib.parse import urlsplit

from api.release_anchor import (
    ALREADY_RECORDED,
    AMBIGUOUS,
    CONFLICT,
    EMPTY,
    HARD_MAX_RECORDS,
    IDENT_RE,
    MAX_SEQUENCE,
    PRESENT,
    RECORDED,
    UNAVAILABLE,
    AnchorProviderIdentity,
    AnchorScope,
    AppendResult,
    ReadResult,
)
from api.release_protocol import ReleaseAuthorityError

MISCONFIGURED = "anchor_misconfigured"
PROVIDER = "aws-s3-object-lock"
SYNTHETIC_PROVIDER = "aws-s3-object-lock-synthetic"
RETENTION_MODES = ("GOVERNANCE", "COMPLIANCE")
MAX_RECORD_BYTES = 65_536
MAX_READ_CONCURRENCY = 16
_LIST_PAGE = 1000

_BUCKET_RE = re.compile(r"^(?!xn--)(?!.*\.\.)[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$")
_REGION_RE = re.compile(r"^[a-z]{2}(-gov|-iso[a-z]*)?-[a-z]+-[0-9]$")
_ACCOUNT_RE = re.compile(r"^[0-9]{12}$")
_PREFIX_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,30}(/[a-z0-9][a-z0-9-]{0,30}){0,3}/$")
_KEY_TAIL_RE = re.compile(r"^([0-9a-f]{64})/([0-9]{19})\.rec$")

# Errors that certainly did not apply and may be retried.
_RETRYABLE_CODES = frozenset(
    {"SlowDown", "Throttling", "ThrottlingException", "RequestLimitExceeded"}
)
# A write that may have landed: re-establish the outcome before deciding.
_AMBIGUOUS_CODES = frozenset(
    {"InternalError", "ServiceUnavailable", "RequestTimeout", "InternalFailure"}
)


class S3Client(Protocol):
    """The subset of the low-level boto3 S3 client the adapter uses."""

    def put_object(self, **kwargs: Any) -> dict[str, Any]: ...

    def get_object(self, **kwargs: Any) -> dict[str, Any]: ...

    def list_object_versions(self, **kwargs: Any) -> dict[str, Any]: ...

    def get_bucket_versioning(self, **kwargs: Any) -> dict[str, Any]: ...

    def get_object_lock_configuration(self, **kwargs: Any) -> dict[str, Any]: ...


def _bad(detail: str) -> ReleaseAuthorityError:
    return ReleaseAuthorityError(MISCONFIGURED, detail)


def _num(value: Any, name: str, lo: float, hi: float, *, integer: bool) -> None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise _bad(name)
    if (integer and not isinstance(value, int)) or not lo <= value <= hi:
        raise _bad(name)


def _is_loopback(url: str | None) -> bool:
    if url is None:
        return False
    host = urlsplit(url).hostname or ""
    try:
        return host == "localhost" or ip_address(host).is_loopback
    except ValueError:
        return False


def _validate_endpoint(url: str) -> None:
    """https anywhere; plain http only on a loopback emulator."""
    parts = urlsplit(url)
    if parts.username or parts.password or parts.query or parts.fragment:
        raise _bad("endpoint_url")
    if parts.scheme == "https" and parts.hostname:
        return
    if parts.scheme == "http" and _is_loopback(url):
        return
    raise _bad("endpoint_url")


@dataclass(frozen=True)
class S3AnchorConfig:
    """Explicit, validated configuration. Credentials are never part of it
    (the standard AWS credential chain of the anchor-writer identity applies).

    ``expected_bucket_owner`` is mandatory: every request carries it, so a
    bucket name re-registered by another account is refused by S3 itself.
    Every call is bounded: per-request timeouts, a bounded number of attempts
    and a per-operation deadline."""

    bucket: str
    region: str
    expected_bucket_owner: str
    retention_policy_id: str
    retention_mode: str
    retention_days: int
    prefix: str = "fg-release-anchor/v1/"
    connect_timeout_s: float = 2.0
    read_timeout_s: float = 3.0
    # C2.3B: bounded worker count for the exhaustive per-version fetch
    # (every version is still fetched and verified; only latency changes)
    read_concurrency: int = 4
    max_attempts: int = 3
    operation_deadline_s: float = 10.0
    endpoint_url: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.bucket, str) or not _BUCKET_RE.match(self.bucket):
            raise _bad("bucket")
        if not isinstance(self.region, str) or not _REGION_RE.match(self.region):
            raise _bad("region")
        if not isinstance(self.expected_bucket_owner, str) or not _ACCOUNT_RE.match(
            self.expected_bucket_owner
        ):
            raise _bad("expected_bucket_owner")
        if not isinstance(self.retention_policy_id, str) or not IDENT_RE.match(
            self.retention_policy_id
        ):
            raise _bad("retention_policy_id")
        if self.retention_mode not in RETENTION_MODES:
            raise _bad("retention_mode")
        _num(self.retention_days, "retention_days", 1, 36_500, integer=True)
        if not isinstance(self.prefix, str) or not _PREFIX_RE.match(self.prefix):
            raise _bad("prefix")
        _num(self.connect_timeout_s, "connect_timeout_s", 0.1, 10.0, integer=False)
        _num(self.read_timeout_s, "read_timeout_s", 0.1, 10.0, integer=False)
        _num(self.max_attempts, "max_attempts", 1, 5, integer=True)
        _num(
            self.read_concurrency,
            "read_concurrency",
            1,
            MAX_READ_CONCURRENCY,
            integer=True,
        )
        _num(
            self.operation_deadline_s, "operation_deadline_s", 1.0, 30.0, integer=False
        )
        if self.endpoint_url is not None:
            if not isinstance(self.endpoint_url, str):
                raise _bad("endpoint_url")
            _validate_endpoint(self.endpoint_url)

    @property
    def emulator(self) -> bool:
        return _is_loopback(self.endpoint_url)

    @classmethod
    def from_env(cls, env: Mapping[str, str]) -> S3AnchorConfig:
        """Every value is explicit; nothing is defaulted from absence except
        the prefix. Missing values fail validation (never a fallback)."""

        def get(name: str) -> str:
            return (env.get(f"FG_RELEASE_ANCHOR_S3_{name}") or "").strip()

        days = get("RETENTION_DAYS")
        if not re.fullmatch(r"[0-9]{1,5}", days):
            raise _bad("retention_days")
        return cls(
            bucket=get("BUCKET"),
            region=get("REGION"),
            expected_bucket_owner=get("EXPECTED_BUCKET_OWNER"),
            retention_policy_id=get("RETENTION_POLICY_ID"),
            retention_mode=get("RETENTION_MODE"),
            retention_days=int(days),
            prefix=get("PREFIX") or "fg-release-anchor/v1/",
            endpoint_url=get("ENDPOINT") or None,
            **_concurrency(get("READ_CONCURRENCY")),
        )


def _concurrency(raw: str) -> dict[str, int]:
    if not raw:
        return {}
    if not re.fullmatch(r"[0-9]{1,2}", raw):
        raise _bad("read_concurrency")
    return {"read_concurrency": int(raw)}


class _Retry(Exception):
    pass


class _Ambiguous(Exception):
    pass


class _Precondition(Exception):
    pass


class _Refused(Exception):
    pass


def _classify(exc: BaseException) -> Exception:
    response = getattr(exc, "response", None)
    if not isinstance(response, dict):
        return _Ambiguous()  # transport failure or unknown: outcome unknown
    code = (response.get("Error") or {}).get("Code")
    status = (response.get("ResponseMetadata") or {}).get("HTTPStatusCode")
    if status == 412 or code == "PreconditionFailed":
        return _Precondition()
    if status == 409 or code == "ConditionalRequestConflict":
        return _Retry()  # AWS: "On a 409 failure you should retry the upload."
    if code in _RETRYABLE_CODES or status == 503:
        return _Retry()
    if code in _AMBIGUOUS_CODES or (isinstance(status, int) and status >= 500):
        return _Ambiguous()
    return _Refused()


def _sha256_b64(data: bytes) -> str:
    return base64.b64encode(hashlib.sha256(data).digest()).decode("ascii")


class S3RecoveryAnchor:
    """``RecoveryAnchor`` over an S3 bucket with Versioning and Object Lock.

    Construct with :func:`connect` (real SDK) or :func:`with_client`
    (injected client: always synthetic)."""

    def __init__(
        self,
        client: S3Client,
        config: S3AnchorConfig,
        *,
        synthetic: bool,
        retention_verified: bool,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
        wall_clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        self._c = client
        self._cfg = config
        # Raises for synthetic + verified: an injected client never is.
        self._identity = AnchorProviderIdentity(
            SYNTHETIC_PROVIDER if synthetic else PROVIDER,
            synthetic,
            config.retention_policy_id,
            retention_verified,
        )
        self._clock = clock
        self._sleep = sleep
        self._wall = wall_clock

    # -- contract ------------------------------------------------------------

    def provider_identity(self) -> AnchorProviderIdentity:
        return self._identity

    def key(self, scope: AnchorScope, anchor_sequence: int) -> str:
        return f"{self._scope_prefix(scope)}{anchor_sequence:019d}.rec"

    def append(
        self, scope: AnchorScope, anchor_sequence: int, record: bytes
    ) -> AppendResult:
        if (
            isinstance(anchor_sequence, bool)
            or not isinstance(anchor_sequence, int)
            or not 1 <= anchor_sequence <= MAX_SEQUENCE
        ):
            return AppendResult(UNAVAILABLE, "anchor_request_invalid")
        if not isinstance(record, bytes) or not 0 < len(record) <= MAX_RECORD_BYTES:
            return AppendResult(UNAVAILABLE, "anchor_record_too_large")
        key = self.key(scope, anchor_sequence)
        deadline = self._clock() + self._cfg.operation_deadline_s
        uncertain = False
        for attempt in range(self._cfg.max_attempts):
            if attempt:
                if self._clock() > deadline:
                    break
                self._backoff(attempt)
            retain_until = self._wall() + timedelta(days=self._cfg.retention_days)
            try:
                self._c.put_object(
                    Bucket=self._cfg.bucket,
                    Key=key,
                    Body=record,
                    IfNoneMatch="*",
                    ContentType="application/json",
                    ChecksumAlgorithm="SHA256",
                    ObjectLockMode=self._cfg.retention_mode,
                    ObjectLockRetainUntilDate=retain_until,
                    ExpectedBucketOwner=self._cfg.expected_bucket_owner,
                )
                return AppendResult(RECORDED)
            except Exception as exc:  # noqa: BLE001 - classified below
                kind = _classify(exc)
            if isinstance(kind, _Precondition):
                return self._compare(key, record, uncertain)
            if isinstance(kind, _Ambiguous):
                uncertain = True
                continue
            if isinstance(kind, _Retry):
                continue
            # Refused (access denied, missing bucket, owner mismatch, invalid
            # request): this attempt certainly did not write.
            return (
                AppendResult(AMBIGUOUS, "anchor_write_ambiguous")
                if uncertain
                else AppendResult(UNAVAILABLE, "anchor_request_refused")
            )
        return (
            AppendResult(AMBIGUOUS, "anchor_write_ambiguous")
            if uncertain
            else AppendResult(UNAVAILABLE, "anchor_unavailable")
        )

    def read(self, scope: AnchorScope, *, max_records: int) -> ReadResult:
        if (
            isinstance(max_records, bool)
            or not isinstance(max_records, int)
            or not 1 <= max_records <= HARD_MAX_RECORDS
        ):
            return ReadResult(UNAVAILABLE, (), "anchor_request_invalid")
        deadline = self._clock() + self._cfg.operation_deadline_s
        prefix = self._scope_prefix(scope)
        try:
            listing = self._list_versions(prefix, max_records + 1, deadline)
        except _Ambiguous:
            return ReadResult(UNAVAILABLE, (), "anchor_unavailable")
        except _Refused:
            return ReadResult(UNAVAILABLE, (), "anchor_request_refused")
        except _Precondition:
            return ReadResult(AMBIGUOUS, (), "anchor_response_invalid")
        if isinstance(listing, ReadResult):
            return listing
        if not listing:
            return ReadResult(EMPTY)
        items = listing[: max_records + 1]

        def fetch(item: tuple[int, str, str]) -> bytes | ReadResult:
            # The deadline bounds the whole read, not only retries: a slow but
            # healthy provider must not hold the caller (and its schema lock)
            # for history length x latency. Exceeding it fails closed.
            if self._clock() > deadline:
                return ReadResult(UNAVAILABLE, (), "anchor_deadline_exceeded")
            return self._get_version(item[1], item[2], deadline)

        workers = min(self._cfg.read_concurrency, len(items))
        if workers <= 1:
            results: list[bytes | ReadResult] = []
            for item in items:
                got = fetch(item)
                if isinstance(got, ReadResult):
                    return got
                results.append(got)
        else:
            # C2.3B: bounded, exhaustive and deterministic: a fixed pool,
            # every version fetched and verified, results kept in sequence
            # order and the LOWEST-index failure decides (never a partial
            # read presented as complete)
            from concurrent.futures import ThreadPoolExecutor

            with ThreadPoolExecutor(
                max_workers=workers, thread_name_prefix="fg-anchor-read"
            ) as pool:
                results = list(pool.map(fetch, items))
            for got in results:
                if isinstance(got, ReadResult):
                    return got
        return ReadResult(PRESENT, tuple(r for r in results if isinstance(r, bytes)))

    # -- internals -------------------------------------------------------------

    def _scope_prefix(self, scope: AnchorScope) -> str:
        return f"{self._cfg.prefix}{scope.key.removeprefix('sha256:')}/"

    def _backoff(self, attempt: int) -> None:
        self._sleep(min(0.05 * (2 ** (attempt - 1)), 1.0))

    def _call(
        self, deadline: float, fn: Callable[[], dict[str, Any]]
    ) -> dict[str, Any]:
        """A read-only call with bounded retries. Raises _Ambiguous when the
        answer cannot be obtained, _Refused when the provider refuses."""
        for attempt in range(self._cfg.max_attempts):
            if attempt:
                if self._clock() > deadline:
                    break
                self._backoff(attempt)
            try:
                res = fn()
            except Exception as exc:  # noqa: BLE001 - classified below
                kind = _classify(exc)
                if isinstance(kind, (_Refused, _Precondition)):
                    raise kind from None
                continue
            if not isinstance(res, dict):
                raise _Ambiguous()
            return res
        raise _Ambiguous()

    def _compare(self, key: str, record: bytes, uncertain: bool) -> AppendResult:
        deadline = self._clock() + self._cfg.operation_deadline_s
        try:
            got = self._call(
                deadline,
                lambda: self._c.get_object(
                    Bucket=self._cfg.bucket,
                    Key=key,
                    ExpectedBucketOwner=self._cfg.expected_bucket_owner,
                ),
            )
            body = self._body(got)
        except (_Ambiguous, _Refused, _Precondition):
            body = None
        if body is None:
            # The conditional write certainly did not apply in THIS attempt;
            # an earlier ambiguous attempt may still have.
            return (
                AppendResult(AMBIGUOUS, "anchor_write_ambiguous")
                if uncertain
                else AppendResult(UNAVAILABLE, "anchor_unavailable")
            )
        return AppendResult(ALREADY_RECORDED if body == record else CONFLICT)

    @staticmethod
    def _body(res: dict[str, Any]) -> bytes | None:
        stream = res.get("Body")
        if stream is None or not hasattr(stream, "read"):
            return None
        length = res.get("ContentLength")
        if isinstance(length, int) and not 0 < length <= MAX_RECORD_BYTES:
            return None
        data = stream.read(MAX_RECORD_BYTES + 1)
        if not isinstance(data, bytes) or len(data) > MAX_RECORD_BYTES:
            return None
        return data

    def _list_versions(
        self, prefix: str, limit: int, deadline: float
    ) -> list[tuple[int, str, str]] | ReadResult:
        """Every version under ``prefix`` as (sequence, key, version id),
        ordered by sequence; fails closed on delete markers, foreign keys,
        a non-progressing page or more versions than ``limit`` + a page."""
        found: list[tuple[int, str, str]] = []
        key_marker: str | None = None
        version_marker: str | None = None
        while True:
            kwargs: dict[str, Any] = {
                "Bucket": self._cfg.bucket,
                "Prefix": prefix,
                "MaxKeys": _LIST_PAGE,
                "ExpectedBucketOwner": self._cfg.expected_bucket_owner,
            }
            if key_marker is not None:
                kwargs["KeyMarker"] = key_marker
                if version_marker is not None:
                    kwargs["VersionIdMarker"] = version_marker
            request = dict(kwargs)
            page = self._call(deadline, lambda: self._c.list_object_versions(**request))
            if page.get("DeleteMarkers"):
                return ReadResult(AMBIGUOUS, (), "anchor_delete_marker_present")
            if page.get("CommonPrefixes"):
                return ReadResult(AMBIGUOUS, (), "anchor_foreign_object")
            versions = page.get("Versions") or []
            if not isinstance(versions, list):
                return ReadResult(AMBIGUOUS, (), "anchor_response_invalid")
            for v in versions:
                key = (v or {}).get("Key")
                vid = (v or {}).get("VersionId")
                if not isinstance(key, str) or not key.startswith(prefix):
                    return ReadResult(AMBIGUOUS, (), "anchor_response_invalid")
                m = _KEY_TAIL_RE.match(key[len(self._cfg.prefix) :])
                if not m or not isinstance(vid, str) or not vid or vid == "null":
                    # "null": written while versioning was not enabled.
                    return ReadResult(AMBIGUOUS, (), "anchor_foreign_object")
                found.append((int(m.group(2)), key, vid))
            if len(found) > limit + _LIST_PAGE:
                break
            if not page.get("IsTruncated"):
                break
            nk, nv = page.get("NextKeyMarker"), page.get("NextVersionIdMarker")
            if not isinstance(nk, str) or (nk, nv) == (key_marker, version_marker):
                return ReadResult(AMBIGUOUS, (), "anchor_response_invalid")
            key_marker, version_marker = nk, nv if isinstance(nv, str) else None
            if self._clock() > deadline:
                return ReadResult(UNAVAILABLE, (), "anchor_deadline_exceeded")
        # Stable: S3 lists keys in ascending order; versions of one key keep
        # the listed order. Any duplicate sequence is surfaced to the chain
        # verifier (anchor_sequence_gap / malformed), never collapsed.
        found.sort(key=lambda t: t[0])
        return found

    def _get_version(
        self, key: str, version_id: str, deadline: float
    ) -> bytes | ReadResult:
        try:
            res = self._call(
                deadline,
                lambda: self._c.get_object(
                    Bucket=self._cfg.bucket,
                    Key=key,
                    VersionId=version_id,
                    ChecksumMode="ENABLED",
                    ExpectedBucketOwner=self._cfg.expected_bucket_owner,
                ),
            )
        except _Ambiguous:
            return ReadResult(UNAVAILABLE, (), "anchor_unavailable")
        except (_Refused, _Precondition):
            return ReadResult(UNAVAILABLE, (), "anchor_request_refused")
        if res.get("VersionId") not in (None, version_id):
            return ReadResult(AMBIGUOUS, (), "anchor_response_invalid")
        body = self._body(res)
        if body is None:
            return ReadResult(AMBIGUOUS, (), "anchor_response_invalid")
        checksum = res.get("ChecksumSHA256")
        if checksum is not None and checksum != _sha256_b64(body):
            return ReadResult(AMBIGUOUS, (), "anchor_checksum_mismatch")
        if res.get("ObjectLockMode") != self._cfg.retention_mode:
            return ReadResult(AMBIGUOUS, (), "anchor_retention_missing")
        until = res.get("ObjectLockRetainUntilDate")
        if not isinstance(until, datetime) or until.tzinfo is None:
            return ReadResult(AMBIGUOUS, (), "anchor_retention_missing")
        if until <= self._wall():
            return ReadResult(AMBIGUOUS, (), "anchor_retention_lapsed")
        return body


def verify_bucket_retention(
    client: S3Client, config: S3AnchorConfig
) -> tuple[bool, str | None]:
    """Whether the bucket reports Versioning ``Enabled`` and an Object Lock
    default retention of the configured mode and at least the configured
    duration. Any failure or mismatch is ``False`` with a reason; never an
    exception. Bucket configuration is eventually consistent (AWS), so this
    is evidence about the configuration, not about every stored version
    (each version is checked again on read)."""
    owner = config.expected_bucket_owner
    try:
        ver = client.get_bucket_versioning(
            Bucket=config.bucket, ExpectedBucketOwner=owner
        )
        lock = client.get_object_lock_configuration(
            Bucket=config.bucket, ExpectedBucketOwner=owner
        )
    except Exception:  # noqa: BLE001 - unverifiable is not verified
        return False, "retention_unverifiable"
    if not isinstance(ver, dict) or ver.get("Status") != "Enabled":
        return False, "versioning_not_enabled"
    if ver.get("MFADelete") not in (None, "Disabled", "Enabled"):
        return False, "versioning_response_invalid"
    conf = (
        (lock or {}).get("ObjectLockConfiguration") if isinstance(lock, dict) else None
    )
    if not isinstance(conf, dict) or conf.get("ObjectLockEnabled") != "Enabled":
        return False, "object_lock_not_enabled"
    rule = ((conf.get("Rule") or {}).get("DefaultRetention")) or {}
    if rule.get("Mode") != config.retention_mode:
        return False, "retention_mode_mismatch"
    days, years = rule.get("Days"), rule.get("Years")
    if isinstance(days, int) and not isinstance(days, bool):
        effective = days
    elif isinstance(years, int) and not isinstance(years, bool):
        effective = years * 365
    else:
        return False, "retention_duration_missing"
    if effective < config.retention_days:
        return False, "retention_duration_short"
    return True, None


def with_client(
    client: S3Client,
    config: S3AnchorConfig,
    **kwargs: Any,
) -> S3RecoveryAnchor:
    """An adapter around an injected client: always synthetic and never
    retention-verified, so production refuses it."""
    return S3RecoveryAnchor(
        client, config, synthetic=True, retention_verified=False, **kwargs
    )


def connect(config: S3AnchorConfig, *, session: Any = None) -> S3RecoveryAnchor:
    """Build the adapter with a boto3 client. The SDK is imported here only;
    its absence fails closed rather than selecting any other anchor. An
    emulator (loopback) endpoint is synthetic. Retention is verified against
    the bucket once, here; failure leaves the adapter unverified (production
    then refuses it) instead of raising."""
    try:
        import boto3  # type: ignore[import-untyped,import-not-found,unused-ignore]
        from botocore.config import Config  # type: ignore[import-untyped,import-not-found,unused-ignore]
    except ImportError:
        raise ReleaseAuthorityError("anchor_unavailable", "aws_sdk_missing") from None
    # C2.3B: a dedicated per-provider session (separately assumed writer
    # role) when given; never the other provider's credentials
    client = (session or boto3).client(
        "s3",
        region_name=config.region,
        endpoint_url=config.endpoint_url,
        config=Config(
            connect_timeout=config.connect_timeout_s,
            read_timeout=config.read_timeout_s,
            # total_max_attempts includes the first request: the SDK never
            # retries on its own, so every ambiguous write is resolved by the
            # adapter before it is attempted again.
            retries={"total_max_attempts": 1, "mode": "standard"},
            max_pool_connections=max(10, config.read_concurrency),
            request_checksum_calculation="when_supported",
            response_checksum_validation="when_supported",
        ),
    )
    if config.emulator:
        return with_client(client, config)
    verified, _reason = verify_bucket_retention(client, config)
    return S3RecoveryAnchor(
        client, config, synthetic=False, retention_verified=verified
    )
