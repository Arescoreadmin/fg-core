"""Stage C2.1: DynamoDB conditional-write adapter for ``ReplayRegister``.

FG-C1-PRODUCTION-ACCEPTANCE-OPERATIONS-001 (D-4), founder engineering
direction 2026-12-09: the restore-independent replay register is a DynamoDB
table written only with conditional transactions. The independent recovery
anchor (S3 Object Lock, separate account) is Stage C2.2 and is NOT here.

Not wired into any command: ``api.schema_migrator`` still constructs
``UnavailableReplayRegister``. Nothing in this module provisions AWS
resources, reads credentials or falls back to a synthetic register.
``boto3`` is imported only by :func:`connect`; importing this module never
requires AWS configuration.

Table layout (string keys ``pk`` HASH, ``sk`` RANGE):

* ``DB#<database_id>`` / ``HEAD``: sequence, receipt digest, pending release
  and its authorization digest, recovery epoch, security epoch and a
  ``version`` that every mutation of the database increments.
* ``DB#<database_id>`` / ``SEC#<n>``: the n-th security document (1-based),
  written in the same transaction that sets ``security_epoch = n``.
* ``DB#<database_id>`` / ``DOC#<digest>``: one marker per recorded security
  document (idempotent retry of ``advance_security``).
* ``DB#<database_id>`` / ``LOG#<operation id>``: one audit record per
  mutation, written in the same transaction (state-transition evidence).
* ``REL#<release_id>`` / ``REL``: a release id is consumed once, globally.
* ``REV#<release_id>`` / ``REV``: revocation marker.

Every mutation of a database is one ``TransactWriteItems`` call whose HEAD
put is conditioned on the ``version`` that was read with a strongly
consistent read (or on the HEAD not existing). Every other written item is
conditioned on not existing, so nothing is ever overwritten or removed. A
conditional cancellation means another writer moved first: the decision is
re-derived from a fresh consistent read, so refusal codes stay those of the
contract. An error whose outcome is unknown (timeout, connection loss, 5xx)
is reconciled by reading the call's own ``LOG#`` record before any further
decision: present means that attempt landed (its ``from_version`` names
which), so a late-landing write is never mistaken for another writer's. Retries and the per-operation deadline are bounded; when
the outcome cannot be established the call fails closed with
``replay_authority_unavailable``.

Residuals (documented, not solved here): conditional writes do not survive a
restore of the table itself (point-in-time recovery or an administrator
rewrite); detecting that needs the independent anchor (C2.2). Audit records
live inside the register; the outside copy (CloudTrail data events or a
stream) is provider configuration. Real-service behaviour is NOT verified:
the tests drive a synthetic client.
"""

from __future__ import annotations

import hashlib
import json
import re
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from ipaddress import ip_address
from typing import Any, Protocol
from urllib.parse import urlsplit

from api.release_protocol import ReleaseAuthorityError
from api.release_state import RegisterHead, SecurityState

UNAVAILABLE = "replay_authority_unavailable"
MISCONFIGURED = "replay_authority_misconfigured"

_TABLE_RE = re.compile(r"^[A-Za-z0-9_.-]{3,255}$")
_REGION_RE = re.compile(r"^[a-z]{2}(-gov|-iso[a-z]*)?-[a-z]+-[0-9]$")
_ID_RE = re.compile(r"^[\x21-\x7e]{1,512}$")  # printable ASCII, no spaces
_KINDS = ("trust_policy", "revocation")
_RECOVERY_ACTIONS = ("mark_failed", "accept_restored_state")
_OUTCOME_RE = re.compile(r"^[a-z][a-z_]{0,31}$")  # e.g. succeeded, failed

# Errors whose effect on a write is unknown: re-read before deciding.
_AMBIGUOUS_CODES = frozenset(
    {
        "InternalServerError",
        "InternalFailure",
        "ServiceUnavailable",
        "TransactionInProgressException",
        "RequestTimeout",
        "RequestTimeoutException",
    }
)
# Errors that certainly did not apply and may be retried.
_RETRYABLE_CODES = frozenset(
    {
        "ThrottlingException",
        "ProvisionedThroughputExceededException",
        "RequestLimitExceeded",
        "LimitExceededException",
    }
)


class DynamoDBClient(Protocol):
    """The subset of the low-level boto3 DynamoDB client the adapter uses."""

    def get_item(self, **kwargs: Any) -> dict[str, Any]: ...

    def query(self, **kwargs: Any) -> dict[str, Any]: ...

    def put_item(self, **kwargs: Any) -> dict[str, Any]: ...

    def transact_write_items(self, **kwargs: Any) -> dict[str, Any]: ...


@dataclass(frozen=True)
class DynamoDBRegisterConfig:
    """Explicit, validated configuration. Credentials are never part of it
    (the standard AWS credential chain of the migrator identity applies).

    Every call is bounded well below the migrator's schema lock timeout
    (default 60 s): per-request connect/read timeouts, a bounded number of
    attempts and an overall per-operation deadline."""

    table_name: str
    region: str
    connect_timeout_s: float = 2.0
    read_timeout_s: float = 3.0
    max_attempts: int = 3
    operation_deadline_s: float = 10.0
    endpoint_url: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.table_name, str) or not _TABLE_RE.match(self.table_name):
            raise ReleaseAuthorityError(MISCONFIGURED, "table_name")
        if not isinstance(self.region, str) or not _REGION_RE.match(self.region):
            raise ReleaseAuthorityError(MISCONFIGURED, "region")
        for name, lo, hi in (
            ("connect_timeout_s", 0.1, 10.0),
            ("read_timeout_s", 0.1, 10.0),
            ("operation_deadline_s", 1.0, 30.0),
        ):
            value = getattr(self, name)
            if (
                isinstance(value, bool)
                or not isinstance(value, (int, float))
                or not lo <= value <= hi
            ):
                raise ReleaseAuthorityError(MISCONFIGURED, name)
        if (
            isinstance(self.max_attempts, bool)
            or not isinstance(self.max_attempts, int)
            or not 1 <= self.max_attempts <= 5
        ):
            raise ReleaseAuthorityError(MISCONFIGURED, "max_attempts")
        if self.endpoint_url is not None:
            _validate_endpoint(self.endpoint_url)

    @classmethod
    def from_env(cls, env: dict[str, str] | Any) -> DynamoDBRegisterConfig:
        table = (env.get("FG_RELEASE_REGISTER_DYNAMODB_TABLE") or "").strip()
        region = (env.get("FG_RELEASE_REGISTER_DYNAMODB_REGION") or "").strip()
        endpoint = (env.get("FG_RELEASE_REGISTER_DYNAMODB_ENDPOINT") or "").strip()
        return cls(table_name=table, region=region, endpoint_url=endpoint or None)


def _validate_endpoint(url: str) -> None:
    """https anywhere; plain http only on a loopback emulator."""
    parts = urlsplit(url)
    host = parts.hostname or ""
    if parts.username or parts.password or parts.query or parts.fragment:
        raise ReleaseAuthorityError(MISCONFIGURED, "endpoint_url")
    if parts.scheme == "https" and host:
        return
    if parts.scheme == "http":
        try:
            loopback = host == "localhost" or ip_address(host).is_loopback
        except ValueError:
            loopback = False
        if loopback:
            return
    raise ReleaseAuthorityError(MISCONFIGURED, "endpoint_url")


def connect(
    config: DynamoDBRegisterConfig, *, session: Any = None
) -> DynamoDBReplayRegister:
    """Build the adapter with a boto3 client. The SDK is imported here only;
    its absence fails closed rather than selecting any other register."""
    try:
        import boto3  # type: ignore[import-untyped,import-not-found,unused-ignore]
        from botocore.config import Config  # type: ignore[import-untyped,import-not-found,unused-ignore]
    except ImportError:
        raise ReleaseAuthorityError(UNAVAILABLE, "aws_sdk_missing") from None
    # C2.3B: a dedicated per-provider session (separately assumed writer
    # role) when given; never the other provider's credentials
    client = (session or boto3).client(
        "dynamodb",
        region_name=config.region,
        endpoint_url=config.endpoint_url,
        config=Config(
            connect_timeout=config.connect_timeout_s,
            read_timeout=config.read_timeout_s,
            # The adapter owns retries so that they stay bounded and every
            # ambiguous write is reconciled before it is attempted again.
            # C2.3A: botocore reads ``max_attempts`` as RETRIES (it resolved
            # to total_max_attempts=2, one silent SDK retry);
            # ``total_max_attempts`` includes the first request.
            retries={"total_max_attempts": 1, "mode": "standard"},
        ),
    )
    return DynamoDBReplayRegister(client, config)


# ---------------------------------------------------------------------------
# Attribute encoding
# ---------------------------------------------------------------------------


def _s(value: str | None) -> dict[str, Any]:
    return {"NULL": True} if value is None else {"S": value}


def _n(value: int) -> dict[str, str]:
    return {"N": str(int(value))}


def _get_s(item: dict[str, Any], key: str) -> str | None:
    v = item.get(key)
    if v is None or v.get("NULL") is True:
        return None
    s = v.get("S")
    if not isinstance(s, str):
        raise ReleaseAuthorityError(UNAVAILABLE, "register_item_malformed")
    return s


def _get_n(item: dict[str, Any], key: str) -> int:
    v = item.get(key) or {}
    raw = v.get("N")
    if not isinstance(raw, str) or not re.fullmatch(r"[0-9]{1,18}", raw):
        raise ReleaseAuthorityError(UNAVAILABLE, "register_item_malformed")
    return int(raw)


def _canonical(document: Any) -> str:
    return json.dumps(
        document, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    )


def _check_id(value: Any) -> str:
    if not isinstance(value, str) or not _ID_RE.match(value):
        raise ReleaseAuthorityError("authorization_invalid", "identifier")
    return value


@dataclass(frozen=True)
class _Head:
    exists: bool
    version: int
    sequence: int = 0
    receipt_digest: str | None = None
    pending: str | None = None
    pending_digest: str | None = None
    epoch: int = 0
    security_epoch: int = 0

    def item(self, pk: str, version: int, op_id: str) -> dict[str, Any]:
        return {
            "pk": _s(pk),
            "sk": _s("HEAD"),
            "version": _n(version),
            "sequence": _n(self.sequence),
            "receipt_digest": _s(self.receipt_digest),
            "pending": _s(self.pending),
            "pending_digest": _s(self.pending_digest),
            "epoch": _n(self.epoch),
            "security_epoch": _n(self.security_epoch),
            "last_operation": _s(op_id),
        }


class _Conflict(Exception):
    """A condition failed: another writer moved first."""


class _Ambiguous(Exception):
    """The write may or may not have been applied."""


class _Retry(Exception):
    """The write certainly did not apply; it may be attempted again."""


@dataclass
class _Plan:
    """A decided mutation: the transaction to write and the call's result."""

    items: list[dict[str, Any]]
    result: Any = None


class DynamoDBReplayRegister:
    """``ReplayRegister`` on DynamoDB conditional transactions."""

    def __init__(
        self,
        client: DynamoDBClient,
        config: DynamoDBRegisterConfig,
        *,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
        wall_clock: Callable[[], float] = time.time,
    ) -> None:
        self._c = client
        self._cfg = config
        self._clock = clock
        self._sleep = sleep
        self._wall = wall_clock

    # -- low-level calls ---------------------------------------------------

    def _classify(self, exc: Exception) -> Exception:
        response = getattr(exc, "response", None)
        if not isinstance(response, dict):
            return _Ambiguous()  # transport failure: outcome unknown
        code = (response.get("Error") or {}).get("Code")
        if code == "ConditionalCheckFailedException":
            return _Conflict()
        if code == "TransactionCanceledException":
            reasons = [
                (r or {}).get("Code") for r in response.get("CancellationReasons") or []
            ]
            if "ConditionalCheckFailed" in reasons:
                return _Conflict()
            if reasons and all(
                r in ("None", None, "TransactionConflict", "ThrottlingError")
                for r in reasons
            ):
                return _Retry()
            return ReleaseAuthorityError(UNAVAILABLE, "register_transaction_refused")
        if code in _RETRYABLE_CODES:
            return _Retry()
        if code in _AMBIGUOUS_CODES:
            return _Ambiguous()
        return ReleaseAuthorityError(UNAVAILABLE, "register_request_refused")

    def _read(
        self, deadline: float, call: Callable[[], dict[str, Any]]
    ) -> dict[str, Any]:
        for attempt in range(self._cfg.max_attempts):
            self._check_deadline(deadline)
            try:
                return call()
            except Exception as exc:  # noqa: BLE001 - classified below
                kind = self._classify(exc)
                if isinstance(kind, ReleaseAuthorityError):
                    raise kind from None
                self._backoff(attempt)
        raise ReleaseAuthorityError(UNAVAILABLE, "register_read_exhausted")

    def _check_deadline(self, deadline: float) -> None:
        if self._clock() > deadline:
            raise ReleaseAuthorityError(UNAVAILABLE, "register_deadline_exceeded")

    def _backoff(self, attempt: int) -> None:
        self._sleep(min(0.05 * (2**attempt), 0.5))

    def _get(self, deadline: float, pk: str, sk: str) -> dict[str, Any] | None:
        out = self._read(
            deadline,
            lambda: self._c.get_item(
                TableName=self._cfg.table_name,
                Key={"pk": _s(pk), "sk": _s(sk)},
                ConsistentRead=True,
            ),
        )
        item = out.get("Item")
        if item is not None and not isinstance(item, dict):
            raise ReleaseAuthorityError(UNAVAILABLE, "register_item_malformed")
        return item

    def _head(self, deadline: float, database_id: str) -> _Head:
        item = self._get(deadline, f"DB#{database_id}", "HEAD")
        if item is None:
            return _Head(exists=False, version=0)
        return _Head(
            exists=True,
            version=_get_n(item, "version"),
            sequence=_get_n(item, "sequence"),
            receipt_digest=_get_s(item, "receipt_digest"),
            pending=_get_s(item, "pending"),
            pending_digest=_get_s(item, "pending_digest"),
            epoch=_get_n(item, "epoch"),
            security_epoch=_get_n(item, "security_epoch"),
        )

    def _transact(
        self, deadline: float, items: list[dict[str, Any]], token: str
    ) -> None:
        self._check_deadline(deadline)
        try:
            self._c.transact_write_items(TransactItems=items, ClientRequestToken=token)
        except Exception as exc:  # noqa: BLE001 - classified below
            kind = self._classify(exc)
            raise kind from None

    # -- the mutation loop -------------------------------------------------

    def _mutate(
        self,
        database_id: str,
        operation: str,
        decide: Callable[[float, _Head, str], _Plan | None],
        no_op_result: Callable[[float], Any] | None = None,
    ) -> Any:
        """Read, decide, write once with compare-and-set, reconcile.

        ``decide`` raises the contract's refusal codes, returns ``None`` for
        an idempotent no-op, or returns the transaction. The operation id is
        unique to this call, so reconciliation recognises only this call's
        own write."""
        deadline = self._clock() + self._cfg.operation_deadline_s
        op_id = uuid.uuid4().hex
        pk = f"DB#{database_id}"
        attempted: dict[int, _Plan] = {}  # from_version -> plan of that attempt
        attempts = 0
        while True:
            if attempted:
                # Any earlier attempt of THIS call may have landed late (an
                # ambiguous write applied after it was checked); its own
                # state must never be mistaken for another writer's.
                log = self._get(deadline, pk, f"LOG#{op_id}")
                if log is not None:
                    landed = attempted.get(_get_n(log, "from_version"))
                    if landed is None:
                        raise ReleaseAuthorityError(
                            UNAVAILABLE, "register_item_malformed"
                        )
                    return landed.result
            head = self._head(deadline, database_id)
            plan = decide(deadline, head, op_id)
            if plan is None:
                return no_op_result(deadline) if no_op_result else None
            items = [*plan.items, self._log_item(pk, op_id, operation, head)]
            token = hashlib.sha256(f"{op_id}:{head.version}".encode()).hexdigest()[:36]
            attempted[head.version] = plan
            try:
                self._transact(deadline, items, token)
                return plan.result
            except _Conflict:
                pass  # re-decide from a fresh consistent read
            except (_Retry, _Ambiguous):
                self._backoff(attempts)
            attempts += 1
            if attempts >= self._cfg.max_attempts:
                log = self._get(deadline, pk, f"LOG#{op_id}")
                if log is not None:
                    landed = attempted.get(_get_n(log, "from_version"))
                    if landed is not None:
                        return landed.result
                raise ReleaseAuthorityError(UNAVAILABLE, "register_write_exhausted")

    def _head_put(self, pk: str, old: _Head, new: _Head, op_id: str) -> dict[str, Any]:
        put: dict[str, Any] = {
            "TableName": self._cfg.table_name,
            "Item": new.item(pk, old.version + 1, op_id),
        }
        if old.exists:
            put["ConditionExpression"] = "#v = :v"
            put["ExpressionAttributeNames"] = {"#v": "version"}
            put["ExpressionAttributeValues"] = {":v": _n(old.version)}
        else:
            put["ConditionExpression"] = "attribute_not_exists(pk)"
        return {"Put": put}

    def _new_put(self, item: dict[str, Any]) -> dict[str, Any]:
        return {
            "Put": {
                "TableName": self._cfg.table_name,
                "Item": item,
                "ConditionExpression": "attribute_not_exists(pk)",
            }
        }

    def _absent(self, pk: str, sk: str) -> dict[str, Any]:
        return {
            "ConditionCheck": {
                "TableName": self._cfg.table_name,
                "Key": {"pk": _s(pk), "sk": _s(sk)},
                "ConditionExpression": "attribute_not_exists(pk)",
            }
        }

    def _log_item(
        self, pk: str, op_id: str, operation: str, head: _Head
    ) -> dict[str, Any]:
        return self._new_put(
            {
                "pk": _s(pk),
                "sk": _s(f"LOG#{op_id}"),
                "operation": _s(operation),
                "from_version": _n(head.version),
                "to_version": _n(head.version + 1),
                "recorded_at": _n(int(self._wall())),
            }
        )

    # -- ReplayRegister ----------------------------------------------------

    def head(self, database_id: str) -> RegisterHead:
        _check_id(database_id)
        deadline = self._clock() + self._cfg.operation_deadline_s
        h = self._head(deadline, database_id)
        return RegisterHead(
            h.sequence,
            h.receipt_digest,
            h.pending,
            h.epoch,
            h.pending_digest,
            h.security_epoch,
        )

    def security_state(self, database_id: str) -> SecurityState:
        _check_id(database_id)
        deadline = self._clock() + self._cfg.operation_deadline_s
        return self._security_state(deadline, database_id)

    def _security_state(self, deadline: float, database_id: str) -> SecurityState:
        # HEAD first: every SEC# item up to its epoch was written atomically
        # with it, so later items (a concurrent append) are simply ignored.
        head = self._head(deadline, database_id)
        pk = f"DB#{database_id}"
        found: dict[int, dict[str, Any]] = {}
        start: dict[str, Any] | None = None
        while True:
            kwargs: dict[str, Any] = {
                "TableName": self._cfg.table_name,
                "KeyConditionExpression": "pk = :pk AND begins_with(sk, :p)",
                "ExpressionAttributeValues": {":pk": _s(pk), ":p": _s("SEC#")},
                "ConsistentRead": True,
            }
            if start is not None:
                kwargs["ExclusiveStartKey"] = start
            query_kwargs = dict(kwargs)

            def _query() -> dict[str, Any]:
                return self._c.query(**query_kwargs)

            page = self._read(deadline, _query)
            for item in page.get("Items") or []:
                sk = _get_s(item, "sk") or ""
                if not re.fullmatch(r"SEC#[0-9]{12}", sk):
                    raise ReleaseAuthorityError(UNAVAILABLE, "register_item_malformed")
                found[int(sk[4:])] = item
            start = page.get("LastEvaluatedKey")
            if not start:
                break
        policies: list[dict[str, Any]] = []
        revocations: list[dict[str, Any]] = []
        for n in range(1, head.security_epoch + 1):
            item = found.get(n)
            if item is None:
                raise ReleaseAuthorityError(
                    UNAVAILABLE, "register_security_chain_incomplete"
                )
            kind = _get_s(item, "kind")
            raw = _get_s(item, "document")
            if kind not in _KINDS or raw is None:
                raise ReleaseAuthorityError(UNAVAILABLE, "register_item_malformed")
            try:
                doc = json.loads(raw)
            except ValueError:
                raise ReleaseAuthorityError(
                    UNAVAILABLE, "register_item_malformed"
                ) from None
            (policies if kind == "trust_policy" else revocations).append(doc)
        return SecurityState(head.security_epoch, tuple(policies), tuple(revocations))

    def advance_security(
        self,
        *,
        database_id: str,
        expected_epoch: int,
        kind: str,
        document: dict[str, Any],
    ) -> int:
        _check_id(database_id)
        if kind not in _KINDS or not isinstance(document, dict):
            raise ReleaseAuthorityError("authorization_invalid")
        canonical = _canonical(document)
        doc_digest = hashlib.sha256(f"{kind}\n{canonical}".encode()).hexdigest()
        pk = f"DB#{database_id}"
        recorded: dict[str, int] = {}

        def decide(deadline: float, head: _Head, op_id: str) -> _Plan | None:
            if self._get(deadline, pk, f"DOC#{doc_digest}") is not None:
                recorded["epoch"] = head.security_epoch
                return None  # idempotent retry after a lost response
            if head.security_epoch != expected_epoch:
                raise ReleaseAuthorityError("security_state_conflict")
            n = head.security_epoch + 1
            new = _Head(**{**head.__dict__, "security_epoch": n})
            return _Plan(
                items=[
                    self._head_put(pk, head, new, op_id),
                    self._new_put(
                        {
                            "pk": _s(pk),
                            "sk": _s(f"SEC#{n:012d}"),
                            "kind": _s(kind),
                            "document": _s(canonical),
                            "document_digest": _s(doc_digest),
                        }
                    ),
                    self._new_put(
                        {"pk": _s(pk), "sk": _s(f"DOC#{doc_digest}"), "index": _n(n)}
                    ),
                ],
                result=n,
            )

        return int(
            self._mutate(
                database_id,
                f"advance_security:{kind}",
                decide,
                no_op_result=lambda _d: recorded["epoch"],
            )
        )

    def reserve(
        self,
        *,
        database_id: str,
        release_id: str,
        authorization_digest: str,
        expected_sequence: int,
        expected_security_epoch: int,
    ) -> None:
        _check_id(database_id)
        _check_id(release_id)
        _check_id(authorization_digest)
        pk = f"DB#{database_id}"

        def decide(deadline: float, head: _Head, op_id: str) -> _Plan:
            # Refusal order matches the reference contract.
            if head.security_epoch != expected_security_epoch:
                raise ReleaseAuthorityError("security_state_changed")
            if self._get(deadline, f"REV#{release_id}", "REV") is not None:
                raise ReleaseAuthorityError("release_revoked")
            if self._get(deadline, f"REL#{release_id}", "REL") is not None:
                raise ReleaseAuthorityError("release_replayed")
            if head.pending is not None:
                raise ReleaseAuthorityError("recovery_required")
            if head.sequence != expected_sequence:
                raise ReleaseAuthorityError("restore_detected")
            new = _Head(
                **{
                    **head.__dict__,
                    "pending": release_id,
                    "pending_digest": authorization_digest,
                }
            )
            return _Plan(
                items=[
                    self._head_put(pk, head, new, op_id),
                    self._absent(f"REV#{release_id}", "REV"),
                    self._new_put(
                        {
                            "pk": _s(f"REL#{release_id}"),
                            "sk": _s("REL"),
                            "database_id": _s(database_id),
                            "authorization_digest": _s(authorization_digest),
                            "reserved_by": _s(op_id),
                        }
                    ),
                ]
            )

        self._mutate(database_id, "reserve", decide)

    def finalize(
        self,
        *,
        database_id: str,
        release_id: str,
        sequence: int,
        receipt_digest: str,
        outcome: str,
    ) -> None:
        _check_id(database_id)
        _check_id(release_id)
        _check_id(receipt_digest)
        if not isinstance(outcome, str) or not _OUTCOME_RE.match(outcome):
            raise ReleaseAuthorityError("authorization_invalid")
        pk = f"DB#{database_id}"

        def decide(deadline: float, head: _Head, op_id: str) -> _Plan:
            if head.pending != release_id or sequence != head.sequence + 1:
                raise ReleaseAuthorityError("register_conflict")
            new = _Head(
                **{
                    **head.__dict__,
                    "sequence": sequence,
                    "receipt_digest": receipt_digest,
                    "pending": None,
                    "pending_digest": None,
                }
            )
            return _Plan(
                items=[
                    self._head_put(pk, head, new, op_id),
                    self._new_put(
                        {
                            "pk": _s(f"REL#{release_id}"),
                            "sk": _s(f"OUTCOME#{outcome}"),
                            "database_id": _s(database_id),
                            "sequence": _n(sequence),
                            "receipt_digest": _s(receipt_digest),
                        }
                    ),
                ]
            )

        self._mutate(database_id, f"finalize:{outcome}", decide)

    def revoke(self, *, release_id: str) -> None:
        _check_id(release_id)
        deadline = self._clock() + self._cfg.operation_deadline_s
        item = {
            "pk": _s(f"REV#{release_id}"),
            "sk": _s("REV"),
            "recorded_at": _n(int(self._wall())),
        }
        for attempt in range(self._cfg.max_attempts):
            self._check_deadline(deadline)
            try:
                self._c.put_item(
                    TableName=self._cfg.table_name,
                    Item=item,
                    ConditionExpression="attribute_not_exists(pk)",
                )
                return
            except Exception as exc:  # noqa: BLE001 - classified below
                kind = self._classify(exc)
                if isinstance(kind, _Conflict):
                    return  # already revoked: revocation is idempotent
                if isinstance(kind, ReleaseAuthorityError):
                    raise kind from None
                if isinstance(kind, _Ambiguous) and self._get(
                    deadline, f"REV#{release_id}", "REV"
                ):
                    return
                self._backoff(attempt)
        raise ReleaseAuthorityError(UNAVAILABLE, "register_write_exhausted")

    def recover(
        self,
        *,
        database_id: str,
        release_id: str,
        action: str,
        sequence: int,
        receipt_digest: str | None,
    ) -> None:
        if action not in _RECOVERY_ACTIONS:
            raise ReleaseAuthorityError("authorization_invalid")
        _check_id(database_id)
        _check_id(release_id)
        if receipt_digest is not None:
            _check_id(receipt_digest)
        pk = f"DB#{database_id}"

        def decide(deadline: float, head: _Head, op_id: str) -> _Plan:
            items: list[dict[str, Any]] = []
            if action == "mark_failed":
                if head.pending != release_id:
                    raise ReleaseAuthorityError("recovery_target_mismatch")
                changes: dict[str, Any] = {"pending": None, "pending_digest": None}
                if receipt_digest is not None:
                    changes.update(sequence=sequence, receipt_digest=receipt_digest)
                items.append(
                    self._new_put(
                        {
                            "pk": _s(f"REL#{release_id}"),
                            "sk": _s("OUTCOME#abandoned"),
                            "database_id": _s(database_id),
                        }
                    )
                )
            else:
                changes = {
                    "sequence": sequence,
                    "receipt_digest": receipt_digest,
                    "pending": None,
                    "pending_digest": None,
                    "epoch": head.epoch + 1,
                }
            # The security epoch is carried over unchanged: recovery never
            # touches the security state.
            new = _Head(**{**head.__dict__, **changes})
            return _Plan(items=[self._head_put(pk, head, new, op_id), *items])

        self._mutate(database_id, f"recover:{action}", decide)
