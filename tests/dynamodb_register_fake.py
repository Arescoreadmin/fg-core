"""Synthetic low-level DynamoDB client for the Stage C2.1 register adapter.

Models only what the adapter relies on: strongly consistent GetItem/Query,
conditional PutItem, all-or-nothing TransactWriteItems with per-item
cancellation reasons and ClientRequestToken idempotency. Condition
expressions other than the two the adapter uses are rejected, so the adapter
cannot silently depend on semantics this fake does not model.

This is NOT DynamoDB. Passing tests against it says nothing about the real
service's consistency, latency or failure behaviour.
"""

from __future__ import annotations

import copy
import json
import threading
from collections import deque
from typing import Any


class FakeClientError(Exception):
    """Shaped like botocore.exceptions.ClientError (``.response``)."""

    def __init__(self, code: str, reasons: list[dict[str, Any]] | None = None) -> None:
        self.response: dict[str, Any] = {"Error": {"Code": code, "Message": code}}
        if reasons is not None:
            self.response["CancellationReasons"] = reasons
        super().__init__(code)


class FakeTransportError(Exception):
    """Shaped like a botocore connection or read timeout (no ``.response``)."""


_NOT_EXISTS = "attribute_not_exists(pk)"
_VERSION_EQ = "#v = :v"


def _key(item_or_key: dict[str, Any]) -> tuple[str, str]:
    return (item_or_key["pk"]["S"], item_or_key["sk"]["S"])


class FakeDynamoDB:
    def __init__(self, table: str = "fg-release-register", page_size: int = 2) -> None:
        self.table = table
        self.page_size = page_size
        self.items: dict[tuple[str, str], dict[str, Any]] = {}
        self.tokens: dict[str, str] = {}
        self.faults: dict[str, deque[str]] = {}
        self.delayed: list[list[dict[str, Any]]] = []
        self.calls: list[tuple[str, dict[str, Any]]] = []
        self.inconsistent_reads = 0
        self.lock = threading.RLock()

    # -- test controls -----------------------------------------------------

    def inject(self, op: str, *faults: str) -> None:
        """Queue faults for the next calls of ``op``: throttle, unavailable,
        access_denied, timeout_before, lost_response, internal_error_applied,
        delayed (the write is applied at the start of the next call)."""
        self.faults.setdefault(op, deque()).extend(faults)

    def count(self, op: str) -> int:
        return sum(1 for name, _ in self.calls if name == op)

    def _fault(self, op: str) -> str | None:
        q = self.faults.get(op)
        return q.popleft() if q else None

    def _enter(self, op: str, kwargs: dict[str, Any]) -> str | None:
        with self.lock:
            for pending in self.delayed:
                # A late write still has to pass its conditions when it lands.
                if all(
                    self._check(op, _key(op["Item"] if kind == "Put" else op["Key"]))
                    for entry in pending
                    for kind, op in entry.items()
                ):
                    self._apply(pending)
            self.delayed.clear()
            self.calls.append((op, copy.deepcopy(kwargs)))
            tables = (
                {
                    next(iter(e.values())).get("TableName")
                    for e in kwargs["TransactItems"]
                }
                if op == "transact_write_items"
                else {kwargs.get("TableName")}
            )
            if tables != {self.table}:
                raise FakeClientError("ResourceNotFoundException")
            fault = self._fault(op)
        if fault == "throttle":
            raise FakeClientError("ThrottlingException")
        if fault == "unavailable":
            raise FakeClientError("ServiceUnavailable")
        if fault == "access_denied":
            raise FakeClientError("AccessDeniedException")
        if fault == "timeout_before":
            raise FakeTransportError("read timeout")
        return fault

    # -- condition evaluation ---------------------------------------------

    def _check(self, op: dict[str, Any], key: tuple[str, str]) -> bool:
        expr = op.get("ConditionExpression")
        current = self.items.get(key)
        if expr is None:
            raise AssertionError(
                "unconditional write: the adapter must condition every write"
            )
        if expr == _NOT_EXISTS:
            return current is None
        if expr == _VERSION_EQ:
            if op.get("ExpressionAttributeNames") != {"#v": "version"}:
                raise AssertionError("unexpected attribute names")
            want = op["ExpressionAttributeValues"][":v"]
            return current is not None and current.get("version") == want
        raise AssertionError(f"unsupported condition expression: {expr}")

    def _apply(self, transact: list[dict[str, Any]]) -> None:
        for entry in transact:
            if "Put" in entry:
                item = copy.deepcopy(entry["Put"]["Item"])
                self.items[_key(item)] = item

    # -- client API --------------------------------------------------------

    def get_item(self, **kw: Any) -> dict[str, Any]:
        self._enter("get_item", kw)
        with self.lock:
            if kw.get("ConsistentRead") is not True:
                self.inconsistent_reads += 1
            item = self.items.get(_key(kw["Key"]))
            return {"Item": copy.deepcopy(item)} if item is not None else {}

    def query(self, **kw: Any) -> dict[str, Any]:
        self._enter("query", kw)
        if kw.get("KeyConditionExpression") != "pk = :pk AND begins_with(sk, :p)":
            raise AssertionError("unsupported key condition")
        with self.lock:
            if kw.get("ConsistentRead") is not True:
                self.inconsistent_reads += 1
            pk = kw["ExpressionAttributeValues"][":pk"]["S"]
            prefix = kw["ExpressionAttributeValues"][":p"]["S"]
            keys = sorted(
                k for k in self.items if k[0] == pk and k[1].startswith(prefix)
            )
            start = kw.get("ExclusiveStartKey")
            if start is not None:
                keys = [k for k in keys if k > _key(start)]
            page = keys[: self.page_size]
            out: dict[str, Any] = {
                "Items": [copy.deepcopy(self.items[k]) for k in page]
            }
            if len(keys) > self.page_size:
                out["LastEvaluatedKey"] = {
                    "pk": {"S": page[-1][0]},
                    "sk": {"S": page[-1][1]},
                }
            return out

    def put_item(self, **kw: Any) -> dict[str, Any]:
        fault = self._enter("put_item", kw)
        with self.lock:
            key = _key(kw["Item"])
            if not self._check(kw, key):
                raise FakeClientError("ConditionalCheckFailedException")
            self.items[key] = copy.deepcopy(kw["Item"])
        if fault == "lost_response":
            raise FakeTransportError("response lost")
        return {}

    def transact_write_items(self, **kw: Any) -> dict[str, Any]:
        fault = self._enter("transact_write_items", kw)
        items: list[dict[str, Any]] = kw["TransactItems"]
        token = kw.get("ClientRequestToken")
        if not token or len(token) > 36:
            raise FakeClientError("ValidationException")
        if len(items) > 100:
            raise FakeClientError("ValidationException")
        fingerprint = json.dumps(items, sort_keys=True)
        with self.lock:
            seen = self.tokens.get(token)
            if seen is not None:
                if seen != fingerprint:
                    raise FakeClientError("IdempotentParameterMismatchException")
                return {}  # an identical retry within the window is a no-op
            reasons: list[dict[str, Any]] = []
            failed = False
            seen_keys: set[tuple[str, str]] = set()
            for entry in items:
                ((kind, op),) = entry.items()
                key = _key(op["Item"] if kind == "Put" else op["Key"])
                if key in seen_keys:
                    raise FakeClientError("ValidationException")
                seen_keys.add(key)
                ok = self._check(op, key)
                reasons.append({"Code": "None" if ok else "ConditionalCheckFailed"})
                failed |= not ok
            if failed:
                raise FakeClientError("TransactionCanceledException", reasons)
            if fault == "delayed":
                self.delayed.append(copy.deepcopy(items))
                raise FakeTransportError("in flight; lands on the next call")
            self._apply(items)
            self.tokens[token] = fingerprint
        if fault == "lost_response":
            raise FakeTransportError("response lost")
        if fault == "internal_error_applied":
            raise FakeClientError("InternalServerError")
        return {}
