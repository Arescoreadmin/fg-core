"""Request contract of POST /control/testing/runs/register.

Pins the body schema that the signed registration relies on: the exact
required field set, rejection of missing and unknown fields (a body
``tenant_id`` cannot select a tenant), and ``policy_change_event`` as an
optional field whose value the server derives from the policy-drift artifact.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import uuid

import pytest
from fastapi.testclient import TestClient

from api.auth_scopes import mint_key
from api.testing_control_tower import _REQUIRED_FIELDS

_EXPECTED_FIELDS = {
    "lane",
    "status",
    "started_at",
    "finished_at",
    "duration_ms",
    "commit_sha",
    "ref",
    "triggered_by",
    "triage_schema_version",
    "triage_category_counts",
    "artifact_hashes",
    "artifact_paths",
    "summary_md",
    "policy_change_event",
}


@pytest.fixture(autouse=True)
def _isolated_policy_drift_artifact(monkeypatch, tmp_path) -> None:
    monkeypatch.setenv(
        "FG_POLICY_DRIFT_ARTIFACT",
        str(tmp_path / "policy-drift-isolated" / "policy-drift.json"),
    )


def _client(build_app, monkeypatch) -> TestClient:
    monkeypatch.setenv("FG_TESTING_CONTROL_TOWER_ENABLED", "1")
    monkeypatch.setenv("FG_INTERNAL_TOKEN", "internal-test-token")
    monkeypatch.setenv("FG_CONTROL_TOWER_SIGNING_SECRET", "ct-secret")
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    monkeypatch.setenv("GITHUB_RUN_ID", "999")
    monkeypatch.setenv("GITHUB_SHA", "abcdef1234567")
    return TestClient(build_app(auth_enabled=True))


def _payload() -> dict[str, object]:
    return {
        "lane": "fg-fast",
        "status": "passed",
        "started_at": "2026-02-26T00:00:00Z",
        "finished_at": "2026-02-26T00:01:00Z",
        "duration_ms": 60000,
        "commit_sha": "abcdef1234567",
        "ref": "refs/heads/main",
        "triggered_by": "ci",
        "triage_schema_version": "2.0",
        "triage_category_counts": {},
        "artifact_hashes": {},
        "artifact_paths": [],
        "summary_md": "ok",
    }


def _signature(payload: dict[str, object], tenant: str) -> str:
    seed = {
        "tenant_id": tenant,
        "lane": payload["lane"],
        "commit_sha": payload["commit_sha"],
        "started_at": payload["started_at"],
        "artifact_hashes": payload["artifact_hashes"],
    }
    canonical_hash = hashlib.sha256(
        json.dumps(seed, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    canonical = dict(payload)
    canonical["tenant_id"] = tenant
    canonical["status"] = str(payload["status"]).lower()
    canonical["canonical_payload_hash"] = canonical_hash
    canonical["run_id"] = str(uuid.uuid5(uuid.NAMESPACE_URL, canonical_hash))
    canonical["policy_change_event"] = False
    body = json.dumps(canonical, sort_keys=True, separators=(",", ":")).encode()
    return "sha256=" + hmac.new(b"ct-secret", body, hashlib.sha256).hexdigest()


def _post(client: TestClient, body: dict[str, object], signed: dict[str, object]):
    key = mint_key("control-plane:admin", tenant_id="tenant-a")
    return client.post(
        "/control/testing/runs/register",
        json=body,
        headers={
            "X-API-Key": key,
            "x-fg-internal-token": "internal-test-token",
            "x-github-run-id": "999",
            "x-fg-signature": _signature(signed, "tenant-a"),
        },
    )


def test_register_contract_required_field_set_is_pinned() -> None:
    assert set(_REQUIRED_FIELDS) == _EXPECTED_FIELDS


def test_register_contract_policy_change_event_is_optional(
    build_app, monkeypatch
) -> None:
    client = _client(build_app, monkeypatch)
    payload = _payload()
    assert "policy_change_event" not in payload

    r = _post(client, payload, payload)

    assert r.status_code == 200, r.text


def test_register_contract_rejects_missing_fields(build_app, monkeypatch) -> None:
    client = _client(build_app, monkeypatch)
    payload = _payload()
    del payload["summary_md"]

    r = _post(client, payload, payload)

    assert r.status_code == 400
    assert r.json()["detail"] == {"missing": ["summary_md"], "unknown": []}


@pytest.mark.parametrize("field", ["tenant_id", "run_id", "canonical_payload_hash"])
def test_register_contract_rejects_server_owned_fields(
    build_app, monkeypatch, field
) -> None:
    client = _client(build_app, monkeypatch)
    payload = _payload()

    r = _post(client, {**payload, field: "client-supplied"}, payload)

    assert r.status_code == 400
    assert r.json()["detail"] == {"missing": [], "unknown": [field]}
