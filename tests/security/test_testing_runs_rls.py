from __future__ import annotations

import hashlib
import hmac
import json

import pytest
from fastapi.testclient import TestClient

from api.auth_scopes import mint_key


@pytest.fixture(autouse=True)
def _isolated_policy_drift_artifact(monkeypatch, tmp_path) -> None:
    # Keep the server-derived policy_change_event independent of any inherited
    # FG_POLICY_DRIFT_ARTIFACT or working-directory drift artifact.
    monkeypatch.setenv(
        "FG_POLICY_DRIFT_ARTIFACT",
        str(tmp_path / "policy-drift-isolated" / "policy-drift.json"),
    )


def _sign(payload: dict[str, object], secret: str) -> str:
    return (
        "sha256="
        + hmac.new(
            secret.encode("utf-8"),
            json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
    )


def _client(build_app, monkeypatch):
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


def _canonical(payload: dict[str, object], tenant: str) -> dict[str, object]:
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
    import uuid

    run_id = str(uuid.uuid5(uuid.NAMESPACE_URL, canonical_hash))
    c = dict(payload)
    c["tenant_id"] = tenant
    c["status"] = str(payload["status"]).lower()
    c["canonical_payload_hash"] = canonical_hash
    c["run_id"] = run_id
    c["policy_change_event"] = bool(c.get("policy_change_event", False))
    return c


def _register(client: TestClient, key: str, tenant: str) -> str:
    payload = _payload()
    canonical = _canonical(payload, tenant)
    r = client.post(
        "/control/testing/runs/register",
        json=payload,
        headers={
            "X-API-Key": key,
            "x-fg-internal-token": "internal-test-token",
            "x-github-run-id": "999",
            "x-fg-signature": _sign(canonical, "ct-secret"),
        },
    )
    assert r.status_code == 200
    return r.json()["run_id"]


def test_tenant_cannot_read_other_tenant_runs(build_app, monkeypatch) -> None:
    client = _client(build_app, monkeypatch)
    key_a = mint_key("control-plane:admin", "control-plane:read", tenant_id="tenant-a")
    key_b = mint_key("control-plane:admin", "control-plane:read", tenant_id="tenant-b")
    run_id = _register(client, key_a, "tenant-a")

    resp = client.get("/control/testing/runs", headers={"X-API-Key": key_b})
    assert resp.status_code == 200
    ids = [row["run_id"] for row in resp.json()["runs"]]
    assert run_id not in ids


def test_tenant_bound_key_reads_own_runs(build_app, monkeypatch) -> None:
    """R4.11: All keys have a bound tenant; tenant-bound reads of own runs succeed."""
    client = _client(build_app, monkeypatch)
    key = mint_key("control-plane:read", tenant_id="tenant-test")
    resp = client.get("/control/testing/runs", headers={"X-API-Key": key})
    assert resp.status_code == 200


def _signed_headers(key: str, payload: dict[str, object], tenant: str) -> dict:
    return {
        "X-API-Key": key,
        "x-fg-internal-token": "internal-test-token",
        "x-github-run-id": "999",
        "x-fg-signature": _sign(_canonical(payload, tenant), "ct-secret"),
    }


def test_tenant_cannot_register_runs_under_another_tenant(
    build_app, monkeypatch
) -> None:
    client = _client(build_app, monkeypatch)
    key_a = mint_key("control-plane:admin", tenant_id="tenant-a")
    reader_b = mint_key("control-plane:read", tenant_id="tenant-b")
    payload = _payload()

    spoofed_header = client.post(
        "/control/testing/runs/register",
        json=payload,
        headers={
            **_signed_headers(key_a, payload, "tenant-b"),
            "X-Tenant-Id": "tenant-b",
        },
    )
    assert spoofed_header.status_code == 403
    assert spoofed_header.json()["detail"] == "tenant mismatch"

    body_claim = client.post(
        "/control/testing/runs/register",
        json={**payload, "tenant_id": "tenant-b"},
        headers=_signed_headers(key_a, payload, "tenant-b"),
    )
    assert body_claim.status_code == 400
    assert body_claim.json()["detail"]["unknown"] == ["tenant_id"]

    signed_for_b = client.post(
        "/control/testing/runs/register",
        json=payload,
        headers=_signed_headers(key_a, payload, "tenant-b"),
    )
    assert signed_for_b.status_code == 403
    assert signed_for_b.json()["detail"] == "signature_invalid"

    listed_b = client.get("/control/testing/runs", headers={"X-API-Key": reader_b})
    assert listed_b.status_code == 200
    assert listed_b.json()["runs"] == []


def test_tenant_cannot_read_other_tenant_run_detail(build_app, monkeypatch) -> None:
    client = _client(build_app, monkeypatch)
    key_a = mint_key("control-plane:admin", "control-plane:read", tenant_id="tenant-a")
    key_b = mint_key("control-plane:read", tenant_id="tenant-b")
    run_id = _register(client, key_a, "tenant-a")

    own = client.get(f"/control/testing/runs/{run_id}", headers={"X-API-Key": key_a})
    assert own.status_code == 200
    other = client.get(f"/control/testing/runs/{run_id}", headers={"X-API-Key": key_b})
    assert other.status_code == 404


def test_spoofed_tenant_header_cannot_read_other_tenant_runs(
    build_app, monkeypatch
) -> None:
    client = _client(build_app, monkeypatch)
    key_a = mint_key("control-plane:admin", "control-plane:read", tenant_id="tenant-a")
    key_b = mint_key("control-plane:read", tenant_id="tenant-b")
    run_id = _register(client, key_a, "tenant-a")

    spoofed = client.get(
        "/control/testing/runs",
        headers={"X-API-Key": key_b, "X-Tenant-Id": "tenant-a"},
    )
    assert spoofed.status_code == 403
    assert spoofed.json()["detail"] == "tenant mismatch"
    spoofed_detail = client.get(
        f"/control/testing/runs/{run_id}",
        headers={"X-API-Key": key_b, "X-Tenant-Id": "tenant-a"},
    )
    assert spoofed_detail.status_code == 403
    assert spoofed_detail.json()["detail"] == "tenant mismatch"
