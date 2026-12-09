from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from api.auth_scopes import mint_key


@pytest.fixture(autouse=True)
def _isolated_policy_drift_artifact(monkeypatch, tmp_path) -> Path:
    # The register route reads FG_POLICY_DRIFT_ARTIFACT (default: the
    # working-directory-relative artifacts/testing/policy-drift.json). Point it
    # at a private, absent path so no inherited variable or local drift
    # artifact can change the server-derived policy_change_event. Tests that
    # need an artifact set their own after this fixture.
    path = tmp_path / "policy-drift-isolated" / "policy-drift.json"
    monkeypatch.setenv("FG_POLICY_DRIFT_ARTIFACT", str(path))
    return path


def _sign(payload: dict[str, object], secret: str) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode(
        "utf-8"
    )
    return (
        "sha256="
        + hmac.new(secret.encode("utf-8"), canonical, hashlib.sha256).hexdigest()
    )


def _client(build_app, monkeypatch):
    monkeypatch.setenv("FG_TESTING_CONTROL_TOWER_ENABLED", "1")
    monkeypatch.setenv("FG_INTERNAL_TOKEN", "internal-test-token")
    monkeypatch.setenv("FG_CONTROL_TOWER_SIGNING_SECRET", "ct-secret")
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    monkeypatch.setenv("GITHUB_RUN_ID", "999")
    monkeypatch.setenv("GITHUB_SHA", "abcdef1234567")
    app = build_app(auth_enabled=True)
    return TestClient(app)


def _payload() -> dict[str, object]:
    return {
        "lane": "fg-fast",
        "status": "passed",
        "started_at": "2026-02-26T00:00:00Z",
        "finished_at": "2026-02-26T00:02:00Z",
        "duration_ms": 120000,
        "commit_sha": "abcdef1234567",
        "ref": "refs/heads/main",
        "triggered_by": "ci",
        "triage_schema_version": "2.0",
        "triage_category_counts": {"UNKNOWN": 0},
        "artifact_hashes": {"lane.log": "a" * 64},
        "artifact_paths": ["artifacts/testing/lane.log"],
        "summary_md": "ok",
        "policy_change_event": False,
    }


def _canonical_for_signing(
    payload: dict[str, object], tenant_id: str
) -> dict[str, object]:
    seed = {
        "tenant_id": tenant_id,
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
    c["tenant_id"] = tenant_id
    c["status"] = str(payload["status"]).lower()
    c["canonical_payload_hash"] = canonical_hash
    c["run_id"] = run_id
    c["policy_change_event"] = bool(c.get("policy_change_event", False))
    return c


def test_register_and_list_runs(build_app, monkeypatch) -> None:
    client = _client(build_app, monkeypatch)
    key = mint_key("control-plane:admin", "control-plane:read", tenant_id="tenant-a")
    payload = _payload()
    canonical = _canonical_for_signing(payload, "tenant-a")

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
    run_id = r.json()["run_id"]
    assert re.match(r"^[0-9a-f-]{36}$", run_id)

    listed = client.get("/control/testing/runs", headers={"X-API-Key": key})
    assert listed.status_code == 200
    body = listed.json()
    assert body["runs"] and body["runs"][0]["run_id"] == run_id

    detail = client.get(f"/control/testing/runs/{run_id}", headers={"X-API-Key": key})
    assert detail.status_code == 200
    assert detail.json()["lane"] == "fg-fast"

    health = client.get("/control/testing/health", headers={"X-API-Key": key})
    assert health.status_code == 200
    assert health.json()["snapshots"]


def test_register_rejects_unverified_policy_change_event(
    build_app, monkeypatch
) -> None:
    client = _client(build_app, monkeypatch)
    key = mint_key("control-plane:admin", tenant_id="tenant-a")
    payload = _payload()
    payload["policy_change_event"] = True
    canonical = _canonical_for_signing(
        {**payload, "policy_change_event": False}, "tenant-a"
    )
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
    assert r.status_code == 403


def test_register_derives_policy_change_event_from_artifact(
    build_app, monkeypatch, tmp_path
) -> None:
    artifact = tmp_path / "policy-drift.json"
    artifact.write_text(json.dumps({"policy_changed": True}), encoding="utf-8")
    monkeypatch.setenv("FG_POLICY_DRIFT_ARTIFACT", str(artifact))
    client = _client(build_app, monkeypatch)
    key = mint_key("control-plane:admin", "control-plane:read", tenant_id="tenant-a")
    payload = _payload()
    payload["policy_change_event"] = False
    canonical = _canonical_for_signing(
        {**payload, "policy_change_event": True}, "tenant-a"
    )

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
    run_id = r.json()["run_id"]
    detail = client.get(f"/control/testing/runs/{run_id}", headers={"X-API-Key": key})
    assert detail.status_code == 200


def test_register_rejects_bad_signature(build_app, monkeypatch) -> None:
    client = _client(build_app, monkeypatch)
    key = mint_key("control-plane:admin", tenant_id="tenant-a")
    payload = _payload()
    r = client.post(
        "/control/testing/runs/register",
        json=payload,
        headers={
            "X-API-Key": key,
            "x-fg-internal-token": "internal-test-token",
            "x-github-run-id": "999",
            "x-fg-signature": "sha256=deadbeef",
        },
    )
    assert r.status_code == 403


# --- FG-TEST-POLICY-DRIFT-HERMETICITY-001: policy-drift artifact matrix -------


def _write_artifact(path: Path, policy_changed: bool) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"policy_changed": policy_changed}), encoding="utf-8")
    return path


def _register_signed(
    client: TestClient,
    key: str,
    *,
    payload_flag: bool,
    signed_flag: bool,
    signature: str | None = None,
):
    payload = _payload()
    payload["policy_change_event"] = payload_flag
    canonical = _canonical_for_signing(
        {**payload, "policy_change_event": signed_flag}, "tenant-a"
    )
    return client.post(
        "/control/testing/runs/register",
        json=payload,
        headers={
            "X-API-Key": key,
            "x-fg-internal-token": "internal-test-token",
            "x-github-run-id": "999",
            "x-fg-signature": signature or _sign(canonical, "ct-secret"),
        },
    )


def _tenant_a_runs(client: TestClient) -> list[dict[str, object]]:
    reader = mint_key("control-plane:read", tenant_id="tenant-a")
    listed = client.get("/control/testing/runs", headers={"X-API-Key": reader})
    assert listed.status_code == 200
    return listed.json()["runs"]


def test_default_policy_drift_artifact_is_private_and_absent(
    _isolated_policy_drift_artifact: Path, tmp_path: Path
) -> None:
    configured = Path(os.environ["FG_POLICY_DRIFT_ARTIFACT"])
    assert configured == _isolated_policy_drift_artifact
    assert configured.is_relative_to(tmp_path)
    assert not configured.exists()


def test_registration_ignores_true_drift_artifact_in_working_directory(
    build_app, monkeypatch, tmp_path
) -> None:
    workdir = tmp_path / "checkout"
    _write_artifact(workdir / "artifacts" / "testing" / "policy-drift.json", True)
    monkeypatch.chdir(workdir)
    client = _client(build_app, monkeypatch)
    key = mint_key("control-plane:admin", tenant_id="tenant-a")

    r = _register_signed(client, key, payload_flag=False, signed_flag=False)

    assert r.status_code == 200, r.text


def test_true_artifact_rejects_request_signed_without_policy_change(
    build_app, monkeypatch, tmp_path
) -> None:
    artifact = _write_artifact(tmp_path / "drift" / "policy-drift.json", True)
    monkeypatch.setenv("FG_POLICY_DRIFT_ARTIFACT", str(artifact))
    client = _client(build_app, monkeypatch)
    key = mint_key("control-plane:admin", tenant_id="tenant-a")

    r = _register_signed(client, key, payload_flag=False, signed_flag=False)

    assert r.status_code == 403
    assert r.json()["detail"] == "signature_invalid"
    assert _tenant_a_runs(client) == []


def test_true_artifact_accepts_request_signed_with_policy_change(
    build_app, monkeypatch, tmp_path
) -> None:
    artifact = _write_artifact(tmp_path / "drift" / "policy-drift.json", True)
    monkeypatch.setenv("FG_POLICY_DRIFT_ARTIFACT", str(artifact))
    client = _client(build_app, monkeypatch)
    key = mint_key("control-plane:admin", tenant_id="tenant-a")

    r = _register_signed(client, key, payload_flag=True, signed_flag=True)

    assert r.status_code == 200, r.text
    assert [row["run_id"] for row in _tenant_a_runs(client)] == [r.json()["run_id"]]


def test_false_artifact_accepts_request_signed_without_policy_change(
    build_app, monkeypatch, tmp_path
) -> None:
    artifact = _write_artifact(tmp_path / "drift" / "policy-drift.json", False)
    monkeypatch.setenv("FG_POLICY_DRIFT_ARTIFACT", str(artifact))
    client = _client(build_app, monkeypatch)
    key = mint_key("control-plane:admin", tenant_id="tenant-a")

    r = _register_signed(client, key, payload_flag=False, signed_flag=False)

    assert r.status_code == 200, r.text


def test_false_artifact_refuses_signed_policy_change_claim(
    build_app, monkeypatch, tmp_path
) -> None:
    artifact = _write_artifact(tmp_path / "drift" / "policy-drift.json", False)
    monkeypatch.setenv("FG_POLICY_DRIFT_ARTIFACT", str(artifact))
    client = _client(build_app, monkeypatch)
    key = mint_key("control-plane:admin", tenant_id="tenant-a")

    r = _register_signed(client, key, payload_flag=True, signed_flag=True)

    assert r.status_code == 403
    assert r.json()["detail"] == "policy_change_event_unverified"
    assert _tenant_a_runs(client) == []


def test_failed_signature_persists_no_run(build_app, monkeypatch) -> None:
    client = _client(build_app, monkeypatch)
    key = mint_key("control-plane:admin", tenant_id="tenant-a")

    r = _register_signed(
        client,
        key,
        payload_flag=False,
        signed_flag=False,
        signature="sha256=" + "0" * 64,
    )

    assert r.status_code == 403
    assert r.json()["detail"] == "signature_invalid"
    assert _tenant_a_runs(client) == []
