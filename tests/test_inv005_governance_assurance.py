"""Governance INV005 assurance at synthetic identity and storage boundaries.

Run with --noconftest for migration-free local proof. The production router,
permission dependencies, scope dispatch, tenant binding and SQL predicates run.
Credential verification / actor resolution are synthetic inputs, so these tests
make no production authentication, delegation-proof or PostgreSQL RLS claim.
"""

from __future__ import annotations

from collections.abc import Iterator
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from fastapi import FastAPI, HTTPException, Request
from fastapi.testclient import TestClient
from sqlalchemy import Table, create_engine, select
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from api import deps, governance
from api.actor_context import ActorContext
from api.auth_dispatch import get_actor_context
from api.auth_scopes import AuthResult
from api.auth_scopes import resolution
from api.db_models import PolicyChangeRequest

pytestmark = pytest.mark.security


@pytest.fixture
def boundary(monkeypatch: pytest.MonkeyPatch) -> Iterator[SimpleNamespace]:
    """Create only the tested table; never invoke init_db or migration helpers."""
    monkeypatch.setenv("FG_ENV", "test")
    engine = create_engine(
        "sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool
    )
    table = PolicyChangeRequest.__table__
    assert isinstance(table, Table)
    table.create(engine)
    session = Session(engine)
    identity = SimpleNamespace(
        tenant="tenant-a",
        reason="synthetic",
        scopes={"governance:write"},
        permissions=frozenset({"governance.read", "governance.decision"}),
        unavailable=False,
    )

    def verify(raw, required_scopes=None, request=None):
        if raw != "synthetic-key":
            return AuthResult(False, reason="key_not_found")
        missing = set(required_scopes or ()) - identity.scopes
        if missing:
            return AuthResult(
                False, reason="missing_scopes:" + ",".join(sorted(missing))
            )
        return AuthResult(
            True,
            reason=identity.reason,
            tenant_id=identity.tenant,
            scopes=set(identity.scopes),
        )

    def actor(request: Request) -> ActorContext:
        if identity.unavailable:
            raise HTTPException(503, "synthetic authority unavailable")
        return ActorContext(
            subject="synthetic-actor",
            email="",
            name="",
            roles=[],
            permissions=identity.permissions,
            auth_source="synthetic",
            tenant_id=identity.tenant,
        )

    monkeypatch.setattr(resolution, "verify_api_key_detailed", verify)
    monkeypatch.setattr(deps, "get_sessionmaker", lambda: lambda: session)
    monkeypatch.setattr(deps, "set_tenant_context", lambda db, tenant: None)
    monkeypatch.setattr(resolution, "set_tenant_context", lambda db, tenant: None)
    monkeypatch.setattr(
        governance.risk_extension, "evaluate", lambda **kw: {"enabled": False}
    )
    app = FastAPI()
    app.include_router(governance.router)
    app.dependency_overrides[get_actor_context] = actor
    try:
        with TestClient(app) as client:
            yield SimpleNamespace(
                client=client,
                db=session,
                identity=identity,
                headers={"X-API-Key": "synthetic-key"},
            )
    finally:
        session.close()
        engine.dispose()


def create(boundary, **fields):
    payload = {
        "change_type": "add_rule",
        "proposed_by": "declared-proposer",
        "justification": "synthetic assurance",
    }
    return boundary.client.post(
        "/governance/changes", headers=boundary.headers, json=payload | fields
    )


@pytest.mark.parametrize(
    "method,path,payload",
    [
        ("GET", "/governance/changes", None),
        (
            "POST",
            "/governance/changes",
            {"change_type": "add_rule", "proposed_by": "x", "justification": "x"},
        ),
        ("POST", "/governance/changes/missing/approve", {"approver": "x"}),
    ],
)
@pytest.mark.parametrize("headers", [{}, {"X-API-Key": "invalid-synthetic"}])
def test_required_authentication(boundary, method, path, payload, headers):
    response = boundary.client.request(method, path, headers=headers, json=payload)
    assert response.status_code == 401
    assert boundary.db.scalars(select(PolicyChangeRequest)).all() == []


@pytest.mark.parametrize("operation", ["create", "approve"])
@pytest.mark.parametrize("missing", ["scope", "permission"])
def test_mutations_require_both_scope_and_permission(boundary, operation, missing):
    if missing == "scope":
        boundary.identity.scopes = {"governance:read"}
    else:
        boundary.identity.permissions = frozenset({"governance.read"})
    response = (
        create(boundary)
        if operation == "create"
        else boundary.client.post(
            "/governance/changes/missing/approve",
            headers=boundary.headers,
            json={"approver": "x"},
        )
    )
    assert response.status_code == 403
    assert boundary.db.scalars(select(PolicyChangeRequest)).all() == []


@pytest.mark.parametrize("scopes", [{"governance:read"}, {"governance:write"}, set()])
def test_permission_authorized_read_preserves_role_implied_access(boundary, scopes):
    boundary.identity.scopes = scopes
    boundary.identity.permissions = frozenset({"governance.read"})
    response = boundary.client.get("/governance/changes", headers=boundary.headers)
    assert response.status_code == 200
    assert response.json() == []


def test_read_scope_metadata_does_not_grant_read_permission(boundary):
    boundary.identity.scopes = {"governance:read"}
    boundary.identity.permissions = frozenset()
    response = boundary.client.get("/governance/changes", headers=boundary.headers)
    assert response.status_code == 403


def test_tenant_binding_and_resource_filtering(boundary):
    created = create(boundary, tenant_id="tenant-b")
    assert created.status_code == 200, created.text
    change_id = created.json()["change_id"]
    row = boundary.db.scalar(select(PolicyChangeRequest))
    assert row.tenant_id == "tenant-a"
    boundary.identity.tenant = "tenant-b"
    listed = boundary.client.get("/governance/changes", headers=boundary.headers)
    assert listed.status_code == 200
    assert listed.json() == []
    denied = boundary.client.post(
        f"/governance/changes/{change_id}/approve",
        headers=boundary.headers,
        json={"approver": "other"},
    )
    assert denied.status_code == 404
    boundary.identity.tenant = "tenant-a"
    mismatch = boundary.client.get(
        "/governance/changes?tenant_id=tenant-b", headers=boundary.headers
    )
    assert mismatch.status_code == 403


def test_unbound_identity_cannot_choose_tenant(boundary):
    boundary.identity.tenant = None
    response = boundary.client.get(
        "/governance/changes?tenant_id=tenant-a", headers=boundary.headers
    )
    assert response.status_code == 400


@pytest.mark.parametrize("denied_at", ["proof", "human", "lifecycle", None])
def test_delegated_identity_requires_all_authorities(boundary, monkeypatch, denied_at):
    boundary.identity.reason = "admin_internal_token"
    checks = []

    def verify(stage):
        def check(*args):
            checks.append(stage)
            if stage == denied_at:
                raise HTTPException(403, "synthetic delegated authority denied")

        return check

    monkeypatch.setattr(resolution, "_verify_delegation_proof", verify("proof"))
    monkeypatch.setattr(
        resolution, "_verify_delegated_tenant_human_authority", verify("human")
    )
    monkeypatch.setattr(resolution, "_verify_admin_gateway_tenant", verify("lifecycle"))
    response = boundary.client.get(
        "/governance/changes?tenant_id=tenant-a", headers=boundary.headers
    )
    stages = ["proof", "human", "lifecycle"]
    if denied_at is None:
        assert response.status_code == 200, response.text
        assert checks == stages
    else:
        assert response.status_code == 403
        assert checks == stages[: stages.index(denied_at) + 1]


def test_authority_outage_fails_closed(boundary):
    boundary.identity.unavailable = True
    response = create(boundary)
    assert response.status_code == 503
    assert boundary.db.scalars(select(PolicyChangeRequest)).all() == []


def test_mutation_records_declared_audit_fields(boundary):
    created = create(boundary)
    assert created.status_code == 200, created.text
    row = boundary.db.scalar(select(PolicyChangeRequest))
    assert row.proposed_by == "declared-proposer"
    assert row.proposed_at is not None
    response = boundary.client.post(
        f"/governance/changes/{row.change_id}/approve",
        headers=boundary.headers,
        json={"approver": "declared-reviewer", "notes": "synthetic review"},
    )
    assert response.status_code == 200, response.text
    boundary.db.expire_all()
    assert row.approvals_json[0]["approver"] == "declared-reviewer"
    assert row.approvals_json[0]["approved_at"]
    assert row.approvals_json[0]["notes"] == "synthetic review"
    # These are legacy body-declared fields, not canonical actor attribution.


@pytest.mark.parametrize("operation", ["create", "approve", "list"])
def test_storage_failure_never_returns_success(boundary, monkeypatch, operation):
    if operation == "approve":
        created = create(boundary)
        assert created.status_code == 200
        path = f"/governance/changes/{created.json()['change_id']}/approve"
    rollback = Mock(wraps=boundary.db.rollback)
    monkeypatch.setattr(boundary.db, "rollback", rollback)
    failure = Mock(side_effect=RuntimeError("synthetic storage unavailable"))
    monkeypatch.setattr(
        boundary.db, "execute" if operation == "list" else "commit", failure
    )
    if operation == "create":
        response = create(boundary)
    elif operation == "approve":
        response = boundary.client.post(
            path, headers=boundary.headers, json={"approver": "x"}
        )
    else:
        response = boundary.client.get("/governance/changes", headers=boundary.headers)
    assert response.status_code == 503
    if operation != "list":
        rollback.assert_called_once()
        boundary.db.expire_all()
        rows = boundary.db.scalars(select(PolicyChangeRequest)).all()
        if operation == "create":
            assert rows == []
        else:
            assert len(rows) == 1
            assert rows[0].approvals_json == []
