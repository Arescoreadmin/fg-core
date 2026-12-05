"""FG-C1-PG-RUNTIME-INTEGRITY-001 (C1-GAP-0029) — regression guard for tenant
context across transaction boundaries.

This subsystem is NOT standalone. It is a tenant-scoped component of the Field Assessment Engagement Substrate.

Two layers: the structural guard (tools/ci/check_tenant_transaction_context.py)
over the real Field Assessment modules and over positive/negative fixtures,
and the canonical resolver's binding of the request session (SQLite unit
level; tests/test_pg_runtime_integrity_postgres.py proves the PostgreSQL
behaviour).
"""

from __future__ import annotations

import textwrap
from types import SimpleNamespace

import pytest
from fastapi import HTTPException
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from tools.ci import check_tenant_transaction_context as G

_RESOLVER_OK = """
def _resolve_caller_tenant(request, actor_ctx=None):
    resolved = request.state.tenant_id
    _bind_request_session_tenant(request, resolved)
    return resolved

def _bind_request_session_tenant(request, tenant_id):
    bind_tenant_session(request.state.db_session, tenant_id)
"""


def _rules(src: str, *, resolver: str = _RESOLVER_OK) -> list[str]:
    code = textwrap.dedent(resolver) + textwrap.dedent(src)
    return [v.rule for v in G.check_source("fixture.py", code)]


def test_scoped_modules_have_no_violations() -> None:
    assert G.main([]) == 0


def test_unsafe_commit_then_refresh_is_detected() -> None:
    src = """
    def helper(db, obj):
        db.commit()
        db.refresh(obj)
    """
    assert _rules(src) == ["TTC001"]


def test_rollback_then_query_is_detected() -> None:
    src = """
    def helper(db):
        db.rollback()
        return db.query(X).all()
    """
    assert _rules(src) == ["TTC001"]


def test_explicit_rebind_after_commit_is_accepted() -> None:
    src = """
    def helper(db, obj, tenant_id):
        db.commit()
        set_tenant_context(db, tenant_id)
        db.refresh(obj)
    """
    assert _rules(src) == []


def test_lifetime_bound_session_is_accepted() -> None:
    src = """
    def helper(db, obj, tenant_id):
        bind_tenant_session(db, tenant_id)
        db.commit()
        db.refresh(obj)
        db.rollback()
        db.query(X)
    """
    assert _rules(src) == []


def test_route_using_canonical_resolver_is_accepted() -> None:
    src = """
    @router.patch("/x")
    def route(request, actor_ctx=Depends(p), db: Session = Depends(auth_ctx_db_session)):
        tenant_id = _resolve_caller_tenant(request, actor_ctx)
        db.commit()
        db.refresh(obj)
    """
    assert _rules(src) == []


def test_route_committing_before_resolving_is_detected() -> None:
    src = """
    @router.post("/x")
    def route(request, db: Session = Depends(auth_ctx_db_session)):
        db.add(obj)
        db.commit()
        tenant_id = _resolve_caller_tenant(request)
        return obj.id
    """
    assert "TTC002" in _rules(src)


def test_resolver_that_stops_binding_is_detected_and_untrusted() -> None:
    weak = """
    def _resolve_caller_tenant(request, actor_ctx=None):
        return request.state.tenant_id

    def _bind_request_session_tenant(request, tenant_id):
        bind_tenant_session(request.state.db_session, tenant_id)
    """
    src = """
    @router.patch("/x")
    def route(request, db: Session = Depends(auth_ctx_db_session)):
        tenant_id = _resolve_caller_tenant(request)
        db.commit()
        db.refresh(obj)
    """
    rules = _rules(src, resolver=weak)
    assert "TTC004" in rules and "TTC001" in rules


def test_binder_that_stops_binding_is_detected() -> None:
    weak = """
    def _resolve_caller_tenant(request, actor_ctx=None):
        _bind_request_session_tenant(request, request.state.tenant_id)
        return request.state.tenant_id

    def _bind_request_session_tenant(request, tenant_id):
        set_tenant_context(request.state.db_session, tenant_id)
    """
    assert "TTC004" in _rules("", resolver=weak)


@pytest.mark.parametrize(
    "tenant_expr",
    [
        'request.headers.get("X-Tenant-Id")',
        'request.query_params["tenant_id"]',
        "request.path_params['tenant']",
        "request.cookies.get('t')",
        "body.tenant_id",
        "payload.tenant_id",
        "(await request.json())['tenant_id']",
    ],
)
def test_tenant_from_client_input_is_detected(tenant_expr: str) -> None:
    src = f"""
    async def helper(request, db, body, payload):
        t = {tenant_expr}
        set_tenant_context(db, t)
    """
    assert "TTC003" in _rules(src)


def test_server_resolved_tenant_is_accepted() -> None:
    src = """
    def helper(request, db, actor_ctx):
        t = _resolve_caller_tenant(request, actor_ctx)
        set_tenant_context(db, t)
        bind_tenant_session(db, str(engagement.tenant_id))
    """
    assert _rules(src) == []


# --------------------------------------------------------------------------
# The canonical resolver binds the request session (unit level)
# --------------------------------------------------------------------------


def _request(session: Session | None, tenant: str, headers: dict | None = None):
    return SimpleNamespace(
        state=SimpleNamespace(
            tenant_id=tenant,
            auth=SimpleNamespace(tenant_id=tenant),
            db_session=session,
        ),
        headers=headers or {},
    )


def test_resolver_binds_the_request_session_for_its_lifetime() -> None:
    from api.field_assessment import _resolve_caller_tenant

    with Session(create_engine("sqlite://")) as db:
        req = _request(db, "tenant-a", headers={"X-Tenant-Id": "tenant-b"})
        assert _resolve_caller_tenant(req) == "tenant-a"
        assert db.info["fg_tenant_id"] == "tenant-a"
        # Idempotent for the same tenant.
        assert _resolve_caller_tenant(req) == "tenant-a"


def test_resolver_refuses_a_session_bound_to_another_tenant() -> None:
    from api.db import bind_tenant_session
    from api.field_assessment import _resolve_caller_tenant

    with Session(create_engine("sqlite://")) as db:
        bind_tenant_session(db, "tenant-b")
        with pytest.raises(RuntimeError, match="another tenant"):
            _resolve_caller_tenant(_request(db, "tenant-a"))


def test_resolver_rejects_actor_mismatch_before_binding() -> None:
    from api.field_assessment import _resolve_caller_tenant

    with Session(create_engine("sqlite://")) as db:
        actor = SimpleNamespace(tenant_id="tenant-b")
        with pytest.raises(HTTPException) as exc:
            _resolve_caller_tenant(_request(db, "tenant-a"), actor)  # type: ignore[arg-type]
        assert exc.value.status_code == 403
        assert "fg_tenant_id" not in db.info


def test_resolver_without_request_session_does_not_fail() -> None:
    from api.field_assessment import _resolve_caller_tenant

    assert _resolve_caller_tenant(_request(None, "tenant-a")) == "tenant-a"


def test_report_orm_declares_jsonb_on_postgresql() -> None:
    """C1-GAP-0028: create_all must build the canonical JSONB columns itself
    (construct_schema runs it before the migrations); 0215 only repairs
    databases built before the fix. SQLite keeps generic JSON."""
    from sqlalchemy.dialects import postgresql, sqlite

    from api.db_models_governance_report import GovernanceReportRecord

    cols = GovernanceReportRecord.__table__.c
    for name in ("report_json", "section_hashes"):
        col = cols[name]
        assert col.type.compile(dialect=postgresql.dialect()) == "JSONB", name
        assert col.type.compile(dialect=sqlite.dialect()) == "JSON", name
    assert cols["report_json"].nullable is False
    assert cols["section_hashes"].nullable is True


@pytest.mark.parametrize(
    "content",
    [
        {"amount": 1e16},
        {"nested": [1, {"x": -1.5e17}]},
        {"score": -0.0},
        {"rounded": round(-0.0001, 2)},
        {"inf": float("inf")},
        {"nan": float("nan")},
    ],
)
def test_report_content_jsonb_would_change_is_refused(content: dict) -> None:
    """H-02: content whose numbers JSONB would return changed is refused
    before it is hashed, signed or stored, so no new report can become
    unverifiable on PostgreSQL (rule proven against the real JSONB round
    trip in tests/test_report_jsonb_migration_postgres.py)."""
    from api.db_models_governance_report import (
        GovernanceReportRecord,
        ReportContentRepresentationError,
    )

    with pytest.raises(ReportContentRepresentationError, match="JSONB"):
        GovernanceReportRecord(report_json=content)
    with pytest.raises(ReportContentRepresentationError):
        GovernanceReportRecord(report_json={"ok": 1}, section_hashes={"s": content})
    record = GovernanceReportRecord(report_json={"ok": 1})
    with pytest.raises(ReportContentRepresentationError):
        record.report_json = content


def test_report_content_jsonb_returns_unchanged_is_accepted() -> None:
    from api.db_models_governance_report import GovernanceReportRecord

    content = {
        "int": 10**30,
        "f": 9999999999999998.0,
        "small": 1e-300,
        "zero": 0.0,
        "neg": -1.5,
        "list": [None, True, "café", {"k": 0.1}],
    }
    assert GovernanceReportRecord(report_json=content).report_json == content
