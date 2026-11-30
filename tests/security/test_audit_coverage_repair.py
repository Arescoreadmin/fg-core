"""FG-AUDIT-COVERAGE-REPAIR-001 — accountable mutations and exception governance.

Two halves:

* Runtime (SQLite, the full app over HTTP): the repaired routes write exactly
  one attributable audit event per meaningful change, none on a no-op retry,
  none for a rolled-back mutation, and never raw answers or bearer material;
  the two routes classified non-mutating make no writes at all (these tests
  are the ``verified_by`` of ``non_mutating_routes`` in
  tools/ci/audit_exceptions.yaml). The same scenarios run on PostgreSQL 16/18
  under a restricted role in tests/test_audit_coverage_repair_postgres.py.
* Gate semantics (tools/ci/check_audit_coverage.py): reachability, delegated
  audit verification, non-mutating classification, stale entries and the
  expiry boundary, on synthetic sources so they never depend on the
  evolving API modules.
"""

from __future__ import annotations

import ast
import textwrap
import uuid
from datetime import date, timedelta
from pathlib import Path
from typing import Any

import pytest
import yaml

from tests.security import _audit_repair_scenarios as sc

_SIGNING_KEY_HEX = "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6a7b8c9d0e1f2a3b4c5d6a7b8c9d0e1f2"


# ─────────────────────────────────────────────────────────────────────────────
# Runtime harness (SQLite)
# ─────────────────────────────────────────────────────────────────────────────


@pytest.fixture()
def h(build_app, monkeypatch) -> sc.Harness:
    from fastapi.testclient import TestClient
    from sqlalchemy import text

    from api.auth_scopes import mint_key
    from api.db import get_engine

    monkeypatch.setenv("FG_REPORT_SIGNING_KEY", _SIGNING_KEY_HEX)
    monkeypatch.setenv("FG_AUTH0_DOMAIN", "test.auth0.com")
    app = build_app(auth_enabled=True)
    tenants = {w: f"syn-acr-{w.lower()}-{uuid.uuid4().hex[:8]}" for w in "AB"}
    engine = get_engine()
    with engine.begin() as conn:
        for t in tenants.values():
            conn.execute(
                text(
                    "INSERT OR IGNORE INTO tenants (tenant_id, lifecycle_state)"
                    " VALUES (:t, 'active')"
                ),
                {"t": t},
            )
            conn.execute(
                text(
                    "INSERT OR IGNORE INTO tenant_entitlements"
                    " (id, tenant_id, capability, granted_by, granted_at)"
                    " VALUES (:i, :t, 'portal.access', 'syn', CURRENT_TIMESTAMP)"
                ),
                {"i": uuid.uuid4().hex, "t": t},
            )
    scopes = ("governance:read", "governance:write", "admin:write")
    keys = {w: mint_key(*scopes, tenant_id=t) for w, t in tenants.items()}
    client = TestClient(app, raise_server_exceptions=False)
    return sc.Harness(owner=engine, client=client, tenants=tenants, keys=keys)


def test_report_verify_makes_no_writes(h: sc.Harness) -> None:
    """verified_by: NM-FA-011 (verify_engagement_report_route)."""
    sc.scenario_report_verify_is_non_mutating(h)


def test_identity_login_makes_no_writes(h: sc.Harness) -> None:
    """verified_by: NM-PORTAL-003 (portal_identity_login)."""
    sc.scenario_identity_login_is_non_mutating(h)


def test_write_recorder_detects_a_writing_route(h: sc.Harness) -> None:
    sc.scenario_write_recorder_detects_writes(h)


def test_connector_schedule_is_audited_once_and_serialized_before_commit(
    h: sc.Harness,
) -> None:
    sc.scenario_connector_schedule(h)


def test_audit_write_failure_rolls_back_the_schedule(h: sc.Harness) -> None:
    sc.scenario_audit_failure_rolls_back_the_mutation(h)


def test_business_failure_leaves_no_audit_event(h: sc.Harness) -> None:
    sc.scenario_business_failure_leaves_no_audit(h)


def test_questionnaire_change_audited_without_the_answer(h: sc.Harness) -> None:
    sc.scenario_questionnaire_response(h)


def test_questionnaire_evidence_document_link_audited(h: sc.Harness) -> None:
    sc.scenario_questionnaire_evidence_document_link(h)


def test_connector_run_promotion_audited_once(h: sc.Harness) -> None:
    sc.scenario_promote_connector_run_assets(h)


def test_engagement_promotion_attempt_audited(h: sc.Harness) -> None:
    sc.scenario_promote_engagement(h)


def test_failed_engagement_promotion_recorded_as_failed(h: sc.Harness) -> None:
    sc.scenario_promote_engagement_failure_is_recorded_as_failure(h)


def test_portal_authenticate_and_revoke_audited(h: sc.Harness) -> None:
    sc.scenario_portal_authenticate_and_revoke(h)


def test_portal_revoke_cross_tenant_denied(h: sc.Harness) -> None:
    sc.scenario_cross_tenant_revoke_is_denied(h)


def test_governance_decisions_audit_through_the_service(h: sc.Harness) -> None:
    sc.scenario_governance_decisions_audit_through_the_service(h)


# ─────────────────────────────────────────────────────────────────────────────
# Gate semantics
# ─────────────────────────────────────────────────────────────────────────────


def _func(src: str) -> ast.FunctionDef:
    tree = ast.parse(textwrap.dedent(src))
    return next(n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef))


@pytest.mark.parametrize(
    "src",
    [
        # after an unconditional return
        """
        def route(db):
            db.commit()
            return {}
            audit_atomicity_svc.emit(db)
        """,
        # after a raise
        """
        def route(db):
            raise HTTPException(400)
            emit_engagement_audit_event(db)
        """,
        # constant-false branch
        """
        def route(db):
            if False:
                audit_atomicity_svc.emit(db)
            db.commit()
        """,
        # else of a constant-true branch
        """
        def route(db):
            if True:
                pass
            else:
                emit_engagement_audit_event(db)
        """,
        # inside a nested function that is never the route body
        """
        def route(db):
            def _never():
                audit_atomicity_svc.emit(db)
            db.commit()
        """,
        # a lambda
        """
        def route(db):
            f = lambda: emit_engagement_audit_event(db)
            db.commit()
        """,
        # while False
        """
        def route(db):
            while False:
                emit_engagement_audit_event(db)
        """,
        # audit_atomicity_svc used, but not .emit
        """
        def route(db):
            h = audit_atomicity_svc.compute_entity_hash({})
            db.commit()
        """,
    ],
)
def test_unreachable_audit_call_is_not_coverage(src: str) -> None:
    from tools.ci.check_audit_coverage import _has_audit_call

    assert _has_audit_call(_func(src)) is False


@pytest.mark.parametrize(
    "src",
    [
        """
        def route(db, x):
            if x:
                audit_atomicity_svc.emit(db)
            db.commit()
        """,
        """
        def route(db, items):
            for i in items:
                emit_engagement_audit_event(db)
                continue
            db.commit()
        """,
        """
        def route(db):
            try:
                audit_atomicity_svc.emit(db)
            except Exception:
                raise
            return {}
        """,
    ],
)
def test_reachable_audit_call_is_coverage(src: str) -> None:
    from tools.ci.check_audit_coverage import _has_audit_call

    assert _has_audit_call(_func(src)) is True


# Delegated audit authorities -------------------------------------------------

_AUTH_SRC = """
from x import emit_engagement_audit_event


class Svc:
    def outer(self, db):
        return self.inner(db)

    def inner(self, db):
        emit_engagement_audit_event(db)


svc = Svc()
"""

_ROUTE_SRC = """
from pkg.svc import svc


@router.post("/a")
def delegated_route(db):
    svc.outer(db)
    db.commit()
"""


def _delegated_repo(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    authority_src: str = _AUTH_SRC,
    route_src: str = _ROUTE_SRC,
) -> Any:
    import tools.ci.check_audit_coverage as mod

    (tmp_path / "pkg").mkdir()
    (tmp_path / "pkg" / "svc.py").write_text(textwrap.dedent(authority_src))
    (tmp_path / "api").mkdir()
    (tmp_path / "api" / "r.py").write_text(textwrap.dedent(route_src))
    authority = mod.DelegatedAuditAuthority(
        receiver="svc",
        method="outer",
        module="pkg.svc",
        file="pkg/svc.py",
        cls="Svc",
        path=(("outer", "self.inner"), ("inner", "emit_engagement_audit_event")),
    )
    monkeypatch.setattr(mod, "REPO", tmp_path)
    monkeypatch.setattr(mod, "DELEGATED_AUDIT_AUTHORITIES", (authority,))
    return mod


def _scan(mod: Any) -> tuple[list[dict[str, Any]], list[str]]:
    errors: list[str] = []
    routes = mod._scan_mutation_routes("api/r.py", frozenset(), errors)
    return routes, errors


def test_verified_delegated_authority_counts(tmp_path, monkeypatch) -> None:
    mod = _delegated_repo(tmp_path, monkeypatch)
    routes, errors = _scan(mod)
    assert errors == []
    assert [(r["function_name"], r["audit_via"]) for r in routes] == [
        ("delegated_route", "delegated:svc.outer")
    ]


def test_delegated_sink_removed_is_a_config_error(tmp_path, monkeypatch) -> None:
    mod = _delegated_repo(
        tmp_path,
        monkeypatch,
        authority_src=_AUTH_SRC.replace(
            "        emit_engagement_audit_event(db)", "        pass"
        ),
    )
    routes, errors = _scan(mod)
    assert routes[0]["audited"] is False
    assert any(
        "no longer reachably calls emit_engagement_audit_event" in e for e in errors
    )


def test_delegated_hop_removed_is_a_config_error(tmp_path, monkeypatch) -> None:
    mod = _delegated_repo(
        tmp_path,
        monkeypatch,
        authority_src=_AUTH_SRC.replace(
            "return self.inner(db)", "return None\n        self.inner(db)"
        ),
    )
    routes, errors = _scan(mod)
    assert routes[0]["audited"] is False
    assert any("no longer reachably calls self.inner" in e for e in errors)


def test_same_named_receiver_not_imported_from_authority_is_rejected(
    tmp_path, monkeypatch
) -> None:
    mod = _delegated_repo(
        tmp_path,
        monkeypatch,
        route_src=_ROUTE_SRC.replace("from pkg.svc import svc", "svc = object()"),
    )
    routes, errors = _scan(mod)
    assert routes[0]["audited"] is False and errors == []


def test_receiver_bound_to_another_class_is_rejected(tmp_path, monkeypatch) -> None:
    mod = _delegated_repo(
        tmp_path,
        monkeypatch,
        authority_src=_AUTH_SRC.replace("svc = Svc()", "svc = Other()"),
    )
    routes, errors = _scan(mod)
    assert routes[0]["audited"] is False
    assert any("does not bind svc = Svc()" in e for e in errors)


def test_unlisted_method_on_authority_is_not_audit(tmp_path, monkeypatch) -> None:
    mod = _delegated_repo(
        tmp_path,
        monkeypatch,
        route_src=_ROUTE_SRC.replace("svc.outer(db)", "svc.inner(db)"),
    )
    routes, _ = _scan(mod)
    assert routes[0]["audited"] is False


def test_real_delegated_authorities_verify() -> None:
    from tools.ci.check_audit_coverage import (
        DELEGATED_AUDIT_AUTHORITIES,
        _verify_delegated_authority,
    )

    assert len(DELEGATED_AUDIT_AUTHORITIES) == 4
    for authority in DELEGATED_AUDIT_AUTHORITIES:
        assert _verify_delegated_authority(authority) == [], authority


# Registry: non-mutating, stale, expiry ---------------------------------------


def _gate_repo(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    route_src: str,
    registry: dict[str, Any],
    *,
    today: date | None = None,
) -> Any:
    import tools.ci.check_audit_coverage as mod

    (tmp_path / "api").mkdir(exist_ok=True)
    (tmp_path / "api" / "portal_user_authority.py").write_text(
        "\n".join(
            f"def {n}(db): _emit_audit(db)"
            for n in sorted(mod.PORTAL_AUTHORITY_APPROVED_DELEGATES)
        )
    )
    (tmp_path / "api" / "r.py").write_text(textwrap.dedent(route_src))
    (tmp_path / "tests").mkdir(exist_ok=True)
    (tmp_path / "tests" / "test_nm.py").write_text(
        "def test_proves_no_writes():\n    pass\n"
    )
    reg = tmp_path / "exc.yaml"
    reg.write_text(yaml.safe_dump(registry))
    monkeypatch.setattr(mod, "REPO", tmp_path)
    monkeypatch.setattr(mod, "SCANNED_FILES", ["api/r.py"])
    monkeypatch.setattr(mod, "EXCEPTIONS_FILE", reg)
    monkeypatch.setattr(mod, "REPORT_FILE", tmp_path / "report.json")
    monkeypatch.setattr(mod, "EXCEPTION_REPORT_FILE", tmp_path / "exc_report.json")
    if today is not None:
        monkeypatch.setattr(mod, "_policy_date", lambda: today)
    return mod


_READ_ONLY_POST = """
@router.post("/verify")
def verify_route(db):
    row = db.get(Thing, 1)
    return {"valid": row is not None}
"""


def _nm(**over: Any) -> dict[str, Any]:
    return {
        "id": "NM-TEST-001",
        "function_name": "verify_route",
        "file": "api/r.py",
        "rationale": "reads and verifies only",
        "owner": "test-team",
        "verified_by": "tests/test_nm.py::test_proves_no_writes",
        **over,
    }


def _exc(fn: str, expiration: str, **over: Any) -> dict[str, Any]:
    return {
        "id": "EXC-TEST-001",
        "function_name": fn,
        "file": "api/r.py",
        "reason": "test",
        "owner": "test-team",
        "expiration_date": expiration,
        "approval_reference": "TEST",
        **over,
    }


def test_non_mutating_classification_passes_and_leaves_the_denominator(
    tmp_path, monkeypatch
) -> None:
    import json

    mod = _gate_repo(
        tmp_path,
        monkeypatch,
        _READ_ONLY_POST,
        {"exceptions": [], "non_mutating_routes": [_nm()]},
    )
    assert mod.run(write_report=True) == 0
    report = json.loads((tmp_path / "report.json").read_text())
    assert report["non_mutating"] == 1 and report["total_mutation_routes"] == 0


def test_non_mutating_route_that_writes_is_a_violation(tmp_path, monkeypatch) -> None:
    src = _READ_ONLY_POST.replace("    return", "    db.commit()\n    return")
    mod = _gate_repo(
        tmp_path, monkeypatch, src, {"exceptions": [], "non_mutating_routes": [_nm()]}
    )
    assert mod.run(write_report=False) == 1


@pytest.mark.parametrize("call", ["db.add(x)", "db.flush()", "db.execute(update(T))"])
def test_non_mutating_route_write_calls_detected(tmp_path, monkeypatch, call) -> None:
    src = _READ_ONLY_POST.replace("    return", f"    {call}\n    return")
    mod = _gate_repo(
        tmp_path, monkeypatch, src, {"exceptions": [], "non_mutating_routes": [_nm()]}
    )
    assert mod.run(write_report=False) == 1


def test_non_mutating_without_existing_test_is_a_config_error(
    tmp_path, monkeypatch
) -> None:
    mod = _gate_repo(
        tmp_path,
        monkeypatch,
        _READ_ONLY_POST,
        {
            "exceptions": [],
            "non_mutating_routes": [
                _nm(verified_by="tests/test_nm.py::test_does_not_exist")
            ],
        },
    )
    assert mod.run(write_report=False) == 2


def test_unclassified_read_only_post_is_still_a_violation(
    tmp_path, monkeypatch
) -> None:
    mod = _gate_repo(tmp_path, monkeypatch, _READ_ONLY_POST, {"exceptions": []})
    assert mod.run(write_report=False) == 1


def test_stale_exception_for_audited_route_fails(tmp_path, monkeypatch) -> None:
    src = """
    @router.post("/a")
    def audited(db):
        audit_atomicity_svc.emit(db)
        db.commit()
    """
    mod = _gate_repo(
        tmp_path,
        monkeypatch,
        src,
        {"exceptions": [_exc("audited", (date.today() + timedelta(90)).isoformat())]},
    )
    assert mod.run(write_report=False) == 1


def test_stale_exception_for_missing_route_fails(tmp_path, monkeypatch) -> None:
    src = """
    @router.post("/a")
    def audited(db):
        audit_atomicity_svc.emit(db)
    """
    mod = _gate_repo(
        tmp_path,
        monkeypatch,
        src,
        {
            "exceptions": [
                _exc("gone_route", (date.today() + timedelta(90)).isoformat())
            ]
        },
    )
    assert mod.run(write_report=False) == 1


def test_duplicate_exception_is_a_config_error(tmp_path, monkeypatch) -> None:
    src = """
    @router.post("/a")
    def unaudited(db):
        db.commit()
    """
    future = (date.today() + timedelta(90)).isoformat()
    mod = _gate_repo(
        tmp_path,
        monkeypatch,
        src,
        {
            "exceptions": [
                _exc("unaudited", future),
                _exc("unaudited", future, id="EXC-TEST-002"),
            ]
        },
    )
    assert mod.run(write_report=False) == 2


_UNAUDITED = """
@router.post("/a")
def unaudited(db):
    db.commit()
"""


@pytest.mark.parametrize(
    ("offset_days", "expected_rc"),
    [(-1, 1), (0, 0), (1, 0), (7, 0), (8, 0), (30, 0)],
)
def test_expiry_boundary(tmp_path, monkeypatch, offset_days, expected_rc) -> None:
    """Valid through its expiration date (UTC), expired from the next day."""
    today = date(2026, 11, 30)
    expiration = (today + timedelta(days=offset_days)).isoformat()
    mod = _gate_repo(
        tmp_path,
        monkeypatch,
        _UNAUDITED,
        {"exceptions": [_exc("unaudited", expiration)]},
        today=today,
    )
    assert mod.run(write_report=False) == expected_rc


@pytest.mark.parametrize(
    ("offset_days", "horizons"),
    [
        (0, {7, 14, 30}),
        (7, {7, 14, 30}),
        (8, {14, 30}),
        (14, {14, 30}),
        (15, {30}),
        (30, {30}),
        (31, set()),
    ],
)
def test_warning_horizons(tmp_path, monkeypatch, capsys, offset_days, horizons) -> None:
    import json

    today = date(2026, 11, 30)
    mod = _gate_repo(
        tmp_path,
        monkeypatch,
        _UNAUDITED,
        {
            "exceptions": [
                _exc("unaudited", (today + timedelta(days=offset_days)).isoformat())
            ]
        },
        today=today,
    )
    assert mod.run(write_report=True) == 0
    report = json.loads((tmp_path / "exc_report.json").read_text())
    got = {h for h in (7, 14, 30) if report[f"expiring_within_{h}_days"]}
    assert got == horizons
    assert ("EXPIRING" in capsys.readouterr().err) == bool(horizons)


def test_warning_never_rescues_an_expired_exception(
    tmp_path, monkeypatch, capsys
) -> None:
    import json

    today = date(2026, 11, 30)
    mod = _gate_repo(
        tmp_path,
        monkeypatch,
        _UNAUDITED,
        {"exceptions": [_exc("unaudited", "2026-11-29")]},
        today=today,
    )
    assert mod.run(write_report=True) == 1
    report = json.loads((tmp_path / "exc_report.json").read_text())
    assert report["expired_ids"] == ["EXC-TEST-001"]
    assert all(not report[f"expiring_within_{h}_days"] for h in (7, 14, 30))
    assert "EXPIRED" in capsys.readouterr().err


def test_exception_report_lists_accountability_fields(tmp_path, monkeypatch) -> None:
    import json

    mod = _gate_repo(
        tmp_path,
        monkeypatch,
        _UNAUDITED,
        {
            "exceptions": [
                _exc(
                    "unaudited",
                    (date.today() + timedelta(60)).isoformat(),
                    remediation_reference="FG-TEST-REPAIR-001",
                )
            ]
        },
    )
    assert mod.run(write_report=True) == 0
    report = json.loads((tmp_path / "exc_report.json").read_text())
    (entry,) = report["exceptions"]
    assert entry["owner"] == "test-team"
    assert entry["remediation_reference"] == "FG-TEST-REPAIR-001"
    assert entry["reason"] == "test"
    assert report["missing_remediation_reference"] == 0


# Real registry ----------------------------------------------------------------


def test_registry_has_no_expired_or_stale_entries_and_full_actual_coverage(
    tmp_path,
) -> None:
    import json

    import tools.ci.check_audit_coverage as mod

    original = (mod.REPORT_FILE, mod.EXCEPTION_REPORT_FILE)
    mod.REPORT_FILE = tmp_path / "r.json"
    mod.EXCEPTION_REPORT_FILE = tmp_path / "e.json"
    try:
        assert mod.run(write_report=True) == 0
    finally:
        mod.REPORT_FILE, mod.EXCEPTION_REPORT_FILE = original
    report = json.loads((tmp_path / "r.json").read_text())
    assert report["expired_exceptions"] == 0 and report["stale_entries"] == 0
    assert report["excepted"] == 0, "every mutation route now audits for real"
    assert report["actual_audit_pct"] == 100.0
    via = {r["function_name"]: r["audit_via"] for r in report["covered_list"]}
    for fn in (
        "promote_connector_run_assets",
        "create_connector_schedule",
        "promote_engagement_route",
        "patch_questionnaire_response",
    ):
        assert via[fn] == "direct", fn
    assert via["portal_authenticate"] == "delegated:portal_grant_svc.authenticate"
    assert via["portal_revoke_session"] == "delegated:portal_grant_svc.revoke_session"
    assert via["create_risk_acceptance_route"].startswith(
        "delegated:governance_decision_svc."
    )
    assert via["create_governance_exception_route"].startswith(
        "delegated:governance_decision_svc."
    )
    classified = {r["function_name"] for r in report["non_mutating_list"]}
    assert classified == {"verify_engagement_report_route", "portal_identity_login"}


def test_no_expiration_was_extended() -> None:
    """The repair retires exceptions; it never moves a date forward."""
    raw = yaml.safe_load(
        (
            Path(__file__).resolve().parents[2] / "tools/ci/audit_exceptions.yaml"
        ).read_text()
    )
    ids = {e["id"] for e in raw.get("exceptions") or []}
    retired = {f"EXC-FA-{n:03d}" for n in range(1, 15)} | {
        "EXC-PORTAL-001",
        "EXC-PORTAL-002",
        "EXC-PORTAL-003",
    }
    assert not ids & retired
