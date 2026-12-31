"""FG-FA-RLS-DRIFT-001 — field-assessment runtime flows on PostgreSQL under RLS.

The production identity split, not a superuser shortcut: FG_DB_URL is a fresh
LOGIN role that is NOSUPERUSER, NOBYPASSRLS, NOINHERIT and owns nothing (like
production fg_app); FG_DB_MIGRATION_URL is the owner, and the real
api.db.init_db applies DDL there (including 0211) and grants the runtime role.

Proves, with real canonical API keys through the full FastAPI app, that the
eight routers whose sessions were unbound (evidence authority, verification
workflow, evidence freshness, freshness score history, control effectiveness,
explainability, remediation effectiveness, governance chain; now on
api.db.tenant_session) work under the 0211 policies: write, commit, re-read,
write again after the commit, isolation between tenants, foreign identifiers,
missing credentials, a forged tenant header, the first request on a brand-new
pool, and concurrent tenants. On unchanged main the same writes return 500 on a
fresh install (where 29 of the tables were already forced) and would on
production once RLS is enabled; that is the transaction-context defect this
repairs. Also the field-assessment consumers of the scan tables: customer
authorization receipts over HTTP, and scan evidence capture (envelopes, custody
events, the 0211 reference checks) at the service layer with the binding the
route dependency applies.

Skips without FG_DB_URL (PostgreSQL); fails when FG_EXPECT_PG_MAJOR is set.
All tenants, keys and rows are synthetic.
"""

from __future__ import annotations

import threading
import uuid
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import TYPE_CHECKING

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.engine import Engine, make_url
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

if TYPE_CHECKING:
    from fastapi.testclient import TestClient


def _pg_url() -> str:
    from tests.test_rls_fail_closed_postgres import _db_url

    return _db_url()


@dataclass
class Runtime:
    su: Engine
    runtime_url: str
    tenants: dict[str, str]
    keys: dict[str, str]
    client: TestClient

    def call(self, method: str, path: str, who: str | None, **kw):
        headers = dict(kw.pop("headers", {}))
        if who is not None:
            headers["X-API-Key"] = self.keys[who]
        return self.client.request(method, path, headers=headers, **kw)

    def rows(self, table: str) -> dict[str, int]:
        with self.su.connect() as conn:
            got = conn.execute(
                text(
                    f"SELECT tenant_id, count(*) FROM {table}"
                    " WHERE tenant_id = ANY(:t) GROUP BY 1"
                ),
                {"t": list(self.tenants.values())},
            ).fetchall()
        return {
            w: next((int(n) for t, n in got if t == tid), 0)
            for w, tid in self.tenants.items()
        }


@pytest.fixture(scope="module")
def rt() -> Iterator[Runtime]:
    su = create_engine(_pg_url(), future=True)
    from tests.test_rls_fail_closed_postgres import assert_expected_pg_major

    assert_expected_pg_major(su)
    role, password = f"fg_app_fa_{uuid.uuid4().hex[:8]}", uuid.uuid4().hex
    with su.begin() as conn:
        conn.execute(
            text(
                f"CREATE ROLE {role} LOGIN PASSWORD '{password}' NOSUPERUSER"
                " NOBYPASSRLS NOCREATEDB NOCREATEROLE NOINHERIT"
            )
        )
    runtime_url = (
        make_url(su.url.render_as_string(hide_password=False))
        .set(username=role, password=password)
        .render_as_string(hide_password=False)
    )
    mp = pytest.MonkeyPatch()
    mp.setenv("FG_ENV", "test")
    mp.setenv("FG_DB_BACKEND", "postgres")
    mp.setenv("FG_AUTH_ENABLED", "1")
    mp.setenv("FG_API_KEY", "")
    mp.setenv("FG_DB_URL", runtime_url)
    mp.setenv("FG_DB_MIGRATION_URL", su.url.render_as_string(hide_password=False))
    mp.setenv("FG_KEY_PEPPER", f"synthetic-test-pepper-{uuid.uuid4().hex}")
    from api.db import init_db, reset_engine_cache

    reset_engine_cache()
    try:
        init_db()
        tenants = {w: f"syn-fart-{w.lower()}-{uuid.uuid4().hex[:8]}" for w in "AB"}
        with su.begin() as conn:
            for t in tenants.values():
                conn.execute(
                    text(
                        "INSERT INTO tenants (tenant_id, display_name, lifecycle_state)"
                        " VALUES (:t, :dn, 'active') ON CONFLICT DO NOTHING"
                    ),
                    {"t": t, "dn": f"Synthetic {t}"},
                )
        from fastapi.testclient import TestClient

        from api.auth_scopes import mint_key
        from api.main import build_app

        scopes = ("audit:read", "audit:write", "governance:read", "governance:write")
        keys = {w: mint_key(*scopes, tenant_id=t) for w, t in tenants.items()}
        client = TestClient(build_app(auth_enabled=True), raise_server_exceptions=False)
        yield Runtime(su, runtime_url, tenants, keys, client)
    finally:
        reset_engine_cache()
        mp.undo()
        reset_engine_cache()
        with su.begin() as conn:
            conn.execute(text(f"DROP OWNED BY {role}"))
            conn.execute(text(f"DROP ROLE {role}"))
        su.dispose()


def test_runtime_role_is_the_restricted_production_shape(rt: Runtime) -> None:
    role = make_url(rt.runtime_url).username
    with rt.su.connect() as conn:
        su, bypass, owns = conn.execute(
            text(
                "SELECT rolsuper, rolbypassrls, (SELECT count(*) FROM pg_class"
                " WHERE relowner = r.oid) FROM pg_roles r WHERE rolname = :r"
            ),
            {"r": role},
        ).one()
        forced = conn.execute(
            text(
                "SELECT bool_and(relrowsecurity AND relforcerowsecurity) FROM pg_class"
                " WHERE relname = ANY(:t)"
            ),
            {"t": _tables()},
        ).scalar()
    assert (su, bypass, owns, forced) == (False, False, 0, True)
    from api.db import get_engine

    assert get_engine().url.username == role


def _tables() -> list[str]:
    from tools.ci.check_core_rls import FA_DRIFT_REPAIRED_TABLES

    return sorted(FA_DRIFT_REPAIRED_TABLES)


def _evidence(rt: Runtime, who: str, title: str = "syn evidence"):
    return rt.call(
        "POST",
        "/evidence",
        who,
        json={
            "title": title,
            "source_type": "DOCUMENT",
            "collection_method": "MANUAL_UPLOAD",
            "collected_at": "2026-11-29T00:00:00Z",
        },
    )


# ─────────────────────────────────────────────────────────────────────────────
# Binding on the first request and on reused connections
# ─────────────────────────────────────────────────────────────────────────────


def test_first_request_on_a_fresh_pool_is_bound(rt: Runtime) -> None:
    """A brand-new backend has no app.tenant_id at all; on unchanged main this
    write returned 500 (RLS denied the unbound session)."""
    from api.db import reset_engine_cache

    reset_engine_cache()
    r = _evidence(rt, "A")
    assert r.status_code == 201, r.text
    assert r.json()["tenant_id"] == rt.tenants["A"]


def test_evidence_write_commit_reread_write_again_and_isolation(rt: Runtime) -> None:
    before = rt.rows("fa_evidence")
    audit_before = rt.rows("fa_evidence_audit_events")
    r = _evidence(rt, "A")
    assert r.status_code == 201, r.text
    ev = r.json()["id"]
    assert rt.rows("fa_evidence") == {"A": before["A"] + 1, "B": before["B"]}
    assert rt.rows("fa_evidence_audit_events")["A"] > audit_before["A"]
    assert rt.rows("fa_evidence_audit_events")["B"] == audit_before["B"]
    assert rt.call("GET", f"/evidence/{ev}", "A").status_code == 200
    assert rt.call("GET", f"/evidence/{ev}", "B").status_code == 404  # foreign id
    assert ev not in {
        x["id"] for x in rt.call("GET", "/evidence", "B").json().get("items", [])
    }
    # Further writes on the committed row, each its own unit of work.
    own = rt.call(
        "POST",
        f"/evidence/{ev}/ownership",
        "A",
        json={"role": "OWNER", "actor_id": "o"},
    )
    assert own.status_code == 201, own.text
    link = rt.call(
        "POST", f"/evidence/{ev}/control-links", "A", json={"control_id": "c1"}
    )
    assert link.status_code == 201, link.text
    for path, body in (
        (f"/evidence/{ev}/ownership", {"role": "OWNER", "actor_id": "o"}),
        (f"/evidence/{ev}/control-links", {"control_id": "c1"}),
    ):
        assert rt.call("POST", path, "B", json=body).status_code == 404
    assert rt.rows("fa_evidence_ownership")["B"] == 0
    assert rt.rows("fa_evidence_control_links")["B"] == 0
    listed = rt.call("GET", f"/evidence/{ev}/control-links", "A")
    assert listed.status_code == 200 and listed.json()["total"] >= 1


def test_missing_credentials_and_forged_tenant_header_grant_nothing(
    rt: Runtime,
) -> None:
    ev = _evidence(rt, "B").json()["id"]
    assert rt.call("GET", "/evidence", None).status_code == 401
    # Tenant A's key with tenant B named in headers and query: still A's view.
    forged = rt.call(
        "GET",
        f"/evidence/{ev}",
        "A",
        headers={"X-Tenant-Id": rt.tenants["B"]},
        params={"tenant_id": rt.tenants["B"]},
    )
    assert forged.status_code in (400, 403, 404), forged.text
    listing = rt.call("GET", "/evidence", "A", headers={"X-Tenant-Id": rt.tenants["B"]})
    assert listing.status_code in (200, 400, 403)
    if listing.status_code == 200:
        assert {x["tenant_id"] for x in listing.json()["items"]} <= {rt.tenants["A"]}


def test_concurrent_tenants_stay_isolated(rt: Runtime) -> None:
    ids = {w: _evidence(rt, w, f"syn-conc-{w}").json()["id"] for w in "AB"}
    barrier = threading.Barrier(2, timeout=30)
    seen: dict[str, set[str]] = {}
    errors: list[BaseException] = []

    def worker(w: str) -> None:
        try:
            barrier.wait()
            for _ in range(5):
                r = rt.call("GET", "/evidence", w, params={"limit": 200})
                assert r.status_code == 200, r.text
                seen.setdefault(w, set()).update(
                    x["tenant_id"] for x in r.json()["items"]
                )
                assert rt.call("GET", f"/evidence/{ids[w]}", w).status_code == 200
        except BaseException as exc:  # surfaced below
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(w,)) for w in "AB"]
    for t in threads:
        t.start()
    for t in threads:
        t.join(120)
    assert not errors, errors
    assert seen == {w: {rt.tenants[w]} for w in "AB"}


# ─────────────────────────────────────────────────────────────────────────────
# The other seven routers
# ─────────────────────────────────────────────────────────────────────────────


def test_verification_workflow_and_isolation(rt: Runtime) -> None:
    ev = _evidence(rt, "A").json()["id"]
    r = rt.call("POST", "/verification-requests", "A", json={"evidence_id": ev})
    assert r.status_code == 201, r.text
    req = r.json()["id"]
    assert rt.call("GET", f"/verification-requests/{req}", "A").status_code == 200
    assert rt.call("GET", f"/verification-requests/{req}", "B").status_code == 404
    assert req not in {
        x["id"] for x in rt.call("GET", "/verification-requests", "B").json()["items"]
    }
    assert rt.rows("fa_verification_requests")["A"] >= 1
    assert rt.rows("fa_verification_request_audits")["A"] >= 1
    # Pre-existing, recorded (FG-VERIFICATION-EVIDENCE-REF-001): the service
    # does not check that evidence_id exists, so tenant B can file a request
    # naming A's evidence id. It is stored under B and exposes nothing of A's.
    other = rt.call("POST", "/verification-requests", "B", json={"evidence_id": ev})
    if other.status_code == 201:
        assert other.json()["tenant_id"] == rt.tenants["B"]
        assert set(other.json()) & {"title", "content", "storage_uri"} == set()
        assert other.json()["id"] not in {
            x["id"]
            for x in rt.call("GET", "/verification-requests", "A").json()["items"]
        }
    assert rt.call("GET", f"/evidence/{ev}", "B").status_code == 404


def test_freshness_policy_record_snapshot_and_trends(rt: Runtime) -> None:
    ev = _evidence(rt, "A").json()["id"]
    pol = rt.call("POST", "/freshness-policies", "A", json={"name": f"syn-{ev[:6]}"})
    assert pol.status_code == 201, pol.text
    rec = rt.call("POST", "/freshness", "A", json={"evidence_id": ev})
    assert rec.status_code == 201, rec.text
    assert rt.call("GET", f"/freshness/{ev}", "A").status_code == 200
    assert rt.call("GET", f"/freshness/{ev}", "B").status_code == 404
    snap = rt.call("POST", "/freshness/snapshots/run", "A", json={})
    assert snap.status_code == 201, snap.text
    assert snap.json()["evidence_snapshots_created"] >= 1  # not a silent empty run
    trends = rt.call("GET", "/freshness/trends/dashboard", "A")
    assert trends.status_code == 200 and trends.json()["tenant_id"] == rt.tenants["A"]
    assert rt.rows("fa_freshness_score_snapshots")["A"] >= 1
    assert rt.rows("fa_freshness_score_snapshots")["B"] == 0
    assert rt.call("GET", "/freshness", "B").json()["total"] == 0


def test_control_effectiveness_recalculates_real_rows_not_an_empty_success(
    rt: Runtime,
) -> None:
    """Unbound on main, recalculate returned 200 with 0 controls: a silent
    empty-result success. Bound, it sees tenant A's control links only."""
    ev = _evidence(rt, "A").json()["id"]
    ctl = f"syn-ctl-{uuid.uuid4().hex[:6]}"
    assert (
        rt.call(
            "POST", f"/evidence/{ev}/control-links", "A", json={"control_id": ctl}
        ).status_code
        == 201
    )
    r = rt.call("POST", "/control-effectiveness/recalculate", "A", json={})
    assert r.status_code == 200, r.text
    assert r.json()["controls_recalculated"] >= 1
    mine = rt.call("GET", "/control-effectiveness", "A").json()
    assert ctl in {x["control_id"] for x in mine["items"]}
    theirs = rt.call("GET", "/control-effectiveness", "B").json()
    assert ctl not in {x["control_id"] for x in theirs["items"]}
    assert rt.call("GET", f"/control-effectiveness/{ctl}", "B").status_code == 404
    for path in (
        "/control-effectiveness/executive-dashboard",
        "/control-effectiveness/rankings",
        f"/control-effectiveness/explain/{ctl}",
    ):
        got = rt.call("GET", path, "A")
        assert got.status_code == 200, (path, got.text)
    assert rt.rows("fa_control_effectiveness")["B"] == 0


def test_remediation_effectiveness_record_and_isolation(rt: Runtime) -> None:
    r = rt.call(
        "POST",
        "/remediation-effectiveness",
        "A",
        json={
            "remediation_task_id": f"syn-task-{uuid.uuid4().hex[:6]}",
            "control_id": "syn-ctl-r",
            "before_score": 40.0,
            "after_score": 80.0,
            "before_effectiveness_level": "WEAK",
            "after_effectiveness_level": "EFFECTIVE",
        },
    )
    assert r.status_code == 201, r.text
    rid = r.json()["id"]
    assert rt.call("GET", f"/remediation-effectiveness/{rid}", "A").status_code == 200
    assert rt.call("GET", f"/remediation-effectiveness/{rid}", "B").status_code == 404
    assert rid not in {
        x["id"]
        for x in rt.call("GET", "/remediation-effectiveness", "B").json()["items"]
    }
    assert rt.rows("fa_remediation_outcome") == {
        "A": rt.rows("fa_remediation_outcome")["A"],
        "B": 0,
    }
    assert (
        rt.call(
            "POST", "/remediation-effectiveness/recalculate", "A", json={}
        ).status_code
        == 200
    )


def test_governance_chain_execute_and_health(rt: Runtime) -> None:
    ev = _evidence(rt, "A").json()["id"]
    r = rt.call(
        "POST",
        "/governance-chain/execute",
        "A",
        json={
            "bridge": "EVIDENCE_TO_VERIFICATION",
            "trigger_object_id": ev,
            "trigger_object_type": "evidence",
            "trigger_reason": "synthetic",
        },
    )
    assert r.status_code == 201, r.text
    execution = r.json()["id"]
    assert (
        rt.call("GET", f"/governance-chain/executions/{execution}", "A").status_code
        == 200
    )
    assert (
        rt.call("GET", f"/governance-chain/executions/{execution}", "B").status_code
        == 404
    )
    assert rt.call("GET", "/governance-chain/executions", "B").json()["total"] == 0
    h = rt.call("POST", "/governance-chain/recalculate-health", "A", json={})
    assert h.status_code == 201, h.text
    assert rt.rows("fa_governance_health_snapshots")["A"] >= 1
    assert rt.rows("fa_governance_chain_executions")["B"] == 0


# ─────────────────────────────────────────────────────────────────────────────
# tenant_session: failed binding, rollback/retry, savepoints
# ─────────────────────────────────────────────────────────────────────────────


def test_failed_tenant_binding_does_no_database_work(rt: Runtime) -> None:
    from api.db import tenant_session

    for blank in ("", "   "):
        with pytest.raises(RuntimeError):
            with tenant_session(blank) as db:  # never yields a session
                db.execute(text("SELECT 1"))
    with tenant_session(rt.tenants["A"]) as db:
        from api.db import bind_tenant_session

        with pytest.raises(RuntimeError):
            bind_tenant_session(db, rt.tenants["B"])
        assert (
            db.execute(text("SELECT current_setting('app.tenant_id', true)")).scalar()
            == rt.tenants["A"]
        )


def _insert_policy_row(db: Session, tenant: str, policy_id: str) -> None:
    db.execute(
        text(
            "INSERT INTO fa_freshness_policies (id, tenant_id, name,"
            " review_interval_days, verification_interval_days,"
            " expiration_interval_days, criticality, enabled, created_at, updated_at)"
            " VALUES (:i, :t, :n, 30, 90, 365, 'MEDIUM', 1, 'syn', 'syn')"
        ),
        {"i": policy_id, "t": tenant, "n": f"syn-{policy_id[:6]}"},
    )


def test_rollback_then_retry_and_savepoints_stay_bound(rt: Runtime) -> None:
    from api.db import tenant_session

    a = rt.tenants["A"]
    before = rt.rows("fa_freshness_policies")
    first, kept, dropped = (str(uuid.uuid4()) for _ in range(3))
    with tenant_session(a) as db:
        _insert_policy_row(db, a, first)
        db.rollback()  # the work is undone; the binding is not lost
        _insert_policy_row(db, a, first)  # retry succeeds under RLS
        sp = db.begin_nested()
        _insert_policy_row(db, a, dropped)
        sp.rollback()
        sp = db.begin_nested()
        _insert_policy_row(db, a, kept)
        sp.commit()
        db.commit()
        # after the commit, a new transaction re-binds the same tenant
        n = db.execute(
            text("SELECT count(*) FROM fa_freshness_policies WHERE id IN (:a, :b, :c)"),
            {"a": first, "b": kept, "c": dropped},
        ).scalar()
        assert n == 2
    assert rt.rows("fa_freshness_policies") == {"A": before["A"] + 2, "B": before["B"]}
    with tenant_session(rt.tenants["B"]) as db:
        with pytest.raises(DBAPIError, match="row-level security"):
            _insert_policy_row(db, a, str(uuid.uuid4()))


# ─────────────────────────────────────────────────────────────────────────────
# Field-assessment scan tables
# ─────────────────────────────────────────────────────────────────────────────


def _fa(rt: Runtime, method: str, path: str, who: str, **kw):
    return rt.call(method, "/field-assessment" + path, who, **kw)


def _engagement(rt: Runtime, who: str) -> str:
    r = _fa(
        rt,
        "POST",
        "/engagements",
        who,
        json={
            "client_name": "Syn Co",
            "assessor_id": "syn-assessor",
            "assessment_type": "ai_governance",
        },
    )
    assert r.status_code == 201, r.text
    return r.json()["id"]


def test_customer_authorization_receipts_over_http(rt: Runtime) -> None:
    eng_a, eng_b = _engagement(rt, "A"), _engagement(rt, "B")
    body = {
        "customer_org_name": "Syn Co",
        "assessment_purpose": "synthetic",
        "rules_of_engagement_ref": "ROE-SYN-1",
        "approved_targets": [
            {"target": "app.example.com", "type": "fqdn", "operations": ["web_headers"]}
        ],
        "authorized_operations": ["web_headers"],
        "window_start": (datetime.now(timezone.utc) - timedelta(days=30)).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        ),
        "window_end": (datetime.now(timezone.utc) + timedelta(days=30)).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        ),
    }
    before = rt.rows("fa_customer_authorization_receipts")
    r = _fa(rt, "POST", f"/engagements/{eng_a}/customer-authorizations", "A", json=body)
    assert r.status_code == 201, r.text
    rid = r.json()["receipt_id"]
    got = _fa(rt, "GET", f"/engagements/{eng_a}/customer-authorizations/{rid}", "A")
    assert got.status_code == 200 and got.json()["receipt_id"] == rid
    listed = _fa(rt, "GET", f"/engagements/{eng_a}/customer-authorizations", "A")
    assert rid in {x["receipt_id"] for x in listed.json()["customer_authorizations"]}
    # Tenant B: neither A's engagement nor A's receipt exists for it.
    assert (
        _fa(rt, "GET", f"/engagements/{eng_a}/customer-authorizations/{rid}", "B")
    ).status_code == 404
    assert (
        _fa(rt, "GET", f"/engagements/{eng_b}/customer-authorizations/{rid}", "B")
    ).status_code == 404
    assert (
        _fa(rt, "POST", f"/engagements/{eng_a}/customer-authorizations", "B", json=body)
    ).status_code == 404
    assert rt.rows("fa_customer_authorization_receipts") == {
        "A": before["A"] + 1,
        "B": before["B"],
    }


def test_scan_evidence_capture_under_the_route_binding(rt: Runtime) -> None:
    """The scan import path (auth_ctx_db_session -> set_tenant_context, one
    transaction): authorization, scan result, envelopes, custody events and
    finding links are written under 0211, including the guard's reference
    checks, and stay invisible to another tenant."""
    from api.db import get_sessionmaker, set_tenant_context
    from api.db_models_field_assessment import (
        FaEngagement,
        FaScanEvidenceEnvelope,
        FaScanJob,
    )
    from services.field_assessment import runtime_evidence as rte
    from services.field_assessment.connectors.web_headers_bridge import (
        import_web_headers_scan,
    )

    a = rt.tenants["A"]
    eid, job_id, now = uuid.uuid4().hex, str(uuid.uuid4()), "2026-11-29T00:00:00+00:00"
    db = get_sessionmaker()()
    try:
        set_tenant_context(db, a)
        db.add(
            FaEngagement(
                id=eid,
                tenant_id=a,
                client_name="Synthetic PG",
                assessor_id="a",
                assessment_type="ai_governance",
                created_at=now,
                updated_at=now,
            )
        )
        db.flush()
        auth_id = db.execute(
            text(
                "INSERT INTO fa_scan_authorizations (tenant_id, engagement_id,"
                " authorization_ref, approved_targets, status, expires_at) VALUES"
                " (:t, :e, 'ROE-SYNTH', '[]'::jsonb, 'active', NOW() + interval '1 day')"
                " RETURNING id"
            ),
            {"t": a, "e": eid},
        ).scalar_one()
        db.add(
            FaScanJob(
                id=job_id,
                tenant_id=a,
                engagement_id=eid,
                verified_target_ids="[]",
                scanner_type="web_headers",
                status="running",
                attempt_count=1,
                max_retries=3,
                actor="a",
                created_at=now,
            )
        )
        db.flush()
        payload = {
            "targets": [
                {
                    "url": "https://app.example.com",
                    "collection_status": "COMPLETE",
                    "error": None,
                }
            ],
            "findings": [
                {
                    "type": "missing_hsts",
                    "severity": "high",
                    "title": "t",
                    "description": "d",
                    "target": "app.example.com",
                }
            ],
            "collection_status": "COMPLETE",
            "authorization_context": {
                "tenant_id": a,
                "engagement_id": eid,
                "scan_job_id": job_id,
                "scanner_type": "web_headers",
                "authorization_id": str(auth_id),
                "authorization_version": 1,
                "customer_receipt_id": None,
                "proof_level": "LEGACY_OPERATOR_ASSERTED",
            },
        }
        sr = import_web_headers_scan(
            db=db, tenant_id=a, engagement_id=eid, scan_result=payload, actor="a"
        ).scan_result_id
        res = rte.capture_with_retry(
            db,
            tenant_id=a,
            engagement_id=eid,
            scan_result_id=sr,
            scanner_id="web_headers",
            scan_job_id=job_id,
        )
        assert res.created == 2 and res.findings_linked == 1
        envs = db.query(FaScanEvidenceEnvelope).filter_by(tenant_id=a).all()
        assert {e.authorization_ref for e in envs} == {str(auth_id)}
        status = rte.verify_stored_evidence(
            db, tenant_id=a, evidence_id=res.scan_envelope_id, record_custody=True
        )
        assert status.value == "VERIFIED_INTEGRITY_ONLY"
        db.commit()
    finally:
        db.close()
    with rt.su.connect() as conn:
        counts = {
            t: conn.execute(
                text(f"SELECT count(*) FROM {t} WHERE engagement_id = :e"), {"e": eid}
            ).scalar_one()
            for t in (
                "fa_scan_authorizations",
                "fa_scan_evidence_envelopes",
                "fa_evidence_custody_events",
            )
        }
    assert counts["fa_scan_authorizations"] == 1
    assert counts["fa_scan_evidence_envelopes"] == 2
    assert counts["fa_evidence_custody_events"] >= 2
    db = get_sessionmaker()()
    try:
        set_tenant_context(db, rt.tenants["B"])
        for t in counts:
            assert (
                db.execute(
                    text(f"SELECT count(*) FROM {t} WHERE engagement_id = :e"),
                    {"e": eid},
                ).scalar()
                == 0
            ), t
    finally:
        db.close()


# ─────────────────────────────────────────────────────────────────────────────
# Construction-order tables (protected in production by the 0111 policy;
# their 0211-style repair is deferred: FG-FA-RLS-CONSTRUCTION-ORDER-001)
# ─────────────────────────────────────────────────────────────────────────────


def test_connector_schedules_under_the_route_binding(
    rt: Runtime,
) -> None:
    """Scheduler service with the binding auth_ctx_db_session applies. (The
    POST route itself returns 500 on PostgreSQL on unchanged main too: it
    reads the committed row back on a connection whose transaction-local
    context the commit cleared -> ObjectDeletedError. The table is already
    forced in production; tracked with the post-commit tenant-context item.)"""
    from api.db import get_sessionmaker, set_tenant_context
    from services.connectors.drift.scheduler import list_schedules, upsert_schedule

    eng_a = _engagement(rt, "A")
    before = rt.rows("fa_connector_schedules")
    db = get_sessionmaker()()
    try:
        set_tenant_context(db, rt.tenants["A"])
        schedule, is_new = upsert_schedule(
            db,
            tenant_id=rt.tenants["A"],
            engagement_id=eng_a,
            source_type="web_headers",
            cron_expression="0 3 * * 1",
            created_by="syn",
        )
        assert is_new and schedule.tenant_id == rt.tenants["A"]
        db.commit()
        set_tenant_context(db, rt.tenants["A"])  # re-bind for the next unit of work
        assert [
            x.engagement_id
            for x in list_schedules(db, tenant_id=rt.tenants["A"], engagement_id=eng_a)
        ] == [eng_a]
        db.rollback()
        set_tenant_context(db, rt.tenants["B"])
        assert list_schedules(db, tenant_id=rt.tenants["A"], engagement_id=eng_a) == []
        db.rollback()
        with pytest.raises(DBAPIError, match="row-level security"):
            set_tenant_context(db, rt.tenants["B"])
            upsert_schedule(
                db,
                tenant_id=rt.tenants["A"],
                engagement_id=eng_a,
                source_type="dns_email",
                cron_expression="0 4 * * 1",
                created_by="syn",
            )
            db.flush()
        db.rollback()
    finally:
        db.close()
    assert rt.rows("fa_connector_schedules") == {"A": before["A"] + 1, "B": before["B"]}
    assert (
        _fa(rt, "GET", f"/engagements/{eng_a}/connector-schedules", "A").status_code
        == 200
    )
    assert (
        _fa(rt, "GET", f"/engagements/{eng_a}/connector-schedules", "B").status_code
        == 404
    )


def test_legal_hold_and_lock_write_lifecycle_tables_under_the_route_binding(
    rt: Runtime,
) -> None:
    from api.db import get_sessionmaker, set_tenant_context
    from services.field_assessment.evidence_lifecycle import evidence_lifecycle_svc

    eng_a = _engagement(rt, "A")
    obs = _fa(
        rt,
        "POST",
        f"/engagements/{eng_a}/observations",
        "A",
        json={
            "domain": "ai_governance",
            "observation_type": "gap",
            "severity": "high",
            "title": "syn",
            "description": "synthetic",
        },
    )
    assert obs.status_code == 201, obs.text
    obs_id = obs.json()["id"]
    db = get_sessionmaker()()
    try:
        set_tenant_context(db, rt.tenants["A"])  # what auth_ctx_db_session does
        evidence_lifecycle_svc.apply_legal_hold(
            db,
            tenant_id=rt.tenants["A"],
            engagement_id=eng_a,
            evidence_type="field_observation",
            evidence_id=obs_id,
            reason="synthetic hold",
            actor="syn",
            actor_type="human",
        )
        db.commit()
    finally:
        db.close()
    with rt.su.connect() as conn:
        holds = conn.execute(
            text("SELECT tenant_id FROM fa_legal_holds WHERE engagement_id = :e"),
            {"e": eng_a},
        ).fetchall()
        events = conn.execute(
            text(
                "SELECT tenant_id FROM fa_evidence_lifecycle_events"
                " WHERE engagement_id = :e"
            ),
            {"e": eng_a},
        ).fetchall()
    assert {h[0] for h in holds} == {rt.tenants["A"]} and holds
    assert {e[0] for e in events} == {rt.tenants["A"]} and events
    db = get_sessionmaker()()
    try:
        set_tenant_context(db, rt.tenants["B"])
        for t in ("fa_legal_holds", "fa_evidence_lifecycle_events"):
            assert (
                db.execute(
                    text(f"SELECT count(*) FROM {t} WHERE engagement_id = :e"),
                    {"e": eng_a},
                ).scalar()
                == 0
            ), t
        with pytest.raises(DBAPIError, match="row-level security"):
            db.execute(
                text(
                    "INSERT INTO fa_legal_holds (id, tenant_id, engagement_id,"
                    " evidence_type, evidence_id, action, reason, actor, actor_type,"
                    " created_at, schema_version) VALUES (:i, :t, :e,"
                    " 'field_observation', :o, 'apply', 'x', 'x', 'human', 'x', '1')"
                ),
                {"i": str(uuid.uuid4()), "t": rt.tenants["A"], "e": eng_a, "o": obs_id},
            )
    finally:
        db.close()
