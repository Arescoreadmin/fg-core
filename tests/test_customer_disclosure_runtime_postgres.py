"""FG-C1-PORTAL-RELEASE-BOUNDARY-001 — customer disclosure on PostgreSQL under RLS.

This subsystem is NOT standalone. It is a tenant-scoped component of the Field Assessment Engagement Substrate.

The production identity split (as in FG-AUDIT-COVERAGE-REPAIR-001): the app
runs on a fresh LOGIN role that is NOSUPERUSER, NOBYPASSRLS and NOINHERIT;
the owner applies DDL through api.db.init_db.  Synthetic evidence seeding and
the existing QUALIFIED-decision test helper (C1-GAP-0012: production
qualification needs production gates) run on the owner connection; every
customer, QA and disclosure request runs over HTTP on the restricted role.

Proves on a real PostgreSQL major (16 and 18 in CI):
* the snapshot query, canonical report-state evaluation, disclosure audit
  write, commit and tenant re-bind work under forced RLS (no 500, no
  ObjectDeletedError);
* pre-release, authorized draft review and FINAL release disclose exactly
  what the SQLite suite proves, and live mutation never reaches the
  customer;
* tenant B can neither see tenant A's engagement nor A's disclosure audit rows.

Skips without FG_DB_URL (PostgreSQL); fails when FG_EXPECT_PG_MAJOR is set.
Customers use the production pnu1 named-user session (portal users,
memberships and sessions issued through api.portal_user_authority on the
restricted role).  Every operator workflow step (engagement policy PATCH,
version creation, submit-for-review, QA approval, version approval) and every
customer request runs over HTTP on the restricted role.  The owner
connection is used only for schema construction (api.db.init_db), synthetic
seeding and the existing QUALIFIED-decision helper.

PRE-EXISTING defects (FG-C1-PORTAL-RELEASE-BOUNDARY-001 hardening H-04,
reproduced identically on the baseline ba0ee590f and on PostgreSQL 16 and 18
with the canonical construct_schema path):
  * governance_reports.report_json is ``json`` (ORM JSON before migration
    0055's JSONB), so the 0083 immutability trigger raises ``operator does
    not exist: json = json`` on every UPDATE of a finalized report.  The
    harness aligns the column to the migration's JSONB; the repair needs a
    governed migration and is proposed separately (not fixed here);
  * legacy grant sessions never validate on PostgreSQL (the BFF disables
    grant login in production; proposed separately).
Fixed in this change: the post-commit refresh in engagement PATCH and in the
report-version create / submit-for-review / approve routes now re-binds the
tenant (previously 500 under forced RLS).

All tenants, keys and rows are synthetic.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from types import SimpleNamespace
from typing import Any

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url

BASE = "/field-assessment/engagements"
PORTAL = {"X-Portal-Source": "client-portal"}


def _pg_url() -> str:
    from tests.test_rls_fail_closed_postgres import _db_url

    return _db_url()


@pytest.fixture(scope="module")
def pg() -> Iterator[SimpleNamespace]:
    su = create_engine(_pg_url(), future=True)
    from tests.test_rls_fail_closed_postgres import assert_expected_pg_major

    assert_expected_pg_major(su)
    role, password = f"fg_app_cdb_{uuid.uuid4().hex[:8]}", uuid.uuid4().hex
    with su.begin() as conn:
        conn.execute(
            text(
                f"CREATE ROLE {role} LOGIN PASSWORD '{password}' NOSUPERUSER"
                " NOBYPASSRLS NOCREATEDB NOCREATEROLE NOINHERIT"
            )
        )
    owner_url = su.url.render_as_string(hide_password=False)
    runtime_url = (
        make_url(owner_url)
        .set(username=role, password=password)
        .render_as_string(hide_password=False)
    )
    from tests.test_report_proof import _synthetic as S

    mp = pytest.MonkeyPatch()
    mp.setenv("FG_ENV", "test")
    mp.setenv("FG_DB_BACKEND", "postgres")
    mp.setenv("FG_AUTH_ENABLED", "1")
    mp.setenv("FG_API_KEY", "")
    mp.setenv("FG_DB_URL", runtime_url)
    mp.setenv("FG_DB_MIGRATION_URL", owner_url)
    mp.setenv("FG_KEY_PEPPER", f"synthetic-test-pepper-{uuid.uuid4().hex}")
    mp.setenv("FG_AUTH0_DOMAIN", "test.auth0.com")
    mp.setenv("FG_REPORT_SIGNING_KEY", S.SIGNING_KEY_HEX)
    from api.db import init_db, reset_engine_cache

    reset_engine_cache()
    try:
        init_db()
        # PRE-EXISTING schema drift (reported, not fixed here): the ORM declares
        # governance_reports.report_json as generic JSON, so create_all builds a
        # ``json`` column before migration 0055 (JSONB) is skipped by IF NOT
        # EXISTS; the 0083 immutability trigger's ``json IS DISTINCT FROM json``
        # then fails every UPDATE of a finalized report (QA approval -> 500).
        # Align the harness with the authoritative migration schema.
        with su.begin() as conn:
            col_type = conn.execute(
                text(
                    "SELECT data_type FROM information_schema.columns"
                    " WHERE table_name = 'governance_reports'"
                    " AND column_name = 'report_json'"
                )
            ).scalar_one()
            pytest.report_json_column_type_before_alignment = col_type  # type: ignore[attr-defined]
            if col_type == "json":
                conn.execute(
                    text(
                        "ALTER TABLE governance_reports ALTER COLUMN report_json"
                        " TYPE jsonb USING report_json::jsonb"
                    )
                )
        tenants = {w: f"syn-cdb-{w.lower()}-{uuid.uuid4().hex[:8]}" for w in "AB"}
        with su.begin() as conn:
            for t in tenants.values():
                conn.execute(
                    text(
                        "INSERT INTO tenants (tenant_id, display_name, lifecycle_state)"
                        " VALUES (:t, :dn, 'active') ON CONFLICT DO NOTHING"
                    ),
                    {"t": t, "dn": f"Synthetic {t}"},
                )
                conn.execute(
                    text(
                        "INSERT INTO tenant_entitlements"
                        " (id, tenant_id, capability, granted_by, granted_at)"
                        " VALUES (:i, :t, 'portal.access', 'syn', now())"
                        " ON CONFLICT DO NOTHING"
                    ),
                    {"i": uuid.uuid4().hex, "t": t},
                )
        from fastapi.testclient import TestClient

        from api.auth_scopes import mint_key
        from api.main import build_app
        from tests._assurance_actors import install_human_actors

        app = install_human_actors(build_app(auth_enabled=True))
        author = {
            w: mint_key(
                "governance:read",
                "governance:write",
                "governance:qa_approve",
                tenant_id=t,
            )
            for w, t in tenants.items()
        }
        bff = {
            w: mint_key("governance:read", "portal:bff", tenant_id=t)
            for w, t in tenants.items()
        }

        def client(**headers: str) -> TestClient:
            return TestClient(app, headers=headers, raise_server_exceptions=False)

        def as_owner(fn: Any, *a: Any, **kw: Any) -> Any:
            """Seed/test-helper writes on the owner connection (bypasses RLS)."""
            mp.setenv("FG_DB_URL", owner_url)
            reset_engine_cache()
            try:
                return fn(*a, **kw)
            finally:
                mp.setenv("FG_DB_URL", runtime_url)
                reset_engine_cache()

        def owner_sql(sql: str, **params: Any) -> list[Any]:
            with su.connect() as conn:
                return list(conn.execute(text(sql), params))

        yield SimpleNamespace(
            su=su,
            role=role,
            tenants=tenants,
            author=author,
            bff=bff,
            client=client,
            as_owner=as_owner,
            owner_sql=owner_sql,
        )
    finally:
        reset_engine_cache()
        mp.undo()
        reset_engine_cache()
        with su.begin() as conn:
            conn.execute(text(f"DROP OWNED BY {role}"))
            conn.execute(text(f"DROP ROLE {role}"))
        su.dispose()


def _engagement(pg: SimpleNamespace, w: str = "A") -> dict[str, Any]:
    from tests.test_report_proof import _synthetic as S

    author = pg.client(**{"X-API-Key": pg.author[w]})
    eid = S.create_engagement(
        author, f"Synthetic Disclosure Org {uuid.uuid4().hex[:6]}"
    )
    pg.as_owner(
        S.seed,
        eid,
        synthetic=False,
        tamper=False,
        failed_job=False,
        tenant=pg.tenants[w],
        proof_level="TEST_FIXTURE_ONLY",
    )
    rep = S.generate_report(author, eid)
    return {"eid": eid, "rep": rep, "author": author, "w": w}


def _customer(pg: SimpleNamespace, e: dict[str, Any]) -> Any:
    """Production pnu1 named-user session bound to exactly one engagement."""
    from api import portal_user_authority as pua
    from api.db import get_sessionmaker

    tenant = pg.tenants[e["w"]]
    tag = uuid.uuid4().hex[:8]
    db = get_sessionmaker()()
    try:
        user = pua.find_or_create_portal_user(
            db,
            tenant_id=tenant,
            oidc_provider="auth0",
            oidc_issuer="https://synthetic-idp.example.test/",
            oidc_subject=f"auth0|cdb-{tag}",
            email=f"cdb-{tag}@example.test",
        )
        pua._set_tenant_rls(db, tenant)
        membership = pua._create_membership(
            db,
            portal_user_id=user.id,
            tenant_id=tenant,
            portal_role="viewer",
            engagement_id=e["eid"],
        )
        session = pua.create_session(
            db,
            portal_user_id=user.id,
            tenant_id=tenant,
            auth_version_snapshot=membership.auth_version,
            portal_membership_id=membership.id,
        )
        db.commit()
    finally:
        db.close()
    return pg.client(
        **{
            "X-API-Key": pg.bff[e["w"]],
            **PORTAL,
            "X-FG-Portal-Session": session.raw_token,
        }
    )


def _snapshot_count(pg: SimpleNamespace, rid: str) -> int:
    (n,) = pg.owner_sql(
        "SELECT json_array_length((report_json::json)->'normalized_findings')"
        " FROM governance_reports WHERE id = :r",
        r=rid,
    )[0]
    return int(n)


def test_runtime_role_is_restricted(pg: SimpleNamespace) -> None:
    su, bypass = pg.owner_sql(
        "SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname = :r", r=pg.role
    )[0]
    assert su is False and bypass is False


def test_pre_release_disclosure_and_audit_under_rls(pg: SimpleNamespace) -> None:
    e = _engagement(pg)
    cust = _customer(pg, e)
    live = e["author"].get(f"{BASE}/{e['eid']}/findings").json()
    assert live["total_count"] > 0
    r = cust.get(f"{BASE}/{e['eid']}/findings")
    assert r.status_code == 200, r.text
    assert r.json()["items"] == [] and r.json()["disclosure"]["state"] == (
        "NOT_RELEASED"
    )
    s = cust.get(f"{BASE}/{e['eid']}/summary")
    assert s.status_code == 200 and s.json()["total_findings"] is None
    road = cust.get(f"{BASE}/{e['eid']}/remediation-roadmap")
    assert road.status_code == 200 and road.json()["phases"] == []
    eng = cust.get(f"{BASE}/{e['eid']}").json()
    assert "assessor_id" not in eng
    for suffix in ("audit-events", "scan-results", "portal-grants", "scan-jobs"):
        d = cust.get(f"{BASE}/{e['eid']}/{suffix}")
        assert d.status_code == 403 and d.json()["code"] == "PORTAL_DISCLOSURE_DENIED"
    rows = pg.owner_sql(
        "SELECT reason_code, tenant_id FROM fa_engagement_audit_events"
        " WHERE engagement_id = :e AND event_type = 'portal.disclosure_decided'",
        e=e["eid"],
    )
    assert len(rows) >= 3
    assert {r[0] for r in rows} == {"DISCLOSURE_NOT_RELEASED"}
    assert {r[1] for r in rows} == {pg.tenants["A"]}


def test_draft_review_discloses_snapshot_under_rls(pg: SimpleNamespace) -> None:
    e = _engagement(pg)
    ok = e["author"].patch(
        f"{BASE}/{e['eid']}",
        json={
            "engagement_metadata": {
                "report_access_policy": {"customer_draft_review": True}
            }
        },
    )
    assert ok.status_code == 200, ok.text
    cust = _customer(pg, e)
    r = cust.get(f"{BASE}/{e['eid']}/findings", params={"limit": 100})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["disclosure"]["state"] == "DRAFT_REVIEW"
    assert body["total_count"] == _snapshot_count(pg, e["rep"]["report_id"])


def test_final_release_is_snapshot_bound_under_rls(pg: SimpleNamespace) -> None:
    from tests._assurance_actors import reviewer
    from tests.test_governed_delivery import _inject_qualification
    from tests.test_report_proof import _synthetic as S

    e = _engagement(pg)
    eid, rid = e["eid"], e["rep"]["report_id"]
    qa = pg.client(
        **{"X-API-Key": pg.author["A"], **reviewer("auth0|pg-independent-qa")}
    )
    created = e["author"].post(f"{BASE}/{eid}/reports/{rid}/versions")
    assert created.status_code in (200, 201), created.text
    vid = created.json()["id"]
    sub = e["author"].post(
        f"{BASE}/{eid}/reports/{rid}/versions/{vid}/submit-for-review"
    )
    assert sub.status_code == 200, sub.text
    qa_ok = qa.post(
        f"{BASE}/{eid}/reports/{rid}/qa-approve",
        json={"reviewer_name": "display only"},
    )
    assert qa_ok.status_code == 200, qa_ok.text
    ap = qa.post(
        f"{BASE}/{eid}/reports/{rid}/versions/{vid}/approve",
        json={"reviewer_name": "QA", "reviewer_role": "QA Lead"},
    )
    assert ap.status_code == 200, ap.text
    cust = _customer(pg, e)
    # QA approval alone is not release.
    assert cust.get(f"{BASE}/{eid}/findings").json()["disclosure"]["state"] == (
        "NOT_RELEASED"
    )
    pg.as_owner(_inject_qualification, pg.tenants["A"], eid, rid, vid)
    r = cust.get(f"{BASE}/{eid}/findings", params={"limit": 100})
    assert r.status_code == 200, r.text
    before = r.json()
    assert before["disclosure"]["state"] == "RELEASED"
    assert before["total_count"] == _snapshot_count(pg, rid)
    # Live mutation after release never reaches the customer.
    pg.as_owner(S.seed_bulk_findings, eid, 4, tenant=pg.tenants["A"])
    with pg.su.begin() as conn:
        conn.execute(
            text(
                "UPDATE fa_normalized_findings SET title = 'LIVE EDIT'"
                " WHERE engagement_id = :e"
            ),
            {"e": eid},
        )
    after = cust.get(f"{BASE}/{eid}/findings", params={"limit": 100}).json()
    assert after["total_count"] == before["total_count"]
    assert "LIVE EDIT" not in {i["title"] for i in after["items"]}
    ver = cust.post(f"{BASE}/{eid}/reports/{e['rep']['version']}/verify")
    assert ver.status_code == 200, ver.text


def test_cross_tenant_isolation_under_rls(pg: SimpleNamespace) -> None:
    a = _engagement(pg, "A")
    b = _engagement(pg, "B")
    cust_b = _customer(pg, b)
    for suffix in ("", "/findings", "/summary"):
        r = cust_b.get(f"{BASE}/{a['eid']}{suffix}")
        assert r.status_code in (403, 404), (suffix, r.status_code)
    # Interleave tenants on the shared pool; each sees only its own engagement.
    cust_a = _customer(pg, a)
    for _ in range(3):
        assert [x["id"] for x in cust_a.get(BASE).json()["items"]] == [a["eid"]]
        assert [x["id"] for x in cust_b.get(BASE).json()["items"]] == [b["eid"]]
    rows = pg.owner_sql(
        "SELECT DISTINCT tenant_id FROM fa_engagement_audit_events"
        " WHERE engagement_id = :e AND event_type = 'portal.disclosure_decided'",
        e=a["eid"],
    )
    assert {r[0] for r in rows} <= {pg.tenants["A"]}


def test_listing_and_credential_binding_under_rls(pg: SimpleNamespace) -> None:
    """Hardening H-01/H-02 on PostgreSQL: the pre-release customer listing
    discloses no version, and the portal-bound BFF credential never gets the
    operator view without the portal origin."""
    e = _engagement(pg)
    cust = _customer(pg, e)
    listing = cust.get(f"{BASE}/{e['eid']}/reports")
    assert listing.status_code == 200, listing.text
    assert listing.json()["items"] == [] and listing.json()["total"] == 0
    assert "release_blockers" not in listing.text
    operator = e["author"].get(f"{BASE}/{e['eid']}/reports")
    assert operator.status_code == 200 and operator.json()["total"] >= 1
    bare = pg.client(**{"X-API-Key": pg.bff[e["w"]]})
    for suffix in ("/findings", "/reports", "/audit-events"):
        r = bare.get(f"{BASE}/{e['eid']}{suffix}")
        assert r.status_code == 403 and r.json()["code"] == "PORTAL_ORIGIN_REQUIRED"
