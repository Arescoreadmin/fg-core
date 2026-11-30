"""FG-AUDIT-COVERAGE-REPAIR-001 — the repaired audit paths on PostgreSQL under RLS.

The production identity split, as in FG-FA-RLS-DRIFT-001: FG_DB_URL is a fresh
LOGIN role that is NOSUPERUSER, NOBYPASSRLS, NOINHERIT and owns nothing;
FG_DB_MIGRATION_URL is the owner, and the real api.db.init_db applies DDL
(through 0211) there and grants the runtime role. The full FastAPI app runs on
the runtime role with canonical API keys; committed state is read back through
the owner connection.

Runs every scenario in tests/security/_audit_repair_scenarios.py (the same
ones the SQLite module runs), plus what only PostgreSQL can show: on
unchanged main create_connector_schedule, patch_questionnaire_response and
promote_engagement_route committed their write and then answered 500
(ObjectDeletedError: the post-commit reload ran on a transaction whose
tenant binding the commit had cleared), the first request on a brand-new
pool, connection reuse between tenants, RLS on the audit tables themselves,
and the 0210/0211 policy guarantees intact afterwards.

Skips without FG_DB_URL (PostgreSQL); fails when FG_EXPECT_PG_MAJOR is set.
All tenants, keys and rows are synthetic.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url

from tests.security import _audit_repair_scenarios as sc


def _pg_url() -> str:
    from tests.test_rls_fail_closed_postgres import _db_url

    return _db_url()


@pytest.fixture(scope="module")
def h() -> Iterator[sc.Harness]:
    su = create_engine(_pg_url(), future=True)
    from tests.test_rls_fail_closed_postgres import assert_expected_pg_major

    assert_expected_pg_major(su)
    role, password = f"fg_app_acr_{uuid.uuid4().hex[:8]}", uuid.uuid4().hex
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
    mp.setenv("FG_AUTH0_DOMAIN", "test.auth0.com")
    from api.db import init_db, reset_engine_cache

    reset_engine_cache()
    try:
        init_db()
        tenants = {w: f"syn-acr-{w.lower()}-{uuid.uuid4().hex[:8]}" for w in "AB"}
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

        scopes = ("governance:read", "governance:write", "admin:write")
        keys = {w: mint_key(*scopes, tenant_id=t) for w, t in tenants.items()}
        client = TestClient(build_app(auth_enabled=True), raise_server_exceptions=False)
        harness = sc.Harness(owner=su, client=client, tenants=tenants, keys=keys)
        harness.runtime_role = role  # type: ignore[attr-defined]
        yield harness
    finally:
        reset_engine_cache()
        mp.undo()
        reset_engine_cache()
        with su.begin() as conn:
            conn.execute(text(f"DROP OWNED BY {role}"))
            conn.execute(text(f"DROP ROLE {role}"))
        su.dispose()


def test_runtime_role_is_the_restricted_production_shape(h: sc.Harness) -> None:
    role = h.runtime_role  # type: ignore[attr-defined]
    su, bypass, owns = h.sql(
        "SELECT rolsuper, rolbypassrls, (SELECT count(*) FROM pg_class"
        " WHERE relowner = r.oid) FROM pg_roles r WHERE rolname = :r",
        r=role,
    )[0]
    assert (su, bypass, owns) == (False, False, 0)
    from api.db import get_engine

    assert get_engine().url.username == role


@pytest.mark.parametrize(
    "scenario", sc.ALL_SCENARIOS, ids=[f.__name__ for f in sc.ALL_SCENARIOS]
)
def test_scenario(h: sc.Harness, scenario) -> None:
    scenario(h)


def test_first_request_on_a_fresh_pool(h: sc.Harness) -> None:
    """A brand-new backend has no app.tenant_id at all."""
    from api.db import reset_engine_cache

    eng = sc.engagement(h, "A")
    reset_engine_cache()
    r = h.fa(
        "POST",
        f"/engagements/{eng}/connector-schedules",
        "A",
        json={"source_type": "dns_email", "cron_expression": "0 1 * * *"},
    )
    assert r.status_code == 201, r.text
    assert (
        len(
            [
                e
                for e in h.events(sc.FA_AUDIT, "A", "connector_schedule.created")
                if e._mapping["engagement_id"] == eng
            ]
        )
        == 1
    )


def test_pooled_connection_reuse_between_tenants(h: sc.Harness) -> None:
    """Alternate tenants on the shared runtime pool: each request is bound to its
    own tenant and never sees or writes the other's rows."""
    from api.db import get_engine

    engine = get_engine()
    eng_a, eng_b = sc.engagement(h, "A"), sc.engagement(h, "B")
    seen_pids: set[int] = set()
    for i in range(3):
        for who, eng in (("A", eng_a), ("B", eng_b)):
            r = h.fa(
                "POST",
                f"/engagements/{eng}/connector-schedules",
                who,
                json={"source_type": "web_headers", "cron_expression": f"0 {i} * * *"},
            )
            assert r.status_code == 201, r.text
            with engine.connect() as conn:
                seen_pids.add(conn.execute(text("SELECT pg_backend_pid()")).scalar())
                # outside any request the reused connection carries no tenant
                assert (
                    conn.execute(
                        text("SELECT current_setting('app.tenant_id', true)")
                    ).scalar()
                    or ""
                ) == ""
    for who, eng in (("A", eng_a), ("B", eng_b)):
        rows = h.sql(
            "SELECT tenant_id, actor FROM fa_engagement_audit_events"
            " WHERE engagement_id = :e AND event_type LIKE 'connector_schedule.%'",
            e=eng,
        )
        assert len(rows) == 3  # created + two updates (the first repeat is new cron)
        assert {r[0] for r in rows} == {h.tenants[who]}
    # B's key cannot read A's audit trail
    r = h.fa("GET", f"/engagements/{eng_a}/audit-events", "B")
    assert r.status_code == 404


def test_audit_tables_are_tenant_isolated_for_the_runtime_role(h: sc.Harness) -> None:
    """The audit rows the repair writes are themselves under RLS: with tenant B
    bound, the runtime role sees none of A's."""
    from api.db import tenant_session

    sc.scenario_connector_schedule(h)
    for table in (sc.FA_AUDIT, sc.PORTAL_AUDIT):
        forced = h.sql(
            "SELECT relrowsecurity AND relforcerowsecurity FROM pg_class"
            " WHERE relname = :t",
            t=table,
        )[0][0]
        assert forced, table
    with tenant_session(h.tenants["B"]) as db:
        leaked = db.execute(
            text(f"SELECT count(*) FROM {sc.FA_AUDIT} WHERE tenant_id = :t"),
            {"t": h.tenants["A"]},
        ).scalar()
        assert leaked == 0


def test_0210_and_0211_guarantees_are_unchanged(h: sc.Harness) -> None:
    from tools.ci.check_core_rls import FA_DRIFT_REPAIRED_TABLES

    tables = sorted(FA_DRIFT_REPAIRED_TABLES)
    rows = h.sql(
        "SELECT c.relname, c.relrowsecurity, c.relforcerowsecurity,"
        " (SELECT count(*) FROM pg_policy p WHERE p.polrelid = c.oid)"
        " FROM pg_class c WHERE c.relname = ANY(:t)",
        t=tables,
    )
    assert len(rows) == len(tables) == 31
    assert all(r[1] and r[2] and r[3] == 2 for r in rows), rows
    fail_closed = h.sql(
        "SELECT count(*) FROM pg_policy WHERE polname LIKE '%\\_tenant\\_fail\\_closed'"
        " AND NOT polpermissive"
    )[0][0]
    assert fail_closed >= 31
    applied = {r[0] for r in h.sql("SELECT version FROM schema_migrations")}
    assert {"0210", "0211"} <= applied


def test_identity_login_writes_nothing_and_pins_the_resolver_bind_defect(
    h: sc.Harness,
) -> None:
    """portal_identity_login is classified non-mutating (NM-PORTAL-003). On
    PostgreSQL it currently never reaches a membership: IdentityResolver's
    ``(:tenant_id IS NULL OR tenant_id = :tenant_id)`` leaves the parameter
    untyped and psycopg raises AmbiguousParameter (pre-existing on main;
    FG-IDENTITY-RESOLVER-PG-BIND-001, outside this repair). Either way the route
    writes nothing. When the resolver is repaired this test fails on purpose:
    replace it with the SQLite scenario's 200/404 assertions."""
    from unittest.mock import MagicMock, patch

    subject = f"auth0|syn-{uuid.uuid4().hex[:8]}"
    sc.seed_identity(h, "A", subject)
    actor = MagicMock()
    actor.subject = subject
    actor.tenant_id = h.tenants["A"]
    before = (h.all_events(sc.FA_AUDIT, "A"), h.all_events(sc.PORTAL_AUDIT, "A"))
    with sc.record_route_writes(h.client.app) as writes:
        with patch("api.portal.validate_auth0_token", return_value=actor):
            r = h.call(
                "POST", "/portal/identity/login", "A", json={"access_token": "syn"}
            )
        assert r.status_code == 500  # the pinned pre-existing defect
        bad = h.call("POST", "/portal/identity/login", "A", json={"access_token": "x"})
        assert bad.status_code == 401
    assert writes == []
    assert (
        h.all_events(sc.FA_AUDIT, "A"),
        h.all_events(sc.PORTAL_AUDIT, "A"),
    ) == before

    from sqlalchemy.exc import ProgrammingError

    from api.db import tenant_session
    from services.identity_resolver import IdentityResolver

    with (
        tenant_session(h.tenants["A"]) as db,
        pytest.raises(
            ProgrammingError, match="could not determine data type of parameter"
        ),
    ):
        IdentityResolver().resolve(
            db,
            provider="auth0",
            issuer="https://test.auth0.com/",
            subject=subject,
            tenant_id=h.tenants["A"],
        )
