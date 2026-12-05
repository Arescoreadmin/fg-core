"""Restricted-role PostgreSQL runtime harness for Field Assessment proofs.

This subsystem is NOT standalone. It is a tenant-scoped component of the Field Assessment Engagement Substrate.

Shared by the customer disclosure proof (FG-C1-PORTAL-RELEASE-BOUNDARY-001)
and the PostgreSQL runtime integrity proof (FG-C1-PG-RUNTIME-INTEGRITY-001).

The production identity split (as in FG-AUDIT-COVERAGE-REPAIR-001): the app
runs on a fresh LOGIN role that is NOSUPERUSER, NOBYPASSRLS, NOCREATEDB,
NOCREATEROLE and NOINHERIT and owns no table; the owner applies DDL through
``api.db.init_db`` (the canonical ``construct_schema`` path: ORM create_all,
then every SQL migration, then runtime grants). The harness never alters the
constructed schema: a proof that needs a JSONB column asserts it.

Privileged (owner) connections are used only for schema construction,
synthetic seeding, the existing QUALIFIED-decision helper (C1-GAP-0012) and
read-only inspection. Every workflow request runs over HTTP on the restricted
role. All tenants, keys and rows are synthetic.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from types import SimpleNamespace
from typing import Any

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url


def pg_url() -> str:
    from tests.test_rls_fail_closed_postgres import _db_url

    return _db_url()


@contextmanager
def restricted_runtime(
    tag: str,
    *,
    extra_env: dict[str, str] | None = None,
    construct: bool = True,
    tenants: dict[str, str] | None = None,
) -> Iterator[SimpleNamespace]:
    """Construct the canonical schema and serve the app on a restricted role.

    ``construct=False`` attaches to the schema already in the database without
    running ``init_db`` (no ORM create_all, no pending migration): only the
    canonical runtime grants are issued to the new role. A later process uses
    it to serve the app on a database another process prepared, for example
    before a migration is applied. ``tenants`` reuses tenant ids from such a
    process instead of creating new ones."""
    su = create_engine(pg_url(), future=True)
    from tests.test_rls_fail_closed_postgres import assert_expected_pg_major

    assert_expected_pg_major(su)
    role, password = f"fg_app_{tag}_{uuid.uuid4().hex[:8]}", uuid.uuid4().hex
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
    for k, v in (extra_env or {}).items():
        mp.setenv(k, v)
    from api.db import init_db, reset_engine_cache

    reset_engine_cache()
    runtime = create_engine(runtime_url, future=True)
    try:
        if construct:
            init_db()
        else:
            from api.db import _grant_runtime_role_access_to

            _grant_runtime_role_access_to(su, role)
        tenants = tenants or {
            w: f"syn-{tag}-{w.lower()}-{uuid.uuid4().hex[:8]}" for w in "AB"
        }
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

        def runtime_sql(sql: str, *, tenant: str | None = None, **params: Any) -> Any:
            """One transaction on the restricted role (direct, not via the app)."""
            with runtime.begin() as conn:
                if tenant is not None:
                    conn.execute(
                        text("SELECT set_config('app.tenant_id', :t, true)"),
                        {"t": tenant},
                    )
                result = conn.execute(text(sql), params)
                return list(result) if result.returns_rows else []

        yield SimpleNamespace(
            su=su,
            app=app,
            role=role,
            tenants=tenants,
            author=author,
            bff=bff,
            client=client,
            as_owner=as_owner,
            owner_sql=owner_sql,
            runtime_sql=runtime_sql,
            runtime_engine=runtime,
        )
    finally:
        runtime.dispose()
        reset_engine_cache()
        mp.undo()
        reset_engine_cache()
        with su.begin() as conn:
            conn.execute(text(f"DROP OWNED BY {role}"))
            conn.execute(text(f"DROP ROLE {role}"))
        su.dispose()


def released_engagement(pg: SimpleNamespace, w: str = "A") -> dict[str, Any]:
    """A seeded engagement with a generated (unfinalized) report, over HTTP."""
    from tests.test_report_proof import _synthetic as S

    author = pg.client(**{"X-API-Key": pg.author[w]})
    eid = S.create_engagement(author, f"Synthetic Runtime Org {uuid.uuid4().hex[:6]}")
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
