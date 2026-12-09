"""FG-C1-IDENTITY-WORKER-RESTRICTED-ROLE-001 (C1-GAP-0035) — the identity
projection worker on a restricted PostgreSQL role.

The worker must never run with owner-level authority (C1-GAP-0035). This proof runs the worker's real code (run_projection_pass,
run_worker, the backlog and permanent-row queries) on the dedicated
``fg_identity_worker`` role provisioned by
scripts/postgres/provision_identity_worker_role.sql after migration 0218, and
replaces the Phase 6 synthetic proof (10 checks, 13 refusals) with durable
regression tests.

Harness: tests/pg_runtime_support.py constructs the canonical schema
(api.db.init_db: ORM create_all, every migration incl. 0218, runtime grants)
and serves a fresh fg_app-shaped runtime role (NOSUPERUSER, NOBYPASSRLS,
NOINHERIT, owns nothing). The owner connection only provisions roles, seeds
synthetic outbox rows, terminates backends and inspects state. Auth0 is a
thread-safe in-memory fake; no network.

Skips without FG_DB_URL (superuser DSN of a disposable database); fails when
FG_EXPECT_PG_MAJOR is set and the server differs. All tenants, subjects and
rows are synthetic.
"""

from __future__ import annotations

import logging
import os
import threading
import time
import uuid
from collections.abc import Callable, Iterator
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import patch

import psycopg
import pytest
import sqlparse
from sqlalchemy import create_engine, text
from sqlalchemy.engine import Engine, make_url
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import NullPool

from admin_gateway.identity import worker_main
from admin_gateway.identity.auth0_management import Auth0ManagementError
from admin_gateway.identity.projection_worker import run_projection_pass
from admin_gateway.identity.worker_main import (
    WORKER_DB_ROLE,
    WorkerRoleRefused,
    assert_restricted_worker_role,
)

ROOT = Path(__file__).resolve().parents[1]
PROVISION_SQL = ROOT / "scripts" / "postgres" / "provision_identity_worker_role.sql"
OUTBOX = "identity_projection_outbox"
UPDATABLE = {
    "status",
    "attempt_count",
    "next_attempt_at",
    "last_error_code",
    "processed_at",
}
WORKER_POLICIES = {
    "identity_projection_outbox_worker_select": (
        "r",
        "(CURRENT_USER = 'fg_identity_worker'::name)",
        None,
    ),
    "identity_projection_outbox_worker_update": (
        "w",
        "(CURRENT_USER = 'fg_identity_worker'::name)",
        "(CURRENT_USER = 'fg_identity_worker'::name)",
    ),
}


# ─────────────────────────────────────────────────────────────────────────────
# Fixtures
# ─────────────────────────────────────────────────────────────────────────────


def _run_script(su: Engine, path: Path) -> None:
    """Run an operator SQL script as one transaction (psql --single-transaction)."""
    with su.begin() as conn:
        raw = conn.connection.driver_connection  # no placeholder parsing, as psql
        for stmt in sqlparse.split(path.read_text(encoding="utf-8")):
            if stmt.strip():
                raw.execute(stmt)  # type: ignore[union-attr]


@pytest.fixture(scope="module")
def pg() -> Iterator[SimpleNamespace]:
    from tests.pg_runtime_support import restricted_runtime

    with restricted_runtime("iwk") as ns:
        su: Engine = ns.su
        password = uuid.uuid4().hex
        _run_script(su, PROVISION_SQL)
        with su.begin() as conn:
            # The operator's separate credential step (never in the repository).
            conn.exec_driver_sql(
                f"ALTER ROLE {WORKER_DB_ROLE} LOGIN PASSWORD '{password}'"
            )
        worker_url = (
            make_url(su.url.render_as_string(hide_password=False))
            .set(username=WORKER_DB_ROLE, password=password)
            .render_as_string(hide_password=False)
        )
        worker = create_engine(worker_url, future=True)
        try:
            yield SimpleNamespace(
                **vars(ns),
                worker=worker,
                worker_url=worker_url,
                worker_sessions=sessionmaker(bind=worker, future=True),
            )
        finally:
            worker.dispose()
            with su.begin() as conn:
                conn.exec_driver_sql(
                    "SELECT pg_terminate_backend(pid) FROM pg_stat_activity"
                    f" WHERE usename = '{WORKER_DB_ROLE}'"
                )
                conn.exec_driver_sql(f"DROP OWNED BY {WORKER_DB_ROLE}")
                conn.exec_driver_sql(f"DROP ROLE {WORKER_DB_ROLE}")


@pytest.fixture(autouse=True)
def _empty_outbox(pg: SimpleNamespace) -> Iterator[None]:
    with pg.su.begin() as conn:
        conn.exec_driver_sql(f"TRUNCATE {OUTBOX}")
    yield


class FakeAuth0:
    """Thread-safe in-memory Auth0 app_metadata store (no network)."""

    def __init__(self, *, delay: float = 0.0, fail: dict[str, Exception] | None = None):
        self.meta: dict[str, dict[str, Any]] = {}
        self.patches: list[tuple[str, int]] = []
        self.delay = delay
        self.fail = fail or {}
        self._lock = threading.Lock()

    def get_user_app_metadata(self, subject: str) -> dict[str, Any]:
        if subject in self.fail:
            raise self.fail[subject]
        with self._lock:
            return dict(self.meta.get(subject, {}))

    def update_user_app_metadata(
        self,
        subject: str,
        *,
        principal_id: str,
        roles: list[str],
        projection_revision: int,
    ) -> None:
        if self.delay:
            time.sleep(self.delay)
        with self._lock:
            self.meta[subject] = {
                "principal_id": principal_id,
                "roles": roles,
                "projection_revision": projection_revision,
            }
            self.patches.append((subject, projection_revision))


def _seed(pg: SimpleNamespace, per_tenant: int = 3, revision: int = 1) -> list[str]:
    ids: list[str] = []
    with pg.su.begin() as conn:
        for w, tenant in pg.tenants.items():
            for i in range(per_tenant):
                ids.append(
                    conn.execute(
                        text(
                            f"INSERT INTO {OUTBOX} (principal_id, membership_id,"
                            " tenant_id, provider, provider_subject, roles,"
                            " projection_revision) VALUES (gen_random_uuid(), :m, :t,"
                            " 'auth0', :s, CAST(:r AS jsonb), :rev) RETURNING id::text"
                        ),
                        {
                            "m": f"syn-m-{w}-{i}",
                            "t": tenant,
                            "s": f"auth0|syn-{w.lower()}-{i}",
                            "r": '["viewer"]',
                            "rev": revision,
                        },
                    ).scalar_one()
                )
    return ids


def _rows(pg: SimpleNamespace) -> dict[str, tuple[Any, ...]]:
    with pg.su.connect() as conn:
        return {
            r[0]: tuple(r[1:])
            for r in conn.execute(
                text(
                    f"SELECT id::text, status, attempt_count, last_error_code,"
                    f" tenant_id FROM {OUTBOX}"
                )
            )
        }


def _worker_pass(pg: SimpleNamespace, auth0: FakeAuth0, **kw: Any) -> int:
    db = pg.worker_sessions()
    try:
        n = run_projection_pass(db, auth0, **kw)  # type: ignore[arg-type]
        db.commit()
        return n
    finally:
        db.close()


# ─────────────────────────────────────────────────────────────────────────────
# Role shape (catalog)
# ─────────────────────────────────────────────────────────────────────────────


def test_worker_role_has_no_elevated_attribute(pg: SimpleNamespace) -> None:
    (row,) = pg.owner_sql(
        "SELECT rolsuper, rolbypassrls, rolcreaterole, rolcreatedb, rolinherit,"
        " rolreplication, rolcanlogin FROM pg_roles WHERE rolname = :r",
        r=WORKER_DB_ROLE,
    )
    assert tuple(row) == (False, False, False, False, False, False, True)


def test_worker_role_owns_nothing_and_has_no_membership(pg: SimpleNamespace) -> None:
    (row,) = pg.owner_sql(
        "SELECT (SELECT count(*) FROM pg_class WHERE relowner = r.oid),"
        " (SELECT count(*) FROM pg_namespace WHERE nspowner = r.oid),"
        " (SELECT count(*) FROM pg_auth_members WHERE member = r.oid OR roleid = r.oid),"
        " (SELECT count(*) FROM pg_default_acl d, aclexplode(d.defaclacl) a"
        "   WHERE a.grantee = r.oid)"
        " FROM pg_roles r WHERE r.rolname = :r",
        r=WORKER_DB_ROLE,
    )
    assert tuple(row) == (0, 0, 0, 0)


def test_worker_privileges_are_exactly_the_minimum(pg: SimpleNamespace) -> None:
    tables = pg.owner_sql(
        "SELECT table_schema || '.' || table_name, privilege_type"
        " FROM information_schema.role_table_grants WHERE grantee = :r",
        r=WORKER_DB_ROLE,
    )
    assert {tuple(t) for t in tables} == {
        ("public.identity_projection_outbox", "SELECT")
    }
    updatable = pg.owner_sql(
        "SELECT column_name FROM information_schema.role_column_grants"
        " WHERE grantee = :r AND privilege_type = 'UPDATE'",
        r=WORKER_DB_ROLE,
    )
    assert {u[0] for u in updatable} == UPDATABLE
    other = pg.owner_sql(
        "SELECT privilege_type FROM information_schema.role_column_grants"
        " WHERE grantee = :r AND privilege_type NOT IN ('SELECT', 'UPDATE')",
        r=WORKER_DB_ROLE,
    )
    assert other == []
    (seq,) = pg.owner_sql(
        "SELECT count(*) FROM information_schema.role_usage_grants WHERE grantee = :r",
        r=WORKER_DB_ROLE,
    )
    assert seq[0] == 0


def test_outbox_keeps_forced_rls_and_exactly_three_policies(
    pg: SimpleNamespace,
) -> None:
    (state,) = pg.owner_sql(
        "SELECT relrowsecurity, relforcerowsecurity FROM pg_class"
        " WHERE oid = 'identity_projection_outbox'::regclass"
    )
    assert tuple(state) == (True, True)
    pols = {
        p[0]: (p[1], p[2], p[3], p[4], p[5])
        for p in pg.owner_sql(
            "SELECT polname, polcmd, polpermissive, polroles = '{0}'::oid[],"
            " pg_get_expr(polqual, polrelid), pg_get_expr(polwithcheck, polrelid)"
            " FROM pg_policy WHERE polrelid = 'identity_projection_outbox'::regclass"
        )
    }
    assert set(pols) == {
        "identity_projection_outbox_tenant_isolation",
        *WORKER_POLICIES,
    }
    tenant = pols["identity_projection_outbox_tenant_isolation"]
    assert tenant[0] == "*" and tenant[1] and "app.tenant_id" in tenant[3]
    for name, (cmd, qual, chk) in WORKER_POLICIES.items():
        assert pols[name] == (cmd, True, True, qual, chk)


def test_provisioning_is_idempotent(pg: SimpleNamespace) -> None:
    before = pg.owner_sql(
        "SELECT privilege_type, column_name FROM information_schema.role_column_grants"
        " WHERE grantee = :r ORDER BY 1, 2",
        r=WORKER_DB_ROLE,
    )
    _run_script(pg.su, PROVISION_SQL)
    after = pg.owner_sql(
        "SELECT privilege_type, column_name FROM information_schema.role_column_grants"
        " WHERE grantee = :r ORDER BY 1, 2",
        r=WORKER_DB_ROLE,
    )
    assert before == after


def test_provisioning_strips_an_earlier_excess_grant(pg: SimpleNamespace) -> None:
    with pg.su.begin() as conn:
        conn.exec_driver_sql(f"GRANT INSERT, DELETE ON {OUTBOX} TO {WORKER_DB_ROLE}")
        conn.exec_driver_sql(f"GRANT SELECT ON tenant_users TO {WORKER_DB_ROLE}")
    _run_script(pg.su, PROVISION_SQL)
    test_worker_privileges_are_exactly_the_minimum(pg)


def test_provisioning_refuses_a_role_membership(pg: SimpleNamespace) -> None:
    # Membership would let another role SET ROLE into the worker (or back).
    with pg.su.begin() as conn:
        conn.exec_driver_sql(f"GRANT {WORKER_DB_ROLE} TO {pg.role}")
    try:
        with pytest.raises(psycopg.errors.RaiseException, match="role membership"):
            _run_script(pg.su, PROVISION_SQL)
    finally:
        with pg.su.begin() as conn:
            conn.exec_driver_sql(f"REVOKE {WORKER_DB_ROLE} FROM {pg.role}")
    _run_script(pg.su, PROVISION_SQL)


_TEST_DB = make_url(os.environ.get("FG_DB_URL", "postgresql://x/x")).database


def _grant_db_create(action: str) -> str:
    direction = "TO" if action == "GRANT" else "FROM"
    return f'{action} CREATE ON DATABASE "{_TEST_DB}" {direction} PUBLIC'


# Phase 7D review: effective authority, not only grants naming the worker.
_PUBLIC_AUTHORITY = {
    "other_table": (
        "GRANT SELECT ON tenant_users TO PUBLIC",
        "REVOKE SELECT ON tenant_users FROM PUBLIC",
        "effective authority on 1 relation",
    ),
    "outbox_tenant_column": (
        f"GRANT UPDATE (tenant_id) ON {OUTBOX} TO PUBLIC",
        f"REVOKE UPDATE (tenant_id) ON {OUTBOX} FROM PUBLIC",
        "unapproved outbox column",
    ),
    "outbox_insert": (
        f"GRANT INSERT ON {OUTBOX} TO PUBLIC",
        f"REVOKE INSERT ON {OUTBOX} FROM PUBLIC",
        "effective authority on 1 relation",
    ),
    "sequences": (
        "GRANT USAGE ON ALL SEQUENCES IN SCHEMA public TO PUBLIC",
        "REVOKE USAGE ON ALL SEQUENCES IN SCHEMA public FROM PUBLIC",
        "sequence",
    ),
    "schema_create": (
        "GRANT CREATE ON SCHEMA public TO PUBLIC",
        "REVOKE CREATE ON SCHEMA public FROM PUBLIC",
        "can create objects",
    ),
    "database_create": (
        _grant_db_create("GRANT"),
        _grant_db_create("REVOKE"),
        "can create objects",
    ),
    "inherited_membership": (
        f"GRANT pg_read_all_data TO {WORKER_DB_ROLE}",
        f"REVOKE pg_read_all_data FROM {WORKER_DB_ROLE}",
        "role membership",
    ),
}


@pytest.mark.parametrize("name", sorted(_PUBLIC_AUTHORITY))
def test_provisioning_refuses_effective_authority(
    pg: SimpleNamespace, name: str
) -> None:
    grant, revoke, match = _PUBLIC_AUTHORITY[name]
    with pg.su.begin() as conn:
        conn.exec_driver_sql(grant)
    try:
        with pytest.raises(psycopg.errors.RaiseException, match=match):
            _run_script(pg.su, PROVISION_SQL)
    finally:
        with pg.su.begin() as conn:
            conn.exec_driver_sql(revoke)
    _run_script(pg.su, PROVISION_SQL)


@pytest.mark.parametrize(
    "grant,revoke,reason",
    [
        (
            f"GRANT pg_read_all_data TO {WORKER_DB_ROLE}",
            f"REVOKE pg_read_all_data FROM {WORKER_DB_ROLE}",
            "role_membership",
        ),
        (
            f"GRANT DELETE ON {OUTBOX} TO PUBLIC",
            f"REVOKE DELETE ON {OUTBOX} FROM PUBLIC",
            "excess_outbox_privilege",
        ),
    ],
)
def test_role_guard_refuses_indirect_authority_on_postgres(
    pg: SimpleNamespace, grant: str, revoke: str, reason: str
) -> None:
    with pg.su.begin() as conn:
        conn.exec_driver_sql(grant)
    try:
        with pytest.raises(WorkerRoleRefused, match=f"^{reason}$"):
            assert_restricted_worker_role(pg.worker_sessions)
    finally:
        with pg.su.begin() as conn:
            conn.exec_driver_sql(revoke)
    assert_restricted_worker_role(pg.worker_sessions)


# Registered residual (separate repair, not part of this change): PUBLIC holds
# the default EXECUTE on these SECURITY DEFINER functions, so every login role,
# the worker included, can call them. Pinned so the set cannot grow silently.
_PUBLIC_SECURITY_DEFINER_RESIDUAL = {
    "credential_fingerprint_lookup",
    "get_invitation_by_token_hash",
    "lookup_portal_session_by_fingerprint",
    "resolve_principal_tenant",
    "revoke_portal_session_by_fingerprint",
}


def test_security_definer_functions_reachable_by_the_worker_are_pinned(
    pg: SimpleNamespace,
) -> None:
    rows = pg.owner_sql(
        "SELECT p.proname FROM pg_proc p"
        " JOIN pg_namespace n ON n.oid = p.pronamespace"
        " WHERE p.prosecdef AND n.nspname NOT IN ('pg_catalog', 'information_schema')"
        " AND has_function_privilege(:r, p.oid, 'EXECUTE')",
        r=WORKER_DB_ROLE,
    )
    assert {r[0] for r in rows} == _PUBLIC_SECURITY_DEFINER_RESIDUAL


def test_previous_artifact_accepts_the_0218_schema(
    pg: SimpleNamespace, monkeypatch: pytest.MonkeyPatch
) -> None:
    import api.schema_authority as sa

    real = sa.artifact_versions()
    assert "0218" in real
    ((declared,),) = pg.owner_sql(
        "SELECT min_artifact_head FROM schema_compatibility WHERE version = '0218'"
    )
    assert declared == "0214"
    monkeypatch.setattr(
        sa, "artifact_versions", lambda: [v for v in real if v < "0218"]
    )
    with pg.su.connect() as conn:
        analysis = sa.check_schema_compatibility(conn)
    assert analysis.code == sa.SCHEMA_AHEAD, analysis
    assert set(analysis.unknown) == {v for v in real if v >= "0218"}


# ─────────────────────────────────────────────────────────────────────────────
# Functional: the real worker code on the restricted role
# ─────────────────────────────────────────────────────────────────────────────


def test_worker_projects_every_tenant_without_tenant_context(
    pg: SimpleNamespace,
) -> None:
    ids = _seed(pg)
    auth0 = FakeAuth0()
    assert _worker_pass(pg, auth0) == len(ids)
    rows = _rows(pg)
    assert {r[0] for r in rows.values()} == {"done"}
    assert {r[3] for r in rows.values()} == set(pg.tenants.values())
    assert len(auth0.patches) == len(ids)
    assert all(m["projection_revision"] == 1 for m in auth0.meta.values())


def test_projection_is_idempotent_across_passes_and_duplicate_revisions(
    pg: SimpleNamespace,
) -> None:
    _seed(pg, per_tenant=2, revision=5)
    auth0 = FakeAuth0()
    _worker_pass(pg, auth0)
    first = list(auth0.patches)
    assert _worker_pass(pg, auth0) == 0  # nothing due: no second projection
    _seed(pg, per_tenant=2, revision=5)  # same subjects, same revision again
    _seed(pg, per_tenant=2, revision=4)  # and an older, stale revision
    _worker_pass(pg, auth0)
    assert auth0.patches == first  # converged without any further PATCH
    assert {r[0] for r in _rows(pg).values()} == {"done"}
    assert all(m["projection_revision"] == 5 for m in auth0.meta.values())


def test_newer_revision_is_projected(pg: SimpleNamespace) -> None:
    _seed(pg, per_tenant=1, revision=1)
    auth0 = FakeAuth0()
    _worker_pass(pg, auth0)
    _seed(pg, per_tenant=1, revision=2)
    _worker_pass(pg, auth0)
    assert all(m["projection_revision"] == 2 for m in auth0.meta.values())
    assert len(auth0.patches) == 2 * len(pg.tenants)


def test_failed_projection_is_recorded_for_retry_by_the_worker(
    pg: SimpleNamespace,
) -> None:
    _seed(pg, per_tenant=1)
    subject = "auth0|syn-a-0"
    auth0 = FakeAuth0(fail={subject: Auth0ManagementError("auth0_5xx", 503)})
    _worker_pass(pg, auth0)
    with pg.su.connect() as conn:
        status, attempts, code, due_later = conn.execute(
            text(
                f"SELECT status, attempt_count, last_error_code,"
                f" next_attempt_at > now() FROM {OUTBOX} WHERE provider_subject = :s"
            ),
            {"s": subject},
        ).one()
    assert (status, attempts, code, due_later) == ("pending", 1, "auth0_5xx", True)
    assert {r[0] for r in _rows(pg).values()} == {"pending", "done"}


def test_crash_after_claim_rolls_back(pg: SimpleNamespace) -> None:
    (target,) = _seed(pg, per_tenant=1)[:1]
    conn = pg.worker.connect()
    tx = conn.begin()
    conn.execute(
        text(
            f"UPDATE {OUTBOX} SET status = 'processing',"
            " attempt_count = attempt_count + 1 WHERE id = CAST(:i AS uuid)"
        ),
        {"i": target},
    )
    pid = conn.execute(text("SELECT pg_backend_pid()")).scalar_one()
    with pg.su.begin() as su:
        su.execute(text("SELECT pg_terminate_backend(:p)"), {"p": pid})
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        with pg.su.connect() as su:
            if not su.execute(
                text("SELECT 1 FROM pg_stat_activity WHERE pid = :p"), {"p": pid}
            ).first():
                break
        time.sleep(0.05)
    try:
        tx.rollback()
    except DBAPIError:
        pass  # the backend is gone
    conn.invalidate()
    conn.close()
    assert _rows(pg)[target][:2] == ("pending", 0)


def test_crash_after_external_write_converges_without_duplicate(
    pg: SimpleNamespace,
) -> None:
    # Auth0 is written but the worker dies before COMMIT: the row stays pending
    # and the retry sees the projected revision, so it is marked done with no
    # second PATCH.
    _seed(pg, per_tenant=1, revision=3)
    auth0 = FakeAuth0()
    db = pg.worker_sessions()
    try:
        run_projection_pass(db, auth0)  # type: ignore[arg-type]
        db.rollback()  # simulated crash before commit
    finally:
        db.close()
    assert {r[0] for r in _rows(pg).values()} == {"pending"}
    assert len(auth0.patches) == len(pg.tenants)
    _worker_pass(pg, auth0)
    assert {r[0] for r in _rows(pg).values()} == {"done"}
    assert len(auth0.patches) == len(pg.tenants)


def test_concurrent_workers_project_each_row_exactly_once(pg: SimpleNamespace) -> None:
    ids = _seed(pg, per_tenant=8)
    auth0 = FakeAuth0(delay=0.02)
    barrier = threading.Barrier(3)
    errors: list[BaseException] = []

    def work() -> None:
        try:
            barrier.wait()
            while _worker_pass(pg, auth0, batch_size=3):
                pass
        except BaseException as exc:  # pragma: no cover - reported below
            errors.append(exc)

    threads = [threading.Thread(target=work) for _ in range(3)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=60)
    assert not errors
    assert {r[0] for r in _rows(pg).values()} == {"done"}
    subjects = [s for s, _ in auth0.patches]
    assert len(subjects) == len(ids) == len(set(subjects))


def test_backlog_and_permanent_row_queries_run_on_the_worker_role(
    pg: SimpleNamespace,
) -> None:
    _seed(pg, per_tenant=2)
    with pg.su.begin() as conn:
        conn.execute(
            text(
                f"UPDATE {OUTBOX} SET attempt_count = 10, last_error_code = 'auth0_404'"
                " WHERE provider_subject = 'auth0|syn-b-1'"
            )
        )
    db = pg.worker_sessions()
    try:
        count, oldest = worker_main._query_backlog(db)
        permanent = worker_main._check_and_log_permanent_rows(db)
    finally:
        db.close()
    assert count == 2 * len(pg.tenants) and oldest is not None and oldest >= 0
    assert permanent == 1


def test_role_guard_accepts_the_worker_role_on_postgres(pg: SimpleNamespace) -> None:
    assert_restricted_worker_role(pg.worker_sessions)


@pytest.mark.parametrize("who", ["runtime", "owner"])
def test_role_guard_refuses_other_roles_on_postgres(
    pg: SimpleNamespace, who: str
) -> None:
    engine = pg.runtime_engine if who == "runtime" else pg.su
    match = "^unexpected_role$" if who == "runtime" else "elevated_role_attributes"
    with pytest.raises(WorkerRoleRefused, match=match):
        assert_restricted_worker_role(sessionmaker(bind=engine, future=True))


def test_run_worker_drains_then_stops_gracefully(pg: SimpleNamespace, caplog) -> None:
    ids = _seed(pg, per_tenant=2)
    auth0 = FakeAuth0()
    stop = threading.Event()
    config = {
        "version": "t",
        "poll_seconds": 1,
        "auth0_domain": "syn.example",
        "db_url_source": "AG_IDENTITY_DB_URL",
        "max_permanent_attempts": 10,
    }
    with (
        patch.object(worker_main, "_load_config", return_value=config),
        patch.object(worker_main, "get_auth0_config", return_value=object()),
        patch.object(worker_main, "Auth0ManagementClient", return_value=auth0),
        patch.object(
            worker_main, "get_identity_sessionmaker", return_value=pg.worker_sessions
        ),
        caplog.at_level(logging.INFO, logger="admin-gateway.identity.worker_main"),
    ):
        t = threading.Thread(
            target=worker_main.run_worker, kwargs={"_stop_event": stop}
        )
        t.start()
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline and len(auth0.patches) < len(ids):
            time.sleep(0.05)
        stop.set()
        t.join(timeout=15)
    assert not t.is_alive()
    assert {r[0] for r in _rows(pg).values()} == {"done"}
    assert "worker_main.stopped" in caplog.text
    assert "db_role_refused" not in caplog.text


def test_shutdown_mid_pass_leaves_no_row_stuck(pg: SimpleNamespace) -> None:
    # A pass interrupted before COMMIT (process killed during SIGTERM drain)
    # leaves rows claimable; the next worker finishes them.
    _seed(pg, per_tenant=2)
    conn = pg.worker.connect()
    tx = conn.begin()
    conn.execute(
        text(
            f"SELECT id FROM {OUTBOX} WHERE status IN ('pending','processing')"
            " FOR UPDATE SKIP LOCKED"
        )
    )
    conn.execute(text(f"UPDATE {OUTBOX} SET status = 'processing'"))
    tx.rollback()
    conn.close()
    _worker_pass(pg, FakeAuth0())
    assert {r[0] for r in _rows(pg).values()} == {"done"}


# ─────────────────────────────────────────────────────────────────────────────
# Non-regression: the runtime role stays tenant-isolated
# ─────────────────────────────────────────────────────────────────────────────


def test_runtime_role_still_sees_only_its_bound_tenant(pg: SimpleNamespace) -> None:
    _seed(pg, per_tenant=3)
    a = pg.tenants["A"]
    bound = pg.runtime_sql(
        f"SELECT count(*), count(DISTINCT tenant_id), min(tenant_id) FROM {OUTBOX}",
        tenant=a,
    )
    assert tuple(bound[0]) == (3, 1, a)
    unbound = pg.runtime_sql(f"SELECT count(*) FROM {OUTBOX}")
    assert unbound[0][0] == 0
    moved = pg.runtime_sql(
        f"UPDATE {OUTBOX} SET status = 'done' WHERE tenant_id <> :a", tenant=a, a=a
    )
    assert moved == []
    assert {r[0] for r in _rows(pg).values()} == {"pending"}


def test_worker_cannot_regrant_its_own_privileges(pg: SimpleNamespace) -> None:
    # No grant option: PostgreSQL warns and grants nothing.
    eng = create_engine(pg.worker_url, future=True, poolclass=NullPool)
    try:
        with eng.begin() as conn:
            conn.exec_driver_sql(f"GRANT SELECT ON {OUTBOX} TO PUBLIC")
            conn.exec_driver_sql(f"GRANT UPDATE (tenant_id) ON {OUTBOX} TO PUBLIC")
    except DBAPIError as exc:
        assert getattr(exc.orig, "sqlstate", None) == "42501"
    finally:
        eng.dispose()
    (n,) = pg.owner_sql(
        "SELECT count(*) FROM information_schema.role_column_grants"
        " WHERE table_name = :t AND grantee = 'PUBLIC'",
        t=OUTBOX,
    )
    assert n[0] == 0


def test_runtime_role_cannot_assume_the_worker_role(pg: SimpleNamespace) -> None:
    with pytest.raises(DBAPIError) as exc:
        pg.runtime_sql(f"SET ROLE {WORKER_DB_ROLE}")
    assert getattr(exc.value.orig, "sqlstate", None) == "42501"


# ─────────────────────────────────────────────────────────────────────────────
# Adversarial: every action must be refused to the worker role by PostgreSQL
# ─────────────────────────────────────────────────────────────────────────────

_ADVERSARIAL: dict[str, Callable[[SimpleNamespace], str]] = {
    "update_tenant_id": lambda pg: f"UPDATE {OUTBOX} SET tenant_id = 'syn-attacker'",
    "update_roles_escalation": lambda pg: (
        f"UPDATE {OUTBOX} SET roles = '[\"admin\"]'::jsonb"
    ),
    "update_provider_subject": lambda pg: (
        f"UPDATE {OUTBOX} SET provider_subject = 'auth0|attacker'"
    ),
    "update_projection_revision": lambda pg: (
        f"UPDATE {OUTBOX} SET projection_revision = 999999"
    ),
    "update_principal_id": lambda pg: (
        f"UPDATE {OUTBOX} SET principal_id = gen_random_uuid()"
    ),
    "insert_forged_row": lambda pg: (
        f"INSERT INTO {OUTBOX} (principal_id, membership_id, tenant_id, provider,"
        " provider_subject, roles, projection_revision) VALUES (gen_random_uuid(),"
        " 'm', 't', 'auth0', 'auth0|forged', '[\"admin\"]', 1)"
    ),
    "delete_rows": lambda pg: f"DELETE FROM {OUTBOX}",
    "truncate_outbox": lambda pg: f"TRUNCATE {OUTBOX}",
    "read_tenant_users": lambda pg: "SELECT count(*) FROM tenant_users",
    "read_governance_reports": lambda pg: "SELECT count(*) FROM governance_reports",
    "read_schema_migrations": lambda pg: "SELECT count(*) FROM schema_migrations",
    "write_role_assignments": lambda pg: (
        "UPDATE tenant_identity_role_assignments SET tenant_id = tenant_id"
    ),
    "create_table": lambda pg: "CREATE TABLE public.syn_worker_probe (i int)",
    "set_role_runtime": lambda pg: f"SET ROLE {pg.role}",
    "set_role_owner": lambda pg: f"SET ROLE {pg.su.url.username}",
    "disable_rls": lambda pg: f"ALTER TABLE {OUTBOX} DISABLE ROW LEVEL SECURITY",
    "no_force_rls": lambda pg: f"ALTER TABLE {OUTBOX} NO FORCE ROW LEVEL SECURITY",
    "drop_tenant_policy": lambda pg: (
        f"DROP POLICY identity_projection_outbox_tenant_isolation ON {OUTBOX}"
    ),
    "create_widening_policy": lambda pg: (
        f"CREATE POLICY syn_widen ON {OUTBOX} FOR ALL USING (true) WITH CHECK (true)"
    ),
    "grant_other_table_to_public": lambda pg: "GRANT SELECT ON tenant_users TO PUBLIC",
    "self_bypassrls": lambda pg: f"ALTER ROLE {WORKER_DB_ROLE} BYPASSRLS",
    "row_security_off_read": lambda pg: (
        f"SET row_security = off; SELECT count(*) FROM {OUTBOX}"
    ),
    "copy_to_program": lambda pg: f"COPY {OUTBOX} TO PROGRAM 'cat'",
    "read_server_file": lambda pg: "SELECT pg_read_file('postgresql.conf')",
}


@pytest.mark.parametrize("name", sorted(_ADVERSARIAL))
def test_worker_role_is_refused(pg: SimpleNamespace, name: str) -> None:
    _seed(pg, per_tenant=1)
    before = _rows(pg)
    eng = create_engine(pg.worker_url, future=True, poolclass=NullPool)
    try:
        with pytest.raises(DBAPIError) as exc:
            with eng.begin() as conn:
                for stmt in _ADVERSARIAL[name](pg).split("; "):
                    conn.exec_driver_sql(stmt)
    finally:
        eng.dispose()
    # insufficient_privilege, or must-be-owner / must-be-superuser variants
    assert getattr(exc.value.orig, "sqlstate", None) == "42501", name
    assert _rows(pg) == before  # nothing changed
