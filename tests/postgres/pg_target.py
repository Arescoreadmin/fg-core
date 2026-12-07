# tests/postgres/pg_target.py
"""Fail-closed target ownership for the tests/postgres lane.

FG-PG-TEST-TARGET-SAFETY-001. Once PostgreSQL tests are enabled, the fixtures
run destructive SQL (TRUNCATE ... CASCADE, DELETE, bootstrap DROP POLICY /
DROP TRIGGER). This module ensures that SQL reaches only a database the release
verification lane created and bound to its own run:

- The target comes only from FG_POSTGRES_DSN. There is no implicit localhost
  default and no FG_DB_URL fallback.
- FG_POSTGRES_EXPECT_PROJECT is required and must name a per-run
  ``fg-dbverify-<run>`` project.
- Ownership comes from the database-level setting that
  scripts/postgres/verification_target.sh stamps in the container it created
  and verified (``ALTER DATABASE ... SET fg.dbverify_project``). It is read from
  pg_db_role_setting, so a session ``SET``, ``RESET ALL`` or reused pooled
  connection cannot forge or erase it.
- The identity verified at session start (database, cluster system identifier,
  postmaster start time, owner) is pinned. It is re-verified on every pool
  checkout, and inside the same transaction immediately before the per-test
  cleanup. A replaced, restarted or re-bound target therefore fails before any
  destructive statement runs.

Messages never include the DSN or its credentials.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from sqlalchemy import event, text
from sqlalchemy.engine import Connection, Engine, URL, make_url

ENABLED_VALUES = frozenset({"1", "true", "yes", "on"})
SUPPORTED_DRIVERS = frozenset({"postgresql+psycopg"})
PROJECT_PATTERN = re.compile(r"fg-dbverify-[a-z0-9][a-z0-9-]*")
OWNER_SETTING = "fg.dbverify_project"
# libpq environment that silently redirects or reconfigures a connection.
LIBPQ_REDIRECTS = ("PGHOSTADDR", "PGSERVICE")

IDENTITY_SQL = (
    "SELECT current_database(),"
    " (SELECT system_identifier::text FROM pg_control_system()),"
    " pg_postmaster_start_time()::text,"
    " (SELECT s.setconfig FROM pg_db_role_setting s"
    " JOIN pg_database d ON d.oid = s.setdatabase"
    " WHERE d.datname = current_database() AND s.setrole = 0)"
)

CLEAN_STATE_SQL = (
    "RESET ALL",
    "SELECT set_config('app.tenant_id', '', true)",
    # TRUNCATE (not DELETE): append-only triggers block DELETE. CASCADE handles FKs.
    "TRUNCATE TABLE decision_evidence_artifacts, decisions, security_audit_log,"
    " policy_change_requests RESTART IDENTITY CASCADE",
)


class PgTargetRefused(RuntimeError):
    """The configured PostgreSQL test target is not provably this run's own."""


@dataclass(frozen=True)
class PgTarget:
    url: URL
    expected_project: str


@dataclass(frozen=True)
class PgIdentity:
    database: str
    system_identifier: str
    postmaster_start: str
    project: str


@dataclass(frozen=True)
class PgBinding:
    engine: Engine
    target: PgTarget
    pinned: PgIdentity


def pg_tests_enabled(env: Mapping[str, str]) -> bool:
    return env.get("FG_POSTGRES_TESTS", "").strip().lower() in ENABLED_VALUES


def _parse(raw: str, name: str) -> URL:
    try:
        return make_url(raw)
    except Exception:
        # The exception text can echo the DSN; never include it.
        raise PgTargetRefused(f"{name} is not a valid database URL") from None


def _target_key(url: URL) -> tuple[Any, ...]:
    return (url.host, url.port, url.database, url.username)


def resolve_target(env: Mapping[str, str]) -> PgTarget:
    raw = env.get("FG_POSTGRES_DSN", "").strip()
    if not raw:
        raise PgTargetRefused(
            "FG_POSTGRES_DSN is required when FG_POSTGRES_TESTS is enabled; "
            "there is no implicit or fallback target"
        )
    url = _parse(raw, "FG_POSTGRES_DSN")
    if url.drivername not in SUPPORTED_DRIVERS:
        raise PgTargetRefused(
            f"unsupported database driver {url.drivername!r} "
            f"(supported: {', '.join(sorted(SUPPORTED_DRIVERS))})"
        )
    if not url.host or any(c in url.host for c in ",/"):
        raise PgTargetRefused("FG_POSTGRES_DSN must name exactly one TCP host")
    if url.port is None:
        raise PgTargetRefused("FG_POSTGRES_DSN must name an explicit port")
    if not url.database:
        raise PgTargetRefused("FG_POSTGRES_DSN must name a database")
    if url.query:
        raise PgTargetRefused(
            "FG_POSTGRES_DSN query parameters are not allowed "
            "(they can redirect or reconfigure the connection)"
        )
    for name in LIBPQ_REDIRECTS:
        if env.get(name, "").strip():
            raise PgTargetRefused(f"{name} is set: ambiguous PostgreSQL test target")

    expected = env.get("FG_POSTGRES_EXPECT_PROJECT", "").strip()
    if not expected:
        raise PgTargetRefused(
            "FG_POSTGRES_EXPECT_PROJECT is required: the verification run "
            "that owns the target"
        )
    if not PROJECT_PATTERN.fullmatch(expected):
        raise PgTargetRefused(
            "FG_POSTGRES_EXPECT_PROJECT is not a per-run fg-dbverify-<run> project"
        )

    # Code under test reads FG_DB_URL. It must name the same target, or the
    # run would split across two databases.
    other = env.get("FG_DB_URL", "").strip()
    if other and _target_key(_parse(other, "FG_DB_URL")) != _target_key(url):
        raise PgTargetRefused(
            "FG_DB_URL names a different database than FG_POSTGRES_DSN: "
            "ambiguous PostgreSQL test target"
        )
    return PgTarget(url=url, expected_project=expected)


def identity_from_row(row: Sequence[Any] | None) -> PgIdentity:
    if row is None or len(row) != 4:
        raise PgTargetRefused("target identity cannot be established")
    database, sysid, started, setconfig = row
    if not database or sysid is None or started is None:
        raise PgTargetRefused("target identity cannot be established")
    project = ""
    if setconfig is not None:
        if isinstance(setconfig, str) or not all(
            isinstance(entry, str) for entry in setconfig
        ):
            raise PgTargetRefused("target ownership marker is malformed")
        prefix = OWNER_SETTING + "="
        values = [e[len(prefix) :] for e in setconfig if e.startswith(prefix)]
        if len(values) > 1:
            raise PgTargetRefused("target ownership marker is ambiguous")
        project = values[0] if values else ""
    return PgIdentity(
        database=str(database),
        system_identifier=str(sysid),
        postmaster_start=str(started),
        project=project,
    )


def read_identity(conn: Connection) -> PgIdentity:
    return identity_from_row(conn.execute(text(IDENTITY_SQL)).first())


def verify_identity(
    identity: PgIdentity, target: PgTarget, pinned: PgIdentity | None = None
) -> None:
    if identity.database != target.url.database:
        raise PgTargetRefused("connected database is not the one FG_POSTGRES_DSN names")
    if not identity.project:
        raise PgTargetRefused(
            f"target is not bound to verification run {target.expected_project!r}: "
            f"it carries no database-level ownership marker ({OWNER_SETTING})"
        )
    if identity.project != target.expected_project:
        raise PgTargetRefused(
            f"target is not bound to verification run {target.expected_project!r}"
        )
    if pinned is not None and identity != pinned:
        raise PgTargetRefused(
            "target identity changed after verification "
            "(cluster, restart or ownership differs)"
        )


def checkout_guard(target: PgTarget, pinned: PgIdentity) -> Callable[..., None]:
    """Pool checkout listener: re-verify every connection handed out."""

    def guard(dbapi_connection: Any, connection_record: Any, proxy: Any) -> None:
        cursor = dbapi_connection.cursor()
        try:
            cursor.execute(IDENTITY_SQL)
            row = cursor.fetchone()
        finally:
            cursor.close()
        dbapi_connection.rollback()
        verify_identity(identity_from_row(row), target, pinned)

    return guard


def open_binding(
    env: Mapping[str, str], engine_factory: Callable[..., Engine]
) -> PgBinding:
    """Resolve, connect, verify and pin the target. Destructive work is only
    possible through the returned binding."""
    target = resolve_target(env)
    engine = engine_factory(target.url, pool_pre_ping=True)
    try:
        with engine.connect() as conn:
            pinned = read_identity(conn)
        verify_identity(pinned, target)
        event.listen(engine.pool, "checkout", checkout_guard(target, pinned))
    except BaseException:
        engine.dispose()
        raise
    return PgBinding(engine=engine, target=target, pinned=pinned)


def guarded_clean_state(binding: PgBinding) -> None:
    """Per-test cleanup. Ownership is re-verified on the same connection and in
    the same transaction that runs the destructive statements."""
    with binding.engine.begin() as conn:
        verify_identity(read_identity(conn), binding.target, binding.pinned)
        for statement in CLEAN_STATE_SQL:
            conn.execute(text(statement))
