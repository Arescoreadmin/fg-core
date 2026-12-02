"""Database execution modes and the read-only restricted-runtime authority.

FG-PRODUCTION-RELEASE-AUTHORITY-001A (Stage A of the combined P0 program with
FG-RUNTIME-ELEVATED-CREDENTIALS-001).

``FG_DB_EXECUTION_MODE`` selects how a process may touch the schema:

``restricted``
    The application runtime. It performs **no** DDL: no ORM ``create_all``, no
    migration execution, no grants, no ledger writes and no elevated engine.
    It never reads ``FG_DB_MIGRATION_URL`` or ``DATABASE_URL`` (it only notes
    whether they are present) and never falls back to SQLite. At startup, and
    again from readiness at most every ``FG_SCHEMA_REVALIDATE_SECONDS``, it
    verifies read-only that the runtime role is restricted and that the
    migration ledger is compatible with this artifact; any failure is fatal in
    production and keeps readiness at 503 elsewhere.

``migrator``
    Reserved for the dedicated schema authority (``python -m
    api.schema_migrator``). An API process configured with it refuses to serve.

``legacy_boot`` (also the value when the variable is unset)
    TRANSITIONAL. The historical boot path (``api.db.init_db``) unchanged:
    ORM ``create_all`` and pending migrations on ``FG_DB_MIGRATION_URL`` at
    every API start. It is not release authority; a production-like process
    in this mode logs ``schema_authority.legacy_boot_ddl`` on every start.
    Removal criteria: FG-PRODUCTION-RELEASE-AUTHORITY-001B makes an unset or
    legacy mode a startup error in production once the migrator runs as its
    own deployment step and the API holds only the runtime credential.

Every error carries a stable ``code``; messages contain codes and migration
versions only, never URLs, role passwords or driver exception text.
"""

from __future__ import annotations

import logging
import os
import threading
import time
from dataclasses import dataclass, field
from typing import Mapping

from sqlalchemy import text
from sqlalchemy.engine import Engine

log = logging.getLogger("frostgate.schema_authority")

ENV_MODE = "FG_DB_EXECUTION_MODE"
MODE_RESTRICTED = "restricted"
MODE_MIGRATOR = "migrator"
MODE_LEGACY = "legacy_boot"
MODES: frozenset[str] = frozenset({MODE_RESTRICTED, MODE_MIGRATOR, MODE_LEGACY})

# Present-but-unused elevated database credentials. The restricted runtime
# never parses them; it reports their presence by name (report-only in Stage
# A) or refuses to start when FG_DB_REJECT_ELEVATED_CREDENTIALS is true.
ELEVATED_CREDENTIAL_VARS: tuple[str, ...] = ("FG_DB_MIGRATION_URL", "DATABASE_URL")
ENV_REJECT_ELEVATED = "FG_DB_REJECT_ELEVATED_CREDENTIALS"
ENV_REVALIDATE_SECONDS = "FG_SCHEMA_REVALIDATE_SECONDS"
DEFAULT_REVALIDATE_SECONDS = 60.0

_PROD_LIKE = frozenset({"prod", "production", "staging"})
_TRUE = frozenset({"1", "true", "yes", "on"})

# Objects the runtime cannot serve without even when the ledger is complete.
REQUIRED_OBJECTS: tuple[str, ...] = (
    "public.schema_migrations",
    "public.tenants",
    "public.tenant_credentials",
)


class SchemaAuthorityError(RuntimeError):
    """A fail-closed schema-authority decision with a stable, sanitized code."""

    def __init__(self, code: str, detail: str = "") -> None:
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {detail}" if detail else code)


def _env(env: Mapping[str, str] | None) -> Mapping[str, str]:
    return env if env is not None else os.environ


def resolve_execution_mode(env: Mapping[str, str] | None = None) -> str:
    """The configured mode; unset means legacy_boot; anything unknown fails closed."""
    raw = (_env(env).get(ENV_MODE) or "").strip().lower()
    if not raw:
        return MODE_LEGACY
    if raw not in MODES:
        raise SchemaAuthorityError("execution_mode_invalid")
    return raw


def is_prod_like(env: Mapping[str, str] | None = None) -> bool:
    return (_env(env).get("FG_ENV") or "").strip().lower() in _PROD_LIKE


def elevated_credentials_present(env: Mapping[str, str] | None = None) -> list[str]:
    """Names (never values) of elevated database credentials in the environment."""
    e = _env(env)
    return [name for name in ELEVATED_CREDENTIAL_VARS if (e.get(name) or "").strip()]


def report_execution_mode(mode: str, env: Mapping[str, str] | None = None) -> None:
    """Sanitized startup diagnostics: names and booleans only."""
    present = elevated_credentials_present(env)
    if mode == MODE_LEGACY and is_prod_like(env):
        log.warning(
            "schema_authority.legacy_boot_ddl mode=%s transitional=true"
            " release_authority=not_established elevated_credentials_present=%s",
            mode,
            ",".join(present) or "none",
        )
    else:
        log.info(
            "schema_authority.mode mode=%s elevated_credentials_present=%s",
            mode,
            ",".join(present) or "none",
        )


# ---------------------------------------------------------------------------
# Ledger compatibility (pure)
# ---------------------------------------------------------------------------

COMPATIBLE = "compatible"
SCHEMA_AHEAD = "schema_ahead"
SCHEMA_MISSING = "schema_missing"
REQUIRED_MIGRATION_MISSING = "required_migration_missing"
LEDGER_GAP = "ledger_gap"
LEDGER_INCONSISTENT = "ledger_inconsistent"
REQUIRED_OBJECT_MISSING = "required_object_missing"
SCHEMA_AHEAD_UNDECLARED = "schema_ahead_undeclared"


@dataclass(frozen=True)
class LedgerAnalysis:
    code: str
    artifact_head: str
    database_head: str | None
    missing: tuple[str, ...] = ()
    unknown: tuple[str, ...] = ()

    @property
    def runtime_compatible(self) -> bool:
        """The supported window: every migration this artifact knows is applied,
        and anything else in the ledger is strictly newer than this artifact
        (a newer schema after an application rollback; cf. the 0213 rollback
        boundary). Divergent or interleaved history is never compatible."""
        return self.code in (COMPATIBLE, SCHEMA_AHEAD)

    def summary(self) -> str:
        parts = [
            f"artifact_head={self.artifact_head}",
            f"database_head={self.database_head or 'none'}",
        ]
        if self.missing:
            parts.append(f"missing={','.join(self.missing[:5])}")
        if self.unknown:
            parts.append(f"unknown={','.join(self.unknown[:5])}")
        return " ".join(parts)


def analyze_ledger(expected: list[str], applied: set[str]) -> LedgerAnalysis:
    """Compare this artifact's migration versions with the database ledger."""
    if not expected:
        raise SchemaAuthorityError("artifact_has_no_migrations")
    exp = set(expected)
    head = max(exp)
    db_head = max(applied) if applied else None
    missing = tuple(sorted(exp - applied))
    unknown = tuple(sorted(applied - exp))
    if not applied:
        return LedgerAnalysis(SCHEMA_MISSING, head, None, missing, ())
    if any(u <= head for u in unknown):
        code = LEDGER_INCONSISTENT
    elif missing and (applied & exp) and min(missing) < max(applied & exp):
        code = LEDGER_GAP
    elif missing:
        code = REQUIRED_MIGRATION_MISSING
    elif unknown:
        code = SCHEMA_AHEAD
    else:
        code = COMPATIBLE
    return LedgerAnalysis(code, head, db_head, missing, unknown)


def artifact_versions() -> list[str]:
    from api.db_migrations import _load_migrations

    return [m.version for m in _load_migrations()]


def read_ledger(conn) -> set[str] | None:
    """Applied versions, or None when there is no ledger. Read-only."""
    if (
        conn.execute(text("SELECT to_regclass('public.schema_migrations')")).scalar()
        is None
    ):
        return None
    return {r[0] for r in conn.execute(text("SELECT version FROM schema_migrations"))}


def _ahead_declared_compatible(conn, analysis: LedgerAnalysis) -> bool:
    """FG-PRODUCTION-RELEASE-AUTHORITY-001B: a newer schema is accepted only
    when every version this artifact does not know is declared (by its own
    governed migration, in public.schema_compatibility) compatible with an
    artifact at this head. A numerically newer schema is not automatically
    safe."""
    if (
        conn.execute(text("SELECT to_regclass('public.schema_compatibility')")).scalar()
        is None
    ):
        return False
    rows = dict(
        conn.execute(
            text(
                "SELECT version, min_artifact_head FROM schema_compatibility WHERE version = ANY(:v)"
            ),
            {"v": list(analysis.unknown)},
        ).all()
    )
    return all(
        v in rows and rows[v] <= analysis.artifact_head for v in analysis.unknown
    )


def check_schema_compatibility(conn) -> LedgerAnalysis:
    applied = read_ledger(conn)
    analysis = analyze_ledger(artifact_versions(), applied or set())
    if analysis.code == SCHEMA_AHEAD and not _ahead_declared_compatible(conn, analysis):
        return LedgerAnalysis(
            SCHEMA_AHEAD_UNDECLARED,
            analysis.artifact_head,
            analysis.database_head,
            analysis.missing,
            analysis.unknown,
        )
    if analysis.runtime_compatible:
        for obj in REQUIRED_OBJECTS:
            if (
                conn.execute(text("SELECT to_regclass(:o)"), {"o": obj}).scalar()
                is None
            ):
                return LedgerAnalysis(
                    REQUIRED_OBJECT_MISSING,
                    analysis.artifact_head,
                    analysis.database_head,
                    (obj,),
                    analysis.unknown,
                )
    return analysis


# ---------------------------------------------------------------------------
# Runtime role (read-only catalog checks)
# ---------------------------------------------------------------------------

_ROLE_SQL = text(
    """
    SELECT r.rolsuper, r.rolbypassrls, r.rolcreaterole, r.rolcreatedb,
           has_database_privilege(current_user, current_database(), 'CREATE'),
           has_schema_privilege(current_user, 'public', 'CREATE'),
           (SELECT count(*) FROM pg_class c
              JOIN pg_namespace n ON n.oid = c.relnamespace
             WHERE n.nspname NOT IN ('pg_catalog', 'information_schema')
               AND n.nspname NOT LIKE 'pg\\_toast%'
               AND c.relkind IN ('r', 'p', 'v', 'm', 'S', 'f')
               AND pg_has_role(current_user, c.relowner, 'MEMBER')),
           (SELECT count(*) FROM pg_namespace n
             WHERE n.nspname NOT IN ('pg_catalog', 'information_schema')
               AND n.nspname NOT LIKE 'pg\\_%'
               AND pg_has_role(current_user, n.nspowner, 'MEMBER')),
           (SELECT count(*) FROM pg_roles o
             WHERE o.oid <> r.oid
               AND pg_has_role(current_user, o.oid, 'MEMBER')
               AND (o.rolsuper OR o.rolbypassrls OR o.rolcreaterole
                    OR o.rolcreatedb
                    OR EXISTS (SELECT 1 FROM pg_class c2
                                JOIN pg_namespace n2 ON n2.oid = c2.relnamespace
                               WHERE c2.relowner = o.oid
                                 AND n2.nspname NOT IN ('pg_catalog',
                                                        'information_schema'))))
      FROM pg_roles r
     WHERE r.rolname = current_user
    """
)

_ROLE_CODES: tuple[str, ...] = (
    "runtime_role_superuser",
    "runtime_role_bypassrls",
    "runtime_role_createrole",
    "runtime_role_createdb",
    "runtime_role_database_create",
    "runtime_role_schema_create",
    "runtime_role_owns_relations",
    "runtime_role_owns_schemas",
    "runtime_role_elevated_membership",
)


def runtime_role_violations(conn) -> list[str]:
    """Codes for every way the connected role exceeds the restricted shape:
    NOSUPERUSER, NOBYPASSRLS, NOCREATEROLE, NOCREATEDB, no CREATE on the
    database or on schema public, owns (or can SET ROLE to the owner of) no
    relation or schema, and is a member of no elevated or owning role."""
    row = conn.execute(_ROLE_SQL).one()
    return [code for code, bad in zip(_ROLE_CODES, row) if bool(bad)]


# ---------------------------------------------------------------------------
# Restricted runtime verification
# ---------------------------------------------------------------------------


@dataclass
class RestrictedRuntimeState:
    analysis: LedgerAnalysis
    checked_at: float
    elevated_present: list[str] = field(default_factory=list)


_STATE: RestrictedRuntimeState | None = None
_STATE_LOCK = threading.Lock()


def _sanitized_db_error(exc: BaseException) -> SchemaAuthorityError:
    orig = getattr(exc, "orig", None)
    sqlstate = getattr(orig, "sqlstate", None) or getattr(orig, "pgcode", None)
    name = type(orig).__name__ if orig is not None else type(exc).__name__
    return SchemaAuthorityError(
        "database_unavailable", f"{name}{f' sqlstate={sqlstate}' if sqlstate else ''}"
    )


def verify_restricted_runtime(
    engine: Engine, env: Mapping[str, str] | None = None
) -> RestrictedRuntimeState:
    """Read-only startup authority for the restricted runtime. Raises
    SchemaAuthorityError (stable code, sanitized detail) on any violation."""
    global _STATE
    if engine.dialect.name != "postgresql":
        raise SchemaAuthorityError("restricted_runtime_requires_postgres")
    present = elevated_credentials_present(env)
    if present and (_env(env).get(ENV_REJECT_ELEVATED) or "").strip().lower() in _TRUE:
        raise SchemaAuthorityError("elevated_credential_present", ",".join(present))
    from sqlalchemy.exc import DBAPIError

    try:
        with engine.connect() as conn:
            # The role is judged before anything else is read with it.
            violations = runtime_role_violations(conn)
            if violations:
                raise SchemaAuthorityError(
                    "runtime_role_not_restricted", ",".join(violations)
                )
            analysis = check_schema_compatibility(conn)
            conn.rollback()
    except SchemaAuthorityError:
        raise
    except DBAPIError as exc:
        raise _sanitized_db_error(exc) from None
    if not analysis.runtime_compatible:
        raise SchemaAuthorityError(
            "schema_incompatible", f"{analysis.code} {analysis.summary()}"
        )
    if present:
        log.warning(
            "schema_authority.elevated_credential_present mode=restricted"
            " names=%s enforcement=report_only",
            ",".join(present),
        )
    if analysis.code == SCHEMA_AHEAD:
        log.warning("schema_authority.schema_ahead %s", analysis.summary())
    state = RestrictedRuntimeState(analysis, time.monotonic(), present)
    with _STATE_LOCK:
        _STATE = state
    return state


def last_restricted_state() -> RestrictedRuntimeState | None:
    return _STATE


def reset_restricted_state() -> None:
    global _STATE
    with _STATE_LOCK:
        _STATE = None


def _revalidate_seconds(env: Mapping[str, str] | None) -> float:
    raw = (_env(env).get(ENV_REVALIDATE_SECONDS) or "").strip()
    try:
        value = float(raw) if raw else DEFAULT_REVALIDATE_SECONDS
    except ValueError:
        value = DEFAULT_REVALIDATE_SECONDS
    return min(max(value, 0.0), 3600.0)


def revalidate_restricted_runtime(
    engine: Engine, env: Mapping[str, str] | None = None
) -> str | None:
    """Readiness freshness model: reuse the last successful verification while
    it is younger than FG_SCHEMA_REVALIDATE_SECONDS (default 60 s, bounded to
    [0, 3600]); otherwise verify again (two catalog reads). Returns None when
    ready, else the stable failure code. A failure clears the cached state, so
    readiness never reports ready on stale evidence."""
    state = _STATE
    if state is not None and time.monotonic() - state.checked_at < _revalidate_seconds(
        env
    ):
        return None
    try:
        verify_restricted_runtime(engine, env)
    except SchemaAuthorityError as exc:
        reset_restricted_state()
        log.warning(
            "schema_authority.revalidation_failed code=%s detail=%s",
            exc.code,
            exc.detail,
        )
        return exc.code
    return None
