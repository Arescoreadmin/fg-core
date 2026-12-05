from __future__ import annotations

import contextlib
import importlib
import logging
import os
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from functools import lru_cache
from pathlib import Path
from typing import Any, Optional

from sqlalchemy import create_engine, event as sa_event, inspect, text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker

from api.config.paths import STATE_DIR  # required by tests (must appear in-source)

logger = logging.getLogger("frostgate")

# ---------------------------------------------------------------------
# SQLite path contract
# ---------------------------------------------------------------------


def _env_bool(name: str, default: bool = False) -> bool:
    v = os.getenv(name)
    if v is None:
        return default
    return str(v).strip().lower() in {"1", "true", "yes", "y", "on"}


def _resolve_sqlite_path(path: str | None = None) -> str:
    """
    Contract behavior:
    - explicit arg wins
    - env FG_SQLITE_PATH
    - prod/staging defaults to /var/lib/frostgate/state/frostgate.db
    - test defaults repo-local (Path.cwd()/fg-test.db)
    - dev defaults STATE_DIR/frostgate.db (STATE_DIR must be referenced)
    """
    if path and str(path).strip():
        return str(Path(path).expanduser())

    env_path = (os.getenv("FG_SQLITE_PATH") or "").strip() or (
        os.getenv("SQLITE_PATH") or ""
    ).strip()
    if env_path:
        return str(Path(env_path).expanduser())

    env = (os.getenv("FG_ENV") or "dev").strip().lower()
    if env in {"production", "prod", "staging"}:
        return "/var/lib/frostgate/state/frostgate.db"

    if env == "test":
        return str(Path.cwd() / "fg-test.db")

    # dev default uses STATE_DIR (tests look for this symbol in-source)
    return str(Path(STATE_DIR) / "frostgate.db")


def _sqlite_url(sqlite_path: str) -> str:
    p = Path(sqlite_path).expanduser()
    p.parent.mkdir(parents=True, exist_ok=True)
    return f"sqlite+pysqlite:///{p}"


def _db_migration_url() -> str | None:
    """Return FG_DB_MIGRATION_URL normalised to psycopg scheme, or None if unset.

    When set, the migrator uses this elevated credential (postgres superuser) for
    DDL while the runtime engine continues to use FG_DB_URL (restricted fg_app).
    """
    url = (os.getenv("FG_DB_MIGRATION_URL") or "").strip()
    if not url:
        return None
    if url.startswith("postgres://"):
        return "postgresql+psycopg://" + url[len("postgres://") :]
    if url.startswith("postgresql://"):
        return "postgresql+psycopg://" + url[len("postgresql://") :]
    return url


def _pg_quote_ident(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def _grant_runtime_role_access(mig_engine: "Engine", runtime_engine: "Engine") -> None:
    """Grant the runtime role (fg_app) access to objects created by the migration role.

    init_roles.sh sets ALTER DEFAULT PRIVILEGES FOR ROLE fg_app, which covers objects
    created by fg_app itself. When migrations run as the postgres superuser, those
    default privileges don't apply. This function issues blanket grants and sets
    default privileges for the migration role, ensuring the restricted runtime role
    can access every table, sequence, and function — both existing and future ones.
    """
    runtime_role = runtime_engine.url.username
    if not runtime_role:
        return
    _grant_runtime_role_access_to(mig_engine, runtime_role)


# Tables the runtime may read but never write, whatever the blanket grant
# below says (FG-PRODUCTION-RELEASE-AUTHORITY-001B): the migration ledger and
# the schema-compatibility declarations are written only by the migrator.
_RUNTIME_READ_ONLY_TABLES = ("schema_migrations", "schema_compatibility")


def _grant_runtime_role_access_to(mig_engine: Any, runtime_role: str) -> None:
    """The grants of _grant_runtime_role_access for a role named directly, so the
    dedicated migrator needs the runtime role's name but never its credential.
    ``mig_engine`` may be a Connection inside the caller's transaction."""
    from sqlalchemy.engine import Connection as _Connection

    if isinstance(mig_engine, _Connection):
        _grant_on(mig_engine, runtime_role)
        return
    with mig_engine.begin() as conn:
        _grant_on(conn, runtime_role)


def _grant_on(conn: Any, runtime_role: str) -> None:
    qr = _pg_quote_ident(runtime_role)
    mig_role = conn.exec_driver_sql("SELECT current_user").scalar()
    assert mig_role is not None, "current_user returned NULL"
    qm = _pg_quote_ident(mig_role)
    for stmt in (
        # Schema USAGE must come first — without it, all object-level grants
        # are unreachable and produce "permission denied for schema public".
        f"GRANT USAGE ON SCHEMA public TO {qr}",
        f"GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO {qr}",
        f"GRANT USAGE, SELECT, UPDATE ON ALL SEQUENCES IN SCHEMA public TO {qr}",
        f"GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA public TO {qr}",
        f"ALTER DEFAULT PRIVILEGES FOR ROLE {qm} IN SCHEMA public"
        f" GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO {qr}",
        f"ALTER DEFAULT PRIVILEGES FOR ROLE {qm} IN SCHEMA public"
        f" GRANT USAGE, SELECT, UPDATE ON SEQUENCES TO {qr}",
        f"ALTER DEFAULT PRIVILEGES FOR ROLE {qm} IN SCHEMA public"
        f" GRANT EXECUTE ON FUNCTIONS TO {qr}",
    ):
        conn.exec_driver_sql(stmt)
    for table in _RUNTIME_READ_ONLY_TABLES:
        if conn.execute(
            text("SELECT to_regclass(:t)"), {"t": f"public.{table}"}
        ).scalar():
            conn.exec_driver_sql(
                f"REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON public.{table} FROM {qr}"
            )


def _db_url(*, sqlite_path: Optional[str] = None) -> str:
    """
    Resolve SQLAlchemy URL.
    Explicit sqlite_path wins (used by tests/tools that must force sqlite);
    otherwise prefer FG_DB_URL when set.
    """
    if sqlite_path and str(sqlite_path).strip():
        return _sqlite_url(_resolve_sqlite_path(sqlite_path))

    db_url = (os.getenv("FG_DB_URL") or "").strip()
    if not db_url:
        from api.schema_authority import (
            MODE_RESTRICTED,
            SchemaAuthorityError,
            resolve_execution_mode,
        )

        # FG-PRODUCTION-RELEASE-AUTHORITY-001A: the restricted runtime has
        # exactly one database credential. It never falls back to SQLite, to
        # DATABASE_URL or to FG_DB_MIGRATION_URL.
        if resolve_execution_mode() == MODE_RESTRICTED:
            raise SchemaAuthorityError("runtime_credential_missing")
    if db_url:
        # psycopg3 requires postgresql+psycopg:// scheme; normalize bare URLs
        if db_url.startswith("postgres://"):
            db_url = "postgresql+psycopg://" + db_url[len("postgres://") :]
        elif db_url.startswith("postgresql://"):
            db_url = "postgresql+psycopg://" + db_url[len("postgresql://") :]
        return db_url

    resolved = _resolve_sqlite_path(sqlite_path)
    return _sqlite_url(resolved)


# ---------------------------------------------------------------------
# Engine + sessionmaker cache
# ---------------------------------------------------------------------

_ENGINE: Engine | None = None
_SessionLocal: sessionmaker | None = None


def reset_engine_cache() -> None:
    global _ENGINE, _SessionLocal
    if _ENGINE is not None:
        try:
            _ENGINE.dispose()
        except Exception:
            pass
    _ENGINE = None
    _SessionLocal = None


def dispose_engine_cache() -> None:
    """Close pool connections without clearing the engine reference.

    Use in fixture teardowns that need to prevent SQLAlchemy __del__ races
    but must leave _ENGINE and _SessionLocal intact so that fixture-less tests
    which call _sessionmaker() directly can inherit the last valid engine.
    """
    global _ENGINE
    if _ENGINE is not None:
        try:
            _ENGINE.dispose()
        except Exception:
            pass


def _register_test_sqlite_pragmas(engine: Engine) -> None:
    """Register a connect-time listener that applies test-only SQLite write pragmas.

    SAFETY CONTRACT:
    - Called ONLY when FG_ENV=test and dialect=sqlite.
    - PRAGMA synchronous=OFF disables fsync on writes — safe for ephemeral test
      databases, NEVER acceptable in production (data loss on crash/power failure).
    - This listener is idempotent: the engine is module-level cached, so the
      listener fires once per connection and is a no-op on reused pool connections.
    - No production code path calls this function; the FG_ENV guard is checked by
      get_engine() before calling here, not inside, so the guard is always enforced.

    Why synchronous=OFF matters for tests: SQLite's default FULL sync mode calls
    fsync() after every transaction, serializing 99 tables × one fsync each =
    ~14s per init_db() call. With synchronous=OFF the kernel buffer handles writes
    without fsync, dropping create_all() from ~14s to ~50ms.
    """

    @sa_event.listens_for(engine, "connect")
    def _set_test_pragmas(dbapi_conn, _connection_record):
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA synchronous=OFF")
        cur.close()


def get_engine(*, sqlite_path: Optional[str] = None) -> Engine:
    global _ENGINE, _SessionLocal
    if _ENGINE is not None:
        return _ENGINE

    url = _db_url(sqlite_path=sqlite_path)
    _ENGINE = create_engine(url, future=True, pool_pre_ping=True)
    _SessionLocal = sessionmaker(
        bind=_ENGINE, autocommit=False, autoflush=False, future=True
    )

    if url.startswith("sqlite"):
        logger.info("sqlite_db=%s", url.split("///", 1)[-1])
        env = (os.getenv("FG_ENV") or "").strip().lower()
        if env == "test":
            _register_test_sqlite_pragmas(_ENGINE)
    else:
        logger.info("db_url=%s", url.split("@", 1)[-1] if "@" in url else url)

    return _ENGINE


def get_sessionmaker(*, sqlite_path: Optional[str] = None) -> sessionmaker:
    global _SessionLocal
    if _SessionLocal is not None:
        return _SessionLocal
    get_engine(sqlite_path=sqlite_path)
    assert _SessionLocal is not None
    return _SessionLocal


# ---------------------------------------------------------------------
# Model import + Base resolution (deterministic)
# ---------------------------------------------------------------------


def _ensure_models_imported() -> None:
    """
    Import model module(s) so Base.metadata is populated.
    """
    importlib.import_module("api.db_models")
    importlib.import_module("api.db_models_cp_v2")
    importlib.import_module("api.db_models_monitoring")  # PR 93: monitoring run table
    importlib.import_module("api.db_models_alerting")  # PR 94: alerting tables
    importlib.import_module("api.db_models_simulation")  # PR 95: simulation run table
    importlib.import_module(
        "api.db_models_governance_report"
    )  # PR 98: governance reports
    importlib.import_module("api.db_models_timeline")  # PR 99: governance timeline
    importlib.import_module(
        "api.db_models_field_assessment"
    )  # PR 103: field assessment substrate
    importlib.import_module(
        "api.db_models_governance_assets"
    )  # PR 3.5: governance asset registry
    importlib.import_module(
        "api.db_models_governance_asset_candidates"
    )  # PR 4.5: asset candidates
    importlib.import_module(
        "api.db_models_governance_graph"
    )  # PR 5: governance topology graph
    importlib.import_module("api.db_models_drift")  # PR 5.5: drift detection
    importlib.import_module(
        "api.db_models_governance_workflows"
    )  # PR 6: governance workflow engine
    importlib.import_module(
        "api.db_models_governance_promotion"
    )  # PR 8: governance promotion record
    importlib.import_module(
        "api.db_models_questionnaire"
    )  # PR 26: NIST AI RMF questionnaire
    importlib.import_module("api.db_models_portal")  # C7: portal grant model
    importlib.import_module(
        "api.db_models_identity"
    )  # tenant identity policy foundation
    importlib.import_module(
        "api.db_models_governance_decision"
    )  # H14: governance decision ledger
    importlib.import_module(
        "api.db_models_verification_bundle"
    )  # PR 52: verification bundle
    importlib.import_module(
        "api.db_models_external_ai_risk"
    )  # PR 3: external AI risk register
    importlib.import_module(
        "api.db_models_ai_vendor_governance"
    )  # PR 4: AI vendor governance workflow engine
    importlib.import_module("api.db_models_trust_arc")  # P0-6A: trust arc persistence
    importlib.import_module(
        "api.db_models_tim"
    )  # P0-7: TIM trust snapshots + drift events
    importlib.import_module("api.db_models_qtb")  # P0-9: Quarterly Trust Briefs
    importlib.import_module("api.db_models_clm")  # P0-10: CLM
    importlib.import_module("api.db_models_cgct")  # P0-11: CGCT Control Tower
    importlib.import_module(
        "api.db_models_remediation"
    )  # PR 13.1: Remediation Management
    importlib.import_module(
        "api.db_models_portal_remediation"
    )  # PR 13.4: portal remediation
    importlib.import_module(
        "api.db_models_notifications"
    )  # PR 13.7: notification records
    importlib.import_module(
        "api.db_models_risk_acceptance"
    )  # PR 14.1: Risk Acceptance Governance
    importlib.import_module(
        "api.db_models_risk_governance"
    )  # PR 14.2: Risk Governance Engine
    importlib.import_module(
        "api.db_models_control_registry"
    )  # PR 14.3: Compensating Control Registry
    importlib.import_module(
        "api.db_models_governance_portal"
    )  # PR 14.4: Governance Portal Integration
    importlib.import_module(
        "api.db_models_governance_reporting"
    )  # PR 14.5: Governance Reporting & Attestation
    importlib.import_module(
        "api.db_models_evidence_authority"
    )  # PR 14.6.1: Canonical Evidence Authority
    importlib.import_module(
        "api.db_models_verification_authority"
    )  # PR 14.6.6: Verification Workflow Authority
    importlib.import_module(
        "api.db_models_evidence_freshness_authority"
    )  # PR 14.6.7: Evidence Freshness Authority
    importlib.import_module(
        "api.db_models_freshness_score_history"
    )  # PR 14.6.8: Freshness Score History
    importlib.import_module(
        "api.db_models_framework_authority"
    )  # PR 14.6.3/4: Framework Authority
    importlib.import_module(
        "api.db_models_timeline_authority"
    )  # PR 14.6.2: Timeline Authority
    importlib.import_module(
        "api.db_models_control_effectiveness"
    )  # PR 16.5: Control Effectiveness Engine
    importlib.import_module(
        "api.db_models_control_effectiveness_explainability"
    )  # PR 16.5.1: Explainability & Governance Action Engine
    importlib.import_module(
        "api.db_models_remediation_effectiveness"
    )  # PR 17.5: Remediation Effectiveness Analytics Authority
    importlib.import_module(
        "api.db_models_governance_chain"
    )  # PR 17.6: Canonical Governance Chain Authority
    importlib.import_module(
        "api.db_models_governance_learning"
    )  # PR 17.6B: Governance Learning Loop Authority
    importlib.import_module(
        "api.db_models_governance_adaptive_intelligence"
    )  # PR 17.6C: Governance Adaptive Intelligence Authority
    importlib.import_module(
        "api.db_models_governance_optimization"
    )  # PR 17.6D: Governance Optimization Engine
    importlib.import_module(
        "api.db_models_report_authority"
    )  # PR 18.1: Enterprise Assessment Report Authority
    importlib.import_module(
        "api.db_models_engagement_portal"
    )  # PR 18.2: Enterprise Engagement Portal Authority
    importlib.import_module(
        "api.db_models_remediation_authority"
    )  # PR 18.3: Enterprise Remediation Authority
    importlib.import_module(
        "api.db_models_governance_orchestration"
    )  # PR 18.4: Continuous Governance Orchestration Authority
    importlib.import_module(
        "api.db_models_governance_intelligence"
    )  # PR 18.5: Governance Intelligence Authority
    importlib.import_module(
        "api.db_models_actor_attribution"
    )  # PR 535: Enterprise Actor Attribution & Non-Repudiation
    importlib.import_module(
        "api.db_models_identity_assurance"
    )  # PR feat/identity-assurance-trust-engine
    importlib.import_module(
        "api.db_models_principal"
    )  # PR-AUTH-001: fg_principals + fg_external_identities
    importlib.import_module(
        "api.db_models_msp"
    )  # MSP-001: MSP designation + customer-approved service relationships


def _get_base():
    from api.db_models import Base  # noqa: F401 (explicit import by design)

    return Base


# ---------------------------------------------------------------------
# SQLite low-level schema enforcers (sqlite3 direct)
# ---------------------------------------------------------------------


def _sqlite_table_exists(con: sqlite3.Connection, name: str) -> bool:
    row = con.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name=?",
        (name,),
    ).fetchone()
    return row is not None


def _sqlite_cols(con: sqlite3.Connection, table: str) -> set[str]:
    return {r[1] for r in con.execute(f"PRAGMA table_info({table})").fetchall()}


def _sqlite_add_col_if_missing(
    con: sqlite3.Connection, table: str, col: str, decl: str
) -> None:
    cols = _sqlite_cols(con, table)
    if col not in cols:
        con.execute(f"ALTER TABLE {table} ADD COLUMN {col} {decl}")


def _ensure_connectors_sqlite(sqlite_path: str) -> None:
    """
    Ensure connector control-plane tables exist in sqlite (dev/test).
    """
    con = sqlite3.connect(sqlite_path)
    try:
        con.execute("PRAGMA journal_mode=WAL")
        con.execute("PRAGMA foreign_keys=ON")

        con.execute(
            """
            CREATE TABLE IF NOT EXISTS connectors_tenant_state (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                tenant_id TEXT NOT NULL,
                connector_id TEXT NOT NULL,
                enabled INTEGER NOT NULL DEFAULT 0,
                config_hash TEXT NOT NULL,
                last_success_at TEXT,
                last_error_code TEXT,
                failure_count INTEGER NOT NULL DEFAULT 0,
                updated_by TEXT NOT NULL DEFAULT 'unknown',
                updated_at TEXT DEFAULT CURRENT_TIMESTAMP,
                UNIQUE(tenant_id, connector_id)
            )
            """
        )
        con.execute(
            """
            CREATE TABLE IF NOT EXISTS connectors_credentials (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                tenant_id TEXT NOT NULL,
                connector_id TEXT NOT NULL,
                credential_id TEXT NOT NULL DEFAULT 'primary',
                principal_id TEXT NOT NULL,
                auth_mode TEXT NOT NULL,
                ciphertext TEXT NOT NULL,
                kek_version TEXT NOT NULL,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP,
                revoked_at TEXT
            )
            """
        )
        con.execute(
            """
            CREATE TABLE IF NOT EXISTS connectors_audit_ledger (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                tenant_id TEXT NOT NULL,
                connector_id TEXT NOT NULL,
                action TEXT NOT NULL,
                params_hash TEXT NOT NULL,
                actor TEXT NOT NULL,
                request_id TEXT NOT NULL DEFAULT '',
                created_at TEXT DEFAULT CURRENT_TIMESTAMP
            )
            """
        )

        # Backfill columns if older sqlite file exists.
        _sqlite_add_col_if_missing(
            con, "connectors_tenant_state", "last_success_at", "TEXT"
        )
        _sqlite_add_col_if_missing(
            con, "connectors_tenant_state", "last_error_code", "TEXT"
        )
        _sqlite_add_col_if_missing(
            con,
            "connectors_tenant_state",
            "failure_count",
            "INTEGER NOT NULL DEFAULT 0",
        )
        _sqlite_add_col_if_missing(
            con,
            "connectors_credentials",
            "credential_id",
            "TEXT NOT NULL DEFAULT 'primary'",
        )

        # -----------------------------------------------------------------
        # Idempotency table (dedicated, not audit ledger abuse)
        # -----------------------------------------------------------------
        con.execute(
            """
            CREATE TABLE IF NOT EXISTS connectors_idempotency (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                tenant_id TEXT NOT NULL,
                connector_id TEXT NOT NULL,
                action TEXT NOT NULL,
                idempotency_key TEXT NOT NULL,
                response_hash TEXT,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP,
                expires_at TEXT NOT NULL,
                UNIQUE(tenant_id, connector_id, action, idempotency_key)
            )
            """
        )
        con.executescript(
            """
            CREATE UNIQUE INDEX IF NOT EXISTS uq_connectors_idempotency_key
                ON connectors_idempotency (tenant_id, connector_id, action, idempotency_key);

            CREATE INDEX IF NOT EXISTS ix_connectors_idempotency_expiry
                ON connectors_idempotency (expires_at);
            """
        )

        con.commit()
    finally:
        con.close()


# ---------------------------------------------------------------------
# SQLite best-effort migration helpers (SQLAlchemy conn)
# ---------------------------------------------------------------------


def _sqlite_add_column_if_missing(conn, table: str, col: str, col_type: str) -> None:
    existing = {r[1] for r in conn.exec_driver_sql(f"PRAGMA table_info({table})")}
    if col not in existing:
        conn.exec_driver_sql(f"ALTER TABLE {table} ADD COLUMN {col} {col_type}")


def _auto_migrate_sqlite(engine: Engine) -> None:
    """
    Best-effort sqlite migrations for legacy test DBs. Keep bounded and safe.
    """
    with engine.begin() as conn:
        tables = {
            r[0]
            for r in conn.exec_driver_sql(
                "SELECT name FROM sqlite_master WHERE type='table'"
            )
        }

        # PR 57 — tenant RBAC: append-only role audit (idempotent)
        conn.exec_driver_sql(
            """
            CREATE TABLE IF NOT EXISTS tenant_role_audit (
                id                INTEGER PRIMARY KEY AUTOINCREMENT,
                event_id          TEXT    NOT NULL UNIQUE,
                tenant_id         TEXT    NOT NULL,
                actor_key_prefix  TEXT,
                action            TEXT    NOT NULL,
                target_key_prefix TEXT,
                role_name         TEXT,
                timestamp         TEXT    NOT NULL,
                success           INTEGER NOT NULL DEFAULT 1
            )
            """
        )
        conn.exec_driver_sql(
            "CREATE INDEX IF NOT EXISTS ix_tenant_role_audit_tenant_ts "
            "ON tenant_role_audit (tenant_id, timestamp)"
        )

        if "security_audit_log" in tables:
            _sqlite_add_column_if_missing(
                conn, "security_audit_log", "chain_id", "TEXT DEFAULT 'global'"
            )
            _sqlite_add_column_if_missing(
                conn, "security_audit_log", "prev_hash", "TEXT DEFAULT 'GENESIS'"
            )
            _sqlite_add_column_if_missing(
                conn, "security_audit_log", "entry_hash", "TEXT"
            )

        if "agent_enrollment_tokens" in tables:
            _sqlite_add_column_if_missing(
                conn, "agent_enrollment_tokens", "created_by", "TEXT DEFAULT 'unknown'"
            )
            _sqlite_add_column_if_missing(
                conn, "agent_enrollment_tokens", "reason", "TEXT DEFAULT 'unspecified'"
            )
            _sqlite_add_column_if_missing(
                conn, "agent_enrollment_tokens", "ticket", "TEXT"
            )

        if "agent_device_keys" in tables:
            _sqlite_add_column_if_missing(
                conn, "agent_device_keys", "hmac_secret_enc", "TEXT DEFAULT ''"
            )

        # Config control-plane tables
        conn.exec_driver_sql(
            """
            CREATE TABLE IF NOT EXISTS config_versions (
                id INTEGER PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                config_hash TEXT NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP NOT NULL,
                created_by TEXT,
                config_json JSON NOT NULL DEFAULT '{}',
                config_json_canonical TEXT NOT NULL,
                parent_hash TEXT,
                CONSTRAINT uq_config_versions_tenant_hash UNIQUE (tenant_id, config_hash)
            )
            """
        )
        conn.exec_driver_sql(
            """
            CREATE TABLE IF NOT EXISTS tenant_config_active (
                tenant_id TEXT PRIMARY KEY,
                active_config_hash TEXT NOT NULL,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP NOT NULL
            )
            """
        )

        if "decisions" in tables:
            _sqlite_add_column_if_missing(
                conn, "decisions", "config_hash", "TEXT DEFAULT 'legacy_config_hash'"
            )

            tenant_rows = conn.exec_driver_sql(
                "SELECT DISTINCT tenant_id FROM decisions WHERE tenant_id IS NOT NULL"
            ).fetchall()
            for row in tenant_rows:
                tenant_id = row[0]
                canonical = '{"legacy":true}'
                legacy_hash = "legacy_config_hash"
                conn.exec_driver_sql(
                    """
                    INSERT OR IGNORE INTO config_versions(
                        tenant_id, config_hash, created_by, config_json, config_json_canonical
                    ) VALUES (:tenant_id, :config_hash, 'migration', '{"legacy":true}', :canonical)
                    """,
                    {
                        "tenant_id": tenant_id,
                        "config_hash": legacy_hash,
                        "canonical": canonical,
                    },
                )
                conn.exec_driver_sql(
                    """
                    UPDATE decisions
                    SET config_hash = :config_hash
                    WHERE tenant_id = :tenant_id AND (config_hash IS NULL OR config_hash = '')
                    """,
                    {"tenant_id": tenant_id, "config_hash": legacy_hash},
                )
                conn.exec_driver_sql(
                    """
                    INSERT OR IGNORE INTO tenant_config_active(tenant_id, active_config_hash)
                    VALUES (:tenant_id, :config_hash)
                    """,
                    {"tenant_id": tenant_id, "config_hash": legacy_hash},
                )

            conn.exec_driver_sql(
                "CREATE INDEX IF NOT EXISTS ix_decisions_tenant_config_created ON decisions(tenant_id, config_hash, created_at)"
            )

        if "rag_documents" in tables:
            _sqlite_add_column_if_missing(conn, "rag_documents", "version_id", "TEXT")
            _sqlite_add_column_if_missing(conn, "rag_documents", "source_hash", "TEXT")
            _sqlite_add_column_if_missing(
                conn, "rag_documents", "normalized_source_hash", "TEXT"
            )
            _sqlite_add_column_if_missing(
                conn, "rag_documents", "version_number", "INTEGER NOT NULL DEFAULT 1"
            )
            _sqlite_add_column_if_missing(
                conn, "rag_documents", "is_current", "INTEGER NOT NULL DEFAULT 1"
            )
            _sqlite_add_column_if_missing(
                conn,
                "rag_documents",
                "ingestion_status",
                "TEXT NOT NULL DEFAULT 'indexed'",
            )
            _sqlite_add_column_if_missing(
                conn, "rag_documents", "quarantine_reason", "TEXT"
            )
            _sqlite_add_column_if_missing(
                conn, "rag_documents", "failure_reason", "TEXT"
            )
            _sqlite_add_column_if_missing(conn, "rag_documents", "indexed_at", "TEXT")
            _sqlite_add_column_if_missing(
                conn, "rag_documents", "superseded_at", "TEXT"
            )
            _sqlite_add_column_if_missing(
                conn, "rag_documents", "superseded_by_version_id", "TEXT"
            )
            conn.exec_driver_sql(
                "CREATE INDEX IF NOT EXISTS ix_rag_documents_tenant_source_hash "
                "ON rag_documents (tenant_id, corpus_id, source_hash)"
            )
            conn.exec_driver_sql(
                "CREATE INDEX IF NOT EXISTS ix_rag_documents_tenant_status "
                "ON rag_documents (tenant_id, corpus_id, ingestion_status, is_current)"
            )

        if "rag_chunks" in tables:
            _sqlite_add_column_if_missing(
                conn, "rag_chunks", "document_version_id", "TEXT"
            )
            _sqlite_add_column_if_missing(conn, "rag_chunks", "source_hash", "TEXT")
            _sqlite_add_column_if_missing(
                conn, "rag_chunks", "is_active", "INTEGER NOT NULL DEFAULT 1"
            )
            # PR 55 — PDF ingestion: page provenance columns
            _sqlite_add_column_if_missing(conn, "rag_chunks", "source_page", "INTEGER")
            _sqlite_add_column_if_missing(
                conn, "rag_chunks", "extraction_version", "TEXT"
            )
            conn.exec_driver_sql(
                "CREATE INDEX IF NOT EXISTS ix_rag_chunks_tenant_version_active "
                "ON rag_chunks (tenant_id, document_version_id, is_active)"
            )

        if "rag_documents" in tables:
            # PR 55 — PDF ingestion: content_type provenance column
            _sqlite_add_column_if_missing(conn, "rag_documents", "content_type", "TEXT")

        # PR 13.2 — Remediation Workflow Engine: add reason column to audit table
        if "remediation_task_audits" in tables:
            _sqlite_add_column_if_missing(
                conn, "remediation_task_audits", "reason", "TEXT"
            )

        # PR 13.3 — Remediation Ownership + SLA: 9 new columns on remediation_tasks
        if "remediation_tasks" in tables:
            _sqlite_add_column_if_missing(
                conn, "remediation_tasks", "assigned_user_id", "TEXT"
            )
            _sqlite_add_column_if_missing(
                conn, "remediation_tasks", "assigned_user_email", "TEXT"
            )
            _sqlite_add_column_if_missing(
                conn, "remediation_tasks", "assigned_display_name", "TEXT"
            )
            _sqlite_add_column_if_missing(
                conn, "remediation_tasks", "assigned_at", "DATETIME"
            )
            _sqlite_add_column_if_missing(
                conn, "remediation_tasks", "due_date", "DATETIME"
            )
            _sqlite_add_column_if_missing(
                conn, "remediation_tasks", "sla_target_days", "INTEGER"
            )
            _sqlite_add_column_if_missing(
                conn, "remediation_tasks", "sla_breach_at", "DATETIME"
            )
            # Backfill SLA fields for pre-existing rows (mirrors Postgres migration 0120)
            conn.exec_driver_sql(
                """
                UPDATE remediation_tasks
                SET sla_target_days = CASE priority
                    WHEN 'critical' THEN 14
                    WHEN 'high'     THEN 30
                    WHEN 'medium'   THEN 60
                    WHEN 'low'      THEN 90
                    ELSE NULL
                END
                WHERE sla_target_days IS NULL
                """
            )
            conn.exec_driver_sql(
                """
                UPDATE remediation_tasks
                SET sla_breach_at = datetime(
                    substr(created_at, 1, 19),
                    '+' || CAST(sla_target_days AS TEXT) || ' days'
                )
                WHERE sla_target_days IS NOT NULL AND sla_breach_at IS NULL
                """
            )
            _sqlite_add_column_if_missing(
                conn, "remediation_tasks", "ownership_reason", "TEXT"
            )
            _sqlite_add_column_if_missing(
                conn, "remediation_tasks", "last_assignment_change_at", "DATETIME"
            )

        # PR 13.4 — Portal Remediation: 3 new tables
        if "portal_remediation_comments" not in tables:
            conn.exec_driver_sql(
                """
                CREATE TABLE IF NOT EXISTS portal_remediation_comments (
                    id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL,
                    task_id TEXT NOT NULL, author TEXT NOT NULL,
                    body TEXT NOT NULL, is_edited INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL, updated_at TEXT NOT NULL
                )
                """
            )
            conn.exec_driver_sql(
                "CREATE INDEX IF NOT EXISTS ix_portal_comments_tenant_task "
                "ON portal_remediation_comments (tenant_id, task_id)"
            )
        if "portal_evidence_submissions" not in tables:
            conn.exec_driver_sql(
                """
                CREATE TABLE IF NOT EXISTS portal_evidence_submissions (
                    id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL,
                    task_id TEXT NOT NULL, filename TEXT NOT NULL,
                    content_type TEXT NOT NULL, sha256 TEXT NOT NULL,
                    submitted_by TEXT NOT NULL, submitted_at TEXT NOT NULL,
                    classification TEXT, description TEXT,
                    verification_state TEXT NOT NULL DEFAULT 'pending',
                    evidence_metadata TEXT NOT NULL DEFAULT '{}'
                )
                """
            )
            conn.exec_driver_sql(
                "CREATE INDEX IF NOT EXISTS ix_portal_evidence_tenant_task "
                "ON portal_evidence_submissions (tenant_id, task_id)"
            )
            conn.exec_driver_sql(
                "CREATE UNIQUE INDEX IF NOT EXISTS uq_portal_evidence_sha256 "
                "ON portal_evidence_submissions (tenant_id, task_id, sha256)"
            )
        if "portal_remediation_audit_events" not in tables:
            conn.exec_driver_sql(
                """
                CREATE TABLE IF NOT EXISTS portal_remediation_audit_events (
                    id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL,
                    task_id TEXT NOT NULL, event_type TEXT NOT NULL,
                    actor TEXT NOT NULL, event_at TEXT NOT NULL,
                    event_metadata TEXT NOT NULL DEFAULT '{}'
                )
                """
            )
            conn.exec_driver_sql(
                "CREATE INDEX IF NOT EXISTS ix_portal_audit_tenant_task "
                "ON portal_remediation_audit_events (tenant_id, task_id)"
            )

        # PR 13.7 — Notification records table
        if "notifications" not in tables:
            conn.exec_driver_sql(
                """
                CREATE TABLE IF NOT EXISTS notifications (
                    id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    task_id TEXT NOT NULL,
                    trigger_type TEXT NOT NULL,
                    channel TEXT NOT NULL DEFAULT 'email',
                    recipient TEXT NOT NULL,
                    subject TEXT,
                    delivery_status TEXT NOT NULL DEFAULT 'pending',
                    sent_at TEXT,
                    acknowledged_at TEXT,
                    failure_reason TEXT,
                    event_metadata TEXT NOT NULL DEFAULT '{}',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )
            conn.exec_driver_sql(
                "CREATE INDEX IF NOT EXISTS ix_notifications_tenant_task ON notifications (tenant_id, task_id)"
            )
            conn.exec_driver_sql(
                "CREATE INDEX IF NOT EXISTS ix_notifications_tenant_status ON notifications (tenant_id, delivery_status)"
            )
            conn.exec_driver_sql(
                "CREATE INDEX IF NOT EXISTS ix_notifications_trigger_type ON notifications (tenant_id, trigger_type)"
            )

        # (The rest of your large sqlite schema block continues unchanged)
        # NOTE: You pasted duplicated ai_policy_violations creation twice; leaving it as-is is sloppy.
        # If you want it fixed: remove the duplicate block.
        # For now, respecting your requested "add patches" directive.

        conn.exec_driver_sql(
            """
            CREATE TABLE IF NOT EXISTS enterprise_framework_catalog (
                framework_id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                version TEXT NOT NULL,
                metadata_json TEXT NOT NULL DEFAULT '{}',
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP NOT NULL
            )
            """
        )
        conn.exec_driver_sql(
            """
            CREATE TABLE IF NOT EXISTS enterprise_control_catalog (
                control_id TEXT PRIMARY KEY,
                domain TEXT NOT NULL,
                title TEXT NOT NULL,
                description TEXT NOT NULL,
                metadata_json TEXT NOT NULL DEFAULT '{}',
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP NOT NULL
            )
            """
        )
        conn.exec_driver_sql(
            """
            CREATE TABLE IF NOT EXISTS enterprise_control_crosswalk (
                crosswalk_id TEXT PRIMARY KEY,
                control_id TEXT NOT NULL,
                framework_id TEXT NOT NULL,
                framework_control_ref TEXT NOT NULL,
                mapping_strength TEXT NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP NOT NULL
            )
            """
        )
        conn.exec_driver_sql(
            """
            CREATE TABLE IF NOT EXISTS tenant_control_state (
                id INTEGER PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                control_id TEXT NOT NULL,
                status TEXT NOT NULL,
                note TEXT,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP NOT NULL,
                UNIQUE(tenant_id, control_id)
            )
            """
        )
        conn.exec_driver_sql(
            """
            CREATE TABLE IF NOT EXISTS evidence_anchor_records (
                id INTEGER PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                artifact_path TEXT NOT NULL,
                artifact_sha256 TEXT NOT NULL,
                anchored_at_utc TEXT NOT NULL,
                external_anchor_ref TEXT,
                immutable_retention BOOLEAN NOT NULL DEFAULT 1,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP NOT NULL
            )
            """
        )

        conn.exec_driver_sql(
            """
            CREATE TABLE IF NOT EXISTS ai_model_catalog (
                model_id TEXT PRIMARY KEY,
                provider TEXT NOT NULL,
                model_name TEXT NOT NULL,
                risk_tier TEXT NOT NULL,
                metadata_json TEXT NOT NULL DEFAULT '{}',
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP NOT NULL
            )
            """
        )
        conn.exec_driver_sql(
            """
            CREATE TABLE IF NOT EXISTS tenant_ai_policy (
                tenant_id TEXT PRIMARY KEY,
                max_prompt_chars INTEGER NOT NULL DEFAULT 2000,
                blocked_topics_json TEXT NOT NULL DEFAULT '[]',
                require_human_review BOOLEAN NOT NULL DEFAULT 1,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP NOT NULL
            )
            """
        )
        conn.exec_driver_sql(
            """
            CREATE TABLE IF NOT EXISTS ai_inference_records (
                id INTEGER PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                inference_id TEXT NOT NULL UNIQUE,
                model_id TEXT NOT NULL,
                prompt_sha256 TEXT NOT NULL,
                response_text TEXT NOT NULL,
                context_refs_json TEXT NOT NULL DEFAULT '[]',
                created_at_utc TEXT NOT NULL,
                output_sha256 TEXT NOT NULL DEFAULT '',
                retrieval_id TEXT NOT NULL DEFAULT 'rag:none',
                policy_result TEXT NOT NULL DEFAULT 'pass',
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP NOT NULL
            )
            """
        )
        conn.exec_driver_sql(
            """
            CREATE TABLE IF NOT EXISTS ai_governance_reviews (
                id INTEGER PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                review_id TEXT NOT NULL UNIQUE,
                inference_id TEXT NOT NULL,
                reviewer TEXT NOT NULL,
                decision TEXT NOT NULL,
                notes TEXT,
                created_at_utc TEXT NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP NOT NULL
            )
            """
        )
        conn.exec_driver_sql(
            """
            CREATE TABLE IF NOT EXISTS ai_device_registry (
                id INTEGER PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                device_id TEXT NOT NULL,
                enabled BOOLEAN NOT NULL DEFAULT 0,
                registered_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP NOT NULL,
                last_seen_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP NOT NULL,
                telemetry_json TEXT NOT NULL DEFAULT '{}',
                UNIQUE(tenant_id, device_id)
            )
            """
        )
        conn.exec_driver_sql(
            """
            CREATE TABLE IF NOT EXISTS ai_token_usage (
                id INTEGER PRIMARY KEY,
                usage_record_id TEXT NOT NULL UNIQUE,
                tenant_id TEXT NOT NULL,
                device_id TEXT NOT NULL,
                user_id TEXT,
                persona TEXT NOT NULL DEFAULT 'default',
                provider TEXT NOT NULL,
                model TEXT NOT NULL,
                prompt_tokens INTEGER NOT NULL DEFAULT 0,
                completion_tokens INTEGER NOT NULL DEFAULT 0,
                total_tokens INTEGER NOT NULL DEFAULT 0,
                usage_day TEXT NOT NULL,
                metering_mode TEXT NOT NULL DEFAULT 'unknown',
                estimation_mode TEXT NOT NULL DEFAULT 'estimated',
                request_hash TEXT NOT NULL,
                policy_hash TEXT NOT NULL,
                experience_hash TEXT NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP NOT NULL
            )
            """
        )
        conn.exec_driver_sql(
            "CREATE INDEX IF NOT EXISTS ix_ai_token_usage_tenant_day ON ai_token_usage(tenant_id, usage_day)"
        )
        conn.exec_driver_sql(
            "CREATE INDEX IF NOT EXISTS ix_ai_token_usage_tenant_device_day ON ai_token_usage(tenant_id, device_id, usage_day)"
        )
        conn.exec_driver_sql(
            "CREATE UNIQUE INDEX IF NOT EXISTS uq_ai_token_usage_record_id ON ai_token_usage(usage_record_id)"
        )
        conn.exec_driver_sql(
            """
            CREATE TABLE IF NOT EXISTS ai_quota_daily (
                id INTEGER PRIMARY KEY,
                quota_scope TEXT NOT NULL,
                tenant_id TEXT NOT NULL,
                device_id TEXT,
                usage_day TEXT NOT NULL,
                token_limit INTEGER NOT NULL DEFAULT 0,
                used_tokens INTEGER NOT NULL DEFAULT 0,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP NOT NULL,
                UNIQUE(quota_scope, usage_day)
            )
            """
        )
        conn.exec_driver_sql(
            "CREATE INDEX IF NOT EXISTS ix_ai_quota_daily_tenant_day ON ai_quota_daily(tenant_id, usage_day)"
        )

        if "ai_token_usage" in tables:
            _sqlite_add_column_if_missing(
                conn, "ai_token_usage", "usage_record_id", "TEXT"
            )
            _sqlite_add_column_if_missing(
                conn, "ai_token_usage", "metering_mode", "TEXT DEFAULT 'unknown'"
            )
            _sqlite_add_column_if_missing(
                conn, "ai_token_usage", "estimation_mode", "TEXT DEFAULT 'estimated'"
            )

        if "ai_inference_records" in tables:
            _sqlite_add_column_if_missing(
                conn, "ai_inference_records", "inference_id", "TEXT"
            )
            _sqlite_add_column_if_missing(
                conn, "ai_inference_records", "response_text", "TEXT DEFAULT ''"
            )
            _sqlite_add_column_if_missing(
                conn, "ai_inference_records", "context_refs_json", "TEXT DEFAULT '[]'"
            )
            _sqlite_add_column_if_missing(
                conn,
                "ai_inference_records",
                "created_at_utc",
                "TEXT DEFAULT '1970-01-01T00:00:00Z'",
            )
            _sqlite_add_column_if_missing(
                conn, "ai_inference_records", "output_sha256", "TEXT DEFAULT ''"
            )
            _sqlite_add_column_if_missing(
                conn, "ai_inference_records", "retrieval_id", "TEXT DEFAULT 'rag:none'"
            )
            conn.exec_driver_sql(
                "UPDATE ai_inference_records "
                "SET retrieval_id = 'rag:none' "
                "WHERE retrieval_id = 'stub'"
            )
            _sqlite_add_column_if_missing(
                conn, "ai_inference_records", "policy_result", "TEXT DEFAULT 'pass'"
            )

        if "ai_policy_violations" not in tables:
            conn.exec_driver_sql(
                """
                CREATE TABLE IF NOT EXISTS ai_policy_violations (
                    id INTEGER PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    violation_code TEXT NOT NULL,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP NOT NULL
                )
                """
            )
        conn.exec_driver_sql(
            """
            CREATE TABLE IF NOT EXISTS ai_policy_violations (
                id INTEGER PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                violation_code TEXT NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP NOT NULL
            )
            """
        )

        conn.exec_driver_sql(
            """
            CREATE TABLE IF NOT EXISTS evidence_runs (
                id TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                plane_id TEXT NOT NULL,
                artifact_type TEXT NOT NULL,
                artifact_path TEXT NOT NULL,
                artifact_sha256 TEXT NOT NULL,
                schema_version TEXT NOT NULL,
                git_sha TEXT NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP NOT NULL,
                status TEXT NOT NULL,
                summary_json TEXT NOT NULL DEFAULT '{}',
                retention_class TEXT NOT NULL DEFAULT 'hot',
                anchor_status TEXT NOT NULL DEFAULT 'none'
            )
            """
        )
        conn.exec_driver_sql(
            """
            CREATE TABLE IF NOT EXISTS retention_policies (
                id INTEGER PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                artifact_type TEXT NOT NULL,
                retention_days INTEGER NOT NULL,
                immutable_required BOOLEAN NOT NULL DEFAULT 1,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP NOT NULL,
                UNIQUE(tenant_id, artifact_type)
            )
            """
        )
        conn.exec_driver_sql(
            """
            CREATE TABLE IF NOT EXISTS audit_ledger (
                id INTEGER PRIMARY KEY,
                session_id TEXT NOT NULL,
                cycle_kind TEXT NOT NULL,
                timestamp_utc TEXT NOT NULL,
                invariant_id TEXT NOT NULL,
                decision TEXT NOT NULL,
                config_hash TEXT NOT NULL,
                policy_hash TEXT NOT NULL,
                git_commit TEXT NOT NULL,
                runtime_version TEXT NOT NULL,
                host_id TEXT NOT NULL,
                tenant_id TEXT NOT NULL DEFAULT 'unknown',
                sha256_engine_code_hash TEXT NOT NULL DEFAULT '',
                sha256_self_hash TEXT NOT NULL UNIQUE,
                previous_record_hash TEXT NOT NULL,
                signature TEXT NOT NULL,
                details_json JSON NOT NULL DEFAULT '{}',
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP NOT NULL
            )
            """
        )
        conn.exec_driver_sql(
            """
            CREATE TRIGGER IF NOT EXISTS audit_ledger_append_only_update
            BEFORE UPDATE ON audit_ledger
            BEGIN
                SELECT RAISE(ABORT, 'audit_ledger is append-only');
            END;
            """
        )

        conn.exec_driver_sql(
            """
            CREATE TRIGGER IF NOT EXISTS audit_ledger_append_only_delete
            BEFORE DELETE ON audit_ledger
            BEGIN
                SELECT RAISE(ABORT, 'audit_ledger is append-only');
            END;
            """
        )

        conn.exec_driver_sql(
            """
            CREATE TABLE IF NOT EXISTS compliance_requirements (
                id INTEGER PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                req_id TEXT NOT NULL,
                source TEXT NOT NULL,
                source_ref TEXT NOT NULL,
                title TEXT NOT NULL,
                description TEXT NOT NULL,
                severity TEXT NOT NULL,
                effective_date_utc TEXT NOT NULL,
                version TEXT NOT NULL,
                status TEXT NOT NULL,
                evidence_type TEXT NOT NULL,
                owner TEXT NOT NULL,
                source_name TEXT,
                source_version TEXT,
                published_at_utc TEXT,
                retrieved_at_utc TEXT,
                bundle_sha256 TEXT,
                tags_json JSON NOT NULL DEFAULT '[]',
                created_at_utc TEXT NOT NULL,
                previous_record_hash TEXT NOT NULL,
                record_hash TEXT NOT NULL UNIQUE,
                signature TEXT NOT NULL,
                key_id TEXT NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP NOT NULL
            )
            """
        )
        conn.exec_driver_sql(
            """
            CREATE TABLE IF NOT EXISTS compliance_findings (
                id INTEGER PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                finding_id TEXT NOT NULL,
                req_ids_json JSON NOT NULL DEFAULT '[]',
                title TEXT NOT NULL,
                details TEXT NOT NULL,
                severity TEXT NOT NULL,
                status TEXT NOT NULL,
                waiver_json JSON,
                detected_at_utc TEXT NOT NULL,
                evidence_refs_json JSON NOT NULL DEFAULT '[]',
                created_at_utc TEXT NOT NULL,
                previous_record_hash TEXT NOT NULL,
                record_hash TEXT NOT NULL UNIQUE,
                signature TEXT NOT NULL,
                key_id TEXT NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP NOT NULL
            )
            """
        )
        conn.exec_driver_sql(
            """
            CREATE TABLE IF NOT EXISTS compliance_snapshots (
                id INTEGER PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                snapshot_id TEXT NOT NULL UNIQUE,
                summary_json JSON NOT NULL DEFAULT '{}',
                created_at_utc TEXT NOT NULL,
                previous_record_hash TEXT NOT NULL,
                record_hash TEXT NOT NULL UNIQUE,
                signature TEXT NOT NULL,
                key_id TEXT NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP NOT NULL
            )
            """
        )
        conn.exec_driver_sql(
            """
            CREATE TABLE IF NOT EXISTS audit_exam_sessions (
                id INTEGER PRIMARY KEY,
                exam_id TEXT NOT NULL UNIQUE,
                tenant_id TEXT NOT NULL,
                name TEXT NOT NULL,
                window_start_utc TEXT NOT NULL,
                window_end_utc TEXT NOT NULL,
                created_at_utc TEXT NOT NULL,
                export_path TEXT,
                reproduce_json JSON,
                previous_record_hash TEXT NOT NULL DEFAULT 'GENESIS',
                record_hash TEXT NOT NULL UNIQUE DEFAULT '',
                signature TEXT NOT NULL DEFAULT '',
                key_id TEXT NOT NULL DEFAULT ''
            )
            """
        )
        conn.exec_driver_sql(
            """
            CREATE TABLE IF NOT EXISTS compliance_requirement_updates (
                id INTEGER PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                update_id TEXT NOT NULL UNIQUE,
                source_name TEXT NOT NULL,
                source_version TEXT NOT NULL,
                published_at_utc TEXT NOT NULL,
                retrieved_at_utc TEXT NOT NULL,
                bundle_sha256 TEXT NOT NULL,
                status TEXT NOT NULL,
                diff_json JSON NOT NULL DEFAULT '{}',
                previous_record_hash TEXT NOT NULL,
                record_hash TEXT NOT NULL UNIQUE,
                signature TEXT NOT NULL,
                key_id TEXT NOT NULL,
                created_at_utc TEXT NOT NULL
            )
            """
        )
        for table in (
            "compliance_requirements",
            "compliance_findings",
            "compliance_snapshots",
            "audit_exam_sessions",
            "compliance_requirement_updates",
        ):
            conn.exec_driver_sql(
                f"""
                CREATE TRIGGER IF NOT EXISTS {table}_append_only_update
                BEFORE UPDATE ON {table}
                BEGIN
                    SELECT RAISE(ABORT, '{table} is append-only');
                END;
                """
            )
            conn.exec_driver_sql(
                f"""
                CREATE TRIGGER IF NOT EXISTS {table}_append_only_delete
                BEFORE DELETE ON {table}
                BEGIN
                    SELECT RAISE(ABORT, '{table} is append-only');
                END;
                """
            )

        # -----------------------------------------------------------------
        # RAG corpus persistence tables (PR 14)
        # SQLite uses TEXT for metadata (JSONB not supported); the service
        # layer serialises/deserialises JSON explicitly.
        # -----------------------------------------------------------------
        conn.exec_driver_sql(
            """
            CREATE TABLE IF NOT EXISTS rag_corpora (
                corpus_id   TEXT NOT NULL PRIMARY KEY,
                tenant_id   TEXT NOT NULL,
                name        TEXT NOT NULL,
                description TEXT,
                metadata    TEXT,
                created_at  TEXT NOT NULL,
                updated_at  TEXT NOT NULL
            )
            """
        )
        conn.exec_driver_sql(
            "CREATE INDEX IF NOT EXISTS ix_rag_corpora_tenant_corpus "
            "ON rag_corpora (tenant_id, corpus_id)"
        )
        conn.exec_driver_sql(
            """
            CREATE TABLE IF NOT EXISTS rag_documents (
                document_id TEXT NOT NULL PRIMARY KEY,
                corpus_id   TEXT NOT NULL REFERENCES rag_corpora (corpus_id),
                tenant_id   TEXT NOT NULL,
                title       TEXT NOT NULL,
                source      TEXT,
                metadata    TEXT,
                created_at  TEXT NOT NULL,
                updated_at  TEXT NOT NULL,
                version_id  TEXT,
                source_hash TEXT,
                normalized_source_hash TEXT,
                version_number INTEGER NOT NULL DEFAULT 1,
                is_current INTEGER NOT NULL DEFAULT 1,
                ingestion_status TEXT NOT NULL DEFAULT 'indexed',
                quarantine_reason TEXT,
                failure_reason TEXT,
                indexed_at TEXT,
                superseded_at TEXT,
                superseded_by_version_id TEXT,
                content_type TEXT
            )
            """
        )
        conn.exec_driver_sql(
            "CREATE INDEX IF NOT EXISTS ix_rag_documents_tenant_corpus "
            "ON rag_documents (tenant_id, corpus_id)"
        )
        conn.exec_driver_sql(
            "CREATE INDEX IF NOT EXISTS ix_rag_documents_tenant_document "
            "ON rag_documents (tenant_id, document_id)"
        )
        conn.exec_driver_sql(
            """
            CREATE TABLE IF NOT EXISTS rag_chunks (
                chunk_id        TEXT    NOT NULL PRIMARY KEY,
                document_id     TEXT    NOT NULL REFERENCES rag_documents (document_id),
                corpus_id       TEXT    NOT NULL,
                tenant_id       TEXT    NOT NULL,
                text            TEXT    NOT NULL,
                ordinal         INTEGER NOT NULL,
                metadata        TEXT,
                created_at      TEXT    NOT NULL,
                content_hash    TEXT,
                embedding_state TEXT    NOT NULL DEFAULT 'pending'
                    CHECK (embedding_state IN ('pending','processing','completed','failed','skipped')),
                document_version_id TEXT,
                source_hash TEXT,
                is_active INTEGER NOT NULL DEFAULT 1,
                source_page INTEGER,
                extraction_version TEXT
            )
            """
        )
        conn.exec_driver_sql(
            "CREATE INDEX IF NOT EXISTS ix_rag_chunks_tenant_corpus "
            "ON rag_chunks (tenant_id, corpus_id)"
        )
        conn.exec_driver_sql(
            "CREATE INDEX IF NOT EXISTS ix_rag_chunks_tenant_document "
            "ON rag_chunks (tenant_id, document_id)"
        )
        conn.exec_driver_sql(
            "CREATE INDEX IF NOT EXISTS ix_rag_chunks_pending_embedding "
            "ON rag_chunks (tenant_id, created_at) "
            "WHERE embedding_state IN ('pending', 'failed')"
        )

        # PR 53 — Provider Governance + Retrieval Evaluation Foundation
        conn.exec_driver_sql(
            """
            CREATE TABLE IF NOT EXISTS provider_governance_records (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                tenant_id TEXT NOT NULL,
                provider_id TEXT NOT NULL,
                operational_state TEXT NOT NULL DEFAULT 'healthy',
                governance_state TEXT NOT NULL DEFAULT 'approved',
                trust_classification TEXT NOT NULL DEFAULT 'unknown',
                routing_eligible INTEGER NOT NULL DEFAULT 1,
                failover_eligible INTEGER NOT NULL DEFAULT 0,
                restrictions_json TEXT NOT NULL DEFAULT '[]',
                blocked_at TIMESTAMP,
                block_reason TEXT,
                policy_version INTEGER NOT NULL DEFAULT 1,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP NOT NULL,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP NOT NULL,
                UNIQUE(tenant_id, provider_id)
            )
            """
        )
        conn.exec_driver_sql(
            "CREATE INDEX IF NOT EXISTS ix_provider_governance_tenant_provider "
            "ON provider_governance_records (tenant_id, provider_id)"
        )
        conn.exec_driver_sql(
            "CREATE INDEX IF NOT EXISTS ix_provider_governance_tenant_opstate "
            "ON provider_governance_records (tenant_id, operational_state)"
        )
        conn.exec_driver_sql(
            """
            CREATE TABLE IF NOT EXISTS retrieval_evaluation_runs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                tenant_id TEXT NOT NULL,
                run_ref TEXT NOT NULL,
                corpus_id TEXT,
                status TEXT NOT NULL DEFAULT 'pending',
                started_at TIMESTAMP,
                completed_at TIMESTAMP,
                query_count INTEGER NOT NULL DEFAULT 0,
                relevance_indicators_json TEXT NOT NULL DEFAULT '{}',
                coverage_indicators_json TEXT NOT NULL DEFAULT '{}',
                correctness_indicators_json TEXT NOT NULL DEFAULT '{}',
                evaluator_ref TEXT,
                evaluation_metadata_json TEXT NOT NULL DEFAULT '{}',
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP NOT NULL,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP NOT NULL,
                UNIQUE(tenant_id, run_ref)
            )
            """
        )
        conn.exec_driver_sql(
            "CREATE INDEX IF NOT EXISTS ix_retrieval_eval_tenant_run "
            "ON retrieval_evaluation_runs (tenant_id, run_ref)"
        )
        conn.exec_driver_sql(
            "CREATE INDEX IF NOT EXISTS ix_retrieval_eval_tenant_status "
            "ON retrieval_evaluation_runs (tenant_id, status)"
        )
        conn.exec_driver_sql(
            "CREATE INDEX IF NOT EXISTS ix_retrieval_eval_tenant_corpus "
            "ON retrieval_evaluation_runs (tenant_id, corpus_id)"
        )

        # PR 54 — Evaluation Lab UI
        conn.exec_driver_sql(
            """
            CREATE TABLE IF NOT EXISTS evaluation_query_sets (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                tenant_id TEXT NOT NULL,
                set_ref TEXT NOT NULL,
                name TEXT NOT NULL,
                corpus_id TEXT,
                description TEXT,
                operator_notes_json TEXT NOT NULL DEFAULT '[]',
                export_safe_metadata_json TEXT NOT NULL DEFAULT '{}',
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP NOT NULL,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP NOT NULL,
                UNIQUE(tenant_id, set_ref)
            )
            """
        )
        conn.exec_driver_sql(
            "CREATE INDEX IF NOT EXISTS ix_eval_query_set_tenant_ref "
            "ON evaluation_query_sets (tenant_id, set_ref)"
        )
        conn.exec_driver_sql(
            "CREATE INDEX IF NOT EXISTS ix_eval_query_set_tenant_corpus "
            "ON evaluation_query_sets (tenant_id, corpus_id)"
        )
        conn.exec_driver_sql(
            """
            CREATE TABLE IF NOT EXISTS evaluation_query_items (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                tenant_id TEXT NOT NULL,
                set_ref TEXT NOT NULL,
                item_ref TEXT NOT NULL,
                query_category TEXT,
                expected_source_ids_json TEXT NOT NULL DEFAULT '[]',
                expected_chunk_ids_json TEXT NOT NULL DEFAULT '[]',
                expected_source_hashes_json TEXT NOT NULL DEFAULT '[]',
                expected_provenance_ids_json TEXT NOT NULL DEFAULT '[]',
                retrieval_expectations_json TEXT NOT NULL DEFAULT '{}',
                operator_notes TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP NOT NULL,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP NOT NULL,
                UNIQUE(tenant_id, set_ref, item_ref)
            )
            """
        )
        conn.exec_driver_sql(
            "CREATE INDEX IF NOT EXISTS ix_eval_query_item_tenant_set "
            "ON evaluation_query_items (tenant_id, set_ref)"
        )
        conn.exec_driver_sql(
            "CREATE INDEX IF NOT EXISTS ix_eval_query_item_tenant_ref "
            "ON evaluation_query_items (tenant_id, item_ref)"
        )

        # PR 104 — status simplification + client access code
        if "fa_engagements" in tables:
            _sqlite_add_column_if_missing(
                conn, "fa_engagements", "client_access_code", "TEXT"
            )

        # Sprint 3 — soft-delete + edit history for field observations
        if "fa_field_observations" in tables:
            _sqlite_add_column_if_missing(
                conn, "fa_field_observations", "updated_at", "TEXT"
            )
            _sqlite_add_column_if_missing(
                conn, "fa_field_observations", "deleted_at", "TEXT"
            )

        # Migration 0102 — identity approval workflow + governance snapshots
        if "tenant_invitations" in tables:
            _sqlite_add_column_if_missing(
                conn,
                "tenant_invitations",
                "approval_required",
                "INTEGER NOT NULL DEFAULT 0",
            )
            _sqlite_add_column_if_missing(
                conn,
                "tenant_invitations",
                "approval_state",
                "TEXT NOT NULL DEFAULT 'not_required'",
            )
            _sqlite_add_column_if_missing(
                conn, "tenant_invitations", "approval_reason", "TEXT"
            )

        conn.exec_driver_sql(
            """
            CREATE TABLE IF NOT EXISTS tenant_identity_governance_snapshots (
                id          TEXT PRIMARY KEY,
                tenant_id   TEXT NOT NULL,
                score       INTEGER NOT NULL,
                max_score   INTEGER NOT NULL,
                percent     REAL NOT NULL,
                grade       TEXT NOT NULL,
                dimensions  TEXT NOT NULL DEFAULT '{}',
                created_at  TEXT NOT NULL
            )
            """
        )
        conn.exec_driver_sql(
            "CREATE INDEX IF NOT EXISTS ix_tig_snapshots_tenant_created "
            "ON tenant_identity_governance_snapshots (tenant_id, created_at)"
        )

        conn.exec_driver_sql(
            """
            CREATE TABLE IF NOT EXISTS tenant_identity_governance_actions (
                id                  TEXT PRIMARY KEY,
                tenant_id           TEXT NOT NULL,
                dimension           TEXT NOT NULL,
                action_state        TEXT NOT NULL,
                actor_id            TEXT,
                actor_email         TEXT,
                actor_role          TEXT,
                reason              TEXT,
                outcome             TEXT,
                deferred_until      TEXT,
                snapshot_id         TEXT,
                previous_action_id  TEXT,
                created_at          TEXT NOT NULL
            )
            """
        )
        conn.exec_driver_sql(
            "CREATE INDEX IF NOT EXISTS ix_tiga_tenant_dim "
            "ON tenant_identity_governance_actions (tenant_id, dimension, created_at)"
        )

        for table in ("control_framework_mapping_audits",):
            conn.exec_driver_sql(
                f"""
                CREATE TRIGGER IF NOT EXISTS {table}_append_only_update
                BEFORE UPDATE ON {table}
                BEGIN
                    SELECT RAISE(ABORT, '{table} is append-only');
                END;
                """
            )
            conn.exec_driver_sql(
                f"""
                CREATE TRIGGER IF NOT EXISTS {table}_append_only_delete
                BEFORE DELETE ON {table}
                BEGIN
                    SELECT RAISE(ABORT, '{table} is append-only');
                END;
                """
            )

        # PR 14.6.2 P1: Timeline Authority — add new columns if missing
        for col, decl in (
            ("authority_level", "TEXT NOT NULL DEFAULT 'SYSTEM'"),
            ("signature_algorithm", "TEXT NOT NULL DEFAULT ''"),
            ("signature_value", "TEXT NOT NULL DEFAULT ''"),
            ("signed_at", "TEXT"),
            ("external_reference", "TEXT NOT NULL DEFAULT ''"),
            ("external_reference_type", "TEXT NOT NULL DEFAULT ''"),
            ("origin_system", "TEXT NOT NULL DEFAULT ''"),
            ("origin_tenant", "TEXT NOT NULL DEFAULT ''"),
            ("origin_event_id", "TEXT NOT NULL DEFAULT ''"),
        ):
            _sqlite_add_column_if_missing(conn, "fa_timeline_events", col, decl)

        # PR 14.6.2: Timeline Authority - fa_timeline_events append-only triggers
        for table in ("fa_timeline_events",):
            conn.exec_driver_sql(
                f"""
                CREATE TRIGGER IF NOT EXISTS {table}_append_only_update
                BEFORE UPDATE ON {table}
                BEGIN
                    SELECT RAISE(ABORT, '{table} is append-only');
                END;
                """
            )
            conn.exec_driver_sql(
                f"""
                CREATE TRIGGER IF NOT EXISTS {table}_append_only_delete
                BEFORE DELETE ON {table}
                BEGIN
                    SELECT RAISE(ABORT, '{table} is append-only');
                END;
                """
            )

        # R7/R4 — canonical tenant + credential authority tables.
        # These tables exist only in Postgres migrations 0156/0159 and are NOT
        # in any ORM model, so Base.metadata.create_all() does NOT create them
        # for SQLite test databases.  Adding them here ensures every SQLite DB
        # initialised by init_db() (including all build_app fixture DBs) has
        # the tables required by TenantRepository and CredentialAuthority.
        conn.exec_driver_sql(
            """
            CREATE TABLE IF NOT EXISTS tenants (
                tenant_id           VARCHAR(128) PRIMARY KEY,
                display_name        TEXT         NOT NULL DEFAULT '',
                lifecycle_state     VARCHAR(32)  NOT NULL DEFAULT 'active',
                tenant_kind         VARCHAR(32)  NOT NULL DEFAULT 'customer',
                created_at          TEXT,
                updated_at          TEXT,
                created_by          TEXT,
                metadata            TEXT         NOT NULL DEFAULT '{}',
                canonical_version   INTEGER      NOT NULL DEFAULT 1,
                last_reconciled_at  TEXT,
                archived_at         TEXT,
                migration_source    TEXT,
                migration_version   TEXT
            )
            """
        )
        # Legacy sqlite test DBs may already have the tenants table without
        # tenant_kind; add it defensively so TenantRepository.get() succeeds
        # (mirrors Postgres migration 0166).
        _sqlite_add_column_if_missing(
            conn, "tenants", "tenant_kind", "VARCHAR(32) NOT NULL DEFAULT 'customer'"
        )
        conn.exec_driver_sql(
            "CREATE INDEX IF NOT EXISTS ix_tenants_lifecycle_state "
            "ON tenants (lifecycle_state)"
        )
        conn.exec_driver_sql(
            """
            CREATE TABLE IF NOT EXISTS credential_slots (
                tenant_id           VARCHAR(128) NOT NULL,
                credential_type     VARCHAR(64)  NOT NULL,
                credential_slot     VARCHAR(128) NOT NULL,
                current_generation  INTEGER      NOT NULL DEFAULT 0,
                rotation_policy     VARCHAR(32)  NOT NULL DEFAULT 'immediate',
                max_overlap_count   INTEGER      NOT NULL DEFAULT 1,
                created_at          TEXT,
                updated_at          TEXT,
                PRIMARY KEY (tenant_id, credential_type, credential_slot)
            )
            """
        )
        conn.exec_driver_sql(
            """
            CREATE TABLE IF NOT EXISTS tenant_credentials (
                credential_id               VARCHAR(64)  NOT NULL PRIMARY KEY,
                tenant_id                   VARCHAR(128) NOT NULL,
                credential_type             VARCHAR(64)  NOT NULL,
                credential_slot             VARCHAR(128) NOT NULL,
                generation                  INTEGER      NOT NULL DEFAULT 1,
                lookup_fingerprint          VARCHAR(64)  NOT NULL,
                lookup_key_version          INTEGER      NOT NULL DEFAULT 1,
                secret_prefix               VARCHAR(16)  NOT NULL,
                secret_hash                 TEXT         NOT NULL,
                hash_algorithm              VARCHAR(32)  NOT NULL DEFAULT 'argon2id',
                hash_params                 TEXT         NOT NULL,
                status                      VARCHAR(16)  NOT NULL DEFAULT 'active',
                expires_at                  TEXT,
                issued_at                   TEXT         NOT NULL,
                activated_at                TEXT,
                rotated_at                  TEXT,
                revoked_at                  TEXT,
                replaced_by_credential_id   VARCHAR(64),
                created_by_actor_id         VARCHAR(256),
                request_id                  VARCHAR(128),
                idempotency_key             VARCHAR(256),
                last_used_at                TEXT,
                approximate_use_count       INTEGER      NOT NULL DEFAULT 0,
                scopes_csv                  TEXT,
                metadata                    TEXT,
                schema_version              INTEGER      NOT NULL DEFAULT 1,
                record_hash                 VARCHAR(64),
                UNIQUE (tenant_id, idempotency_key)
            )
            """
        )
        conn.exec_driver_sql(
            "CREATE UNIQUE INDEX IF NOT EXISTS ix_tc_slot_generation "
            "ON tenant_credentials (tenant_id, credential_type, credential_slot, generation)"
        )
        conn.exec_driver_sql(
            "CREATE INDEX IF NOT EXISTS ix_tc_lookup_fingerprint "
            "ON tenant_credentials (lookup_fingerprint)"
        )
        conn.exec_driver_sql(
            "CREATE INDEX IF NOT EXISTS ix_tc_tenant_status "
            "ON tenant_credentials (tenant_id, status)"
        )
        conn.exec_driver_sql(
            """
            CREATE TABLE IF NOT EXISTS tenant_credential_events (
                event_id          VARCHAR(64)  NOT NULL PRIMARY KEY,
                tenant_id         VARCHAR(128) NOT NULL,
                credential_id     VARCHAR(64),
                credential_type   VARCHAR(64),
                credential_slot   VARCHAR(128),
                generation        INTEGER,
                event_type        VARCHAR(64)  NOT NULL,
                actor_id          VARCHAR(256),
                request_id        VARCHAR(128),
                occurred_at       TEXT         NOT NULL,
                outcome           VARCHAR(16)  NOT NULL DEFAULT 'success',
                failure_reason    TEXT,
                metadata          TEXT,
                schema_version    INTEGER      NOT NULL DEFAULT 1
            )
            """
        )
        conn.exec_driver_sql(
            """
            CREATE TABLE IF NOT EXISTS tenant_credential_roles (
                id            INTEGER  PRIMARY KEY AUTOINCREMENT,
                tenant_id     TEXT     NOT NULL,
                credential_id TEXT     NOT NULL,
                role_name     TEXT     NOT NULL,
                granted_at    TEXT     NOT NULL DEFAULT CURRENT_TIMESTAMP,
                granted_by    TEXT     NOT NULL,
                revoked_at    TEXT,
                revoked_by    TEXT
            )
            """
        )
        conn.exec_driver_sql(
            "CREATE UNIQUE INDEX IF NOT EXISTS uidx_tcr_active_role "
            "ON tenant_credential_roles (tenant_id, credential_id) "
            "WHERE revoked_at IS NULL"
        )
        conn.exec_driver_sql(
            "CREATE INDEX IF NOT EXISTS idx_tcr_tenant_id "
            "ON tenant_credential_roles (tenant_id)"
        )
        _sqlite_add_column_if_missing(
            conn, "tenant_role_audit", "target_credential_id", "TEXT"
        )

        # AUTH-ROLE-001B — identity projection outbox.
        # Defined only in Postgres migration 0184 and consumed via raw SQL in
        # admin_gateway/identity/projection_outbox.py; no ORM model exists, so
        # Base.metadata.create_all() does NOT create it for SQLite test databases.
        # Adding it here ensures every SQLite DB initialised by init_db() has
        # the table required by enqueue_projection() and bind_identity().
        conn.exec_driver_sql(
            """
            CREATE TABLE IF NOT EXISTS identity_projection_outbox (
                id                  TEXT    PRIMARY KEY,
                principal_id        TEXT    NOT NULL,
                membership_id       TEXT    NOT NULL,
                tenant_id           TEXT    NOT NULL,
                provider            TEXT    NOT NULL,
                provider_subject    TEXT    NOT NULL,
                roles               TEXT    NOT NULL,
                projection_revision INTEGER NOT NULL,
                status              TEXT    NOT NULL DEFAULT 'pending',
                attempt_count       INTEGER NOT NULL DEFAULT 0,
                next_attempt_at     TEXT    NOT NULL DEFAULT (datetime('now')),
                last_error_code     TEXT,
                created_at          TEXT    NOT NULL DEFAULT (datetime('now')),
                processed_at        TEXT
            )
            """
        )
        conn.exec_driver_sql(
            "CREATE INDEX IF NOT EXISTS ix_identity_projection_outbox_pending "
            "ON identity_projection_outbox (next_attempt_at) "
            "WHERE status IN ('pending', 'processing')"
        )
        conn.exec_driver_sql(
            "CREATE INDEX IF NOT EXISTS ix_identity_projection_outbox_tenant "
            "ON identity_projection_outbox (tenant_id)"
        )

        # L14-SCAN-AUTH-HARDENING-001 — scan emergency stop authority.
        # Defined only in Postgres migration 0200 and read via raw SQL by
        # services/field_assessment/scan_authorization.py; no ORM model exists.
        # Without it, SQLite test DBs cannot answer "is a stop active?" and every
        # emergency-stop gate fails closed.  Mirrors the Postgres columns.
        conn.exec_driver_sql(
            """
            CREATE TABLE IF NOT EXISTS fa_scan_emergency_stops (
                id           TEXT    PRIMARY KEY,
                scope        TEXT    NOT NULL,
                activated_by TEXT    NOT NULL,
                reason       TEXT    NOT NULL,
                activated_at TEXT    NOT NULL DEFAULT (datetime('now')),
                cleared_at   TEXT,
                cleared_by   TEXT,
                is_active    BOOLEAN NOT NULL DEFAULT 1
            )
            """
        )

        # L14-STRIPE-P0-INTEGRITY-001 — payment_confirmed_at audit anchor
        if "stripe_events" in tables:
            _sqlite_add_column_if_missing(
                conn, "stripe_events", "payment_confirmed_at", "TEXT DEFAULT NULL"
            )


# ---------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------


def ensure_tenant_canonical_row(sqlite_path: str, tenant_id: str) -> None:
    """Ensure the tenant row exists in the canonical `tenants` table.

    TenantRepository.get_lifecycle_state_on_conn() queries this table for every
    credential issuance/rotation/revocation.  For SQLite test databases the table
    is created by _auto_migrate_sqlite (called from init_db), but no rows are
    seeded automatically.

    Semantics:
    - Only for SQLite backends; Postgres tenants are seeded by the provisioning
      workflow.
    - Uses INSERT OR IGNORE — idempotent and never overwrites an existing row
      (e.g. a test that explicitly sets 'suspended').
    - Does NOT create the table; that is _auto_migrate_sqlite's job.
    """
    if not tenant_id or not sqlite_path:
        return

    import sqlite3 as _sqlite3

    con = _sqlite3.connect(sqlite_path)
    try:
        con.execute(
            """
            CREATE TABLE IF NOT EXISTS tenants (
                tenant_id         VARCHAR(128) PRIMARY KEY,
                display_name      TEXT         NOT NULL DEFAULT '',
                lifecycle_state   VARCHAR(32)  NOT NULL DEFAULT 'active',
                tenant_kind       VARCHAR(32)  NOT NULL DEFAULT 'customer',
                created_at        TEXT,
                updated_at        TEXT,
                created_by        TEXT,
                metadata          TEXT         NOT NULL DEFAULT '{}',
                canonical_version INTEGER      NOT NULL DEFAULT 1,
                last_reconciled_at TEXT,
                archived_at       TEXT,
                migration_source  TEXT,
                migration_version TEXT
            )
            """
        )
        # Legacy sqlite databases may pre-exist without tenant_kind; add the
        # column defensively so this path can be reused with older DBs.
        try:
            con.execute(
                "ALTER TABLE tenants ADD COLUMN tenant_kind VARCHAR(32) NOT NULL DEFAULT 'customer'"
            )
        except _sqlite3.OperationalError:
            # Column already exists — expected when the CREATE above ran fresh.
            pass
        con.execute(
            """
            INSERT OR IGNORE INTO tenants (tenant_id, display_name, lifecycle_state)
            VALUES (?, ?, 'active')
            """,
            (tenant_id, tenant_id),
        )
        con.commit()
    finally:
        con.close()


def construct_schema(
    mig_engine: Any,
    *,
    runtime_role: str | None,
    snapshot: Any = None,
    governed: object = None,
) -> list[str]:
    """The canonical schema construction sequence, owned by one function so the
    legacy boot path and the dedicated migrator (api.schema_migrator) cannot
    diverge: ORM create_all (checkfirst), then every pending SQL migration in
    the existing single transaction, then runtime-role grants. Returns the
    versions applied. Never called by the restricted runtime."""
    from api.db_migrations import apply_migrations

    _ensure_models_imported()
    Base = _get_base()
    _require_governance_for_orm(mig_engine, Base, governed)
    # Create ORM-managed tables BEFORE running numbered migrations.
    # Migrations 0073+ use ALTER TABLE on FA substrate tables that have no
    # earlier CREATE TABLE migration — they rely on ORM create_all() to
    # materialise the table first.  checkfirst=True makes this idempotent
    # on existing databases where the tables are already present.
    Base.metadata.create_all(bind=mig_engine, checkfirst=True)

    applied = apply_migrations(mig_engine, snapshot=snapshot, governed=governed)
    # FG-PRODUCTION-RELEASE-AUTHORITY-001B.1: on a governed or
    # production-capable target without an admitted governed execution the
    # guards above have already refused any pending change; the runtime
    # grants are privileged too, so such a boot issues no DDL at all.
    if runtime_role and _ungoverned_change_permitted(mig_engine, governed):
        _grant_runtime_role_access_to(mig_engine, runtime_role)
    return applied


def _ungoverned_change_permitted(bind: Any, governed: object) -> bool:
    from sqlalchemy.engine import Connection as _Connection

    from api.release_state import is_governed, ungoverned_change_refusal

    if is_governed(governed):
        return True
    if isinstance(bind, _Connection):
        return ungoverned_change_refusal(bind, os.environ) is None
    with bind.connect() as conn:
        return ungoverned_change_refusal(conn, os.environ) is None


def _require_governance_for_orm(bind: Any, base: Any, governed: object) -> None:
    """FG-PRODUCTION-RELEASE-AUTHORITY-001B: ORM create_all would create any
    model table the database lacks; on a governed database that is a schema
    change and needs an admitted governed execution."""
    from sqlalchemy.engine import Connection as _Connection

    from api.release_state import is_governed, require_governance_for_change

    if is_governed(governed):
        return
    if isinstance(bind, _Connection):
        conn_cm: Any = contextlib.nullcontext(bind)
    else:
        conn_cm = bind.connect()
    with conn_cm as conn:
        existing = set(inspect(conn).get_table_names(schema="public"))
        missing = [
            t
            for t in base.metadata.tables.values()
            if (t.schema or "public") == "public" and t.name not in existing
        ]
        if missing:
            require_governance_for_change(conn, governed, os.environ)


def _init_db_restricted(*, sqlite_path: Optional[str] = None) -> None:
    """Restricted runtime boot (FG_DB_EXECUTION_MODE=restricted): no DDL, no
    migration execution, no elevated engine — read-only verification only."""
    from api.schema_authority import SchemaAuthorityError, verify_restricted_runtime

    if sqlite_path and str(sqlite_path).strip():
        raise SchemaAuthorityError("restricted_runtime_requires_postgres")
    verify_restricted_runtime(get_engine())


def init_db(*, sqlite_path: Optional[str] = None) -> None:
    from api.schema_authority import (
        MODE_MIGRATOR,
        MODE_RESTRICTED,
        SchemaAuthorityError,
        resolve_execution_mode,
    )

    mode = resolve_execution_mode()
    if mode == MODE_RESTRICTED:
        _init_db_restricted(sqlite_path=sqlite_path)
        return
    if mode == MODE_MIGRATOR:
        # Schema construction belongs to python -m api.schema_migrator only.
        raise SchemaAuthorityError("migrator_mode_not_servable")

    # legacy_boot (TRANSITIONAL, see api/schema_authority.py): unchanged
    # historical behaviour — DDL at every boot on FG_DB_MIGRATION_URL.
    engine = get_engine(sqlite_path=sqlite_path)

    _ensure_models_imported()
    Base = _get_base()

    if engine.dialect.name == "sqlite":
        Base.metadata.create_all(bind=engine)

        # Ensure connector sqlite tables exist (including idempotency)
        resolved = _resolve_sqlite_path(sqlite_path)
        _ensure_connectors_sqlite(resolved)

        # Best-effort sqlite migrations (keeps tests working)
        try:
            _auto_migrate_sqlite(engine)
        except Exception:
            logger.exception("sqlite auto-migration failed (best effort)")

    elif engine.dialect.name == "postgresql":
        from api.db_migrations import assert_migrations_applied

        # When FG_DB_MIGRATION_URL is set (elevated postgres credential), DDL runs
        # on that engine while the runtime engine (fg_app, restricted) handles reads.
        migration_url = _db_migration_url()
        mig_engine = (
            create_engine(migration_url, future=True) if migration_url else engine
        )

        construct_schema(
            mig_engine,
            runtime_role=engine.url.username if mig_engine is not engine else None,
        )
        if mig_engine is not engine:
            mig_engine.dispose()

        if _env_bool("FG_DB_MIGRATIONS_REQUIRED", True):
            assert_migrations_applied(engine)

    # Optional sanity check
    try:
        insp = inspect(engine)
        tables = set(insp.get_table_names())
        if "tenant_credentials" not in tables and engine.dialect.name == "sqlite":
            logger.warning(
                "Expected table 'tenant_credentials' missing; tables=%s", sorted(tables)
            )
    except Exception:
        pass


@lru_cache(maxsize=1)
def _compiled_sanity_query() -> str:
    return "SELECT 1"


def db_ping(*, sqlite_path: Optional[str] = None) -> None:
    engine = get_engine(sqlite_path=sqlite_path)
    with engine.connect() as conn:
        conn.execute(text(_compiled_sanity_query()))


def get_db_no_request(*, sqlite_path: str | None = None) -> Iterator[Session]:
    """
    Back-compat helper used by tests/tools that need a DB session outside FastAPI.
    """
    SessionLocal = get_sessionmaker(sqlite_path=sqlite_path)
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def get_db(*, sqlite_path: str | None = None) -> Iterator[Session]:
    """
    FastAPI-friendly DB generator (no auth/tenant here).
    Prefer api/deps.py for request-bound tenant logic.
    """
    yield from get_db_no_request(sqlite_path=sqlite_path)


# Transaction-local (is_local=true): cleared by COMMIT/ROLLBACK, never left on a
# pooled connection for its next user.
_TENANT_CONTEXT_SQL = text("SELECT set_config('app.tenant_id', :tenant_id, true)")


def set_tenant_context(session: Session, tenant_id: str) -> None:
    """
    Optional: Postgres-only session context binding via set_config.
    Safe no-op for sqlite.
    """
    bind = getattr(session, "bind", None)
    if bind is None or getattr(bind.dialect, "name", "") != "postgresql":
        return
    if not tenant_id:
        raise RuntimeError("tenant_id required")
    session.execute(_TENANT_CONTEXT_SQL, {"tenant_id": tenant_id})


def bind_tenant_session(session: Session, tenant_id: str) -> None:
    """Bind *tenant_id* for every transaction of *session* (Postgres only).

    ``set_tenant_context`` is transaction-local: a commit or rollback clears it,
    and later statements on the same Session run with an empty context, which
    the fail-closed RLS policies (FG-RLS-FAIL-CLOSED-001, migration 0210)
    answer with no rows. This applies the same transaction-local binding now
    and again at the start of each later transaction of this Session, so the
    binding never outlives the Session and never reaches a pooled connection's
    next user. A Session is bound to one tenant for its lifetime.
    """
    if not tenant_id or not tenant_id.strip():
        raise RuntimeError("tenant_id required")
    bound = session.info.get("fg_tenant_id")
    if bound is not None and bound != tenant_id:
        raise RuntimeError("session already bound to another tenant")
    session.info["fg_tenant_id"] = tenant_id
    bind = getattr(session, "bind", None)
    if bind is None or getattr(bind.dialect, "name", "") != "postgresql":
        return
    if bound is None:

        def _bind_new_transaction(_session: Session, _transaction, connection) -> None:
            connection.execute(_TENANT_CONTEXT_SQL, {"tenant_id": tenant_id})

        sa_event.listen(session, "after_begin", _bind_new_transaction)
        session.info["fg_tenant_listener"] = _bind_new_transaction
    set_tenant_context(session, tenant_id)


def release_tenant_session(session: Session) -> None:
    """End the lifetime binding of *session* (its owner is closing it).

    Removes the per-transaction listener and the recorded tenant, so a Session
    object that outlives its request carries no tenant authority into any
    later transaction. The transaction-local setting itself ends with the
    Session's transaction (close rolls back), never on a pooled connection.
    """
    listener = session.info.pop("fg_tenant_listener", None)
    if listener is not None and sa_event.contains(session, "after_begin", listener):
        sa_event.remove(session, "after_begin", listener)
    session.info.pop("fg_tenant_id", None)


@contextmanager
def tenant_session(tenant_id: str) -> Iterator[Session]:
    """A Session on the runtime engine bound to *tenant_id* for its lifetime."""
    with Session(get_engine()) as db:
        bind_tenant_session(db, tenant_id)
        yield db
