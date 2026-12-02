from __future__ import annotations

import argparse
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Sequence

import sqlparse
from sqlalchemy import bindparam, create_engine, text
from sqlalchemy.engine import Connection, Engine


@dataclass(frozen=True)
class Migration:
    version: str
    path: Path


def _repo_root() -> Path:
    return Path(__file__).resolve().parents[1]


def _migrations_dir() -> Path:
    return _repo_root() / "migrations" / "postgres"


def _load_migrations() -> list[Migration]:
    mig_dir = _migrations_dir()
    if not mig_dir.exists():
        raise RuntimeError(f"Missing migrations directory: {mig_dir}")
    migrations: list[Migration] = []
    seen_versions: set[str] = set()
    for path in sorted(mig_dir.glob("*.sql")):
        if path.name.endswith(".rollback.sql"):
            continue
        version = path.name.split("_", 1)[0]
        if version in seen_versions:
            raise RuntimeError(f"Duplicate migration version detected: {version}")
        seen_versions.add(version)
        migrations.append(Migration(version=version, path=path))
    if not migrations:
        raise RuntimeError("No postgres migrations found.")
    return migrations


def _ensure_schema_migrations(conn) -> None:
    conn.exec_driver_sql(
        """
        CREATE TABLE IF NOT EXISTS schema_migrations (
            version TEXT PRIMARY KEY,
            applied_at TIMESTAMPTZ NOT NULL DEFAULT now()
        )
        """
    )


def _applied_versions(conn) -> set[str]:
    _ensure_schema_migrations(conn)
    rows = conn.exec_driver_sql("SELECT version FROM schema_migrations").fetchall()
    return {row[0] for row in rows}


def _apply_sql(conn, sql: str) -> None:
    statements = [stmt.strip() for stmt in sqlparse.split(sql) if stmt.strip()]
    for statement in statements:
        conn.exec_driver_sql(statement)


def apply_migrations(
    engine: Engine | Connection,
    *,
    snapshot: Sequence[Any] | None = None,
    governed: object = None,
) -> list[str]:
    """Apply every pending migration in one transaction.

    ``engine`` may be a Connection already inside the caller's transaction
    (the governed migrator runs the whole release on one connection). With
    ``snapshot`` (api.release_protocol.MigrationSnapshot entries) the executed
    SQL is exactly the verified bytes; otherwise files are read as before.

    FG-PRODUCTION-RELEASE-AUTHORITY-001B: once a database is governed (a
    signed bootstrap recorded a trust policy), pending migrations are applied
    only inside an admitted governed execution; any other caller (legacy boot,
    the historical CLI, scripts) is refused before any statement runs.
    """
    if isinstance(engine, Connection):
        return _apply_on(engine, snapshot, governed)
    with engine.begin() as conn:
        return _apply_on(conn, snapshot, governed)


def _apply_on(conn, snapshot: Sequence[Any] | None, governed: object) -> list[str]:
    applied: list[str] = []
    applied_versions = _applied_versions(conn)
    if snapshot is not None:
        sources = [(m.version, m.sql) for m in snapshot]
    else:
        sources = [(m.version, None) for m in _load_migrations()]
    pending = [(v, sql) for v, sql in sources if v not in applied_versions]
    if pending:
        from api.release_state import require_governance_for_change

        require_governance_for_change(conn, governed, os.environ)
    by_path = (
        {m.version: m.path for m in _load_migrations()} if snapshot is None else {}
    )
    for version, sql in pending:
        if sql is None:
            sql = by_path[version].read_text(encoding="utf-8")
        _apply_sql(conn, sql)
        conn.execute(
            text("INSERT INTO schema_migrations (version) VALUES (:version)"),
            {"version": version},
        )
        applied.append(version)
    return applied


def assert_migrations_applied(engine: Engine) -> None:
    migrations = _load_migrations()
    with engine.begin() as conn:
        # SELECT directly — schema_migrations is guaranteed to exist after apply_migrations.
        # Do not call _applied_versions() here: that helper calls _ensure_schema_migrations()
        # which issues CREATE TABLE, requiring schema-level CREATE privilege that the
        # restricted runtime role (fg_app) does not have.
        rows = conn.exec_driver_sql("SELECT version FROM schema_migrations").fetchall()
        applied_versions = {row[0] for row in rows}
        expected = {m.version for m in migrations}
        missing = sorted(expected - applied_versions)
        if missing:
            raise RuntimeError(f"Missing migrations: {', '.join(missing)}")


def assert_append_only_triggers(engine: Engine) -> None:
    expected_tables = {
        "decisions",
        "decision_evidence_artifacts",
        "device_coverage_ledger",
        "billing_identity_claim_events",
        "billing_invoice_state_events",
        "billing_credit_notes",
        "billing_device_enrollments",
        "billing_device_activity_proofs",
        "billing_coverage_daily_state",
        "billing_count_sync_checkpoint_events",
        "pricing_versions",
        "tenant_contracts",
        "audit_ledger",
        "compliance_requirements",
        "compliance_findings",
        "compliance_snapshots",
        "audit_exam_sessions",
        "compliance_requirement_updates",
        "fa_engagement_audit_events",
        "tenant_identity_audit_events",
    }
    with engine.begin() as conn:
        rows = conn.exec_driver_sql(
            """
            SELECT c.relname, t.tgname
            FROM pg_trigger t
            JOIN pg_class c ON c.oid = t.tgrelid
            WHERE NOT t.tgisinternal
            """
        ).fetchall()
        found = {(row[0], row[1]) for row in rows}

    for table in expected_tables:
        update_trigger = f"{table}_append_only_update"
        delete_trigger = f"{table}_append_only_delete"
        if (table, update_trigger) not in found or (table, delete_trigger) not in found:
            raise RuntimeError(f"Append-only triggers missing for {table}")


def assert_tenant_rls(engine: Engine) -> None:
    expected_tables = {
        "decisions",
        "decision_evidence_artifacts",
        "security_audit_log",
        "policy_change_requests",
        "billing_devices",
        "billing_identity_claims",
        "billing_identity_claim_events",
        "billing_invoice_state_events",
        "billing_credit_notes",
        "billing_device_enrollments",
        "billing_device_activity_proofs",
        "device_coverage_ledger",
        "billing_coverage_daily_state",
        "tenant_contracts",
        "billing_daily_counts",
        "billing_count_sync_checkpoints",
        "billing_count_sync_checkpoint_events",
        "billing_invoices",
        "billing_runs",
        "audit_ledger",
        "compliance_requirements",
        "compliance_findings",
        "compliance_snapshots",
        "audit_exam_sessions",
        "compliance_requirement_updates",
        "ai_device_registry",
        "ai_token_usage",
        "ai_quota_daily",
        "provider_governance_records",
        "retrieval_evaluation_runs",
        "knowledge_facts",
        "knowledge_entities",
        "knowledge_relationships",
        # FA substrate — ORM-managed, created by create_all() before migrations
        "fa_engagements",
        "fa_scan_results",
        "fa_document_analyses",
        "fa_field_observations",
        "fa_normalized_findings",
        "fa_evidence_links",
        "fa_engagement_audit_events",
        "fa_quarantined_scans",
        # FA migration-managed (0067) and governance (0063)
        "fa_questionnaires",
        "fa_questionnaire_responses",
        "governance_promotions",
        "tenant_users",
        "tenant_identity_configs",
        "tenant_identity_providers",
        "tenant_identity_domains",
        "tenant_identity_role_assignments",
        "tenant_invitations",
        "tenant_identity_audit_events",
        "tenant_identity_auth_states",
        "identity_projection_outbox",
    }
    with engine.begin() as conn:
        rows = conn.execute(
            text(
                """
                SELECT c.relname, c.relrowsecurity, c.relforcerowsecurity
                FROM pg_class c
                WHERE c.relname IN :tables
                """
            ).bindparams(bindparam("tables", expanding=True)),
            {"tables": list(expected_tables)},
        ).fetchall()
        rls_status = {row[0]: (row[1], row[2]) for row in rows}

        policies = conn.execute(
            text(
                """
                SELECT tablename, policyname
                FROM pg_policies
                WHERE tablename IN :tables
                """
            ).bindparams(bindparam("tables", expanding=True)),
            {"tables": list(expected_tables)},
        ).fetchall()
        policy_names = {(row[0], row[1]) for row in policies}

    for table in expected_tables:
        relsecurity = rls_status.get(table)
        if relsecurity is None or not relsecurity[0] or not relsecurity[1]:
            raise RuntimeError(f"RLS not enforced on {table}")
        policy = (table, f"{table}_tenant_isolation")
        if policy not in policy_names:
            raise RuntimeError(f"Tenant isolation policy missing on {table}")


def assert_db_role_safe(engine: Engine) -> None:
    with engine.begin() as conn:
        row = conn.execute(
            text(
                """
                SELECT current_user, rolsuper, rolbypassrls
                FROM pg_roles
                WHERE rolname = current_user
                """
            )
        ).one()
    role_name, is_super, has_bypass = row[0], row[1], row[2]
    if is_super or has_bypass:
        raise RuntimeError(
            f"DB role {role_name!r} must not be superuser (got {is_super}) "
            f"and must not have BYPASSRLS (got {has_bypass}); "
            f'run: ALTER ROLE "{role_name}" NOSUPERUSER NOBYPASSRLS;'
        )


def migration_status(engine: Engine) -> list[str]:
    migrations = _load_migrations()
    with engine.begin() as conn:
        applied_versions = _applied_versions(conn)
    statuses = []
    for migration in migrations:
        marker = "applied" if migration.version in applied_versions else "pending"
        statuses.append(f"{migration.version} {marker} {migration.path.name}")
    return statuses


def _normalize_db_url(url: str) -> str:
    """Normalize bare postgres:// / postgresql:// to the psycopg3 driver scheme."""
    if url.startswith("postgres://"):
        return "postgresql+psycopg://" + url[len("postgres://") :]
    if url.startswith("postgresql://"):
        return "postgresql+psycopg://" + url[len("postgresql://") :]
    return url


def _require_db_url() -> str:
    # FG_DB_MIGRATION_URL carries an elevated credential (postgres superuser) for DDL.
    # Falls back to FG_DB_URL when no separate migration credential is configured.
    db_url = (os.getenv("FG_DB_MIGRATION_URL") or os.getenv("FG_DB_URL") or "").strip()
    if not db_url:
        raise RuntimeError("FG_DB_URL is required for postgres migrations")
    return _normalize_db_url(db_url)


def build_engine() -> Engine:
    return create_engine(_require_db_url(), future=True)


def main(argv: Iterable[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="FrostGate DB migrations")
    parser.add_argument("--backend", choices=["postgres"], required=True)
    parser.add_argument("--apply", action="store_true")
    parser.add_argument("--status", action="store_true")
    parser.add_argument("--assert", dest="do_assert", action="store_true")
    args = parser.parse_args(list(argv) if argv is not None else None)

    engine = build_engine()

    if args.apply:
        applied = apply_migrations(engine)
        if applied:
            print("Applied migrations:", ", ".join(applied))
        else:
            print("No pending migrations.")

    if args.status:
        for line in migration_status(engine):
            print(line)

    if args.do_assert:
        assert_migrations_applied(engine)
        assert_append_only_triggers(engine)
        assert_tenant_rls(engine)
        # assert_db_role_safe must check the RUNTIME credential (FG_DB_URL),
        # not the migration credential (FG_DB_MIGRATION_URL). When both are set,
        # the migration engine runs as a superuser (rolsuper=true) and would
        # always fail the safety check — defeating the purpose of the assertion.
        migration_url_raw = (os.getenv("FG_DB_MIGRATION_URL") or "").strip()
        runtime_url_raw = (os.getenv("FG_DB_URL") or "").strip()
        if migration_url_raw and runtime_url_raw:
            runtime_engine = create_engine(
                _normalize_db_url(runtime_url_raw), future=True
            )
            try:
                assert_db_role_safe(runtime_engine)
            finally:
                runtime_engine.dispose()
        else:
            assert_db_role_safe(engine)
        print("Migration assertions: OK")

    if not (args.apply or args.status or args.do_assert):
        parser.error("At least one of --apply, --status, --assert is required.")

    return 0


if __name__ == "__main__":
    # Invoked by path (``python api/db_migrations.py``, as CI does), sys.path[0]
    # is ``api/`` and the governance guard's ``api.*`` import would not resolve.
    import sys

    sys.path.insert(0, str(_repo_root()))
    raise SystemExit(main())
