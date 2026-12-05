"""FG-PRODUCTION-RELEASE-AUTHORITY-001A — dedicated schema authority and the
restricted runtime, on real PostgreSQL (16 and 18).

Identity split (production shape): the cluster superuser of the CI service is
the migration identity (production: ``postgres``); FG_DB_URL is a fresh LOGIN
role that is NOSUPERUSER, NOBYPASSRLS, NOCREATEDB, NOCREATEROLE, NOINHERIT and
owns nothing. Every scenario runs in its own disposable database: the
``current`` database is constructed from empty by ``python -m
api.schema_migrator`` and is cloned (CREATE DATABASE ... TEMPLATE) for every
state that must be mutated, so no scenario contaminates another.

The restricted runtime proof starts the full FastAPI application through its
lifespan with ``FG_DB_EXECUTION_MODE=restricted``, only the runtime
credential, and ``DATABASE_URL`` / ``FG_DB_MIGRATION_URL`` removed. Every SQL
statement issued by any engine in the process is captured *before* execution
(SQLAlchemy ``before_cursor_execute`` on the Engine class), so an attempted
DDL — even one PostgreSQL would deny — is detected; the catalog fingerprint
is compared before and after.

Skips without FG_DB_URL (PostgreSQL); fails when FG_EXPECT_PG_MAJOR is set
and the server differs. All tenants, keys and rows are synthetic.
"""

from __future__ import annotations

import contextlib
import json
import os
import re
import subprocess
import sys
import threading
import uuid
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import create_engine, event, text
from sqlalchemy.engine import Engine, make_url
from sqlalchemy.pool import NullPool

from tests.release_authority_support import AFTER_0212, HEAD

REPO = Path(__file__).resolve().parents[1]
FUTURE = "2099-01-01T00:00:00+00:00"

DDL_RE = re.compile(
    r"^\s*(CREATE|ALTER|DROP|GRANT|REVOKE|TRUNCATE|COMMENT|REINDEX|CLUSTER|VACUUM"
    r"|REFRESH|SECURITY\s+LABEL|IMPORT\s+FOREIGN|SET\s+(SESSION\s+)?ROLE"
    r"|SET\s+SESSION\s+AUTHORIZATION|RESET\s+ROLE)\b",
    re.IGNORECASE,
)

# Schema-level catalog fingerprint: relations, columns, indexes, constraints,
# policies, RLS flags, triggers, functions, ownership, ACLs, role memberships
# and the migration ledger. Data rows are excluded on purpose.
FINGERPRINT_SQL = """
SELECT md5(string_agg(x, E'\\n' ORDER BY x)) FROM (
  SELECT 'rel|' || c.relname || '|' || c.relkind::text || '|' || pg_get_userbyid(c.relowner)
         || '|' || c.relrowsecurity || '|' || c.relforcerowsecurity
         || '|' || coalesce(c.relacl::text, '') AS x
    FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
   WHERE n.nspname = 'public'
  UNION ALL
  SELECT 'col|' || c.relname || '|' || a.attname || '|' || format_type(a.atttypid, a.atttypmod)
         || '|' || a.attnotnull
    FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid
    JOIN pg_namespace n ON n.oid = c.relnamespace
   WHERE n.nspname = 'public' AND a.attnum > 0 AND NOT a.attisdropped
  UNION ALL
  SELECT 'idx|' || pg_get_indexdef(i.indexrelid)
    FROM pg_index i JOIN pg_class c ON c.oid = i.indrelid
    JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'public'
  UNION ALL
  SELECT 'con|' || conrelid::regclass::text || '|' || conname || '|' || pg_get_constraintdef(oid)
    FROM pg_constraint WHERE connamespace = 'public'::regnamespace
  UNION ALL
  SELECT 'pol|' || schemaname || '|' || tablename || '|' || policyname || '|' || permissive
         || '|' || array_to_string(roles, ',') || '|' || cmd || '|' || coalesce(qual, '')
         || '|' || coalesce(with_check, '')
    FROM pg_policies
  UNION ALL
  SELECT 'trg|' || tgrelid::regclass::text || '|' || tgname || '|' || pg_get_triggerdef(oid)
    FROM pg_trigger WHERE NOT tgisinternal
  UNION ALL
  SELECT 'fn|' || p.proname || '|' || pg_get_function_identity_arguments(p.oid)
         || '|' || md5(p.prosrc) || '|' || p.prosecdef || '|' || pg_get_userbyid(p.proowner)
         || '|' || coalesce(p.proacl::text, '')
    FROM pg_proc p WHERE p.pronamespace = 'public'::regnamespace
  UNION ALL
  SELECT 'nsp|' || nspname || '|' || pg_get_userbyid(nspowner) || '|' || coalesce(nspacl::text, '')
    FROM pg_namespace
  UNION ALL
  SELECT 'mem|' || pg_get_userbyid(roleid) || '>' || pg_get_userbyid(member) FROM pg_auth_members
  UNION ALL
  SELECT 'ext|' || extname || '|' || extversion FROM pg_extension
  UNION ALL
  SELECT 'mig|' || version FROM schema_migrations
) t
"""


def _base_url() -> str:
    from tests.test_rls_fail_closed_postgres import _db_url

    return _db_url()


def _with_db(
    url: str, db: str, *, user: str | None = None, pw: str | None = None
) -> str:
    u = make_url(url).set(database=db)
    if user is not None:
        u = u.set(username=user, password=pw)
    return u.render_as_string(hide_password=False)


@dataclass
class Cluster:
    admin: Engine  # AUTOCOMMIT, maintenance database
    su_url: str
    role: str
    password: str
    dbs: list[str] = field(default_factory=list)
    roles: list[str] = field(default_factory=list)

    def su(self, db: str) -> str:
        return _with_db(self.su_url, db)

    def rt(self, db: str, role: str | None = None, pw: str | None = None) -> str:
        return _with_db(self.su_url, db, user=role or self.role, pw=pw or self.password)

    def create_db(self, template: str | None = None) -> str:
        name = f"fg_sa_{uuid.uuid4().hex[:10]}"
        with self.admin.connect() as c:
            c.execute(
                text(
                    f"CREATE DATABASE {name}"
                    + (f" TEMPLATE {template}" if template else "")
                )
            )
        self.dbs.append(name)
        return name

    def create_role(self, attrs: str = "") -> tuple[str, str]:
        name, pw = f"fg_sa_r_{uuid.uuid4().hex[:8]}", uuid.uuid4().hex
        with self.admin.connect() as c:
            c.execute(
                text(
                    f"CREATE ROLE {name} LOGIN PASSWORD '{pw}' NOSUPERUSER"
                    f" NOBYPASSRLS NOCREATEDB NOCREATEROLE NOINHERIT {attrs}"
                )
            )
        self.roles.append(name)
        return name, pw

    def sql(self, db: str, sql: str, **params: Any) -> list[Any]:
        eng = create_engine(self.su(db), poolclass=NullPool, future=True)
        try:
            with eng.begin() as c:
                res = c.execute(text(sql), params)
                return list(res.fetchall()) if res.returns_rows else []
        finally:
            eng.dispose()

    def fingerprint(self, db: str) -> str:
        return str(self.sql(db, FINGERPRINT_SQL)[0][0])

    def migrate(self, db: str, *args: str, **env: str) -> tuple[int, dict[str, Any]]:
        from api.schema_migrator import run

        e = {
            "FG_DB_MIGRATION_URL": self.su(db),
            "FG_DB_RUNTIME_ROLE": self.role,
            "FG_MIGRATOR_LOCK_TIMEOUT_SECONDS": "20",
            # 001B.1: an unset FG_ENV is production-capable; these disposable
            # databases are constructed by a declared test process
            "FG_ENV": "test",
        }
        e.update(env)
        return run(list(args) or ["--apply"], {k: v for k, v in e.items() if v != ""})


@pytest.fixture(scope="module")
def cluster() -> Iterator[Cluster]:
    from tests.test_rls_fail_closed_postgres import assert_expected_pg_major

    url = _base_url()
    admin = create_engine(
        url, future=True, poolclass=NullPool, isolation_level="AUTOCOMMIT"
    )
    assert_expected_pg_major(admin)
    cl = Cluster(admin, url, "", "")
    cl.role, cl.password = cl.create_role()
    try:
        yield cl
    finally:
        from api.db import reset_engine_cache

        reset_engine_cache()
        with admin.connect() as c:
            for db in cl.dbs:
                c.execute(
                    text(
                        "SELECT pg_terminate_backend(pid) FROM pg_stat_activity"
                        " WHERE datname = :d AND pid <> pg_backend_pid()"
                    ),
                    {"d": db},
                )
                c.execute(text(f"DROP DATABASE IF EXISTS {db}"))
            for role in reversed(cl.roles):
                c.execute(text(f"DROP ROLE IF EXISTS {role}"))
        admin.dispose()


@pytest.fixture(scope="module")
def current(cluster: Cluster) -> tuple[str, dict[str, Any]]:
    """Empty database -> dedicated migrator -> the current schema (template)."""
    db = cluster.create_db()
    code, evidence = cluster.migrate(db)
    assert code == 0, evidence
    return db, evidence


@pytest.fixture(scope="module")
def at_0212(cluster: Cluster) -> str:
    """Historical incremental state: the canonical sequence with the artifact
    truncated at 0212 (the production state before #952), built by the same
    migrator. Used as a template."""
    import api.db_migrations as dbm

    db = cluster.create_db()
    real = dbm._load_migrations
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(
            dbm, "_load_migrations", lambda: [m for m in real() if m.version <= "0212"]
        )
        code, evidence = cluster.migrate(db)
    assert code == 0 and evidence["database_head_after"] == "0212", evidence
    return db


def _verify(
    cluster: Cluster,
    db: str,
    role: str | None = None,
    pw: str | None = None,
    env: dict[str, str] | None = None,
):
    from api.schema_authority import verify_restricted_runtime

    eng = create_engine(cluster.rt(db, role, pw), poolclass=NullPool, future=True)
    try:
        return verify_restricted_runtime(eng, env or {})
    finally:
        eng.dispose()


def _refusal(cluster: Cluster, db: str, **kw: Any) -> tuple[str, str]:
    from api.schema_authority import SchemaAuthorityError

    with pytest.raises(SchemaAuthorityError) as ei:
        _verify(cluster, db, **kw)
    return ei.value.code, ei.value.detail


# ─────────────────────────────────────────────────────────────────────────────
# Dedicated migrator
# ─────────────────────────────────────────────────────────────────────────────


def test_fresh_construction_by_the_dedicated_migrator(
    cluster: Cluster, current
) -> None:
    db, ev = current
    from api.schema_authority import artifact_versions

    assert ev["result"] == "ok" and ev["ledger_before"] == "schema_missing"
    assert ev["applied"] == artifact_versions() and ev["ledger_after"] == "compatible"
    # FG-PRODUCTION-RELEASE-AUTHORITY-001B: a never-bootstrapped,
    # non-production database is the only ungoverned path (labelled as such)
    assert ev["release_authorization"] == "ungoverned_development"
    assert ev["migration_identity"] == {"superuser": True}
    blob = json.dumps(ev)
    for secret in ("fg_password", cluster.password, cluster.role, "127.0.0.1", "@"):
        assert secret not in blob
    # runtime grants were issued to the named role without its credential
    assert cluster.sql(
        db,
        "SELECT has_table_privilege(:r, 'tenant_credentials', 'SELECT')",
        r=cluster.role,
    ) == [(True,)]
    _verify(cluster, db)  # the restricted runtime accepts what the migrator built


def test_migrator_on_a_current_schema_applies_nothing(
    cluster: Cluster, current
) -> None:
    db = cluster.create_db(template=current[0])
    before = cluster.fingerprint(db)
    code, ev = cluster.migrate(db)
    assert (code, ev["applied"], ev["pending"]) == (0, [], 0)
    assert cluster.fingerprint(db) == before


def test_historical_0212_schema_upgrades_and_converges(
    cluster: Cluster, current, at_0212
) -> None:
    db = cluster.create_db(template=at_0212)
    assert _refusal(cluster, db)[0] == "schema_incompatible"
    code, ev = cluster.migrate(db)
    assert (code, ev["applied"], ev["ledger_before"]) == (
        0,
        AFTER_0212,
        "required_migration_missing",
    )
    assert cluster.fingerprint(db) == cluster.fingerprint(current[0])
    _verify(cluster, db)


def test_migrator_refuses_unsafe_ledgers_before_any_statement(
    cluster: Cluster, current
) -> None:
    cases = {
        "ledger_gap": "DELETE FROM schema_migrations WHERE version = '0100'",
        "ledger_inconsistent": "INSERT INTO schema_migrations (version) VALUES ('0100a')",
        "ledger_ahead_of_artifact": "INSERT INTO schema_migrations (version) VALUES ('9999')",
    }
    for expected, mutation in cases.items():
        db = cluster.create_db(template=current[0])
        cluster.sql(db, mutation)
        before = cluster.fingerprint(db)
        code, ev = cluster.migrate(db)
        assert (code, ev.get("code")) == (4, expected), ev
        assert "applied" not in ev
        assert cluster.fingerprint(db) == before


def test_failed_migration_rolls_back_and_a_retry_succeeds(
    cluster: Cluster, at_0212, tmp_path: Path
) -> None:
    import api.db_migrations as dbm

    db = cluster.create_db(template=at_0212)
    before = cluster.fingerprint(db)
    # Stage B snapshots migrations only from the migrations directory (a file
    # elsewhere is refused as manifest_invalid), so the injected failure lives
    # in a private copy of that directory.
    import shutil

    mig = tmp_path / "migrations"
    mig.mkdir()
    for f in dbm._migrations_dir().glob("*.sql"):
        shutil.copy(f, mig / f.name)
    (mig / "9998_injected_failure.sql").write_text(
        "CREATE TABLE zz_injected (id int);\nSELECT 1 / 0;\n"
    )
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(dbm, "_migrations_dir", lambda: mig)
        code, ev = cluster.migrate(db)
    assert (code, ev["code"], ev.get("sqlstate")) == (5, "migration_failed", "22012"), (
        ev
    )
    assert "division" not in json.dumps(ev)
    assert cluster.fingerprint(db) == before  # 0213 and the injected DDL rolled back
    code, ev = cluster.migrate(db)
    assert (code, ev["applied"]) == (0, AFTER_0212)


def test_concurrent_migrators_apply_each_migration_once(
    cluster: Cluster, at_0212
) -> None:
    db = cluster.create_db(template=at_0212)
    results: list[tuple[int, dict[str, Any]]] = []
    start = threading.Barrier(2)

    def one() -> None:
        start.wait()
        results.append(cluster.migrate(db))

    threads = [threading.Thread(target=one) for _ in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(120)
    assert [c for c, _ in results] == [0, 0], results
    assert sorted(v for _, ev in results for v in ev["applied"]) == AFTER_0212
    assert cluster.sql(
        db, "SELECT count(*) FROM schema_migrations WHERE version = '0213'"
    ) == [(1,)]


def test_lock_contention_is_bounded(cluster: Cluster, at_0212) -> None:
    from api.schema_migrator import LOCK_KEY

    db = cluster.create_db(template=at_0212)
    holder = create_engine(
        cluster.su(db), poolclass=NullPool, future=True, isolation_level="AUTOCOMMIT"
    )
    try:
        with holder.connect() as c:
            assert c.execute(
                text("SELECT pg_try_advisory_lock(:k)"), {"k": LOCK_KEY}
            ).scalar()
            code, ev = cluster.migrate(db, FG_MIGRATOR_LOCK_TIMEOUT_SECONDS="1")
            c.execute(text("SELECT pg_advisory_unlock(:k)"), {"k": LOCK_KEY})
    finally:
        holder.dispose()
    assert (code, ev["code"]) == (3, "lock_timeout")
    assert ev["duration_ms"] < 10_000
    assert cluster.sql(db, "SELECT max(version) FROM schema_migrations") == [("0212",)]


def test_migrator_requires_its_own_explicit_credential(
    cluster: Cluster, current
) -> None:
    db = current[0]
    # no FG_DB_MIGRATION_URL: never falls back to FG_DB_URL / DATABASE_URL
    code, ev = cluster.migrate(
        db,
        FG_DB_MIGRATION_URL="",
        FG_DB_URL=cluster.su(db),
        DATABASE_URL=cluster.su(db),
    )
    assert (code, ev["code"]) == (2, "migration_credential_missing")
    code, ev = cluster.migrate(db, FG_DB_MIGRATION_URL=cluster.rt(db))
    assert (code, ev["code"]) == (2, "migration_identity_is_runtime_role")
    code, ev = cluster.migrate(db, FG_DB_MIGRATION_URL="sqlite:////tmp/x.db")
    assert (code, ev["code"]) == (2, "migration_credential_not_postgres")
    code, ev = cluster.migrate(db, FG_DB_RUNTIME_ROLE="bad;role")
    assert (code, ev["code"]) == (2, "runtime_role_invalid")


def test_migrator_process_starts_no_server_and_no_worker(
    cluster: Cluster, current
) -> None:
    probe = (
        f"import sys; sys.path.insert(0, {str(REPO)!r})\n"
        "import json, threading\n"
        "from api.schema_migrator import run\n"
        "code, ev = run(['--status'])\n"
        "mods = sorted(m for m in sys.modules if m == 'api.main' or m.startswith(('uvicorn', 'admin_gateway', 'agent.')))\n"
        "print(json.dumps({'code': code, 'result': ev['result'], 'mods': mods, 'threads': threading.active_count()}))\n"
    )
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith(("FG_DB", "DATABASE_URL"))
    }
    env["FG_DB_MIGRATION_URL"] = cluster.su(current[0])
    out = subprocess.run(
        [sys.executable, "-I", "-c", probe],
        cwd=REPO,
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
        check=True,
    )
    assert json.loads(out.stdout.strip().splitlines()[-1]) == {
        "code": 0,
        "result": "ok",
        "mods": [],
        "threads": 1,
    }


# ─────────────────────────────────────────────────────────────────────────────
# Restricted runtime: compatibility and role authority (read-only)
# ─────────────────────────────────────────────────────────────────────────────


def test_restricted_runtime_refuses_incompatible_schemas_without_touching_them(
    cluster: Cluster, current
) -> None:
    cases = {
        "schema_missing": None,
        "required_migration_missing": f"DELETE FROM schema_migrations WHERE version = '{HEAD}'",
        "ledger_gap": "DELETE FROM schema_migrations WHERE version = '0100'",
        "ledger_inconsistent": "INSERT INTO schema_migrations (version) VALUES ('0100a')",
        "required_object_missing": "DROP TABLE tenant_credentials CASCADE",
    }
    for expected, mutation in cases.items():
        db = cluster.create_db(template=None if mutation is None else current[0])
        if mutation:
            cluster.sql(db, mutation)
        before = cluster.fingerprint(db) if mutation else None
        code, detail = _refusal(cluster, db)
        assert (code, detail.split(" ")[0]) == ("schema_incompatible", expected), detail
        assert "fg_password" not in detail and cluster.password not in detail
        if mutation:
            assert cluster.fingerprint(db) == before
        else:  # an empty database stays empty: no ledger was created
            assert cluster.sql(
                db, "SELECT to_regclass('public.schema_migrations')"
            ) == [(None,)]
    # newer schema than the artifact (application rollback window) is accepted
    db = cluster.create_db(template=current[0])
    cluster.sql(db, "INSERT INTO schema_migrations (version) VALUES ('9999')")
    # FG-PRODUCTION-RELEASE-AUTHORITY-001B: undeclared newer versions are refused
    code, detail = _refusal(cluster, db)
    assert (code, detail.split(" ")[0]) == (
        "schema_incompatible",
        "schema_ahead_undeclared",
    )
    cluster.sql(
        db,
        "INSERT INTO schema_compatibility (version, min_artifact_head) VALUES ('9999', '0214')",
    )
    assert _verify(cluster, db).analysis.code == "schema_ahead"


def test_restricted_runtime_refuses_privileged_runtime_identities(
    cluster: Cluster, current
) -> None:
    db = cluster.create_db(template=current[0])
    su_user = make_url(cluster.su_url)
    # the migration (superuser) credential used as the runtime identity
    code, detail = _refusal(cluster, db, role=su_user.username, pw=su_user.password)
    assert code == "runtime_role_not_restricted" and "runtime_role_superuser" in detail
    cases: dict[str, tuple[str, str]] = {}
    r, pw = cluster.create_role()
    with cluster.admin.connect() as c:
        c.execute(text(f"ALTER ROLE {r} BYPASSRLS"))
    cases["runtime_role_bypassrls"] = (r, pw)
    r, pw = cluster.create_role()
    with cluster.admin.connect() as c:
        c.execute(text(f"ALTER ROLE {r} CREATEDB"))
    cases["runtime_role_createdb"] = (r, pw)
    r, pw = cluster.create_role()
    cluster.sql(db, f"GRANT CREATE ON SCHEMA public TO {r}")
    cases["runtime_role_schema_create"] = (r, pw)
    r, pw = cluster.create_role()
    cluster.sql(
        db, f"CREATE TABLE zz_owned (id int); ALTER TABLE zz_owned OWNER TO {r}"
    )
    cases["runtime_role_owns_relations"] = (r, pw)
    owner, _ = cluster.create_role()
    r, pw = cluster.create_role()
    cluster.sql(
        db,
        f"CREATE TABLE zz_owned2 (id int); ALTER TABLE zz_owned2 OWNER TO {owner}; GRANT {owner} TO {r}",
    )
    cases["runtime_role_elevated_membership"] = (r, pw)
    for expected, (role, pw) in cases.items():
        code, detail = _refusal(cluster, db, role=role, pw=pw)
        assert code == "runtime_role_not_restricted" and expected in detail.split(
            ","
        ), (expected, detail)
    # invalid runtime credential: sanitized, no driver text
    code, detail = _refusal(cluster, db, pw="wrong-password")
    assert code == "database_unavailable" and "password" not in detail.lower()
    # the canonical runtime role passes
    _verify(cluster, db)


def test_elevated_credential_presence_is_reported_or_rejected_by_explicit_mode(
    cluster: Cluster, current, caplog
) -> None:
    db = current[0]
    env = {
        "FG_DB_MIGRATION_URL": "postgresql://not-a-url:::",
        "DATABASE_URL": "%%malformed",
    }
    with caplog.at_level("WARNING", logger="frostgate.schema_authority"):
        state = _verify(cluster, db, env=env)
    assert state.elevated_present == ["FG_DB_MIGRATION_URL", "DATABASE_URL"]
    assert "not-a-url" not in caplog.text and "malformed" not in caplog.text
    code, detail = _refusal(
        cluster, db, env={**env, "FG_DB_REJECT_ELEVATED_CREDENTIALS": "1"}
    )
    assert (code, detail) == (
        "elevated_credential_present",
        "FG_DB_MIGRATION_URL,DATABASE_URL",
    )


# ─────────────────────────────────────────────────────────────────────────────
# Restricted runtime: the full application
# ─────────────────────────────────────────────────────────────────────────────


@contextlib.contextmanager
def _restricted_app(cluster: Cluster, db: str, **extra: str) -> Iterator[Any]:
    from api.db import reset_engine_cache
    from api.schema_authority import reset_restricted_state

    mp = pytest.MonkeyPatch()
    for name in ("DATABASE_URL", "FG_DB_MIGRATION_URL", "FG_DB_RUNTIME_ROLE"):
        mp.delenv(name, raising=False)
    env = {
        "FG_ENV": "test",
        "FG_DB_EXECUTION_MODE": "restricted",
        "FG_DB_BACKEND": "postgres",
        "FG_DB_URL": cluster.rt(db),
        "FG_AUTH_ENABLED": "1",
        "FG_API_KEY": "",
        "FG_KEY_PEPPER": f"synthetic-test-pepper-{uuid.uuid4().hex}",
        "FG_AUTH0_DOMAIN": "test.auth0.com",
    }
    env.update(extra)
    for k, v in env.items():
        mp.setenv(k, v)
    reset_engine_cache()
    reset_restricted_state()
    try:
        from fastapi.testclient import TestClient

        from api.main import build_app

        with TestClient(
            build_app(auth_enabled=True), raise_server_exceptions=False
        ) as client:
            yield client
    finally:
        reset_engine_cache()
        reset_restricted_state()
        mp.undo()


@contextlib.contextmanager
def _capture_sql() -> Iterator[list[tuple[str | None, str]]]:
    seen: list[tuple[str | None, str]] = []

    def listener(conn, cursor, statement, parameters, context, executemany):
        seen.append((conn.engine.url.username, statement))

    event.listen(Engine, "before_cursor_execute", listener)
    try:
        yield seen
    finally:
        event.remove(Engine, "before_cursor_execute", listener)


def _seed_finding(tenant: str) -> tuple[str, str]:
    from api.db import tenant_session
    from api.db_models_field_assessment import FaEngagement, FaNormalizedFinding

    now = "2026-12-01T00:00:00+00:00"
    eid, fid = uuid.uuid4().hex, uuid.uuid4().hex
    with tenant_session(tenant) as s:
        s.add(
            FaEngagement(
                id=eid,
                tenant_id=tenant,
                client_name="Syn Co",
                assessor_id="syn",
                assessment_type="security",
                status="in_progress",
                engagement_metadata={},
                created_at=now,
                updated_at=now,
            )
        )
        s.flush()
        s.add(
            FaNormalizedFinding(
                id=fid,
                tenant_id=tenant,
                engagement_id=eid,
                finding_type="vulnerability",
                findings_hash=uuid.uuid4().hex,
                severity="high",
                status="open",
                title="Syn finding",
                description="Synthetic.",
                source_attribution="scanner",
                created_at=now,
                updated_at=now,
            )
        )
        s.commit()
    return eid, fid


def test_restricted_runtime_serves_the_business_lifecycle_with_no_ddl(
    cluster: Cluster, current
) -> None:
    """Startup, readiness, authenticated tenant operations, the governed risk
    lifecycle with its audit trail, governance reporting and cross-tenant
    denial — on the runtime credential alone, with zero DDL statements and an
    unchanged catalog."""
    import api.db as api_db

    db = cluster.create_db(template=current[0])
    tenants = {w: f"syn-sa-{w.lower()}-{uuid.uuid4().hex[:8]}" for w in "AB"}
    for t in tenants.values():
        cluster.sql(
            db,
            "INSERT INTO tenants (tenant_id, display_name, lifecycle_state)"
            " VALUES (:t, :d, 'active')",
            t=t,
            d=f"Synthetic {t}",
        )
    before = cluster.fingerprint(db)
    migration_url_reads: list[bool] = []
    real_mig_url = api_db._db_migration_url

    def spy() -> str | None:
        migration_url_reads.append(True)
        return real_mig_url()

    with pytest.MonkeyPatch.context() as mp, _capture_sql() as seen:
        mp.setattr(api_db, "_db_migration_url", spy)
        with _restricted_app(cluster, db) as client:
            ready = client.get("/health/ready")
            assert ready.status_code == 200, ready.text
            assert ready.json()["dependencies"]["schema"] == "compatible"
            assert client.get("/health/live").json() == {"status": "live"}
            from api.auth_scopes import mint_key

            keys = {
                w: mint_key("governance:read", "governance:write", tenant_id=t)
                for w, t in tenants.items()
            }

            def call(method: str, path: str, who: str, **kw: Any):
                return client.request(
                    method, path, headers={"X-API-Key": keys[who]}, **kw
                )

            eid, fid = _seed_finding(tenants["A"])
            created = call(
                "POST",
                "/risk-acceptances",
                "A",
                json={
                    "finding_id": fid,
                    "assessment_id": eid,
                    "title": "Syn accepted risk",
                    "business_justification": "Synthetic justification.",
                    "risk_rationale": "Synthetic rationale.",
                    "accepted_by": "ciso@example.com",
                    "approval_authority": "ciso",
                    "inherent_risk": "high",
                    "residual_risk": "medium",
                    "expires_at": FUTURE,
                    "compensating_controls": [
                        {"type": "network", "description": "Synthetic segmentation."}
                    ],
                },
            )
            assert created.status_code == 201, created.text
            rid = created.json()["id"]
            for target in ("pending_approval", "approved"):
                moved = call(
                    "POST",
                    f"/risk-acceptances/{rid}/transitions",
                    "A",
                    json={"target_status": target, "reason": f"Synthetic {target}."},
                )
                assert moved.status_code == 200, moved.text
            ap = call(
                "POST",
                f"/risk-acceptances/{rid}/approvals",
                "A",
                json={"approver_name": "Syn CISO", "approval_authority": "ciso"},
            )
            assert ap.status_code == 201, ap.text
            assert (
                call(
                    "POST",
                    f"/risk-acceptances/{rid}/approvals/{ap.json()['id']}/decision",
                    "A",
                    json={"decision": "approved"},
                ).status_code
                == 200
            )
            assert (
                call(
                    "POST",
                    f"/risk-acceptances/{rid}/transitions",
                    "A",
                    json={"target_status": "active", "reason": "Synthetic active."},
                ).status_code
                == 200
            )
            rep = call(
                "POST",
                "/governance-reports",
                "A",
                json={"risk_acceptance_id": rid, "generated_by": "syn@example.com"},
            )
            assert rep.status_code == 201, rep.text
            assert call("GET", f"/risk-acceptances/{rid}", "A").status_code == 200
            # cross-tenant: tenant B can neither see nor change A's records
            assert call("GET", f"/risk-acceptances/{rid}", "B").status_code == 404
            assert (
                call(
                    "POST",
                    f"/risk-acceptances/{rid}/transitions",
                    "B",
                    json={"target_status": "expired", "reason": "x"},
                ).status_code
                == 404
            )
            listed_b = call("GET", "/risk-acceptances", "B")
            assert listed_b.status_code == 200 and all(
                x["id"] != rid for x in listed_b.json()["items"]
            )

    ddl = [s for _, s in seen if DDL_RE.match(s)]
    assert ddl == []
    assert {u for u, _ in seen} == {
        cluster.role
    }  # no elevated engine, no other identity
    assert migration_url_reads == []
    assert len(seen) > 50  # the capture observed the real workload
    assert cluster.fingerprint(db) == before
    events = [
        e
        for (e,) in cluster.sql(
            db,
            "SELECT event_type FROM risk_acceptance_audits WHERE risk_acceptance_id = :i ORDER BY event_at, id",
            i=rid,
        )
    ]
    assert events == [
        "risk_created",
        "risk_submitted",
        "risk_approved",
        "risk_activated",
    ], events
    assert cluster.sql(
        db, "SELECT count(*) FROM risk_acceptances WHERE tenant_id = :t", t=tenants["B"]
    ) == [(0,)]


def test_readiness_fails_on_a_missing_schema_and_on_stale_evidence(
    cluster: Cluster, current
) -> None:
    empty = cluster.create_db()
    with _restricted_app(cluster, empty) as client:
        ready = client.get("/health/ready")
        assert ready.status_code == 503
        assert ready.json()["detail"] in (
            "startup_validation_failed",  # the auth store check fails first here
            "db_init_failed:schema_incompatible",
        )
        assert client.app.state.db_init_ok is False
        assert client.app.state.db_init_error_code == "schema_incompatible"
        assert client.get("/health/live").status_code == 200  # liveness is distinct
    assert cluster.sql(empty, "SELECT to_regclass('public.schema_migrations')") == [
        (None,)
    ]

    db = cluster.create_db(template=current[0])
    with _restricted_app(cluster, db, FG_SCHEMA_REVALIDATE_SECONDS="0") as client:
        assert client.get("/health/ready").status_code == 200
        cluster.sql(db, "DELETE FROM schema_migrations WHERE version = '0213'")
        ready = client.get("/health/ready")
        assert ready.status_code == 503
        assert ready.json() == {"detail": "schema_authority_failed:schema_incompatible"}


def test_restricted_runtime_without_a_runtime_credential_fails_closed(
    cluster: Cluster, current
) -> None:
    from api.db import init_db, reset_engine_cache
    from api.schema_authority import SchemaAuthorityError

    with pytest.MonkeyPatch.context() as mp:
        for name in ("FG_DB_URL", "DATABASE_URL"):
            mp.delenv(name, raising=False)
        mp.setenv("FG_DB_EXECUTION_MODE", "restricted")
        mp.setenv("FG_DB_MIGRATION_URL", cluster.su(current[0]))
        reset_engine_cache()
        try:
            with pytest.raises(SchemaAuthorityError) as ei:
                init_db()
            assert ei.value.code == "runtime_credential_missing"
        finally:
            reset_engine_cache()


def test_legacy_boot_remains_the_unchanged_transitional_path(
    cluster: Cluster, current
) -> None:
    """The historical boot (mode unset) still constructs through the same
    sequence; on a current schema it applies nothing and changes nothing."""
    from api.db import init_db, reset_engine_cache

    db = cluster.create_db(template=current[0])
    before = cluster.fingerprint(db)
    with pytest.MonkeyPatch.context() as mp:
        mp.delenv("FG_DB_EXECUTION_MODE", raising=False)
        mp.setenv("FG_DB_URL", cluster.rt(db))
        mp.setenv("FG_DB_MIGRATION_URL", cluster.su(db))
        reset_engine_cache()
        try:
            with _capture_sql() as seen:
                init_db()
        finally:
            reset_engine_cache()
    assert cluster.fingerprint(db) == before
    users = {u for u, _ in seen}
    assert users == {
        make_url(cluster.su_url).username,
        cluster.role,
    }  # the elevated engine is used
    assert any(
        DDL_RE.match(s) for _, s in seen
    )  # grants: why this path is transitional
