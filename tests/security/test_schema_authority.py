"""FG-PRODUCTION-RELEASE-AUTHORITY-001A — execution modes, credential
separation, readiness sanitization and static schema-authority guards.

No database: the PostgreSQL behaviour is proven by
tests/test_schema_authority_postgres.py on PG16 and PG18.
"""

from __future__ import annotations

import ast
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

REPO = Path(__file__).resolve().parents[2]
SECRET = "pw-SUPERSECRET-0001"


def _src(rel: str) -> str:
    return (REPO / rel).read_text(encoding="utf-8")


def _func(rel: str, name: str) -> ast.FunctionDef:
    for node in ast.walk(ast.parse(_src(rel))):
        if (
            isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
            and node.name == name
        ):
            return node  # type: ignore[return-value]
    raise AssertionError(f"{rel}: {name} not found")


def _called(node: ast.AST) -> set[str]:
    out: set[str] = set()
    for n in ast.walk(node):
        if isinstance(n, ast.Call):
            f = n.func
            out.add(f.attr if isinstance(f, ast.Attribute) else getattr(f, "id", ""))
    return out


# ─────────────────────────────────────────────────────────────────────────────
# Modes
# ─────────────────────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("raw", "mode"),
    [
        (None, "legacy_boot"),
        ("", "legacy_boot"),
        ("  ", "legacy_boot"),
        ("restricted", "restricted"),
        (" RESTRICTED ", "restricted"),
        ("migrator", "migrator"),
        ("legacy_boot", "legacy_boot"),
    ],
)
def test_execution_mode_resolution_is_deterministic(raw, mode) -> None:
    from api.schema_authority import resolve_execution_mode

    env = {} if raw is None else {"FG_DB_EXECUTION_MODE": raw}
    assert resolve_execution_mode(env) == mode


@pytest.mark.parametrize(
    "raw", ["restrict", "runtime", "legacy", "off", "1", "restricted;"]
)
def test_unknown_execution_mode_fails_closed(raw) -> None:
    from api.schema_authority import SchemaAuthorityError, resolve_execution_mode

    with pytest.raises(SchemaAuthorityError) as ei:
        resolve_execution_mode({"FG_DB_EXECUTION_MODE": raw})
    assert ei.value.code == "execution_mode_invalid"


def test_production_legacy_boot_is_reported_as_transitional(caplog) -> None:
    from api.schema_authority import report_execution_mode

    env = {"FG_ENV": "prod", "FG_DB_MIGRATION_URL": f"postgresql://u:{SECRET}@h/d"}
    with caplog.at_level("INFO", logger="frostgate.schema_authority"):
        report_execution_mode("legacy_boot", env)
    assert "schema_authority.legacy_boot_ddl" in caplog.text
    assert "release_authority=not_established" in caplog.text
    assert "FG_DB_MIGRATION_URL" in caplog.text and SECRET not in caplog.text


# ─────────────────────────────────────────────────────────────────────────────
# Ledger compatibility (pure)
# ─────────────────────────────────────────────────────────────────────────────

EXP = ["0001", "0002", "0003", "0004"]


@pytest.mark.parametrize(
    ("applied", "code", "ok"),
    [
        (set(EXP), "compatible", True),
        (set(EXP) | {"0005"}, "schema_ahead", True),
        (set(), "schema_missing", False),
        ({"0001", "0002", "0003"}, "required_migration_missing", False),
        ({"0001", "0003", "0004"}, "ledger_gap", False),
        (set(EXP) | {"0002a"}, "ledger_inconsistent", False),
        ({"0001", "0002", "0003", "0005"}, "required_migration_missing", False),
        ({"0001", "0002a"}, "ledger_inconsistent", False),
    ],
)
def test_ledger_analysis(applied, code, ok) -> None:
    from api.schema_authority import analyze_ledger

    a = analyze_ledger(EXP, applied)
    assert (a.code, a.runtime_compatible, a.artifact_head) == (code, ok, "0004")


# ─────────────────────────────────────────────────────────────────────────────
# Credential separation
# ─────────────────────────────────────────────────────────────────────────────

_PROD = {
    "FG_ENV": "prod",
    "FG_SIGNING_SECRET": "s",
    "FG_INTERNAL_AUTH_SECRET": "s",
    "FG_API_KEY": "s",
    "FG_KEY_PEPPER": "s",
    "STRIPE_SECRET_KEY": "s",
    "STRIPE_WEBHOOK_SECRET": "s",
    "FG_ANTHROPIC_API_KEY": "s",
}


def test_restricted_runtime_requires_the_runtime_credential_not_database_url() -> None:
    from api.config.required_env import get_missing_required_env

    env = {**_PROD, "FG_DB_EXECUTION_MODE": "restricted"}
    assert get_missing_required_env(env) == ["FG_DB_URL"]
    assert get_missing_required_env({**env, "FG_DB_URL": "postgresql://x"}) == []
    assert "FG_DB_MIGRATION_URL" not in get_missing_required_env(env)


def test_legacy_required_env_list_is_unchanged() -> None:
    from api.config.required_env import REQUIRED_PROD_ENV_VARS, get_missing_required_env

    assert REQUIRED_PROD_ENV_VARS[0] == "DATABASE_URL"
    assert get_missing_required_env(dict(_PROD)) == ["DATABASE_URL"]


def test_restricted_runtime_never_falls_back_to_another_database(monkeypatch) -> None:
    import api.db as db
    from api.schema_authority import SchemaAuthorityError

    monkeypatch.delenv("FG_DB_URL", raising=False)
    monkeypatch.setenv("FG_DB_MIGRATION_URL", f"postgresql://u:{SECRET}@h/d")
    monkeypatch.setenv("DATABASE_URL", f"postgresql://u:{SECRET}@h/d")
    monkeypatch.setenv("FG_DB_EXECUTION_MODE", "restricted")
    with pytest.raises(SchemaAuthorityError) as ei:
        db._db_url()
    assert ei.value.code == "runtime_credential_missing" and SECRET not in str(ei.value)
    # legacy keeps the historical SQLite default for development and tests
    monkeypatch.delenv("FG_DB_EXECUTION_MODE")
    assert db._db_url().startswith("sqlite")


def test_restricted_runtime_refuses_sqlite_and_migrator_mode_refuses_init(
    monkeypatch, tmp_path
) -> None:
    import api.db as db
    from api.schema_authority import SchemaAuthorityError

    monkeypatch.setenv("FG_DB_EXECUTION_MODE", "restricted")
    with pytest.raises(SchemaAuthorityError) as ei:
        db.init_db(sqlite_path=str(tmp_path / "x.db"))
    assert ei.value.code == "restricted_runtime_requires_postgres"
    monkeypatch.setenv("FG_DB_EXECUTION_MODE", "migrator")
    with pytest.raises(SchemaAuthorityError) as ei:
        db.init_db(sqlite_path=str(tmp_path / "x.db"))
    assert ei.value.code == "migrator_mode_not_servable"
    assert not (tmp_path / "x.db").exists()


def test_existing_sqlite_development_initialization_is_preserved(
    monkeypatch, tmp_path
) -> None:
    import api.db as db

    monkeypatch.delenv("FG_DB_EXECUTION_MODE", raising=False)
    monkeypatch.delenv("FG_DB_URL", raising=False)
    path = tmp_path / "dev.db"
    db.reset_engine_cache()
    try:
        db.init_db(sqlite_path=str(path))
        from sqlalchemy import inspect

        assert (
            "tenant_credentials"
            in inspect(db.get_engine(sqlite_path=str(path))).get_table_names()
        )
    finally:
        db.reset_engine_cache()


@pytest.mark.parametrize(
    ("env", "code"),
    [
        ({}, "migration_credential_missing"),
        (
            {
                "FG_DB_URL": "postgresql://rt:x@h/d",
                "DATABASE_URL": "postgresql://o:x@h/d",
            },
            "migration_credential_missing",
        ),
        (
            {"FG_DB_MIGRATION_URL": "sqlite:////tmp/x.db"},
            "migration_credential_not_postgres",
        ),
        ({"FG_DB_MIGRATION_URL": "::::"}, "migration_credential_invalid"),
        ({"FG_DB_MIGRATION_URL": "postgresql://m:x@h/d"}, "runtime_role_unspecified"),
        (
            {
                "FG_DB_MIGRATION_URL": "postgresql://m:x@h/d",
                "FG_DB_RUNTIME_ROLE": "a b",
            },
            "runtime_role_invalid",
        ),
        (
            {
                "FG_DB_MIGRATION_URL": "postgresql://m:x@h/d",
                "FG_DB_RUNTIME_ROLE": "fg_app",
                "FG_MIGRATOR_LOCK_TIMEOUT_SECONDS": "soon",
            },
            "lock_timeout_invalid",
        ),
    ],
)
def test_migrator_configuration_refusals_never_connect(env, code) -> None:
    from api.schema_migrator import run

    rc, ev = run(["--apply"], env)
    assert (rc, ev["code"], ev["result"]) == (2, code, "refused")
    assert "x@h" not in str(ev)


# ─────────────────────────────────────────────────────────────────────────────
# Lifespan and readiness
# ─────────────────────────────────────────────────────────────────────────────


@pytest.mark.parametrize("mode", ["migrator", "bogus"])
def test_api_lifespan_refuses_migrator_and_unknown_modes(monkeypatch, mode) -> None:
    from fastapi.testclient import TestClient

    from api.main import build_app

    monkeypatch.setenv("FG_DB_EXECUTION_MODE", mode)
    with pytest.raises(Exception) as ei:
        with TestClient(build_app(auth_enabled=False)):
            pass
    assert (
        "migrator" in str(ei.value)
        or getattr(ei.value, "code", "") == "execution_mode_invalid"
    )


def _ready_client(monkeypatch, tmp_path):
    from fastapi.testclient import TestClient

    from api.main import build_app

    db = tmp_path / "ready.db"
    db.write_bytes(b"")
    monkeypatch.delenv("FG_DB_URL", raising=False)
    monkeypatch.setenv("FG_SQLITE_PATH", str(db))
    app = build_app(auth_enabled=False)
    app.state.startup_validation = SimpleNamespace(has_errors=False)
    app.state.db_init_ok = True
    return app, TestClient(app, raise_server_exceptions=False)


def test_readiness_db_init_failure_exposes_a_code_not_the_exception(
    monkeypatch, tmp_path
) -> None:
    app, client = _ready_client(monkeypatch, tmp_path)
    app.state.db_init_ok = False
    app.state.db_init_error = (
        f"OperationalError: password authentication failed {SECRET}@db.internal"
    )
    app.state.db_init_error_code = None
    r = client.get("/health/ready")
    assert (r.status_code, r.json()) == (503, {"detail": "db_init_failed"})
    app.state.db_init_error_code = "schema_incompatible"
    assert client.get("/health/ready").json() == {
        "detail": "db_init_failed:schema_incompatible"
    }


def test_readiness_dependency_failures_are_sanitized(monkeypatch, tmp_path) -> None:
    import api.health as health

    class Boom:
        def check_redis(self):
            raise ConnectionError(f"redis://:{SECRET}@redis.internal:6379 refused")

    monkeypatch.setenv("FG_RL_ENABLED", "true")
    monkeypatch.setenv("FG_RL_BACKEND", "redis")
    monkeypatch.setattr(health, "get_health_checker", lambda: Boom())
    _, client = _ready_client(monkeypatch, tmp_path)
    r = client.get("/health/ready")
    assert r.status_code == 503
    assert r.json() == {"detail": "dependencies_unhealthy: redis"}
    assert SECRET not in r.text and "internal" not in r.text


def test_readiness_missing_sqlite_database_does_not_disclose_the_path(
    monkeypatch, tmp_path
) -> None:
    _, client = _ready_client(monkeypatch, tmp_path)
    monkeypatch.setenv("FG_SQLITE_PATH", str(tmp_path / "absent" / "secret-path.db"))
    r = client.get("/health/ready")
    assert (r.status_code, r.json()) == (503, {"detail": "db_missing"})


# ─────────────────────────────────────────────────────────────────────────────
# Static guards (regression controls for the mutation campaign)
# ─────────────────────────────────────────────────────────────────────────────

_SCHEMA_MUTATORS = {
    "create_all",
    "apply_migrations",
    "construct_schema",
    "_db_migration_url",
    "create_engine",
    "_grant_runtime_role_access",
    "_grant_runtime_role_access_to",
    "_auto_migrate_sqlite",
    "_ensure_connectors_sqlite",
}


def test_restricted_boot_path_contains_no_schema_mutation() -> None:
    restricted = _func("api/db.py", "_init_db_restricted")
    # allowlist: the restricted boot may only resolve its engine and verify
    assert _called(restricted) <= {
        "SchemaAuthorityError",
        "verify_restricted_runtime",
        "get_engine",
        "str",
        "strip",
    }, _called(restricted)
    assert "verify_restricted_runtime" in _called(restricted)
    verify = _func("api/schema_authority.py", "verify_restricted_runtime")
    assert _called(verify) & _SCHEMA_MUTATORS == set()
    # init_db returns right after the restricted branch, before any DDL
    init = _func("api/db.py", "init_db")
    branch = next(
        n
        for n in ast.walk(init)
        if isinstance(n, ast.If) and "MODE_RESTRICTED" in ast.unparse(n.test)
    )
    assert [type(s).__name__ for s in branch.body] == ["Expr", "Return"]
    assert "_init_db_restricted" in ast.unparse(branch.body[0])
    first_ddl = min(
        n.lineno
        for n in ast.walk(init)
        if isinstance(n, ast.Call)
        and ast.unparse(n.func).endswith(("create_all", "construct_schema"))
    )
    assert branch.lineno < first_ddl


def test_schema_authority_sql_is_read_only() -> None:
    tree = ast.parse(_src("api/schema_authority.py"))
    sql = [
        a.value
        for n in ast.walk(tree)
        if isinstance(n, ast.Call) and getattr(n.func, "id", "") == "text"
        for a in n.args
        if isinstance(a, ast.Constant) and isinstance(a.value, str)
    ]
    assert len(sql) >= 4
    assert all(s.strip().upper().startswith("SELECT") for s in sql), sql
    assert "create_engine" not in _called(tree) and "make_url" not in _src(
        "api/schema_authority.py"
    )


def test_runtime_role_assertions_cover_every_required_property() -> None:
    from api.schema_authority import _ROLE_CODES

    assert set(_ROLE_CODES) == {
        "runtime_role_superuser",
        "runtime_role_bypassrls",
        "runtime_role_createrole",
        "runtime_role_createdb",
        "runtime_role_database_create",
        "runtime_role_schema_create",
        "runtime_role_owns_relations",
        "runtime_role_owns_schemas",
        "runtime_role_elevated_membership",
    }
    verify = ast.unparse(_func("api/schema_authority.py", "verify_restricted_runtime"))
    assert (
        "runtime_role_violations" in verify and "check_schema_compatibility" in verify
    )


def test_canonical_construction_has_one_owner() -> None:
    """The legacy boot and the migrator share construct_schema; neither carries
    its own create_all / apply_migrations (no second migration engine)."""
    tree = ast.parse(_src("api/db.py"))
    owners = {
        f.name
        for f in ast.walk(tree)
        if isinstance(f, ast.FunctionDef) and {"apply_migrations"} & _called(f)
    }
    assert owners == {"construct_schema"}
    mig = _src("api/schema_migrator.py")
    mig_calls = _called(ast.parse(mig))
    assert "construct_schema" in mig_calls
    assert not {"apply_migrations", "_apply_sql", "create_all", "glob"} & mig_calls


def test_migrator_does_not_import_a_server_or_workers() -> None:
    tree = ast.parse(_src("api/schema_migrator.py"))
    imported = {
        (n.module or "") if isinstance(n, ast.ImportFrom) else a.name
        for n in ast.walk(tree)
        if isinstance(n, (ast.Import, ast.ImportFrom))
        for a in n.names
    }
    banned = (
        "api.main",
        "uvicorn",
        "fastapi",
        "admin_gateway",
        "agent",
        "services",
        "jobs",
        "threading",
    )
    assert not [m for m in imported if m.startswith(banned)], imported


def test_migrator_never_reads_the_runtime_or_legacy_credential_as_authority() -> None:
    url_fn = ast.unparse(_func("api/schema_migrator.py", "_migration_url"))
    assert "FG_DB_MIGRATION_URL" in url_fn
    assert "FG_DB_URL" not in url_fn and "DATABASE_URL" not in url_fn
    assert "release_authorization" in _src("api/schema_migrator.py")
    gate = _func("api/schema_migrator.py", "release_authorization")
    body = gate.body[1:] if isinstance(gate.body[0], ast.Expr) else gate.body
    code = "\n".join(ast.unparse(b) for b in body)
    # Stage A: nothing — in particular no environment flag — constitutes approval
    assert code == "return 'not_enforced'"


def test_public_readiness_detail_never_interpolates_exception_text() -> None:
    ready = _func("api/main.py", "health_ready")
    bad = []
    for n in ast.walk(ready):
        if isinstance(n, ast.Call) and getattr(n.func, "id", "") == "HTTPException":
            for kw in n.keywords:
                if kw.arg == "detail":
                    # type(exc).__name__ (a class name) is allowed; the exception
                    # value, its message and the stored error text are not.
                    class_only = {
                        id(a)
                        for c in ast.walk(kw.value)
                        if isinstance(c, ast.Call)
                        and getattr(c.func, "id", "") == "type"
                        for a in c.args
                    }
                    for sub in ast.walk(kw.value):
                        if (
                            isinstance(sub, ast.Name)
                            and sub.id in {"exc", "e", "err"}
                            and id(sub) not in class_only
                        ):
                            bad.append(ast.unparse(kw.value))
                        if isinstance(sub, ast.Attribute) and sub.attr in {
                            "message",
                            "db_init_error",
                        }:
                            bad.append(ast.unparse(kw.value))
        if isinstance(n, ast.Call) and ast.unparse(n.func).endswith("failures.append"):
            assert all(isinstance(a, ast.Constant) for a in n.args), ast.unparse(n)
    assert bad == []


def test_lifespan_resolves_the_mode_and_refuses_the_migrator() -> None:
    lifespan = ast.unparse(_func("api/main.py", "lifespan"))
    assert "resolve_execution_mode()" in lifespan
    assert "MODE_MIGRATOR" in lifespan and "cannot serve the API" in lifespan
    ready = ast.unparse(_func("api/main.py", "health_ready"))
    assert "revalidate_restricted_runtime" in ready


def test_schema_authority_invariant_is_registered_on_both_postgres_majors() -> None:
    invs = yaml.safe_load(_src("tools/testing/policy/invariants.yaml"))
    inv = next(i for i in invs if i["id"] == "INV-SCHEMA-AUTHORITY-001")
    replay = {
        e["test_nodeid"] for e in inv["enforced_by"] if e["lane"] == "migrations-replay"
    }
    assert {
        "tests/test_schema_authority_postgres.py::test_restricted_runtime_serves_the_business_lifecycle_with_no_ddl",
        "tests/test_schema_authority_postgres.py::test_restricted_runtime_refuses_incompatible_schemas_without_touching_them",
        "tests/test_schema_authority_postgres.py::test_restricted_runtime_refuses_privileged_runtime_identities",
        "tests/test_schema_authority_postgres.py::test_concurrent_migrators_apply_each_migration_once",
    } <= replay
    ci = _src(".github/workflows/ci.yml")
    assert ci.count("tests/test_schema_authority_postgres.py") >= 2
