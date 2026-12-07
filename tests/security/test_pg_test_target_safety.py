"""FG-PG-TEST-TARGET-SAFETY-001: the tests/postgres fixtures must never send
destructive SQL to an implicit, unowned, foreign, stale or changed database.

These tests drive the real tests/postgres/conftest.py fixtures with a recording
engine (no driver, no network). Each rejected path asserts that no destructive
statement was recorded, not only that an error was raised.
"""

from __future__ import annotations

import importlib.util
import re
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import create_engine, event
from sqlalchemy.exc import OperationalError
from sqlalchemy.pool import NullPool

from tests.postgres import pg_target
from tests.postgres.pg_target import (
    IDENTITY_SQL,
    PgBinding,
    PgTargetRefused,
    checkout_guard,
    identity_from_row,
)

ROOT = Path(__file__).resolve().parents[2]
CONFTEST = ROOT / "tests" / "postgres" / "conftest.py"

PROJECT = "fg-dbverify-20261206000000-0a1b2c3d"
PASSWORD = "synthetic-pw-7f3a"
DSN = f"postgresql+psycopg://fg_app:{PASSWORD}@127.0.0.1:49152/frostgate"
GOOD_ROW: tuple[Any, ...] = (
    "frostgate",
    "7716318511401246764",
    "2026-12-06 22:00:00+00",
    [f"fg.dbverify_project={PROJECT}"],
)
DESTRUCTIVE = re.compile(
    r"\b(TRUNCATE|DELETE|DROP|ALTER|RESET|INSERT|UPDATE|CREATE|GRANT)\b", re.I
)
PG_ENV = (
    "FG_POSTGRES_TESTS",
    "FG_POSTGRES_DSN",
    "FG_POSTGRES_EXPECT_PROJECT",
    "FG_DB_URL",
    "PGHOSTADDR",
    "PGSERVICE",
)


class _Result:
    def __init__(self, row: Any) -> None:
        self._row = row

    def first(self) -> Any:
        return self._row


class _Conn:
    def __init__(self, engine: _Engine) -> None:
        self._engine = engine

    def execute(self, stmt: Any, *args: Any, **kwargs: Any) -> _Result:
        sql = str(stmt)
        self._engine.sql.append(sql)
        if sql == IDENTITY_SQL:
            row = self._engine.rows.pop(0) if self._engine.rows else None
            return _Result(row)
        return _Result(None)

    def __enter__(self) -> _Conn:
        return self

    def __exit__(self, *exc: Any) -> None:
        return None


def _no_dbapi() -> Any:
    raise AssertionError("the recording engine never opens a DBAPI connection")


class _Engine:
    """Recording stand-in: identity answers come from `rows` in order."""

    def __init__(self, rows: list[Any], connect_error: Exception | None) -> None:
        self.rows = rows
        self.connect_error = connect_error
        self.sql: list[str] = []
        self.disposed = False
        self.pool = NullPool(_no_dbapi)

    def _open(self) -> _Conn:
        if self.connect_error is not None:
            raise self.connect_error
        return _Conn(self)

    def connect(self) -> _Conn:
        return self._open()

    def begin(self) -> _Conn:
        return self._open()

    def dispose(self) -> None:
        self.disposed = True


class Recorder:
    def __init__(self) -> None:
        self.engines: list[_Engine] = []
        self.rows: list[Any] = []
        self.connect_error: Exception | None = None

    def factory(self, url: Any, **kwargs: Any) -> _Engine:
        engine = _Engine(self.rows, self.connect_error)
        self.engines.append(engine)
        return engine

    @property
    def sql(self) -> list[str]:
        return [s for e in self.engines for s in e.sql]

    def destructive(self) -> list[str]:
        return [s for s in self.sql if s != IDENTITY_SQL and DESTRUCTIVE.search(s)]


def _load_conftest() -> Any:
    spec = importlib.util.spec_from_file_location(
        "_fg_pg_conftest_under_test", CONFTEST
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def lane(monkeypatch: pytest.MonkeyPatch) -> Iterator[tuple[Any, Recorder]]:
    for name in PG_ENV:
        monkeypatch.delenv(name, raising=False)
    module = _load_conftest()
    recorder = Recorder()
    monkeypatch.setattr(module, "create_engine", recorder.factory)
    yield module, recorder


def _valid_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("FG_POSTGRES_TESTS", "1")
    monkeypatch.setenv("FG_POSTGRES_DSN", DSN)
    monkeypatch.setenv("FG_POSTGRES_EXPECT_PROJECT", PROJECT)
    monkeypatch.setenv("FG_DB_URL", DSN)


def _bind(module: Any) -> PgBinding:
    return next(module._pg_binding.__wrapped__())


def _clean(module: Any, binding: PgBinding) -> None:
    next(module._pg_clean_state.__wrapped__(binding))


def _refused(module: Any, recorder: Recorder) -> str:
    # Catch skips too: an enabled lane that skips instead of failing must make
    # this test fail, not skip it.
    with pytest.raises((pytest.fail.Exception, pytest.skip.Exception)) as info:
        _bind(module)
    assert info.type is pytest.fail.Exception, f"enabled lane skipped: {info.value}"
    assert recorder.destructive() == []
    assert PASSWORD not in str(info.value)
    return str(info.value)


# ---------------------------------------------------------------------------
# Negative: rejected before any destructive SQL
# ---------------------------------------------------------------------------


def test_enabled_without_dsn_is_refused_without_any_connection(lane, monkeypatch):
    module, recorder = lane
    monkeypatch.setenv("FG_POSTGRES_TESTS", "1")
    msg = _refused(module, recorder)
    assert "FG_POSTGRES_DSN is required" in msg
    assert recorder.engines == []  # no implicit 127.0.0.1:5432 engine


def test_fg_db_url_is_not_a_fallback_target(lane, monkeypatch):
    module, recorder = lane
    monkeypatch.setenv("FG_POSTGRES_TESTS", "1")
    monkeypatch.setenv("FG_POSTGRES_EXPECT_PROJECT", PROJECT)
    monkeypatch.setenv("FG_DB_URL", DSN)
    assert "FG_POSTGRES_DSN is required" in _refused(module, recorder)
    assert recorder.engines == []


@pytest.mark.parametrize(
    "dsn",
    [
        "not a database url",
        f"sqlite:///{PASSWORD}.db",
        f"postgresql://fg_app:{PASSWORD}@127.0.0.1:49152/frostgate",
        f"postgresql+psycopg://fg_app:{PASSWORD}@/frostgate",
        f"postgresql+psycopg://fg_app:{PASSWORD}@127.0.0.1/frostgate",
        f"postgresql+psycopg://fg_app:{PASSWORD}@127.0.0.1:49152/",
        f"postgresql+psycopg://fg_app:{PASSWORD}@127.0.0.1:49152/frostgate?host=10.0.0.5",
        f"postgresql+psycopg://fg_app:{PASSWORD}@127.0.0.1:49152/frostgate?options=-c%20fg.dbverify_project%3Dx",
    ],
)
def test_invalid_or_unsupported_dsn_is_refused(lane, monkeypatch, dsn):
    module, recorder = lane
    _valid_env(monkeypatch)
    monkeypatch.setenv("FG_POSTGRES_DSN", dsn)
    monkeypatch.delenv("FG_DB_URL")
    assert "Postgres test target refused" in _refused(module, recorder)
    assert recorder.engines == []


def test_missing_expected_project_is_refused(lane, monkeypatch):
    module, recorder = lane
    _valid_env(monkeypatch)
    monkeypatch.delenv("FG_POSTGRES_EXPECT_PROJECT")
    assert "FG_POSTGRES_EXPECT_PROJECT is required" in _refused(module, recorder)
    assert recorder.engines == []


@pytest.mark.parametrize(
    "project", ["fg-core", "postgres", "frostgate", "fg-dbverify-"]
)
def test_shared_or_non_run_project_is_refused(lane, monkeypatch, project):
    module, recorder = lane
    _valid_env(monkeypatch)
    monkeypatch.setenv("FG_POSTGRES_EXPECT_PROJECT", project)
    assert "per-run" in _refused(module, recorder)
    assert recorder.engines == []


@pytest.mark.parametrize(
    "name,value",
    [
        ("FG_DB_URL", f"postgresql+psycopg://dev:{PASSWORD}@127.0.0.1:5432/frostgate"),
        ("FG_DB_URL", "::not a url::"),
        ("PGHOSTADDR", "10.0.0.5"),
        ("PGSERVICE", "shared"),
    ],
)
def test_ambiguous_target_configuration_is_refused(lane, monkeypatch, name, value):
    module, recorder = lane
    _valid_env(monkeypatch)
    monkeypatch.setenv(name, value)
    assert "Postgres test target refused" in _refused(module, recorder)
    assert recorder.engines == []


@pytest.mark.parametrize(
    "row,reason",
    [
        ((*GOOD_ROW[:3], None), "no database-level ownership marker"),
        ((*GOOD_ROW[:3], ["search_path=public"]), "no database-level ownership marker"),
        (
            (*GOOD_ROW[:3], ["fg.dbverify_project=fg-dbverify-other-run"]),
            "not bound to",
        ),
        (
            (*GOOD_ROW[:3], ["fg.dbverify_project=fg-dbverify-20261205000000-stale"]),
            "not bound to",
        ),
        (None, "identity cannot be established"),
        (
            ("frostgate", None, GOOD_ROW[2], GOOD_ROW[3]),
            "identity cannot be established",
        ),
        (
            ("frostgate", GOOD_ROW[1], None, GOOD_ROW[3]),
            "identity cannot be established",
        ),
        (("postgres", *GOOD_ROW[1:]), "connected database is not"),
        ((*GOOD_ROW[:3], "fg.dbverify_project=" + PROJECT), "malformed"),
        ((*GOOD_ROW[:3], [GOOD_ROW[3][0], "fg.dbverify_project=x"]), "ambiguous"),
    ],
)
def test_unowned_foreign_stale_or_unknown_target_is_refused(
    lane, monkeypatch, row, reason
):
    module, recorder = lane
    _valid_env(monkeypatch)
    recorder.rows.append(row)
    assert reason in _refused(module, recorder)
    assert len(recorder.engines) == 1 and recorder.engines[0].disposed
    assert recorder.sql == [IDENTITY_SQL]


def test_unreachable_enabled_database_fails_not_skips(lane, monkeypatch):
    module, recorder = lane
    _valid_env(monkeypatch)
    recorder.connect_error = OperationalError("connect", {}, Exception("refused"))
    assert "not reachable: OperationalError" in _refused(module, recorder)
    assert recorder.sql == []


@pytest.mark.parametrize(
    "changed",
    [
        ("frostgate", "1111111111111111111", *GOOD_ROW[2:]),  # different cluster
        (*GOOD_ROW[:2], "2026-12-06 23:59:59+00", GOOD_ROW[3]),  # restarted/replaced
        (*GOOD_ROW[:3], None),  # ownership marker removed
        (*GOOD_ROW[:3], ["fg.dbverify_project=fg-dbverify-other-run"]),  # re-bound
    ],
)
def test_target_change_after_verification_blocks_cleanup(lane, monkeypatch, changed):
    module, recorder = lane
    _valid_env(monkeypatch)
    recorder.rows.extend([GOOD_ROW, changed])
    binding = _bind(module)
    with pytest.raises(PgTargetRefused):
        _clean(module, binding)
    assert recorder.sql == [IDENTITY_SQL, IDENTITY_SQL]
    assert recorder.destructive() == []


class _Cursor:
    def __init__(self, row: Any, log: list[str]) -> None:
        self._row, self._log = row, log

    def execute(self, sql: str) -> None:
        self._log.append(sql)

    def fetchone(self) -> Any:
        return self._row

    def close(self) -> None:
        self._log.append("close")


class _DbapiConn:
    def __init__(self, row: Any) -> None:
        self.row = row
        self.log: list[str] = []

    def cursor(self) -> _Cursor:
        return _Cursor(self.row, self.log)

    def rollback(self) -> None:
        self.log.append("rollback")


def _pinned_target() -> tuple[Any, Any]:
    target = pg_target.resolve_target(
        {"FG_POSTGRES_DSN": DSN, "FG_POSTGRES_EXPECT_PROJECT": PROJECT}
    )
    return target, identity_from_row(GOOD_ROW)


def test_pool_checkout_reverifies_every_connection():
    target, pinned = _pinned_target()
    guard = checkout_guard(target, pinned)
    ok = _DbapiConn(GOOD_ROW)
    guard(ok, None, None)
    assert ok.log == [IDENTITY_SQL, "close", "rollback"]
    with pytest.raises(PgTargetRefused, match="changed after verification"):
        guard(
            _DbapiConn(("frostgate", "1111111111111111111", *GOOD_ROW[2:])), None, None
        )
    with pytest.raises(PgTargetRefused, match="no database-level ownership marker"):
        guard(_DbapiConn((*GOOD_ROW[:3], None)), None, None)


def test_checkout_guard_is_installed_on_the_bound_engine(lane, monkeypatch):
    module, recorder = lane
    _valid_env(monkeypatch)
    recorder.rows.append(GOOD_ROW)
    binding = _bind(module)
    assert len(binding.engine.pool.dispatch.checkout) == 1


def test_ownership_is_read_from_the_database_level_setting_not_the_session():
    # A session SET can forge current_setting(); pg_db_role_setting is the
    # database-level stamp written by verification_target.sh bind.
    assert "pg_db_role_setting" in IDENTITY_SQL and "s.setrole = 0" in IDENTITY_SQL
    assert "current_setting" not in IDENTITY_SQL
    assert "current_setting('fg.dbverify_project'" not in CONFTEST.read_text()


# ---------------------------------------------------------------------------
# Positive
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("flag", [None, "", "0", "false", "no"])
def test_disabled_lane_skips_without_touching_any_database(lane, monkeypatch, flag):
    module, recorder = lane
    if flag is not None:
        monkeypatch.setenv("FG_POSTGRES_TESTS", flag)
    monkeypatch.setenv("FG_DB_URL", DSN)
    with pytest.raises(pytest.skip.Exception):
        _bind(module)
    assert recorder.engines == []


def test_owned_target_is_accepted_and_cleanup_runs_after_reverification(
    lane, monkeypatch
):
    module, recorder = lane
    _valid_env(monkeypatch)
    recorder.rows.extend([GOOD_ROW, GOOD_ROW])
    binding = _bind(module)
    assert module.pg_engine.__wrapped__(binding) is binding.engine
    assert binding.pinned.project == PROJECT
    _clean(module, binding)
    sql = recorder.sql
    assert sql[:2] == [IDENTITY_SQL, IDENTITY_SQL]
    assert sql[2:] == list(pg_target.CLEAN_STATE_SQL)
    assert any(s.startswith("TRUNCATE") for s in sql[2:])


def test_session_teardown_disposes_the_bound_engine(lane, monkeypatch):
    module, recorder = lane
    _valid_env(monkeypatch)
    recorder.rows.append(GOOD_ROW)
    gen = module._pg_binding.__wrapped__()
    next(gen)
    with pytest.raises(StopIteration):
        next(gen)
    assert recorder.engines[0].disposed


def test_real_engine_url_is_passed_as_object_not_rendered_string(lane, monkeypatch):
    module, recorder = lane
    _valid_env(monkeypatch)
    recorder.rows.append(GOOD_ROW)
    seen: list[Any] = []
    monkeypatch.setattr(
        module,
        "create_engine",
        lambda url, **kw: (seen.append((url, kw)), recorder.factory(url))[1],
    )
    _bind(module)
    url, kwargs = seen[0]
    assert url.port == 49152 and url.database == "frostgate"
    assert kwargs == {"pool_pre_ping": True}
    # A real Engine accepts the guard on its pool.
    real = create_engine(url)
    event.listen(real.pool, "checkout", checkout_guard(*_pinned_target()))
    assert len(real.pool.dispatch.checkout) == 1


def test_release_lane_supplies_an_explicit_owned_target():
    recipe = (ROOT / "Makefile").read_text()
    block = recipe.split("\ndb-postgres-test:", 1)[1].split("\n\n", 1)[0]
    line = next(x for x in block.splitlines() if "FG_POSTGRES_TESTS=1" in x)
    assert 'FG_POSTGRES_DSN="$$dsn"' in line
    assert 'FG_DB_URL="$$dsn"' in line
    assert 'FG_POSTGRES_EXPECT_PROJECT="$(FG_DBVERIFY_PROJECT)"' in line
    assert "check_pg_lane_junit.py" in block
