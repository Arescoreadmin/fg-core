"""FG-C1-IDENTITY-WORKER-RESTRICTED-ROLE-001 (C1-GAP-0035) — worker DB role guard.

The identity projection worker must refuse to start on PostgreSQL unless it is
connected as the restricted ``fg_identity_worker`` role with no elevated
attribute (C1-GAP-0035: never owner-level authority). Unit level, no database; the real PostgreSQL behaviour is proven
in tests/test_identity_worker_role_postgres.py.
"""

from __future__ import annotations

import logging
import threading
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from admin_gateway.identity import worker_main
from admin_gateway.identity.worker_main import (
    WORKER_DB_ROLE,
    WorkerRoleRefused,
    assert_restricted_worker_role,
)

# Required CI: fg-fast selects -m "smoke or contract or security".
pytestmark = pytest.mark.security


class _Session:
    def __init__(self, dialect: str, row: tuple | None = None) -> None:
        self._dialect = dialect
        self._row = row
        self.closed = False
        self.executed = 0

    def get_bind(self):
        return SimpleNamespace(dialect=SimpleNamespace(name=self._dialect))

    def execute(self, *_a, **_k):
        self.executed += 1
        return SimpleNamespace(one=lambda: self._row)

    def close(self) -> None:
        self.closed = True


_CLEAN = (False,) * 7  # 5 attributes, no membership, no excess privilege


def _factory(session: _Session):
    return lambda: session


def test_restricted_worker_role_is_accepted() -> None:
    s = _Session("postgresql", (WORKER_DB_ROLE, *_CLEAN))
    assert_restricted_worker_role(_factory(s))
    assert s.closed


@pytest.mark.parametrize(
    "attrs,expected",
    [
        ((True, False, False, False), "SUPERUSER"),
        ((False, True, False, False), "BYPASSRLS"),
        ((False, False, True, False), "CREATEROLE"),
        ((False, False, False, True), "CREATEDB"),
        ((True, True, True, True), "SUPERUSER,BYPASSRLS,CREATEROLE,CREATEDB"),
    ],
)
def test_elevated_attributes_are_refused(attrs, expected) -> None:
    s = _Session("postgresql", (WORKER_DB_ROLE, *attrs, False, False, False))
    with pytest.raises(
        WorkerRoleRefused, match=f"elevated_role_attributes:{expected}$"
    ):
        assert_restricted_worker_role(_factory(s))
    assert s.closed


def test_owner_credential_is_refused() -> None:
    # An owner-level (superuser) credential.
    s = _Session("postgresql", ("postgres", True, True, True, True, False, False, True))
    with pytest.raises(WorkerRoleRefused, match="elevated_role_attributes"):
        assert_restricted_worker_role(_factory(s))


@pytest.mark.parametrize("name", ["fg_app", "fg_user", "FG_IDENTITY_WORKER", ""])
def test_restricted_role_with_another_name_is_refused(name) -> None:
    # A restricted role that is not the worker role would match no 0218 policy
    # and silently project nothing.
    s = _Session("postgresql", (name, *_CLEAN))
    with pytest.raises(WorkerRoleRefused, match="^unexpected_role$"):
        assert_restricted_worker_role(_factory(s))


def test_sqlite_is_exempt_and_runs_no_query() -> None:
    s = _Session("sqlite")
    assert_restricted_worker_role(_factory(s))
    assert s.executed == 0 and s.closed


def _run_worker_with(session: _Session | Exception, caplog) -> int | str | None:
    def factory():
        if isinstance(session, Exception):
            raise session
        return session

    stop = threading.Event()
    stop.set()
    with (
        patch.object(
            worker_main,
            "_load_config",
            return_value={
                "version": "t",
                "poll_seconds": 1,
                "auth0_domain": "syn.example",
                "db_url_source": "AG_IDENTITY_DB_URL",
                "max_permanent_attempts": 10,
            },
        ),
        patch.object(worker_main, "get_auth0_config", return_value=object()),
        patch.object(worker_main, "Auth0ManagementClient"),
        patch.object(worker_main, "get_identity_sessionmaker", return_value=factory),
        patch.object(worker_main, "run_projection_pass") as pass_fn,
        caplog.at_level(logging.INFO, logger="admin-gateway.identity.worker_main"),
    ):
        try:
            worker_main.run_worker(_stop_event=stop)
        except SystemExit as exc:
            assert pass_fn.call_count == 0  # refused before any projection pass
            return exc.code
    return None


def test_run_worker_exits_nonzero_on_owner_credential(caplog) -> None:
    code = _run_worker_with(
        _Session(
            "postgresql", ("postgres", True, True, True, True, False, False, True)
        ),
        caplog,
    )
    assert code == 1
    (line,) = [
        r.getMessage() for r in caplog.records if "db_role_refused" in r.getMessage()
    ]
    assert line.startswith(
        "worker_main.db_role_refused reason=elevated_role_attributes"
    )
    assert "postgres" not in line  # the role name is never logged


def test_run_worker_exits_nonzero_when_role_is_unverifiable(caplog) -> None:
    code = _run_worker_with(ConnectionError("synthetic"), caplog)
    assert code == 1
    assert "worker_main.db_role_check_failed error=ConnectionError" in caplog.text


def test_run_worker_starts_on_the_restricted_role(caplog) -> None:
    code = _run_worker_with(_Session("postgresql", (WORKER_DB_ROLE, *_CLEAN)), caplog)
    assert code is None
    assert "worker_main.stopped" in caplog.text


def test_backlog_query_handles_datetime_timestamps() -> None:
    # PostgreSQL returns created_at as a datetime (SQLite returns a string).
    # A function-local datetime import made this path raise UnboundLocalError,
    # so the backlog was never reported on PostgreSQL.
    from datetime import datetime, timedelta, timezone

    from sqlalchemy.orm import Session

    created = datetime.now(timezone.utc) - timedelta(seconds=90)

    class _Db(Session):
        def __init__(self) -> None:
            pass

        def execute(self, *_a, **_k):  # type: ignore[override]
            return SimpleNamespace(fetchone=lambda: (4, created))

    count, oldest = worker_main._query_backlog(_Db())
    assert count == 4
    assert oldest is not None and 89 <= oldest < 120


# Phase 7D review: replication, role membership and effective outbox write
# authority are refused too (indirect authority cannot hide behind the name).
@pytest.mark.parametrize(
    "tail,match",
    [
        ((True, False, False), "^elevated_role_attributes:REPLICATION$"),
        ((False, True, False), "^role_membership$"),
        ((False, False, True), "^excess_outbox_privilege$"),
    ],
)
def test_indirect_or_excess_authority_is_refused(tail, match) -> None:
    s = _Session("postgresql", (WORKER_DB_ROLE, False, False, False, False, *tail))
    with pytest.raises(WorkerRoleRefused, match=match):
        assert_restricted_worker_role(_factory(s))
    assert s.closed


def test_another_role_name_is_refused_before_membership_detail() -> None:
    s = _Session(
        "postgresql", ("fg_app", False, False, False, False, False, True, True)
    )
    with pytest.raises(WorkerRoleRefused, match="^unexpected_role$"):
        assert_restricted_worker_role(_factory(s))
