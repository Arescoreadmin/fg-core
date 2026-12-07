from __future__ import annotations

import os
from collections.abc import Iterator

import pytest
from sqlalchemy import create_engine
from sqlalchemy.engine import Engine

from tests.postgres.pg_target import (
    PgBinding,
    PgTargetRefused,
    guarded_clean_state,
    open_binding,
    pg_tests_enabled,
)

# ---------------------------------------------------------------------
# Postgres test lane control (FG-PG-TEST-TARGET-SAFETY-001)
#
# Default behavior: skip postgres tests unless explicitly enabled.
# Enabled (FG_POSTGRES_TESTS=1), the target must be explicit and owned:
#   FG_POSTGRES_DSN=postgresql+psycopg://user:pass@host:port/dbname
#   FG_POSTGRES_EXPECT_PROJECT=fg-dbverify-<run>
# There is no implicit localhost default and no FG_DB_URL fallback. The
# target must carry the database-level ownership marker that the release
# verification lane (make db-postgres-test) stamps in the database it
# created. A missing, invalid, ambiguous, foreign, stale or unreachable
# target fails before any destructive SQL. See tests/postgres/pg_target.py.
# ---------------------------------------------------------------------


@pytest.fixture(scope="session")
def _pg_binding() -> Iterator[PgBinding]:
    if not pg_tests_enabled(os.environ):
        pytest.skip("Postgres tests disabled (set FG_POSTGRES_TESTS=1 to enable).")

    # Explicitly enabled: a refused or unreachable target is a failure, never
    # a skip (FG-RELEASE-GATE-REPAIR-001).
    try:
        binding = open_binding(os.environ, create_engine)
    except PgTargetRefused as e:
        pytest.fail(f"Postgres test target refused: {e}")
    except Exception as e:
        pytest.fail(
            f"Postgres tests enabled but database not reachable: {type(e).__name__}"
        )
    yield binding
    binding.engine.dispose()


@pytest.fixture(scope="session")
def pg_engine(_pg_binding: PgBinding) -> Engine:
    """Session-scoped engine bound to the verified, owned test database."""
    return _pg_binding.engine


@pytest.fixture(autouse=True)
def _pg_clean_state(_pg_binding: PgBinding) -> Iterator[None]:
    """
    Hard isolation between tests: reset session vars, clear tenant context and
    TRUNCATE the tables the postgres tests touch. Ownership is re-verified in
    the same transaction first (tests/postgres/pg_target.guarded_clean_state).
    """
    guarded_clean_state(_pg_binding)
    yield
