"""Dedicated canonical schema migrator (FG-PRODUCTION-RELEASE-AUTHORITY-001A).

    python -m api.schema_migrator --status   # read-only ledger report
    python -m api.schema_migrator --apply    # construct / upgrade the schema

The only process that may construct the schema once the API runs with
``FG_DB_EXECUTION_MODE=restricted``. It is not a second migration engine: it
runs ``api.db.construct_schema`` — the exact sequence the legacy boot path
uses (ORM ``create_all``, the existing ``api.db_migrations.apply_migrations``
single transaction and ledger, runtime-role grants).

What it adds around that sequence:

* Authority: only ``FG_DB_MIGRATION_URL``, explicitly. It never falls back to
  ``FG_DB_URL`` or ``DATABASE_URL``, and it needs the runtime role's *name*
  (``FG_DB_RUNTIME_ROLE``, else the username of ``FG_DB_URL``, parsed without
  connecting), never its password. It refuses to run as the runtime role.
* Serialization: a session advisory lock, acquired by polling with a bounded
  deadline (``FG_MIGRATOR_LOCK_TIMEOUT_SECONDS``, default 60, 1..600). A second
  migrator waits, then finds nothing pending, or exits with ``lock_timeout``.
* Ledger preflight: a gap, divergent history or a ledger newer than this
  artifact is refused before any statement runs (``apply_migrations`` would
  otherwise skip silently past it or re-run an applied migration).
* Postflight: the ledger must be compatible with the artifact afterwards.
* Evidence: one sanitized JSON line on stdout (codes, versions, durations,
  migration identity class; no URL, user name, password or driver message).
* Release authorization: ``release_authorization`` is the Stage B extension
  point. In Stage A it is reported as ``not_enforced``; no environment
  variable can satisfy it, and Stage A never claims governed release.

It starts no server, imports no ASGI application and starts no worker.

Exit codes: 0 ok, 2 configuration, 3 lock timeout, 4 ledger refused,
5 migration failed (the migration transaction rolled back).
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
from typing import Any, Iterable, Mapping

from sqlalchemy import create_engine, text

EXIT_OK = 0
EXIT_CONFIG = 2
EXIT_LOCK = 3
EXIT_LEDGER = 4
EXIT_FAILED = 5

AUTHORITY = "FG-PRODUCTION-RELEASE-AUTHORITY-001A"
LOCK_KEY = 0x4647534348454D41  # "FGSCHEMA" — one schema authority per database
ENV_LOCK_TIMEOUT = "FG_MIGRATOR_LOCK_TIMEOUT_SECONDS"
ENV_RUNTIME_ROLE = "FG_DB_RUNTIME_ROLE"
_ROLE_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,62}$")


class MigratorRefusal(Exception):
    def __init__(self, exit_code: int, code: str) -> None:
        self.exit_code = exit_code
        self.code = code
        super().__init__(code)


def release_authorization(evidence: Mapping[str, Any]) -> str:
    """Stage B extension point (FG-PRODUCTION-RELEASE-AUTHORITY-001B).

    Stage B will verify, before any statement runs, a signed release record
    bound to repository, commit, artifact digest, migration manifest digest,
    predecessor schema fingerprint, environment, service, operation, approver,
    issuance, expiry and a single-use release id. Stage A enforces nothing
    here and says so in the evidence."""
    return "not_enforced"


def _lock_timeout(env: Mapping[str, str]) -> float:
    raw = (env.get(ENV_LOCK_TIMEOUT) or "").strip()
    try:
        value = float(raw) if raw else 60.0
    except ValueError:
        raise MigratorRefusal(EXIT_CONFIG, "lock_timeout_invalid") from None
    return min(max(value, 1.0), 600.0)


def _migration_url(env: Mapping[str, str]) -> str:
    from sqlalchemy.engine import make_url
    from sqlalchemy.exc import ArgumentError

    from api.db_migrations import _normalize_db_url

    raw = (env.get("FG_DB_MIGRATION_URL") or "").strip()
    if not raw:
        raise MigratorRefusal(EXIT_CONFIG, "migration_credential_missing")
    url = _normalize_db_url(raw)
    try:
        if not make_url(url).drivername.startswith("postgresql"):
            raise MigratorRefusal(EXIT_CONFIG, "migration_credential_not_postgres")
    except ArgumentError:
        raise MigratorRefusal(EXIT_CONFIG, "migration_credential_invalid") from None
    return url


def _runtime_role(env: Mapping[str, str]) -> str:
    from sqlalchemy.engine import make_url
    from sqlalchemy.exc import ArgumentError

    role = (env.get(ENV_RUNTIME_ROLE) or "").strip()
    if not role:
        raw = (env.get("FG_DB_URL") or "").strip()
        if raw:
            try:
                role = make_url(raw).username or ""
            except ArgumentError:
                raise MigratorRefusal(EXIT_CONFIG, "runtime_role_invalid") from None
    if not role:
        raise MigratorRefusal(EXIT_CONFIG, "runtime_role_unspecified")
    if not _ROLE_RE.match(role):
        raise MigratorRefusal(EXIT_CONFIG, "runtime_role_invalid")
    return role


def _acquire_lock(conn, deadline_s: float) -> None:
    end = time.monotonic() + deadline_s
    while True:
        if conn.execute(
            text("SELECT pg_try_advisory_lock(:k)"), {"k": LOCK_KEY}
        ).scalar():
            return
        if time.monotonic() >= end:
            raise MigratorRefusal(EXIT_LOCK, "lock_timeout")
        time.sleep(0.2)


def _error_fields(exc: BaseException) -> dict[str, Any]:
    orig = getattr(exc, "orig", None)
    out: dict[str, Any] = {"error_class": type(orig or exc).__name__}
    sqlstate = getattr(orig, "sqlstate", None)
    if sqlstate:
        out["sqlstate"] = sqlstate
    return out


def run(
    argv: Iterable[str] | None = None, env: Mapping[str, str] | None = None
) -> tuple[int, dict[str, Any]]:
    parser = argparse.ArgumentParser(prog="python -m api.schema_migrator")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--apply", action="store_true")
    group.add_argument("--status", action="store_true")
    args = parser.parse_args(list(argv) if argv is not None else None)
    e: Mapping[str, str] = env if env is not None else os.environ

    from api.schema_authority import (
        LEDGER_GAP,
        LEDGER_INCONSISTENT,
        SCHEMA_AHEAD,
        analyze_ledger,
        artifact_versions,
        check_schema_compatibility,
        read_ledger,
    )

    started = time.monotonic()
    evidence: dict[str, Any] = {
        "authority": AUTHORITY,
        "operation": "apply" if args.apply else "status",
        "release_authorization": None,
        "result": "refused",
    }
    engine = None
    lock_conn = None
    try:
        expected = artifact_versions()
        evidence["artifact_head"] = max(expected)
        evidence["artifact_migrations"] = len(expected)
        url = _migration_url(e)
        role = _runtime_role(e) if args.apply else None
        lock_timeout = _lock_timeout(e)
        evidence["release_authorization"] = release_authorization(evidence)

        engine = create_engine(
            url,
            future=True,
            pool_pre_ping=True,
            connect_args={
                "connect_timeout": 10,
                "application_name": "fg-schema-migrator",
            },
        )
        lock_conn = engine.connect().execution_options(isolation_level="AUTOCOMMIT")
        t0 = time.monotonic()
        _acquire_lock(lock_conn, lock_timeout)
        evidence["lock_wait_ms"] = round((time.monotonic() - t0) * 1000)

        who = (
            lock_conn.execute(
                text(
                    "SELECT current_user AS name, rolsuper AS superuser"
                    " FROM pg_roles WHERE rolname = current_user"
                )
            )
            .mappings()
            .one()
        )
        evidence["migration_identity"] = {"superuser": bool(who["superuser"])}
        if role is not None and who["name"] == role:
            raise MigratorRefusal(EXIT_CONFIG, "migration_identity_is_runtime_role")

        before = read_ledger(lock_conn)
        pre = analyze_ledger(expected, before or set())
        evidence["database_head_before"] = pre.database_head
        evidence["ledger_before"] = pre.code
        evidence["pending"] = len(pre.missing)
        if pre.code in (LEDGER_GAP, LEDGER_INCONSISTENT, SCHEMA_AHEAD):
            evidence["ledger_detail"] = pre.summary()
            raise MigratorRefusal(
                EXIT_LEDGER,
                "ledger_ahead_of_artifact" if pre.code == SCHEMA_AHEAD else pre.code,
            )
        if args.status:
            evidence["result"] = "ok"
            return EXIT_OK, evidence

        from api.db import construct_schema

        t1 = time.monotonic()
        try:
            applied = construct_schema(engine, runtime_role=role)
        except Exception as exc:  # the migration transaction rolled back
            evidence.update(_error_fields(exc))
            raise MigratorRefusal(EXIT_FAILED, "migration_failed") from None
        evidence["construct_ms"] = round((time.monotonic() - t1) * 1000)
        evidence["applied"] = applied

        post = check_schema_compatibility(lock_conn)
        evidence["database_head_after"] = post.database_head
        evidence["ledger_after"] = post.code
        if not post.runtime_compatible:
            raise MigratorRefusal(EXIT_FAILED, "postflight_incompatible")
        evidence["result"] = "ok"
        return EXIT_OK, evidence
    except MigratorRefusal as refusal:
        evidence["code"] = refusal.code
        return refusal.exit_code, evidence
    except Exception as exc:  # connection or catalog failure: sanitized
        evidence["code"] = "database_unavailable"
        evidence.update(_error_fields(exc))
        return EXIT_FAILED, evidence
    finally:
        if lock_conn is not None:
            try:
                lock_conn.execute(
                    text("SELECT pg_advisory_unlock(:k)"), {"k": LOCK_KEY}
                )
            except Exception:
                pass
            lock_conn.close()
        if engine is not None:
            engine.dispose()
        evidence["duration_ms"] = round((time.monotonic() - started) * 1000)


def main(argv: Iterable[str] | None = None) -> int:
    code, evidence = run(argv)
    sys.stdout.write(json.dumps(evidence, sort_keys=True) + "\n")
    sys.stdout.flush()
    return code


if __name__ == "__main__":
    raise SystemExit(main())
