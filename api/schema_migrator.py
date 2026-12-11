"""Dedicated canonical schema migrator.

FG-PRODUCTION-RELEASE-AUTHORITY-001A (Stage A) made this the only schema
authority of a restricted deployment. FG-PRODUCTION-RELEASE-AUTHORITY-001B
(Stage B) makes it a governed authority:

    python -m api.schema_migrator --status            read-only report
    python -m api.schema_migrator --export-receipts   read-only receipt chain
    python -m api.schema_migrator --apply [--authorization A --attestation B]
    python -m api.schema_migrator --bootstrap --authorization A --attestation B --trust-policy P
    python -m api.schema_migrator --revoke --authorization R
    python -m api.schema_migrator --recover --authorization R [--trust-policy P]
    python -m api.schema_migrator --reconcile
    python -m api.schema_migrator --trust-update --authorization U

Governance is anchored in the database: once a signed bootstrap has recorded a
trust policy, every schema change requires a signed ``release_approval`` bound
to the exact repository, commit, independently verified artifact digest,
build attestation, migration manifest (the bytes executed), predecessor
ledger and schema fingerprints, target environment / service / database,
runtime role, trust policy version and validity window. A production-like
environment (``FG_ENV`` prod/production/staging) is governed even before
bootstrap. Only a non-production, never-bootstrapped database accepts the
ungoverned development ``--apply``. There is no bypass flag or variable.

Execution model:

1. Admission (read): parse and verify documents, measure the target.
2. Reservation: one transaction under the transaction-scoped advisory lock
   inserts ``releases(state='executing')`` — the durable fence: while it
   exists no other release is admitted for this database.
3. External single-use reservation in the replay register.
4. Execution: ONE connection, ONE transaction, ``pg_try_advisory_xact_lock``:
   fence re-check (state and attempt id), revocation re-check, predecessor
   re-measure, ``api.db.construct_schema`` on the verified byte snapshot,
   postflight, receipt, ``succeeded``. Everything commits together or not at
   all; losing the connection loses the lock and the transaction together.
5. Register finalization (exit 7 ``register_finalize_failed`` if it cannot be
   recorded: run ``--reconcile``).

A failed execution is recorded as ``failed`` with its own receipt; a release
whose outcome cannot be recorded stays ``executing`` and blocks the database
until a signed ``recovery_approval`` resolves it. A consumed release id is
never reusable.

The command line constructs only the unavailable replay register and the
unavailable artifact verifier: production has neither yet (Stage C), so a
governed mutation fails closed. Tests inject synthetic implementations
through ``run(..., authorities=...)``; no environment variable selects them.

FG-PRODUCTION-RELEASE-AUTHORITY-001B.1 (trust continuity): the external
register is the security-effective authority for the trust-policy chain and
every revocation. Revocations, trust updates and the bootstrap policy are
recorded there first (compare-and-set on a monotonic security epoch); the
database is a replica that must equal it before anything is admitted,
executed or recovered. A restored database that lost a revocation or a
policy is refused (``*_rollback_detected``) until ``--reconcile`` re-records
the register's signed documents; a signed recovery can accept a restored
LEDGER state but never an older SECURITY state. Reservations bind the
admitted security epoch and an execution re-reads it before commit, so a
revocation made effective mid-execution aborts it. Before bootstrap, a
production-capable target is never changed without authorization
(``api.release_state.ungoverned_change_refusal``).

It starts no server, imports no ASGI application and starts no worker.

Exit codes: 0 ok, 2 configuration, 3 lock timeout, 4 ledger refused,
5 migration failed (rolled back), 6 authorization refused,
7 recovery or reconciliation required.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, Callable, Iterable, Mapping

from sqlalchemy import create_engine, text

EXIT_OK = 0
EXIT_CONFIG = 2
EXIT_LOCK = 3
EXIT_LEDGER = 4
EXIT_FAILED = 5
EXIT_REFUSED = 6
EXIT_RECOVERY = 7

AUTHORITY = "FG-PRODUCTION-RELEASE-AUTHORITY-001B"
REPOSITORY = "Arescoreadmin/fg-core"
LOCK_KEY = 0x4647534348454D41  # "FGSCHEMA" — one schema authority per database
ENV_LOCK_TIMEOUT = "FG_MIGRATOR_LOCK_TIMEOUT_SECONDS"
ENV_RUNTIME_ROLE = "FG_DB_RUNTIME_ROLE"
ENV_ROOTS = "FG_RELEASE_ROOT_KEYS_SHA256"
ENV_ENVIRONMENT = "FG_RELEASE_ENVIRONMENT"
ENV_SERVICE = "FG_RELEASE_SERVICE"
ENV_STATUS_URL = "FG_DB_STATUS_URL"
_ROLE_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,62}$")
_IDENT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:@/+-]{0,127}$")
_FP_RE = re.compile(r"^[0-9a-f]{64}$")


class MigratorRefusal(Exception):
    def __init__(self, exit_code: int, code: str, detail: str = "") -> None:
        self.exit_code = exit_code
        self.code = code
        self.detail = detail
        super().__init__(code)


def _host_now() -> datetime:
    return datetime.now(UTC)


@dataclass
class Authorities:
    """External authorities. The defaults are the only ones the command line
    builds: both unavailable, so governed mutations fail closed."""

    register: Any = None
    artifact: Any = None
    host_clock: Callable[[], datetime] = field(default=_host_now)
    # 001B.1: signs an execution_attestation for each committed receipt with
    # a dedicated execution key (Stage C). None: receipts stay unsigned and
    # the evidence says so; never reported as authenticated.
    attestor: Any = None
    # C2.3B: the independent recovery anchor (``api.release_anchor``) and the
    # register instance id it witnesses. None: not configured; a
    # production-capable environment then has NO anchor (fail closed).
    anchor: Any = None
    register_id: str | None = None
    anchor_retention_policy_id: str | None = None

    def __post_init__(self) -> None:
        from api.release_state import (
            UnavailableArtifactVerifier,
            UnavailableReplayRegister,
        )

        if self.register is None:
            self.register = UnavailableReplayRegister()
        if self.artifact is None:
            self.artifact = UnavailableArtifactVerifier()


# ---------------------------------------------------------------------------
# Configuration (Stage A helpers preserved)
# ---------------------------------------------------------------------------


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


def _status_url(env: Mapping[str, str]) -> str:
    """--status / --export-receipts may use a separately scoped read-only
    credential; otherwise the migration credential (in a READ ONLY txn)."""
    from api.db_migrations import _normalize_db_url

    raw = (env.get(ENV_STATUS_URL) or "").strip()
    return _normalize_db_url(raw) if raw else _migration_url(env)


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


@dataclass(frozen=True)
class Identity:
    environment: str
    service: str
    pinned_roots: frozenset[str]


def _identity(env: Mapping[str, str]) -> Identity:
    """Who this migrator acts for. Environment and service are labels (the
    hard target binding is the measured database identity); the root pins are
    the independent trust anchor."""
    environment = (env.get(ENV_ENVIRONMENT) or "").strip()
    service = (env.get(ENV_SERVICE) or "").strip()
    if not _IDENT_RE.match(environment) or not _IDENT_RE.match(service):
        raise MigratorRefusal(EXIT_CONFIG, "release_identity_unspecified")
    pins = frozenset(
        x.strip().lower() for x in (env.get(ENV_ROOTS) or "").split(",") if x.strip()
    )
    if not pins or not all(_FP_RE.match(x) for x in pins):
        raise MigratorRefusal(EXIT_CONFIG, "trust_roots_unpinned")
    return Identity(environment, service, pins)


def _acquire_xact_lock(conn, deadline_s: float) -> None:
    """Transaction-scoped: released only by COMMIT/ROLLBACK or by losing the
    connection, which also aborts the transaction it protects."""
    end = time.monotonic() + deadline_s
    while True:
        if conn.execute(
            text("SELECT pg_try_advisory_xact_lock(:k)"), {"k": LOCK_KEY}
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


def _failure_code(exc: BaseException) -> str:
    """A lost connection (terminated backend, network) is an interrupted
    execution, not a failing migration: the transaction and its lock died
    together, so nothing was committed."""
    orig = getattr(exc, "orig", None)
    sqlstate = str(getattr(orig, "sqlstate", "") or "")
    if getattr(exc, "connection_invalidated", False) or sqlstate.startswith(
        ("57", "08")
    ):
        return "execution_interrupted"
    return "migration_failed"


def _engine(url: str):
    return create_engine(
        url,
        future=True,
        pool_pre_ping=True,
        connect_args={"connect_timeout": 10, "application_name": "fg-schema-migrator"},
    )


def _refuse(code: str, detail: str = "", exit_code: int = EXIT_REFUSED) -> None:
    raise MigratorRefusal(exit_code, code, detail)


def _require(cond: bool, code: str, detail: str = "") -> None:
    if not cond:
        _refuse(code, detail)


# ---------------------------------------------------------------------------
# Measurement
# ---------------------------------------------------------------------------


@dataclass
class Measured:
    database_id: str
    versions: list[str]
    ledger_fingerprint: str
    schema_fingerprint: str | None
    ledger_head: str | None
    pending: list[str]
    ledger_code: str
    authority: str


def _measure(conn, manifest, runtime_role: str | None) -> Measured:
    from api.release_state import (
        applied_versions,
        authority_state,
        database_identity,
        ledger_fingerprint,
        schema_fingerprint,
    )
    from api.schema_authority import analyze_ledger

    versions = applied_versions(conn)
    analysis = analyze_ledger(manifest.versions(), set(versions))
    return Measured(
        database_id=database_identity(conn),
        versions=versions,
        ledger_fingerprint=ledger_fingerprint(versions),
        schema_fingerprint=None
        if runtime_role is None
        else schema_fingerprint(conn, runtime_role),
        ledger_head=max(versions) if versions else None,
        pending=[v for v in manifest.versions() if v not in set(versions)],
        ledger_code=analysis.code,
        authority=authority_state(conn),
    )


def _refuse_unsafe_ledger(m: Measured) -> None:
    from api.schema_authority import LEDGER_GAP, LEDGER_INCONSISTENT, SCHEMA_AHEAD

    if m.ledger_code in (LEDGER_GAP, LEDGER_INCONSISTENT, SCHEMA_AHEAD):
        _refuse(
            "ledger_ahead_of_artifact"
            if m.ledger_code == SCHEMA_AHEAD
            else m.ledger_code,
            exit_code=EXIT_LEDGER,
        )


def _who(conn) -> tuple[str, bool]:
    row = (
        conn.execute(
            text(
                "SELECT current_user AS name, rolsuper AS superuser"
                " FROM pg_roles WHERE rolname = current_user"
            )
        )
        .mappings()
        .one()
    )
    return str(row["name"]), bool(row["superuser"])


# ---------------------------------------------------------------------------
# Durable state helpers (fg_release_authority)
# ---------------------------------------------------------------------------


def _insert_release(
    conn,
    *,
    release_id,
    kind,
    digest,
    document,
    signers,
    database_id,
    attempt_id,
    recovery_of,
    now,
) -> None:
    conn.execute(
        text(
            "INSERT INTO fg_release_authority.releases (release_id, kind,"
            " authorization_digest, authorization_document, signer_key_ids, database_id,"
            " attempt_id, recovery_of, admitted_at, state)"
            " VALUES (CAST(:r AS uuid), :k, :d, CAST(:doc AS jsonb), :s, :db,"
            " CAST(:a AS uuid), CAST(:rec AS uuid), :now, 'executing')"
        ),
        {
            "r": release_id,
            "k": kind,
            "d": digest,
            "doc": json.dumps(document, sort_keys=True),
            "s": list(signers),
            "db": database_id,
            "a": attempt_id,
            "rec": recovery_of,
            "now": now,
        },
    )


def _transition(
    conn, *, release_id, attempt_id, state, outcome_code, receipt_sequence
) -> None:
    res = conn.execute(
        text(
            "UPDATE fg_release_authority.releases SET state = :s,"
            " state_seq = state_seq + 1, finished_at = clock_timestamp(),"
            " outcome_code = :o, receipt_sequence = :q"
            " WHERE release_id = CAST(:r AS uuid) AND attempt_id = CAST(:a AS uuid)"
            " AND state = 'executing'"
        ),
        {
            "s": state,
            "o": outcome_code,
            "q": receipt_sequence,
            "r": release_id,
            "a": attempt_id,
        },
    )
    if res.rowcount != 1:
        _refuse("lock_lost", "fence", EXIT_RECOVERY)


def _insert_receipt(conn, receipt: dict[str, Any]) -> str:
    from api.release_protocol import receipt_digest

    d = receipt_digest(receipt)
    conn.execute(
        text(
            "INSERT INTO fg_release_authority.receipts (sequence,"
            " previous_receipt_digest, receipt_digest, release_id, receipt)"
            " VALUES (:q, :p, :d, CAST(:r AS uuid), CAST(:doc AS jsonb))"
        ),
        {
            "q": receipt["sequence"],
            "p": receipt["previous_receipt_digest"],
            "d": d,
            "r": receipt["release_id"],
            "doc": json.dumps(receipt, sort_keys=True),
        },
    )
    return d


def _fence(conn, release_id: str, attempt_id: str) -> None:
    """The execution transaction proceeds only while the durable reservation
    is still this attempt's (fencing token = attempt id)."""
    row = conn.execute(
        text(
            "SELECT state, attempt_id::text FROM fg_release_authority.releases"
            " WHERE release_id = CAST(:r AS uuid) FOR UPDATE"
        ),
        {"r": release_id},
    ).first()
    if row is None or row[0] != "executing" or row[1] != attempt_id:
        _refuse("lock_lost", "fence", EXIT_RECOVERY)


def _receipt(
    *,
    head,
    release_id,
    kind,
    digest,
    signers,
    claims,
    identity,
    database_id,
    predecessor,
    applied,
    result,
    attempt_id,
    started,
    finished,
    outcome,
    outcome_code,
    recovery_of,
    security,
) -> dict[str, Any]:
    from api.release_protocol import utc

    return {
        "receipt_version": 2,
        "security": dict(security),
        "sequence": head.sequence + 1,
        "previous_receipt_digest": head.receipt_digest,
        "release_id": release_id,
        "kind": kind,
        "authorization_digest": digest,
        "signer_key_ids": list(signers),
        "repository": claims.get("repository"),
        "commit": claims.get("commit"),
        "artifact_digest": (claims.get("artifact") or {}).get("digest"),
        "migration_manifest_digest": (claims.get("migration_manifest") or {}).get(
            "digest"
        ),
        "target": {
            "environment": identity.environment,
            "service": identity.service,
            "database_id": database_id,
        },
        "predecessor": predecessor,
        "applied": list(applied),
        "result": result,
        "attempt_id": attempt_id,
        "started_at": utc(started),
        "finished_at": utc(finished),
        "outcome": outcome,
        "outcome_code": outcome_code,
        "recovery_of": recovery_of,
        "authentication": "unsigned-digest-chain",
    }


def _result(conn, role: str) -> dict[str, Any]:
    from api.release_state import (
        applied_versions,
        ledger_fingerprint,
        schema_fingerprint,
    )

    v = applied_versions(conn)
    return {
        "ledger_fingerprint": ledger_fingerprint(v),
        "schema_fingerprint": schema_fingerprint(conn, role),
        "ledger_head": max(v) if v else None,
    }


# ---------------------------------------------------------------------------
# Verification of documents
# ---------------------------------------------------------------------------


def _policy_from_db(conn, identity: Identity):
    from api.release_protocol import verify_policy_chain

    docs = [
        dict(r[0])
        for r in conn.execute(
            text(
                "SELECT document FROM fg_release_authority.trust_policies"
                " ORDER BY policy_version"
            )
        )
    ]
    return verify_policy_chain(docs, pinned_root_fingerprints=identity.pinned_roots)


def _now(conn, policy, authorities: Authorities) -> datetime:
    """The database clock is the admission clock; a host clock that disagrees
    by more than the signed skew bound makes the time authority untrusted."""
    from api.release_state import db_clock

    db_now = db_clock(conn).astimezone(UTC).replace(microsecond=0)
    host = authorities.host_clock().astimezone(UTC)
    if abs((host - db_now).total_seconds()) > policy.max_clock_skew_seconds + 1:
        _refuse("clock_untrusted")
    return db_now


def _verify_artifact(
    approval, attestation_doc, policy, manifest, identity, now, authorities, revoked
):
    """approval <-> signed build attestation <-> local migration bytes <->
    independently verified runtime artifact. Nothing self-declared counts."""
    from api.release_protocol import BUILD_ATTESTATION, parse_envelope, verify_signed

    att = parse_envelope(attestation_doc, BUILD_ATTESTATION)
    verify_signed(
        att,
        policy,
        now=now,
        environment=identity.environment,
        service=identity.service,
        revoked_keys=getattr(revoked, "revoked_ids", frozenset()),
        revoked_fingerprints=getattr(revoked, "revoked_fps", frozenset()),
    )
    a = att.payload
    _require(
        approval["artifact"]["attestation_digest"] == att.digest, "attestation_mismatch"
    )
    _require(
        a["repository"] == REPOSITORY and approval["repository"] == REPOSITORY,
        "repository_mismatch",
    )
    _require(a["commit"] == approval["commit"], "commit_mismatch", "attestation")
    _require(
        a["artifact_digest"] == approval["artifact"]["digest"],
        "artifact_mismatch",
        "attestation",
    )
    _require(
        a["migration_manifest_digest"] == manifest.digest,
        "manifest_mismatch",
        "attestation",
    )
    _require(
        approval["migration_manifest"]["digest"] == manifest.digest,
        "manifest_mismatch",
        "approval",
    )
    verified = authorities.artifact.verified_identity()  # raises artifact_unverified
    _require(
        verified.repository == REPOSITORY, "repository_mismatch", "runtime artifact"
    )
    _require(
        verified.commit == approval["commit"], "commit_mismatch", "runtime artifact"
    )
    _require(
        verified.artifact_digest == approval["artifact"]["digest"],
        "artifact_mismatch",
        "runtime artifact",
    )
    return att, verified


def _verify_binding(
    p, m: Measured, manifest, identity: Identity, runtime_role: str
) -> None:
    t = p["target"]
    _require(t["environment"] == identity.environment, "target_mismatch", "environment")
    _require(t["service"] == identity.service, "target_mismatch", "service")
    _require(t["database_id"] == m.database_id, "target_mismatch", "database")
    _require(
        t["schema_revision"] == max(manifest.versions()),
        "target_mismatch",
        "schema_revision",
    )
    _require(p["runtime_role"] == runtime_role, "runtime_role_mismatch")
    _require(p["migration_manifest"]["apply"] == m.pending, "migration_set_mismatch")
    pred = p["predecessor"]
    _require(
        pred["ledger_fingerprint"] == m.ledger_fingerprint,
        "predecessor_mismatch",
        "ledger",
    )
    _require(
        pred["ledger_head"] == m.ledger_head, "predecessor_mismatch", "ledger_head"
    )
    _require(
        pred["schema_fingerprint"] == m.schema_fingerprint,
        "predecessor_mismatch",
        "schema",
    )


# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------


@dataclass
class Ctx:
    env: Mapping[str, str]
    args: argparse.Namespace
    authorities: Authorities
    evidence: dict[str, Any]
    engine: Any = None
    # C2.3B: set by a passed continuity gate; the register head identity the
    # migrator last assessed or anchored (every mutation must start from it)
    continuity: Any = None
    continuity_register_digest: str | None = None


def _load(path: str | None) -> dict[str, Any]:
    from api.release_protocol import ReleaseAuthorityError, load_document

    if not path:
        _refuse("authorization_missing")
    try:
        return load_document(path)  # type: ignore[arg-type]
    except ReleaseAuthorityError as exc:
        raise MigratorRefusal(EXIT_REFUSED, exc.code) from None


def _cmd_status(ctx: Ctx, manifest) -> int:
    """Read-only: a READ ONLY transaction, no lock, no reservation."""
    from api.release_state import (
        GOVERNED,
        active_policy_document,
        database_chain_head,
        executing_release,
    )

    role = None
    try:
        role = _runtime_role(ctx.env)
    except MigratorRefusal:
        ctx.evidence["schema_fingerprint_unavailable"] = "runtime_role_unspecified"
    ctx.engine = _engine(_status_url(ctx.env))
    with ctx.engine.connect() as conn:
        conn.exec_driver_sql("SET TRANSACTION READ ONLY")
        m = _measure(conn, manifest, role)
        ctx.evidence.update(
            database_id=m.database_id,
            ledger_fingerprint=m.ledger_fingerprint,
            schema_fingerprint=m.schema_fingerprint,
            database_head_before=m.ledger_head,
            ledger_before=m.ledger_code,
            pending=len(m.pending),
            pending_versions=m.pending,
            authority=m.authority,
        )
        if m.authority == GOVERNED:
            head = database_chain_head(conn)
            ctx.evidence["receipt_head"] = {
                "sequence": head.sequence,
                "receipt_digest": head.receipt_digest,
            }
            ctx.evidence["trust_policy_version"] = active_policy_document(conn)[
                "payload"
            ]["policy_version"]
            ctx.evidence["executing_release"] = executing_release(conn, m.database_id)
            ctx.evidence["execution_attestations"] = _attestation_coverage(
                conn, head.sequence
            )
        conn.rollback()
    _refuse_unsafe_ledger(m)
    ctx.evidence["result"] = "ok"
    return EXIT_OK


def _attestation_coverage(conn, receipts: int) -> dict[str, Any]:
    """D8 status: how many ledger receipts retain an execution attestation.
    Counts only; authenticity is established by verification, not here."""
    from api.release_continuity import STORE_PRESENT, attestation_store

    store = attestation_store(conn)
    retained = 0
    if store == STORE_PRESENT:
        retained = int(
            conn.execute(
                text("SELECT count(*) FROM fg_release_authority.execution_attestations")
            ).scalar()
            or 0
        )
    return {
        "store": store,
        "receipts": receipts,
        "retained": retained,
        "unattested": receipts - retained,
    }


def _cmd_export(ctx: Ctx) -> int:
    from api.release_continuity import (
        STORE_PRESENT,
        attestation_store,
        retained_attestations,
    )

    ctx.engine = _engine(_status_url(ctx.env))
    with ctx.engine.connect() as conn:
        conn.exec_driver_sql("SET TRANSACTION READ ONLY")
        rows = conn.execute(
            text(
                "SELECT receipt, receipt_digest FROM fg_release_authority.receipts"
                " ORDER BY sequence"
            )
        ).all()
        store = attestation_store(conn)
        attestations = retained_attestations(conn) if store == STORE_PRESENT else {}
        conn.rollback()
    ctx.evidence["receipts"] = [
        {"receipt": dict(r[0]), "receipt_digest": r[1]} for r in rows
    ]
    # D8: verify offline with verify_receipt_chain(attestations=...)
    ctx.evidence["execution_attestation_store"] = store
    ctx.evidence["execution_attestations"] = attestations
    ctx.evidence["result"] = "ok"
    return EXIT_OK


def _cmd_apply_ungoverned(ctx: Ctx, manifest, role: str) -> int:
    """Development only: a never-bootstrapped database that is a declared
    non-production process's (FG_ENV) or declared disposable by its creator
    (api.release_state.ungoverned_change_refusal). Same single-transaction
    execution, no authorization."""
    from api.db import construct_schema
    from api.release_state import ungoverned_change_refusal
    from api.schema_authority import check_schema_compatibility

    ctx.evidence["release_authorization"] = "ungoverned_development"
    lock_timeout = _lock_timeout(ctx.env)
    with ctx.engine.connect() as conn:
        with conn.begin():
            t0 = time.monotonic()
            _acquire_xact_lock(conn, lock_timeout)
            ctx.evidence["lock_wait_ms"] = round((time.monotonic() - t0) * 1000)
            m = _measure(conn, manifest, None)
            # re-decided under the lock: governed, or a production-capable
            # target, is never constructed without authorization
            code = ungoverned_change_refusal(conn, ctx.env)
            if code is not None:
                _refuse(code)
            ctx.evidence.update(
                database_head_before=m.ledger_head,
                ledger_before=m.ledger_code,
                pending=len(m.pending),
            )
            _refuse_unsafe_ledger(m)
            t1 = time.monotonic()
            try:
                applied = construct_schema(
                    conn, runtime_role=role, snapshot=manifest.entries
                )
            except MigratorRefusal:
                raise
            except Exception as exc:
                ctx.evidence.update(_error_fields(exc))
                raise MigratorRefusal(EXIT_FAILED, "migration_failed") from None
            ctx.evidence["construct_ms"] = round((time.monotonic() - t1) * 1000)
            post = check_schema_compatibility(conn)
            if not post.runtime_compatible:
                raise MigratorRefusal(EXIT_FAILED, "postflight_incompatible")
            ctx.evidence.update(
                applied=applied,
                database_head_after=post.database_head,
                ledger_after=post.code,
            )
    ctx.evidence["result"] = "ok"
    return EXIT_OK


def _db_head(ctx: Ctx):
    from api.release_state import database_chain_head

    with ctx.engine.connect() as conn:
        h = database_chain_head(conn)
        conn.rollback()
    return h


def _admission_state(
    conn,
    database_id: str,
    release_id: str,
    digest: str,
    reg,
    allow: str | None = None,
):
    """Replay, busy, restore and trust-continuity checks (inside the locked
    transaction). Returns the register security state admitted against."""
    from api.release_state import (
        database_chain_head,
        executing_release,
        register_revoked,
        release_known,
        release_revoked,
    )

    _require(not release_known(conn, release_id, digest), "release_replayed")
    _require(not release_revoked(conn, release_id), "release_revoked")
    sec = _continuity(conn, reg, database_id, allow)
    _require(release_id not in register_revoked(sec)[1], "release_revoked")
    if executing_release(conn, database_id):
        # another release holds the durable fence: running now, or interrupted
        # (then only a signed recovery_approval clears it)
        _refuse(
            "release_busy", "a release is executing or awaits recovery", EXIT_RECOVERY
        )
    head = database_chain_head(conn)
    try:
        rh = reg.head(database_id)
    except Exception as exc:
        _refuse(getattr(exc, "code", "replay_authority_unavailable"))
    if rh.pending_release_id is not None:
        _refuse("recovery_required", "register reservation pending", EXIT_RECOVERY)
    if rh.sequence > head.sequence:
        _refuse("restore_detected", "", EXIT_RECOVERY)
    if rh.sequence < head.sequence or rh.receipt_digest != head.receipt_digest:
        _refuse("register_behind", "run --reconcile", EXIT_RECOVERY)
    return sec


def _abandon(ctx: Ctx, release_id: str, attempt_id: str, code: str) -> None:
    """The register refused the reservation: the database row becomes
    abandoned (consumed, no receipt) so it can never execute."""
    try:
        with ctx.engine.connect() as conn:
            with conn.begin():
                _acquire_xact_lock(conn, _lock_timeout(ctx.env))
                _transition(
                    conn,
                    release_id=release_id,
                    attempt_id=attempt_id,
                    state="abandoned",
                    outcome_code=code,
                    receipt_sequence=None,
                )
    except Exception:
        ctx.evidence["abandon_recorded"] = False


def _record_failure(
    ctx: Ctx, plan: "Plan", attempt_id: str, refusal: MigratorRefusal
) -> None:
    """The execution transaction rolled back. Record 'failed' with its own
    receipt and finalize the register; if that is impossible the release stays
    executing (recovery required) — never reset to unused."""
    from api.release_state import database_chain_head, database_security_state

    ctx.evidence["code"] = refusal.code
    if plan.bootstrap:
        ctx.evidence["recovery"] = "bootstrap reservation pending: --recover"
        return
    try:
        with ctx.engine.connect() as conn:
            with conn.begin():
                _acquire_xact_lock(conn, _lock_timeout(ctx.env))
                _fence(conn, plan.release_id, attempt_id)
                head = database_chain_head(conn)
                now = conn.execute(text("SELECT clock_timestamp()")).scalar()
                # recording a failure exercises no authority: the security
                # state is reported as the register holds it, even while the
                # database replica lags (e.g. a revocation awaiting reconcile)
                sec = _register_security(ctx.authorities.register, plan.m.database_id)
                receipt = _receipt(
                    security={
                        "epoch": sec.epoch,
                        "trust_policy_digest": database_security_state(conn)[0][-1],
                    },
                    head=head,
                    release_id=plan.release_id,
                    kind=plan.kind,
                    digest=plan.digest,
                    signers=plan.signers,
                    claims=plan.claims,
                    identity=plan.identity,
                    database_id=plan.m.database_id,
                    predecessor=plan.predecessor(),
                    applied=[],
                    result=_result(conn, plan.role),
                    attempt_id=attempt_id,
                    started=now,
                    finished=now,
                    outcome="failed",
                    outcome_code=refusal.code,
                    recovery_of=None,
                )
                d = _insert_receipt(conn, receipt)
                _transition(
                    conn,
                    release_id=plan.release_id,
                    attempt_id=attempt_id,
                    state="failed",
                    outcome_code=refusal.code,
                    receipt_sequence=receipt["sequence"],
                )
        from api.release_anchor import FINALIZE, Transition

        prev = _before_mutation(ctx, plan.m.database_id)
        ctx.authorities.register.finalize(
            database_id=plan.m.database_id,
            release_id=plan.release_id,
            sequence=receipt["sequence"],
            receipt_digest=d,
            outcome="failed",
        )
        ctx.evidence["failure_recorded"] = {
            "receipt_sequence": receipt["sequence"],
            "receipt_digest": d,
        }
        try:
            _anchor_after(
                ctx,
                plan.m.database_id,
                prev,
                lambda _p, _c: Transition(
                    FINALIZE,
                    release_id=plan.release_id,
                    authorization_digest=plan.digest,
                    receipt_digest=d,
                ),
            )
        except MigratorRefusal:
            ctx.evidence["recovery"] = "reconcile_anchor"
    except Exception:
        ctx.evidence["failure_recorded"] = False
        ctx.evidence["recovery"] = "recovery_required"


@dataclass
class Plan:
    kind: str
    release_id: str
    digest: str
    document: dict[str, Any]
    signers: tuple[str, ...]
    claims: Mapping[str, Any]
    identity: Identity
    manifest: Any
    role: str
    m: Measured
    expected_apply: list[str] | None
    expected_revision: str | None
    body: Callable[[Any, Any], tuple[list[str], str]]
    bootstrap: bool = False
    policy: Any = None
    # a trust update runs while the register already holds its policy
    allow_register_ahead_by: str | None = None
    security_epoch: int = 0

    def predecessor(self) -> dict[str, Any]:
        return {
            "ledger_fingerprint": self.m.ledger_fingerprint,
            "schema_fingerprint": self.m.schema_fingerprint,
        }


# ---------------------------------------------------------------------------
# C2.3B: recovery continuity (independent anchor bound to verified ledger
# evidence). Anchor and register I/O happen outside database locks; under a
# lock only the register head identity is re-checked.
# ---------------------------------------------------------------------------

_GATE_ADMISSION = "admission"
_GATE_RECOVER = "recover"
_GATE_RECONCILE = "reconcile"
_GATE_BOOTSTRAP = "bootstrap"
_GATE_RESULT = "result"


def _anchor_required(ctx: Ctx) -> bool:
    """Production-capable environments always require the anchor; elsewhere
    a configured anchor is always enforced (never silently skipped)."""
    from api.release_anchor import production_capable

    return production_capable(ctx.env) or ctx.authorities.anchor is not None


def _continuity_context(ctx: Ctx, identity: Identity, database_id: str):
    from api.release_anchor import UnavailableRecoveryAnchor, production_capable
    from api.release_continuity import ContinuityContext, scope_for

    scope = scope_for(
        identity.environment,
        identity.service,
        database_id,
        ctx.authorities.register_id,
    )
    if scope is None:
        raise MigratorRefusal(
            EXIT_REFUSED,
            "recovery_continuity_unavailable",
            "anchor scope not configured",
        )
    return ContinuityContext(
        scope=scope,
        anchor=ctx.authorities.anchor or UnavailableRecoveryAnchor(),
        production=production_capable(ctx.env),
        retention_policy_id=ctx.authorities.anchor_retention_policy_id
        or "unconfigured",
    )


def _ledger_for(ctx: Ctx, identity: Identity, m: Measured):
    from api.release_anchor import DatabaseEvidence, VerifiedLedger
    from api.release_continuity import (
        LEDGER_VERIFIER,
        database_evidence,
        verified_ledger,
    )
    from api.release_state import ChainHead

    if m.authority != "governed":
        # no authority tables or an empty authority: nothing to authenticate
        return (
            DatabaseEvidence(ChainHead(0, None), (), frozenset(), None, None),
            VerifiedLedger(ChainHead(0, None), {}, {}, frozenset(), LEDGER_VERIFIER),
        )
    with ctx.engine.connect() as conn:
        conn.exec_driver_sql("SET TRANSACTION READ ONLY")
        db_ev = database_evidence(conn, m.database_id)
        ledger = verified_ledger(
            conn,
            pinned_root_fingerprints=identity.pinned_roots,
            environment=identity.environment,
        )
        conn.rollback()
    return db_ev, ledger


def _gate(
    ctx: Ctx,
    identity: Identity,
    m: Measured,
    gate: str,
    *,
    recovery_doc: Mapping[str, Any] | None = None,
    pending_security: frozenset[str] = frozenset(),
    extra_ok: frozenset[str] = frozenset(),
):
    """Mandatory recovery-continuity decision before admission, recovery,
    reconciliation and bootstrap. It SUPPLEMENTS the signed-authorization,
    trust-policy, revocation, artifact and ledger checks; it never replaces
    them, and a consistent assessment is never authority by itself.
    ``recovery_doc`` is passed only after its signatures were verified against
    the current policy; ``pending_security`` only for a security document
    this very operation verified (a register-first retry)."""
    from dataclasses import replace

    from api.release_anchor import (
        CONSISTENT,
        PENDING_TRANSITION,
        RECOVERY_AUTHORIZATION_MISSING,
        RECOVERY_REQUIRED,
        RecoveryAuthorizationEvidence,
        VerifiedLedger,
    )
    from api.release_continuity import assessment

    if not _anchor_required(ctx):
        ctx.evidence["recovery_continuity"] = "not_configured"
        return None
    cc = _continuity_context(ctx, identity, m.database_id)
    t0 = time.monotonic()
    db_ev, ledger = _ledger_for(ctx, identity, m)
    ledger_ms = round((time.monotonic() - t0) * 1000)
    if pending_security and isinstance(ledger, VerifiedLedger):
        ledger = replace(
            ledger, security_documents=ledger.security_documents | pending_security
        )
    ra = (
        RecoveryAuthorizationEvidence(recovery_doc, True)
        if recovery_doc is not None
        else None
    )
    a = assessment(
        cc,
        database=db_ev,
        ledger=ledger,
        register=ctx.authorities.register,
        recovery=ra,
    )
    ctx.evidence.setdefault("recovery_assessments", []).append(
        {
            "gate": gate,
            **a.evidence(),
            # bounded diagnostics (no identifiers beyond evidence digests)
            "diagnostics": {
                "ledger_verification_ms": ledger_ms,
                "assessment_ms": round((time.monotonic() - t0) * 1000) - ledger_ms,
                "ledger_receipts": len(ledger.receipts)
                if isinstance(ledger, VerifiedLedger)
                else None,
                "ledger_status": type(ledger).__name__,
            },
        }
    )
    reasons = frozenset(a.reasons)
    if gate == _GATE_RECOVER:
        ok = a.decision == RECOVERY_REQUIRED and a.authorization_status == "bound"
        if not ok and recovery_doc is not None:
            # an interrupted release (fence and reservation both held) is
            # indistinguishable from a running one; only the existing signed
            # mark_failed resolves it (target and observed state are bound by
            # the recovery checks of the migrator itself)
            action = (recovery_doc.get("payload") or {}).get("action")
            ok = action == "mark_failed" and (
                (
                    a.decision == PENDING_TRANSITION
                    and reasons - {"anchor_lag"} == {"release_in_progress"}
                )
                # an interrupted bootstrap: the never-bootstrapped database
                # lacks the (separately root-verified) bootstrap policy the
                # register recorded first, and the reservation has no fence
                or (
                    bool(extra_ok)
                    and reasons - {"anchor_lag"} <= extra_ok
                    and "register_reservation_without_database_fence" in reasons
                )
            )
    elif gate == _GATE_RECONCILE:
        ok = a.decision in (CONSISTENT, PENDING_TRANSITION) or (
            a.decision == RECOVERY_REQUIRED and a.required_action == "reconcile"
        )
    elif gate == _GATE_BOOTSTRAP:
        ok = bool(reasons) and reasons <= (
            frozenset({"anchor_genesis_pending", "bootstrap_required"}) | extra_ok
        )
    else:  # admission and result
        ok = a.decision == CONSISTENT or (bool(reasons) and reasons <= extra_ok)
    if not ok:
        raise MigratorRefusal(
            EXIT_RECOVERY
            if a.decision
            in (PENDING_TRANSITION, RECOVERY_REQUIRED, RECOVERY_AUTHORIZATION_MISSING)
            else EXIT_REFUSED,
            "recovery_continuity_" + a.decision.lower(),
            ",".join(sorted(reasons)),
        )
    ctx.continuity = cc
    ctx.continuity_register_digest = a.register_head_digest
    if "anchor_lag" in reasons and gate in (_GATE_RECOVER, _GATE_RECONCILE):
        _anchor_catch_up(ctx, identity, m)
    return a


def _register_identity(ctx: Ctx, database_id: str):
    from api.release_anchor import head_identity

    reg = ctx.authorities.register
    return head_identity(
        ctx.continuity.scope, reg.head(database_id), reg.security_state(database_id)
    )


def _before_mutation(
    ctx: Ctx,
    database_id: str,
    *,
    exit_code: int = EXIT_REFUSED,
    code: str | None = None,
):
    """The register head identity a mutation starts from; it must equal the
    identity last assessed or anchored (anything else moved underneath)."""
    if ctx.continuity is None:
        return None
    try:
        prev = _register_identity(ctx, database_id)
    except Exception as exc:
        raise MigratorRefusal(
            exit_code,
            code or str(getattr(exc, "code", "replay_authority_unavailable")),
        ) from None
    if (
        ctx.continuity_register_digest is not None
        and prev.digest != ctx.continuity_register_digest
    ):
        raise MigratorRefusal(exit_code, code or "recovery_continuity_changed")
    return prev


def _record_anchor(ctx: Ctx, prev, cur, t) -> None:
    from api.release_anchor import ALREADY_ANCHORED, ANCHORED, record_transition

    cc = ctx.continuity
    t0 = time.monotonic()
    try:
        out = record_transition(
            cc.anchor,
            cc.scope,
            previous=prev,
            current=cur,
            transition=t,
            retention_policy_id=cc.retention_policy_id,
            max_records=cc.max_records,
        )
        status, reason, rd = out.status, out.reason, out.record_digest
    except Exception as exc:  # never raised by contract; contained anyway
        status, reason, rd = (
            "unknown",
            getattr(exc, "code", "anchor_write_failed"),
            None,
        )
    ctx.evidence.setdefault("anchor_records", []).append(
        {
            "kind": t.kind,
            "status": status,
            "reason": reason,
            "record_digest": rd,
            "elapsed_ms": round((time.monotonic() - t0) * 1000),
        }
    )
    if status not in (ANCHORED, ALREADY_ANCHORED):
        raise MigratorRefusal(
            EXIT_RECOVERY, "anchor_record_failed", str(reason or "run --reconcile")
        )
    ctx.continuity_register_digest = cur.digest


def _anchor_after(ctx: Ctx, database_id: str, prev, make_transition) -> None:
    """Register first, anchor second: record the transition the mutation just
    made. Failure leaves a one-transition anchor lag (exit 7; ``--reconcile``
    completes it); it never undoes or hides the register mutation."""
    if ctx.continuity is None or prev is None:
        return
    try:
        cur = _register_identity(ctx, database_id)
        t = make_transition(prev, cur)
    except Exception as exc:
        ctx.evidence.setdefault("anchor_records", []).append(
            {"status": "unknown", "reason": getattr(exc, "code", "register_unreadable")}
        )
        raise MigratorRefusal(
            EXIT_RECOVERY, "anchor_record_failed", "run --reconcile"
        ) from None
    _record_anchor(ctx, prev, cur, t)


def _anchor_genesis(ctx: Ctx, a) -> None:
    from api.release_anchor import GENESIS, Transition, empty_head

    if ctx.continuity is None or a is None or "anchor_genesis_pending" not in a.reasons:
        return
    _record_anchor(ctx, None, empty_head(ctx.continuity.scope), Transition(GENESIS))


def _anchor_catch_up(ctx: Ctx, identity: Identity, m: Measured) -> None:
    """Complete the permitted one-transition anchor lag (protocol completion,
    no new authority). The transition and its bound documents are derived
    from the register and the VERIFIED ledger; anything ambiguous refuses."""
    from api.release_anchor import (
        ADVANCE_SECURITY,
        CHAIN_VALID,
        VerifiedLedger,
        catch_up_transition,
        read_records,
        verify_chain,
    )

    cc = ctx.continuity
    res = read_records(cc.anchor, cc.scope, cc.max_records)
    chain = verify_chain(
        cc.scope,
        res.records,
        expected_retention_policy_id=cc.retention_policy_id,
        max_records=cc.max_records,
    )
    if chain.status != CHAIN_VALID or chain.latest is None:
        raise MigratorRefusal(
            EXIT_RECOVERY, "anchor_catch_up_undecidable", chain.reason or ""
        )
    try:
        cur = _register_identity(ctx, m.database_id)
        sec = ctx.authorities.register.security_state(m.database_id)
    except Exception as exc:
        raise MigratorRefusal(
            EXIT_REFUSED, getattr(exc, "code", "replay_authority_unavailable")
        ) from None
    latest = chain.latest.head
    if latest == cur:
        return
    _db_ev, ledger = _ledger_for(ctx, identity, m)
    if not isinstance(ledger, VerifiedLedger):
        raise MigratorRefusal(
            EXIT_RECOVERY, "anchor_catch_up_undecidable", "ledger evidence"
        )
    t = catch_up_transition(
        latest,
        cur,
        anchored_security_documents=frozenset(
            r.transition.security_document_digest
            for r in chain.records
            if r.transition.kind == ADVANCE_SECURITY
            and r.transition.security_document_digest is not None
        ),
        register_security_documents=frozenset(sec.policy_digests)
        | frozenset(sec.revocation_digests),
        ledger=ledger,
    )
    if t is None:
        raise MigratorRefusal(EXIT_RECOVERY, "anchor_catch_up_undecidable", "")
    _record_anchor(ctx, latest, cur, t)
    ctx.evidence["anchor_caught_up"] = t.kind


def _execute(ctx: Ctx, plan: Plan) -> int:
    """Reservation txn -> register reservation -> execution txn -> register
    finalization. ``plan.body(conn, token)`` performs the governed change
    inside the execution transaction and returns (applied, outcome_code)."""
    from api.release_state import (
        ChainHead,
        applied_versions,
        database_chain_head,
        governed_scope,
        release_revoked,
    )
    from api.schema_authority import check_schema_compatibility

    reg = ctx.authorities.register
    lock_timeout = _lock_timeout(ctx.env)
    attempt_id = str(uuid.uuid4())
    ctx.evidence.update(
        release_id=plan.release_id, attempt_id=attempt_id, kind=plan.kind
    )

    # 2. durable reservation (impossible before the authority tables exist)
    if not plan.bootstrap:
        with ctx.engine.connect() as conn:
            with conn.begin():
                _acquire_xact_lock(conn, lock_timeout)
                sec = _admission_state(
                    conn,
                    plan.m.database_id,
                    plan.release_id,
                    plan.digest,
                    reg,
                    plan.allow_register_ahead_by,
                )
                plan.security_epoch = sec.epoch
                if ctx.continuity is not None:
                    # C2.3B: the assessed register head is still current
                    # (a cheap register read; no anchor I/O under the lock)
                    try:
                        held = _register_identity(ctx, plan.m.database_id).digest
                    except Exception as exc:
                        raise MigratorRefusal(
                            EXIT_REFUSED,
                            getattr(exc, "code", "replay_authority_unavailable"),
                        ) from None
                    _require(
                        held == ctx.continuity_register_digest,
                        "recovery_continuity_changed",
                    )
                now = conn.execute(text("SELECT clock_timestamp()")).scalar()
                _insert_release(
                    conn,
                    release_id=plan.release_id,
                    kind=plan.kind,
                    digest=plan.digest,
                    document=plan.document,
                    signers=plan.signers,
                    database_id=plan.m.database_id,
                    attempt_id=attempt_id,
                    recovery_of=None,
                    now=now,
                )
        db_head = _db_head(ctx)
    else:
        db_head = ChainHead(0, None)
        try:
            plan.security_epoch = reg.security_state(plan.m.database_id).epoch
        except Exception as exc:
            raise MigratorRefusal(
                EXIT_REFUSED, getattr(exc, "code", "replay_authority_unavailable")
            ) from None

    # 3. external single-use reservation, bound to the admitted security epoch
    from api.release_anchor import FINALIZE, RESERVE, Transition

    try:
        prev = _before_mutation(ctx, plan.m.database_id)
        reg.reserve(
            database_id=plan.m.database_id,
            release_id=plan.release_id,
            authorization_digest=plan.digest,
            expected_sequence=db_head.sequence,
            expected_security_epoch=plan.security_epoch,
        )
    except Exception as exc:
        code = getattr(exc, "code", "replay_authority_unavailable")
        if not plan.bootstrap:
            _abandon(ctx, plan.release_id, attempt_id, code)
        raise MigratorRefusal(EXIT_REFUSED, code) from None
    # 3b. anchor the reservation BEFORE execution; on failure the fence and
    # the reservation stay (exit 7): nothing executes without it
    _anchor_after(
        ctx,
        plan.m.database_id,
        prev,
        lambda _p, _c: Transition(
            RESERVE, release_id=plan.release_id, authorization_digest=plan.digest
        ),
    )

    # 4. execution: one connection, one transaction, transaction lock
    receipt_d = None
    try:
        with ctx.engine.connect() as conn:
            with conn.begin():
                _acquire_xact_lock(conn, lock_timeout)
                started = conn.execute(text("SELECT clock_timestamp()")).scalar()
                if not plan.bootstrap:
                    _fence(conn, plan.release_id, attempt_id)
                    _require(
                        not release_revoked(conn, plan.release_id), "release_revoked"
                    )
                    # a security transition (revocation, trust update) made
                    # effective after admission stops this execution: the
                    # register is re-read under the lock (one bounded call)
                    _require(
                        _register_security(reg, plan.m.database_id).epoch
                        == plan.security_epoch,
                        "security_state_changed",
                    )
                    _continuity(
                        conn,
                        reg,
                        plan.m.database_id,
                        plan.allow_register_ahead_by,
                    )
                again = _measure(conn, plan.manifest, plan.role)
                _require(
                    again.ledger_fingerprint == plan.m.ledger_fingerprint,
                    "predecessor_mismatch",
                    "ledger",
                )
                _require(
                    again.schema_fingerprint == plan.m.schema_fingerprint,
                    "predecessor_mismatch",
                    "schema",
                )
                with governed_scope(plan.release_id, attempt_id) as token:
                    try:
                        applied, outcome_code = plan.body(conn, token)
                    except MigratorRefusal:
                        raise
                    except Exception as exc:
                        ctx.evidence.update(_error_fields(exc))
                        raise MigratorRefusal(EXIT_FAILED, _failure_code(exc)) from None
                if plan.expected_apply is not None and applied != plan.expected_apply:
                    raise MigratorRefusal(
                        EXIT_FAILED, "postflight_incompatible", "applied set"
                    )
                if plan.expected_apply is not None:
                    # 001B.1: independent of the executor's return value, the
                    # MEASURED ledger must be exactly predecessor + approved
                    measured = sorted(applied_versions(conn))
                    if measured != sorted(
                        set(plan.m.versions) | set(plan.expected_apply)
                    ):
                        raise MigratorRefusal(
                            EXIT_FAILED, "postflight_incompatible", "measured ledger"
                        )
                post = check_schema_compatibility(conn)
                if not post.runtime_compatible or (
                    plan.expected_revision
                    and post.database_head != plan.expected_revision
                ):
                    raise MigratorRefusal(EXIT_FAILED, "postflight_incompatible")
                if plan.bootstrap:
                    _insert_release(
                        conn,
                        release_id=plan.release_id,
                        kind=plan.kind,
                        digest=plan.digest,
                        document=plan.document,
                        signers=plan.signers,
                        database_id=plan.m.database_id,
                        attempt_id=attempt_id,
                        recovery_of=None,
                        now=started,
                    )
                # after the change the database security state must equal the
                # register's exactly (a bootstrap or trust update has just
                # written the policy the register already holds)
                # a security transition made effective at the register while
                # this transaction ran (e.g. a revocation) aborts it before
                # commit: the epoch is re-read immediately before the commit
                current = _register_security(reg, plan.m.database_id)
                _require(current.epoch == plan.security_epoch, "security_state_changed")
                final_sec = _continuity(conn, reg, plan.m.database_id)
                security = {
                    "epoch": final_sec.epoch,
                    "trust_policy_digest": final_sec.policy_digests[-1],
                }
                head = database_chain_head(conn)
                result = _result(conn, plan.role)
                finished = conn.execute(text("SELECT clock_timestamp()")).scalar()
                receipt = _receipt(
                    head=head,
                    release_id=plan.release_id,
                    kind=plan.kind,
                    digest=plan.digest,
                    signers=plan.signers,
                    claims=plan.claims,
                    identity=plan.identity,
                    database_id=plan.m.database_id,
                    predecessor=plan.predecessor(),
                    applied=applied,
                    result=result,
                    attempt_id=attempt_id,
                    started=started,
                    finished=finished,
                    outcome="succeeded",
                    outcome_code=outcome_code,
                    recovery_of=None,
                    security=security,
                )
                try:
                    receipt_d = _insert_receipt(conn, receipt)
                except Exception as exc:
                    ctx.evidence.update(_error_fields(exc))
                    raise MigratorRefusal(
                        EXIT_FAILED, "receipt_persistence_failed"
                    ) from None
                _transition(
                    conn,
                    release_id=plan.release_id,
                    attempt_id=attempt_id,
                    state="succeeded",
                    outcome_code=outcome_code,
                    receipt_sequence=receipt["sequence"],
                )
                ctx.evidence.update(
                    applied=applied,
                    result_fingerprints=result,
                    receipt_sequence=receipt["sequence"],
                    receipt_digest=receipt_d,
                    database_head_after=post.database_head,
                )
    except MigratorRefusal as refusal:
        _record_failure(ctx, plan, attempt_id, refusal)
        raise
    except Exception as exc:  # connection lost mid-transaction: rolled back
        ctx.evidence.update(_error_fields(exc))
        interrupted = MigratorRefusal(EXIT_FAILED, "execution_interrupted")
        _record_failure(ctx, plan, attempt_id, interrupted)
        raise interrupted from None

    # 5. register finalization
    try:
        prev = _before_mutation(
            ctx,
            plan.m.database_id,
            exit_code=EXIT_RECOVERY,
            code="register_finalize_failed",
        )
        reg.finalize(
            database_id=plan.m.database_id,
            release_id=plan.release_id,
            sequence=ctx.evidence["receipt_sequence"],
            receipt_digest=receipt_d,
            outcome="succeeded",
        )
    except MigratorRefusal:
        ctx.evidence["result"] = "committed"
        raise
    except Exception as exc:
        ctx.evidence["result"] = "committed"
        raise MigratorRefusal(
            EXIT_RECOVERY, "register_finalize_failed", getattr(exc, "code", "")
        ) from None
    anchor_refusal: MigratorRefusal | None = None
    try:
        _anchor_after(
            ctx,
            plan.m.database_id,
            prev,
            lambda _p, _c: Transition(
                FINALIZE,
                release_id=plan.release_id,
                authorization_digest=plan.digest,
                receipt_digest=receipt_d,
            ),
        )
    except MigratorRefusal as refusal:
        anchor_refusal = refusal  # the attestation is still produced
    try:
        _attest(ctx, plan, receipt, receipt_d)
    except MigratorRefusal as refusal:
        if anchor_refusal is None:
            raise
        # the continuity refusal decides the exit; the attestation outcome
        # stays explicit in the evidence (never hidden)
        ctx.evidence["execution_attestation_code"] = refusal.code
    if anchor_refusal is not None:
        ctx.evidence["result"] = "committed"
        raise anchor_refusal
    ctx.evidence["result"] = "ok"
    return EXIT_OK


def _attest(ctx: Ctx, plan: Plan, receipt: dict[str, Any], receipt_d: str) -> None:
    """Post-commit execution attestation (001B.1). Signing happens outside
    every database transaction and lock. A receipt is reported authenticated
    only when a dedicated execution key's attestation verifies against the
    receipt's own trust policy; any failure is reported, never hidden."""
    from api.release_protocol import (
        EXECUTION_ATTESTATION,
        execution_attestation_payload,
        parse_envelope,
        verify_signed,
    )

    attestor = ctx.authorities.attestor
    if attestor is None:
        ctx.evidence["execution_authentication"] = "unsigned"
        return
    try:
        payload = execution_attestation_payload(
            receipt,
            receipt_d,
            executor=attestor.identity(),
            issued_at=ctx.authorities.host_clock(),
        )
        doc = attestor.attest(payload)
        env = parse_envelope(doc, EXECUTION_ATTESTATION)
        if env.payload != payload:
            raise MigratorRefusal(EXIT_RECOVERY, "execution_attestation_mismatch")
        verify_signed(
            env,
            plan.policy,
            now=ctx.authorities.host_clock(),
            environment=plan.identity.environment,
            service=plan.identity.service,
        )
    except MigratorRefusal as refusal:
        ctx.evidence.update(result="committed", execution_authentication="failed")
        raise refusal from None
    except Exception as exc:
        ctx.evidence.update(result="committed", execution_authentication="failed")
        raise MigratorRefusal(
            EXIT_RECOVERY, "execution_attestation_failed", getattr(exc, "code", "")
        ) from None
    ctx.evidence["execution_authentication"] = "attested"
    ctx.evidence["execution_attestation"] = doc
    _retain_after_commit(ctx, env, doc, receipt_d)


RETAINED = "retained"
ALREADY_RETAINED = "already_retained"
STORE_ABSENT = "store_absent"


def _insert_attestation(conn, env, doc: Mapping[str, Any], receipt_d: str) -> str:
    """D8: append a verified execution attestation to the ledger. Returns
    ``retained``, ``already_retained`` (the identical document is already
    there) or ``store_absent`` (the schema predates 0219). A different
    attestation for the same receipt is a conflict, never overwritten. The
    table's constraints and trigger re-check the receipt binding."""
    from api.release_continuity import STORE_ABSENT as ABSENT
    from api.release_continuity import STORE_PRESENT, attestation_store

    store = attestation_store(conn)
    if store == ABSENT:
        return STORE_ABSENT
    if store != STORE_PRESENT:
        raise MigratorRefusal(
            EXIT_RECOVERY, "execution_attestation_not_retained", "store_unreadable"
        )
    p = env.payload
    row = conn.execute(
        text(
            "INSERT INTO fg_release_authority.execution_attestations"
            " (receipt_digest, receipt_sequence, release_id, attempt_id,"
            " database_id, attestation_digest, evidence_version, document)"
            " VALUES (:d, :q, CAST(:r AS uuid), CAST(:a AS uuid), :db, :ad, 1,"
            " CAST(:doc AS jsonb)) ON CONFLICT (receipt_digest) DO NOTHING"
            " RETURNING attestation_digest"
        ),
        {
            "d": receipt_d,
            "q": p["receipt_sequence"],
            "r": p["release_id"],
            "a": p["attempt_id"],
            "db": p["database_id"],
            "ad": env.digest,
            "doc": json.dumps(doc, sort_keys=True),
        },
    ).first()
    if row is not None:
        return RETAINED
    existing = conn.execute(
        text(
            "SELECT attestation_digest FROM fg_release_authority.execution_attestations"
            " WHERE receipt_digest = :d"
        ),
        {"d": receipt_d},
    ).scalar()
    if existing == env.digest:
        return ALREADY_RETAINED
    raise MigratorRefusal(EXIT_RECOVERY, "execution_attestation_conflict")


def _retain_after_commit(ctx: Ctx, env, doc: Mapping[str, Any], receipt_d: str) -> None:
    """Own short transaction after the execution committed: no schema lock,
    no provider I/O. PostgreSQL, the register and the anchor are not atomic
    with each other; a failure here leaves a committed, finalized execution
    whose attestation is in the evidence output and is retained later with
    ``--retain-execution-attestation`` (verified again before insert)."""
    try:
        with ctx.engine.begin() as conn:
            outcome = _insert_attestation(conn, env, doc, receipt_d)
    except MigratorRefusal as refusal:
        ctx.evidence.update(result="committed", execution_evidence_retention="failed")
        raise refusal from None
    except Exception as exc:
        ctx.evidence.update(result="committed", execution_evidence_retention="failed")
        ctx.evidence.update(_error_fields(exc))
        raise MigratorRefusal(
            EXIT_RECOVERY, "execution_attestation_not_retained", "persistence_failed"
        ) from None
    ctx.evidence["execution_evidence_retention"] = outcome
    if outcome == STORE_ABSENT:
        ctx.evidence["result"] = "committed"
        raise MigratorRefusal(
            EXIT_RECOVERY, "execution_attestation_not_retained", STORE_ABSENT
        )


def _cmd_retain(ctx: Ctx, manifest) -> int:
    """D8 recovery: retain an execution attestation the migrator produced but
    could not persist. The whole ledger, including this document, is verified
    with the canonical model first (signature under the receipt's historical
    trust policy, every claim equal to the ledger receipt) and the row is
    inserted in the same transaction. Idempotent; a conflicting document is
    refused. It never signs and never back-fills a missing attestation."""
    from api.release_protocol import (
        EXECUTION_ATTESTATION,
        ReleaseAuthorityError,
        parse_envelope,
    )
    from api.release_continuity import verified_ledger
    from api.release_anchor import LedgerEvidenceInvalid

    path = ctx.args.execution_attestation
    if not path:
        _refuse("execution_attestation_missing")
    doc = _load(path)
    try:
        env = parse_envelope(doc, EXECUTION_ATTESTATION)
    except ReleaseAuthorityError as exc:
        raise MigratorRefusal(EXIT_REFUSED, exc.code) from None
    identity = _identity(ctx.env)
    receipt_d = env.payload["receipt_digest"]
    ctx.evidence.update(
        receipt_digest=receipt_d,
        receipt_sequence=env.payload["receipt_sequence"],
        attestation_digest=env.digest,
    )
    ctx.engine = _engine(_migration_url(ctx.env))
    with ctx.engine.begin() as conn:
        ledger = verified_ledger(
            conn,
            pinned_root_fingerprints=identity.pinned_roots,
            environment=identity.environment,
            candidate_attestations={receipt_d: doc},
        )
        if isinstance(ledger, LedgerEvidenceInvalid):
            code = ledger.code
            raise MigratorRefusal(
                EXIT_RECOVERY
                if code == "execution_attestation_conflict"
                else EXIT_REFUSED,
                code,
            )
        outcome = _insert_attestation(conn, env, doc, receipt_d)
    if outcome == STORE_ABSENT:
        raise MigratorRefusal(
            EXIT_REFUSED, "execution_attestation_not_retained", STORE_ABSENT
        )
    ctx.evidence["execution_evidence_retention"] = outcome
    ctx.evidence["result"] = "ok"
    return EXIT_OK


_CONTINUITY_RECOVERY = frozenset(
    {
        "revocation_rollback_detected",
        "trust_policy_rollback_detected",
        "security_authority_conflict",
        "security_authority_missing",
    }
)


def _register_security(reg, database_id: str):
    try:
        return reg.security_state(database_id)
    except Exception as exc:
        raise MigratorRefusal(
            EXIT_REFUSED, getattr(exc, "code", "replay_authority_unavailable")
        ) from None


def _continuity(conn, reg, database_id: str, allow: str | None = None):
    """Database security state == register security state (001B.1)."""
    from api.release_protocol import ReleaseAuthorityError
    from api.release_state import security_continuity

    try:
        return security_continuity(
            conn, reg, database_id, allow_register_ahead_by=allow
        )
    except ReleaseAuthorityError as exc:
        code = exc.code
        raise MigratorRefusal(
            EXIT_RECOVERY if code in _CONTINUITY_RECOVERY else EXIT_REFUSED,
            code,
            "run --reconcile" if code.endswith("rollback_detected") else exc.detail,
        ) from None


def _db_policy_docs(conn) -> list[dict[str, Any]]:
    return [
        dict(r[0])
        for r in conn.execute(
            text(
                "SELECT document FROM fg_release_authority.trust_policies"
                " ORDER BY policy_version"
            )
        )
    ]


def _revoked(conn, sec, now, policy_docs) -> tuple[frozenset[str], frozenset[str]]:
    """Revoked signer key ids (database and register, effective now) and the
    key material ever listed under them (any id, any policy of the chain)."""
    from api.release_protocol import _ts, chain_policies, revoked_key_material
    from api.release_state import revoked_signers

    ids = set(revoked_signers(conn, now))
    for d in sec.revocations:
        p = d["payload"]
        if p["kind"] == "signer" and _ts(p["effective_at"], "effective_at") <= now:
            ids.add(p["subject"])
    frozen = frozenset(ids)
    return frozen, revoked_key_material(chain_policies(policy_docs), frozen)


@dataclass
class Governed:
    identity: Identity
    policy: Any
    m: Measured
    now: datetime
    revoked_ids: frozenset[str]
    revoked_fps: frozenset[str]
    sec: Any


def _governed_context(
    ctx: Ctx, manifest, role: str, conn, allow: str | None = None
) -> Governed:
    from api.release_protocol import ReleaseAuthorityError

    identity = _identity(ctx.env)
    m = _measure(conn, manifest, role)
    _refuse_unsafe_ledger(m)
    if m.authority != "governed":
        _refuse(
            "bootstrap_required"
            if m.authority in ("absent", "empty")
            else "authority_unreadable"
        )
    sec = _continuity(conn, ctx.authorities.register, m.database_id, allow)
    try:
        policy = _policy_from_db(conn, identity)
    except ReleaseAuthorityError as exc:
        raise MigratorRefusal(EXIT_REFUSED, exc.code) from None
    now = _now(conn, policy, ctx.authorities)
    ids, fps = _revoked(conn, sec, now, _db_policy_docs(conn))
    return Governed(identity, policy, m, now, ids, fps, sec)


def _cmd_apply(ctx: Ctx, manifest) -> int:
    from api.db import construct_schema
    from api.release_protocol import (
        RELEASE_APPROVAL,
        ReleaseAuthorityError,
        check_validity,
        parse_envelope,
        verify_signed,
    )
    from api.release_state import ungoverned_change_refusal

    url = _migration_url(ctx.env)  # Stage A order: the credential first
    role = _runtime_role(ctx.env)
    ctx.engine = _engine(url)
    with ctx.engine.connect() as conn:
        name, superuser = _who(conn)
        ctx.evidence["migration_identity"] = {"superuser": superuser}
        if name == role:
            _refuse("migration_identity_is_runtime_role", exit_code=EXIT_CONFIG)
        ungoverned_refusal = ungoverned_change_refusal(conn, ctx.env)
        conn.rollback()
    if ungoverned_refusal is None and not ctx.args.authorization:
        return _cmd_apply_ungoverned(ctx, manifest, role)
    ctx.evidence["release_authorization"] = "required"
    doc = _load(ctx.args.authorization)
    att_doc = _load(ctx.args.attestation)
    try:
        with ctx.engine.connect() as conn:
            g = _governed_context(ctx, manifest, role, conn)
            identity, policy, m, now = g.identity, g.policy, g.m, g.now
            ctx.evidence.update(
                database_head_before=m.ledger_head,
                ledger_before=m.ledger_code,
                pending=len(m.pending),
            )
            env = parse_envelope(doc, RELEASE_APPROVAL)
            signers = verify_signed(
                env,
                policy,
                now=now,
                environment=identity.environment,
                service=identity.service,
                revoked_keys=g.revoked_ids,
                revoked_fingerprints=g.revoked_fps,
            )
            check_validity(env.payload, policy, now)
            p = env.payload
            _require(
                p["trust_policy_version"] == policy.version, "trust_policy_mismatch"
            )
            _verify_artifact(
                p, att_doc, policy, manifest, identity, now, ctx.authorities, g
            )
            _verify_binding(p, m, manifest, identity, role)
            conn.rollback()
    except ReleaseAuthorityError as exc:
        raise MigratorRefusal(EXIT_REFUSED, exc.code) from None
    ctx.evidence["release_authorization"] = "verified"
    ctx.evidence["signer_key_ids"] = list(signers)
    # C2.3B: recovery continuity is required IN ADDITION to the verification
    # above (never instead of it)
    _gate(ctx, identity, m, _GATE_ADMISSION)

    def body(conn, token):
        return (
            construct_schema(
                conn, runtime_role=role, snapshot=manifest.entries, governed=token
            ),
            "applied",
        )

    return _execute(
        ctx,
        Plan(
            kind="release",
            release_id=p["release_id"],
            digest=env.digest,
            document=dict(doc),
            signers=signers,
            claims=p,
            identity=identity,
            manifest=manifest,
            role=role,
            m=m,
            expected_apply=p["migration_manifest"]["apply"],
            expected_revision=p["target"]["schema_revision"],
            body=body,
            policy=policy,
        ),
    )


def _cmd_bootstrap(ctx: Ctx, manifest) -> int:
    from api.db import construct_schema
    from api.release_protocol import (
        BOOTSTRAP_APPROVAL,
        ReleaseAuthorityError,
        check_validity,
        load_trust_policy,
        parse_envelope,
        verify_root_signed,
    )
    from api.release_state import (
        AUTHORITY_MIGRATIONS,
        applied_versions,
        authority_conformance,
        authority_row_counts,
    )

    role = _runtime_role(ctx.env)
    identity = _identity(ctx.env)
    doc = _load(ctx.args.authorization)
    att_doc = _load(ctx.args.attestation)
    pol_doc = _load(ctx.args.trust_policy)
    ctx.engine = _engine(_migration_url(ctx.env))
    try:
        policy = load_trust_policy(
            pol_doc, pinned_root_fingerprints=identity.pinned_roots
        )
        env = parse_envelope(doc, BOOTSTRAP_APPROVAL)
        verify_root_signed(env, policy.roots, policy.root_threshold)
        p = env.payload
        with ctx.engine.connect() as conn:
            if _who(conn)[0] == role:
                _refuse("migration_identity_is_runtime_role", exit_code=EXIT_CONFIG)
            m = _measure(conn, manifest, role)
            _refuse_unsafe_ledger(m)
            if m.authority in ("governed", "unknown"):
                _refuse("bootstrap_already_complete")
            if m.authority == "empty" and authority_row_counts(conn) != 0:
                _refuse("authority_state_not_empty")
            now = _now(conn, policy, ctx.authorities)
            check_validity(p, policy, now)
            _require(p["trust_policy_digest"] == policy.digest, "trust_policy_mismatch")
            bm = p["bootstrap_migration"]
            entry = manifest.by_version().get(bm["version"])
            _require(
                entry is not None and entry.sha256 == bm["sha256"],
                "manifest_mismatch",
                "bootstrap migration",
            )
            _require(
                bm["version"] in m.pending or bm["version"] in m.versions,
                "manifest_mismatch",
                "bootstrap migration",
            )
            _verify_artifact(
                p,
                att_doc,
                policy,
                manifest,
                identity,
                now,
                ctx.authorities,
                None,
            )
            _verify_binding(p, m, manifest, identity, role)
            if m.authority == "empty":
                # 001B.1: an empty authority schema is adopted only when it is
                # structurally identical to the verified 0214 (owner, grants,
                # constraints, indexes, triggers, functions, no extra objects)
                # D8: the reference includes every authority-schema
                # migration this database has applied (0219 adds one table)
                applied = set(applied_versions(conn))
                by_version = manifest.by_version()
                diff = authority_conformance(
                    conn,
                    [
                        by_version[v].sql
                        for v in AUTHORITY_MIGRATIONS
                        if v == "0214" or v in applied
                    ],
                )
                if diff:
                    _refuse("authority_schema_nonconformant", ",".join(diff))
            conn.rollback()
        # C2.3B: a fresh scope (anchor genesis pending, bootstrap required) or
        # a retry whose register already holds exactly this verified policy
        from api.release_protocol import TRUST_POLICY
        from api.release_protocol import digest as _digest

        pol_digest = _digest(TRUST_POLICY, pol_doc["payload"])
        a = _gate(
            ctx,
            identity,
            m,
            _GATE_BOOTSTRAP,
            pending_security=frozenset({pol_digest}),
            extra_ok=frozenset({"trust_policy_rollback_detected"}),
        )
        _anchor_genesis(ctx, a)
        reg = ctx.authorities.register
        rh = reg.head(m.database_id)
        if rh.pending_release_id is not None:
            _refuse("recovery_required", "bootstrap reservation pending", EXIT_RECOVERY)
        if rh.sequence != 0:
            _refuse("bootstrap_already_consumed")
        # the register must hold no security history for this database other
        # than this very policy (a retry after an incomplete bootstrap)
        sec = reg.security_state(m.database_id)
        if sec.revocations or sec.policy_digests not in ([], [policy.digest]):
            _refuse("bootstrap_already_consumed", "security history")
        if not sec.policy_digests:
            # security-effective boundary: the register records the root policy
            from api.release_anchor import ADVANCE_SECURITY, Transition

            prev = _before_mutation(ctx, m.database_id)
            reg.advance_security(
                database_id=m.database_id,
                expected_epoch=sec.epoch,
                kind="trust_policy",
                document=dict(pol_doc),
            )
            _anchor_after(
                ctx,
                m.database_id,
                prev,
                lambda _p, _c: Transition(
                    ADVANCE_SECURITY, security_document_digest=pol_digest
                ),
            )
    except ReleaseAuthorityError as exc:
        raise MigratorRefusal(EXIT_REFUSED, exc.code) from None
    ctx.evidence["release_authorization"] = "verified_bootstrap"

    def body(conn, token):
        applied = construct_schema(
            conn, runtime_role=role, snapshot=manifest.entries, governed=token
        )
        conn.execute(
            text(
                "INSERT INTO fg_release_authority.trust_policies (policy_version,"
                " policy_digest, previous_policy_digest, root_fingerprints, document,"
                " activated_by) VALUES (:v, :d, NULL, :f, CAST(:doc AS jsonb),"
                " CAST(:r AS uuid))"
            ),
            {
                "v": policy.version,
                "d": policy.digest,
                "f": sorted(policy.root_fingerprints),
                "doc": json.dumps(dict(pol_doc), sort_keys=True),
                "r": p["release_id"],
            },
        )
        return applied, "bootstrapped"

    root_signers = tuple(sorted(k for k, _ in env.signatures if k in policy.roots))
    return _execute(
        ctx,
        Plan(
            kind="bootstrap",
            release_id=p["release_id"],
            digest=env.digest,
            document=dict(doc),
            signers=root_signers,
            claims=p,
            identity=identity,
            manifest=manifest,
            role=role,
            m=m,
            expected_apply=p["migration_manifest"]["apply"],
            expected_revision=p["target"]["schema_revision"],
            body=body,
            bootstrap=True,
            policy=policy,
        ),
    )


def _cmd_revoke(ctx: Ctx, manifest) -> int:
    """Revocation (001B.1: register first). The security-effective boundary
    is the register's compare-and-set append: from that moment every
    admission, execution and recovery refuses the revoked signer or release,
    whatever the database holds. The database row is the replica; when it
    cannot be written the outcome is exit 7 ``revocation_recorded_externally``
    and ``--reconcile`` re-records it. A database restore cannot undo it."""
    from api.release_protocol import (
        REVOCATION,
        ReleaseAuthorityError,
        parse_envelope,
        verify_signed,
    )

    role = _runtime_role(ctx.env)
    doc = _load(ctx.args.authorization)
    ctx.engine = _engine(_migration_url(ctx.env))
    reg = ctx.authorities.register
    try:
        with ctx.engine.connect() as conn:
            g = _governed_context(ctx, manifest, role, conn)
            identity, m = g.identity, g.m
            env = parse_envelope(doc, REVOCATION)
            signers = verify_signed(
                env,
                g.policy,
                now=g.now,
                environment=identity.environment,
                service=identity.service,
                revoked_keys=g.revoked_ids,
                revoked_fingerprints=g.revoked_fps,
            )
            p = env.payload
            _require(
                p["target"]["database_id"] == m.database_id,
                "target_mismatch",
                "database",
            )
            _require(
                p["target"]["environment"] == identity.environment,
                "target_mismatch",
                "environment",
            )
            _require(
                p["target"]["service"] == identity.service,
                "target_mismatch",
                "service",
            )
            _require(env.digest not in g.sec.revocation_digests, "revocation_replayed")
            exists = conn.execute(
                text(
                    "SELECT EXISTS (SELECT 1 FROM fg_release_authority.revocations"
                    " WHERE revocation_id = CAST(:i AS uuid) OR document_digest = :d)"
                ),
                {"i": p["revocation_id"], "d": env.digest},
            ).scalar()
            _require(not exists, "revocation_replayed")
            conn.rollback()
        _gate(ctx, identity, m, _GATE_ADMISSION)
        # security-effective boundary (compare-and-set on the security epoch)
        from api.release_anchor import ADVANCE_SECURITY, Transition

        prev = _before_mutation(ctx, m.database_id)
        reg.advance_security(
            database_id=m.database_id,
            expected_epoch=g.sec.epoch,
            kind="revocation",
            document=dict(doc),
        )
        _anchor_after(
            ctx,
            m.database_id,
            prev,
            lambda _p, _c: Transition(
                ADVANCE_SECURITY, security_document_digest=env.digest
            ),
        )
    except ReleaseAuthorityError as exc:
        raise MigratorRefusal(EXIT_REFUSED, exc.code) from None
    ctx.evidence.update(
        revocation_id=p["revocation_id"],
        revoked_kind=p["kind"],
        signer_key_ids=list(signers),
        revocation_effective="register",
    )
    try:
        if p["kind"] == "release":
            reg.revoke(release_id=p["subject"])
        with ctx.engine.connect() as conn:
            with conn.begin():
                _acquire_xact_lock(conn, _lock_timeout(ctx.env))
                _insert_revocation(conn, p, env.digest, doc)
    except Exception as exc:
        ctx.evidence["database_replica"] = getattr(exc, "code", "failed")
        ctx.evidence["result"] = "recorded_externally"
        raise MigratorRefusal(
            EXIT_RECOVERY, "revocation_recorded_externally", "run --reconcile"
        ) from None
    ctx.evidence["result"] = "ok"
    return EXIT_OK


def _insert_revocation(conn, p: Mapping[str, Any], digest: str, doc) -> None:
    conn.execute(
        text(
            "INSERT INTO fg_release_authority.revocations (revocation_id, kind,"
            " subject, document_digest, document, effective_at) VALUES"
            " (CAST(:i AS uuid), :k, :s, :d, CAST(:doc AS jsonb), :e)"
        ),
        {
            "i": p["revocation_id"],
            "k": p["kind"],
            "s": p["subject"],
            "d": digest,
            "doc": json.dumps(dict(doc), sort_keys=True),
            "e": p["effective_at"],
        },
    )


def _insert_policy(conn, policy, doc, activated_by: str, previous: str | None) -> None:
    conn.execute(
        text(
            "INSERT INTO fg_release_authority.trust_policies (policy_version,"
            " policy_digest, previous_policy_digest, root_fingerprints, document,"
            " activated_by) VALUES (:v, :d, :p, :f, CAST(:doc AS jsonb),"
            " CAST(:r AS uuid))"
        ),
        {
            "v": policy.version,
            "d": policy.digest,
            "p": previous,
            "f": sorted(policy.root_fingerprints),
            "doc": json.dumps(dict(doc), sort_keys=True),
            "r": activated_by,
        },
    )


def _cmd_recover(ctx: Ctx, manifest) -> int:
    from api.release_protocol import (
        RECOVERY_APPROVAL,
        ReleaseAuthorityError,
        check_validity,
        load_trust_policy,
        parse_envelope,
        verify_signed,
    )
    from api.release_state import (
        ChainHead,
        database_chain_head,
        release_known,
    )

    role = _runtime_role(ctx.env)
    identity = _identity(ctx.env)
    doc = _load(ctx.args.authorization)
    ctx.engine = _engine(_migration_url(ctx.env))
    reg = ctx.authorities.register
    try:
        with ctx.engine.connect() as conn:
            m = _measure(conn, manifest, role)
            governed = m.authority == "governed"
            if governed:
                # 001B.1: recovery never accepts an older SECURITY state: the
                # database must already hold every policy and revocation the
                # register holds (``--reconcile`` re-records them first)
                sec = _continuity(conn, reg, m.database_id)
                policy = _policy_from_db(conn, identity)
                now = _now(conn, policy, ctx.authorities)
                revoked_ids, revoked_fps = _revoked(
                    conn, sec, now, _db_policy_docs(conn)
                )
                db_head = database_chain_head(conn)
            else:
                policy = load_trust_policy(
                    _load(ctx.args.trust_policy),
                    pinned_root_fingerprints=identity.pinned_roots,
                )
                now = _now(conn, policy, ctx.authorities)
                sec = reg.security_state(m.database_id)
                _require(
                    not sec.revocations and sec.policy_digests in ([], [policy.digest]),
                    "recovery_target_mismatch",
                    "security history",
                )
                revoked_ids, revoked_fps = frozenset(), frozenset()
                db_head = ChainHead(0, None)
            conn.rollback()
        env = parse_envelope(doc, RECOVERY_APPROVAL)
        signers = verify_signed(
            env,
            policy,
            now=now,
            environment=identity.environment,
            service=identity.service,
            revoked_keys=revoked_ids,
            revoked_fingerprints=revoked_fps,
        )
        check_validity(env.payload, policy, now)
        p = env.payload
        rh = reg.head(m.database_id)
        o = p["observed"]
        _require(
            p["target"]["database_id"] == m.database_id, "target_mismatch", "database"
        )
        _require(
            o["ledger_fingerprint"] == m.ledger_fingerprint
            and o["schema_fingerprint"] == m.schema_fingerprint,
            "recovered_state_mismatch",
            "fingerprint",
        )
        _require(
            o["database_sequence"] == db_head.sequence
            and o["register_sequence"] == rh.sequence,
            "recovered_state_mismatch",
            "sequence",
        )
        orig = p["recovers"]["release_id"]
    except ReleaseAuthorityError as exc:
        raise MigratorRefusal(EXIT_REFUSED, exc.code) from None
    ctx.evidence.update(
        recovery_id=p["release_id"],
        recovers=orig,
        action=p["action"],
        signer_key_ids=list(signers),
    )

    if p["action"] == "mark_failed":
        _require(rh.pending_release_id == orig, "recovery_target_mismatch")
        _require(
            rh.pending_authorization_digest == p["recovers"]["authorization_digest"],
            "recovery_target_mismatch",
            "digest",
        )
        if not governed:  # interrupted bootstrap: nothing exists in the database
            # C2.3B: no ledger exists to verify against; the register and the
            # signed recovery govern it, and the anchor records the transition
            from api.release_anchor import RECOVER_MARK_FAILED, Transition

            # remediation: gated like every recovery. No ledger exists; the
            # only admissible findings are those of an interrupted bootstrap,
            # and the bootstrap policy counts as verified security evidence
            # only because this path just verified it against the pinned roots
            _gate(
                ctx,
                identity,
                m,
                _GATE_RECOVER,
                recovery_doc=doc,
                pending_security=frozenset({policy.digest}),
                extra_ok=frozenset(
                    {
                        "trust_policy_rollback_detected",
                        "register_reservation_without_database_fence",
                    }
                ),
            )
            prev = _before_mutation(ctx, m.database_id)
            reg.recover(
                database_id=m.database_id,
                release_id=orig,
                action="mark_failed",
                sequence=0,
                receipt_digest=None,
            )
            _anchor_after(
                ctx,
                m.database_id,
                prev,
                lambda _p, _c: Transition(
                    RECOVER_MARK_FAILED,
                    release_id=orig,
                    authorization_digest=p["recovers"]["authorization_digest"],
                    recovery_authorization_digest=env.digest,
                ),
            )
            ctx.evidence["result"] = "ok"
            return EXIT_OK
    else:
        _require(governed, "recovery_target_mismatch", "not governed")
        _require(
            rh.pending_release_id is None and rh.sequence > db_head.sequence,
            "recovery_target_mismatch",
            "no restore",
        )

    # C2.3B: the signed recovery (verified above against the CURRENT policy
    # and revocations) must be bound to the assessed cross-system state
    _gate(ctx, identity, m, _GATE_RECOVER, recovery_doc=doc)
    # governed recovery: its own single-use record with a receipt
    attempt_id = str(uuid.uuid4())
    with ctx.engine.connect() as conn:
        with conn.begin():
            _acquire_xact_lock(conn, _lock_timeout(ctx.env))
            _require(
                not release_known(conn, p["release_id"], env.digest), "release_replayed"
            )
            # the security state admitted against is still the current one
            sec_now = _continuity(conn, reg, m.database_id)
            _require(sec_now.epoch == sec.epoch, "security_state_changed")
            again = _measure(conn, manifest, role)
            _require(
                again.schema_fingerprint == m.schema_fingerprint,
                "recovered_state_mismatch",
                "changed",
            )
            original = conn.execute(
                text(
                    "SELECT state, attempt_id::text, authorization_digest FROM"
                    " fg_release_authority.releases WHERE release_id = CAST(:r AS uuid)"
                ),
                {"r": orig},
            ).first()
            if p["action"] == "mark_failed" and original is not None:
                _require(
                    original[2] == p["recovers"]["authorization_digest"],
                    "recovery_target_mismatch",
                    "digest",
                )
                if original[0] == "executing":
                    _transition(
                        conn,
                        release_id=orig,
                        attempt_id=original[1],
                        state="abandoned",
                        outcome_code="recovered_abandoned",
                        receipt_sequence=None,
                    )
            now_db = conn.execute(text("SELECT clock_timestamp()")).scalar()
            _insert_release(
                conn,
                release_id=p["release_id"],
                kind="recovery",
                digest=env.digest,
                document=dict(doc),
                signers=signers,
                database_id=m.database_id,
                attempt_id=attempt_id,
                recovery_of=orig if original is not None else None,
                now=now_db,
            )
            head = database_chain_head(conn)
            receipt = _receipt(
                head=head,
                release_id=p["release_id"],
                kind="recovery",
                digest=env.digest,
                signers=signers,
                claims={},
                identity=identity,
                database_id=m.database_id,
                predecessor={
                    "ledger_fingerprint": m.ledger_fingerprint,
                    "schema_fingerprint": m.schema_fingerprint,
                },
                applied=[],
                result=_result(conn, role),
                attempt_id=attempt_id,
                started=now_db,
                finished=now_db,
                outcome="succeeded",
                outcome_code=p["action"],
                recovery_of=orig,
                security={
                    "epoch": sec_now.epoch,
                    "trust_policy_digest": sec_now.policy_digests[-1],
                },
            )
            d = _insert_receipt(conn, receipt)
            _transition(
                conn,
                release_id=p["release_id"],
                attempt_id=attempt_id,
                state="succeeded",
                outcome_code=p["action"],
                receipt_sequence=receipt["sequence"],
            )
    from api.release_anchor import (
        RECOVER_ACCEPT_RESTORED,
        RECOVER_MARK_FAILED,
        Transition,
    )

    prev = _before_mutation(
        ctx, m.database_id, exit_code=EXIT_RECOVERY, code="register_recover_failed"
    )
    reg.recover(
        database_id=m.database_id,
        release_id=orig,
        action=p["action"],
        sequence=receipt["sequence"],
        receipt_digest=d,
    )
    ctx.evidence.update(
        receipt_sequence=receipt["sequence"], receipt_digest=d, result="committed"
    )
    _anchor_after(
        ctx,
        m.database_id,
        prev,
        lambda _p, _c: (
            Transition(
                RECOVER_MARK_FAILED,
                release_id=orig,
                authorization_digest=p["recovers"]["authorization_digest"],
                receipt_digest=d,
                recovery_authorization_digest=env.digest,
            )
            if p["action"] == "mark_failed"
            else Transition(
                RECOVER_ACCEPT_RESTORED,
                receipt_digest=d,
                recovery_authorization_digest=env.digest,
            )
        ),
    )
    ctx.evidence["result"] = "ok"
    return EXIT_OK


def _reconcile_security(ctx: Ctx, m: Measured, identity: Identity) -> dict[str, int]:
    """Re-record in the database the signed trust policies and revocations the
    register holds and the database lacks (a restore, or a register-first
    transition whose database step did not complete). Every document is
    re-verified: policies as a chain from the database's latest policy to the
    pinned roots, with no revoked key reintroduced; revocations as signed for
    this database by a key the chain authorized for ``revoke``. Nothing is
    ever removed. A database holding documents the register lacks is a
    conflict (external authority reset or rollback) and is never repaired
    automatically."""
    from api.release_protocol import (
        REVOCATION,
        TRUST_POLICY,
        ReleaseAuthorityError,
        _verify_historical,
        apply_trust_update,
        chain_policies,
        digest,
        parse_envelope,
        refuse_revoked_reintroduction,
        revoked_key_material,
        verify_policy_chain,
    )
    from api.release_state import database_security_state, register_revoked

    reg = ctx.authorities.register
    added = {"policies": 0, "revocations": 0}
    try:
        sec = reg.security_state(m.database_id)
        with ctx.engine.connect() as conn:
            with conn.begin():
                _acquire_xact_lock(conn, _lock_timeout(ctx.env))
                db_policies, db_revocations = database_security_state(conn)
                if not sec.policy_digests:
                    _refuse("security_authority_missing", "", EXIT_RECOVERY)
                if (
                    sec.policy_digests[: len(db_policies)] != db_policies
                    or db_revocations - sec.revocation_digests
                ):
                    _refuse("security_authority_conflict", "", EXIT_RECOVERY)
                docs = _db_policy_docs(conn)
                for doc in sec.policies[len(db_policies) :]:
                    current = verify_policy_chain(
                        docs, pinned_root_fingerprints=_chain_roots(docs)
                    )
                    successor = apply_trust_update(current, doc)
                    ids, _ = register_revoked(sec)
                    refuse_revoked_reintroduction(
                        successor,
                        ids,
                        revoked_key_material(chain_policies(docs), ids),
                    )
                    _insert_policy(
                        conn,
                        successor,
                        doc,
                        str(
                            uuid.uuid5(
                                uuid.NAMESPACE_URL,
                                "fg-trust-update:" + successor.digest,
                            )
                        ),
                        current.digest,
                    )
                    docs.append(dict(doc))
                    added["policies"] += 1
                # the completed chain must end at the pinned roots
                verify_policy_chain(
                    docs, pinned_root_fingerprints=identity.pinned_roots
                )
                chain = chain_policies(docs)
                for doc in sec.revocations:
                    env = parse_envelope(doc, REVOCATION)
                    if env.digest in db_revocations:
                        continue
                    p = env.payload
                    _require(
                        p["target"]["database_id"] == m.database_id,
                        "target_mismatch",
                        "revocation",
                    )
                    _verify_historical(env, chain, p["target"])
                    _insert_revocation(conn, p, env.digest, doc)
                    added["revocations"] += 1
                _require(
                    [digest(TRUST_POLICY, d["payload"]) for d in docs]
                    == sec.policy_digests,
                    "security_authority_conflict",
                    "chain",
                )
    except ReleaseAuthorityError as exc:
        raise MigratorRefusal(EXIT_REFUSED, exc.code) from None
    return added


def _chain_roots(docs: list[dict[str, Any]]) -> frozenset[str]:
    """Roots of the latest policy of an already-recorded chain (re-verified;
    the final completed chain is checked against the pins)."""
    from api.release_protocol import chain_policies

    return chain_policies(docs)[-1].root_fingerprints


def _cmd_reconcile(ctx: Ctx, manifest) -> int:
    """1. Re-record the register's security state in the database (001B.1).
    2. Finalize register reservations whose outcome the database already
    recorded with a receipt. Needs no new authorization: it only copies signed
    documents the register holds and evidence the database committed
    atomically with the outcome."""
    from api.release_state import executing_release

    role = _runtime_role(ctx.env)
    identity = _identity(ctx.env)
    ctx.engine = _engine(_migration_url(ctx.env))
    reg = ctx.authorities.register
    with ctx.engine.connect() as conn:
        m = _measure(conn, manifest, role)
        conn.rollback()
    if m.authority != "governed":
        _refuse("bootstrap_required")
    ctx.evidence["security_reconciled"] = _reconcile_security(ctx, m, identity)
    # C2.3B: assess after the signed security documents are re-recorded; a
    # one-transition anchor lag is completed by the gate
    with ctx.engine.connect() as conn:
        m = _measure(conn, manifest, role)
        conn.rollback()
    _gate(ctx, identity, m, _GATE_RECONCILE)
    from api.release_anchor import FINALIZE, Transition

    with ctx.engine.connect() as conn:
        busy = executing_release(conn, m.database_id)
        rows = conn.execute(
            text(
                "SELECT r.sequence, r.receipt_digest, r.release_id::text, x.state"
                " FROM fg_release_authority.receipts r JOIN fg_release_authority.releases x"
                " ON x.release_id = r.release_id ORDER BY r.sequence"
            )
        ).all()
        conn.rollback()
    rh = reg.head(m.database_id)
    done = 0
    for seq, d, rid, state in rows:
        if seq <= rh.sequence:
            continue
        if seq != rh.sequence + 1 or rh.pending_release_id != rid:
            _refuse("recovery_required", "register and database diverge", EXIT_RECOVERY)
        prev = _before_mutation(ctx, m.database_id)
        pending_digest = rh.pending_authorization_digest
        reg.finalize(
            database_id=m.database_id,
            release_id=rid,
            sequence=seq,
            receipt_digest=d,
            outcome=state,
        )
        _anchor_after(
            ctx,
            m.database_id,
            prev,
            lambda _p, _c, rid=rid, pd=pending_digest, d=d: Transition(
                FINALIZE, release_id=rid, authorization_digest=pd, receipt_digest=d
            ),
        )
        rh = reg.head(m.database_id)
        done += 1
    if busy or rh.pending_release_id is not None:
        _refuse("recovery_required", "", EXIT_RECOVERY)
    if rh.sequence > (rows[-1][0] if rows else 0):
        _refuse("restore_detected", "", EXIT_RECOVERY)
    if ctx.continuity is not None:
        # the reconciled state must now be fully consistent across all three
        _gate(ctx, identity, m, _GATE_RESULT)
    ctx.evidence.update(reconciled=done, result="ok")
    return EXIT_OK


def _cmd_trust_update(ctx: Ctx, manifest) -> int:
    """Trust-policy rotation (001B.1: register first). The register's
    compare-and-set append of the successor is the security-effective
    boundary; the governed execution then records it in the database with a
    receipt. A successor listing revoked key material is refused."""
    from api.release_protocol import (
        TRUST_POLICY,
        ReleaseAuthorityError,
        apply_trust_update,
        digest,
        refuse_revoked_reintroduction,
    )

    role = _runtime_role(ctx.env)
    doc = _load(ctx.args.authorization)
    ctx.engine = _engine(_migration_url(ctx.env))
    reg = ctx.authorities.register
    try:
        candidate = digest(TRUST_POLICY, doc["payload"])
    except (KeyError, TypeError, ReleaseAuthorityError):
        raise MigratorRefusal(EXIT_REFUSED, "authorization_invalid") from None
    try:
        with ctx.engine.connect() as conn:
            g = _governed_context(ctx, manifest, role, conn, allow=candidate)
            successor = apply_trust_update(g.policy, doc)
            refuse_revoked_reintroduction(successor, g.revoked_ids, g.revoked_fps)
            conn.rollback()
        # C2.3B: a retry whose register already holds this root-verified
        # successor may proceed; nothing else may be ahead
        retry = successor.digest in g.sec.policy_digests
        _gate(
            ctx,
            g.identity,
            g.m,
            _GATE_ADMISSION,
            pending_security=frozenset({candidate}) if retry else frozenset(),
            extra_ok=frozenset({"trust_policy_rollback_detected"})
            if retry
            else frozenset(),
        )
        if not retry:
            from api.release_anchor import ADVANCE_SECURITY, Transition

            prev = _before_mutation(ctx, g.m.database_id)
            reg.advance_security(
                database_id=g.m.database_id,
                expected_epoch=g.sec.epoch,
                kind="trust_policy",
                document=dict(doc),
            )
            _anchor_after(
                ctx,
                g.m.database_id,
                prev,
                lambda _p, _c: Transition(
                    ADVANCE_SECURITY, security_document_digest=candidate
                ),
            )
    except ReleaseAuthorityError as exc:
        raise MigratorRefusal(EXIT_REFUSED, exc.code) from None
    identity, m, policy = g.identity, g.m, g.policy
    release_id = str(
        uuid.uuid5(uuid.NAMESPACE_URL, "fg-trust-update:" + successor.digest)
    )

    def body(conn, token):
        _insert_policy(
            conn, successor, doc, release_id, successor.previous_policy_digest
        )
        return [], "trust_policy_activated"

    code = _execute(
        ctx,
        Plan(
            kind="trust_update",
            release_id=release_id,
            digest=successor.digest,
            document=dict(doc),
            signers=tuple(sorted(policy.roots)),
            claims={},
            identity=identity,
            manifest=manifest,
            role=role,
            m=m,
            expected_apply=[],
            expected_revision=None,
            body=body,
            policy=successor,
            allow_register_ahead_by=successor.digest,
        ),
    )
    ctx.evidence["trust_policy_version"] = successor.version
    if successor.root_fingerprints != identity.pinned_roots:
        ctx.evidence["root_pins_update_required"] = True
    return code


_OPS = (
    "status",
    "apply",
    "bootstrap",
    "revoke",
    "recover",
    "reconcile",
    "trust_update",
    "export_receipts",
    "retain_execution_attestation",
)


def run(
    argv: Iterable[str] | None = None,
    env: Mapping[str, str] | None = None,
    authorities: Authorities | None = None,
) -> tuple[int, dict[str, Any]]:
    parser = argparse.ArgumentParser(prog="python -m api.schema_migrator")
    group = parser.add_mutually_exclusive_group(required=True)
    for op in _OPS:
        group.add_argument("--" + op.replace("_", "-"), action="store_true")
    parser.add_argument("--authorization")
    parser.add_argument("--attestation")
    parser.add_argument("--trust-policy")
    parser.add_argument("--execution-attestation")
    args = parser.parse_args(list(argv) if argv is not None else None)
    e: Mapping[str, str] = env if env is not None else os.environ
    op = next(k for k in _OPS if getattr(args, k))
    started = time.monotonic()
    evidence: dict[str, Any] = {
        "authority": AUTHORITY,
        "operation": op,
        "result": "refused",
    }
    if authorities is None:
        # C2.3B: explicit, validated provider construction; unset or invalid
        # configuration yields unavailable authorities (fail closed)
        from api.release_continuity import construct_providers

        prov = construct_providers(e)
        authorities = Authorities(
            register=prov.register,
            anchor=prov.anchor,
            register_id=prov.register_id,
            anchor_retention_policy_id=prov.retention_policy_id,
        )
        evidence["providers"] = prov.status
    ctx = Ctx(e, args, authorities, evidence)
    try:
        if op not in ("status", "export_receipts"):
            _lock_timeout(e)  # configuration is refused before any connection
        from api.release_protocol import ReleaseAuthorityError, build_manifest

        try:
            manifest = build_manifest()
        except ReleaseAuthorityError as exc:
            raise MigratorRefusal(EXIT_REFUSED, exc.code) from None
        evidence["artifact_head"] = max(manifest.versions())
        evidence["artifact_migrations"] = len(manifest.entries)
        evidence["migration_manifest_digest"] = manifest.digest
        if op == "export_receipts":
            return _cmd_export(ctx), evidence
        handler = {
            "status": _cmd_status,
            "apply": _cmd_apply,
            "bootstrap": _cmd_bootstrap,
            "revoke": _cmd_revoke,
            "recover": _cmd_recover,
            "reconcile": _cmd_reconcile,
            "trust_update": _cmd_trust_update,
            "retain_execution_attestation": _cmd_retain,
        }[op]
        return handler(ctx, manifest), evidence
    except MigratorRefusal as refusal:
        evidence["code"] = refusal.code
        if refusal.detail:
            evidence["detail"] = refusal.detail
        return refusal.exit_code, evidence
    except Exception as exc:  # connection or catalog failure: sanitized
        from api.release_protocol import ReleaseAuthorityError

        if isinstance(exc, ReleaseAuthorityError):
            evidence["code"] = exc.code
            return EXIT_REFUSED, evidence
        evidence["code"] = "database_unavailable"
        evidence.update(_error_fields(exc))
        return EXIT_FAILED, evidence
    finally:
        if ctx.engine is not None:
            ctx.engine.dispose()
        evidence["duration_ms"] = round((time.monotonic() - started) * 1000)


def main(argv: Iterable[str] | None = None) -> int:
    code, evidence = run(argv)
    sys.stdout.write(json.dumps(evidence, sort_keys=True, default=str) + "\n")
    sys.stdout.flush()
    return code


if __name__ == "__main__":
    raise SystemExit(main())
