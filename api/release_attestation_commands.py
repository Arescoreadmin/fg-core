"""Cohesive execution-attestation signing and ledger-retention commands.

The canonical migrator supplies only its refusal contract and configuration/
persistence helpers. No runtime import of the migrator, provider construction,
new release authority or transaction boundary is introduced here.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Callable, Mapping

from sqlalchemy import text
from sqlalchemy.engine import Connection, Engine

if TYPE_CHECKING:
    from api.release_protocol import Envelope
    from api.schema_migrator import Ctx, Identity, MigratorRefusal, Plan


@dataclass(frozen=True)
class MigratorBindings:
    """Explicit existing migrator seams; bound per invocation, never global."""

    refusal_type: type[MigratorRefusal]
    exit_ok: int
    exit_refused: int
    exit_recovery: int
    error_fields: Callable[[BaseException], dict[str, Any]]
    load: Callable[[str | None], dict[str, Any]]
    identity: Callable[[Mapping[str, str]], Identity]
    migration_url: Callable[[Mapping[str, str]], str]
    engine: Callable[[str], Engine]
    insert: Callable[[Connection, Envelope, Mapping[str, Any], str], str]
    retain_after_commit: Callable[[Ctx, Envelope, Mapping[str, Any], str], None]


def attest(
    ctx: Ctx,
    plan: Plan,
    receipt: dict[str, Any],
    receipt_d: str,
    *,
    bindings: MigratorBindings,
) -> None:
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
            raise bindings.refusal_type(
                bindings.exit_recovery, "execution_attestation_mismatch"
            )
        verify_signed(
            env,
            plan.policy,
            now=ctx.authorities.host_clock(),
            environment=plan.identity.environment,
            service=plan.identity.service,
        )
    except bindings.refusal_type as refusal:
        ctx.evidence.update(result="committed", execution_authentication="failed")
        raise refusal from None
    except Exception as exc:
        ctx.evidence.update(result="committed", execution_authentication="failed")
        raise bindings.refusal_type(
            bindings.exit_recovery,
            "execution_attestation_failed",
            getattr(exc, "code", ""),
        ) from None
    ctx.evidence["execution_authentication"] = "attested"
    ctx.evidence["execution_attestation"] = doc
    bindings.retain_after_commit(ctx, env, doc, receipt_d)


RETAINED = "retained"
ALREADY_RETAINED = "already_retained"
STORE_ABSENT = "store_absent"


def insert_attestation(
    conn: Connection,
    env: Envelope,
    doc: Mapping[str, Any],
    receipt_d: str,
    *,
    bindings: MigratorBindings,
) -> str:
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
        raise bindings.refusal_type(
            bindings.exit_recovery,
            "execution_attestation_not_retained",
            "store_unreadable",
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
    raise bindings.refusal_type(
        bindings.exit_recovery, "execution_attestation_conflict"
    )


def retain_after_commit(
    ctx: Ctx,
    env: Envelope,
    doc: Mapping[str, Any],
    receipt_d: str,
    *,
    bindings: MigratorBindings,
) -> None:
    """Own short transaction after the execution committed: no schema lock,
    no provider I/O. PostgreSQL, the register and the anchor are not atomic
    with each other; a failure here leaves a committed, finalized execution
    whose attestation is in the evidence output and is retained later with
    ``--retain-execution-attestation`` (verified again before insert)."""
    try:
        with ctx.engine.begin() as conn:
            outcome = bindings.insert(conn, env, doc, receipt_d)
    except bindings.refusal_type as refusal:
        ctx.evidence.update(result="committed", execution_evidence_retention="failed")
        raise refusal from None
    except Exception as exc:
        ctx.evidence.update(result="committed", execution_evidence_retention="failed")
        ctx.evidence.update(bindings.error_fields(exc))
        raise bindings.refusal_type(
            bindings.exit_recovery,
            "execution_attestation_not_retained",
            "persistence_failed",
        ) from None
    ctx.evidence["execution_evidence_retention"] = outcome
    if outcome == STORE_ABSENT:
        ctx.evidence["result"] = "committed"
        raise bindings.refusal_type(
            bindings.exit_recovery, "execution_attestation_not_retained", STORE_ABSENT
        )


def retain(ctx: Ctx, *, bindings: MigratorBindings) -> int:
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
        raise bindings.refusal_type(
            bindings.exit_refused, "execution_attestation_missing"
        )
    doc = bindings.load(path)
    try:
        env = parse_envelope(doc, EXECUTION_ATTESTATION)
    except ReleaseAuthorityError as exc:
        raise bindings.refusal_type(bindings.exit_refused, exc.code) from None
    identity = bindings.identity(ctx.env)
    receipt_d = env.payload["receipt_digest"]
    ctx.evidence.update(
        receipt_digest=receipt_d,
        receipt_sequence=env.payload["receipt_sequence"],
        attestation_digest=env.digest,
    )
    ctx.engine = bindings.engine(bindings.migration_url(ctx.env))
    with ctx.engine.begin() as conn:
        ledger = verified_ledger(
            conn,
            pinned_root_fingerprints=identity.pinned_roots,
            environment=identity.environment,
            candidate_attestations={receipt_d: doc},
        )
        if isinstance(ledger, LedgerEvidenceInvalid):
            code = ledger.code
            raise bindings.refusal_type(
                bindings.exit_recovery
                if code == "execution_attestation_conflict"
                else bindings.exit_refused,
                code,
            )
        outcome = bindings.insert(conn, env, doc, receipt_d)
    if outcome == STORE_ABSENT:
        raise bindings.refusal_type(
            bindings.exit_refused, "execution_attestation_not_retained", STORE_ABSENT
        )
    ctx.evidence["execution_evidence_retention"] = outcome
    ctx.evidence["result"] = "ok"
    return bindings.exit_ok
