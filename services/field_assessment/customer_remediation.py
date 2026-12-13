"""Governed customer remediation loop — FG-C1-CUSTOMER-REMEDIATION-LOOP-001 (I-4).

This subsystem is NOT standalone. It is a tenant-scoped component of the Field
Assessment Engagement Substrate.

One canonical answer to: "how does a released finding become a verified,
closed remediation, and who may move it at each step?"

Reuse (no second remediation authority):

* Remediation identity and current state: the canonical Remediation Authority
  task (``fa_rem_task``) and its deterministic state machine
  (``services.remediation_authority.state_machine.validate_transition``).
* Verification records: ``fa_rem_verification``; transitions: ``fa_rem_timeline``;
  evidence-to-task links: ``fa_rem_evidence_link`` (all through
  ``RemediationAuthorityRepository``).
* Finding identity: ``fa_normalized_findings``; the customer sees only the
  finding as it appears in the canonical RELEASED report snapshot
  (``choose_disclosure_snapshot``, release only).
* Audit: ``emit_engagement_audit_event``; closure decision:
  ``governance_decision_svc.record_decision`` (``finding_closed``).

Added here: the append-only, release-bound ledger ``fa_remediation_events``
(migration 0220) recording every material decision with server-derived actor
identity, the state before and after, the disclosed report version, the
submitted document's SHA-256 and a per-remediation hash chain.

Responsibilities (server-derived identity only; never body values):

==================  ==========================================================
customer participant  named portal member (pnu1) with portal_role
                      ``evidence_submitter``: assign an owner, record progress,
                      submit evidence
remediation owner     that member when named owner: also requests verification
verifier              named human operator (OIDC) holding ``evidence.review``;
                      never portal origin: starts and decides verification
closure authority     named human operator holding ``finding.close``, different
                      from the verifier of the approving decision: closes
system                derives state, digests and the chain; decides nothing
==================  ==========================================================

A customer assertion is never verification; a submitted document is an
assertion with a recorded digest; a VERIFIED decision is not closure.
"""

from __future__ import annotations

import hashlib
import re
import uuid
from dataclasses import dataclass
from typing import Any, Iterable, Mapping, Sequence

from sqlalchemy import func, select
from sqlalchemy import text as sa_text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from api.db_models_field_assessment import FaNormalizedFinding, FaRemediationEvent
from api.db_models_remediation_authority import RemAuthTask
from services.canonical import canonical_json_bytes, utc_iso8601_z_now
from services.field_assessment import remediation_attachments as RA
from services.remediation_authority.models import (
    RemediationTaskState,
    RemediationVerificationState,
)
from services.remediation_authority.repository import RemediationAuthorityRepository
from services.remediation_authority.state_machine import validate_transition

SCHEMA_VERSION = "1.0"

# ── Event types and actor kinds (mirrored by the 0220 CHECK constraint) ─────
EV_OPENED = "REMEDIATION_OPENED"
EV_OWNER = "OWNER_ASSIGNED"
EV_PROGRESS = "PROGRESS_RECORDED"
EV_EVIDENCE = "EVIDENCE_SUBMITTED"
EV_REQUESTED = "VERIFICATION_REQUESTED"
EV_STARTED = "VERIFICATION_STARTED"
EV_DECIDED = "VERIFICATION_DECIDED"
EV_CLOSED = "REMEDIATION_CLOSED"

ACTOR_CUSTOMER = "customer_member"
ACTOR_VERIFIER = "verifier"
ACTOR_CLOSURE = "closure_authority"

CUSTOMER_EVENTS = frozenset(
    {EV_OPENED, EV_OWNER, EV_PROGRESS, EV_EVIDENCE, EV_REQUESTED}
)

# Canonical portal role (0164) that may act on remediation; viewers read only.
CUSTOMER_WRITE_ROLES = frozenset({"evidence_submitter"})
VERIFY_PERMISSION = "evidence.review"
CLOSE_PERMISSION = "finding.close"

OUTCOME_VERIFIED = "VERIFIED"
OUTCOME_INSUFFICIENT = "INSUFFICIENT_EVIDENCE"
OUTCOME_NOT_REMEDIATED = "NOT_REMEDIATED"
OUTCOMES = (OUTCOME_VERIFIED, OUTCOME_INSUFFICIENT, OUTCOME_NOT_REMEDIATED)
VERIFICATION_METHODS = (
    "EVIDENCE_REVIEW",
    "CONFIGURATION_INSPECTION",
    "RETEST",
    "INTERVIEW",
    "TECHNICAL_SCAN",
)
EVIDENCE_TYPES = (
    "DOCUMENT",
    "SCREENSHOT",
    "CONFIGURATION_EXPORT",
    "TICKET_REFERENCE",
    "ATTESTATION",
    "OTHER",
)

# Live finding statuses after which no remediation may close the finding.
TERMINAL_FINDING_STATUSES = frozenset({"remediated", "accepted", "false_positive"})

IDEMPOTENCY_KEY_RE = re.compile(r"^[A-Za-z0-9._:-]{8,128}$")
_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")

# Meaning statements returned with customer views (no implied assurance).
EVIDENCE_MEANING = (
    "Submitted evidence is your organization's assertion. Its recorded SHA-256 "
    "proves the submission has not changed since it was recorded; it is not "
    "verification. Referenced files and hashes you declare are not inspected "
    "until an independent verifier reviews them."
)
VERIFIED_MEANING = (
    "Verified means an independent FrostGate verifier reviewed the cited "
    "evidence with the stated method and found the remediation effective, "
    "within the stated limitations. Previously issued reports are not changed."
)


class RemediationError(Exception):
    """A refused remediation operation (status code + stable code).

    ``audit`` (event_type, reason_code, payload) names a refusal that must be
    audited even though the refused transaction is rolled back (I-4.1:
    attachment integrity failures)."""

    def __init__(
        self,
        status: int,
        code: str,
        message: str,
        *,
        audit: tuple[str, str, dict[str, Any]] | None = None,
    ) -> None:
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message
        self.audit = audit


@dataclass(frozen=True)
class ReleaseBinding:
    """The canonical RELEASED report version the customer acted on."""

    report_id: str
    report_version: int
    manifest_hash: str


@dataclass(frozen=True)
class CustomerActor:
    portal_user_id: str
    membership_id: str
    portal_role: str


@dataclass(frozen=True)
class OperatorActor:
    subject: str
    actor_type: str  # "human" | "service" | "unknown"
    permissions: frozenset[str]
    name: str | None = None
    email: str | None = None
    role: str | None = None


# ── digests and chain ───────────────────────────────────────────────────────


def digest(obj: Any) -> str:
    return hashlib.sha256(canonical_json_bytes(obj)).hexdigest()


def _event_core(ev: Any) -> dict[str, Any]:
    return {
        "id": ev.id,
        "tenant_id": ev.tenant_id,
        "engagement_id": ev.engagement_id,
        "finding_id": ev.finding_id,
        "remediation_id": ev.remediation_id,
        "sequence": int(ev.sequence),
        "event_type": ev.event_type,
        "actor_kind": ev.actor_kind,
        "actor_id": ev.actor_id,
        "membership_id": ev.membership_id,
        "from_state": ev.from_state,
        "to_state": ev.to_state,
        "report_id": ev.report_id,
        "report_version": ev.report_version,
        "manifest_hash": ev.manifest_hash,
        "content_sha256": ev.content_sha256,
        "internal_sha256": digest(ev.internal_payload)
        if ev.internal_payload is not None
        else None,
        "prev_event_sha256": ev.prev_event_sha256,
        "idempotency_key": ev.idempotency_key,
        "recorded_at": ev.recorded_at,
        "schema_version": ev.schema_version,
    }


def event_hash(ev: Any) -> str:
    return digest(_event_core(ev))


def verify_chain(events: Sequence[Any]) -> list[str]:
    """Problems in a remediation's ledger (empty when intact)."""
    problems: list[str] = []
    prev: str | None = None
    for i, ev in enumerate(events, start=1):
        if int(ev.sequence) != i:
            problems.append(f"sequence_gap_at_{i}")
        if digest(ev.payload) != ev.content_sha256:
            problems.append(f"content_digest_mismatch_at_{ev.sequence}")
        if ev.prev_event_sha256 != prev:
            problems.append(f"chain_link_mismatch_at_{ev.sequence}")
        if event_hash(ev) != ev.event_sha256:
            problems.append(f"event_digest_mismatch_at_{ev.sequence}")
        prev = ev.event_sha256
    return problems


# ── reads ───────────────────────────────────────────────────────────────────


def opened_event(
    db: Session, *, tenant_id: str, engagement_id: str, finding_id: str
) -> FaRemediationEvent | None:
    return db.execute(
        select(FaRemediationEvent).where(
            FaRemediationEvent.tenant_id == tenant_id,
            FaRemediationEvent.engagement_id == engagement_id,
            FaRemediationEvent.finding_id == finding_id,
            FaRemediationEvent.event_type == EV_OPENED,
        )
    ).scalar_one_or_none()


def remediation_events(
    db: Session, *, tenant_id: str, remediation_id: str
) -> list[FaRemediationEvent]:
    return list(
        db.execute(
            select(FaRemediationEvent)
            .where(
                FaRemediationEvent.tenant_id == tenant_id,
                FaRemediationEvent.remediation_id == remediation_id,
            )
            .order_by(FaRemediationEvent.sequence.asc())
        ).scalars()
    )


def is_governed_task(db: Session, *, tenant_id: str, task_id: str) -> bool:
    """True when a Remediation Authority task is owned by this governed loop.

    Generic remediation-authority mutations of such a task are refused so the
    verification and closure path cannot be bypassed."""
    return (
        db.execute(
            select(FaRemediationEvent.id)
            .where(
                FaRemediationEvent.tenant_id == tenant_id,
                FaRemediationEvent.remediation_id == task_id,
            )
            .limit(1)
        ).first()
        is not None
    )


def is_governed_finding(
    db: Session, *, tenant_id: str, engagement_id: str, finding_id: str
) -> bool:
    return (
        opened_event(
            db, tenant_id=tenant_id, engagement_id=engagement_id, finding_id=finding_id
        )
        is not None
    )


def engagement_remediation_index(
    db: Session, *, tenant_id: str, engagement_id: str, finding_ids: Iterable[str]
) -> dict[str, tuple[str, str]]:
    """finding_id -> (remediation_id, task_state) in one bounded query."""
    ids = [f for f in finding_ids if f]
    if not ids:
        return {}
    rows = db.execute(
        select(FaRemediationEvent.finding_id, RemAuthTask.id, RemAuthTask.task_state)
        .join(
            RemAuthTask,
            (RemAuthTask.id == FaRemediationEvent.remediation_id)
            & (RemAuthTask.tenant_id == FaRemediationEvent.tenant_id),
        )
        .where(
            FaRemediationEvent.tenant_id == tenant_id,
            FaRemediationEvent.engagement_id == engagement_id,
            FaRemediationEvent.event_type == EV_OPENED,
            FaRemediationEvent.finding_id.in_(ids),
        )
    ).all()
    return {r[0]: (r[1], r[2]) for r in rows}


def queue_page(
    db: Session,
    *,
    tenant_id: str,
    engagement_id: str,
    states: Sequence[str] | None,
    limit: int,
    offset: int,
) -> tuple[list[tuple[FaRemediationEvent, RemAuthTask]], int]:
    """Operator remediation queue, paginated and counted in SQL."""
    base = (
        select(FaRemediationEvent, RemAuthTask)
        .join(
            RemAuthTask,
            (RemAuthTask.id == FaRemediationEvent.remediation_id)
            & (RemAuthTask.tenant_id == FaRemediationEvent.tenant_id),
        )
        .where(
            FaRemediationEvent.tenant_id == tenant_id,
            FaRemediationEvent.engagement_id == engagement_id,
            FaRemediationEvent.event_type == EV_OPENED,
        )
    )
    if states:
        base = base.where(RemAuthTask.task_state.in_(list(states)))
    total = int(
        db.execute(select(func.count()).select_from(base.subquery())).scalar_one()
    )
    rows = db.execute(
        base.order_by(RemAuthTask.updated_at.desc(), RemAuthTask.id.desc())
        .limit(limit)
        .offset(offset)
    ).all()
    return [(r[0], r[1]) for r in rows], total


# ── writes ──────────────────────────────────────────────────────────────────


def _lock_task(db: Session, *, tenant_id: str, task_id: str) -> RemAuthTask:
    """Load the task and serialize every write to this remediation on it."""
    if db.get_bind().dialect.name == "postgresql":
        db.execute(
            sa_text(
                "SELECT id FROM fa_rem_task WHERE id = :id AND tenant_id = :t"
                " FOR UPDATE"
            ),
            {"id": task_id, "t": tenant_id},
        )
    task = db.execute(
        select(RemAuthTask)
        .where(RemAuthTask.id == task_id, RemAuthTask.tenant_id == tenant_id)
        .execution_options(populate_existing=True)
    ).scalar_one_or_none()
    if task is None:
        raise RemediationError(404, "REMEDIATION_NOT_FOUND", "Remediation not found.")
    return task


def _replay(
    events: Sequence[FaRemediationEvent],
    *,
    idempotency_key: str,
    actor_id: str,
    event_type: str,
    content_sha256: str,
) -> FaRemediationEvent | None:
    for ev in events:
        if ev.idempotency_key != idempotency_key:
            continue
        if (
            ev.actor_id == actor_id
            and ev.event_type == event_type
            and ev.content_sha256 == content_sha256
        ):
            return ev
        raise RemediationError(
            409,
            "IDEMPOTENCY_KEY_REUSED",
            "This idempotency key was already used for a different request.",
        )
    return None


def _append(
    db: Session,
    *,
    task: RemAuthTask,
    events: list[FaRemediationEvent],
    tenant_id: str,
    engagement_id: str,
    finding_id: str,
    event_type: str,
    actor_kind: str,
    actor_id: str,
    membership_id: str | None,
    from_state: str | None,
    to_state: str | None,
    binding: ReleaseBinding | None,
    payload: dict[str, Any],
    internal_payload: dict[str, Any] | None,
    idempotency_key: str,
    correlation_id: str,
    event_id: str | None = None,
) -> FaRemediationEvent:
    prev = events[-1] if events else None
    ev = FaRemediationEvent(
        id=event_id or uuid.uuid4().hex,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        finding_id=finding_id,
        remediation_id=task.id,
        sequence=(int(prev.sequence) + 1) if prev else 1,
        event_type=event_type,
        actor_kind=actor_kind,
        actor_id=actor_id,
        membership_id=membership_id,
        from_state=from_state,
        to_state=to_state,
        report_id=binding.report_id if binding else None,
        report_version=binding.report_version if binding else None,
        manifest_hash=binding.manifest_hash if binding else None,
        payload=payload,
        internal_payload=internal_payload,
        content_sha256=digest(payload),
        prev_event_sha256=prev.event_sha256 if prev else None,
        event_sha256="0" * 64,
        idempotency_key=idempotency_key,
        correlation_id=correlation_id,
        recorded_at=utc_iso8601_z_now(),
        schema_version=SCHEMA_VERSION,
    )
    ev.event_sha256 = event_hash(ev)
    db.add(ev)
    db.flush()
    events.append(ev)
    return ev


def _transition(
    db: Session,
    repo: RemediationAuthorityRepository,
    task: RemAuthTask,
    to_state: RemediationTaskState,
    *,
    actor_id: str,
    reason: str,
    event_id: str,
) -> tuple[str, str]:
    current = RemediationTaskState(task.task_state)
    if current == to_state:
        return current.value, current.value
    try:
        validate_transition(current, to_state)
    except ValueError as exc:
        raise RemediationError(409, "REMEDIATION_INVALID_TRANSITION", str(exc)) from exc
    task.task_state = to_state.value
    if to_state == RemediationTaskState.COMPLETED:
        task.completed_at = utc_iso8601_z_now()
    repo.update_task(task)
    repo.append_timeline(
        task_id=task.id,
        event_type="task_transition",
        from_state=current.value,
        to_state=to_state.value,
        actor_id=actor_id,
        reason=reason,
        event_metadata={"remediation_event_id": event_id, "governed": True},
    )
    return current.value, to_state.value


def _check_idempotency_key(key: str | None) -> str:
    if not key or not IDEMPOTENCY_KEY_RE.match(key):
        raise RemediationError(
            400,
            "IDEMPOTENCY_KEY_REQUIRED",
            "An Idempotency-Key header (8-128 characters [A-Za-z0-9._:-]) is required.",
        )
    return key


def _require_customer_writer(actor: CustomerActor) -> None:
    if actor.portal_role not in CUSTOMER_WRITE_ROLES:
        raise RemediationError(
            403,
            "REMEDIATION_ROLE_REQUIRED",
            "Your portal role can view remediation but not act on it.",
        )


def open_remediation(
    db: Session,
    *,
    tenant_id: str,
    engagement_id: str,
    snapshot_finding: Mapping[str, Any],
    actor: CustomerActor,
    binding: ReleaseBinding,
    correlation_id: str,
) -> RemAuthTask:
    """Return the finding's governed remediation, creating it on first use.

    Creation is linearized by the unique REMEDIATION_OPENED index: a
    concurrent creator loses inside a savepoint and adopts the winner's task.
    """
    _require_customer_writer(actor)
    finding_id = str(snapshot_finding.get("id"))
    existing = opened_event(
        db, tenant_id=tenant_id, engagement_id=engagement_id, finding_id=finding_id
    )
    if existing is not None:
        return _lock_task(db, tenant_id=tenant_id, task_id=existing.remediation_id)
    live = db.execute(
        select(FaNormalizedFinding).where(
            FaNormalizedFinding.id == finding_id,
            FaNormalizedFinding.tenant_id == tenant_id,
            FaNormalizedFinding.engagement_id == engagement_id,
        )
    ).scalar_one_or_none()
    if live is None:
        raise RemediationError(404, "FINDING_NOT_FOUND", "Finding not found.")
    if live.status in TERMINAL_FINDING_STATUSES:
        raise RemediationError(
            409,
            "FINDING_NOT_REMEDIABLE",
            "This finding is no longer open for remediation.",
        )
    repo = RemediationAuthorityRepository(db, tenant_id=tenant_id)
    sev = str(snapshot_finding.get("severity") or "").upper()
    priority = sev if sev in {"CRITICAL", "HIGH", "MEDIUM", "LOW"} else "INFORMATIONAL"
    nested = db.begin_nested()
    try:
        task = repo.create_task(
            title=str(snapshot_finding.get("title") or "Remediation")[:500],
            description=None,
            task_state=RemediationTaskState.OPEN.value,
            priority=priority,
            finding_id=finding_id,
        )
        payload = {
            "finding": {
                "finding_id": finding_id,
                "title": snapshot_finding.get("title"),
                "severity": snapshot_finding.get("severity"),
                "finding_type": snapshot_finding.get("finding_type"),
                "status_at_release": snapshot_finding.get("status"),
                "remediation_hint": snapshot_finding.get("remediation_hint"),
                "framework_mappings": list(
                    snapshot_finding.get("framework_mappings") or []
                ),
            },
        }
        _append(
            db,
            task=task,
            events=[],
            tenant_id=tenant_id,
            engagement_id=engagement_id,
            finding_id=finding_id,
            event_type=EV_OPENED,
            actor_kind=ACTOR_CUSTOMER,
            actor_id=actor.portal_user_id,
            membership_id=actor.membership_id,
            from_state=None,
            to_state=RemediationTaskState.OPEN.value,
            binding=binding,
            payload=payload,
            internal_payload=None,
            idempotency_key=f"open:{finding_id}"[:128],
            correlation_id=correlation_id,
        )
        nested.commit()
    except IntegrityError:
        nested.rollback()
        existing = opened_event(
            db,
            tenant_id=tenant_id,
            engagement_id=engagement_id,
            finding_id=finding_id,
        )
        if existing is None:
            raise
        return _lock_task(db, tenant_id=tenant_id, task_id=existing.remediation_id)
    return _lock_task(db, tenant_id=tenant_id, task_id=task.id)


@dataclass
class Outcome:
    event: FaRemediationEvent
    created: bool
    task: RemAuthTask
    events: list[FaRemediationEvent]


def _customer_op(
    db: Session,
    *,
    tenant_id: str,
    engagement_id: str,
    task: RemAuthTask,
    actor: CustomerActor,
    binding: ReleaseBinding,
    event_type: str,
    payload: dict[str, Any],
    idempotency_key: str | None,
    correlation_id: str,
    plan: Any,
) -> Outcome:
    """Shared customer write: role, idempotency, chain, then ``plan``."""
    _require_customer_writer(actor)
    key = _check_idempotency_key(idempotency_key)
    events = remediation_events(db, tenant_id=tenant_id, remediation_id=task.id)
    replay = _replay(
        events,
        idempotency_key=key,
        actor_id=actor.portal_user_id,
        event_type=event_type,
        content_sha256=digest(payload),
    )
    if replay is not None:
        return Outcome(replay, False, task, events)
    if verify_chain(events):
        raise RemediationError(
            409,
            "REMEDIATION_LEDGER_INTEGRITY",
            "Remediation history failed verification.",
        )
    repo = RemediationAuthorityRepository(db, tenant_id=tenant_id)
    target = plan(task, events)
    event_id = uuid.uuid4().hex
    from_state, to_state = task.task_state, task.task_state
    if target is not None:
        from_state, to_state = _transition(
            db,
            repo,
            task,
            target,
            actor_id=f"portal_user:{actor.portal_user_id}",
            reason=event_type,
            event_id=event_id,
        )
    else:
        repo.update_task(task)
    ev = _append(
        db,
        task=task,
        events=events,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        finding_id=str(task.finding_id),
        event_type=event_type,
        actor_kind=ACTOR_CUSTOMER,
        actor_id=actor.portal_user_id,
        membership_id=actor.membership_id,
        from_state=from_state,
        to_state=to_state,
        binding=binding,
        payload=payload,
        internal_payload=None,
        idempotency_key=key,
        correlation_id=correlation_id,
        event_id=event_id,
    )
    return Outcome(ev, True, task, events)


def _owner_membership(task: RemAuthTask) -> str | None:
    owner = task.owner_id or ""
    return owner.split(":", 1)[1] if owner.startswith("portal_membership:") else None


def _last(
    events: Sequence[FaRemediationEvent], *types: str
) -> FaRemediationEvent | None:
    for ev in reversed(events):
        if ev.event_type in types:
            return ev
    return None


def assign_owner(
    db: Session,
    *,
    tenant_id: str,
    engagement_id: str,
    task: RemAuthTask,
    actor: CustomerActor,
    binding: ReleaseBinding,
    owner_membership_id: str,
    owner_portal_role: str | None,
    idempotency_key: str | None,
    correlation_id: str,
) -> Outcome:
    if owner_portal_role not in CUSTOMER_WRITE_ROLES:
        raise RemediationError(
            422,
            "OWNER_NOT_ELIGIBLE",
            "The owner must be an active member of this engagement who can act on remediation.",
        )

    def plan(t: RemAuthTask, events: list[FaRemediationEvent]) -> Any:
        state = RemediationTaskState(t.task_state)
        if state not in {
            RemediationTaskState.OPEN,
            RemediationTaskState.ASSIGNED,
            RemediationTaskState.IN_PROGRESS,
        }:
            raise RemediationError(
                409,
                "REMEDIATION_OWNER_LOCKED",
                "The owner cannot change while verification is requested or complete.",
            )
        current = _owner_membership(t)
        if current and current != actor.membership_id:
            raise RemediationError(
                403,
                "REMEDIATION_OWNER_ONLY",
                "Only the current owner can hand the remediation to someone else.",
            )
        t.owner_id = f"portal_membership:{owner_membership_id}"
        return (
            RemediationTaskState.ASSIGNED
            if state == RemediationTaskState.OPEN
            else None
        )

    return _customer_op(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        task=task,
        actor=actor,
        binding=binding,
        event_type=EV_OWNER,
        payload={"owner_membership_id": owner_membership_id},
        idempotency_key=idempotency_key,
        correlation_id=correlation_id,
        plan=plan,
    )


def _require_owner_assigned(t: RemAuthTask) -> None:
    if not _owner_membership(t):
        raise RemediationError(
            409, "REMEDIATION_OWNER_REQUIRED", "Assign an owner before recording work."
        )


def _require_active_work(t: RemAuthTask) -> RemediationTaskState:
    state = RemediationTaskState(t.task_state)
    if state not in {RemediationTaskState.ASSIGNED, RemediationTaskState.IN_PROGRESS}:
        raise RemediationError(
            409,
            "REMEDIATION_NOT_ACCEPTING_WORK",
            "This remediation is not accepting changes in its current state.",
        )
    return state


def record_progress(
    db: Session,
    *,
    tenant_id: str,
    engagement_id: str,
    task: RemAuthTask,
    actor: CustomerActor,
    binding: ReleaseBinding,
    note: str,
    target_date: str | None,
    idempotency_key: str | None,
    correlation_id: str,
) -> Outcome:
    def plan(t: RemAuthTask, events: list[FaRemediationEvent]) -> Any:
        _require_owner_assigned(t)
        state = _require_active_work(t)
        if target_date:
            t.target_date = target_date
        return (
            RemediationTaskState.IN_PROGRESS
            if state == RemediationTaskState.ASSIGNED
            else None
        )

    return _customer_op(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        task=task,
        actor=actor,
        binding=binding,
        event_type=EV_PROGRESS,
        payload={"note": note, "target_date": target_date},
        idempotency_key=idempotency_key,
        correlation_id=correlation_id,
        plan=plan,
    )


def submit_evidence(
    db: Session,
    *,
    tenant_id: str,
    engagement_id: str,
    task: RemAuthTask,
    actor: CustomerActor,
    binding: ReleaseBinding,
    evidence: dict[str, Any],
    idempotency_key: str | None,
    correlation_id: str,
    attachments: Sequence[Mapping[str, Any]] = (),
) -> Outcome:
    """Record an evidence submission. ``attachments`` (I-4.1) are the
    server-derived records of stored files (artifact id, SHA-256, size, type,
    display name); they are bound into the hashed payload."""
    supersedes = evidence.get("supersedes_event_id")
    if attachments:
        evidence = {**evidence, "attachments": [dict(a) for a in attachments]}

    def plan(t: RemAuthTask, events: list[FaRemediationEvent]) -> Any:
        _require_owner_assigned(t)
        state = _require_active_work(t)
        if supersedes and not any(
            e.id == supersedes and e.event_type == EV_EVIDENCE for e in events
        ):
            raise RemediationError(
                422,
                "SUPERSEDED_EVIDENCE_NOT_FOUND",
                "The evidence being corrected is not part of this remediation.",
            )
        return (
            RemediationTaskState.IN_PROGRESS
            if state == RemediationTaskState.ASSIGNED
            else None
        )

    out = _customer_op(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        task=task,
        actor=actor,
        binding=binding,
        event_type=EV_EVIDENCE,
        payload=evidence,
        idempotency_key=idempotency_key,
        correlation_id=correlation_id,
        plan=plan,
    )
    if out.created:
        RemediationAuthorityRepository(db, tenant_id=tenant_id).create_evidence_link(
            task_id=task.id, evidence_id=out.event.id
        )
    return out


def _evidence_since_last_rejection(
    events: Sequence[FaRemediationEvent],
) -> list[FaRemediationEvent]:
    last_rejection = None
    for ev in events:
        if (
            ev.event_type == EV_DECIDED
            and ev.payload.get("outcome") != OUTCOME_VERIFIED
        ):
            last_rejection = ev.sequence
    return [
        e
        for e in events
        if e.event_type == EV_EVIDENCE
        and (last_rejection is None or e.sequence > last_rejection)
    ]


def request_verification(
    db: Session,
    *,
    tenant_id: str,
    engagement_id: str,
    task: RemAuthTask,
    actor: CustomerActor,
    binding: ReleaseBinding,
    note: str | None,
    idempotency_key: str | None,
    correlation_id: str,
) -> Outcome:
    def plan(t: RemAuthTask, events: list[FaRemediationEvent]) -> Any:
        if _owner_membership(t) != actor.membership_id:
            raise RemediationError(
                403,
                "REMEDIATION_OWNER_ONLY",
                "Only the remediation owner can request verification.",
            )
        if RemediationTaskState(t.task_state) != RemediationTaskState.IN_PROGRESS:
            raise RemediationError(
                409,
                "REMEDIATION_NOT_READY",
                "Record work and submit evidence before requesting verification.",
            )
        if not _evidence_since_last_rejection(events):
            raise RemediationError(
                409,
                "REMEDIATION_EVIDENCE_REQUIRED",
                "Submit evidence before requesting verification.",
            )
        return RemediationTaskState.READY_FOR_REVIEW

    return _customer_op(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        task=task,
        actor=actor,
        binding=binding,
        event_type=EV_REQUESTED,
        payload={"note": note},
        idempotency_key=idempotency_key,
        correlation_id=correlation_id,
        plan=plan,
    )


# ── operator decisions ──────────────────────────────────────────────────────


def _require_human(actor: OperatorActor, permission: str, code: str) -> None:
    if permission not in actor.permissions:
        raise RemediationError(403, code, f"The {permission} permission is required.")
    if actor.actor_type != "human":
        raise RemediationError(
            403,
            "NAMED_HUMAN_REQUIRED",
            "A named human decision-maker is required; service credentials cannot decide.",
        )


def _operator_op(
    db: Session,
    *,
    tenant_id: str,
    task: RemAuthTask,
    actor: OperatorActor,
    actor_kind: str,
    event_type: str,
    payload: dict[str, Any],
    internal_payload: dict[str, Any] | None,
    idempotency_key: str | None,
    correlation_id: str,
    plan: Any,
) -> Outcome:
    key = _check_idempotency_key(idempotency_key)
    events = remediation_events(db, tenant_id=tenant_id, remediation_id=task.id)
    if not events:
        raise RemediationError(404, "REMEDIATION_NOT_FOUND", "Remediation not found.")
    replay = _replay(
        events,
        idempotency_key=key,
        actor_id=actor.subject,
        event_type=event_type,
        content_sha256=digest(payload),
    )
    if replay is not None:
        return Outcome(replay, False, task, events)
    if verify_chain(events):
        raise RemediationError(
            409,
            "REMEDIATION_LEDGER_INTEGRITY",
            "Remediation history failed verification.",
        )
    repo = RemediationAuthorityRepository(db, tenant_id=tenant_id)
    provisional = uuid.uuid4().hex
    target, side = plan(task, events, repo)
    from_state, to_state = _transition(
        db,
        repo,
        task,
        target,
        actor_id=actor.subject,
        reason=event_type,
        event_id=provisional,
    )
    opened = events[0]
    ev = _append(
        db,
        task=task,
        events=events,
        tenant_id=tenant_id,
        engagement_id=opened.engagement_id,
        finding_id=opened.finding_id,
        event_type=event_type,
        actor_kind=actor_kind,
        actor_id=actor.subject,
        membership_id=None,
        from_state=from_state,
        to_state=to_state,
        binding=None,
        payload=payload,
        internal_payload=internal_payload,
        idempotency_key=key,
        correlation_id=correlation_id,
        event_id=provisional,
    )
    if side is not None:
        side(ev)
    return Outcome(ev, True, task, events)


def start_verification(
    db: Session,
    *,
    tenant_id: str,
    task: RemAuthTask,
    actor: OperatorActor,
    idempotency_key: str | None,
    correlation_id: str,
) -> Outcome:
    _require_human(actor, VERIFY_PERMISSION, "VERIFIER_PERMISSION_REQUIRED")

    def plan(t: RemAuthTask, events: list[FaRemediationEvent], repo: Any) -> Any:
        if RemediationTaskState(t.task_state) != RemediationTaskState.READY_FOR_REVIEW:
            raise RemediationError(
                409,
                "VERIFICATION_NOT_REQUESTED",
                "Verification can start only after the customer requests it.",
            )
        t.reviewer_id = actor.subject

        def side(ev: FaRemediationEvent) -> None:
            repo.create_verification(
                task_id=t.id,
                verifier_id=actor.subject,
                verification_state=RemediationVerificationState.IN_REVIEW.value,
                evidence_id=None,
                notes=f"remediation_event:{ev.id}",
            )

        return RemediationTaskState.VERIFYING, side

    return _operator_op(
        db,
        tenant_id=tenant_id,
        task=task,
        actor=actor,
        actor_kind=ACTOR_VERIFIER,
        event_type=EV_STARTED,
        payload={"verifier_role": "independent_verifier"},
        internal_payload=None,
        idempotency_key=idempotency_key,
        correlation_id=correlation_id,
        plan=plan,
    )


def decide_verification(
    db: Session,
    *,
    tenant_id: str,
    task: RemAuthTask,
    actor: OperatorActor,
    outcome: str,
    method: str,
    rationale: str,
    limitations: list[str],
    evidence_event_ids: list[str],
    internal_notes: str | None,
    idempotency_key: str | None,
    correlation_id: str,
) -> Outcome:
    _require_human(actor, VERIFY_PERMISSION, "VERIFIER_PERMISSION_REQUIRED")
    if outcome not in OUTCOMES:
        raise RemediationError(422, "VERIFICATION_OUTCOME_INVALID", "Unknown outcome.")
    if method not in VERIFICATION_METHODS:
        raise RemediationError(422, "VERIFICATION_METHOD_INVALID", "Unknown method.")
    if outcome == OUTCOME_VERIFIED and not evidence_event_ids:
        raise RemediationError(
            422,
            "VERIFICATION_EVIDENCE_REQUIRED",
            "A VERIFIED decision must cite the evidence reviewed.",
        )
    cited = sorted(set(evidence_event_ids))
    # Success means every cited submission matched its recorded digest; any
    # mismatch refuses the decision, so the recorded result is deterministic.
    integrity = {eid: "DIGEST_MATCH" for eid in cited}
    # I-4.1: every file attached to a cited submission is re-verified from its
    # stored bytes at decision time (ledger digest == artifact row == bytes).
    # Success is again deterministic: any other result refuses the decision.
    cited_set = set(cited)
    cited_files = [
        att
        for eid, att in RA.all_attachments(
            remediation_events(db, tenant_id=tenant_id, remediation_id=task.id)
        )
        if eid in cited_set
    ]
    attachment_integrity = {
        str(att.get("artifact_id")): RA.BYTES_MATCH for att in cited_files
    }

    def plan(t: RemAuthTask, events: list[FaRemediationEvent], repo: Any) -> Any:
        if RemediationTaskState(t.task_state) != RemediationTaskState.VERIFYING:
            raise RemediationError(
                409,
                "VERIFICATION_NOT_IN_PROGRESS",
                "Start verification before recording a decision.",
            )
        requested = _last(events, EV_REQUESTED)
        by_id = {e.id: e for e in events}
        superseded = {
            str(e.payload.get("supersedes_event_id"))
            for e in events
            if e.event_type == EV_EVIDENCE and e.payload.get("supersedes_event_id")
        }
        for eid in cited:
            ev = by_id.get(eid)
            if (
                ev is None
                or ev.event_type != EV_EVIDENCE
                or requested is None
                or ev.sequence > requested.sequence
                or eid in superseded
            ):
                raise RemediationError(
                    422,
                    "VERIFICATION_EVIDENCE_INVALID",
                    "Cited evidence must be current submissions of this remediation "
                    "made before the verification request.",
                )
            if digest(ev.payload) != ev.content_sha256:
                raise RemediationError(
                    409,
                    "EVIDENCE_INTEGRITY_FAILURE",
                    "Cited evidence does not match its recorded digest.",
                )
        opened = events[0]
        for att in cited_files:
            result, _data, _row = RA.verified_bytes(
                db,
                tenant_id=tenant_id,
                engagement_id=opened.engagement_id,
                att=att,
            )
            if result != RA.BYTES_MATCH:
                raise RemediationError(
                    409,
                    "EVIDENCE_ATTACHMENT_INTEGRITY_FAILURE",
                    "A cited attachment does not match its recorded digest.",
                    audit=(
                        "remediation.attachment_integrity_failure",
                        result,
                        {
                            "remediation_id": t.id,
                            "artifact_id": str(att.get("artifact_id")),
                            "integrity": result,
                            "stage": "verification_decision",
                        },
                    ),
                )
        verified = outcome == OUTCOME_VERIFIED

        def side(ev: FaRemediationEvent) -> None:
            repo.create_verification(
                task_id=t.id,
                verifier_id=actor.subject,
                verification_state=(
                    RemediationVerificationState.APPROVED.value
                    if verified
                    else RemediationVerificationState.REJECTED.value
                ),
                evidence_id=cited[0] if cited else None,
                notes=f"remediation_event:{ev.id}",
            )

        target = (
            RemediationTaskState.APPROVED
            if verified
            else RemediationTaskState.IN_PROGRESS
        )
        return target, side

    return _operator_op(
        db,
        tenant_id=tenant_id,
        task=task,
        actor=actor,
        actor_kind=ACTOR_VERIFIER,
        event_type=EV_DECIDED,
        payload={
            "outcome": outcome,
            "method": method,
            "rationale": rationale,
            "limitations": list(limitations),
            "evidence_reviewed": cited,
            "evidence_integrity": integrity,
            "attachment_integrity": attachment_integrity,
        },
        internal_payload={"internal_notes": internal_notes} if internal_notes else None,
        idempotency_key=idempotency_key,
        correlation_id=correlation_id,
        plan=plan,
    )


def close_remediation(
    db: Session,
    *,
    tenant_id: str,
    task: RemAuthTask,
    actor: OperatorActor,
    decision_reason: str,
    idempotency_key: str | None,
    correlation_id: str,
) -> Outcome:
    _require_human(actor, CLOSE_PERMISSION, "CLOSURE_PERMISSION_REQUIRED")

    def plan(t: RemAuthTask, events: list[FaRemediationEvent], repo: Any) -> Any:
        if RemediationTaskState(t.task_state) != RemediationTaskState.APPROVED:
            raise RemediationError(
                409,
                "REMEDIATION_NOT_VERIFIED",
                "Only an independently verified remediation can be closed.",
            )
        decided = _last(events, EV_DECIDED)
        if decided is None or decided.payload.get("outcome") != OUTCOME_VERIFIED:
            raise RemediationError(
                409,
                "REMEDIATION_NOT_VERIFIED",
                "Only an independently verified remediation can be closed.",
            )
        if decided.actor_id == actor.subject:
            raise RemediationError(
                403,
                "CLOSURE_SEGREGATION_OF_DUTIES",
                "The verifier of a remediation cannot also close it.",
            )
        opened = events[0]
        live = db.execute(
            select(FaNormalizedFinding)
            .where(
                FaNormalizedFinding.id == opened.finding_id,
                FaNormalizedFinding.tenant_id == tenant_id,
                FaNormalizedFinding.engagement_id == opened.engagement_id,
            )
            .with_for_update()
        ).scalar_one_or_none()
        if live is None:
            raise RemediationError(404, "FINDING_NOT_FOUND", "Finding not found.")
        if live.status in TERMINAL_FINDING_STATUSES:
            raise RemediationError(
                409,
                "FINDING_ALREADY_RESOLVED",
                f"The finding is already in terminal status '{live.status}'.",
            )
        t.approver_id = actor.subject

        def side(ev: FaRemediationEvent) -> None:
            live.status = "remediated"
            live.updated_at = utc_iso8601_z_now()
            db.flush()

        return RemediationTaskState.COMPLETED, side

    return _operator_op(
        db,
        tenant_id=tenant_id,
        task=task,
        actor=actor,
        actor_kind=ACTOR_CLOSURE,
        event_type=EV_CLOSED,
        payload={"decision_reason": decision_reason, "finding_status": "remediated"},
        internal_payload=None,
        idempotency_key=idempotency_key,
        correlation_id=correlation_id,
        plan=plan,
    )


# ── projections ─────────────────────────────────────────────────────────────

_STATUS = {
    "OPEN": ("NOT_STARTED", "Not started", "Assign an owner to start remediation."),
    "ASSIGNED": (
        "OWNER_ASSIGNED",
        "Owner assigned",
        "Record progress and submit evidence.",
    ),
    "IN_PROGRESS": (
        "IN_PROGRESS",
        "In progress",
        "Submit evidence, then request verification.",
    ),
    "READY_FOR_REVIEW": (
        "VERIFICATION_REQUESTED",
        "Verification requested",
        "Awaiting independent verification.",
    ),
    "VERIFYING": ("VERIFICATION_IN_PROGRESS", "Verification in progress", None),
    "APPROVED": ("VERIFIED_CLOSURE_PENDING", "Verified — closure pending", None),
    "COMPLETED": ("VERIFIED_CLOSED", "Verified and closed", None),
}


def customer_status(
    task_state: str | None, events: Sequence[Any] = ()
) -> dict[str, Any]:
    if task_state is None:
        return {
            "code": "NOT_STARTED",
            "label": "Not started",
            "next_action": "Assign an owner to start remediation.",
        }
    code, label, action = _STATUS.get(task_state, ("UNKNOWN", "Unknown", None))
    last = _last(events, EV_DECIDED) if events else None
    if (
        task_state == "IN_PROGRESS"
        and last is not None
        and last.payload.get("outcome") != OUTCOME_VERIFIED
        and not any(
            e.event_type == EV_REQUESTED and e.sequence > last.sequence for e in events
        )
    ):
        code, label, action = (
            "ACTION_REQUIRED",
            "Additional action required",
            "Address the verifier's feedback, submit evidence and request verification again.",
        )
    return {"code": code, "label": label, "next_action": action}


def _customer_event(ev: Any, caller_membership_id: str) -> dict[str, Any]:
    p = ev.payload or {}
    details: dict[str, Any] = {}
    if ev.event_type == EV_OWNER:
        details = {"owner_is_you": p.get("owner_membership_id") == caller_membership_id}
    elif ev.event_type in (EV_PROGRESS, EV_REQUESTED):
        details = {"note": p.get("note"), "target_date": p.get("target_date")}
    elif ev.event_type == EV_EVIDENCE:
        details = {
            "summary": p.get("summary"),
            "details": p.get("details"),
            "evidence_type": p.get("evidence_type"),
            "references": list(p.get("references") or []),
            "supersedes_event_id": p.get("supersedes_event_id"),
            "integrity": "RECORDED_DIGEST",
            "attachments": [
                {
                    "artifact_id": a.get("artifact_id"),
                    "filename": a.get("filename"),
                    "content_type": a.get("content_type"),
                    "size_bytes": a.get("size_bytes"),
                    "sha256": a.get("sha256"),
                }
                for a in (p.get("attachments") or [])
                if isinstance(a, Mapping)
            ],
        }
    elif ev.event_type == EV_DECIDED:
        details = {
            "outcome": p.get("outcome"),
            "method": p.get("method"),
            "rationale": p.get("rationale"),
            "limitations": list(p.get("limitations") or []),
            "evidence_reviewed": list(p.get("evidence_reviewed") or []),
        }
    elif ev.event_type == EV_CLOSED:
        details = {"decision_reason": p.get("decision_reason")}
    return {
        "event_id": ev.id,
        "sequence": int(ev.sequence),
        "event_type": ev.event_type,
        "actor_kind": ev.actor_kind,
        "by_you": ev.membership_id == caller_membership_id
        if ev.actor_kind == ACTOR_CUSTOMER
        else False,
        "from_state": ev.from_state,
        "to_state": ev.to_state,
        "recorded_at": ev.recorded_at,
        "report_version": ev.report_version,
        "content_sha256": ev.content_sha256,
        "details": details,
    }


def customer_remediation_view(
    task: Any | None, events: Sequence[Any], *, caller_membership_id: str
) -> dict[str, Any]:
    state = task.task_state if task is not None else None
    decided = _last(events, EV_DECIDED)
    closed = _last(events, EV_CLOSED)
    verified = (
        decided is not None and decided.payload.get("outcome") == OUTCOME_VERIFIED
    )
    return {
        "remediation_id": task.id if task is not None else None,
        "state": state or "NOT_STARTED",
        "status": customer_status(state, events),
        "owner_assigned": bool(task is not None and _owner_membership(task)),
        "owner_is_you": bool(
            task is not None and _owner_membership(task) == caller_membership_id
        ),
        "evidence_count": sum(1 for e in events if e.event_type == EV_EVIDENCE),
        "verification": {
            "requested": any(e.event_type == EV_REQUESTED for e in events),
            "latest_outcome": decided.payload.get("outcome") if decided else None,
            "latest_rationale": decided.payload.get("rationale") if decided else None,
            "latest_method": decided.payload.get("method") if decided else None,
            "latest_limitations": list(decided.payload.get("limitations") or [])
            if decided
            else [],
            "decided_at": decided.recorded_at if decided else None,
            "independently_verified": bool(
                verified and state in ("APPROVED", "COMPLETED")
            ),
        },
        "closed": closed is not None,
        "closed_at": closed.recorded_at if closed is not None else None,
        "history": [_customer_event(e, caller_membership_id) for e in events],
        "evidence_meaning": EVIDENCE_MEANING,
        "verified_meaning": VERIFIED_MEANING,
        "schema_version": SCHEMA_VERSION,
    }


def operator_event(ev: Any) -> dict[str, Any]:
    return {
        "event_id": ev.id,
        "sequence": int(ev.sequence),
        "event_type": ev.event_type,
        "actor_kind": ev.actor_kind,
        "actor_id": ev.actor_id,
        "membership_id": ev.membership_id,
        "from_state": ev.from_state,
        "to_state": ev.to_state,
        "report_id": ev.report_id,
        "report_version": ev.report_version,
        "manifest_hash": ev.manifest_hash,
        "payload": ev.payload,
        "internal_payload": ev.internal_payload,
        "content_sha256": ev.content_sha256,
        "prev_event_sha256": ev.prev_event_sha256,
        "event_sha256": ev.event_sha256,
        "correlation_id": ev.correlation_id,
        "recorded_at": ev.recorded_at,
    }


def operator_remediation_view(
    task: Any,
    events: Sequence[Any],
    attachment_integrity: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Assessor view. ``attachment_integrity`` (artifact id -> result, derived
    from the stored bytes by the caller) lists each bound attachment."""
    opened = events[0] if events else None
    problems = verify_chain(events)
    integrity = attachment_integrity or {}
    return {
        "remediation_id": task.id,
        "engagement_id": opened.engagement_id if opened else None,
        "finding_id": task.finding_id,
        "task_state": task.task_state,
        "owner_id": task.owner_id,
        "reviewer_id": task.reviewer_id,
        "approver_id": task.approver_id,
        "target_date": task.target_date,
        "finding_at_open": (opened.payload or {}).get("finding") if opened else None,
        "ledger_integrity": "VERIFIED" if not problems else "FAILED",
        "ledger_problems": problems,
        "events": [operator_event(e) for e in events],
        "attachments": [
            {
                "evidence_event_id": eid,
                "artifact_id": att.get("artifact_id"),
                "filename": att.get("filename"),
                "content_type": att.get("content_type"),
                "size_bytes": att.get("size_bytes"),
                "sha256": att.get("sha256"),
                "integrity": integrity.get(str(att.get("artifact_id")), "NOT_CHECKED"),
            }
            for eid, att in RA.all_attachments(events)
        ],
        "schema_version": SCHEMA_VERSION,
    }


def assurance_record(task: Any, events: Sequence[Any]) -> dict[str, Any]:
    """Machine-readable link: released finding -> corrective action -> evidence
    -> independent verification -> governed closure (for governance reuse)."""
    opened = events[0] if events else None
    decided = _last(events, EV_DECIDED)
    closed = _last(events, EV_CLOSED)
    return {
        "remediation_id": task.id,
        "finding_id": task.finding_id,
        "released_finding": (opened.payload or {}).get("finding") if opened else None,
        "released_report": {
            "report_id": opened.report_id,
            "report_version": opened.report_version,
            "manifest_hash": opened.manifest_hash,
        }
        if opened
        else None,
        "evidence": [
            {
                "event_id": e.id,
                "content_sha256": e.content_sha256,
                "recorded_at": e.recorded_at,
                "attachments": [
                    {"artifact_id": a.get("artifact_id"), "sha256": a.get("sha256")}
                    for a in ((e.payload or {}).get("attachments") or [])
                    if isinstance(a, Mapping)
                ],
            }
            for e in events
            if e.event_type == EV_EVIDENCE
        ],
        "verification": {
            "event_id": decided.id,
            "outcome": decided.payload.get("outcome"),
            "method": decided.payload.get("method"),
            "evidence_reviewed": decided.payload.get("evidence_reviewed"),
            "recorded_at": decided.recorded_at,
        }
        if decided
        else None,
        "closure": {"event_id": closed.id, "recorded_at": closed.recorded_at}
        if closed
        else None,
        "ledger_head_sha256": events[-1].event_sha256 if events else None,
        "schema_version": SCHEMA_VERSION,
    }


def safe_identifier(value: str) -> bool:
    return bool(_SAFE_ID_RE.match(value or ""))
