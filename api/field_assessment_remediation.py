"""Governed customer remediation routes — FG-C1-CUSTOMER-REMEDIATION-LOOP-001 (I-4).

This subsystem is NOT standalone. It is a tenant-scoped component of the Field
Assessment Engagement Substrate.

Customer routes (registered in the customer disclosure registry; portal
origin; the caller's own named portal membership only; the finding must exist
in the canonical RELEASED report snapshot):

  GET  /field-assessment/engagements/{eid}/remediation
  GET  /field-assessment/engagements/{eid}/remediation/{finding_id}
  POST /field-assessment/engagements/{eid}/remediation/{finding_id}/owner
  POST /field-assessment/engagements/{eid}/remediation/{finding_id}/progress
  POST /field-assessment/engagements/{eid}/remediation/{finding_id}/evidence
  POST /field-assessment/engagements/{eid}/remediation/{finding_id}/verification-request

Operator routes (OPERATOR_ONLY: unregistered, so every portal-origin request
is denied by the disclosure gate before any handler runs):

  GET  /field-assessment/engagements/{eid}/remediation-queue
  GET  /field-assessment/engagements/{eid}/remediation-queue/{remediation_id}
  POST .../remediation-queue/{remediation_id}/verification/start     evidence.review
  POST .../remediation-queue/{remediation_id}/verification/decision  evidence.review
  POST .../remediation-queue/{remediation_id}/close                  finding.close

Identity comes only from the validated named session (customers) or the
canonical ActorContext (operators); body values never name an actor. Every
write requires an Idempotency-Key header. The domain rules live in
``services.field_assessment.customer_remediation``.
"""

from __future__ import annotations

import logging
import re
from typing import Any, Literal

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy import text as sa_text
from sqlalchemy.orm import Session

from api.actor_context import ActorContext
from api.auth_dispatch import require_permission
from api.auth_scopes import authz_scope
from api.db_models_remediation_authority import RemAuthTask
from api.deps import auth_ctx_db_session
from api.error_contracts import api_error
from services.field_assessment import customer_remediation as CR
from services.field_assessment.audit import emit_engagement_audit_event
from services.field_assessment.governance_decision_service import (
    governance_decision_svc,
)

log = logging.getLogger("frostgate.field_assessment.remediation")

router = APIRouter(prefix="/field-assessment", tags=["field-assessment-remediation"])

_QUEUE_PAGE_MAX = 100
_LIST_PAGE_MAX = 200
_CORRELATION_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
_DATE_RE = r"^[0-9]{4}-[0-9]{2}-[0-9]{2}$"
_HEX64 = r"^[0-9a-f]{64}$"


# ── request bodies ──────────────────────────────────────────────────────────


class _Body(BaseModel):
    model_config = ConfigDict(extra="forbid")


class RemediationOwnerBody(_Body):
    """Name the remediation owner; omitted means the caller."""

    owner_membership_id: str | None = Field(default=None, max_length=128)


class RemediationProgressBody(_Body):
    note: str = Field(min_length=1, max_length=2000)
    target_date: str | None = Field(default=None, pattern=_DATE_RE)


class RemediationEvidenceReference(_Body):
    label: str = Field(min_length=1, max_length=200)
    uri: str | None = Field(default=None, max_length=500)
    sha256: str | None = Field(default=None, pattern=_HEX64)


class RemediationEvidenceBody(_Body):
    summary: str = Field(min_length=1, max_length=500)
    details: str | None = Field(default=None, max_length=8000)
    evidence_type: Literal[
        "DOCUMENT",
        "SCREENSHOT",
        "CONFIGURATION_EXPORT",
        "TICKET_REFERENCE",
        "ATTESTATION",
        "OTHER",
    ]
    references: list[RemediationEvidenceReference] = Field(
        default_factory=list, max_length=20
    )
    supersedes_event_id: str | None = Field(default=None, max_length=64)


class RemediationVerificationRequestBody(_Body):
    note: str | None = Field(default=None, max_length=2000)


class RemediationDecisionBody(_Body):
    outcome: Literal["VERIFIED", "INSUFFICIENT_EVIDENCE", "NOT_REMEDIATED"]
    method: Literal[
        "EVIDENCE_REVIEW",
        "CONFIGURATION_INSPECTION",
        "RETEST",
        "INTERVIEW",
        "TECHNICAL_SCAN",
    ]
    rationale: str = Field(min_length=1, max_length=4000)
    limitations: list[str] = Field(default_factory=list, max_length=20)
    evidence_event_ids: list[str] = Field(default_factory=list, max_length=50)
    internal_notes: str | None = Field(default=None, max_length=4000)


class RemediationCloseBody(_Body):
    decision_reason: str = Field(min_length=1, max_length=2000)


# ── shared helpers ──────────────────────────────────────────────────────────


def _fa() -> Any:
    from api import field_assessment as fa  # noqa: PLC0415

    return fa


def _http(exc: CR.RemediationError) -> HTTPException:
    return HTTPException(
        status_code=exc.status, detail=api_error(exc.code, exc.message)
    )


def _correlation(request: Request) -> str:
    import uuid  # noqa: PLC0415

    raw = (request.headers.get("x-request-id") or "").strip()
    return raw if _CORRELATION_RE.match(raw) else uuid.uuid4().hex


def _not_found() -> HTTPException:
    # Unreleased, nonexistent and foreign findings are indistinguishable.
    return HTTPException(
        status_code=404, detail=api_error("FINDING_NOT_FOUND", "Finding not found.")
    )


def _membership_role(
    db: Session, *, tenant_id: str, engagement_id: str, membership_id: str
) -> str | None:
    row = db.execute(
        sa_text(
            """
            SELECT pum.portal_role
            FROM portal_user_memberships pum
            JOIN portal_users pu ON pu.id = pum.portal_user_id
            WHERE pum.id::text = :mid
              AND pum.tenant_id = :tid
              AND pum.engagement_id = :eid
              AND pum.active = true
              AND pu.tenant_id = :tid
              AND pu.status = 'active'
            LIMIT 1
            """
        ),
        {"mid": membership_id, "tid": tenant_id, "eid": engagement_id},
    ).fetchone()
    return str(row[0]) if row is not None else None


def _release_decision(
    db: Session, fa: Any, actor_ctx: ActorContext, tenant_id: str, engagement: Any
) -> Any:
    from sqlalchemy.exc import SQLAlchemyError  # noqa: PLC0415

    from services.field_assessment import customer_disclosure as _cdm  # noqa: PLC0415

    savepoint = db.begin_nested()
    try:
        decision = fa._customer_disclosure_snapshot(
            db,
            actor_ctx=actor_ctx,
            tenant_id=tenant_id,
            engagement=engagement,
            release_only=True,
        )
    except SQLAlchemyError as exc:
        log.warning(
            "customer_remediation_release_gate_error",
            extra={
                "event": "remediation.release_gate_error",
                "error_class": exc.__class__.__name__,
            },
        )
        decision = _cdm.SnapshotDecision(
            state=_cdm.STATE_NOT_RELEASED,
            reason_code="DISCLOSURE_GATE_EVALUATION_ERROR",
        )
    finally:
        if savepoint.is_active:
            savepoint.rollback()
    return decision


class _CustomerCtx:
    def __init__(
        self,
        *,
        tenant_id: str,
        engagement: Any,
        actor: CR.CustomerActor,
        decision: Any,
        binding: CR.ReleaseBinding | None,
    ) -> None:
        self.tenant_id = tenant_id
        self.engagement = engagement
        self.actor = actor
        self.decision = decision
        self.binding = binding


def _customer_ctx(
    request: Request,
    db: Session,
    actor_ctx: ActorContext,
    tenant_id: str,
    engagement_id: str,
    *,
    lock: bool,
) -> _CustomerCtx:
    """Customer context for a tenant the ROUTE already resolved and bound."""
    fa = _fa()
    engagement = fa._portal_engagement(
        db, engagement_id=engagement_id, tenant_id=tenant_id
    )
    membership_id, portal_user_id = fa._portal_named_membership(
        request, db, tenant_id=tenant_id, engagement_id=engagement_id, lock=lock
    )
    role = _membership_role(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        membership_id=membership_id,
    )
    if role is None:
        raise HTTPException(
            status_code=403,
            detail=api_error(
                "PORTAL_NAMED_MEMBERSHIP_REQUIRED",
                "A named portal membership for this engagement is required.",
            ),
        )
    # Remediation acts on RELEASED findings only: a customer draft review never
    # qualifies a finding for remediation. As in I-3.1 the canonical decision
    # is evaluated side-effect free (savepoint always rolled back); a gate that
    # fails at the database denies, fail closed, and never answers 500.
    decision = _release_decision(db, fa, actor_ctx, tenant_id, engagement)
    rec = decision.record if decision.disclosed else None
    binding = (
        CR.ReleaseBinding(
            report_id=str(rec.id),
            report_version=int(rec.version),
            manifest_hash=str(rec.manifest_hash),
        )
        if rec is not None and rec.manifest_hash
        else None
    )
    return _CustomerCtx(
        tenant_id=tenant_id,
        engagement=engagement,
        actor=CR.CustomerActor(
            portal_user_id=portal_user_id, membership_id=membership_id, portal_role=role
        ),
        decision=decision,
        binding=binding,
    )


def _binding(ctx: _CustomerCtx) -> CR.ReleaseBinding:
    """The release binding of a customer write (checked before any op runs)."""
    if ctx.binding is None:
        raise _not_found()
    return ctx.binding


def _snapshot_finding(ctx: _CustomerCtx, finding_id: str) -> dict[str, Any] | None:
    from services.field_assessment.customer_disclosure import (  # noqa: PLC0415
        snapshot_findings,
    )

    if ctx.binding is None or not CR.safe_identifier(finding_id):
        return None
    for f in snapshot_findings(ctx.decision.record):
        if f.get("id") == finding_id:
            return dict(f)
    return None


def _audit(
    db: Session,
    *,
    tenant_id: str,
    engagement_id: str,
    ev: Any,
    actor: str,
    actor_type: str,
    correlation_id: str,
) -> None:
    emit_engagement_audit_event(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        event_type=f"remediation.{ev.event_type.lower()}",
        actor=actor[:128],
        reason_code=ev.event_type,
        payload={
            "remediation_id": ev.remediation_id,
            "finding_id": ev.finding_id,
            "remediation_event_id": ev.id,
            "sequence": int(ev.sequence),
            "from_state": ev.from_state,
            "to_state": ev.to_state,
            "report_version": ev.report_version,
            "content_sha256": ev.content_sha256,
            "event_sha256": ev.event_sha256,
        },
        correlation_id=correlation_id,
        entity_type="finding",
        entity_id=ev.finding_id,
        actor_type=actor_type,
    )


def _customer_result(
    ctx: _CustomerCtx, out: CR.Outcome, finding: dict[str, Any]
) -> dict[str, Any]:
    from services.field_assessment.customer_disclosure import (  # noqa: PLC0415
        disclosure_block,
        project_finding,
    )

    body = {
        "finding": {
            **project_finding(
                finding,
                engagement_id=ctx.engagement.id,
                record=ctx.decision.record,
            ),
            "disclosure": disclosure_block(ctx.decision),
        },
        "remediation": CR.customer_remediation_view(
            out.task, out.events, caller_membership_id=ctx.actor.membership_id
        ),
        "event_id": out.event.id,
        "created": out.created,
        "schema_version": CR.SCHEMA_VERSION,
    }
    return body


def _customer_write(
    request: Request,
    db: Session,
    actor_ctx: ActorContext,
    tenant_id: str,
    engagement_id: str,
    finding_id: str,
    op: Any,
) -> Any:
    from services.field_assessment import customer_disclosure as _cdm  # noqa: PLC0415

    fa = _fa()
    ctx = _customer_ctx(request, db, actor_ctx, tenant_id, engagement_id, lock=True)
    finding = _snapshot_finding(ctx, finding_id)
    if finding is None or ctx.binding is None:
        raise _not_found()
    correlation_id = _correlation(request)
    try:
        task = CR.open_remediation(
            db,
            tenant_id=ctx.tenant_id,
            engagement_id=engagement_id,
            snapshot_finding=finding,
            actor=ctx.actor,
            binding=_binding(ctx),
            correlation_id=correlation_id,
        )
        out = op(ctx, task, correlation_id)
    except CR.RemediationError as exc:
        db.rollback()
        raise _http(exc)
    if out.created:
        # Audit every event this request created (the opening event included).
        for ev in out.events:
            if ev.correlation_id == correlation_id:
                _audit(
                    db,
                    tenant_id=ctx.tenant_id,
                    engagement_id=engagement_id,
                    ev=ev,
                    actor=f"portal_user:{ctx.actor.portal_user_id}",
                    actor_type="human",
                    correlation_id=correlation_id,
                )
    body = _customer_result(ctx, out, finding)
    _cdm.validate_customer_body(_cdm.CustomerRemediationActionResult, body)
    db.commit()
    log.info(
        "customer_remediation_event",
        extra={
            "event": "remediation.customer_event",
            "remediation_id": out.task.id,
            "event_type": out.event.event_type,
            "created": out.created,
            "correlation_id": correlation_id,
        },
    )
    return fa._customer_json(body, _cdm.CustomerRemediationActionResult)


# ── customer routes ─────────────────────────────────────────────────────────


@router.get(
    "/engagements/{engagement_id}/remediation",
    dependencies=[Depends(authz_scope("governance:read"))],
)
def list_customer_remediation_route(
    engagement_id: str,
    request: Request,
    limit: int = Query(50, ge=1, le=_LIST_PAGE_MAX),
    offset: int = Query(0, ge=0),
    actor_ctx: ActorContext = Depends(require_permission("report.read")),
    db: Session = Depends(auth_ctx_db_session),
) -> Any:
    """Released findings with their governed remediation status.

    FG-C1-CUSTOMER-REMEDIATION-LOOP-001. NOT standalone: a tenant-scoped
    component of the Field Assessment Engagement Substrate. Findings come only
    from the canonical RELEASED snapshot; nothing is shown before release."""
    from services.field_assessment import customer_disclosure as _cdm  # noqa: PLC0415

    fa = _fa()
    tenant_id = fa._resolve_caller_tenant(request, actor_ctx)
    ctx = _customer_ctx(request, db, actor_ctx, tenant_id, engagement_id, lock=False)
    findings = (
        _cdm.project_findings(ctx.decision.record, engagement_id=engagement_id)
        if ctx.binding is not None
        else []
    )
    page = findings[offset : offset + limit]
    index = CR.engagement_remediation_index(
        db,
        tenant_id=ctx.tenant_id,
        engagement_id=engagement_id,
        finding_ids=[f["finding_id"] for f in page],
    )
    items = []
    for f in page:
        rem = index.get(f["finding_id"])
        state = rem[1] if rem else None
        items.append(
            {
                "finding": f,
                "remediation_id": rem[0] if rem else None,
                "state": state or "NOT_STARTED",
                "status": CR.customer_status(state),
            }
        )
    body = {
        "engagement_id": engagement_id,
        "items": items,
        "total_count": len(findings) if ctx.binding is not None else None,
        "limit": limit,
        "offset": offset,
        "can_act": ctx.actor.portal_role in CR.CUSTOMER_WRITE_ROLES,
        "disclosure": _cdm.disclosure_block(ctx.decision),
        "schema_version": CR.SCHEMA_VERSION,
    }
    return fa._customer_disclosure_response(
        db,
        request=request,
        actor_ctx=actor_ctx,
        engagement=ctx.engagement,
        decision=ctx.decision,
        route="remediation",
        model=_cdm.CustomerRemediationList,
        body=body,
    )


@router.get(
    "/engagements/{engagement_id}/remediation/{finding_id}",
    dependencies=[Depends(authz_scope("governance:read"))],
)
def get_customer_remediation_route(
    engagement_id: str,
    finding_id: str,
    request: Request,
    actor_ctx: ActorContext = Depends(require_permission("report.read")),
    db: Session = Depends(auth_ctx_db_session),
) -> Any:
    """One released finding with its remediation history (customer view)."""
    from services.field_assessment import customer_disclosure as _cdm  # noqa: PLC0415

    fa = _fa()
    tenant_id = fa._resolve_caller_tenant(request, actor_ctx)
    ctx = _customer_ctx(request, db, actor_ctx, tenant_id, engagement_id, lock=False)
    finding = _snapshot_finding(ctx, finding_id)
    if finding is None:
        return fa._customer_disclosure_response(
            db,
            request=request,
            actor_ctx=actor_ctx,
            engagement=ctx.engagement,
            decision=ctx.decision,
            route="remediation_detail",
            status_code=404,
            body={
                "detail": {
                    "code": "FINDING_NOT_FOUND",
                    "message": "Finding not found.",
                },
                "code": "FINDING_NOT_FOUND",
            },
        )
    opened = CR.opened_event(
        db, tenant_id=ctx.tenant_id, engagement_id=engagement_id, finding_id=finding_id
    )
    task = None
    events: list[Any] = []
    if opened is not None:
        task = db.execute(
            select(RemAuthTask).where(
                RemAuthTask.id == opened.remediation_id,
                RemAuthTask.tenant_id == ctx.tenant_id,
            )
        ).scalar_one_or_none()
        events = CR.remediation_events(
            db, tenant_id=ctx.tenant_id, remediation_id=opened.remediation_id
        )
    body = {
        "finding": {
            **_cdm.project_finding(
                finding, engagement_id=engagement_id, record=ctx.decision.record
            ),
            "disclosure": _cdm.disclosure_block(ctx.decision),
        },
        "remediation": CR.customer_remediation_view(
            task, events, caller_membership_id=ctx.actor.membership_id
        ),
        "can_act": ctx.actor.portal_role in CR.CUSTOMER_WRITE_ROLES,
        "schema_version": CR.SCHEMA_VERSION,
    }
    return fa._customer_disclosure_response(
        db,
        request=request,
        actor_ctx=actor_ctx,
        engagement=ctx.engagement,
        decision=ctx.decision,
        route="remediation_detail",
        model=_cdm.CustomerRemediationDetail,
        body=body,
    )


@router.post(
    "/engagements/{engagement_id}/remediation/{finding_id}/owner",
    dependencies=[Depends(authz_scope("governance:read"))],
)
def assign_customer_remediation_owner_route(
    engagement_id: str,
    finding_id: str,
    body: RemediationOwnerBody,
    request: Request,
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    actor_ctx: ActorContext = Depends(require_permission("report.read")),
    db: Session = Depends(auth_ctx_db_session),
) -> Any:
    """Record the accountable owner (an active evidence-submitting member)."""

    def op(ctx: _CustomerCtx, task: Any, correlation_id: str) -> CR.Outcome:
        owner = body.owner_membership_id or ctx.actor.membership_id
        role = _membership_role(
            db,
            tenant_id=ctx.tenant_id,
            engagement_id=engagement_id,
            membership_id=owner,
        )
        return CR.assign_owner(
            db,
            tenant_id=ctx.tenant_id,
            engagement_id=engagement_id,
            task=task,
            actor=ctx.actor,
            binding=_binding(ctx),
            owner_membership_id=owner,
            owner_portal_role=role,
            idempotency_key=idempotency_key,
            correlation_id=correlation_id,
        )

    fa = _fa()
    tenant_id = fa._resolve_caller_tenant(request, actor_ctx)
    return _customer_write(
        request, db, actor_ctx, tenant_id, engagement_id, finding_id, op
    )


@router.post(
    "/engagements/{engagement_id}/remediation/{finding_id}/progress",
    dependencies=[Depends(authz_scope("governance:read"))],
)
def record_customer_remediation_progress_route(
    engagement_id: str,
    finding_id: str,
    body: RemediationProgressBody,
    request: Request,
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    actor_ctx: ActorContext = Depends(require_permission("report.read")),
    db: Session = Depends(auth_ctx_db_session),
) -> Any:
    """Record remediation progress (a customer statement, never verification)."""

    def op(ctx: _CustomerCtx, task: Any, correlation_id: str) -> CR.Outcome:
        return CR.record_progress(
            db,
            tenant_id=ctx.tenant_id,
            engagement_id=engagement_id,
            task=task,
            actor=ctx.actor,
            binding=_binding(ctx),
            note=body.note,
            target_date=body.target_date,
            idempotency_key=idempotency_key,
            correlation_id=correlation_id,
        )

    fa = _fa()
    tenant_id = fa._resolve_caller_tenant(request, actor_ctx)
    return _customer_write(
        request, db, actor_ctx, tenant_id, engagement_id, finding_id, op
    )


@router.post(
    "/engagements/{engagement_id}/remediation/{finding_id}/evidence",
    dependencies=[Depends(authz_scope("governance:read"))],
)
def submit_customer_remediation_evidence_route(
    engagement_id: str,
    finding_id: str,
    body: RemediationEvidenceBody,
    request: Request,
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    actor_ctx: ActorContext = Depends(require_permission("report.read")),
    db: Session = Depends(auth_ctx_db_session),
) -> Any:
    """Submit corrective-action evidence (an assertion with a recorded digest)."""

    def op(ctx: _CustomerCtx, task: Any, correlation_id: str) -> CR.Outcome:
        return CR.submit_evidence(
            db,
            tenant_id=ctx.tenant_id,
            engagement_id=engagement_id,
            task=task,
            actor=ctx.actor,
            binding=_binding(ctx),
            evidence=body.model_dump(),
            idempotency_key=idempotency_key,
            correlation_id=correlation_id,
        )

    fa = _fa()
    tenant_id = fa._resolve_caller_tenant(request, actor_ctx)
    return _customer_write(
        request, db, actor_ctx, tenant_id, engagement_id, finding_id, op
    )


@router.post(
    "/engagements/{engagement_id}/remediation/{finding_id}/verification-request",
    dependencies=[Depends(authz_scope("governance:read"))],
)
def request_customer_remediation_verification_route(
    engagement_id: str,
    finding_id: str,
    body: RemediationVerificationRequestBody,
    request: Request,
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    actor_ctx: ActorContext = Depends(require_permission("report.read")),
    db: Session = Depends(auth_ctx_db_session),
) -> Any:
    """Ask for independent verification (owner only; evidence required)."""

    def op(ctx: _CustomerCtx, task: Any, correlation_id: str) -> CR.Outcome:
        return CR.request_verification(
            db,
            tenant_id=ctx.tenant_id,
            engagement_id=engagement_id,
            task=task,
            actor=ctx.actor,
            binding=_binding(ctx),
            note=body.note,
            idempotency_key=idempotency_key,
            correlation_id=correlation_id,
        )

    fa = _fa()
    tenant_id = fa._resolve_caller_tenant(request, actor_ctx)
    return _customer_write(
        request, db, actor_ctx, tenant_id, engagement_id, finding_id, op
    )


# ── operator routes ─────────────────────────────────────────────────────────


def _refuse_portal_origin(request: Request) -> None:
    """Operator routes are never reachable from the client portal."""
    fa = _fa()
    if fa._is_portal_origin(request):
        raise HTTPException(
            status_code=403,
            detail=api_error(
                "OPERATOR_ROUTE",
                "This operation is not available in the client portal.",
            ),
        )


def _operator_engagement(db: Session, tenant_id: str, eid: str) -> None:
    """The engagement must belong to the tenant the route resolved."""
    _fa()._portal_engagement(db, engagement_id=eid, tenant_id=tenant_id)


def _operator_actor(actor_ctx: ActorContext) -> CR.OperatorActor:
    fa = _fa()
    return CR.OperatorActor(
        subject=fa._actor_from_context(actor_ctx),
        actor_type=fa._actor_type_from_context(actor_ctx),
        permissions=frozenset(actor_ctx.permissions or ()),
        name=actor_ctx.name,
        email=actor_ctx.email,
        role=actor_ctx.primary_role() if hasattr(actor_ctx, "primary_role") else None,
    )


def _engagement_task(
    db: Session, *, tenant_id: str, engagement_id: str, remediation_id: str
) -> tuple[Any, list[Any]]:
    if not CR.safe_identifier(remediation_id):
        raise HTTPException(
            status_code=404,
            detail=api_error("REMEDIATION_NOT_FOUND", "Remediation not found."),
        )
    events = CR.remediation_events(
        db, tenant_id=tenant_id, remediation_id=remediation_id
    )
    if not events or events[0].engagement_id != engagement_id:
        raise HTTPException(
            status_code=404,
            detail=api_error("REMEDIATION_NOT_FOUND", "Remediation not found."),
        )
    task = db.execute(
        select(RemAuthTask).where(
            RemAuthTask.id == remediation_id, RemAuthTask.tenant_id == tenant_id
        )
    ).scalar_one()
    return task, events


@router.get(
    "/engagements/{engagement_id}/remediation-queue",
    dependencies=[Depends(authz_scope("governance:read"))],
)
def remediation_queue_route(
    engagement_id: str,
    request: Request,
    state: list[str] | None = Query(default=None),
    limit: int = Query(25, ge=1, le=_QUEUE_PAGE_MAX),
    offset: int = Query(0, ge=0),
    actor_ctx: ActorContext = Depends(require_permission("finding.read")),
    db: Session = Depends(auth_ctx_db_session),
) -> Any:
    """Assessor remediation queue for one engagement (paginated in SQL)."""
    _refuse_portal_origin(request)
    fa = _fa()
    tenant_id = fa._resolve_caller_tenant(request, actor_ctx)
    _operator_engagement(db, tenant_id, engagement_id)
    rows, total = CR.queue_page(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        states=state,
        limit=limit,
        offset=offset,
    )
    return {
        "engagement_id": engagement_id,
        "items": [
            {
                "remediation_id": task.id,
                "finding_id": task.finding_id,
                "title": task.title,
                "priority": task.priority,
                "task_state": task.task_state,
                "owner_id": task.owner_id,
                "reviewer_id": task.reviewer_id,
                "opened_at": opened.recorded_at,
                "updated_at": task.updated_at,
                "report_version_at_open": opened.report_version,
            }
            for opened, task in rows
        ],
        "total_count": total,
        "limit": limit,
        "offset": offset,
        "schema_version": CR.SCHEMA_VERSION,
    }


@router.get(
    "/engagements/{engagement_id}/remediation-queue/{remediation_id}",
    dependencies=[Depends(authz_scope("governance:read"))],
)
def remediation_queue_detail_route(
    engagement_id: str,
    remediation_id: str,
    request: Request,
    actor_ctx: ActorContext = Depends(require_permission("finding.read")),
    db: Session = Depends(auth_ctx_db_session),
) -> Any:
    """Full decision history, evidence and ledger integrity for assessors."""
    _refuse_portal_origin(request)
    fa = _fa()
    tenant_id = fa._resolve_caller_tenant(request, actor_ctx)
    _operator_engagement(db, tenant_id, engagement_id)
    task, events = _engagement_task(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        remediation_id=remediation_id,
    )
    return {
        **CR.operator_remediation_view(task, events),
        "assurance_record": CR.assurance_record(task, events),
    }


def _operator_write(
    request: Request,
    db: Session,
    actor_ctx: ActorContext,
    tenant_id: str,
    engagement_id: str,
    remediation_id: str,
    op: Any,
) -> Any:
    _operator_engagement(db, tenant_id, engagement_id)
    task, _events = _engagement_task(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        remediation_id=remediation_id,
    )
    actor = _operator_actor(actor_ctx)
    correlation_id = _correlation(request)
    try:
        locked = CR._lock_task(db, tenant_id=tenant_id, task_id=task.id)
        out = op(tenant_id, locked, actor, correlation_id)
    except CR.RemediationError as exc:
        db.rollback()
        raise _http(exc)
    if out.created:
        fa = _fa()
        _audit(
            db,
            tenant_id=tenant_id,
            engagement_id=engagement_id,
            ev=out.event,
            actor=actor.subject,
            actor_type=fa._actor_type_from_context(actor_ctx),
            correlation_id=correlation_id,
        )
        if out.event.event_type == CR.EV_CLOSED:
            decided = next(
                e for e in reversed(out.events) if e.event_type == CR.EV_DECIDED
            )
            governance_decision_svc.record_decision(
                db,
                tenant_id=tenant_id,
                engagement_id=engagement_id,
                decision_type="finding_closed",
                entity_type="finding",
                entity_id=str(out.task.finding_id),
                actor_id=actor.subject,
                actor_subject=actor.subject,
                actor_name=actor.name or actor.subject,
                actor_email=actor.email,
                actor_role=actor.role,
                actor_auth_source=actor_ctx.auth_source,
                decision_reason=str(out.event.payload.get("decision_reason"))[:2000],
                reviewer_id=decided.actor_id,
                evidence_refs=list(decided.payload.get("evidence_reviewed") or []),
                related_finding_ids=[str(out.task.finding_id)],
                evidence_snapshot={
                    "remediation_id": out.task.id,
                    "verification_event_id": decided.id,
                    "closure_event_id": out.event.id,
                    "ledger_head_sha256": out.event.event_sha256,
                },
            )
    db.commit()
    log.info(
        "operator_remediation_event",
        extra={
            "event": "remediation.operator_event",
            "remediation_id": out.task.id,
            "event_type": out.event.event_type,
            "created": out.created,
            "correlation_id": correlation_id,
        },
    )
    task_after, events_after = _engagement_task(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        remediation_id=remediation_id,
    )
    return {
        **CR.operator_remediation_view(task_after, events_after),
        "event_id": out.event.id,
        "created": out.created,
    }


@router.post(
    "/engagements/{engagement_id}/remediation-queue/{remediation_id}/verification/start",
    dependencies=[Depends(authz_scope("governance:write"))],
)
def start_remediation_verification_route(
    engagement_id: str,
    remediation_id: str,
    request: Request,
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    actor_ctx: ActorContext = Depends(require_permission("evidence.review")),
    db: Session = Depends(auth_ctx_db_session),
) -> Any:
    """A named human verifier takes up a requested verification."""
    _refuse_portal_origin(request)
    fa = _fa()
    tenant_id = fa._resolve_caller_tenant(request, actor_ctx)
    return _operator_write(
        request,
        db,
        actor_ctx,
        tenant_id,
        engagement_id,
        remediation_id,
        lambda tenant_id, task, actor, cid: CR.start_verification(
            db,
            tenant_id=tenant_id,
            task=task,
            actor=actor,
            idempotency_key=idempotency_key,
            correlation_id=cid,
        ),
    )


@router.post(
    "/engagements/{engagement_id}/remediation-queue/{remediation_id}/verification/decision",
    dependencies=[Depends(authz_scope("governance:write"))],
)
def decide_remediation_verification_route(
    engagement_id: str,
    remediation_id: str,
    body: RemediationDecisionBody,
    request: Request,
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    actor_ctx: ActorContext = Depends(require_permission("evidence.review")),
    db: Session = Depends(auth_ctx_db_session),
) -> Any:
    """Record the verification outcome, method, rationale and limitations."""
    _refuse_portal_origin(request)
    fa = _fa()
    tenant_id = fa._resolve_caller_tenant(request, actor_ctx)
    return _operator_write(
        request,
        db,
        actor_ctx,
        tenant_id,
        engagement_id,
        remediation_id,
        lambda tenant_id, task, actor, cid: CR.decide_verification(
            db,
            tenant_id=tenant_id,
            task=task,
            actor=actor,
            outcome=body.outcome,
            method=body.method,
            rationale=body.rationale,
            limitations=[s[:500] for s in body.limitations],
            evidence_event_ids=body.evidence_event_ids,
            internal_notes=body.internal_notes,
            idempotency_key=idempotency_key,
            correlation_id=cid,
        ),
    )


@router.post(
    "/engagements/{engagement_id}/remediation-queue/{remediation_id}/close",
    dependencies=[Depends(authz_scope("governance:write"))],
)
def close_remediation_route(
    engagement_id: str,
    remediation_id: str,
    body: RemediationCloseBody,
    request: Request,
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    actor_ctx: ActorContext = Depends(require_permission("finding.close")),
    db: Session = Depends(auth_ctx_db_session),
) -> Any:
    """Governed closure of an independently verified remediation."""
    _refuse_portal_origin(request)
    fa = _fa()
    tenant_id = fa._resolve_caller_tenant(request, actor_ctx)
    return _operator_write(
        request,
        db,
        actor_ctx,
        tenant_id,
        engagement_id,
        remediation_id,
        lambda tenant_id, task, actor, cid: CR.close_remediation(
            db,
            tenant_id=tenant_id,
            task=task,
            actor=actor,
            decision_reason=body.decision_reason,
            idempotency_key=idempotency_key,
            correlation_id=cid,
        ),
    )
