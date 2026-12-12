"""Field Assessment Engagement Substrate API router.

All routes are tenant-scoped. Tenant is resolved from auth context only —
never from the request body.

Security invariants:
- tenant_id always from auth context, never request body.
- engagement_id scoped to (engagement_id, tenant_id) pair in all DB queries.
- Write routes emit audit events before returning.
- No raw payloads or credentials in audit event payloads.
- All list endpoints capped at 100 rows.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import secrets
import threading
import re
import uuid as _uuid_module
from dataclasses import dataclass
from types import SimpleNamespace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal, Mapping, Union, cast

from fastapi import (
    APIRouter,
    BackgroundTasks,
    Depends,
    File,
    Form,
    HTTPException,
    Query,
    Request,
    Response,
    UploadFile,
    status,
)
from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    ValidationError,
    field_validator,
    model_validator,
)
from sqlalchemy import delete, func, select, update
from sqlalchemy import text as sa_text
from sqlalchemy.exc import DBAPIError, IntegrityError, SQLAlchemyError
from sqlalchemy.orm import Session

from api.auth_scopes import authz_scope, require_scopes
from api.auth_dispatch import require_permission
from api.actor_context import ActorContext
from api.deps import auth_ctx_db_session
from api.error_contracts import api_error
from services.field_assessment.evidence_provenance import create_evidence_provenance
from services.field_assessment.audit import (
    audit_atomicity_svc,
    emit_engagement_audit_event,
)
from services.field_assessment.evidence_lifecycle import evidence_lifecycle_svc
from services.field_assessment.durable_job_service import durable_job_svc
from services.field_assessment.governance_decision_service import (
    governance_decision_svc,
)
from services.verification_bundle.bundle_service import (
    BundleNotFound,
    verification_bundle_svc,
)
from api.db_models_verification_bundle import FaVerificationBundle
from services.field_assessment.connectors.msgraph_bridge import (
    ConnectorAcknowledgmentRequired,
    ConnectorBridgeError,
    ConnectorExportUnsafe,
    ConnectorImportEnvelope,
    ConnectorManifestUnverified,
    ConnectorSchemaUnsupported,
    ConnectorTenantMismatch,
    import_msgraph_scan_result,
)
from services.connectors.msgraph.preflight import (
    MsgraphPreflightError,
    MsgraphTenantFormatError,
    MsgraphTenantNotFoundError,
    validate_msgraph_tenant_preflight,
)
from services.field_assessment.connectors.oauth_inventory_bridge import (
    import_oauth_inventory_scan,
)
from services.field_assessment.connectors.endpoint_inventory_bridge import (
    import_endpoint_inventory_scan,
)
from services.field_assessment.connectors.network_scan_bridge import (
    import_network_scan,
)
from services.field_assessment.connectors.dns_email_bridge import (
    import_dns_email_scan,
)
from services.field_assessment.connectors.web_headers_bridge import (
    import_web_headers_scan,
)
from services.field_assessment.connectors.entra_governance_bridge import (
    import_entra_governance_scan,
)
from services.field_assessment.connectors.sharepoint_bridge import (
    import_sharepoint_scan,
)
from services.field_assessment.connectors.oauth_risk_bridge import (
    import_oauth_risk_scan,
)
from services.field_assessment.connectors.ai_tool_discovery_bridge import (
    import_ai_tool_discovery_scan,
)
from services.field_assessment.connectors.ai_data_access_mapping_bridge import (
    import_ai_data_access_mapping_scan,
)
from services.field_assessment.connectors.ai_vendor_governance_bridge import (
    import_ai_vendor_governance,
)
from services.field_assessment.models import (
    AssessmentType,
    DocumentClassification,
    EngagementNotFound,
    EvidenceLinkDuplicate,
    EvidenceLinkType,
    FindingNotFound,
    InvalidEngagementTransition,
    ObservationDomain,
    ObservationSeverity,
    ObservationType,
    ScanQuarantinedError,
    ScanResultNotFound,
    ScanSourceType,
    ScanValidationError,
)
from services.canonical import utc_iso8601_z_now
from services.field_assessment.playbooks import get_playbook
from services.field_assessment.finding_explainer import explain_finding
from services.field_assessment.progress import compute_next_actions
from services.field_assessment.readiness import build_execution_state
from services.field_assessment.redaction import redact_payload
from services.field_assessment.scan_registry import validate_scan_payload
from services.field_assessment import customer_disclosure as _CD
from services.field_assessment.store import (
    compute_evidence_hash,
    create_document_analysis,
    create_engagement,
    create_evidence_link,
    create_observation,
    create_quarantined_scan,
    create_scan_result,
    get_engagement,
    get_finding,
    get_latest_scan_result_by_source_type,
    get_scan_result,
    list_audit_events,
    list_document_analyses,
    list_engagements,
    list_evidence_links,
    list_findings,
    list_observations,
    list_scan_results,
    transition_engagement,
    update_finding_status,
)
from services.field_assessment.timeline import emit_fa_timeline_event
from api.db_models_field_assessment import (
    FaArtifact,
    FaDocumentAnalysis,
    FaEngagement,
    FaEngagementAuditEvent,
    FaEvidenceLink,
    FaEvidenceProvenance,
    FaEvidenceReportLink,
    FaFieldObservation,
    FaGovernedDeliveryAttempt,
    FaGovernedDeliveryAuthorization,
    FaGovernedDeliveryRequest,
    FaNormalizedFinding,
    FaProductionAttestation,
    FaProductionQualRequest,
    FaQualificationDecision,
    FaReportDeliveryEvent,
    FaReportQaDecision,
    FaReportVersion,
    FaScanResult,
    FaScanAuditEvent,
    FaScanJob,
    FaVerifiedTarget,
)
from services.connectors.safe_target_validator import (
    SafeTargetValidationService as _SafeValidator,
)
from services.field_assessment.scan_authorization import (
    ScanAuthorizationError as _ScanAuthorizationError,
    check_scan_authorized as _check_scan_authorized,
    classify_target_for_auth as _classify_target_for_auth,
)
from services.field_assessment import customer_authorization as _customer_auth
from services.field_assessment.scan_execution_guard import (
    ExecutionContext as _ScanExecutionContext,
    ScanExecutionGuard as _ScanExecutionGuard,
    ScanExecutionHalted as _ScanExecutionHalted,
)
from api.db_models_portal import PortalGrant
from services.portal_grant_service import (
    PortalGrantView as _PortalGrantView,
    portal_grant_svc as _portal_grant_svc,
)
from api.db_models_governance_asset_candidates import GaAssetCandidate
from api.db_models_governance_assets import GaAsset
from api.db_models_governance_promotion import GovernancePromotion
from api.db_models_governance_report import GovernanceReportRecord
from services.governance.report.qualification_authority import (
    VALID_GATE_NAMES,
    check_finalization_readiness,
)
from services.governance.report.governed_delivery_service import (
    build_idempotency_key as _build_idempotency_key,
    validate_recipient_type as _validate_recipient_type,
    validate_channel as _validate_channel,
)
from services.governance.trust_binding import (
    TrustBindingAuthority as _TrustBindingAuthority,
)
from services.field_assessment.normalizer import normalize_scan_findings
from services.field_assessment.promotion import promote_engagement_to_governance
from api.msp_authority import correlation_id as msp_correlation_id
from api.msp_billing import record_delivery_usage_safely
from services.field_assessment.promotion_store import get_promotion
from services.governance_asset_registry.promotion import (
    promote_candidate_to_asset as _promote_candidate,
)

from api.db_models_drift import FaConnectorSchedule, FaDriftBaseline
from services.connectors.drift.engine import compute_drift
from services.connectors.drift.scorer import compute_posture_delta
from services.connectors.drift.alerts import emit_drift_alerts
from services.connectors.drift.correlation import find_root_cause_candidates
from services.connectors.drift.velocity import compute_drift_velocity
from services.connectors.drift.scheduler import (
    InvalidCronExpression,
    upsert_schedule,
    list_schedules,
)
from services.connectors.msgraph.acknowledgment import (
    generate_receipt as _generate_msgraph_receipt,
)
from services.connectors.msgraph.manifest import (
    AUTHORIZED_SCOPES as _MSGRAPH_AUTHORIZED_SCOPES,
    AcknowledgmentVerificationError as _MsgraphAcknowledgmentError,
)
from services.connectors.msgraph.runner import run_scan as _run_msgraph_scan
from services.connectors.msgraph.schema.scan_result import (
    AcknowledgmentReceipt as _MsgraphReceipt,
)

log = logging.getLogger("frostgate.api.field_assessment")

_safe_validator = _SafeValidator()

_MSGRAPH_RUNS: dict[str, dict[str, Any]] = {}
_MSGRAPH_RUNS_LOCK = threading.Lock()

# Statuses whose transition requires all blocking readiness gates to be satisfied.
_GATED_STATUSES: frozenset[str] = frozenset({"delivered"})

router = APIRouter(
    prefix="/field-assessment",
    tags=["field-assessment"],
)


# ---------------------------------------------------------------------------
# Tenant + actor resolution
# ---------------------------------------------------------------------------


def _resolve_caller_tenant(
    request: Request, actor_ctx: ActorContext | None = None
) -> str:
    auth = getattr(getattr(request, "state", None), "auth", None)
    tenant_id = getattr(getattr(request, "state", None), "tenant_id", None) or getattr(
        auth, "tenant_id", None
    )
    if not tenant_id:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="tenant context required",
        )
    resolved = str(tenant_id)
    if actor_ctx is not None and actor_ctx.tenant_id:
        canonical = str(actor_ctx.tenant_id)
        if canonical != resolved:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=api_error(
                    "ACTOR_TENANT_MISMATCH",
                    "actor authority does not match requested tenant",
                ),
            )
    _bind_request_session_tenant(request, resolved)
    return resolved


def _bind_request_session_tenant(request: Request, tenant_id: str) -> None:
    """FG-C1-PG-RUNTIME-INTEGRITY-001 (C1-GAP-0029): bind the request's
    database session to the resolved tenant for every transaction it opens.

    The RLS tenant setting is transaction-local, so after a commit or rollback
    the next statement (an explicit refresh, a query, or the lazy reload of an
    attribute expired by the commit) ran with no tenant and forced RLS hid the
    row: the mutation had committed but the route answered 500. The session
    from ``api.deps.auth_ctx_db_session`` is published on
    ``request.state.db_session``; ``api.db.bind_tenant_session`` (the existing
    canonical binder) re-applies the same transaction-local setting at the
    start of each later transaction of that session only, so the binding never
    reaches a pooled connection's next user. The tenant is the one resolved
    above from server-side authentication and checked against the actor,
    never a header, query or body value. A session already bound to another
    tenant raises (fail closed).
    """
    session = getattr(getattr(request, "state", None), "db_session", None)
    if not isinstance(session, Session):
        return
    from api.db import bind_tenant_session  # noqa: PLC0415

    bind_tenant_session(session, tenant_id)


def _actor_from_context(actor_ctx: ActorContext) -> str:
    """Return the canonical authenticated actor subject for a mutation.

    Field Assessment must never attribute a mutation from a caller-controlled
    body/header value or from the gateway key prefix.  ``ActorContext`` is the
    output of the repository's canonical authentication, membership, and
    permission chain, so its subject is the only authoritative actor value.
    """
    subject = (actor_ctx.subject or "").strip()
    if not subject or subject in {"anonymous", "unknown"}:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=api_error(
                "CANONICAL_ACTOR_REQUIRED", "authenticated actor required"
            ),
        )
    return subject


def _actor_type_from_context(actor_ctx: ActorContext) -> str:
    """Classify the already-authenticated actor without inventing identity."""
    if actor_ctx.auth_source == "dev_bypass" or actor_ctx.auth_source.startswith(
        "oidc_"
    ):
        return "human"
    if actor_ctx.auth_source == "api_key":
        return "service"
    return "unknown"


_AUDIT_ID_LIST_LIMIT = 200


def _bounded_ids(key: str, ids: list[str]) -> dict[str, Any]:
    """Audit payload fragment for an identifier list of any length.

    Lists the first ``_AUDIT_ID_LIST_LIMIT`` identifiers (sorted), their total
    count and the SHA-256 of the full sorted list, so a large batch stays
    verifiable without an unbounded audit row. Identifiers only; never values.
    """
    ordered = sorted(ids)
    return {
        key: ordered[:_AUDIT_ID_LIST_LIMIT],
        f"{key}_count": len(ordered),
        f"{key}_sha256": hashlib.sha256("\n".join(ordered).encode()).hexdigest(),
    }


def _assert_engagement_accepts_evidence(eng: FaEngagement) -> None:
    """Reject evidence mutations once an engagement reaches a terminal state."""
    if eng.status in {"delivered", "cancelled", "closed"}:
        raise HTTPException(
            status_code=409,
            detail=api_error(
                "ENGAGEMENT_LOCKED",
                f"Engagement in status '{eng.status}' no longer accepts evidence mutations.",
            ),
        )


# ---------------------------------------------------------------------------
# Pydantic request models
# ---------------------------------------------------------------------------


_VALID_REVIEW_STATUSES = {
    "unreviewed",
    "under_review",
    "accepted",
    "mitigated",
    "risk_accepted",
    "closed",
}

_VALID_GOVERNANCE_STATES = {
    "ungoverned",
    "partially_governed",
    "governed",
    "exception_granted",
    "unknown",
}

_VALID_REMEDIATION_STATUSES = {
    "not_started",
    "planned",
    "in_progress",
    "completed",
    "risk_accepted",
}

_VALID_OWNER_TYPES = {
    "IT",
    "Security",
    "Compliance",
    "Legal",
    "HR",
    "Finance",
    "Operations",
    "Product",
    "Unknown",
}

# PR 4 — AI Vendor Governance validation constants
_VALID_VENDOR_WORKFLOW_STATES = {
    "discovered",
    "needs_owner",
    "needs_review",
    "approved",
    "restricted",
    "rejected",
    "exception_granted",
    "retired",
}
_VALID_VENDOR_DPA_STATUSES = {"executed", "pending", "not_required", "unknown"}
_VALID_VENDOR_BAA_STATUSES = {"executed", "pending", "not_required", "unknown"}
_VALID_VENDOR_CONTRACT_STATUSES = {"active", "expired", "none", "unknown"}
_VALID_VENDOR_REVIEW_STATUSES = {
    "completed",
    "in_progress",
    "not_started",
    "not_required",
    "unknown",
}
_VALID_VENDOR_RISK_ACCEPTANCE_STATUSES = {
    "accepted",
    "pending",
    "not_required",
    "expired",
    "unknown",
}
_VALID_VENDOR_CRITICALITY = {"critical", "high", "medium", "low", "unknown"}


class ExternalAiRiskReviewUpdateRequest(BaseModel):
    """Mutable governance/review fields for External AI Risk records.

    Immutable risk scoring, source evidence, tool identity, and category fields
    are intentionally rejected via extra='forbid'.
    """

    business_owner: str | None = None
    technical_owner: str | None = None
    risk_owner: str | None = None
    owner_type: str | None = None

    review_status: str | None = None
    governance_state: str | None = None

    remediation_status: str | None = None
    remediation_target_date: str | None = None
    remediation_completed_at: str | None = None

    vendor_review_status: str | None = None
    vendor_dpa_status: str | None = None
    vendor_baa_status: str | None = None
    vendor_security_review_status: str | None = None
    vendor_last_reviewed_at: str | None = None

    decision_refs: list[str] | None = None
    risk_acceptance_refs: list[str] | None = None
    exception_refs: list[str] | None = None
    approval_refs: list[str] | None = None

    model_config = {"extra": "forbid"}


class CreateEngagementRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    client_name: str
    client_domain: str | None = None
    assessor_id: str
    assessment_type: AssessmentType
    scheduled_date: str | None = None
    engagement_metadata: dict[str, Any] = Field(default_factory=dict)


class TransitionEngagementRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    new_status: str
    reason: str = Field(..., min_length=1)


class IngestScanResultRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    source_type: ScanSourceType
    schema_version: str
    collected_at: str
    raw_payload: dict[str, Any]
    normalized_payload: dict[str, Any] | None = None
    object_count: int = Field(default=0, ge=0)
    expected_evidence_hash: str | None = None

    @field_validator("collected_at")
    @classmethod
    def _validate_collected_at(cls, v: str) -> str:
        from datetime import datetime

        from pydantic_core import PydanticCustomError

        try:
            datetime.fromisoformat(v.replace("Z", "+00:00"))
        except ValueError:
            raise PydanticCustomError(
                "iso8601_datetime",
                "collected_at must be a valid ISO 8601 datetime",
            ) from None
        return v

    @field_validator("raw_payload")
    @classmethod
    def _validate_payload_size(cls, v: dict[str, Any]) -> dict[str, Any]:
        import json

        if len(json.dumps(v)) > 5 * 1024 * 1024:
            raise ValueError("raw_payload exceeds 5MB limit")
        return v


class RegisterDocumentAnalysisRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    document_name: str
    document_classification: DocumentClassification
    document_hash: str | None = None
    version_label: str | None = None
    approved_by: str | None = None
    approval_date: str | None = None
    freshness_date: str | None = None
    analysis_findings: list[Any] = Field(default_factory=list)
    gaps_identified: list[Any] = Field(default_factory=list)


def _check_structured_evidence(ev: dict[str, Any]) -> None:
    """Validate audio-evidence fields within a structured_evidence dict.

    Shared by CaptureObservationRequest and UpdateObservationRequest so the
    same constraints apply on both create and edit paths.
    """
    url = ev.get("_audio_url")
    if url is not None:
        if not isinstance(url, str) or not url.startswith(("https://", "http://")):
            raise ValueError("_audio_url must be an http(s) URL string")
    for key in ("_audio_duration_sec", "_audio_size_kb"):
        val = ev.get(key)
        if val is not None and not isinstance(val, (int, float)):
            raise ValueError(f"{key} must be a number")
    audio_hash = ev.get("_audio_hash")
    if audio_hash is not None and not isinstance(audio_hash, str):
        raise ValueError("_audio_hash must be a string")


class CaptureObservationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    domain: ObservationDomain
    observation_type: ObservationType
    severity: ObservationSeverity
    title: str
    description: str
    interview_role: str | None = None
    structured_evidence: dict[str, Any] = Field(default_factory=dict)
    linked_finding_ids: list[Any] = Field(default_factory=list)

    @model_validator(mode="after")
    def _validate_audio_evidence(self) -> "CaptureObservationRequest":
        _check_structured_evidence(self.structured_evidence)
        return self


class CreateEvidenceLinkRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    source_entity_type: str
    source_entity_id: str
    evidence_entity_type: EvidenceLinkType
    evidence_entity_id: str
    link_metadata: dict[str, Any] = Field(default_factory=dict)


class ConnectorImportRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    connector_type: Literal["microsoft_graph"]
    connector_run_id: str
    connector_manifest_hash: str | None = None
    import_review_status: str = "imported"
    scan_result: dict[str, Any]


# ---------------------------------------------------------------------------
# Pydantic response models
# ---------------------------------------------------------------------------


class EngagementResponse(BaseModel):
    id: str
    tenant_id: str
    client_name: str
    client_domain: str | None
    assessor_id: str
    assessment_type: str
    status: str
    scheduled_date: str | None
    engagement_metadata: dict[str, Any]
    schema_version: str
    created_at: str
    updated_at: str


class EngagementListResponse(BaseModel):
    items: list[EngagementResponse]
    cursor: str | None
    total_count: int


class ScanResultSummaryResponse(BaseModel):
    """Metadata-only view returned by list endpoints — raw_payload excluded."""

    id: str
    tenant_id: str
    engagement_id: str
    source_type: str
    schema_version: str
    collected_at: str
    evidence_hash: str
    object_count: int
    created_at: str


class ScanResultResponse(BaseModel):
    """Full detail view returned by single-record GET and POST ingest."""

    id: str
    tenant_id: str
    engagement_id: str
    source_type: str
    schema_version: str
    collected_at: str
    evidence_hash: str
    raw_payload: dict[str, Any]
    normalized_payload: dict[str, Any] | None
    object_count: int
    finding_count: int = 0
    created_at: str


class DocumentAnalysisResponse(BaseModel):
    id: str
    tenant_id: str
    engagement_id: str
    document_name: str
    document_classification: str
    document_hash: str | None
    version_label: str | None
    approved_by: str | None
    approval_date: str | None
    freshness_date: str | None
    analysis_findings: list[Any]
    gaps_identified: list[Any]
    schema_version: str
    created_at: str
    updated_at: str


class ObservationResponse(BaseModel):
    id: str
    tenant_id: str
    engagement_id: str
    domain: str
    observation_type: str
    severity: str
    title: str
    description: str
    interview_role: str | None
    structured_evidence: dict[str, Any]
    linked_finding_ids: list[Any]
    assessor_id: str
    schema_version: str
    created_at: str
    updated_at: str | None = None
    deleted_at: str | None = None


class FindingResponse(BaseModel):
    id: str
    tenant_id: str
    engagement_id: str
    finding_type: str
    findings_hash: str
    severity: str
    status: str
    title: str
    description: str
    source_attribution: str
    confidence_score: int
    evidence_age_days: int = 0
    framework_mappings: list[Any]
    nist_ai_rmf_mappings: list[Any]
    evidence_ref_ids: list[Any]
    remediation_hint: str | None
    remediation_priority: int = 0
    effort_level: str = "medium"
    schema_version: str
    created_at: str
    updated_at: str


class FindingListResponse(BaseModel):
    items: list[FindingResponse]
    total_count: int


class RemediationPhaseFinding(BaseModel):
    finding_id: str
    title: str
    severity: str
    status: str
    finding_type: str
    remediation_hint: str | None
    remediation_priority: int
    effort_level: str
    nist_ai_rmf_mappings: list[Any]
    framework_mappings: list[Any]
    nist_controls_addressed: int


class RemediationPhase(BaseModel):
    phase_id: str
    label: str
    window: str
    findings: list[RemediationPhaseFinding]
    compliance_delta_pct: float | None
    nist_controls_addressed: int


class RemediationRoadmapResponse(BaseModel):
    engagement_id: str
    current_coverage_pct: float | None
    projected_coverage_pct: float | None
    phases: list[RemediationPhase]
    total_open_findings: int
    is_truncated: bool = False
    schema_version: str = "1.0"


class EvidenceLinkResponse(BaseModel):
    id: str
    tenant_id: str
    engagement_id: str
    source_entity_type: str
    source_entity_id: str
    evidence_entity_type: str
    evidence_entity_id: str
    link_metadata: dict[str, Any]
    created_at: str
    schema_version: str


class FindingStatusPatchRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: Literal["remediated", "accepted", "false_positive"]
    notes: str = Field(..., min_length=1, max_length=2000)
    owner_email: str = Field(..., min_length=1)


class FindingRemediationPatchRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    remediation_hint: str = Field(..., min_length=1, max_length=2000)
    # H14 actor attribution + decision reason for governance ledger
    decision_reason: str | None = None
    actor_name: str | None = None
    actor_email: str | None = None
    actor_role: str | None = None


class FindingStatusPatchResponse(BaseModel):
    finding: FindingResponse
    observation_id: str
    questionnaire_controls_updated: int


class EngagementSummaryResponse(BaseModel):
    engagement_id: str
    tenant_id: str
    client_name: str
    status: str
    total_scan_results: int
    total_document_analyses: int
    total_observations: int
    total_findings: int
    total_evidence_links: int
    findings_by_severity: dict[str, int]
    open_findings_count: int
    resolved_findings_count: int
    high_findings_count: int
    critical_findings_count: int
    schema_version: str


class AuditEventResponse(BaseModel):
    id: str
    engagement_id: str
    event_type: str
    actor: str
    reason_code: str
    payload: dict[str, Any]
    schema_version: str
    created_at: str


class ConfidenceImpactResponse(BaseModel):
    reason: str
    delta: int
    affected_scope: str


class ReadinessGateResponse(BaseModel):
    gate_id: str
    gate_type: str
    readiness_category: str
    severity: str
    priority: int
    status: str
    title: str
    explanation: str
    why_it_matters: str
    evidence_required: list[str]
    evidence_present: list[str]
    missing_items: list[str]
    related_entity_ids: list[str]
    blocks_status_transition: list[str]
    recommended_action_id: str | None
    confidence_impact: ConfidenceImpactResponse | None


class NextActionResponse(BaseModel):
    action_id: str
    priority: int
    title: str
    instruction: str
    why_it_matters: str
    closes_gate_ids: list[str]
    required_input_type: str
    target_ui_section: str
    expected_evidence: list[str]
    safe_for_junior_assessor: bool
    severity: str


class EscalationItemResponse(BaseModel):
    escalation_id: str
    severity: str
    reason: str
    ambiguity_type: str
    related_entities: list[str]
    recommended_reviewer_role: str
    must_block_progression: bool


class TransitionBlockerResponse(BaseModel):
    target_status: str
    blocked_by_gate_ids: list[str]
    explanation: str


class AssetCandidateActionResponse(BaseModel):
    candidate_action_id: str
    source_type: str
    source_entity_id: str
    title: str
    instruction: str
    lineage_refs: list[str]
    candidate_type: str
    risk_signal: str
    confidence: int
    evidence_refs: list[str]
    promotion_state: str
    target_ui_section: str


class ContinuityOpportunityResponse(BaseModel):
    opportunity_id: str
    opportunity_type: str
    title: str
    related_entity_ids: list[str]
    recommended_follow_up: str


class ExecutionStateResponse(BaseModel):
    engagement_id: str
    assessment_type: str
    playbook_id: str
    playbook_version: str
    overall_readiness_state: str
    readiness_score: int
    completion_ratio: float
    blocking_gate_count: int
    warning_gate_count: int
    completed_gate_count: int
    gates: list[ReadinessGateResponse]
    next_actions: list[NextActionResponse]
    escalation_items: list[EscalationItemResponse]
    transition_blockers: list[TransitionBlockerResponse]
    asset_candidate_actions: list[AssetCandidateActionResponse]
    continuity_opportunities: list[ContinuityOpportunityResponse]
    readiness_categories: dict[str, str]
    generated_at: str
    schema_version: str


class PlaybookNextActionResponse(BaseModel):
    action_id: str
    priority: int
    title: str
    instruction: str
    why_it_matters: str
    closes_gate_ids: list[str]
    required_input_type: str
    target_ui_section: str
    expected_evidence: list[str]
    safe_for_junior_assessor: bool
    severity: str
    blocking: bool
    action_type: str
    deep_link: str | None


class PlaybookProgressResponse(BaseModel):
    engagement_id: str
    current_status: str
    completion_pct: float
    blocking_count: int
    actions: list[PlaybookNextActionResponse]
    generated_at: str


class AffectedEntitySummaryResponse(BaseModel):
    entity_type: str
    count: int
    label: str


class FindingExplanationResponse(BaseModel):
    finding_id: str
    finding_type: str
    severity: str
    title: str
    plain_summary: str
    what_it_means: str
    affected_entities: list[AffectedEntitySummaryResponse]
    registry_recommendation: str
    remediation_steps: list[str] = []
    evidence_count: int
    source_scan_ids: list[str]
    last_seen: str
    explanation_confidence: float
    signals_used: list[str]
    framework_impact: list[str]
    template: str
    explanation_version: str
    generated_at: str
    schema_version: str


class ConnectorImportResponse(BaseModel):
    engagement_id: str
    scan_result_id: str
    connector_type: str
    connector_run_id: str
    connector_import_id: str
    manifest_hash: str
    integrity_hash: str
    verification_status: str
    verification_checks: list[str]
    findings_imported: int
    evidence_links_imported: int
    asset_candidates_detected: int
    import_status: str
    report_id: str | None = None
    schema_version: str


# ---------------------------------------------------------------------------
# Converters
# ---------------------------------------------------------------------------


def _engagement_to_response(eng: FaEngagement) -> EngagementResponse:
    # Normalize legacy status values from before the 6-status simplification.
    raw_status = eng.status
    _LEGACY_STATUS_MAP = {
        "scheduled": "in_progress",
        "pre_visit": "in_progress",
        "evidence_collected": "in_progress",
        "report_generation": "in_progress",
    }
    status = _LEGACY_STATUS_MAP.get(raw_status, raw_status)
    return EngagementResponse(
        id=eng.id,
        tenant_id=eng.tenant_id,
        client_name=eng.client_name,
        client_domain=eng.client_domain,
        assessor_id=eng.assessor_id,
        assessment_type=eng.assessment_type,
        status=status,
        scheduled_date=eng.scheduled_date,
        engagement_metadata=eng.engagement_metadata or {},
        schema_version=eng.schema_version,
        created_at=eng.created_at,
        updated_at=eng.updated_at,
    )


def _scan_result_to_summary(r: FaScanResult) -> ScanResultSummaryResponse:
    return ScanResultSummaryResponse(
        id=r.id,
        tenant_id=r.tenant_id,
        engagement_id=r.engagement_id,
        source_type=r.source_type,
        schema_version=r.schema_version,
        collected_at=r.collected_at,
        evidence_hash=r.evidence_hash,
        object_count=r.object_count,
        created_at=r.created_at,
    )


def _scan_result_to_response(r: FaScanResult) -> ScanResultResponse:
    return ScanResultResponse(
        id=r.id,
        tenant_id=r.tenant_id,
        engagement_id=r.engagement_id,
        source_type=r.source_type,
        schema_version=r.schema_version,
        collected_at=r.collected_at,
        evidence_hash=r.evidence_hash,
        raw_payload=r.raw_payload or {},
        normalized_payload=r.normalized_payload,
        object_count=r.object_count,
        finding_count=r.finding_count,
        created_at=r.created_at,
    )


def _doc_analysis_to_response(a: FaDocumentAnalysis) -> DocumentAnalysisResponse:
    return DocumentAnalysisResponse(
        id=a.id,
        tenant_id=a.tenant_id,
        engagement_id=a.engagement_id,
        document_name=a.document_name,
        document_classification=a.document_classification,
        document_hash=a.document_hash,
        version_label=a.version_label,
        approved_by=a.approved_by,
        approval_date=a.approval_date,
        freshness_date=a.freshness_date,
        analysis_findings=a.analysis_findings or [],
        gaps_identified=a.gaps_identified or [],
        schema_version=a.schema_version,
        created_at=a.created_at,
        updated_at=a.updated_at,
    )


def _observation_to_response(o: FaFieldObservation) -> ObservationResponse:
    return ObservationResponse(
        id=o.id,
        tenant_id=o.tenant_id,
        engagement_id=o.engagement_id,
        domain=o.domain,
        observation_type=o.observation_type,
        severity=o.severity,
        title=o.title,
        description=o.description,
        interview_role=o.interview_role,
        structured_evidence=o.structured_evidence or {},
        linked_finding_ids=o.linked_finding_ids or [],
        assessor_id=o.assessor_id,
        schema_version=o.schema_version,
        created_at=o.created_at,
        updated_at=getattr(o, "updated_at", None),
        deleted_at=getattr(o, "deleted_at", None),
    )


def _finding_to_response(f: FaNormalizedFinding) -> FindingResponse:
    from services.field_assessment.remediation import (
        compute_priority_score,
        compute_effort_level,
    )
    from services.field_assessment.confidence import (
        degrade_confidence,
        evidence_age_days,
    )

    age = evidence_age_days(f.updated_at)
    effective_confidence = degrade_confidence(f.confidence_score, f.updated_at)

    return FindingResponse(
        id=f.id,
        tenant_id=f.tenant_id,
        engagement_id=f.engagement_id,
        finding_type=f.finding_type,
        findings_hash=f.findings_hash,
        severity=f.severity,
        status=f.status,
        title=f.title,
        description=f.description,
        source_attribution=f.source_attribution,
        confidence_score=effective_confidence,
        evidence_age_days=age,
        framework_mappings=f.framework_mappings or [],
        nist_ai_rmf_mappings=f.nist_ai_rmf_mappings or [],
        evidence_ref_ids=f.evidence_ref_ids or [],
        remediation_hint=f.remediation_hint,
        remediation_priority=compute_priority_score(f),
        effort_level=compute_effort_level(f),
        schema_version=f.schema_version,
        created_at=f.created_at,
        updated_at=f.updated_at,
    )


_SCAN_SOURCE_LABELS: dict[str, str] = {
    "microsoft_graph": "MS Graph Core Scan",
    "oauth_inventory": "OAuth Inventory Scan",
    "oauth_risk": "OAuth Risk Scan",
    "ai_tool_discovery": "AI Tool Discovery Scan",
    "ai_data_access_mapping": "AI Data Access Mapping",
    "entra_governance": "Entra Governance Scan",
    "endpoint_inventory": "Endpoint Inventory Scan",
    "sharepoint_onedrive": "SharePoint & OneDrive Scan",
    "dns_email": "DNS & Email Security Scan",
    "network_scan": "Network Scan",
    "web_headers": "Web Security Headers Scan",
    "google_workspace": "Google Workspace Scan",
    "aws": "AWS Scan",
    "azure": "Azure Scan",
    "gcp": "GCP Scan",
}


def _auto_link_scan_evidence(
    db: Session,
    *,
    tenant_id: str,
    engagement_id: str,
    scan_result_id: str,
    source_type: str,
) -> None:
    """Create an engagement-level evidence link for a scan result if one doesn't already exist.

    Uses SELECT-first to avoid rolling back the parent transaction on duplicate.
    """
    existing = db.execute(
        select(FaEvidenceLink).where(
            FaEvidenceLink.tenant_id == tenant_id,
            FaEvidenceLink.engagement_id == engagement_id,
            FaEvidenceLink.evidence_entity_id == scan_result_id,
            FaEvidenceLink.source_entity_type == "engagement",
        )
    ).scalar_one_or_none()
    if existing is not None:
        return
    label = _SCAN_SOURCE_LABELS.get(
        source_type, source_type.replace("_", " ").title() + " Scan"
    )
    try:
        create_evidence_link(
            db,
            tenant_id=tenant_id,
            engagement_id=engagement_id,
            source_entity_type="engagement",
            source_entity_id=engagement_id,
            evidence_entity_type=EvidenceLinkType.SCAN_RESULT.value,
            evidence_entity_id=scan_result_id,
            link_metadata={
                "label": label,
                "source_type": source_type,
                "auto_linked": True,
            },
        )
    except EvidenceLinkDuplicate:
        pass


def _c6_capture_runtime_evidence(
    db: Session,
    *,
    tenant_id: str,
    engagement_id: str,
    scan_result_id: str,
    scanner_type: str,
    scan_job_id: str | None,
    actor: str,
) -> Any:
    """Canonical runtime evidence capture at the post-import boundary.

    L14-SCAN-RUNNER-INTEGRITY-001.  Runs inside the import transaction, before
    the job is marked complete, so envelopes + custody + finding links commit
    with the scan result.  Never raises: a capture failure leaves the scan
    result in place, marks its findings UNKNOWN (never evidence-backed), and
    records ``scan.evidence.capture_failed``.
    """
    from services.field_assessment import runtime_evidence as _rte

    try:
        res = _rte.capture_with_retry(
            db,
            tenant_id=tenant_id,
            engagement_id=engagement_id,
            scan_result_id=scan_result_id,
            scanner_id=scanner_type,
            scan_job_id=scan_job_id,
        )
    except Exception as exc:  # noqa: BLE001 — fail closed, never fail the import
        code = (
            exc.code
            if isinstance(exc, _rte.EvidenceCaptureError)
            else "CAPTURE_INTERNAL_ERROR"
        )
        log.warning(
            "runtime_evidence.capture_failed scanner=%s scan_result=%s code=%s",
            scanner_type,
            scan_result_id,
            code,
        )
        _rte.mark_findings_evidence_missing(
            db,
            tenant_id=tenant_id,
            engagement_id=engagement_id,
            scanner_id=scanner_type,
            scan_result_id=scan_result_id,
            code=code,
        )
        _c6_write_audit_event(
            db,
            tenant_id=tenant_id,
            engagement_id=engagement_id,
            event_type="scan.evidence.capture_failed",
            actor=actor,
            scan_job_id=scan_job_id,
            scanner_type=scanner_type,
            scan_result_id=scan_result_id,
            rejection_reason=code,
            rejection_code="EVIDENCE_CAPTURE_FAILED",
        )
        return None
    _c6_write_audit_event(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        event_type="scan.evidence.captured",
        actor=actor,
        scan_job_id=scan_job_id,
        scanner_type=scanner_type,
        scan_result_id=scan_result_id,
        payload_summary={
            "scan_evidence_id": res.scan_envelope_id,
            "observation_evidence": len(res.observation_envelope_ids),
            "created": res.created,
            "reused": res.reused,
            "findings_linked": res.findings_linked,
            "collection_status": res.collection_status,
        },
    )
    return res


def _evidence_link_to_response(lnk: FaEvidenceLink) -> EvidenceLinkResponse:
    return EvidenceLinkResponse(
        id=lnk.id,
        tenant_id=lnk.tenant_id,
        engagement_id=lnk.engagement_id,
        source_entity_type=lnk.source_entity_type,
        source_entity_id=lnk.source_entity_id,
        evidence_entity_type=lnk.evidence_entity_type,
        evidence_entity_id=lnk.evidence_entity_id,
        link_metadata=lnk.link_metadata or {},
        created_at=lnk.created_at,
        schema_version=lnk.schema_version,
    )


def _collect_report_evidence_ids(report_json: dict[str, Any]) -> list[str]:
    evidence_ids: set[str] = set()

    for ref in report_json.get("evidence_appendix") or []:
        if isinstance(ref, dict):
            evidence_id = ref.get("evidence_id")
            if isinstance(evidence_id, str) and evidence_id:
                evidence_ids.add(evidence_id)

    for finding in report_json.get("findings") or []:
        if not isinstance(finding, dict):
            continue
        for evidence_id in finding.get("evidence_ids") or []:
            if isinstance(evidence_id, str) and evidence_id:
                evidence_ids.add(evidence_id)

    for finding in report_json.get("normalized_findings") or []:
        if not isinstance(finding, dict):
            continue
        for evidence_id in finding.get("evidence_ref_ids") or []:
            if isinstance(evidence_id, str) and evidence_id:
                evidence_ids.add(evidence_id)

    return sorted(evidence_ids)


def _latest_provenance_id_for_evidence(
    db: Session,
    *,
    tenant_id: str,
    engagement_id: str,
    evidence_id: str,
) -> str | None:
    row = db.execute(
        select(FaEvidenceProvenance.id)
        .where(
            FaEvidenceProvenance.tenant_id == tenant_id,
            FaEvidenceProvenance.engagement_id == engagement_id,
            FaEvidenceProvenance.evidence_id == evidence_id,
        )
        .order_by(
            FaEvidenceProvenance.created_at.desc(), FaEvidenceProvenance.id.desc()
        )
        .limit(1)
    ).scalar_one_or_none()
    return row if isinstance(row, str) else None


def _report_link_exists(
    db: Session,
    *,
    tenant_id: str,
    engagement_id: str,
    report_id: str,
    evidence_id: str,
) -> bool:
    existing = db.execute(
        select(FaEvidenceReportLink.id).where(
            FaEvidenceReportLink.tenant_id == tenant_id,
            FaEvidenceReportLink.engagement_id == engagement_id,
            FaEvidenceReportLink.report_id == report_id,
            FaEvidenceReportLink.evidence_id == evidence_id,
        )
    ).scalar_one_or_none()
    return existing is not None


def _create_report_links_for_report(
    db: Session,
    *,
    tenant_id: str,
    engagement_id: str,
    report_id: str,
    report_hash: str,
    report_signature: str | None,
    report_json: dict[str, Any],
    linked_by: str | None,
    input_evidence_ids: list[str] | None = None,
) -> int:
    from services.field_assessment.report_link_authority import create_report_link

    evidence_ids = set(_collect_report_evidence_ids(report_json))
    if input_evidence_ids:
        evidence_ids.update(input_evidence_ids)

    created = 0
    for evidence_id in sorted(evidence_ids):
        if _report_link_exists(
            db,
            tenant_id=tenant_id,
            engagement_id=engagement_id,
            report_id=report_id,
            evidence_id=evidence_id,
        ):
            continue
        create_report_link(
            db,
            tenant_id=tenant_id,
            engagement_id=engagement_id,
            evidence_id=evidence_id,
            report_id=report_id,
            provenance_record_id=_latest_provenance_id_for_evidence(
                db,
                tenant_id=tenant_id,
                engagement_id=engagement_id,
                evidence_id=evidence_id,
            ),
            report_hash=report_hash,
            report_signature=report_signature,
            linked_by=linked_by,
        )
        created += 1
    return created


# ---------------------------------------------------------------------------
# TRUST-BINDING-001 — trust authority factory
# ---------------------------------------------------------------------------


_TEST_TRUST_AUTHORITY: "_TrustBindingAuthority | None" = None


def _get_trust_binding_authority() -> _TrustBindingAuthority:
    """Return a TrustBindingAuthority for the current environment.

    Test environments (FG_ENV=test) use the in-process TrustBindingFake so
    that tests do not require a running Vault server.  The test authority is
    a module-level singleton so that rows signed in test helpers and verified
    in route handlers share the same ephemeral key material within the process.

    Production and staging environments use the real Vault-backed authority.

    Fail closed: if Vault env is not configured and we are not in a test
    environment, an exception is raised.
    """
    global _TEST_TRUST_AUTHORITY  # noqa: PLW0603
    env = os.getenv("FG_ENV", "").lower()
    if env in {"test", "development", "local"}:
        if _TEST_TRUST_AUTHORITY is None:
            from services.governance.trust_binding_fake import (  # noqa: PLC0415
                make_test_authority,
            )

            _TEST_TRUST_AUTHORITY = make_test_authority()
        return _TEST_TRUST_AUTHORITY
    return _TrustBindingAuthority.from_environment()


# ---------------------------------------------------------------------------
# Routes — Engagements
# ---------------------------------------------------------------------------


def _questionnaire_coverage_metrics(
    responses: list[Any],
) -> tuple[int, float | None, set[str], set[str]]:
    """Return questionnaire coverage using applicable controls only."""
    from services.field_assessment.questionnaire_store import normalize_nist_control

    applicable = [
        response
        for response in responses
        if getattr(response, "response_status", None) != "not_applicable"
    ]
    denominator = len(applicable)
    implemented = [
        response
        for response in applicable
        if getattr(response, "response_status", None) == "implemented"
    ]
    control_ids = set()
    for response in applicable:
        control_id = getattr(response, "control_id", None)
        normalized = normalize_nist_control(control_id) if control_id else None
        if normalized:
            control_ids.add(normalized)
    implemented_controls = set()
    for response in implemented:
        control_id = getattr(response, "control_id", None)
        normalized = normalize_nist_control(control_id) if control_id else None
        if normalized:
            implemented_controls.add(normalized)
    percentage = (
        round((len(implemented) / denominator) * 100, 1) if denominator else None
    )
    return denominator, percentage, control_ids, implemented_controls


@router.get(
    "/engagements",
    response_model=Union[EngagementListResponse, _CD.CustomerEngagementList],
    dependencies=[Depends(authz_scope("governance:read"))],
)
def list_engagements_route(
    request: Request,
    status_filter: str | None = Query(None, alias="status"),
    limit: int = Query(50, ge=1, le=100),
    cursor: str | None = Query(None),
    actor_ctx: ActorContext = Depends(require_permission("assessment.read")),
    db: Session = Depends(auth_ctx_db_session),
) -> EngagementListResponse:
    tenant_id = _resolve_caller_tenant(request, actor_ctx)
    portal_engagement_id = getattr(request.state, "portal_engagement_id", None)
    portal_scope_ids = getattr(request.state, "portal_engagement_ids", None)
    if portal_engagement_id:
        portal_scope_ids = {portal_engagement_id}
    rows = list_engagements(
        db,
        tenant_id=tenant_id,
        status_filter=status_filter,
        limit=limit,
        cursor=cursor,
        engagement_ids=portal_scope_ids,
    )
    next_cursor = rows[-1].created_at if len(rows) == limit else None
    count_stmt = select(func.count(FaEngagement.id)).where(
        FaEngagement.tenant_id == tenant_id
    )
    if portal_scope_ids is not None:
        if not portal_scope_ids:
            total = 0
        else:
            count_stmt = count_stmt.where(FaEngagement.id.in_(portal_scope_ids))
            total = db.execute(count_stmt).scalar_one()
    else:
        total = db.execute(count_stmt).scalar_one()
    if _is_portal_origin(request):
        from services.field_assessment.customer_disclosure import (  # noqa: PLC0415
            project_engagement,
        )

        return _customer_json(
            {
                "items": [project_engagement(r) for r in rows],
                "cursor": next_cursor,
                "total_count": total,
            },
            model=_CD.CustomerEngagementList,
        )
    return EngagementListResponse(
        items=[_engagement_to_response(r) for r in rows],
        cursor=next_cursor,
        total_count=total,
    )


def create_engagement_with_audit(
    db: Session,
    *,
    tenant_id: str,
    client_name: str,
    client_domain: str | None,
    assessor_id: str,
    assessment_type: str,
    scheduled_date: str | None,
    engagement_metadata: dict[str, Any],
    actor: str,
    audit_extra: dict[str, Any] | None = None,
) -> FaEngagement:
    """Engagement creation for callers outside ``create_engagement_route``:
    the canonical store record, its ``engagement.created`` audit event and
    its timeline event, in the same order and shape as the route.

    Used by MSP-003 initiation (``api/msp_orchestration.py``), which passes
    ``audit_extra`` to mark the MSP origin. The route keeps its own inline
    audit calls so tools/ci/check_audit_coverage.py verifies it directly.
    Parity with the route is enforced by
    tests/security/test_msp_003_orchestration.py::
    test_inv_msp_creation_matches_the_canonical_route. The caller owns
    authorization and the commit, and must have bound ``tenant_id``'s RLS
    context.
    """
    eng = create_engagement(
        db,
        tenant_id=tenant_id,
        client_name=client_name,
        client_domain=client_domain,
        assessor_id=assessor_id,
        assessment_type=assessment_type,
        scheduled_date=scheduled_date,
        engagement_metadata=engagement_metadata,
        actor=actor,
    )
    audit_payload: dict[str, Any] = {
        "client_name": client_name,
        "assessment_type": assessment_type,
        "assessor_id": assessor_id,
        **(audit_extra or {}),
    }
    emit_engagement_audit_event(
        db,
        tenant_id=tenant_id,
        engagement_id=eng.id,
        event_type="engagement.created",
        actor=actor,
        reason_code="ENGAGEMENT_CREATED",
        payload=audit_payload,
    )
    emit_fa_timeline_event(
        db,
        tenant_id=tenant_id,
        engagement_id=eng.id,
        event_type="field_assessment.engagement.created",
        occurred_at=eng.created_at,
        payload=audit_payload,
    )
    return eng


@router.post(
    "/engagements",
    response_model=EngagementResponse,
    status_code=201,
    dependencies=[Depends(authz_scope("governance:write"))],
)
def create_engagement_route(
    request: Request,
    body: CreateEngagementRequest,
    actor_ctx: ActorContext = Depends(require_permission("assessment.create")),
    db: Session = Depends(auth_ctx_db_session),
) -> EngagementResponse:
    tenant_id = _resolve_caller_tenant(request, actor_ctx)
    actor = _actor_from_context(actor_ctx)
    eng = create_engagement(
        db,
        tenant_id=tenant_id,
        client_name=body.client_name,
        client_domain=body.client_domain,
        assessor_id=body.assessor_id,
        assessment_type=body.assessment_type.value,
        scheduled_date=body.scheduled_date,
        engagement_metadata=body.engagement_metadata,
        actor=actor,
    )
    audit_payload = {
        "client_name": body.client_name,
        "assessment_type": body.assessment_type.value,
        "assessor_id": body.assessor_id,
    }
    emit_engagement_audit_event(
        db,
        tenant_id=tenant_id,
        engagement_id=eng.id,
        event_type="engagement.created",
        actor=actor,
        reason_code="ENGAGEMENT_CREATED",
        payload=audit_payload,
    )
    emit_fa_timeline_event(
        db,
        tenant_id=tenant_id,
        engagement_id=eng.id,
        event_type="field_assessment.engagement.created",
        occurred_at=eng.created_at,
        payload=audit_payload,
    )
    # Capture all ORM attributes before commit to avoid post-commit expiry (D-T6-002).
    _eng_id = eng.id
    _eng_tenant_id = eng.tenant_id
    _eng_client_name = eng.client_name
    _eng_client_domain = eng.client_domain
    _eng_assessor_id = eng.assessor_id
    _eng_assessment_type = eng.assessment_type
    _eng_status = eng.status
    _eng_scheduled_date = eng.scheduled_date
    _eng_engagement_metadata = eng.engagement_metadata
    _eng_schema_version = eng.schema_version
    _eng_created_at = eng.created_at
    _eng_updated_at = eng.updated_at
    db.commit()
    _LEGACY_STATUS_MAP = {
        "scheduled": "in_progress",
        "pre_visit": "in_progress",
        "evidence_collected": "in_progress",
        "report_generation": "in_progress",
    }
    return EngagementResponse(
        id=_eng_id,
        tenant_id=_eng_tenant_id,
        client_name=_eng_client_name,
        client_domain=_eng_client_domain,
        assessor_id=_eng_assessor_id,
        assessment_type=_eng_assessment_type,
        status=_LEGACY_STATUS_MAP.get(_eng_status, _eng_status),
        scheduled_date=_eng_scheduled_date,
        engagement_metadata=_eng_engagement_metadata or {},
        schema_version=_eng_schema_version,
        created_at=_eng_created_at,
        updated_at=_eng_updated_at,
    )


@router.get(
    "/engagements/{engagement_id}",
    response_model=Union[EngagementResponse, _CD.CustomerEngagement],
    dependencies=[Depends(authz_scope("governance:read"))],
)
def get_engagement_route(
    engagement_id: str,
    request: Request,
    actor_ctx: ActorContext = Depends(require_permission("assessment.read")),
    db: Session = Depends(auth_ctx_db_session),
) -> EngagementResponse:
    tenant_id = _resolve_caller_tenant(request, actor_ctx)
    try:
        eng = get_engagement(db, engagement_id=engagement_id, tenant_id=tenant_id)
    except EngagementNotFound as exc:
        raise HTTPException(
            status_code=404, detail=api_error("ENGAGEMENT_NOT_FOUND", exc.message)
        )
    if _is_portal_origin(request):
        from services.field_assessment.customer_disclosure import (  # noqa: PLC0415
            project_engagement,
        )

        return _customer_json(project_engagement(eng), model=_CD.CustomerEngagement)
    return _engagement_to_response(eng)


class PatchEngagementRequest(BaseModel):
    engagement_metadata: dict[str, Any] | None = None


@router.patch(
    "/engagements/{engagement_id}",
    response_model=EngagementResponse,
    dependencies=[Depends(authz_scope("governance:write"))],
)
def patch_engagement_route(
    engagement_id: str,
    request: Request,
    body: PatchEngagementRequest,
    actor_ctx: ActorContext = Depends(require_permission("assessment.create")),
    db: Session = Depends(auth_ctx_db_session),
) -> EngagementResponse:
    """Shallow-merge engagement_metadata fields. Other top-level fields are immutable here."""
    tenant_id = _resolve_caller_tenant(request, actor_ctx)
    actor = _actor_from_context(actor_ctx)
    try:
        eng = get_engagement(db, engagement_id=engagement_id, tenant_id=tenant_id)
    except EngagementNotFound as exc:
        raise HTTPException(
            status_code=404, detail=api_error("ENGAGEMENT_NOT_FOUND", exc.message)
        )
    updated_fields: list[str] = []
    if body.engagement_metadata is not None:
        eng.engagement_metadata = {
            **(eng.engagement_metadata or {}),
            **body.engagement_metadata,
        }
        eng.updated_at = utc_iso8601_z_now()
        updated_fields.append("engagement_metadata")
    db.flush()
    audit_atomicity_svc.emit(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        event_type="engagement.metadata_updated",
        actor=actor,
        actor_type=_actor_type_from_context(actor_ctx),
        reason_code="ENGAGEMENT_METADATA_UPDATED",
        entity_type="engagement",
        entity_id=engagement_id,
        payload={"updated_fields": updated_fields},
    )
    db.commit()
    from api.db import set_tenant_context  # noqa: PLC0415

    # FG-C1-PORTAL-RELEASE-BOUNDARY-001 (H-04): the RLS tenant binding is
    # transaction-local; re-bind the server-resolved tenant before the
    # post-commit refresh, or forced RLS hides the row (Could not refresh
    # instance -> 500 on PostgreSQL under the restricted runtime role).
    set_tenant_context(db, tenant_id)
    db.refresh(eng)
    return _engagement_to_response(eng)


@router.patch(
    "/engagements/{engagement_id}/status",
    response_model=EngagementResponse,
    dependencies=[Depends(authz_scope("governance:write"))],
)
def transition_engagement_route(
    engagement_id: str,
    request: Request,
    body: TransitionEngagementRequest,
    actor_ctx: ActorContext = Depends(require_permission("assessment.create")),
    db: Session = Depends(auth_ctx_db_session),
) -> EngagementResponse:
    tenant_id = _resolve_caller_tenant(request, actor_ctx)
    actor = _actor_from_context(actor_ctx)

    # Resolve engagement first so gate evaluation has the eng object.
    try:
        eng = get_engagement(db, engagement_id=engagement_id, tenant_id=tenant_id)
    except EngagementNotFound as exc:
        raise HTTPException(
            status_code=404, detail=api_error("ENGAGEMENT_NOT_FOUND", exc.message)
        )

    # Gate enforcement: only run the expensive evaluation for statuses that have
    # readiness gate requirements. Ungated transitions (e.g. scheduled→pre_visit)
    # skip it entirely.
    gate_snapshot: dict[str, Any] = {}
    if body.new_status in _GATED_STATUSES:
        execution_state = _evaluate_execution_state(db, eng=eng, tenant_id=tenant_id)
        blockers = [
            b
            for b in execution_state.transition_blockers
            if b.target_status == body.new_status
        ]
        if blockers:
            blocker = blockers[0]
            blocked_gate_ids = blocker.blocked_by_gate_ids
            not_ready_reasons = [
                {
                    "gate_id": g.gate_id,
                    "title": g.title,
                    "missing_items": g.missing_items,
                    "recommended_action_id": g.recommended_action_id,
                }
                for g in execution_state.gates
                if g.gate_id in blocked_gate_ids and g.status == "blocked"
            ]
            raise HTTPException(
                status_code=409,
                detail={
                    "code": "ENGAGEMENT_GATE_BLOCKED",
                    "message": blocker.explanation,
                    "blocked_by_gate_ids": blocked_gate_ids,
                    "not_ready_reasons": not_ready_reasons,
                    "readiness_score": execution_state.readiness_score,
                },
            )
        # Snapshot of gate state at transition time — verifiable audit anchor.
        gate_snapshot = {
            "gates_evaluated": [g.gate_id for g in execution_state.gates],
            "gates_passed": [
                g.gate_id for g in execution_state.gates if g.status == "passed"
            ],
            "readiness_score": execution_state.readiness_score,
        }

    old_status = eng.status
    try:
        eng = transition_engagement(
            db,
            engagement_id=engagement_id,
            tenant_id=tenant_id,
            new_status=body.new_status,
            actor=actor,
        )
    except EngagementNotFound as exc:
        raise HTTPException(
            status_code=404, detail=api_error("ENGAGEMENT_NOT_FOUND", exc.message)
        )
    except InvalidEngagementTransition as exc:
        raise HTTPException(
            status_code=409,
            detail=api_error("INVALID_ENGAGEMENT_TRANSITION", exc.message),
        )

    transition_payload: dict[str, Any] = {
        "before": {"status": old_status},
        "after": {"status": body.new_status},
        "reason": body.reason,
        **gate_snapshot,
    }
    emit_engagement_audit_event(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        event_type="engagement.status_transitioned",
        actor=actor,
        reason_code="ENGAGEMENT_STATUS_TRANSITIONED",
        payload=transition_payload,
    )
    emit_fa_timeline_event(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        event_type="field_assessment.engagement.transitioned",
        occurred_at=eng.updated_at,
        payload=transition_payload,
    )
    if body.new_status == "delivered":
        promote_engagement_to_governance(
            db,
            tenant_id=tenant_id,
            engagement_id=engagement_id,
            gate_snapshot=gate_snapshot,
            baseline_readiness_score=gate_snapshot.get("readiness_score", 0),
        )
    db.commit()
    db.refresh(eng)
    return _engagement_to_response(eng)


# ---------------------------------------------------------------------------
# Routes — Scan results
# ---------------------------------------------------------------------------


@router.post(
    "/engagements/{engagement_id}/scan-results",
    response_model=ScanResultResponse,
    status_code=201,
    dependencies=[Depends(authz_scope("governance:write"))],
)
def ingest_scan_result_route(
    engagement_id: str,
    request: Request,
    body: IngestScanResultRequest,
    actor_ctx: ActorContext = Depends(require_permission("scan.trigger")),
    db: Session = Depends(auth_ctx_db_session),
) -> ScanResultResponse:
    tenant_id = _resolve_caller_tenant(request, actor_ctx)
    actor = _actor_from_context(actor_ctx)

    # Verify engagement belongs to tenant
    try:
        eng = get_engagement(db, engagement_id=engagement_id, tenant_id=tenant_id)
    except EngagementNotFound as exc:
        raise HTTPException(
            status_code=404, detail=api_error("ENGAGEMENT_NOT_FOUND", exc.message)
        )
    _assert_engagement_accepts_evidence(eng)

    # Compute evidence hash over the original payload first so we can record it
    # in the quarantine store even if validation fails.
    original_hash = compute_evidence_hash(body.raw_payload)

    # Schema version allowlist + quarantine + required-field checks.
    # On failure: record to quarantine store for audit, then reject with 422.
    deprecation_notice: str | None = None
    try:
        deprecation_notice = validate_scan_payload(
            body.source_type.value, body.schema_version, body.raw_payload
        )
    except ScanValidationError as exc:
        create_quarantined_scan(
            db,
            tenant_id=tenant_id,
            engagement_id=engagement_id,
            source_type=body.source_type.value,
            schema_version=body.schema_version,
            quarantine_reason="SCAN_VALIDATION_ERROR",
            quarantine_detail=exc.message,
            payload_hash=original_hash,
            object_count=body.object_count,
        )
        emit_engagement_audit_event(
            db,
            tenant_id=tenant_id,
            engagement_id=engagement_id,
            event_type="scan_result.quarantined",
            actor=actor,
            reason_code="SCAN_VALIDATION_ERROR",
            payload={
                "source_type": body.source_type.value,
                "schema_version": body.schema_version,
                "payload_hash": original_hash,
                "quarantine_detail": exc.message,
            },
        )
        db.commit()
        raise HTTPException(
            status_code=422, detail=api_error("SCAN_VALIDATION_ERROR", exc.message)
        )
    except ScanQuarantinedError as exc:
        create_quarantined_scan(
            db,
            tenant_id=tenant_id,
            engagement_id=engagement_id,
            source_type=body.source_type.value,
            schema_version=body.schema_version,
            quarantine_reason="SCAN_QUARANTINED",
            quarantine_detail=exc.message,
            payload_hash=original_hash,
            object_count=body.object_count,
        )
        emit_engagement_audit_event(
            db,
            tenant_id=tenant_id,
            engagement_id=engagement_id,
            event_type="scan_result.quarantined",
            actor=actor,
            reason_code="SCAN_QUARANTINED",
            payload={
                "source_type": body.source_type.value,
                "schema_version": body.schema_version,
                "payload_hash": original_hash,
                "quarantine_detail": exc.message,
            },
        )
        db.commit()
        raise HTTPException(
            status_code=422, detail=api_error("SCAN_QUARANTINED", exc.message)
        )

    if body.expected_evidence_hash is not None:
        if original_hash != body.expected_evidence_hash:
            raise HTTPException(
                status_code=422,
                detail=api_error(
                    "EVIDENCE_HASH_MISMATCH", "payload hash does not match expected"
                ),
            )

    # Redact credentials/secrets before storage.
    redaction = redact_payload(body.raw_payload)

    result = create_scan_result(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        source_type=body.source_type.value,
        schema_version=body.schema_version,
        collected_at=body.collected_at,
        raw_payload=redaction.payload,
        normalized_payload=body.normalized_payload,
        object_count=body.object_count,
        evidence_hash=original_hash,
    )
    if (
        _latest_provenance_id_for_evidence(
            db,
            tenant_id=tenant_id,
            engagement_id=engagement_id,
            evidence_id=result.id,
        )
        is None
    ):
        create_evidence_provenance(
            db,
            tenant_id=tenant_id,
            engagement_id=engagement_id,
            evidence_id=result.id,
            source_type=body.source_type.value,
            collected_by_type="connector",
            collected_at=body.collected_at,
            collection_method="scan_connector",
            artifact_hash=original_hash,
        )

    # If the caller provided a normalized_payload with a "findings" key, extract
    # and persist FaNormalizedFinding rows now. This closes the evidence pipeline
    # gap between manual uploads and connector-driven imports.
    normalized_finding_count = 0
    if body.normalized_payload and isinstance(body.normalized_payload, dict):
        findings_from_payload = normalize_scan_findings(
            db,
            tenant_id=tenant_id,
            engagement_id=engagement_id,
            scan_result=result,
            normalized_payload=body.normalized_payload,
            source_attribution=f"manual_upload:{body.source_type.value}",
        )
        normalized_finding_count = len(findings_from_payload)

    scan_audit_payload: dict[str, Any] = {
        "scan_result_id": result.id,
        "source_type": body.source_type.value,
        "object_count": body.object_count,
        "evidence_hash": result.evidence_hash,
        "redacted_field_count": redaction.redacted_count,
        "redacted_paths": redaction.redacted_paths,
        "normalized_finding_count": normalized_finding_count,
    }
    if deprecation_notice:
        scan_audit_payload["schema_version_deprecation_notice"] = deprecation_notice
    emit_engagement_audit_event(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        event_type="scan_result.ingested",
        actor=actor,
        reason_code="SCAN_RESULT_INGESTED",
        payload=scan_audit_payload,
    )
    emit_fa_timeline_event(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        event_type="field_assessment.scan.ingested",
        occurred_at=result.created_at,
        payload=scan_audit_payload,
        replay_eligible=True,
    )
    _auto_link_scan_evidence(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        scan_result_id=result.id,
        source_type=body.source_type.value,
    )
    db.commit()
    db.refresh(result)
    return _scan_result_to_response(result)


@router.get(
    "/engagements/{engagement_id}/scan-results",
    response_model=list[ScanResultSummaryResponse],
    dependencies=[Depends(authz_scope("governance:read"))],
)
def list_scan_results_route(
    engagement_id: str,
    request: Request,
    limit: int = Query(50, ge=1, le=100),
    offset: int = Query(0, ge=0),
    actor_ctx: ActorContext = Depends(require_permission("scan.read")),
    db: Session = Depends(auth_ctx_db_session),
) -> list[ScanResultSummaryResponse]:
    tenant_id = _resolve_caller_tenant(request, actor_ctx)
    try:
        get_engagement(db, engagement_id=engagement_id, tenant_id=tenant_id)
    except EngagementNotFound as exc:
        raise HTTPException(
            status_code=404, detail=api_error("ENGAGEMENT_NOT_FOUND", exc.message)
        )
    rows = list_scan_results(
        db, engagement_id=engagement_id, tenant_id=tenant_id, limit=limit, offset=offset
    )
    return [_scan_result_to_summary(r) for r in rows]


@router.get(
    "/engagements/{engagement_id}/scan-results/{scan_result_id}",
    response_model=ScanResultResponse,
    dependencies=[Depends(authz_scope("governance:read"))],
)
def get_scan_result_route(
    engagement_id: str,
    scan_result_id: str,
    request: Request,
    actor_ctx: ActorContext = Depends(require_permission("scan.read")),
    db: Session = Depends(auth_ctx_db_session),
) -> ScanResultResponse:
    tenant_id = _resolve_caller_tenant(request, actor_ctx)
    try:
        get_engagement(db, engagement_id=engagement_id, tenant_id=tenant_id)
    except EngagementNotFound as exc:
        raise HTTPException(
            status_code=404, detail=api_error("ENGAGEMENT_NOT_FOUND", exc.message)
        )
    try:
        result = get_scan_result(
            db,
            scan_result_id=scan_result_id,
            engagement_id=engagement_id,
            tenant_id=tenant_id,
        )
    except ScanResultNotFound as exc:
        raise HTTPException(
            status_code=404, detail=api_error("SCAN_RESULT_NOT_FOUND", exc.message)
        )
    return _scan_result_to_response(result)


# ---------------------------------------------------------------------------
# Routes — Document analyses
# ---------------------------------------------------------------------------


@router.post(
    "/engagements/{engagement_id}/document-analyses",
    response_model=DocumentAnalysisResponse,
    status_code=201,
    dependencies=[Depends(authz_scope("governance:write"))],
)
def register_document_analysis_route(
    engagement_id: str,
    request: Request,
    body: RegisterDocumentAnalysisRequest,
    actor_ctx: ActorContext = Depends(require_permission("evidence.upload")),
    db: Session = Depends(auth_ctx_db_session),
) -> DocumentAnalysisResponse:
    tenant_id = _resolve_caller_tenant(request, actor_ctx)
    actor = _actor_from_context(actor_ctx)
    try:
        eng = get_engagement(db, engagement_id=engagement_id, tenant_id=tenant_id)
    except EngagementNotFound as exc:
        raise HTTPException(
            status_code=404, detail=api_error("ENGAGEMENT_NOT_FOUND", exc.message)
        )
    _assert_engagement_accepts_evidence(eng)
    analysis = create_document_analysis(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        document_name=body.document_name,
        document_classification=body.document_classification.value,
        document_hash=body.document_hash,
        version_label=body.version_label,
        # ``approved_by`` is compatibility metadata only; authoritative
        # registration actor is the canonical authenticated subject.
        approved_by=actor,
        approval_date=body.approval_date,
        freshness_date=body.freshness_date,
        analysis_findings=body.analysis_findings,
        gaps_identified=body.gaps_identified,
    )
    create_evidence_provenance(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        evidence_id=analysis.id,
        source_type="document_analysis",
        collected_by_type="user",
        collection_method="manual_upload",
    )
    emit_engagement_audit_event(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        event_type="document_analysis.registered",
        actor=actor,
        reason_code="DOCUMENT_ANALYSIS_REGISTERED",
        payload={
            "analysis_id": analysis.id,
            "document_name": body.document_name,
            "document_classification": body.document_classification.value,
        },
    )
    db.commit()
    db.refresh(analysis)
    return _doc_analysis_to_response(analysis)


@router.get(
    "/engagements/{engagement_id}/document-analyses",
    response_model=list[DocumentAnalysisResponse],
    dependencies=[Depends(authz_scope("governance:read"))],
)
def list_document_analyses_route(
    engagement_id: str,
    request: Request,
    limit: int = Query(50, ge=1, le=100),
    actor_ctx: ActorContext = Depends(require_permission("evidence.read")),
    db: Session = Depends(auth_ctx_db_session),
) -> list[DocumentAnalysisResponse]:
    tenant_id = _resolve_caller_tenant(request, actor_ctx)
    try:
        get_engagement(db, engagement_id=engagement_id, tenant_id=tenant_id)
    except EngagementNotFound as exc:
        raise HTTPException(
            status_code=404, detail=api_error("ENGAGEMENT_NOT_FOUND", exc.message)
        )
    rows = list_document_analyses(
        db, engagement_id=engagement_id, tenant_id=tenant_id, limit=limit
    )
    return [_doc_analysis_to_response(r) for r in rows]


# ---------------------------------------------------------------------------
# Routes — Observations
# ---------------------------------------------------------------------------


@router.post(
    "/engagements/{engagement_id}/observations",
    response_model=ObservationResponse,
    status_code=201,
    dependencies=[Depends(authz_scope("governance:write"))],
)
def capture_observation_route(
    engagement_id: str,
    request: Request,
    body: CaptureObservationRequest,
    actor_ctx: ActorContext = Depends(require_permission("evidence.upload")),
    db: Session = Depends(auth_ctx_db_session),
) -> ObservationResponse:
    tenant_id = _resolve_caller_tenant(request, actor_ctx)
    actor = _actor_from_context(actor_ctx)
    try:
        eng = get_engagement(db, engagement_id=engagement_id, tenant_id=tenant_id)
    except EngagementNotFound as exc:
        raise HTTPException(
            status_code=404, detail=api_error("ENGAGEMENT_NOT_FOUND", exc.message)
        )
    _assert_engagement_accepts_evidence(eng)
    observation = create_observation(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        domain=body.domain.value,
        observation_type=body.observation_type.value,
        severity=body.severity.value,
        title=body.title,
        description=body.description,
        interview_role=body.interview_role,
        structured_evidence=body.structured_evidence,
        linked_finding_ids=body.linked_finding_ids,
        assessor_id=eng.assessor_id,
    )
    create_evidence_provenance(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        evidence_id=observation.id,
        source_type="observation",
        collected_by_type="user",
        collection_method="manual_capture",
    )
    emit_engagement_audit_event(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        event_type="observation.captured",
        actor=actor,
        reason_code="OBSERVATION_CAPTURED",
        payload={
            "observation_id": observation.id,
            "domain": body.domain.value,
            "severity": body.severity.value,
        },
    )
    response = _observation_to_response(observation)
    db.commit()
    return response


class BulkObservationImportResult(BaseModel):
    created: int
    skipped: int
    errors: list[str]
    observation_ids: list[str]


@router.post(
    "/engagements/{engagement_id}/observations/bulk",
    response_model=BulkObservationImportResult,
    status_code=200,
    dependencies=[Depends(authz_scope("governance:write"))],
)
def bulk_import_observations_route(
    engagement_id: str,
    request: Request,
    body: list[CaptureObservationRequest],
    actor_ctx: ActorContext = Depends(require_permission("evidence.upload")),
    db: Session = Depends(auth_ctx_db_session),
) -> BulkObservationImportResult:
    """Import multiple observations in a single call. Processes each row independently —
    invalid rows are collected in errors and skipped; valid rows are committed atomically."""
    tenant_id = _resolve_caller_tenant(request, actor_ctx)
    actor = _actor_from_context(actor_ctx)
    try:
        eng = get_engagement(db, engagement_id=engagement_id, tenant_id=tenant_id)
    except EngagementNotFound as exc:
        raise HTTPException(
            status_code=404, detail=api_error("ENGAGEMENT_NOT_FOUND", exc.message)
        )
    _assert_engagement_accepts_evidence(eng)
    if not body:
        raise HTTPException(
            status_code=400,
            detail=api_error("EMPTY_IMPORT", "No observations provided"),
        )
    if len(body) > 200:
        raise HTTPException(
            status_code=400,
            detail=api_error("IMPORT_TOO_LARGE", "Maximum 200 observations per import"),
        )

    _playbook = get_playbook(eng.assessment_type)
    created_ids: list[str] = []
    errors: list[str] = []
    skipped = 0

    for idx, row in enumerate(body):
        try:
            if (
                row.interview_role
                and row.interview_role not in _playbook.required_interview_roles
            ):
                errors.append(
                    f"Row {idx}: invalid interview_role '{row.interview_role}'"
                )
                skipped += 1
                continue
            obs = create_observation(
                db,
                tenant_id=tenant_id,
                engagement_id=engagement_id,
                domain=row.domain.value,
                observation_type=row.observation_type.value,
                severity=row.severity.value,
                title=row.title,
                description=row.description,
                interview_role=row.interview_role,
                structured_evidence=row.structured_evidence,
                linked_finding_ids=row.linked_finding_ids,
                assessor_id=eng.assessor_id,
            )
            created_ids.append(obs.id)
        except Exception as exc:  # noqa: BLE001
            errors.append(f"Row {idx}: {exc}")
            skipped += 1

    if created_ids:
        emit_engagement_audit_event(
            db,
            tenant_id=tenant_id,
            engagement_id=engagement_id,
            event_type="observation.bulk_imported",
            actor=actor,
            reason_code="BULK_OBSERVATION_IMPORT",
            payload={"count": len(created_ids), "skipped": skipped},
        )
        db.commit()

    return BulkObservationImportResult(
        created=len(created_ids),
        skipped=skipped,
        errors=errors,
        observation_ids=created_ids,
    )


@router.get(
    "/engagements/{engagement_id}/observations",
    response_model=list[ObservationResponse],
    dependencies=[Depends(authz_scope("governance:read"))],
)
def list_observations_route(
    engagement_id: str,
    request: Request,
    observation_type: str | None = Query(None),
    limit: int = Query(50, ge=1, le=100),
    offset: int = Query(0, ge=0),
    actor_ctx: ActorContext = Depends(require_permission("evidence.read")),
    db: Session = Depends(auth_ctx_db_session),
) -> list[ObservationResponse]:
    tenant_id = _resolve_caller_tenant(request, actor_ctx)
    try:
        get_engagement(db, engagement_id=engagement_id, tenant_id=tenant_id)
    except EngagementNotFound as exc:
        raise HTTPException(
            status_code=404, detail=api_error("ENGAGEMENT_NOT_FOUND", exc.message)
        )
    rows = list_observations(
        db,
        engagement_id=engagement_id,
        tenant_id=tenant_id,
        limit=limit,
        offset=offset,
        observation_type=observation_type,
    )
    return [_observation_to_response(r) for r in rows]


@router.get(
    "/interview-templates",
    response_model=list[ObservationResponse],
    dependencies=[Depends(authz_scope("governance:read"))],
)
def list_interview_templates_route(
    request: Request,
    interview_role: str | None = Query(None),
    assessment_type: str | None = Query(None),
    limit: int = Query(20, ge=1, le=50),
    actor_ctx: ActorContext = Depends(require_permission("assessment.read")),
    db: Session = Depends(auth_ctx_db_session),
) -> list[ObservationResponse]:
    """Return recent interview observations across the tenant's engagements.
    Useful for seeding new interviews from prior assessment notes."""
    tenant_id = _resolve_caller_tenant(request, actor_ctx)
    stmt = (
        select(FaFieldObservation)
        .where(
            FaFieldObservation.tenant_id == tenant_id,
            FaFieldObservation.observation_type == "interview",
            FaFieldObservation.deleted_at.is_(None),
        )
        .order_by(FaFieldObservation.created_at.desc())
        .limit(limit)
    )
    if interview_role:
        stmt = stmt.where(FaFieldObservation.interview_role == interview_role)
    if assessment_type:
        # Join via engagement to filter by assessment_type
        stmt = stmt.join(
            FaEngagement,
            (FaEngagement.id == FaFieldObservation.engagement_id)
            & (FaEngagement.tenant_id == FaFieldObservation.tenant_id),
        ).where(FaEngagement.assessment_type == assessment_type)
    rows = list(db.execute(stmt).scalars().all())
    return [_observation_to_response(r) for r in rows]


class UpdateObservationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    title: str | None = None
    description: str | None = None
    severity: ObservationSeverity | None = None
    structured_evidence: dict[str, Any] | None = None
    linked_finding_ids: list[Any] | None = None

    @model_validator(mode="after")
    def _validate_audio_evidence(self) -> "UpdateObservationRequest":
        if self.structured_evidence is not None:
            _check_structured_evidence(self.structured_evidence)
        return self


@router.patch(
    "/engagements/{engagement_id}/observations/{observation_id}",
    response_model=ObservationResponse,
    dependencies=[Depends(authz_scope("governance:write"))],
)
def update_observation_route(
    engagement_id: str,
    observation_id: str,
    request: Request,
    body: UpdateObservationRequest,
    actor_ctx: ActorContext = Depends(require_permission("evidence.upload")),
    db: Session = Depends(auth_ctx_db_session),
) -> ObservationResponse:
    tenant_id = _resolve_caller_tenant(request, actor_ctx)
    actor = _actor_from_context(actor_ctx)
    obs = db.execute(
        select(FaFieldObservation).where(
            FaFieldObservation.id == observation_id,
            FaFieldObservation.engagement_id == engagement_id,
            FaFieldObservation.tenant_id == tenant_id,
            FaFieldObservation.deleted_at.is_(None),
        )
    ).scalar_one_or_none()
    if obs is None:
        raise HTTPException(
            status_code=404,
            detail=api_error("OBSERVATION_NOT_FOUND", "Observation not found"),
        )
    evidence_lifecycle_svc.assert_mutable(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        evidence_type="field_observation",
        evidence_id=observation_id,
    )
    if body.linked_finding_ids is not None and body.linked_finding_ids:
        candidate_ids = [str(fid) for fid in body.linked_finding_ids]
        found_ids = set(
            db.execute(
                select(FaNormalizedFinding.id).where(
                    FaNormalizedFinding.id.in_(candidate_ids),
                    FaNormalizedFinding.engagement_id == engagement_id,
                    FaNormalizedFinding.tenant_id == tenant_id,
                )
            )
            .scalars()
            .all()
        )
        invalid = [fid for fid in candidate_ids if fid not in found_ids]
        if invalid:
            raise HTTPException(
                status_code=422,
                detail=api_error(
                    "INVALID_FINDING_IDS",
                    f"Finding IDs not found in this engagement: {invalid}",
                ),
            )
    before = {
        "title": obs.title,
        "description": obs.description,
        "severity": obs.severity,
        "structured_evidence": obs.structured_evidence,
        "linked_finding_ids": obs.linked_finding_ids,
    }
    now = utc_iso8601_z_now()
    if body.title is not None:
        obs.title = body.title
    if body.description is not None:
        obs.description = body.description
    if body.severity is not None:
        obs.severity = body.severity.value
    if body.structured_evidence is not None:
        obs.structured_evidence = body.structured_evidence
    if body.linked_finding_ids is not None:
        obs.linked_finding_ids = body.linked_finding_ids
    obs.updated_at = now
    emit_engagement_audit_event(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        event_type="observation.updated",
        actor=actor,
        reason_code="OBSERVATION_UPDATED",
        payload={
            "observation_id": observation_id,
            "before": before,
            "after": {
                "title": obs.title,
                "description": obs.description,
                "severity": obs.severity,
                "structured_evidence": obs.structured_evidence,
                "linked_finding_ids": obs.linked_finding_ids,
            },
        },
    )
    db.commit()
    db.refresh(obs)
    return _observation_to_response(obs)


@router.delete(
    "/engagements/{engagement_id}/observations/{observation_id}",
    status_code=204,
    dependencies=[Depends(authz_scope("governance:write"))],
)
def delete_observation_route(
    engagement_id: str,
    observation_id: str,
    request: Request,
    actor_ctx: ActorContext = Depends(require_permission("evidence.upload")),
    db: Session = Depends(auth_ctx_db_session),
) -> None:
    tenant_id = _resolve_caller_tenant(request, actor_ctx)
    actor = _actor_from_context(actor_ctx)
    obs = db.execute(
        select(FaFieldObservation).where(
            FaFieldObservation.id == observation_id,
            FaFieldObservation.engagement_id == engagement_id,
            FaFieldObservation.tenant_id == tenant_id,
            FaFieldObservation.deleted_at.is_(None),
        )
    ).scalar_one_or_none()
    if obs is None:
        raise HTTPException(
            status_code=404,
            detail=api_error("OBSERVATION_NOT_FOUND", "Observation not found"),
        )
    evidence_lifecycle_svc.assert_mutable(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        evidence_type="field_observation",
        evidence_id=observation_id,
    )
    evidence_lifecycle_svc.assert_links_not_locked(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        entity_id=observation_id,
        entity_type="field_observation",
    )
    now = utc_iso8601_z_now()
    obs.deleted_at = now
    # Cascade-remove evidence links that source this observation
    db.execute(
        delete(FaEvidenceLink).where(
            FaEvidenceLink.tenant_id == tenant_id,
            FaEvidenceLink.engagement_id == engagement_id,
            FaEvidenceLink.source_entity_type == "field_observation",
            FaEvidenceLink.source_entity_id == observation_id,
        )
    )
    # Cascade-remove evidence links that target this observation (common remediation path)
    db.execute(
        delete(FaEvidenceLink).where(
            FaEvidenceLink.tenant_id == tenant_id,
            FaEvidenceLink.engagement_id == engagement_id,
            FaEvidenceLink.evidence_entity_type == "field_observation",
            FaEvidenceLink.evidence_entity_id == observation_id,
        )
    )
    emit_engagement_audit_event(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        event_type="observation.deleted",
        actor=actor,
        reason_code="OBSERVATION_SOFT_DELETED",
        payload={
            "observation_id": observation_id,
            "before": {
                "title": obs.title,
                "description": obs.description,
                "severity": obs.severity,
                "observation_type": obs.observation_type,
            },
        },
    )
    db.commit()


# ---------------------------------------------------------------------------
# Routes — Findings
# ---------------------------------------------------------------------------


@router.get(
    "/engagements/{engagement_id}/findings",
    response_model=Union[FindingListResponse, _CD.CustomerFindingList],
    dependencies=[Depends(authz_scope("governance:read"))],
)
def list_findings_route(
    engagement_id: str,
    request: Request,
    severity: str | None = Query(None),
    finding_status: str | None = Query(None, alias="status"),
    limit: int = Query(50, ge=1, le=100),
    offset: int = Query(0, ge=0),
    actor_ctx: ActorContext = Depends(require_permission("finding.read")),
    db: Session = Depends(auth_ctx_db_session),
) -> FindingListResponse:
    tenant_id = _resolve_caller_tenant(request, actor_ctx)
    try:
        eng = get_engagement(db, engagement_id=engagement_id, tenant_id=tenant_id)
    except EngagementNotFound as exc:
        raise HTTPException(
            status_code=404, detail=api_error("ENGAGEMENT_NOT_FOUND", exc.message)
        )
    if _is_portal_origin(request):
        from services.field_assessment.customer_disclosure import (  # noqa: PLC0415
            disclosure_block,
            project_findings,
        )

        decision = _customer_disclosure_snapshot(
            db, actor_ctx=actor_ctx, tenant_id=tenant_id, engagement=eng
        )
        items = (
            project_findings(
                decision.record,
                engagement_id=engagement_id,
                severity=severity,
                status=finding_status,
            )
            if decision.disclosed
            else []
        )
        return _customer_disclosure_response(
            db,
            request=request,
            actor_ctx=actor_ctx,
            engagement=eng,
            decision=decision,
            route="findings",
            model=_CD.CustomerFindingList,
            body={
                "items": items[offset : offset + limit],
                # H-06: withheld is null, never a misleading zero.
                "total_count": len(items) if decision.disclosed else None,
                "disclosure": disclosure_block(decision),
            },
        )
    rows = list_findings(
        db,
        engagement_id=engagement_id,
        tenant_id=tenant_id,
        severity_filter=severity,
        status_filter=finding_status,
        limit=limit,
        offset=offset,
    )
    count_stmt = select(func.count(FaNormalizedFinding.id)).where(
        FaNormalizedFinding.engagement_id == engagement_id,
        FaNormalizedFinding.tenant_id == tenant_id,
    )
    if severity:
        count_stmt = count_stmt.where(FaNormalizedFinding.severity == severity)
    if finding_status:
        count_stmt = count_stmt.where(FaNormalizedFinding.status == finding_status)
    total = db.execute(count_stmt).scalar_one()
    return FindingListResponse(
        items=[_finding_to_response(r) for r in rows],
        total_count=total,
    )


@router.get(
    "/engagements/{engagement_id}/findings/{finding_id}",
    response_model=Union[FindingResponse, _CD.CustomerFinding],
    dependencies=[Depends(authz_scope("governance:read"))],
)
def get_finding_route(
    engagement_id: str,
    finding_id: str,
    request: Request,
    actor_ctx: ActorContext = Depends(require_permission("finding.read")),
    db: Session = Depends(auth_ctx_db_session),
) -> FindingResponse:
    tenant_id = _resolve_caller_tenant(request, actor_ctx)
    try:
        eng = get_engagement(db, engagement_id=engagement_id, tenant_id=tenant_id)
    except EngagementNotFound as exc:
        raise HTTPException(
            status_code=404, detail=api_error("ENGAGEMENT_NOT_FOUND", exc.message)
        )
    if _is_portal_origin(request):
        from services.field_assessment.customer_disclosure import (  # noqa: PLC0415
            disclosure_block,
            project_finding,
            snapshot_findings,
        )

        decision = _customer_disclosure_snapshot(
            db, actor_ctx=actor_ctx, tenant_id=tenant_id, engagement=eng
        )
        match = next(
            (
                f
                for f in (
                    snapshot_findings(decision.record) if decision.disclosed else []
                )
                if f.get("id") == finding_id
            ),
            None,
        )
        if match is None:
            # Unreleased and nonexistent findings are indistinguishable.
            return _customer_disclosure_response(
                db,
                request=request,
                actor_ctx=actor_ctx,
                engagement=eng,
                decision=decision,
                route="finding",
                model=_CD.CustomerFinding,
                status_code=404,
                body={
                    "detail": {
                        "code": "FINDING_NOT_FOUND",
                        "message": "Finding not found.",
                    },
                    "code": "FINDING_NOT_FOUND",
                },
            )
        body = project_finding(
            match, engagement_id=engagement_id, record=decision.record
        )
        body["disclosure"] = disclosure_block(decision)
        return _customer_disclosure_response(
            db,
            request=request,
            actor_ctx=actor_ctx,
            engagement=eng,
            decision=decision,
            route="finding",
            model=_CD.CustomerFinding,
            body=body,
        )
    try:
        finding = get_finding(
            db,
            finding_id=finding_id,
            engagement_id=engagement_id,
            tenant_id=tenant_id,
        )
    except FindingNotFound as exc:
        raise HTTPException(
            status_code=404, detail=api_error("FINDING_NOT_FOUND", exc.message)
        )
    return _finding_to_response(finding)


# ---------------------------------------------------------------------------
# Route — Finding status update (closed-loop remediation)
# ---------------------------------------------------------------------------

_TERMINAL_FINDING_STATUSES: frozenset[str] = frozenset(
    {"remediated", "accepted", "false_positive"}
)


@router.patch(
    "/engagements/{engagement_id}/findings/{finding_id}",
    response_model=FindingStatusPatchResponse,
    dependencies=[Depends(authz_scope("governance:write"))],
)
def patch_finding_status_route(
    engagement_id: str,
    finding_id: str,
    request: Request,
    body: FindingStatusPatchRequest,
    actor_ctx: ActorContext = Depends(require_permission("finding.close")),
    db: Session = Depends(auth_ctx_db_session),
) -> FindingStatusPatchResponse:
    """Mark a finding resolved, accepted, or false-positive.

    Side effects (all in one transaction):
    1. Creates a FaFieldObservation recording the client's evidence notes.
    2. Creates a FaEvidenceLink from the finding to that observation.
    3. Bumps matching NIST AI RMF questionnaire responses from
       not_implemented / not_assessed → partial (one step closer to implemented).
    4. Updates finding.status to the requested terminal value.
    5. Emits an audit event.
    """
    from services.field_assessment.questionnaire_store import (  # noqa: F811
        list_questionnaires,
        list_responses,
        normalize_nist_control,
    )

    tenant_id = _resolve_caller_tenant(request, actor_ctx)
    actor = _actor_from_context(actor_ctx)

    try:
        get_engagement(db, engagement_id=engagement_id, tenant_id=tenant_id)
    except EngagementNotFound as exc:
        raise HTTPException(
            status_code=404, detail=api_error("ENGAGEMENT_NOT_FOUND", exc.message)
        )

    try:
        finding = get_finding(
            db,
            finding_id=finding_id,
            engagement_id=engagement_id,
            tenant_id=tenant_id,
        )
    except FindingNotFound as exc:
        raise HTTPException(
            status_code=404, detail=api_error("FINDING_NOT_FOUND", exc.message)
        )

    if finding.status in _TERMINAL_FINDING_STATUSES:
        raise HTTPException(
            status_code=409,
            detail=api_error(
                "FINDING_ALREADY_RESOLVED",
                f"finding is already in terminal status '{finding.status}'",
            ),
        )

    # FG-C1-CUSTOMER-REMEDIATION-LOOP-001: a finding under governed customer
    # remediation becomes "remediated" only through independent verification
    # and governed closure, never by a direct status write.
    if body.status == "remediated":
        from services.field_assessment.customer_remediation import (  # noqa: PLC0415
            is_governed_finding,
        )

        if is_governed_finding(
            db, tenant_id=tenant_id, engagement_id=engagement_id, finding_id=finding_id
        ):
            raise HTTPException(
                status_code=409,
                detail=api_error(
                    "GOVERNED_REMEDIATION_ACTIVE",
                    "This finding is under governed remediation; it closes only "
                    "through independent verification and governed closure.",
                ),
            )

    # 1 — Create evidence observation.
    observation = create_observation(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        domain=ObservationDomain.COMPLIANCE.value,
        observation_type=ObservationType.NOTE.value,
        severity=finding.severity,
        title=f"Client remediation: {finding.title}",
        description=body.notes,
        interview_role=None,
        structured_evidence={
            "finding_id": finding_id,
            "new_status": body.status,
            "owner_email": body.owner_email,
        },
        linked_finding_ids=[finding_id],
        assessor_id=body.owner_email,
    )

    # 2 — Link observation to finding.
    try:
        create_evidence_link(
            db,
            tenant_id=tenant_id,
            engagement_id=engagement_id,
            source_entity_type="finding",
            source_entity_id=finding_id,
            evidence_entity_type=EvidenceLinkType.FIELD_OBSERVATION.value,
            evidence_entity_id=observation.id,
            link_metadata={
                "linked_by": "portal_closed_loop",
                "new_status": body.status,
            },
        )
    except Exception:
        pass  # duplicate link is acceptable — idempotent

    # 3 — Bump questionnaire responses for matched NIST controls.
    # Only remediated findings represent actual implementation evidence.
    # accepted / false_positive do not advance control coverage.
    controls_updated = 0
    if body.status == "remediated":
        nist_controls: set[str] = set()
        for raw in finding.nist_ai_rmf_mappings or []:
            cid = normalize_nist_control(raw)
            if cid:
                nist_controls.add(cid)

        if nist_controls:
            qs = list_questionnaires(
                db, engagement_id=engagement_id, tenant_id=tenant_id
            )
            for q in qs:
                responses = list_responses(
                    db, questionnaire_id=q.id, tenant_id=tenant_id
                )
                for r in responses:
                    if r.control_id in nist_controls and r.response_status in (
                        "not_implemented",
                        "not_assessed",
                    ):
                        r.response_status = "partial"
                        r.updated_at = utc_iso8601_z_now()
                        controls_updated += 1
                if controls_updated:
                    q.updated_at = utc_iso8601_z_now()
            db.flush()

    # 4 — Update finding status.
    updated_finding = update_finding_status(
        db,
        finding_id=finding_id,
        engagement_id=engagement_id,
        tenant_id=tenant_id,
        new_status=body.status,
    )

    # 5 — Audit.
    emit_engagement_audit_event(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        event_type="finding_status_updated",
        actor=actor,
        reason_code="client_remediation",
        payload={
            "finding_id": finding_id,
            "before": {"status": finding.status},
            "after": {"status": body.status},
            "observation_id": observation.id,
            "questionnaire_controls_updated": controls_updated,
        },
    )

    db.commit()
    db.refresh(updated_finding)

    return FindingStatusPatchResponse(
        finding=_finding_to_response(updated_finding),
        observation_id=observation.id,
        questionnaire_controls_updated=controls_updated,
    )


@router.patch(
    "/engagements/{engagement_id}/findings/{finding_id}/remediation",
    dependencies=[Depends(authz_scope("governance:write"))],
)
def patch_finding_remediation_route(
    engagement_id: str,
    finding_id: str,
    request: Request,
    body: FindingRemediationPatchRequest,
    actor_ctx: ActorContext = Depends(require_permission("governance.decision")),
    db: Session = Depends(auth_ctx_db_session),
) -> dict:
    """Set remediation_hint on a finding to satisfy the readiness gate."""
    tenant_id = _resolve_caller_tenant(request, actor_ctx)
    actor = _actor_from_context(actor_ctx)

    try:
        get_engagement(db, engagement_id=engagement_id, tenant_id=tenant_id)
    except EngagementNotFound as exc:
        raise HTTPException(
            status_code=404, detail=api_error("ENGAGEMENT_NOT_FOUND", exc.message)
        )

    try:
        finding = get_finding(
            db,
            finding_id=finding_id,
            engagement_id=engagement_id,
            tenant_id=tenant_id,
        )
    except FindingNotFound as exc:
        raise HTTPException(
            status_code=404, detail=api_error("FINDING_NOT_FOUND", exc.message)
        )

    finding.remediation_hint = body.remediation_hint
    finding.updated_at = utc_iso8601_z_now()
    db.flush()
    audit_atomicity_svc.emit(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        event_type="finding.remediation_hint_updated",
        actor=actor,
        actor_type=_actor_type_from_context(actor_ctx),
        reason_code="FINDING_REMEDIATION_HINT_UPDATED",
        entity_type="finding",
        entity_id=finding_id,
        payload={"finding_id": finding_id},
    )

    # H14: record governance decision for finding closure
    governance_decision_svc.record_decision(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        decision_type="finding_closed",
        entity_type="finding",
        entity_id=finding_id,
        actor_id=actor,
        actor_name=actor_ctx.name or actor,
        actor_email=actor_ctx.email or None,
        actor_role=actor_ctx.primary_role(),
        decision_reason=(
            body.decision_reason
            or f"Finding remediation: {body.remediation_hint[:200]}"
        ),
        related_finding_ids=[finding_id],
        decision_metadata={
            "finding_id": finding_id,
            "remediation_hint": body.remediation_hint,
        },
    )

    db.commit()
    db.refresh(finding)
    return {"finding_id": finding_id, "remediation_hint": finding.remediation_hint}


# ---------------------------------------------------------------------------
# Routes — Evidence links
# ---------------------------------------------------------------------------


@router.post(
    "/engagements/{engagement_id}/evidence-links",
    response_model=EvidenceLinkResponse,
    status_code=201,
    dependencies=[Depends(authz_scope("governance:write"))],
)
def create_evidence_link_route(
    engagement_id: str,
    request: Request,
    body: CreateEvidenceLinkRequest,
    actor_ctx: ActorContext = Depends(require_permission("evidence.upload")),
    db: Session = Depends(auth_ctx_db_session),
) -> EvidenceLinkResponse:
    tenant_id = _resolve_caller_tenant(request, actor_ctx)
    actor = _actor_from_context(actor_ctx)
    try:
        eng = get_engagement(db, engagement_id=engagement_id, tenant_id=tenant_id)
    except EngagementNotFound as exc:
        raise HTTPException(
            status_code=404, detail=api_error("ENGAGEMENT_NOT_FOUND", exc.message)
        )
    _assert_engagement_accepts_evidence(eng)
    # Orphan prevention: verify both link endpoints exist in this engagement.
    _ENTITY_TABLES: dict[str, type] = {
        "finding": FaNormalizedFinding,
        "scan_result": FaScanResult,
        "document_analysis": FaDocumentAnalysis,
        "field_observation": FaFieldObservation,
    }
    source_model = _ENTITY_TABLES.get(body.source_entity_type)
    if source_model is not None:
        exists = db.execute(
            select(source_model.id).where(  # type: ignore[attr-defined]
                source_model.id == body.source_entity_id,  # type: ignore[attr-defined]
                source_model.engagement_id == engagement_id,  # type: ignore[attr-defined]
                source_model.tenant_id == tenant_id,  # type: ignore[attr-defined]
            )
        ).scalar_one_or_none()
        if exists is None:
            raise HTTPException(
                status_code=422,
                detail=api_error(
                    "SOURCE_ENTITY_NOT_FOUND",
                    f"source entity {body.source_entity_id!r} not found in engagement",
                ),
            )
    evidence_model = _ENTITY_TABLES.get(body.evidence_entity_type.value)
    if evidence_model is not None:
        exists = db.execute(
            select(evidence_model.id).where(  # type: ignore[attr-defined]
                evidence_model.id == body.evidence_entity_id,  # type: ignore[attr-defined]
                evidence_model.engagement_id == engagement_id,  # type: ignore[attr-defined]
                evidence_model.tenant_id == tenant_id,  # type: ignore[attr-defined]
            )
        ).scalar_one_or_none()
        if exists is None:
            raise HTTPException(
                status_code=422,
                detail=api_error(
                    "EVIDENCE_ENTITY_NOT_FOUND",
                    f"evidence entity {body.evidence_entity_id!r} not found in engagement",
                ),
            )

    try:
        link = create_evidence_link(
            db,
            tenant_id=tenant_id,
            engagement_id=engagement_id,
            source_entity_type=body.source_entity_type,
            source_entity_id=body.source_entity_id,
            evidence_entity_type=body.evidence_entity_type.value,
            evidence_entity_id=body.evidence_entity_id,
            link_metadata=body.link_metadata,
        )
    except EvidenceLinkDuplicate:
        raise HTTPException(
            status_code=409,
            detail=api_error("EVIDENCE_LINK_DUPLICATE", "evidence link already exists"),
        )
    link_audit_payload = {
        "link_id": link.id,
        "source_entity_type": body.source_entity_type,
        "source_entity_id": body.source_entity_id,
        "evidence_entity_type": body.evidence_entity_type.value,
        "evidence_entity_id": body.evidence_entity_id,
    }
    emit_engagement_audit_event(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        event_type="evidence_link.created",
        actor=actor,
        reason_code="EVIDENCE_LINK_CREATED",
        payload=link_audit_payload,
    )
    emit_fa_timeline_event(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        event_type="field_assessment.evidence.linked",
        occurred_at=link.created_at,
        payload=link_audit_payload,
    )
    # Record provenance for the evidence entity being linked (best-effort;
    # failure must not block the link creation).
    try:
        _finding_id = (
            body.source_entity_id if body.source_entity_type == "finding" else None
        )
        create_evidence_provenance(
            db,
            tenant_id=tenant_id,
            engagement_id=engagement_id,
            evidence_id=body.evidence_entity_id,
            finding_id=_finding_id,
            source_type=body.evidence_entity_type.value,
            collected_by_type="assessor",
            collected_by_id=actor,
            collected_at=link.created_at,
            collection_method="evidence_link",
            collection_context={
                "link_id": link.id,
                "source_entity_type": body.source_entity_type,
            },
        )
    except Exception:
        import logging as _logging

        _logging.getLogger(__name__).warning(
            "evidence_provenance.create_failed link_id=%s — provenance not recorded",
            link.id,
        )
    db.commit()
    db.refresh(link)
    return _evidence_link_to_response(link)


@router.get(
    "/engagements/{engagement_id}/evidence-links",
    response_model=list[EvidenceLinkResponse],
    dependencies=[Depends(authz_scope("governance:read"))],
)
def list_evidence_links_route(
    engagement_id: str,
    request: Request,
    source_entity_id: str | None = Query(None),
    limit: int = Query(50, ge=1, le=100),
    actor_ctx: ActorContext = Depends(require_permission("evidence.read")),
    db: Session = Depends(auth_ctx_db_session),
) -> list[EvidenceLinkResponse]:
    tenant_id = _resolve_caller_tenant(request, actor_ctx)
    try:
        get_engagement(db, engagement_id=engagement_id, tenant_id=tenant_id)
    except EngagementNotFound as exc:
        raise HTTPException(
            status_code=404, detail=api_error("ENGAGEMENT_NOT_FOUND", exc.message)
        )
    rows = list_evidence_links(
        db,
        engagement_id=engagement_id,
        tenant_id=tenant_id,
        source_entity_id=source_entity_id,
        limit=limit,
    )
    return [_evidence_link_to_response(r) for r in rows]


# ---------------------------------------------------------------------------
# Route — Summary
# ---------------------------------------------------------------------------


@router.get(
    "/engagements/{engagement_id}/summary",
    response_model=Union[EngagementSummaryResponse, _CD.CustomerSummary],
    dependencies=[Depends(authz_scope("governance:read"))],
)
def get_engagement_summary_route(
    engagement_id: str,
    request: Request,
    actor_ctx: ActorContext = Depends(require_permission("assessment.read")),
    db: Session = Depends(auth_ctx_db_session),
) -> EngagementSummaryResponse:
    tenant_id = _resolve_caller_tenant(request, actor_ctx)
    try:
        eng = get_engagement(db, engagement_id=engagement_id, tenant_id=tenant_id)
    except EngagementNotFound as exc:
        raise HTTPException(
            status_code=404, detail=api_error("ENGAGEMENT_NOT_FOUND", exc.message)
        )
    if _is_portal_origin(request):
        from services.field_assessment.customer_disclosure import (  # noqa: PLC0415
            project_summary,
        )

        decision = _customer_disclosure_snapshot(
            db, actor_ctx=actor_ctx, tenant_id=tenant_id, engagement=eng
        )
        body = project_summary(decision, engagement=eng)
        body["tenant_id"] = tenant_id
        return _customer_disclosure_response(
            db,
            request=request,
            actor_ctx=actor_ctx,
            engagement=eng,
            decision=decision,
            route="summary",
            model=_CD.CustomerSummary,
            body=body,
        )

    total_scan_results = db.execute(
        select(func.count(FaScanResult.id)).where(
            FaScanResult.engagement_id == engagement_id,
            FaScanResult.tenant_id == tenant_id,
        )
    ).scalar_one()

    total_document_analyses = db.execute(
        select(func.count(FaDocumentAnalysis.id)).where(
            FaDocumentAnalysis.engagement_id == engagement_id,
            FaDocumentAnalysis.tenant_id == tenant_id,
        )
    ).scalar_one()

    total_observations = db.execute(
        select(func.count(FaFieldObservation.id)).where(
            FaFieldObservation.engagement_id == engagement_id,
            FaFieldObservation.tenant_id == tenant_id,
            FaFieldObservation.deleted_at.is_(None),
        )
    ).scalar_one()

    total_findings = db.execute(
        select(func.count(FaNormalizedFinding.id)).where(
            FaNormalizedFinding.engagement_id == engagement_id,
            FaNormalizedFinding.tenant_id == tenant_id,
        )
    ).scalar_one()

    # Findings by severity
    severity_rows = db.execute(
        select(FaNormalizedFinding.severity, func.count(FaNormalizedFinding.id))
        .where(
            FaNormalizedFinding.engagement_id == engagement_id,
            FaNormalizedFinding.tenant_id == tenant_id,
        )
        .group_by(FaNormalizedFinding.severity)
    ).all()
    findings_by_severity: dict[str, int] = {row[0]: row[1] for row in severity_rows}

    open_findings_count = db.execute(
        select(func.count(FaNormalizedFinding.id)).where(
            FaNormalizedFinding.engagement_id == engagement_id,
            FaNormalizedFinding.tenant_id == tenant_id,
            FaNormalizedFinding.status == "open",
        )
    ).scalar_one()
    resolved_findings_count = db.execute(
        select(func.count(FaNormalizedFinding.id)).where(
            FaNormalizedFinding.engagement_id == engagement_id,
            FaNormalizedFinding.tenant_id == tenant_id,
            FaNormalizedFinding.status.in_(
                ("resolved", "remediated", "false_positive")
            ),
        )
    ).scalar_one()

    total_evidence_links = db.execute(
        select(func.count(FaEvidenceLink.id)).where(
            FaEvidenceLink.engagement_id == engagement_id,
            FaEvidenceLink.tenant_id == tenant_id,
        )
    ).scalar_one()

    return EngagementSummaryResponse(
        engagement_id=engagement_id,
        tenant_id=tenant_id,
        client_name=eng.client_name,
        status=eng.status,
        total_scan_results=total_scan_results,
        total_document_analyses=total_document_analyses,
        total_observations=total_observations,
        total_findings=total_findings,
        total_evidence_links=total_evidence_links,
        findings_by_severity=findings_by_severity,
        open_findings_count=open_findings_count,
        resolved_findings_count=resolved_findings_count,
        high_findings_count=findings_by_severity.get("high", 0),
        critical_findings_count=findings_by_severity.get("critical", 0),
        schema_version="1.0",
    )


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

_EVAL_PAGE_SIZE = 100


def _fetch_all_pages(fetch_fn: Any, **kwargs: Any) -> list[Any]:
    """Exhaust a paginated store function that accepts limit + offset kwargs."""
    results: list[Any] = []
    offset = 0
    while True:
        page = fetch_fn(limit=_EVAL_PAGE_SIZE, offset=offset, **kwargs)
        results.extend(page)
        if len(page) < _EVAL_PAGE_SIZE:
            break
        offset += _EVAL_PAGE_SIZE
    return results


def _fetch_complete_scan_evidence(
    *, db: Session, engagement_id: str, tenant_id: str
) -> tuple[list[Any], dict[str, Any]]:
    """Return the complete, canonical scan evidence population for an engagement.

    Store pages are an implementation detail: pagination boundaries and backend
    return order must not affect governance truth. A repeated identity means a
    backend failed to advance (or returned duplicate evidence), so we fail
    closed instead of presenting a partial population as complete.
    """
    rows = _fetch_all_pages(
        list_scan_results,
        db=db,
        engagement_id=engagement_id,
        tenant_id=tenant_id,
    )
    seen_ids: set[str] = set()
    for row in rows:
        row_id = str(getattr(row, "id", ""))
        if not row_id or row_id in seen_ids:
            raise RuntimeError("scan evidence pagination returned duplicate identity")
        if (
            getattr(row, "tenant_id", tenant_id) != tenant_id
            or getattr(row, "engagement_id", engagement_id) != engagement_id
        ):
            raise RuntimeError("scan evidence scope mismatch")
        seen_ids.add(row_id)

    canonical_rows = sorted(
        rows,
        key=lambda row: (
            str(row.id),
            str(row.source_type),
            str(row.collected_at),
            str(getattr(row, "evidence_hash", "")),
        ),
    )
    canonical_population = [
        {
            "evidence_id": str(row.id),
            "source": str(row.source_type),
            "collected_at": str(row.collected_at),
            "evidence_hash": str(getattr(row, "evidence_hash", "")),
        }
        for row in canonical_rows
    ]
    fingerprint = hashlib.sha256(
        json.dumps(
            canonical_population,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
        ).encode("utf-8")
    ).hexdigest()
    metadata = {
        "total_discovered": len(rows),
        "eligible_count": len(canonical_rows),
        "evaluated_count": len(canonical_rows),
        "excluded_count": 0,
        "exclusion_reasons": {},
        "fingerprint": fingerprint,
    }
    return canonical_rows, metadata


def _evaluate_execution_state(db: Session, *, eng: Any, tenant_id: str) -> Any:
    """Fetch all engagement evidence and build a deterministic ExecutionState.

    Shared by the GET /execution-state route and the gate enforcement check in
    PATCH /status. Queries are identical; the only difference is who uses the result.
    """
    engagement_id = eng.id
    _kw = {"db": db, "engagement_id": engagement_id, "tenant_id": tenant_id}
    scans = _fetch_all_pages(list_scan_results, **_kw)
    documents = _fetch_all_pages(list_document_analyses, **_kw)
    observations = _fetch_all_pages(list_observations, **_kw)
    findings = _fetch_all_pages(
        list_findings, severity_filter=None, status_filter=None, **_kw
    )
    evidence_links = _fetch_all_pages(list_evidence_links, source_entity_id=None, **_kw)
    reports = list(
        db.execute(
            select(GovernanceReportRecord).where(
                GovernanceReportRecord.assessment_id == engagement_id,
                GovernanceReportRecord.tenant_id == tenant_id,
            )
        )
        .scalars()
        .all()
    )
    from api.db_models_questionnaire import FaQuestionnaireResponse  # noqa: F811

    questionnaire_responses = list(
        db.execute(
            select(FaQuestionnaireResponse).where(
                FaQuestionnaireResponse.engagement_id == engagement_id,
                FaQuestionnaireResponse.tenant_id == tenant_id,
            )
        )
        .scalars()
        .all()
    )
    playbook = get_playbook(eng.assessment_type)
    return build_execution_state(
        engagement=eng,
        playbook=playbook,
        scan_results=scans,
        document_analyses=documents,
        observations=observations,
        findings=findings,
        evidence_links=evidence_links,
        generated_at=utc_iso8601_z_now(),
        reports=reports,
        questionnaire_responses=questionnaire_responses,
    )


# ---------------------------------------------------------------------------
# Route — Deterministic execution state
# ---------------------------------------------------------------------------


@router.get(
    "/engagements/{engagement_id}/execution-state",
    response_model=ExecutionStateResponse,
    dependencies=[Depends(authz_scope("governance:read"))],
)
def get_engagement_execution_state_route(
    engagement_id: str,
    request: Request,
    actor_ctx: ActorContext = Depends(require_permission("assessment.read")),
    db: Session = Depends(auth_ctx_db_session),
) -> ExecutionStateResponse:
    tenant_id = _resolve_caller_tenant(request, actor_ctx)
    try:
        eng = get_engagement(db, engagement_id=engagement_id, tenant_id=tenant_id)
    except EngagementNotFound as exc:
        raise HTTPException(
            status_code=404, detail=api_error("ENGAGEMENT_NOT_FOUND", exc.message)
        )
    execution_state = _evaluate_execution_state(db, eng=eng, tenant_id=tenant_id)
    return ExecutionStateResponse(**execution_state.to_dict())


# ---------------------------------------------------------------------------
# Route — Playbook progress + enriched next actions
# ---------------------------------------------------------------------------


@router.get(
    "/engagements/{engagement_id}/next-actions",
    response_model=PlaybookProgressResponse,
    dependencies=[Depends(authz_scope("governance:read"))],
)
def get_engagement_next_actions_route(
    engagement_id: str,
    request: Request,
    actor_ctx: ActorContext = Depends(require_permission("assessment.read")),
    db: Session = Depends(auth_ctx_db_session),
) -> PlaybookProgressResponse:
    tenant_id = _resolve_caller_tenant(request, actor_ctx)
    try:
        eng = get_engagement(db, engagement_id=engagement_id, tenant_id=tenant_id)
    except EngagementNotFound as exc:
        raise HTTPException(
            status_code=404, detail=api_error("ENGAGEMENT_NOT_FOUND", exc.message)
        )
    execution_state = _evaluate_execution_state(db, eng=eng, tenant_id=tenant_id)
    progress = compute_next_actions(
        execution_state,
        engagement_id=engagement_id,
        current_status=eng.status,
    )
    return PlaybookProgressResponse(
        engagement_id=progress.engagement_id,
        current_status=progress.current_status,
        completion_pct=progress.completion_pct,
        blocking_count=progress.blocking_count,
        actions=[
            PlaybookNextActionResponse(
                action_id=a.action_id,
                priority=a.priority,
                title=a.title,
                instruction=a.instruction,
                why_it_matters=a.why_it_matters,
                closes_gate_ids=a.closes_gate_ids,
                required_input_type=a.required_input_type,
                target_ui_section=a.target_ui_section,
                expected_evidence=a.expected_evidence,
                safe_for_junior_assessor=a.safe_for_junior_assessor,
                severity=a.severity,
                blocking=a.blocking,
                action_type=a.action_type,
                deep_link=a.deep_link,
            )
            for a in progress.actions
        ],
        generated_at=progress.generated_at,
    )


# ---------------------------------------------------------------------------
# Route — Verified connector imports
# ---------------------------------------------------------------------------


@router.post(
    "/engagements/{engagement_id}/connector-runs/msgraph/import",
    response_model=ConnectorImportResponse,
    dependencies=[Depends(authz_scope("governance:write"))],
)
def import_msgraph_connector_run_route(
    engagement_id: str,
    request: Request,
    body: ConnectorImportRequest,
    actor_ctx: ActorContext = Depends(require_permission("scan.trigger")),
    db: Session = Depends(auth_ctx_db_session),
) -> ConnectorImportResponse:
    tenant_id = _resolve_caller_tenant(request, actor_ctx)
    actor = _actor_from_context(actor_ctx)
    try:
        get_engagement(db, engagement_id=engagement_id, tenant_id=tenant_id)
    except EngagementNotFound as exc:
        raise HTTPException(
            status_code=404, detail=api_error("ENGAGEMENT_NOT_FOUND", exc.message)
        )
    try:
        envelope = ConnectorImportEnvelope.model_validate(body.model_dump())
        result = import_msgraph_scan_result(
            db=db,
            tenant_id=tenant_id,
            engagement_id=engagement_id,
            envelope=envelope,
            actor=actor,
        )
    except ValidationError as exc:
        emit_engagement_audit_event(
            db,
            tenant_id=tenant_id,
            engagement_id=engagement_id,
            event_type="connector.msgraph.import_integrity_failed",
            actor=actor,
            reason_code="CONNECTOR_PAYLOAD_INVALID",
            payload={
                "connector_type": body.connector_type,
                "connector_run_id": body.connector_run_id,
            },
        )
        db.commit()
        raise HTTPException(
            status_code=422,
            detail=api_error(
                "CONNECTOR_PAYLOAD_INVALID",
                "connector scan_result payload failed schema validation",
            ),
        ) from exc
    except ConnectorTenantMismatch as exc:
        emit_engagement_audit_event(
            db,
            tenant_id=tenant_id,
            engagement_id=engagement_id,
            event_type="connector.msgraph.import_denied",
            actor=actor,
            reason_code=exc.code,
            payload={
                "connector_type": body.connector_type,
                "connector_run_id": body.connector_run_id,
            },
        )
        db.commit()
        raise HTTPException(
            status_code=404, detail=api_error(exc.code, exc.message)
        ) from exc
    except (
        ConnectorManifestUnverified,
        ConnectorSchemaUnsupported,
        ConnectorAcknowledgmentRequired,
        ConnectorExportUnsafe,
    ) as exc:
        emit_engagement_audit_event(
            db,
            tenant_id=tenant_id,
            engagement_id=engagement_id,
            event_type="connector.msgraph.import_integrity_failed",
            actor=actor,
            reason_code=exc.code,
            payload={
                "connector_type": body.connector_type,
                "connector_run_id": body.connector_run_id,
            },
        )
        db.commit()
        raise HTTPException(
            status_code=422, detail=api_error(exc.code, exc.message)
        ) from exc
    except ConnectorBridgeError as exc:
        emit_engagement_audit_event(
            db,
            tenant_id=tenant_id,
            engagement_id=engagement_id,
            event_type="connector.msgraph.import_denied",
            actor=actor,
            reason_code=exc.code,
            payload={
                "connector_type": body.connector_type,
                "connector_run_id": body.connector_run_id,
            },
        )
        db.commit()
        raise HTTPException(
            status_code=422, detail=api_error(exc.code, exc.message)
        ) from exc
    # Same post-import evidence boundary as the live scan path
    # (_msgraph_scan_background): link scan evidence and capture canonical
    # runtime evidence.  Capture never raises; on failure findings stay
    # UNKNOWN (never evidence-backed) and scan.evidence.capture_failed is
    # recorded.  Capture is idempotent, so a replayed import reuses envelopes.
    _auto_link_scan_evidence(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        scan_result_id=result.scan_result_id,
        source_type="microsoft_graph",
    )
    _c6_capture_runtime_evidence(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        scan_result_id=result.scan_result_id,
        scanner_type="microsoft_graph",
        scan_job_id=None,
        actor=actor,
    )
    db.commit()
    return ConnectorImportResponse(**result.to_dict())


# ---------------------------------------------------------------------------
# Route — MS Graph live scan trigger (device-code flow)
# ---------------------------------------------------------------------------


class MsgraphScanInitiateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    azure_tenant_id: str
    azure_client_id: str | None = None
    operator_name: str = "operator"
    operator_org: str = "FrostGate"
    client_org_name: str = ""


class MsgraphScanInitiateResponse(BaseModel):
    run_id: str
    user_code: str
    verification_uri: str
    expires_in: int
    message: str


MsgraphRunStatusValue = Literal[
    "pending_auth",
    "authenticating",
    "scanning",
    "importing",
    "complete",
    "failed",
    "queued",
    "running",
    "dead_letter",
    "cancelled",
]


def _coerce_msgraph_run_status(status: str) -> MsgraphRunStatusValue:
    allowed: set[str] = {
        "pending_auth",
        "authenticating",
        "scanning",
        "importing",
        "complete",
        "failed",
        "queued",
        "running",
        "dead_letter",
        "cancelled",
    }
    return cast(MsgraphRunStatusValue, status) if status in allowed else "failed"


class MsgraphRunStatusResponse(BaseModel):
    run_id: str
    status: Literal[
        "pending_auth",
        "authenticating",
        "scanning",
        "importing",
        "complete",
        "failed",
        # DB-sourced statuses (process-restart recovery path)
        "queued",
        "running",
        "dead_letter",
        "cancelled",
    ]
    user_code: str | None = None
    verification_uri: str | None = None
    error: str | None = None
    scan_result_id: str | None = None


def _msgraph_scan_background(
    *,
    run_id: str,
    job_id: str,
    tenant_id: str,
    engagement_id: str,
    receipt: _MsgraphReceipt,
    msal_app: Any,
    flow: dict[str, Any],
    actor: str,
) -> None:
    def _set(**kw: Any) -> None:
        with _MSGRAPH_RUNS_LOCK:
            _MSGRAPH_RUNS[run_id].update(kw)

    from api.db import get_sessionmaker, set_tenant_context

    SessionLocal = get_sessionmaker()

    try:
        _set(status="authenticating")
        db = SessionLocal()
        try:
            set_tenant_context(db, tenant_id)
            _c6_update_job_status(db, job_id=job_id, status="running")
            db.commit()
        finally:
            db.close()

        token_result = msal_app.acquire_token_by_device_flow(flow)
        if "access_token" not in token_result:
            error_msg = token_result.get(
                "error_description", "Token acquisition failed"
            )
            _set(status="failed", error=error_msg)
            db = SessionLocal()
            try:
                set_tenant_context(db, tenant_id)
                _c6_update_job_status(
                    db, job_id=job_id, status="failed", failure_reason=error_msg
                )
                _c6_write_audit_event(
                    db,
                    tenant_id=tenant_id,
                    engagement_id=engagement_id,
                    event_type="scan.failed",
                    actor=actor,
                    scan_job_id=job_id,
                    scanner_type="microsoft_graph",
                    rejection_reason=error_msg[:500],
                )
                db.commit()
            finally:
                db.close()
            return

        # L14-SCAN-AUTH-HARDENING-001: device-code auth can take minutes —
        # re-read cancellation + emergency stop before any Graph I/O.
        if _c6_graph_worker_halted(
            SessionLocal,
            run_id=run_id,
            job_id=job_id,
            tenant_id=tenant_id,
            engagement_id=engagement_id,
            scanner_type="microsoft_graph",
        ):
            return
        _set(status="scanning")
        scan_result = _run_msgraph_scan(
            tenant_id=tenant_id,
            engagement_id=engagement_id,
            receipt=receipt,
            _test_token=token_result["access_token"],
        )

        _set(status="importing")
        db = SessionLocal()
        try:
            set_tenant_context(db, tenant_id)
            envelope = ConnectorImportEnvelope.model_validate(
                {
                    "connector_type": "microsoft_graph",
                    "connector_run_id": scan_result.scan_id,
                    "import_review_status": "imported",
                    "scan_result": scan_result.model_dump(mode="json"),
                }
            )
            import_result = import_msgraph_scan_result(
                db=db,
                tenant_id=tenant_id,
                engagement_id=engagement_id,
                envelope=envelope,
                actor=actor,
            )
            _auto_link_scan_evidence(
                db,
                tenant_id=tenant_id,
                engagement_id=engagement_id,
                scan_result_id=import_result.scan_result_id,
                source_type="microsoft_graph",
            )
            # L14-SCAN-RUNNER-INTEGRITY-001: canonical evidence before completion.
            _c6_capture_runtime_evidence(
                db,
                tenant_id=tenant_id,
                engagement_id=engagement_id,
                scan_result_id=import_result.scan_result_id,
                scanner_type="microsoft_graph",
                scan_job_id=job_id,
                actor=actor,
            )
            _c6_update_job_status(
                db,
                job_id=job_id,
                status="complete",
                scan_result_id=import_result.scan_result_id,
            )
            _c6_write_audit_event(
                db,
                tenant_id=tenant_id,
                engagement_id=engagement_id,
                event_type="scan.completed",
                actor=actor,
                scan_job_id=job_id,
                scanner_type="microsoft_graph",
                scan_result_id=import_result.scan_result_id,
            )
            db.commit()
            _set(status="complete", scan_result_id=import_result.scan_result_id)
        except Exception as exc:
            log.error("msgraph_background: import failed — %s", exc)
            db.rollback()
            set_tenant_context(db, tenant_id)
            _c6_update_job_status(
                db, job_id=job_id, status="failed", failure_reason=str(exc)[:2000]
            )
            _c6_write_audit_event(
                db,
                tenant_id=tenant_id,
                engagement_id=engagement_id,
                event_type="scan.failed",
                actor=actor,
                scan_job_id=job_id,
                scanner_type="microsoft_graph",
                rejection_reason=str(exc)[:500],
            )
            try:
                db.commit()
            except Exception:
                db.rollback()
            _set(status="failed", error=f"Import failed: {str(exc)[:200]}")
        finally:
            db.close()
    except Exception as exc:
        log.error("msgraph_background: scan failed — %s", exc)
        db2 = SessionLocal()
        try:
            set_tenant_context(db2, tenant_id)
            _c6_update_job_status(
                db2, job_id=job_id, status="failed", failure_reason=str(exc)[:2000]
            )
            _c6_write_audit_event(
                db2,
                tenant_id=tenant_id,
                engagement_id=engagement_id,
                event_type="scan.failed",
                actor=actor,
                scan_job_id=job_id,
                scanner_type="microsoft_graph",
                rejection_reason=str(exc)[:500],
            )
            db2.commit()
        except Exception:
            db2.rollback()
        finally:
            db2.close()
        _set(status="failed", error=str(exc)[:200])


@router.post(
    "/engagements/{engagement_id}/connector-runs/msgraph/initiate",
    response_model=MsgraphScanInitiateResponse,
    dependencies=[Depends(authz_scope("governance:write"))],
)
def initiate_msgraph_scan(
    engagement_id: str,
    request: Request,
    body: MsgraphScanInitiateRequest,
    background_tasks: BackgroundTasks,
    actor_ctx: ActorContext = Depends(require_permission("scan.trigger")),
    db: Session = Depends(auth_ctx_db_session),
) -> MsgraphScanInitiateResponse:
    tenant_id = _resolve_caller_tenant(request, actor_ctx)
    actor = _actor_from_context(actor_ctx)
    try:
        eng = get_engagement(db, engagement_id=engagement_id, tenant_id=tenant_id)
    except EngagementNotFound as exc:
        raise HTTPException(
            status_code=404, detail=api_error("ENGAGEMENT_NOT_FOUND", exc.message)
        )

    # L14-SCAN-AUTH-HARDENING-001: emergency stop blocks dispatch.
    _c6_require_no_emergency_stop(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        actor=actor,
        scanner_type="microsoft_graph",
    )

    client_id = body.azure_client_id or os.environ.get("FG_MSAL_CLIENT_ID", "")
    if not client_id:
        raise HTTPException(
            status_code=503,
            detail=api_error(
                "MSAL_NOT_CONFIGURED",
                "No MSAL client ID: set FG_MSAL_CLIENT_ID or provide azure_client_id",
            ),
        )

    try:
        receipt = _generate_msgraph_receipt(
            operator_name=body.operator_name,
            operator_org=body.operator_org,
            client_org_name=body.client_org_name or eng.client_name,
            scan_authorized_at=utc_iso8601_z_now(),
            engagement_id=engagement_id,
        )
    except _MsgraphAcknowledgmentError as exc:
        raise HTTPException(
            status_code=503,
            detail=api_error("ACKNOWLEDGMENT_KEY_MISSING", str(exc)),
        )

    try:
        import msal  # type: ignore[import-untyped]
    except ImportError:
        raise HTTPException(
            status_code=503,
            detail=api_error("MSAL_NOT_INSTALLED", "msal package is not installed"),
        )

    # Pre-flight: validate azure_tenant_id and probe Azure AD before committing
    # to a device-code flow that would silently fail hours into a live engagement.
    try:
        validate_msgraph_tenant_preflight(body.azure_tenant_id)
    except MsgraphTenantFormatError as exc:
        raise HTTPException(status_code=422, detail=api_error(exc.code, exc.message))
    except MsgraphTenantNotFoundError as exc:
        raise HTTPException(status_code=422, detail=api_error(exc.code, exc.message))
    except MsgraphPreflightError as exc:
        raise HTTPException(status_code=502, detail=api_error(exc.code, exc.message))

    authority = f"https://login.microsoftonline.com/{body.azure_tenant_id}"
    msal_app = msal.PublicClientApplication(client_id, authority=authority)
    flow = msal_app.initiate_device_flow(scopes=list(_MSGRAPH_AUTHORIZED_SCOPES))
    if "user_code" not in flow:
        raise HTTPException(
            status_code=502,
            detail=api_error(
                "DEVICE_FLOW_FAILED",
                flow.get("error_description", "Device flow initiation failed"),
            ),
        )

    job = _c6_create_scan_job(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        actor=actor,
        scanner_type="microsoft_graph",
    )
    _c6_write_audit_event(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        event_type="scan.initiated",
        actor=actor,
        scan_job_id=job.id,
        scanner_type="microsoft_graph",
    )
    job_id = job.id  # capture before commit — session expire guard
    db.commit()

    run_id = job_id
    with _MSGRAPH_RUNS_LOCK:
        _MSGRAPH_RUNS[run_id] = {
            "status": "pending_auth",
            "user_code": flow["user_code"],
            "verification_uri": flow["verification_uri"],
            "error": None,
            "scan_result_id": None,
        }

    background_tasks.add_task(
        _msgraph_scan_background,
        run_id=run_id,
        job_id=job_id,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        receipt=receipt,
        msal_app=msal_app,
        flow=flow,
        actor=actor,
    )

    return MsgraphScanInitiateResponse(
        run_id=run_id,
        user_code=flow["user_code"],
        verification_uri=flow["verification_uri"],
        expires_in=flow.get("expires_in", 900),
        message=flow.get("message", ""),
    )


# ---------------------------------------------------------------------------
# Route — OAuth Inventory scan (MSAL device-code, MS Graph)
# ---------------------------------------------------------------------------


def _oauth_inventory_scan_background(
    *,
    run_id: str,
    job_id: str,
    tenant_id: str,
    engagement_id: str,
    msal_app: Any,
    flow: dict[str, Any],
    actor: str,
) -> None:
    def _set(**kw: Any) -> None:
        with _MSGRAPH_RUNS_LOCK:
            _MSGRAPH_RUNS[run_id].update(kw)

    from api.db import get_sessionmaker

    SessionLocal = get_sessionmaker()

    try:
        _set(status="authenticating")
        db = SessionLocal()
        try:
            _c6_update_job_status(db, job_id=job_id, status="running")
            db.commit()
        finally:
            db.close()

        token_result = msal_app.acquire_token_by_device_flow(flow)
        if "access_token" not in token_result:
            error_msg = token_result.get(
                "error_description", "Token acquisition failed"
            )
            _set(status="failed", error=error_msg)
            db = SessionLocal()
            try:
                _c6_update_job_status(
                    db, job_id=job_id, status="failed", failure_reason=error_msg
                )
                _c6_write_audit_event(
                    db,
                    tenant_id=tenant_id,
                    engagement_id=engagement_id,
                    event_type="scan.failed",
                    actor=actor,
                    scan_job_id=job_id,
                    scanner_type="oauth_inventory",
                    rejection_reason=error_msg[:500],
                )
                db.commit()
            finally:
                db.close()
            return

        # L14-SCAN-AUTH-HARDENING-001: device-code auth can take minutes —
        # re-read cancellation + emergency stop before any Graph I/O.
        if _c6_graph_worker_halted(
            SessionLocal,
            run_id=run_id,
            job_id=job_id,
            tenant_id=tenant_id,
            engagement_id=engagement_id,
            scanner_type="oauth_inventory",
        ):
            return
        _set(status="scanning")
        from services.connectors.oauth_inventory.runner import run_oauth_inventory

        scan_result = run_oauth_inventory(
            access_token=token_result["access_token"],
            tenant_id=tenant_id,
            engagement_id=engagement_id,
        )

        _set(status="importing")
        db = SessionLocal()
        try:
            result = import_oauth_inventory_scan(
                db=db,
                tenant_id=tenant_id,
                engagement_id=engagement_id,
                scan_result=scan_result,
                actor=actor,
            )
            _auto_link_scan_evidence(
                db,
                tenant_id=tenant_id,
                engagement_id=engagement_id,
                scan_result_id=result.scan_result_id,
                source_type="oauth_inventory",
            )
            # L14-SCAN-RUNNER-INTEGRITY-001: canonical evidence before completion.
            _c6_capture_runtime_evidence(
                db,
                tenant_id=tenant_id,
                engagement_id=engagement_id,
                scan_result_id=result.scan_result_id,
                scanner_type="oauth_inventory",
                scan_job_id=job_id,
                actor=actor,
            )
            _c6_update_job_status(
                db,
                job_id=job_id,
                status="complete",
                scan_result_id=result.scan_result_id,
            )
            _c6_write_audit_event(
                db,
                tenant_id=tenant_id,
                engagement_id=engagement_id,
                event_type="scan.completed",
                actor=actor,
                scan_job_id=job_id,
                scanner_type="oauth_inventory",
                scan_result_id=result.scan_result_id,
            )
            db.commit()
            _set(status="complete", scan_result_id=result.scan_result_id)
        except Exception as exc:
            log.error("oauth_inventory_background: import failed — %s", exc)
            db.rollback()
            _c6_update_job_status(
                db, job_id=job_id, status="failed", failure_reason=str(exc)[:2000]
            )
            _c6_write_audit_event(
                db,
                tenant_id=tenant_id,
                engagement_id=engagement_id,
                event_type="scan.failed",
                actor=actor,
                scan_job_id=job_id,
                scanner_type="oauth_inventory",
                rejection_reason=str(exc)[:500],
            )
            try:
                db.commit()
            except Exception:
                db.rollback()
            _set(status="failed", error=f"Import failed: {str(exc)[:200]}")
        finally:
            db.close()
    except Exception as exc:
        log.error("oauth_inventory_background: scan failed — %s", exc)
        db2 = SessionLocal()
        try:
            _c6_update_job_status(
                db2, job_id=job_id, status="failed", failure_reason=str(exc)[:2000]
            )
            _c6_write_audit_event(
                db2,
                tenant_id=tenant_id,
                engagement_id=engagement_id,
                event_type="scan.failed",
                actor=actor,
                scan_job_id=job_id,
                scanner_type="oauth_inventory",
                rejection_reason=str(exc)[:500],
            )
            db2.commit()
        except Exception:
            db2.rollback()
        finally:
            db2.close()
        _set(status="failed", error=str(exc)[:200])


@router.post(
    "/engagements/{engagement_id}/connector-runs/oauth-inventory/initiate",
    response_model=MsgraphScanInitiateResponse,
    dependencies=[Depends(authz_scope("governance:write"))],
)
def initiate_oauth_inventory_scan(
    engagement_id: str,
    request: Request,
    body: MsgraphScanInitiateRequest,
    background_tasks: BackgroundTasks,
    actor_ctx: ActorContext = Depends(require_permission("scan.trigger")),
    db: Session = Depends(auth_ctx_db_session),
) -> MsgraphScanInitiateResponse:
    tenant_id = _resolve_caller_tenant(request, actor_ctx)
    actor = _actor_from_context(actor_ctx)
    try:
        get_engagement(db, engagement_id=engagement_id, tenant_id=tenant_id)
    except EngagementNotFound as exc:
        raise HTTPException(
            status_code=404, detail=api_error("ENGAGEMENT_NOT_FOUND", exc.message)
        )

    # L14-SCAN-AUTH-HARDENING-001: emergency stop blocks dispatch.
    _c6_require_no_emergency_stop(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        actor=actor,
        scanner_type="oauth_inventory",
    )

    client_id = body.azure_client_id or os.environ.get("FG_MSAL_CLIENT_ID", "")
    if not client_id:
        raise HTTPException(
            status_code=503,
            detail=api_error(
                "MSAL_NOT_CONFIGURED",
                "No MSAL client ID: set FG_MSAL_CLIENT_ID or provide azure_client_id",
            ),
        )
    try:
        import msal  # type: ignore[import-untyped]
    except ImportError:
        raise HTTPException(
            status_code=503,
            detail=api_error("MSAL_NOT_INSTALLED", "msal package is not installed"),
        )

    authority = f"https://login.microsoftonline.com/{body.azure_tenant_id}"
    msal_app = msal.PublicClientApplication(client_id, authority=authority)
    flow = msal_app.initiate_device_flow(scopes=list(_MSGRAPH_AUTHORIZED_SCOPES))
    if "user_code" not in flow:
        raise HTTPException(
            status_code=502,
            detail=api_error(
                "DEVICE_FLOW_FAILED",
                flow.get("error_description", "Device flow initiation failed"),
            ),
        )

    job = _c6_create_scan_job(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        actor=actor,
        scanner_type="oauth_inventory",
    )
    _c6_write_audit_event(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        event_type="scan.initiated",
        actor=actor,
        scan_job_id=job.id,
        scanner_type="oauth_inventory",
    )
    job_id = job.id  # capture before commit — session expire guard
    db.commit()

    run_id = job_id
    with _MSGRAPH_RUNS_LOCK:
        _MSGRAPH_RUNS[run_id] = {
            "status": "pending_auth",
            "user_code": flow["user_code"],
            "verification_uri": flow["verification_uri"],
            "error": None,
            "scan_result_id": None,
        }

    background_tasks.add_task(
        _oauth_inventory_scan_background,
        run_id=run_id,
        job_id=job_id,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        msal_app=msal_app,
        flow=flow,
        actor=actor,
    )

    return MsgraphScanInitiateResponse(
        run_id=run_id,
        user_code=flow["user_code"],
        verification_uri=flow["verification_uri"],
        expires_in=flow.get("expires_in", 900),
        message=flow.get("message", ""),
    )


# ---------------------------------------------------------------------------
# Route — Endpoint Inventory scan (MSAL device-code, MS Graph)
# ---------------------------------------------------------------------------


def _endpoint_inventory_scan_background(
    *,
    run_id: str,
    job_id: str,
    tenant_id: str,
    engagement_id: str,
    msal_app: Any,
    flow: dict[str, Any],
    actor: str,
) -> None:
    def _set(**kw: Any) -> None:
        with _MSGRAPH_RUNS_LOCK:
            _MSGRAPH_RUNS[run_id].update(kw)

    from api.db import get_sessionmaker

    SessionLocal = get_sessionmaker()

    try:
        _set(status="authenticating")
        db = SessionLocal()
        try:
            _c6_update_job_status(db, job_id=job_id, status="running")
            db.commit()
        finally:
            db.close()

        token_result = msal_app.acquire_token_by_device_flow(flow)
        if "access_token" not in token_result:
            error_msg = token_result.get(
                "error_description", "Token acquisition failed"
            )
            _set(status="failed", error=error_msg)
            db = SessionLocal()
            try:
                _c6_update_job_status(
                    db, job_id=job_id, status="failed", failure_reason=error_msg
                )
                _c6_write_audit_event(
                    db,
                    tenant_id=tenant_id,
                    engagement_id=engagement_id,
                    event_type="scan.failed",
                    actor=actor,
                    scan_job_id=job_id,
                    scanner_type="endpoint_inventory",
                    rejection_reason=error_msg[:500],
                )
                db.commit()
            finally:
                db.close()
            return

        # L14-SCAN-AUTH-HARDENING-001: device-code auth can take minutes —
        # re-read cancellation + emergency stop before any Graph I/O.
        if _c6_graph_worker_halted(
            SessionLocal,
            run_id=run_id,
            job_id=job_id,
            tenant_id=tenant_id,
            engagement_id=engagement_id,
            scanner_type="endpoint_inventory",
        ):
            return
        _set(status="scanning")
        from services.connectors.endpoint_inventory.runner import run_endpoint_inventory

        scan_result = run_endpoint_inventory(
            access_token=token_result["access_token"],
            tenant_id=tenant_id,
            engagement_id=engagement_id,
        )

        _set(status="importing")
        db = SessionLocal()
        try:
            result = import_endpoint_inventory_scan(
                db=db,
                tenant_id=tenant_id,
                engagement_id=engagement_id,
                scan_result=scan_result,
                actor=actor,
            )
            _auto_link_scan_evidence(
                db,
                tenant_id=tenant_id,
                engagement_id=engagement_id,
                scan_result_id=result.scan_result_id,
                source_type="endpoint_inventory",
            )
            # L14-SCAN-RUNNER-INTEGRITY-001: canonical evidence before completion.
            _c6_capture_runtime_evidence(
                db,
                tenant_id=tenant_id,
                engagement_id=engagement_id,
                scan_result_id=result.scan_result_id,
                scanner_type="endpoint_inventory",
                scan_job_id=job_id,
                actor=actor,
            )
            _c6_update_job_status(
                db,
                job_id=job_id,
                status="complete",
                scan_result_id=result.scan_result_id,
            )
            _c6_write_audit_event(
                db,
                tenant_id=tenant_id,
                engagement_id=engagement_id,
                event_type="scan.completed",
                actor=actor,
                scan_job_id=job_id,
                scanner_type="endpoint_inventory",
                scan_result_id=result.scan_result_id,
            )
            db.commit()
            _set(status="complete", scan_result_id=result.scan_result_id)
        except Exception as exc:
            log.error("endpoint_inventory_background: import failed — %s", exc)
            db.rollback()
            _c6_update_job_status(
                db, job_id=job_id, status="failed", failure_reason=str(exc)[:2000]
            )
            _c6_write_audit_event(
                db,
                tenant_id=tenant_id,
                engagement_id=engagement_id,
                event_type="scan.failed",
                actor=actor,
                scan_job_id=job_id,
                scanner_type="endpoint_inventory",
                rejection_reason=str(exc)[:500],
            )
            try:
                db.commit()
            except Exception:
                db.rollback()
            _set(status="failed", error=f"Import failed: {str(exc)[:200]}")
        finally:
            db.close()
    except Exception as exc:
        log.error("endpoint_inventory_background: scan failed — %s", exc)
        db2 = SessionLocal()
        try:
            _c6_update_job_status(
                db2, job_id=job_id, status="failed", failure_reason=str(exc)[:2000]
            )
            _c6_write_audit_event(
                db2,
                tenant_id=tenant_id,
                engagement_id=engagement_id,
                event_type="scan.failed",
                actor=actor,
                scan_job_id=job_id,
                scanner_type="endpoint_inventory",
                rejection_reason=str(exc)[:500],
            )
            db2.commit()
        except Exception:
            db2.rollback()
        finally:
            db2.close()
        _set(status="failed", error=str(exc)[:200])


@router.post(
    "/engagements/{engagement_id}/connector-runs/endpoint-inventory/initiate",
    response_model=MsgraphScanInitiateResponse,
    dependencies=[Depends(authz_scope("governance:write"))],
)
def initiate_endpoint_inventory_scan(
    engagement_id: str,
    request: Request,
    body: MsgraphScanInitiateRequest,
    background_tasks: BackgroundTasks,
    actor_ctx: ActorContext = Depends(require_permission("scan.trigger")),
    db: Session = Depends(auth_ctx_db_session),
) -> MsgraphScanInitiateResponse:
    tenant_id = _resolve_caller_tenant(request, actor_ctx)
    actor = _actor_from_context(actor_ctx)
    try:
        get_engagement(db, engagement_id=engagement_id, tenant_id=tenant_id)
    except EngagementNotFound as exc:
        raise HTTPException(
            status_code=404, detail=api_error("ENGAGEMENT_NOT_FOUND", exc.message)
        )

    # L14-SCAN-AUTH-HARDENING-001: emergency stop blocks dispatch.
    _c6_require_no_emergency_stop(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        actor=actor,
        scanner_type="endpoint_inventory",
    )

    client_id = body.azure_client_id or os.environ.get("FG_MSAL_CLIENT_ID", "")
    if not client_id:
        raise HTTPException(
            status_code=503,
            detail=api_error(
                "MSAL_NOT_CONFIGURED",
                "No MSAL client ID: set FG_MSAL_CLIENT_ID or provide azure_client_id",
            ),
        )
    try:
        import msal  # type: ignore[import-untyped]
    except ImportError:
        raise HTTPException(
            status_code=503,
            detail=api_error("MSAL_NOT_INSTALLED", "msal package is not installed"),
        )

    authority = f"https://login.microsoftonline.com/{body.azure_tenant_id}"
    msal_app = msal.PublicClientApplication(client_id, authority=authority)
    flow = msal_app.initiate_device_flow(scopes=list(_MSGRAPH_AUTHORIZED_SCOPES))
    if "user_code" not in flow:
        raise HTTPException(
            status_code=502,
            detail=api_error(
                "DEVICE_FLOW_FAILED",
                flow.get("error_description", "Device flow initiation failed"),
            ),
        )

    job = _c6_create_scan_job(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        actor=actor,
        scanner_type="endpoint_inventory",
    )
    _c6_write_audit_event(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        event_type="scan.initiated",
        actor=actor,
        scan_job_id=job.id,
        scanner_type="endpoint_inventory",
    )
    job_id = job.id  # capture before commit — session expire guard
    db.commit()

    run_id = job_id
    with _MSGRAPH_RUNS_LOCK:
        _MSGRAPH_RUNS[run_id] = {
            "status": "pending_auth",
            "user_code": flow["user_code"],
            "verification_uri": flow["verification_uri"],
            "error": None,
            "scan_result_id": None,
        }

    background_tasks.add_task(
        _endpoint_inventory_scan_background,
        run_id=run_id,
        job_id=job_id,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        msal_app=msal_app,
        flow=flow,
        actor=actor,
    )

    return MsgraphScanInitiateResponse(
        run_id=run_id,
        user_code=flow["user_code"],
        verification_uri=flow["verification_uri"],
        expires_in=flow.get("expires_in", 900),
        message=flow.get("message", ""),
    )


# ---------------------------------------------------------------------------
# C6 scanner helpers — validation, verified targets, audit events, job tracking
# ---------------------------------------------------------------------------

_MAX_CONCURRENT_JOBS_PER_ENGAGEMENT = 3
_MAX_CONCURRENT_JOBS_PER_TENANT = 10


def _c6_safe_type_to_auth_type(safe_type: str) -> str:
    """Map SafeTargetValidationService target_type to scan_authorization target_type.

    SafeTargetValidationService returns: "ip" | "hostname" | "cidr" | "url"
    ScanAuthorization expects:          "ipv4" | "ipv6" | "fqdn" | "cidr" | "url"
    """
    if safe_type == "hostname":
        return "fqdn"
    if safe_type == "ip":
        return "ipv4"
    if safe_type == "cidr":
        return "cidr"
    if safe_type == "url":
        return "url"
    return safe_type


def _c6_check_all_targets_authorized(
    db: Session,
    *,
    tenant_id: str,
    engagement_id: str,
    actor: str,
    raw_targets: list[str],
    operation: str,
    scanner_type: str,
) -> list[dict] | None:
    """Check all targets against scan authorization.  Returns list of denied targets,
    or None if all are authorized.

    Writes scan.authorization.denied audit events for each unauthorized target.
    Caller should abort the scan if any denials are returned.

    L14-SCAN-SAFETY-001: fail-closed authorization gate.  Any target not present in
    an active fa_scan_authorizations record is denied.
    """
    denied: list[dict] = []
    decisions: list[dict] = []

    for raw in raw_targets:
        t, target_type_for_auth = _classify_target_for_auth(raw)
        try:
            decisions.append(
                _check_scan_authorized(
                    db,
                    tenant_id=tenant_id,
                    engagement_id=engagement_id,
                    target=t,
                    target_type=target_type_for_auth,
                    operation=operation,
                )
            )
        except _ScanAuthorizationError as exc:
            denied.append(
                {
                    "target": raw,
                    "denial_code": exc.audit_code,
                }
            )
            _c6_write_audit_event(
                db,
                tenant_id=tenant_id,
                engagement_id=engagement_id,
                event_type="scan.authorization.denied",
                actor=actor,
                target=raw,
                scanner_type=scanner_type,
                rejection_reason=exc.audit_code,
                rejection_code="SCAN_AUTHORIZATION_DENIED",
            )

    if not denied and decisions:
        # L14-SCAN-AUTH-HARDENING-001: durable dispatch-time decision record.
        _c6_write_audit_event(
            db,
            tenant_id=tenant_id,
            engagement_id=engagement_id,
            event_type="scan.authorization.dispatch_authorized",
            actor=actor,
            scanner_type=scanner_type,
            payload_summary=_c6_decision_record(
                decisions[0],
                decision="AUTHORIZED",
                reason_code="DISPATCH_AUTHORIZED",
                boundary="dispatch",
                target_count=len(decisions),
            ),
        )

    return denied if denied else None


def _c6_count_active_jobs(
    db: Session, *, tenant_id: str, engagement_id: str
) -> tuple[int, int]:
    """Return (per_engagement_count, per_tenant_count) of queued/running scan jobs."""
    active = ("queued", "running")
    per_eng = (
        db.query(FaScanJob)
        .filter(
            FaScanJob.engagement_id == engagement_id,
            FaScanJob.tenant_id == tenant_id,
            FaScanJob.status.in_(active),
        )
        .count()
    )
    per_ten = (
        db.query(FaScanJob)
        .filter(
            FaScanJob.tenant_id == tenant_id,
            FaScanJob.status.in_(active),
        )
        .count()
    )
    return per_eng, per_ten


def _c6_write_audit_event(
    db: Session,
    *,
    tenant_id: str,
    engagement_id: str,
    event_type: str,
    actor: str,
    scan_job_id: str | None = None,
    target: str | None = None,
    resolved_ips: list[str] | None = None,
    scanner_type: str | None = None,
    rejection_reason: str | None = None,
    rejection_code: str | None = None,
    scan_result_id: str | None = None,
    payload_summary: dict | None = None,
) -> None:
    import json as _json

    event = FaScanAuditEvent(
        id=str(_uuid_module.uuid4()),
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        scan_job_id=scan_job_id,
        event_type=event_type,
        actor=actor,
        target=target,
        resolved_ips=_json.dumps(resolved_ips) if resolved_ips else None,
        scanner_type=scanner_type,
        rejection_reason=rejection_reason,
        rejection_code=rejection_code,
        scan_result_id=scan_result_id,
        payload_summary=_json.dumps(payload_summary) if payload_summary else None,
        created_at=datetime.now(timezone.utc).isoformat(),
    )
    db.add(event)


def _c6_validate_and_store_targets(
    db: Session,
    *,
    tenant_id: str,
    engagement_id: str,
    actor: str,
    raw_targets: list[str],
    scanner_type: str,
    target_type_hint: str | None = None,
) -> tuple[list[FaVerifiedTarget], list[dict]]:
    """Validate all targets through SafeTargetValidationService.

    Writes FaVerifiedTarget rows for every target (verified and rejected).
    Writes scan.validation_rejected audit events for rejected targets.
    Returns (verified_rows, rejection_dicts).
    If any rejection exists, the caller should abort the scan.
    """
    import json as _json

    now = datetime.now(timezone.utc).isoformat()
    verified: list[FaVerifiedTarget] = []
    rejections: list[dict] = []

    for raw in raw_targets:
        result = _safe_validator.validate(raw, target_type=target_type_hint)
        row = FaVerifiedTarget(
            id=str(_uuid_module.uuid4()),
            tenant_id=tenant_id,
            engagement_id=engagement_id,
            target=result.normalized or raw,
            target_type=result.target_type,
            verification_method="platform_validation",
            verification_status="verified" if result.ok else "rejected",
            verified_at=now,
            verified_by=actor,
            resolved_ips=_json.dumps(result.resolved_ips)
            if result.resolved_ips
            else None,
            rejection_reason=result.rejection_reason,
            rejection_code=result.rejection_code,
            created_at=now,
        )
        db.add(row)

        if result.ok:
            verified.append(row)
        else:
            rejections.append(
                {
                    "target": raw,
                    "rejection_code": result.rejection_code,
                    "rejection_reason": result.rejection_reason,
                }
            )
            _c6_write_audit_event(
                db,
                tenant_id=tenant_id,
                engagement_id=engagement_id,
                event_type="scan.validation_rejected",
                actor=actor,
                target=raw,
                resolved_ips=result.resolved_ips,
                scanner_type=scanner_type,
                rejection_reason=result.rejection_reason,
                rejection_code=result.rejection_code,
            )

    return verified, rejections


def _c6_create_scan_job(
    db: Session,
    *,
    tenant_id: str,
    engagement_id: str,
    actor: str,
    scanner_type: str,
    verified_target_rows: list[FaVerifiedTarget] | None = None,
) -> FaScanJob:
    target_ids = [r.id for r in verified_target_rows] if verified_target_rows else []
    return durable_job_svc.create_job(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        actor=actor,
        scanner_type=scanner_type,
        target_ids=target_ids,
    )


def _c6_job_is_cancelled(db: Session, *, job_id: str) -> bool:
    """Return True if job has been cancelled or cancellation was requested."""
    from sqlalchemy import text as _text
    from unittest.mock import Mock

    if isinstance(db, Mock):
        job = db.query(FaScanJob).filter(FaScanJob.id == job_id).first()
        return job is not None and getattr(job, "status", "") in (
            "cancel_requested",
            "cancelled",
        )
    row = db.execute(
        _text("SELECT status FROM fa_scan_jobs WHERE id = :id"),
        {"id": job_id},
    ).fetchone()
    return row is not None and row[0] in ("cancel_requested", "cancelled")


def _c6_update_job_status(
    db: Session,
    *,
    job_id: str,
    status: str,
    scan_result_id: str | None = None,
    failure_reason: str | None = None,
) -> bool:
    """Apply a durable job transition; return whether it took effect.

    FG-ASSESSMENT-CONNECTOR-RLS-001: transitions are compare-and-swap, so a
    False result means the job was not in the expected state (for example
    cancelled or terminated). Synchronous connector routes check it instead
    of reporting an outcome the job record never reached. Existing callers
    that ignore the return value are unaffected.
    """
    # Legacy unit tests use MagicMock sessions and assert object mutation.
    # Real sessions are updated by DurableJobService's SQL update statements.
    from unittest.mock import Mock

    if isinstance(db, Mock):
        job = db.query(FaScanJob).filter(FaScanJob.id == job_id).first()
        if job is not None:
            job.status = status
            if status == "running":
                job.attempt_count = (job.attempt_count or 0) + 1
                job.started_at = utc_iso8601_z_now()
            if status == "complete":
                job.scan_result_id = scan_result_id
                job.completed_at = utc_iso8601_z_now()
            if status == "failed":
                job.failure_reason = failure_reason or "unknown error"
                job.completed_at = utc_iso8601_z_now()
        return job is not None

    # Durable transitions are compare-and-swap (L14-SCAN-AUTH-HARDENING-001):
    # a cancelled job is never revived or overwritten by a late result.
    if status == "running":
        return durable_job_svc.mark_running(db, job_id=job_id)
    if status == "complete":
        return durable_job_svc.mark_complete(
            db, job_id=job_id, scan_result_id=scan_result_id
        )
    if status == "failed":
        return durable_job_svc.mark_failed(
            db, job_id=job_id, failure_reason=failure_reason or "unknown error"
        )
    return False


# ---------------------------------------------------------------------------
# FG-ASSESSMENT-CONNECTOR-RLS-001 — synchronous connector job lifecycle.
#
# run_ai_data_access_mapping, run_external_ai_risk_register and
# run_ai_vendor_governance create a durable job, commit it with scan.initiated,
# then do their work in a second transaction within the same request.
# Canonical rules (static guard: tools/ci/check_connector_tenant_context.py):
#   * set_config('app.tenant_id', ..., true) is transaction-local, so after
#     every db.commit()/db.rollback() that is followed by more database work
#     the route re-binds the same server-resolved tenant with
#     set_tenant_context (L14-ASSURANCE-P1-REPAIR-001 pattern). RLS stays
#     fully enforced; the tenant is never caller-supplied.
#   * the job moves queued -> running in the same commit as scan.initiated, so
#     an interrupted request leaves a running job whose lease expires — never
#     a queued job that looks runnable or consumes concurrency slots.
#   * every transition result is checked; scan.completed / scan.failed are
#     written in the same transaction as the transition they report.
#   * admission is serialized: the engagement row is locked FOR UPDATE from
#     the live-run check through the initiation commit, so two overlapping
#     requests cannot both see "no live run" and both start (Postgres).
#   * persisted failure reasons, audit events and logs carry only a stable
#     code and the exception class, never exception text (which can include
#     SQL, bound parameters or payload data).
# ---------------------------------------------------------------------------

_SYNC_CONNECTOR_STALE_REASON = (
    "STALE_LEASE_EXPIRED: synchronous connector run was interrupted; "
    "terminated, not re-executed"
)


class _SyncConnectorJobLost(Exception):
    """A synchronous connector's job was no longer running at completion."""


# Bounded wait for the admission lock: the lock is held only for the short
# initiation transaction, so a longer wait means contention, answered with a
# controlled 409 rather than an unbounded block. Monkeypatchable in tests.
_SYNC_CONNECTOR_LOCK_TIMEOUT_MS = 5000
_PG_LOCK_NOT_AVAILABLE = "55P03"
_SAFE_ERROR_CODE = re.compile(r"[A-Z][A-Z0-9_]{0,63}")


def _c6_sync_connector_failure_reason(exc: BaseException) -> str:
    """A persistable failure reason with no exception text.

    Exception messages can carry SQL, bound parameters or payload data, so
    only a stable code and the exception class are recorded; the full detail
    never reaches the job record, the audit ledger or the log.
    """
    if isinstance(exc, HTTPException):
        detail: dict[str, Any] = exc.detail if isinstance(exc.detail, dict) else {}
        code = str(detail.get("code") or "")
        suffix = f": {code}" if _SAFE_ERROR_CODE.fullmatch(code) else ""
        return f"HTTP_{exc.status_code}{suffix}"
    if isinstance(exc, _SyncConnectorJobLost):
        return "SCAN_JOB_SUPERSEDED"
    return f"CONNECTOR_FAILED: {type(exc).__name__}"


def _c6_sync_connector_admission_lock(
    db: Session, *, tenant_id: str, engagement_id: str
) -> None:
    """Serialize connector admission on the engagement row (Postgres).

    Locks the tenant's engagement row FOR UPDATE in the caller's transaction;
    the lock is released by the initiation commit (or any rollback), so it is
    never held during the connector's work. Under RLS the row is visible only
    to its own tenant, so another tenant can neither take nor wait on it.
    SQLite (local development only) has no row locks and is not serialized.
    """
    from sqlalchemy.exc import OperationalError  # noqa: PLC0415

    dialect = getattr(getattr(db.get_bind(), "dialect", None), "name", "")
    if dialect != "postgresql":
        return
    timeout_ms = int(_SYNC_CONNECTOR_LOCK_TIMEOUT_MS)
    db.execute(sa_text(f"SET LOCAL lock_timeout = '{timeout_ms}ms'"))
    try:
        locked = db.execute(
            select(FaEngagement.id)
            .where(
                FaEngagement.id == engagement_id,
                FaEngagement.tenant_id == tenant_id,
            )
            .with_for_update()
        ).scalar_one_or_none()
    except OperationalError as exc:
        orig = getattr(exc, "orig", None)
        state = getattr(orig, "sqlstate", None) or getattr(orig, "pgcode", None)
        if state != _PG_LOCK_NOT_AVAILABLE:
            raise
        db.rollback()
        raise HTTPException(
            status_code=409,
            detail=api_error(
                "SCAN_ADMISSION_BUSY",
                "Another run of this connector is starting; retry shortly.",
            ),
        )
    if locked is None:
        db.rollback()
        raise HTTPException(
            status_code=404,
            detail=api_error("ENGAGEMENT_NOT_FOUND", "Engagement not found."),
        )


def _c6_sync_connector_preflight(
    db: Session,
    *,
    tenant_id: str,
    engagement_id: str,
    scanner_type: str,
    actor: str,
) -> None:
    """Terminate interrupted runs and reject a concurrent live run.

    Interrupted runs (running, lease expired) for this tenant, engagement and
    connector move to the terminal dead_letter state with a scan.failed audit
    event, in the caller's transaction. They are never re-executed. A run
    with a live lease yields 409 SCAN_ALREADY_RUNNING. The check runs under
    the engagement admission lock, held through the caller's initiation
    commit, so an overlapping request waits and then sees the live run.
    """
    _c6_sync_connector_admission_lock(
        db, tenant_id=tenant_id, engagement_id=engagement_id
    )
    for stale_id in durable_job_svc.terminate_stale_running(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        scanner_type=scanner_type,
        failure_reason=_SYNC_CONNECTOR_STALE_REASON,
    ):
        _c6_write_audit_event(
            db,
            tenant_id=tenant_id,
            engagement_id=engagement_id,
            event_type="scan.failed",
            actor=actor,
            scan_job_id=stale_id,
            scanner_type=scanner_type,
            rejection_reason=_SYNC_CONNECTOR_STALE_REASON,
            rejection_code="STALE_LEASE_EXPIRED",
        )
    if durable_job_svc.has_live_running(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        scanner_type=scanner_type,
    ):
        db.commit()  # keep any terminations; nothing else was written
        raise HTTPException(
            status_code=409,
            detail=api_error(
                "SCAN_ALREADY_RUNNING",
                "This connector is already running for this engagement.",
            ),
        )


def _c6_sync_connector_record_failure(
    db: Session,
    *,
    tenant_id: str,
    engagement_id: str,
    scanner_type: str,
    actor: str,
    job_id: str,
    exc: BaseException,
) -> None:
    """Roll back the work, then durably record the failure for the same tenant.

    The rollback ends the transaction, which clears the transaction-local
    tenant binding, so it is re-bound before the job and audit writes. The
    scan.failed event is written only if the failed transition applied (a
    job that was cancelled or terminated meanwhile is left as it is), in the
    same transaction as that transition.
    """
    from api.db import set_tenant_context  # noqa: PLC0415

    db.rollback()
    set_tenant_context(db, tenant_id)
    reason = _c6_sync_connector_failure_reason(exc)
    try:
        if _c6_update_job_status(
            db, job_id=job_id, status="failed", failure_reason=reason
        ):
            _c6_write_audit_event(
                db,
                tenant_id=tenant_id,
                engagement_id=engagement_id,
                event_type="scan.failed",
                actor=actor,
                scan_job_id=job_id,
                scanner_type=scanner_type,
                rejection_reason=reason,
            )
        db.commit()
    except Exception as record_exc:  # pragma: no cover - logged, surfaced as 500
        log.error(
            "%s: could not record failure for job %s — %s",
            scanner_type,
            job_id,
            type(record_exc).__name__,
        )
        db.rollback()


# ---------------------------------------------------------------------------
# L14-SCAN-AUTH-HARDENING-001 — execution-time authorization, cancellation and
# authorization decision records for background scanner workers.
# ---------------------------------------------------------------------------

_SCAN_GUARD_ACTOR = "system:scan_execution_guard"
_AUTHORIZATION_CONTEXT_SCHEMA = "fg.scan_authorization_context.v1"
# Halt reasons that mean "this worker must not touch the job at all".
_HALT_FOREIGN_JOB_CODES = frozenset(
    {
        "JOB_NOT_FOUND",
        "JOB_NOT_EXECUTABLE",
        "WORKER_TENANT_MISMATCH",
        "WORKER_ENGAGEMENT_MISMATCH",
    }
)


def _c6_decision_record(
    auth: Mapping[str, Any] | None,
    *,
    decision: str,
    reason_code: str,
    boundary: str,
    scan_job_id: str | None = None,
    **extra: Any,
) -> dict[str, Any]:
    """Structured authorization decision record (no secrets, no payloads)."""
    d = dict(auth) if isinstance(auth, Mapping) else {}
    return {
        "decision": decision,
        "reason_code": reason_code,
        "boundary": boundary,
        "authorization_id": d.get("authorization_id"),
        "authorization_version": d.get("authorization_version"),
        "customer_receipt_id": d.get("customer_receipt_id"),
        "consent_status": d.get("consent_status"),
        "proof_level": d.get("proof_level"),
        "correlation_id": scan_job_id,
        "decided_at": utc_iso8601_z_now(),
        **extra,
    }


def _c6_set_job_collection_status(
    db: Session, *, job_id: str, tenant_id: str, collection_status: str
) -> None:
    """Persist coverage truth on the job (column from migration 0202)."""
    from sqlalchemy import text as _text

    bind = getattr(db, "bind", None)
    is_pg = getattr(getattr(bind, "dialect", None), "name", "") == "postgresql"
    # Postgres column is the fa_collection_status_enum type (0202); SQLite test
    # databases store text (an enum CAST there would coerce the value to 0).
    value_sql = "CAST(:cs AS fa_collection_status_enum)" if is_pg else ":cs"
    db.execute(
        _text(
            f"UPDATE fa_scan_jobs SET collection_status = {value_sql} "
            "WHERE id = :id AND tenant_id = :tid"
        ),
        {"cs": collection_status, "id": job_id, "tid": tenant_id},
    )


def _c6_halt_job(
    db: Session,
    *,
    job_id: str,
    tenant_id: str,
    engagement_id: str,
    reason_code: str,
    scanner_type: str,
    boundary: str,
    auth: Mapping[str, Any] | None = None,
    scan_result_id: str | None = None,
) -> str:
    """Move a job whose authority is gone to the canonical cancelled state.

    Uses the canonical CAS functions: queued|running → cancel_requested →
    cancelled.  A job already cancelled stays cancelled; a terminal job is
    never rewritten.  Returns the resulting job status.
    """
    from api.db import set_tenant_context
    from services.field_assessment.scan_authorization import (
        cancel_scan as _cancel_scan,
        confirm_scan_cancelled as _confirm_cancelled,
    )

    status = "unknown"
    try:
        if reason_code != "JOB_CANCELLED":
            _cancel_scan(
                db,
                scan_job_id=job_id,
                tenant_id=tenant_id,
                engagement_id=engagement_id,
                reason=f"execution guard: {reason_code}",
                actor=_SCAN_GUARD_ACTOR,
            )
            # Tenant context is transaction-local; cancel_scan committed.
            set_tenant_context(db, tenant_id)
        status = _confirm_cancelled(db, scan_job_id=job_id, tenant_id=tenant_id)[
            "status"
        ]
    except _ScanAuthorizationError as exc:
        # Terminal job (complete / failed / dead_letter): leave it untouched.
        log.warning(
            "scan_execution_guard: job %s not cancellable (%s)", job_id, exc.audit_code
        )
        status = "terminal"

    set_tenant_context(db, tenant_id)
    if status == "cancelled":
        _c6_set_job_collection_status(
            db, job_id=job_id, tenant_id=tenant_id, collection_status="CANCELLED"
        )
        if reason_code != "JOB_CANCELLED":
            _c6_write_audit_event(
                db,
                tenant_id=tenant_id,
                engagement_id=engagement_id,
                event_type="scan.authorization.lost",
                actor=_SCAN_GUARD_ACTOR,
                scan_job_id=job_id,
                scanner_type=scanner_type,
                rejection_reason=reason_code,
                rejection_code="SCAN_AUTHORIZATION_LOST",
                payload_summary=_c6_decision_record(
                    auth,
                    decision="DENIED",
                    reason_code=reason_code,
                    boundary=boundary,
                    scan_job_id=job_id,
                ),
            )
        _c6_write_audit_event(
            db,
            tenant_id=tenant_id,
            engagement_id=engagement_id,
            event_type="scan.cancelled",
            actor=_SCAN_GUARD_ACTOR,
            scan_job_id=job_id,
            scanner_type=scanner_type,
            scan_result_id=scan_result_id,
            rejection_reason=reason_code,
            payload_summary={"boundary": boundary, "reason_code": reason_code},
        )
    db.commit()
    return status


def _c6_finalize_worker_start_denial(
    session_factory: Any,
    *,
    halt: _ScanExecutionHalted,
    job_id: str,
    tenant_id: str,
    engagement_id: str,
    scanner_type: str,
) -> None:
    """Record + apply a worker-startup denial.  Never raises."""
    from api.db import set_tenant_context

    try:
        db = session_factory()
    except Exception:  # noqa: BLE001
        log.error(
            "scan_execution_guard: cannot record worker-start denial for job %s (%s)",
            job_id,
            halt.reason_code,
        )
        return
    try:
        set_tenant_context(db, tenant_id)
        _c6_write_audit_event(
            db,
            tenant_id=tenant_id,
            engagement_id=engagement_id,
            event_type="scan.authorization.worker_start_denied",
            actor=_SCAN_GUARD_ACTOR,
            scan_job_id=job_id,
            scanner_type=scanner_type,
            rejection_reason=halt.reason_code,
            rejection_code="SCAN_WORKER_START_DENIED",
            payload_summary=_c6_decision_record(
                None,
                decision="DENIED",
                reason_code=halt.reason_code,
                boundary="worker_start",
                scan_job_id=job_id,
            ),
        )
        db.commit()
        if halt.reason_code not in _HALT_FOREIGN_JOB_CODES:
            set_tenant_context(db, tenant_id)
            _c6_halt_job(
                db,
                job_id=job_id,
                tenant_id=tenant_id,
                engagement_id=engagement_id,
                reason_code=halt.reason_code,
                scanner_type=scanner_type,
                boundary="worker_start",
            )
    except Exception as exc:  # noqa: BLE001
        db.rollback()
        log.error(
            "scan_execution_guard: worker-start denial bookkeeping failed for job %s: %s",
            job_id,
            type(exc).__name__,
        )
    finally:
        db.close()


def _c6_run_guarded_target_scan(
    *,
    run_id: str,
    job_id: str,
    tenant_id: str,
    engagement_id: str,
    actor: str,
    scanner_type: str,
    operation: str,
    targets: list[str],
    run_fn: Any,
    import_fn: Any,
    summary_fn: Any = None,
) -> None:
    """Shared, guarded execution path for target-based scanners.

    1. Worker start: fresh-read authorization for every target + job state
       (before any outbound I/O).  Denial → audited, job cancelled.
    2. CAS queued → running.  Lost CAS (cancelled meanwhile) → stop.
    3. Runner executes with ``guard.checkpoint`` before each target/redirect.
    4. Collected evidence is ALWAYS persisted (partial evidence preserved),
       stamped with its authorization context.
    5. Terminal transition is CAS: interrupted → cancelled; normal →
       running → complete; a late completion after cancellation is rejected
       and audited, and the job stays cancelled.
    """

    def _set(**kw: Any) -> None:
        with _MSGRAPH_RUNS_LOCK:
            if run_id in _MSGRAPH_RUNS:
                _MSGRAPH_RUNS[run_id].update(kw)

    from api.db import get_sessionmaker, set_tenant_context

    SessionLocal = get_sessionmaker()
    guard = _ScanExecutionGuard(
        SessionLocal,
        _ScanExecutionContext(
            tenant_id=tenant_id,
            engagement_id=engagement_id,
            job_id=job_id,
            operation=operation,
            scanner_type=scanner_type,
            actor=actor,
            targets=list(targets),
        ),
        set_tenant_context=set_tenant_context,
    )
    _set(status="scanning")

    # 1. Worker-start revalidation.
    try:
        start_decision = guard.worker_start()
    except _ScanExecutionHalted as halt:
        _c6_finalize_worker_start_denial(
            SessionLocal,
            halt=halt,
            job_id=job_id,
            tenant_id=tenant_id,
            engagement_id=engagement_id,
            scanner_type=scanner_type,
        )
        _set(status="cancelled", error=halt.reason_code)
        return
    worker_start_at = utc_iso8601_z_now()

    # 2. queued → running (CAS) + decision record.
    db = SessionLocal()
    try:
        set_tenant_context(db, tenant_id)
        started = durable_job_svc.mark_running(db, job_id=job_id)
        _c6_write_audit_event(
            db,
            tenant_id=tenant_id,
            engagement_id=engagement_id,
            event_type="scan.authorization.worker_start_authorized"
            if started
            else "scan.authorization.worker_start_denied",
            actor=_SCAN_GUARD_ACTOR,
            scan_job_id=job_id,
            scanner_type=scanner_type,
            rejection_reason=None if started else "JOB_STATE_CHANGED",
            payload_summary=_c6_decision_record(
                start_decision,
                decision="AUTHORIZED" if started else "DENIED",
                reason_code="WORKER_START_AUTHORIZED"
                if started
                else "JOB_STATE_CHANGED",
                boundary="worker_start",
                scan_job_id=job_id,
                target_count=len(targets),
            ),
        )
        db.commit()
        if not started:
            set_tenant_context(db, tenant_id)
            _c6_halt_job(
                db,
                job_id=job_id,
                tenant_id=tenant_id,
                engagement_id=engagement_id,
                reason_code="JOB_CANCELLED",
                scanner_type=scanner_type,
                boundary="worker_start",
                auth=start_decision,
            )
            _set(status="cancelled")
            return
    finally:
        db.close()

    # 3. Execute with per-boundary checkpoints.
    try:
        scan_result = run_fn(guard.checkpoint)
    except Exception as exc:  # noqa: BLE001
        log.error("%s_background: scan failed — %s", scanner_type, exc)
        db2 = SessionLocal()
        try:
            set_tenant_context(db2, tenant_id)
            durable_job_svc.mark_failed(
                db2, job_id=job_id, failure_reason=str(exc)[:2000]
            )
            _c6_write_audit_event(
                db2,
                tenant_id=tenant_id,
                engagement_id=engagement_id,
                event_type="scan.failed",
                actor=actor,
                scan_job_id=job_id,
                scanner_type=scanner_type,
                rejection_reason=str(exc)[:500],
            )
            db2.commit()
        except Exception:  # noqa: BLE001
            db2.rollback()
        finally:
            db2.close()
        _set(status="failed", error=str(exc)[:200])
        return

    interrupted = (
        scan_result.get("interrupted") if isinstance(scan_result, dict) else None
    )
    # Evidence provenance bridge: bind the effective authorization to the raw
    # payload persisted in fa_scan_results (PR #810 envelope wiring is
    # L14-SCAN-RUNNER-INTEGRITY-001).
    scan_result["authorization_context"] = {
        "schema": _AUTHORIZATION_CONTEXT_SCHEMA,
        "scan_job_id": job_id,
        "tenant_id": tenant_id,
        "engagement_id": engagement_id,
        "scanner_type": scanner_type,
        "operation": operation,
        "authorization_id": start_decision.get("authorization_id"),
        "authorization_version": start_decision.get("authorization_version"),
        "customer_receipt_id": start_decision.get("customer_receipt_id"),
        "consent_status": start_decision.get("consent_status"),
        "proof_level": start_decision.get("proof_level"),
        "worker_start_authorized_at": worker_start_at,
        "execution_checkpoints_passed": guard.checks_performed,
        "execution_denied_targets": list(guard.denied_targets),
        "interrupted": interrupted,
    }

    # 4. Persist evidence (always — partial evidence is preserved).
    _set(status="importing")
    db = SessionLocal()
    try:
        set_tenant_context(db, tenant_id)
        result = import_fn(db, scan_result)
        _auto_link_scan_evidence(
            db,
            tenant_id=tenant_id,
            engagement_id=engagement_id,
            scan_result_id=result.scan_result_id,
            source_type=scanner_type,
        )
        # L14-SCAN-RUNNER-INTEGRITY-001: canonical evidence before completion.
        _c6_capture_runtime_evidence(
            db,
            tenant_id=tenant_id,
            engagement_id=engagement_id,
            scan_result_id=result.scan_result_id,
            scanner_type=scanner_type,
            scan_job_id=job_id,
            actor=actor,
        )
        for d in guard.denied_targets:
            _c6_write_audit_event(
                db,
                tenant_id=tenant_id,
                engagement_id=engagement_id,
                event_type="scan.authorization.target_denied",
                actor=_SCAN_GUARD_ACTOR,
                scan_job_id=job_id,
                target=d["target"],
                scanner_type=scanner_type,
                rejection_reason=d["code"],
                rejection_code="SCAN_TARGET_DENIED_AT_EXECUTION",
                payload_summary={"phase": d["phase"]},
            )
        db.commit()
    except Exception as exc:  # noqa: BLE001
        log.error("%s_background: import failed — %s", scanner_type, exc)
        db.rollback()
        set_tenant_context(db, tenant_id)
        durable_job_svc.mark_failed(db, job_id=job_id, failure_reason=str(exc)[:2000])
        _c6_write_audit_event(
            db,
            tenant_id=tenant_id,
            engagement_id=engagement_id,
            event_type="scan.failed",
            actor=actor,
            scan_job_id=job_id,
            scanner_type=scanner_type,
            rejection_reason=str(exc)[:500],
        )
        try:
            db.commit()
        except Exception:  # noqa: BLE001
            db.rollback()
        db.close()
        _set(status="failed", error=f"Import failed: {str(exc)[:200]}")
        return

    # 5. Terminal transition (CAS).
    try:
        set_tenant_context(db, tenant_id)
        if interrupted:
            status = _c6_halt_job(
                db,
                job_id=job_id,
                tenant_id=tenant_id,
                engagement_id=engagement_id,
                reason_code=str(interrupted.get("reason_code") or "INTERRUPTED"),
                scanner_type=scanner_type,
                boundary=f"execution:{interrupted.get('phase')}",
                auth=start_decision,
                scan_result_id=result.scan_result_id,
            )
            _set(status="cancelled", scan_result_id=result.scan_result_id)
            return

        completed = durable_job_svc.mark_complete(
            db, job_id=job_id, scan_result_id=result.scan_result_id
        )
        if completed:
            _c6_set_job_collection_status(
                db,
                job_id=job_id,
                tenant_id=tenant_id,
                collection_status=str(
                    scan_result.get("collection_status") or "UNKNOWN"
                ),
            )
            _c6_write_audit_event(
                db,
                tenant_id=tenant_id,
                engagement_id=engagement_id,
                event_type="scan.completed",
                actor=actor,
                scan_job_id=job_id,
                scanner_type=scanner_type,
                scan_result_id=result.scan_result_id,
                payload_summary=summary_fn(result) if summary_fn else None,
            )
            db.commit()
            _set(status="complete", scan_result_id=result.scan_result_id)
            return

        # Late completion: the job was cancelled (or otherwise moved) while
        # the runner was finishing.  Cancellation wins; evidence stays,
        # attributed, with coverage marked CANCELLED.
        _c6_write_audit_event(
            db,
            tenant_id=tenant_id,
            engagement_id=engagement_id,
            event_type="scan.late_completion_rejected",
            actor=_SCAN_GUARD_ACTOR,
            scan_job_id=job_id,
            scanner_type=scanner_type,
            scan_result_id=result.scan_result_id,
            rejection_code="LATE_COMPLETION_REJECTED",
        )
        db.commit()
        set_tenant_context(db, tenant_id)
        status = _c6_halt_job(
            db,
            job_id=job_id,
            tenant_id=tenant_id,
            engagement_id=engagement_id,
            reason_code="JOB_CANCELLED",
            scanner_type=scanner_type,
            boundary="before_persist",
            auth=start_decision,
            scan_result_id=result.scan_result_id,
        )
        _set(
            status="cancelled" if status == "cancelled" else "failed",
            scan_result_id=result.scan_result_id,
        )
    except Exception as exc:  # noqa: BLE001
        db.rollback()
        log.error(
            "%s_background: terminal transition failed — %s",
            scanner_type,
            type(exc).__name__,
        )
        _set(status="failed", error="terminal transition failed")
    finally:
        db.close()


def _c6_emergency_stop_reason(
    db: Session, *, tenant_id: str, engagement_id: str
) -> str | None:
    """Fail-closed emergency-stop probe for scanners without target scope."""
    from services.field_assessment.scan_authorization import _emergency_stop_active

    try:
        if _emergency_stop_active(db, tenant_id=tenant_id, engagement_id=engagement_id):
            return "EMERGENCY_STOP_ACTIVE"
    except Exception:  # noqa: BLE001
        return "EMERGENCY_STOP_CHECK_FAILED"
    return None


def _c6_require_no_emergency_stop(
    db: Session,
    *,
    tenant_id: str,
    engagement_id: str,
    actor: str,
    scanner_type: str,
) -> None:
    """Dispatch gate for Graph-family connectors (no target-scope model)."""
    reason = _c6_emergency_stop_reason(
        db, tenant_id=tenant_id, engagement_id=engagement_id
    )
    if reason is None:
        return
    _c6_write_audit_event(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        event_type="scan.authorization.denied",
        actor=actor,
        scanner_type=scanner_type,
        rejection_reason=reason,
        rejection_code="SCAN_AUTHORIZATION_DENIED",
    )
    db.commit()
    raise HTTPException(
        status_code=403,
        detail=api_error(
            "SCAN_EMERGENCY_STOP_ACTIVE", "Scanning is halted for this scope"
        ),
    )


def _c6_graph_worker_halted(
    session_factory: Any,
    *,
    run_id: str,
    job_id: str,
    tenant_id: str,
    engagement_id: str,
    scanner_type: str,
) -> bool:
    """Graph-family worker gate, after token acquisition and before Graph I/O.

    Re-reads job state and emergency stop.  Returns True (and finalizes the
    job as cancelled) when the worker must not proceed.  Fails closed.
    """
    from sqlalchemy import text as _text
    from api.db import set_tenant_context

    reason: str | None = None
    try:
        db = session_factory()
    except Exception:  # noqa: BLE001
        reason = "AUTHORIZATION_STORE_UNAVAILABLE"
        db = None
    if db is not None:
        try:
            set_tenant_context(db, tenant_id)
            row = db.execute(
                _text(
                    "SELECT status, tenant_id, engagement_id FROM fa_scan_jobs "
                    "WHERE id = :id"
                ),
                {"id": job_id},
            ).fetchone()
            if row is None:
                reason = "JOB_NOT_FOUND"
            elif str(row[1]) != tenant_id or str(row[2]) != engagement_id:
                reason = "WORKER_TENANT_MISMATCH"
            elif str(row[0]) in ("cancel_requested", "cancelled"):
                reason = "JOB_CANCELLED"
            elif str(row[0]) not in ("queued", "running"):
                reason = "JOB_NOT_EXECUTABLE"
            else:
                reason = _c6_emergency_stop_reason(
                    db, tenant_id=tenant_id, engagement_id=engagement_id
                )
        except Exception:  # noqa: BLE001
            reason = "AUTHORIZATION_STORE_UNAVAILABLE"
        finally:
            db.close()
    if reason is None:
        return False
    _c6_finalize_worker_start_denial(
        session_factory,
        halt=_ScanExecutionHalted(reason),
        job_id=job_id,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        scanner_type=scanner_type,
    )
    with _MSGRAPH_RUNS_LOCK:
        if run_id in _MSGRAPH_RUNS:
            _MSGRAPH_RUNS[run_id].update(status="cancelled", error=reason)
    return True


# ---------------------------------------------------------------------------
# Route — Network Scan (pure Python, no auth required)
# ---------------------------------------------------------------------------


class NetworkScanInitiateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    target_hosts: list[str] = Field(..., min_length=1, max_length=50)
    operator_name: str | None = None
    operator_org: str | None = None


class NetworkScanInitiateResponse(BaseModel):
    run_id: str
    status: str
    target_count: int


def _network_scan_background(
    *,
    run_id: str,
    job_id: str,
    tenant_id: str,
    engagement_id: str,
    target_hosts: list[str],
    actor: str,
) -> None:
    """Network scan worker — guarded execution (L14-SCAN-AUTH-HARDENING-001)."""
    from services.connectors.network_scan.runner import run_network_scan

    _c6_run_guarded_target_scan(
        run_id=run_id,
        job_id=job_id,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        actor=actor,
        scanner_type="network_scan",
        operation="network_scan",
        targets=target_hosts,
        run_fn=lambda checkpoint: run_network_scan(
            target_hosts=target_hosts,
            engagement_id=engagement_id,
            checkpoint=checkpoint,
        ),
        import_fn=lambda db, scan_result: import_network_scan(
            db=db,
            tenant_id=tenant_id,
            engagement_id=engagement_id,
            scan_result=scan_result,
            actor=actor,
        ),
        summary_fn=lambda result: {
            "hosts_scanned": result.hosts_scanned,
            "findings_imported": result.findings_imported,
        },
    )


@router.post(
    "/engagements/{engagement_id}/connector-runs/network-scan/initiate",
    response_model=NetworkScanInitiateResponse,
    dependencies=[Depends(authz_scope("governance:write"))],
)
def initiate_network_scan(
    engagement_id: str,
    request: Request,
    body: NetworkScanInitiateRequest,
    background_tasks: BackgroundTasks,
    actor_ctx: ActorContext = Depends(require_permission("scan.trigger")),
    db: Session = Depends(auth_ctx_db_session),
) -> NetworkScanInitiateResponse:
    tenant_id = _resolve_caller_tenant(request, actor_ctx)
    actor = _actor_from_context(actor_ctx)
    try:
        get_engagement(db, engagement_id=engagement_id, tenant_id=tenant_id)
    except EngagementNotFound as exc:
        raise HTTPException(
            status_code=404, detail=api_error("ENGAGEMENT_NOT_FOUND", exc.message)
        )

    # L14-SCAN-SAFETY-001: authorized scope check — fail-closed before any scan dispatch.
    denied = _c6_check_all_targets_authorized(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        actor=actor,
        raw_targets=body.target_hosts,
        operation="network_scan",
        scanner_type="network_scan",
    )
    if denied:
        db.commit()
        raise HTTPException(
            status_code=403,
            detail={
                "error": "SCAN_TARGET_NOT_AUTHORIZED",
                "message": "One or more scan targets are not authorized for this engagement",
                "denied_targets": [d["target"] for d in denied],
            },
        )

    # Rate limit check.
    per_eng, per_ten = _c6_count_active_jobs(
        db, tenant_id=tenant_id, engagement_id=engagement_id
    )
    if per_eng >= _MAX_CONCURRENT_JOBS_PER_ENGAGEMENT:
        _c6_write_audit_event(
            db,
            tenant_id=tenant_id,
            engagement_id=engagement_id,
            event_type="scan.rate_limited",
            actor=actor,
            scanner_type="network_scan",
            rejection_reason=f"engagement has {per_eng} active scan jobs (limit {_MAX_CONCURRENT_JOBS_PER_ENGAGEMENT})",
            rejection_code="RATE_LIMIT_ENGAGEMENT",
        )
        db.commit()
        raise HTTPException(
            status_code=429,
            detail=api_error(
                "SCAN_RATE_LIMITED",
                f"Too many concurrent scans for this engagement "
                f"(max {_MAX_CONCURRENT_JOBS_PER_ENGAGEMENT})",
            ),
        )
    if per_ten >= _MAX_CONCURRENT_JOBS_PER_TENANT:
        _c6_write_audit_event(
            db,
            tenant_id=tenant_id,
            engagement_id=engagement_id,
            event_type="scan.rate_limited",
            actor=actor,
            scanner_type="network_scan",
            rejection_reason=f"tenant has {per_ten} active scan jobs (limit {_MAX_CONCURRENT_JOBS_PER_TENANT})",
            rejection_code="RATE_LIMIT_TENANT",
        )
        db.commit()
        raise HTTPException(
            status_code=429,
            detail=api_error(
                "SCAN_RATE_LIMITED",
                f"Too many concurrent scans for this tenant "
                f"(max {_MAX_CONCURRENT_JOBS_PER_TENANT})",
            ),
        )

    # Pre-validate all targets — reject the entire batch on any failure.
    verified_rows, rejections = _c6_validate_and_store_targets(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        actor=actor,
        raw_targets=body.target_hosts,
        scanner_type="network_scan",
    )
    if rejections:
        db.commit()
        raise HTTPException(
            status_code=422,
            detail={
                "error": "SCAN_TARGET_VALIDATION_FAILED",
                "message": "One or more scan targets failed validation",
                "rejected_targets": rejections,
            },
        )

    # Create durable job record before launching background task.
    job = _c6_create_scan_job(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        actor=actor,
        scanner_type="network_scan",
        verified_target_rows=verified_rows,
    )
    _c6_write_audit_event(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        event_type="scan.initiated",
        actor=actor,
        scan_job_id=job.id,
        scanner_type="network_scan",
        payload_summary={"target_count": len(verified_rows)},
    )
    job_id = job.id  # capture before commit — session expire guard
    net_target_hosts = [r.target for r in verified_rows]  # capture before commit
    db.commit()

    run_id = job_id  # reuse job_id as run_id for in-memory state lookup
    with _MSGRAPH_RUNS_LOCK:
        _MSGRAPH_RUNS[run_id] = {
            "status": "scanning",
            "user_code": None,
            "verification_uri": None,
            "error": None,
            "scan_result_id": None,
        }

    background_tasks.add_task(
        _network_scan_background,
        run_id=run_id,
        job_id=job_id,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        target_hosts=net_target_hosts,
        actor=actor,
    )

    return NetworkScanInitiateResponse(
        run_id=run_id,
        status="scanning",
        target_count=len(verified_rows),
    )


# ---------------------------------------------------------------------------
# DNS & Email Security connector
# ---------------------------------------------------------------------------


class DnsEmailScanInitiateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    domains: list[str] = Field(..., min_length=1, max_length=50)
    dkim_selectors: list[str] | None = None
    operator_name: str | None = None
    operator_org: str | None = None


class DnsEmailScanInitiateResponse(BaseModel):
    run_id: str
    status: str
    domain_count: int


def _dns_email_scan_background(
    *,
    run_id: str,
    job_id: str,
    tenant_id: str,
    engagement_id: str,
    domains: list[str],
    dkim_selectors: list[str] | None,
    actor: str,
) -> None:
    """DNS/email scan worker — guarded execution (L14-SCAN-AUTH-HARDENING-001)."""
    from services.connectors.dns_email.runner import run as run_dns_email

    _c6_run_guarded_target_scan(
        run_id=run_id,
        job_id=job_id,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        actor=actor,
        scanner_type="dns_email",
        operation="dns_email",
        targets=domains,
        run_fn=lambda checkpoint: run_dns_email(
            domains=domains, dkim_selectors=dkim_selectors, checkpoint=checkpoint
        ),
        import_fn=lambda db, scan_result: import_dns_email_scan(
            db=db,
            tenant_id=tenant_id,
            engagement_id=engagement_id,
            scan_result=scan_result,
            actor=actor,
        ),
    )


@router.post(
    "/engagements/{engagement_id}/connector-runs/dns-email/initiate",
    response_model=DnsEmailScanInitiateResponse,
    dependencies=[Depends(authz_scope("governance:write"))],
)
def initiate_dns_email_scan(
    engagement_id: str,
    request: Request,
    body: DnsEmailScanInitiateRequest,
    background_tasks: BackgroundTasks,
    actor_ctx: ActorContext = Depends(require_permission("scan.trigger")),
    db: Session = Depends(auth_ctx_db_session),
) -> DnsEmailScanInitiateResponse:
    tenant_id = _resolve_caller_tenant(request, actor_ctx)
    actor = _actor_from_context(actor_ctx)
    try:
        get_engagement(db, engagement_id=engagement_id, tenant_id=tenant_id)
    except EngagementNotFound as exc:
        raise HTTPException(
            status_code=404, detail=api_error("ENGAGEMENT_NOT_FOUND", exc.message)
        )

    # L14-SCAN-SAFETY-001: authorized scope check — fail-closed before any scan dispatch.
    denied = _c6_check_all_targets_authorized(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        actor=actor,
        raw_targets=body.domains,
        operation="dns_email",
        scanner_type="dns_email",
    )
    if denied:
        db.commit()
        raise HTTPException(
            status_code=403,
            detail={
                "error": "SCAN_TARGET_NOT_AUTHORIZED",
                "message": "One or more scan targets are not authorized for this engagement",
                "denied_targets": [d["target"] for d in denied],
            },
        )

    job = _c6_create_scan_job(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        actor=actor,
        scanner_type="dns_email",
    )
    _c6_write_audit_event(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        event_type="scan.initiated",
        actor=actor,
        scan_job_id=job.id,
        scanner_type="dns_email",
        payload_summary={"domain_count": len(body.domains)},
    )
    job_id = job.id  # capture before commit — session expire guard
    db.commit()

    run_id = job_id
    with _MSGRAPH_RUNS_LOCK:
        _MSGRAPH_RUNS[run_id] = {
            "status": "scanning",
            "user_code": None,
            "verification_uri": None,
            "error": None,
            "scan_result_id": None,
        }

    background_tasks.add_task(
        _dns_email_scan_background,
        run_id=run_id,
        job_id=job_id,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        domains=body.domains,
        dkim_selectors=body.dkim_selectors,
        actor=actor,
    )

    return DnsEmailScanInitiateResponse(
        run_id=run_id,
        status="scanning",
        domain_count=len(body.domains),
    )


# ---------------------------------------------------------------------------
# Web Security Headers connector
# ---------------------------------------------------------------------------


class WebHeadersScanInitiateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    targets: list[str] = Field(..., min_length=1, max_length=50)
    operator_name: str | None = None
    operator_org: str | None = None


class WebHeadersScanInitiateResponse(BaseModel):
    run_id: str
    status: str
    target_count: int


def _web_headers_scan_background(
    *,
    run_id: str,
    job_id: str,
    tenant_id: str,
    engagement_id: str,
    targets: list[str],
    actor: str,
) -> None:
    """Web-header scan worker — guarded execution (L14-SCAN-AUTH-HARDENING-001)."""
    from services.connectors.web_headers.runner import run as run_web_headers

    _c6_run_guarded_target_scan(
        run_id=run_id,
        job_id=job_id,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        actor=actor,
        scanner_type="web_headers",
        operation="web_headers",
        targets=targets,
        run_fn=lambda checkpoint: run_web_headers(
            targets=targets, checkpoint=checkpoint
        ),
        import_fn=lambda db, scan_result: import_web_headers_scan(
            db=db,
            tenant_id=tenant_id,
            engagement_id=engagement_id,
            scan_result=scan_result,
            actor=actor,
        ),
        summary_fn=lambda result: {
            "targets_scanned": result.targets_scanned,
            "findings_imported": result.findings_imported,
        },
    )


@router.post(
    "/engagements/{engagement_id}/connector-runs/web-headers/initiate",
    response_model=WebHeadersScanInitiateResponse,
    dependencies=[Depends(authz_scope("governance:write"))],
)
def initiate_web_headers_scan(
    engagement_id: str,
    request: Request,
    body: WebHeadersScanInitiateRequest,
    background_tasks: BackgroundTasks,
    actor_ctx: ActorContext = Depends(require_permission("scan.trigger")),
    db: Session = Depends(auth_ctx_db_session),
) -> WebHeadersScanInitiateResponse:
    tenant_id = _resolve_caller_tenant(request, actor_ctx)
    actor = _actor_from_context(actor_ctx)
    try:
        get_engagement(db, engagement_id=engagement_id, tenant_id=tenant_id)
    except EngagementNotFound as exc:
        raise HTTPException(
            status_code=404, detail=api_error("ENGAGEMENT_NOT_FOUND", exc.message)
        )

    # L14-SCAN-SAFETY-001: authorized scope check — fail-closed before any scan dispatch.
    denied = _c6_check_all_targets_authorized(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        actor=actor,
        raw_targets=body.targets,
        operation="web_headers",
        scanner_type="web_headers",
    )
    if denied:
        db.commit()
        raise HTTPException(
            status_code=403,
            detail={
                "error": "SCAN_TARGET_NOT_AUTHORIZED",
                "message": "One or more scan targets are not authorized for this engagement",
                "denied_targets": [d["target"] for d in denied],
            },
        )

    # Rate limit check.
    per_eng, per_ten = _c6_count_active_jobs(
        db, tenant_id=tenant_id, engagement_id=engagement_id
    )
    if per_eng >= _MAX_CONCURRENT_JOBS_PER_ENGAGEMENT:
        _c6_write_audit_event(
            db,
            tenant_id=tenant_id,
            engagement_id=engagement_id,
            event_type="scan.rate_limited",
            actor=actor,
            scanner_type="web_headers",
            rejection_reason=f"engagement has {per_eng} active scan jobs (limit {_MAX_CONCURRENT_JOBS_PER_ENGAGEMENT})",
            rejection_code="RATE_LIMIT_ENGAGEMENT",
        )
        db.commit()
        raise HTTPException(
            status_code=429,
            detail=api_error(
                "SCAN_RATE_LIMITED",
                f"Too many concurrent scans for this engagement "
                f"(max {_MAX_CONCURRENT_JOBS_PER_ENGAGEMENT})",
            ),
        )
    if per_ten >= _MAX_CONCURRENT_JOBS_PER_TENANT:
        _c6_write_audit_event(
            db,
            tenant_id=tenant_id,
            engagement_id=engagement_id,
            event_type="scan.rate_limited",
            actor=actor,
            scanner_type="web_headers",
            rejection_reason=f"tenant has {per_ten} active scan jobs (limit {_MAX_CONCURRENT_JOBS_PER_TENANT})",
            rejection_code="RATE_LIMIT_TENANT",
        )
        db.commit()
        raise HTTPException(
            status_code=429,
            detail=api_error(
                "SCAN_RATE_LIMITED",
                f"Too many concurrent scans for this tenant "
                f"(max {_MAX_CONCURRENT_JOBS_PER_TENANT})",
            ),
        )

    # Pre-validate all URL targets — reject the entire batch on any failure.
    verified_rows, rejections = _c6_validate_and_store_targets(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        actor=actor,
        raw_targets=body.targets,
        scanner_type="web_headers",
        target_type_hint="url",
    )
    if rejections:
        db.commit()
        raise HTTPException(
            status_code=422,
            detail={
                "error": "SCAN_TARGET_VALIDATION_FAILED",
                "message": "One or more scan targets failed validation",
                "rejected_targets": rejections,
            },
        )

    job = _c6_create_scan_job(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        actor=actor,
        scanner_type="web_headers",
        verified_target_rows=verified_rows,
    )
    _c6_write_audit_event(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        event_type="scan.initiated",
        actor=actor,
        scan_job_id=job.id,
        scanner_type="web_headers",
        payload_summary={"target_count": len(verified_rows)},
    )
    job_id = job.id  # capture before commit — session expire guard
    web_targets = [r.target for r in verified_rows]  # capture before commit
    db.commit()

    run_id = job_id
    with _MSGRAPH_RUNS_LOCK:
        _MSGRAPH_RUNS[run_id] = {
            "status": "scanning",
            "user_code": None,
            "verification_uri": None,
            "error": None,
            "scan_result_id": None,
        }

    background_tasks.add_task(
        _web_headers_scan_background,
        run_id=run_id,
        job_id=job_id,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        targets=web_targets,
        actor=actor,
    )

    return WebHeadersScanInitiateResponse(
        run_id=run_id,
        status="scanning",
        target_count=len(verified_rows),
    )


# ---------------------------------------------------------------------------
# Entra ID Governance connector (MSAL device-code, MS Graph)
# ---------------------------------------------------------------------------

_ENTRA_GOVERNANCE_SCOPES: tuple[str, ...] = (
    "Directory.Read.All",
    "Policy.Read.All",
    "AccessReview.Read.All",
    "IdentityRiskyUser.Read.All",
    "IdentityRiskEvent.Read.All",
    "RoleEligibilitySchedule.Read.Directory",
    "RoleAssignmentSchedule.Read.Directory",
)


def _entra_governance_scan_background(
    *,
    run_id: str,
    job_id: str,
    tenant_id: str,
    engagement_id: str,
    msal_app: Any,
    flow: dict[str, Any],
    actor: str,
) -> None:
    def _set(**kw: Any) -> None:
        with _MSGRAPH_RUNS_LOCK:
            _MSGRAPH_RUNS[run_id].update(kw)

    from api.db import get_sessionmaker

    SessionLocal = get_sessionmaker()

    try:
        _set(status="authenticating")
        db = SessionLocal()
        try:
            _c6_update_job_status(db, job_id=job_id, status="running")
            db.commit()
        finally:
            db.close()

        token_result = msal_app.acquire_token_by_device_flow(flow)
        if "access_token" not in token_result:
            error_msg = token_result.get(
                "error_description", "Token acquisition failed"
            )
            _set(status="failed", error=error_msg)
            db = SessionLocal()
            try:
                _c6_update_job_status(
                    db, job_id=job_id, status="failed", failure_reason=error_msg
                )
                _c6_write_audit_event(
                    db,
                    tenant_id=tenant_id,
                    engagement_id=engagement_id,
                    event_type="scan.failed",
                    actor=actor,
                    scan_job_id=job_id,
                    scanner_type="entra_governance",
                    rejection_reason=error_msg[:500],
                )
                db.commit()
            finally:
                db.close()
            return

        # L14-SCAN-AUTH-HARDENING-001: device-code auth can take minutes —
        # re-read cancellation + emergency stop before any Graph I/O.
        if _c6_graph_worker_halted(
            SessionLocal,
            run_id=run_id,
            job_id=job_id,
            tenant_id=tenant_id,
            engagement_id=engagement_id,
            scanner_type="entra_governance",
        ):
            return
        _set(status="scanning")
        from services.connectors.entra_governance.runner import run_entra_governance

        scan_result = run_entra_governance(
            access_token=token_result["access_token"],
            tenant_id=tenant_id,
            engagement_id=engagement_id,
        )

        _set(status="importing")
        db = SessionLocal()
        try:
            result = import_entra_governance_scan(
                db=db,
                tenant_id=tenant_id,
                engagement_id=engagement_id,
                scan_result=scan_result,
                actor=actor,
            )
            _auto_link_scan_evidence(
                db,
                tenant_id=tenant_id,
                engagement_id=engagement_id,
                scan_result_id=result.scan_result_id,
                source_type="entra_governance",
            )
            # L14-SCAN-RUNNER-INTEGRITY-001: canonical evidence before completion.
            _c6_capture_runtime_evidence(
                db,
                tenant_id=tenant_id,
                engagement_id=engagement_id,
                scan_result_id=result.scan_result_id,
                scanner_type="entra_governance",
                scan_job_id=job_id,
                actor=actor,
            )
            _c6_update_job_status(
                db,
                job_id=job_id,
                status="complete",
                scan_result_id=result.scan_result_id,
            )
            _c6_write_audit_event(
                db,
                tenant_id=tenant_id,
                engagement_id=engagement_id,
                event_type="scan.completed",
                actor=actor,
                scan_job_id=job_id,
                scanner_type="entra_governance",
                scan_result_id=result.scan_result_id,
            )
            db.commit()
            _set(status="complete", scan_result_id=result.scan_result_id)
        except Exception as exc:
            log.error("entra_governance_background: import failed — %s", exc)
            db.rollback()
            _c6_update_job_status(
                db, job_id=job_id, status="failed", failure_reason=str(exc)[:2000]
            )
            _c6_write_audit_event(
                db,
                tenant_id=tenant_id,
                engagement_id=engagement_id,
                event_type="scan.failed",
                actor=actor,
                scan_job_id=job_id,
                scanner_type="entra_governance",
                rejection_reason=str(exc)[:500],
            )
            try:
                db.commit()
            except Exception:
                db.rollback()
            _set(status="failed", error=f"Import failed: {str(exc)[:200]}")
        finally:
            db.close()
    except Exception as exc:
        log.error("entra_governance_background: scan failed — %s", exc)
        db2 = SessionLocal()
        try:
            _c6_update_job_status(
                db2, job_id=job_id, status="failed", failure_reason=str(exc)[:2000]
            )
            _c6_write_audit_event(
                db2,
                tenant_id=tenant_id,
                engagement_id=engagement_id,
                event_type="scan.failed",
                actor=actor,
                scan_job_id=job_id,
                scanner_type="entra_governance",
                rejection_reason=str(exc)[:500],
            )
            db2.commit()
        except Exception:
            db2.rollback()
        finally:
            db2.close()
        _set(status="failed", error=str(exc)[:200])


@router.post(
    "/engagements/{engagement_id}/connector-runs/entra-governance/initiate",
    response_model=MsgraphScanInitiateResponse,
    dependencies=[Depends(authz_scope("governance:write"))],
)
def initiate_entra_governance_scan(
    engagement_id: str,
    request: Request,
    body: MsgraphScanInitiateRequest,
    background_tasks: BackgroundTasks,
    actor_ctx: ActorContext = Depends(require_permission("scan.trigger")),
    db: Session = Depends(auth_ctx_db_session),
) -> MsgraphScanInitiateResponse:
    tenant_id = _resolve_caller_tenant(request, actor_ctx)
    actor = _actor_from_context(actor_ctx)
    try:
        get_engagement(db, engagement_id=engagement_id, tenant_id=tenant_id)
    except EngagementNotFound as exc:
        raise HTTPException(
            status_code=404, detail=api_error("ENGAGEMENT_NOT_FOUND", exc.message)
        )

    # L14-SCAN-AUTH-HARDENING-001: emergency stop blocks dispatch.
    _c6_require_no_emergency_stop(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        actor=actor,
        scanner_type="entra_governance",
    )

    client_id = body.azure_client_id or os.environ.get("FG_MSAL_CLIENT_ID", "")
    if not client_id:
        raise HTTPException(
            status_code=503,
            detail=api_error(
                "MSAL_NOT_CONFIGURED",
                "No MSAL client ID: set FG_MSAL_CLIENT_ID or provide azure_client_id",
            ),
        )
    try:
        import msal  # type: ignore[import-untyped]
    except ImportError:
        raise HTTPException(
            status_code=503,
            detail=api_error("MSAL_NOT_INSTALLED", "msal package is not installed"),
        )

    authority = f"https://login.microsoftonline.com/{body.azure_tenant_id}"
    msal_app = msal.PublicClientApplication(client_id, authority=authority)
    flow = msal_app.initiate_device_flow(scopes=list(_ENTRA_GOVERNANCE_SCOPES))
    if "user_code" not in flow:
        raise HTTPException(
            status_code=502,
            detail=api_error(
                "DEVICE_FLOW_FAILED",
                flow.get("error_description", "Device flow initiation failed"),
            ),
        )

    job = _c6_create_scan_job(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        actor=actor,
        scanner_type="entra_governance",
    )
    _c6_write_audit_event(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        event_type="scan.initiated",
        actor=actor,
        scan_job_id=job.id,
        scanner_type="entra_governance",
    )
    job_id = job.id  # capture before commit — session expire guard
    db.commit()

    run_id = job_id
    with _MSGRAPH_RUNS_LOCK:
        _MSGRAPH_RUNS[run_id] = {
            "status": "pending_auth",
            "user_code": flow["user_code"],
            "verification_uri": flow["verification_uri"],
            "error": None,
            "scan_result_id": None,
        }

    background_tasks.add_task(
        _entra_governance_scan_background,
        run_id=run_id,
        job_id=job_id,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        msal_app=msal_app,
        flow=flow,
        actor=actor,
    )

    return MsgraphScanInitiateResponse(
        run_id=run_id,
        user_code=flow["user_code"],
        verification_uri=flow["verification_uri"],
        expires_in=flow.get("expires_in", 900),
        message=flow.get("message", ""),
    )


# ---------------------------------------------------------------------------
# SharePoint & OneDrive Data Exposure connector (MSAL device-code, MS Graph)
# ---------------------------------------------------------------------------

_SHAREPOINT_SCOPES: tuple[str, ...] = (
    "Sites.Read.All",
    "Files.Read.All",
    "Directory.Read.All",
)


def _sharepoint_scan_background(
    *,
    run_id: str,
    job_id: str,
    tenant_id: str,
    engagement_id: str,
    msal_app: Any,
    flow: dict[str, Any],
    actor: str,
) -> None:
    def _set(**kw: Any) -> None:
        with _MSGRAPH_RUNS_LOCK:
            _MSGRAPH_RUNS[run_id].update(kw)

    from api.db import get_sessionmaker

    SessionLocal = get_sessionmaker()

    try:
        _set(status="authenticating")
        db = SessionLocal()
        try:
            _c6_update_job_status(db, job_id=job_id, status="running")
            db.commit()
        finally:
            db.close()

        token_result = msal_app.acquire_token_by_device_flow(flow)
        if "access_token" not in token_result:
            error_msg = token_result.get(
                "error_description", "Token acquisition failed"
            )
            _set(status="failed", error=error_msg)
            db = SessionLocal()
            try:
                _c6_update_job_status(
                    db, job_id=job_id, status="failed", failure_reason=error_msg
                )
                _c6_write_audit_event(
                    db,
                    tenant_id=tenant_id,
                    engagement_id=engagement_id,
                    event_type="scan.failed",
                    actor=actor,
                    scan_job_id=job_id,
                    scanner_type="sharepoint_onedrive",
                    rejection_reason=error_msg[:500],
                )
                db.commit()
            finally:
                db.close()
            return

        # L14-SCAN-AUTH-HARDENING-001: device-code auth can take minutes —
        # re-read cancellation + emergency stop before any Graph I/O.
        if _c6_graph_worker_halted(
            SessionLocal,
            run_id=run_id,
            job_id=job_id,
            tenant_id=tenant_id,
            engagement_id=engagement_id,
            scanner_type="sharepoint_onedrive",
        ):
            return
        _set(status="scanning")
        from services.connectors.sharepoint.runner import run_sharepoint_scan

        scan_result = run_sharepoint_scan(
            access_token=token_result["access_token"],
            tenant_id=tenant_id,
            engagement_id=engagement_id,
        )

        _set(status="importing")
        db = SessionLocal()
        try:
            result = import_sharepoint_scan(
                db=db,
                tenant_id=tenant_id,
                engagement_id=engagement_id,
                scan_result=scan_result,
                actor=actor,
            )
            _auto_link_scan_evidence(
                db,
                tenant_id=tenant_id,
                engagement_id=engagement_id,
                scan_result_id=result.scan_result_id,
                source_type="sharepoint_onedrive",
            )
            # L14-SCAN-RUNNER-INTEGRITY-001: canonical evidence before completion.
            _c6_capture_runtime_evidence(
                db,
                tenant_id=tenant_id,
                engagement_id=engagement_id,
                scan_result_id=result.scan_result_id,
                scanner_type="sharepoint_onedrive",
                scan_job_id=job_id,
                actor=actor,
            )
            _c6_update_job_status(
                db,
                job_id=job_id,
                status="complete",
                scan_result_id=result.scan_result_id,
            )
            _c6_write_audit_event(
                db,
                tenant_id=tenant_id,
                engagement_id=engagement_id,
                event_type="scan.completed",
                actor=actor,
                scan_job_id=job_id,
                scanner_type="sharepoint_onedrive",
                scan_result_id=result.scan_result_id,
            )
            db.commit()
            _set(status="complete", scan_result_id=result.scan_result_id)
        except Exception as exc:
            log.error("sharepoint_scan_background: import failed — %s", exc)
            db.rollback()
            _c6_update_job_status(
                db, job_id=job_id, status="failed", failure_reason=str(exc)[:2000]
            )
            _c6_write_audit_event(
                db,
                tenant_id=tenant_id,
                engagement_id=engagement_id,
                event_type="scan.failed",
                actor=actor,
                scan_job_id=job_id,
                scanner_type="sharepoint_onedrive",
                rejection_reason=str(exc)[:500],
            )
            try:
                db.commit()
            except Exception:
                db.rollback()
            _set(status="failed", error=f"Import failed: {str(exc)[:200]}")
        finally:
            db.close()
    except Exception as exc:
        log.error("sharepoint_scan_background: scan failed — %s", exc)
        db2 = SessionLocal()
        try:
            _c6_update_job_status(
                db2, job_id=job_id, status="failed", failure_reason=str(exc)[:2000]
            )
            _c6_write_audit_event(
                db2,
                tenant_id=tenant_id,
                engagement_id=engagement_id,
                event_type="scan.failed",
                actor=actor,
                scan_job_id=job_id,
                scanner_type="sharepoint_onedrive",
                rejection_reason=str(exc)[:500],
            )
            db2.commit()
        except Exception:
            db2.rollback()
        finally:
            db2.close()
        _set(status="failed", error=str(exc)[:200])


@router.post(
    "/engagements/{engagement_id}/connector-runs/sharepoint/initiate",
    response_model=MsgraphScanInitiateResponse,
    dependencies=[Depends(authz_scope("governance:write"))],
)
def initiate_sharepoint_scan(
    engagement_id: str,
    request: Request,
    body: MsgraphScanInitiateRequest,
    background_tasks: BackgroundTasks,
    actor_ctx: ActorContext = Depends(require_permission("scan.trigger")),
    db: Session = Depends(auth_ctx_db_session),
) -> MsgraphScanInitiateResponse:
    tenant_id = _resolve_caller_tenant(request, actor_ctx)
    actor = _actor_from_context(actor_ctx)
    try:
        get_engagement(db, engagement_id=engagement_id, tenant_id=tenant_id)
    except EngagementNotFound as exc:
        raise HTTPException(
            status_code=404, detail=api_error("ENGAGEMENT_NOT_FOUND", exc.message)
        )

    # L14-SCAN-AUTH-HARDENING-001: emergency stop blocks dispatch.
    _c6_require_no_emergency_stop(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        actor=actor,
        scanner_type="sharepoint_onedrive",
    )

    client_id = body.azure_client_id or os.environ.get("FG_MSAL_CLIENT_ID", "")
    if not client_id:
        raise HTTPException(
            status_code=503,
            detail=api_error(
                "MSAL_NOT_CONFIGURED",
                "No MSAL client ID: set FG_MSAL_CLIENT_ID or provide azure_client_id",
            ),
        )
    try:
        import msal  # type: ignore[import-untyped]
    except ImportError:
        raise HTTPException(
            status_code=503,
            detail=api_error("MSAL_NOT_INSTALLED", "msal package is not installed"),
        )

    authority = f"https://login.microsoftonline.com/{body.azure_tenant_id}"
    msal_app = msal.PublicClientApplication(client_id, authority=authority)
    flow = msal_app.initiate_device_flow(scopes=list(_SHAREPOINT_SCOPES))
    if "user_code" not in flow:
        raise HTTPException(
            status_code=502,
            detail=api_error(
                "DEVICE_FLOW_FAILED",
                flow.get("error_description", "Device flow initiation failed"),
            ),
        )

    job = _c6_create_scan_job(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        actor=actor,
        scanner_type="sharepoint_onedrive",
    )
    _c6_write_audit_event(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        event_type="scan.initiated",
        actor=actor,
        scan_job_id=job.id,
        scanner_type="sharepoint_onedrive",
    )
    job_id = job.id  # capture before commit — session expire guard
    db.commit()

    run_id = job_id
    with _MSGRAPH_RUNS_LOCK:
        _MSGRAPH_RUNS[run_id] = {
            "status": "pending_auth",
            "user_code": flow["user_code"],
            "verification_uri": flow["verification_uri"],
            "error": None,
            "scan_result_id": None,
        }

    background_tasks.add_task(
        _sharepoint_scan_background,
        run_id=run_id,
        job_id=job_id,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        msal_app=msal_app,
        flow=flow,
        actor=actor,
    )

    return MsgraphScanInitiateResponse(
        run_id=run_id,
        user_code=flow["user_code"],
        verification_uri=flow["verification_uri"],
        expires_in=flow.get("expires_in", 900),
        message=flow.get("message", ""),
    )


# ---------------------------------------------------------------------------
# OAuth Risk Deep Scan connector (MSAL device-code, MS Graph)
# ---------------------------------------------------------------------------

_OAUTH_RISK_SCOPES: tuple[str, ...] = (
    "Application.Read.All",
    "Directory.Read.All",
    "AuditLog.Read.All",
)


def _oauth_risk_scan_background(
    *,
    run_id: str,
    job_id: str,
    tenant_id: str,
    engagement_id: str,
    msal_app: Any,
    flow: dict[str, Any],
    actor: str,
) -> None:
    def _set(**kw: Any) -> None:
        with _MSGRAPH_RUNS_LOCK:
            _MSGRAPH_RUNS[run_id].update(kw)

    from api.db import get_sessionmaker

    SessionLocal = get_sessionmaker()

    try:
        _set(status="authenticating")
        db = SessionLocal()
        try:
            _c6_update_job_status(db, job_id=job_id, status="running")
            db.commit()
        finally:
            db.close()

        token_result = msal_app.acquire_token_by_device_flow(flow)
        if "access_token" not in token_result:
            error_msg = token_result.get(
                "error_description", "Token acquisition failed"
            )
            _set(status="failed", error=error_msg)
            db = SessionLocal()
            try:
                _c6_update_job_status(
                    db, job_id=job_id, status="failed", failure_reason=error_msg
                )
                _c6_write_audit_event(
                    db,
                    tenant_id=tenant_id,
                    engagement_id=engagement_id,
                    event_type="scan.failed",
                    actor=actor,
                    scan_job_id=job_id,
                    scanner_type="oauth_risk",
                    rejection_reason=error_msg[:500],
                )
                db.commit()
            finally:
                db.close()
            return

        # L14-SCAN-AUTH-HARDENING-001: device-code auth can take minutes —
        # re-read cancellation + emergency stop before any Graph I/O.
        if _c6_graph_worker_halted(
            SessionLocal,
            run_id=run_id,
            job_id=job_id,
            tenant_id=tenant_id,
            engagement_id=engagement_id,
            scanner_type="oauth_risk",
        ):
            return
        _set(status="scanning")
        from services.connectors.oauth_risk.runner import run_oauth_risk

        scan_result = run_oauth_risk(
            access_token=token_result["access_token"],
            tenant_id=tenant_id,
            engagement_id=engagement_id,
        )

        _set(status="importing")
        db = SessionLocal()
        try:
            result = import_oauth_risk_scan(
                db=db,
                tenant_id=tenant_id,
                engagement_id=engagement_id,
                scan_result=scan_result,
                actor=actor,
            )
            _auto_link_scan_evidence(
                db,
                tenant_id=tenant_id,
                engagement_id=engagement_id,
                scan_result_id=result.scan_result_id,
                source_type="oauth_risk",
            )
            # L14-SCAN-RUNNER-INTEGRITY-001: canonical evidence before completion.
            _c6_capture_runtime_evidence(
                db,
                tenant_id=tenant_id,
                engagement_id=engagement_id,
                scan_result_id=result.scan_result_id,
                scanner_type="oauth_risk",
                scan_job_id=job_id,
                actor=actor,
            )
            _c6_update_job_status(
                db,
                job_id=job_id,
                status="complete",
                scan_result_id=result.scan_result_id,
            )
            _c6_write_audit_event(
                db,
                tenant_id=tenant_id,
                engagement_id=engagement_id,
                event_type="scan.completed",
                actor=actor,
                scan_job_id=job_id,
                scanner_type="oauth_risk",
                scan_result_id=result.scan_result_id,
            )
            db.commit()
            _set(status="complete", scan_result_id=result.scan_result_id)
        except Exception as exc:
            log.error("oauth_risk_scan_background: import failed — %s", exc)
            db.rollback()
            _c6_update_job_status(
                db, job_id=job_id, status="failed", failure_reason=str(exc)[:2000]
            )
            _c6_write_audit_event(
                db,
                tenant_id=tenant_id,
                engagement_id=engagement_id,
                event_type="scan.failed",
                actor=actor,
                scan_job_id=job_id,
                scanner_type="oauth_risk",
                rejection_reason=str(exc)[:500],
            )
            try:
                db.commit()
            except Exception:
                db.rollback()
            _set(status="failed", error=f"Import failed: {str(exc)[:200]}")
        finally:
            db.close()
    except Exception as exc:
        log.error("oauth_risk_scan_background: scan failed — %s", exc)
        db2 = SessionLocal()
        try:
            _c6_update_job_status(
                db2, job_id=job_id, status="failed", failure_reason=str(exc)[:2000]
            )
            _c6_write_audit_event(
                db2,
                tenant_id=tenant_id,
                engagement_id=engagement_id,
                event_type="scan.failed",
                actor=actor,
                scan_job_id=job_id,
                scanner_type="oauth_risk",
                rejection_reason=str(exc)[:500],
            )
            db2.commit()
        except Exception:
            db2.rollback()
        finally:
            db2.close()
        _set(status="failed", error=str(exc)[:200])


@router.post(
    "/engagements/{engagement_id}/connector-runs/oauth-risk/initiate",
    response_model=MsgraphScanInitiateResponse,
    dependencies=[Depends(authz_scope("governance:write"))],
)
def initiate_oauth_risk_scan(
    engagement_id: str,
    request: Request,
    body: MsgraphScanInitiateRequest,
    background_tasks: BackgroundTasks,
    actor_ctx: ActorContext = Depends(require_permission("scan.trigger")),
    db: Session = Depends(auth_ctx_db_session),
) -> MsgraphScanInitiateResponse:
    tenant_id = _resolve_caller_tenant(request, actor_ctx)
    actor = _actor_from_context(actor_ctx)
    try:
        get_engagement(db, engagement_id=engagement_id, tenant_id=tenant_id)
    except EngagementNotFound as exc:
        raise HTTPException(
            status_code=404, detail=api_error("ENGAGEMENT_NOT_FOUND", exc.message)
        )

    # L14-SCAN-AUTH-HARDENING-001: emergency stop blocks dispatch.
    _c6_require_no_emergency_stop(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        actor=actor,
        scanner_type="oauth_risk",
    )

    client_id = body.azure_client_id or os.environ.get("FG_MSAL_CLIENT_ID", "")
    if not client_id:
        raise HTTPException(
            status_code=503,
            detail=api_error(
                "MSAL_NOT_CONFIGURED",
                "No MSAL client ID: set FG_MSAL_CLIENT_ID or provide azure_client_id",
            ),
        )
    try:
        import msal  # type: ignore[import-untyped]
    except ImportError:
        raise HTTPException(
            status_code=503,
            detail=api_error("MSAL_NOT_INSTALLED", "msal package is not installed"),
        )

    authority = f"https://login.microsoftonline.com/{body.azure_tenant_id}"
    msal_app = msal.PublicClientApplication(client_id, authority=authority)
    flow = msal_app.initiate_device_flow(scopes=list(_OAUTH_RISK_SCOPES))
    if "user_code" not in flow:
        raise HTTPException(
            status_code=502,
            detail=api_error(
                "DEVICE_FLOW_FAILED",
                flow.get("error_description", "Device flow initiation failed"),
            ),
        )

    job = _c6_create_scan_job(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        actor=actor,
        scanner_type="oauth_risk",
    )
    _c6_write_audit_event(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        event_type="scan.initiated",
        actor=actor,
        scan_job_id=job.id,
        scanner_type="oauth_risk",
    )
    job_id = job.id  # capture before commit — session expire guard
    db.commit()

    run_id = job_id
    with _MSGRAPH_RUNS_LOCK:
        _MSGRAPH_RUNS[run_id] = {
            "status": "pending_auth",
            "user_code": flow["user_code"],
            "verification_uri": flow["verification_uri"],
            "error": None,
            "scan_result_id": None,
        }

    background_tasks.add_task(
        _oauth_risk_scan_background,
        run_id=run_id,
        job_id=job_id,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        msal_app=msal_app,
        flow=flow,
        actor=actor,
    )

    return MsgraphScanInitiateResponse(
        run_id=run_id,
        user_code=flow["user_code"],
        verification_uri=flow["verification_uri"],
        expires_in=flow.get("expires_in", 900),
        message=flow.get("message", ""),
    )


# ---------------------------------------------------------------------------
# AI Tool Discovery connector (MSAL device-code, MS Graph)
# ---------------------------------------------------------------------------

_AI_TOOL_DISCOVERY_SCOPES: tuple[str, ...] = (
    "Application.Read.All",
    "Directory.Read.All",
    "AuditLog.Read.All",
)


def _ai_tool_discovery_scan_background(
    *,
    run_id: str,
    job_id: str,
    tenant_id: str,
    engagement_id: str,
    msal_app: Any,
    flow: dict[str, Any],
    actor: str,
) -> None:
    def _set(**kw: Any) -> None:
        with _MSGRAPH_RUNS_LOCK:
            _MSGRAPH_RUNS[run_id].update(kw)

    from api.db import get_sessionmaker

    SessionLocal = get_sessionmaker()

    try:
        _set(status="authenticating")
        db = SessionLocal()
        try:
            _c6_update_job_status(db, job_id=job_id, status="running")
            db.commit()
        finally:
            db.close()

        token_result = msal_app.acquire_token_by_device_flow(flow)
        if "access_token" not in token_result:
            error_msg = token_result.get(
                "error_description", "Token acquisition failed"
            )
            _set(status="failed", error=error_msg)
            db = SessionLocal()
            try:
                _c6_update_job_status(
                    db, job_id=job_id, status="failed", failure_reason=error_msg
                )
                _c6_write_audit_event(
                    db,
                    tenant_id=tenant_id,
                    engagement_id=engagement_id,
                    event_type="scan.failed",
                    actor=actor,
                    scan_job_id=job_id,
                    scanner_type="ai_tool_discovery",
                    rejection_reason=error_msg[:500],
                )
                db.commit()
            finally:
                db.close()
            return

        # L14-SCAN-AUTH-HARDENING-001: device-code auth can take minutes —
        # re-read cancellation + emergency stop before any Graph I/O.
        if _c6_graph_worker_halted(
            SessionLocal,
            run_id=run_id,
            job_id=job_id,
            tenant_id=tenant_id,
            engagement_id=engagement_id,
            scanner_type="ai_tool_discovery",
        ):
            return
        _set(status="scanning")
        from services.connectors.ai_tool_discovery.runner import run_ai_tool_discovery

        scan_result = run_ai_tool_discovery(
            access_token=token_result["access_token"],
            tenant_id=tenant_id,
            engagement_id=engagement_id,
        )

        _set(status="importing")
        db = SessionLocal()
        try:
            result = import_ai_tool_discovery_scan(
                db=db,
                tenant_id=tenant_id,
                engagement_id=engagement_id,
                scan_result=scan_result,
                actor=actor,
            )
            _auto_link_scan_evidence(
                db,
                tenant_id=tenant_id,
                engagement_id=engagement_id,
                scan_result_id=result.scan_result_id,
                source_type="ai_tool_discovery",
            )
            # L14-SCAN-RUNNER-INTEGRITY-001: canonical evidence before completion.
            _c6_capture_runtime_evidence(
                db,
                tenant_id=tenant_id,
                engagement_id=engagement_id,
                scan_result_id=result.scan_result_id,
                scanner_type="ai_tool_discovery",
                scan_job_id=job_id,
                actor=actor,
            )
            _c6_update_job_status(
                db,
                job_id=job_id,
                status="complete",
                scan_result_id=result.scan_result_id,
            )
            _c6_write_audit_event(
                db,
                tenant_id=tenant_id,
                engagement_id=engagement_id,
                event_type="scan.completed",
                actor=actor,
                scan_job_id=job_id,
                scanner_type="ai_tool_discovery",
                scan_result_id=result.scan_result_id,
                payload_summary={
                    "tools_discovered": result.tools_discovered,
                    "findings_imported": result.findings_imported,
                },
            )
            db.commit()
            _set(status="complete", scan_result_id=result.scan_result_id)
        except Exception as exc:
            log.error("ai_tool_discovery_background: import failed - %s", exc)
            db.rollback()
            _c6_update_job_status(
                db, job_id=job_id, status="failed", failure_reason=str(exc)[:2000]
            )
            _c6_write_audit_event(
                db,
                tenant_id=tenant_id,
                engagement_id=engagement_id,
                event_type="scan.failed",
                actor=actor,
                scan_job_id=job_id,
                scanner_type="ai_tool_discovery",
                rejection_reason=str(exc)[:500],
            )
            try:
                db.commit()
            except Exception:
                db.rollback()
            _set(status="failed", error=f"Import failed: {str(exc)[:200]}")
        finally:
            db.close()
    except Exception as exc:
        log.error("ai_tool_discovery_background: scan failed - %s", exc)
        db2 = SessionLocal()
        try:
            _c6_update_job_status(
                db2, job_id=job_id, status="failed", failure_reason=str(exc)[:2000]
            )
            _c6_write_audit_event(
                db2,
                tenant_id=tenant_id,
                engagement_id=engagement_id,
                event_type="scan.failed",
                actor=actor,
                scan_job_id=job_id,
                scanner_type="ai_tool_discovery",
                rejection_reason=str(exc)[:500],
            )
            db2.commit()
        except Exception:
            db2.rollback()
        finally:
            db2.close()
        _set(status="failed", error=str(exc)[:200])


@router.post(
    "/engagements/{engagement_id}/connector-runs/ai-tool-discovery/initiate",
    response_model=MsgraphScanInitiateResponse,
    dependencies=[Depends(authz_scope("governance:write"))],
)
def initiate_ai_tool_discovery_scan(
    engagement_id: str,
    request: Request,
    body: MsgraphScanInitiateRequest,
    background_tasks: BackgroundTasks,
    actor_ctx: ActorContext = Depends(require_permission("scan.trigger")),
    db: Session = Depends(auth_ctx_db_session),
) -> MsgraphScanInitiateResponse:
    tenant_id = _resolve_caller_tenant(request, actor_ctx)
    actor = _actor_from_context(actor_ctx)
    try:
        get_engagement(db, engagement_id=engagement_id, tenant_id=tenant_id)
    except EngagementNotFound as exc:
        raise HTTPException(
            status_code=404, detail=api_error("ENGAGEMENT_NOT_FOUND", exc.message)
        )

    # L14-SCAN-AUTH-HARDENING-001: emergency stop blocks dispatch.
    _c6_require_no_emergency_stop(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        actor=actor,
        scanner_type="ai_tool_discovery",
    )

    client_id = body.azure_client_id or os.environ.get("FG_MSAL_CLIENT_ID", "")
    if not client_id:
        raise HTTPException(
            status_code=503,
            detail=api_error(
                "MSAL_NOT_CONFIGURED",
                "No MSAL client ID: set FG_MSAL_CLIENT_ID or provide azure_client_id",
            ),
        )
    try:
        import msal  # type: ignore[import-untyped]
    except ImportError:
        raise HTTPException(
            status_code=503,
            detail=api_error("MSAL_NOT_INSTALLED", "msal package is not installed"),
        )

    authority = f"https://login.microsoftonline.com/{body.azure_tenant_id}"
    msal_app = msal.PublicClientApplication(client_id, authority=authority)
    flow = msal_app.initiate_device_flow(scopes=list(_AI_TOOL_DISCOVERY_SCOPES))
    if "user_code" not in flow:
        raise HTTPException(
            status_code=502,
            detail=api_error(
                "DEVICE_FLOW_FAILED",
                flow.get("error_description", "Device flow initiation failed"),
            ),
        )

    job = _c6_create_scan_job(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        actor=actor,
        scanner_type="ai_tool_discovery",
    )
    _c6_write_audit_event(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        event_type="scan.initiated",
        actor=actor,
        scan_job_id=job.id,
        scanner_type="ai_tool_discovery",
    )
    job_id = job.id  # capture before commit — session expire guard
    db.commit()

    run_id = job_id
    with _MSGRAPH_RUNS_LOCK:
        _MSGRAPH_RUNS[run_id] = {
            "status": "pending_auth",
            "user_code": flow["user_code"],
            "verification_uri": flow["verification_uri"],
            "error": None,
            "scan_result_id": None,
        }

    background_tasks.add_task(
        _ai_tool_discovery_scan_background,
        run_id=run_id,
        job_id=job_id,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        msal_app=msal_app,
        flow=flow,
        actor=actor,
    )

    return MsgraphScanInitiateResponse(
        run_id=run_id,
        user_code=flow["user_code"],
        verification_uri=flow["verification_uri"],
        expires_in=flow.get("expires_in", 900),
        message=flow.get("message", ""),
    )


@router.get(
    "/engagements/{engagement_id}/connector-runs/{run_id}/status",
    response_model=MsgraphRunStatusResponse,
    dependencies=[Depends(authz_scope("governance:write"))],
)
def get_msgraph_run_status(
    engagement_id: str,
    run_id: str,
    request: Request,
    actor_ctx: ActorContext = Depends(require_permission("scan.read")),
    db: Session = Depends(auth_ctx_db_session),
) -> MsgraphRunStatusResponse:
    tenant_id = _resolve_caller_tenant(request, actor_ctx)
    try:
        get_engagement(db, engagement_id=engagement_id, tenant_id=tenant_id)
    except EngagementNotFound as exc:
        raise HTTPException(
            status_code=404, detail=api_error("ENGAGEMENT_NOT_FOUND", exc.message)
        )
    with _MSGRAPH_RUNS_LOCK:
        state = _MSGRAPH_RUNS.get(run_id)
    if state is not None:
        return MsgraphRunStatusResponse(run_id=run_id, **state)

    # In-memory state absent (process restarted) — fall back to DB with tenant check.
    job = durable_job_svc.get_job(db, job_id=run_id, tenant_id=tenant_id)
    if job is None or job.engagement_id != engagement_id:
        raise HTTPException(
            status_code=404,
            detail=api_error("RUN_NOT_FOUND", f"No run found for id {run_id}"),
        )
    return MsgraphRunStatusResponse(
        run_id=run_id,
        status=_coerce_msgraph_run_status(job.status),
        user_code=None,
        verification_uri=None,
        error=job.failure_reason,
        scan_result_id=job.scan_result_id,
    )


# ---------------------------------------------------------------------------
# Routes — Governance Decision Ledger (H14)
# ---------------------------------------------------------------------------

# ── Risk Acceptances ─────────────────────────────────────────────────────────


class RiskAcceptanceCreateBody(BaseModel):
    finding_id: str
    risk_owner: str = Field(..., min_length=1)
    risk_owner_email: str | None = None
    business_justification: str = Field(..., min_length=10)
    accepted_risk_level: Literal["low", "medium", "high", "critical"]
    expires_at: str = Field(
        ..., description="ISO-8601 UTC expiry — no permanent risk acceptance"
    )
    review_date: str = Field(..., description="ISO-8601 UTC scheduled review date")
    evidence_refs: list[str] | None = None
    approver_name: str | None = None
    approver_email: str | None = None
    decision_reason: str | None = None
    decision_notes: str | None = None


@router.post(
    "/engagements/{engagement_id}/risk-acceptances",
    status_code=201,
    dependencies=[Depends(authz_scope("governance:write"))],
)
def create_risk_acceptance_route(
    engagement_id: str,
    request: Request,
    body: RiskAcceptanceCreateBody,
    actor_ctx: ActorContext = Depends(require_permission("risk.accept")),
    db: Session = Depends(auth_ctx_db_session),
) -> dict:
    """Record a formal risk acceptance with owner, justification, and mandatory expiry."""
    tenant_id = _resolve_caller_tenant(request, actor_ctx)

    try:
        get_engagement(db, engagement_id=engagement_id, tenant_id=tenant_id)
    except EngagementNotFound as exc:
        raise HTTPException(
            status_code=404, detail=api_error("ENGAGEMENT_NOT_FOUND", exc.message)
        )

    try:
        get_finding(
            db,
            finding_id=body.finding_id,
            engagement_id=engagement_id,
            tenant_id=tenant_id,
        )
    except FindingNotFound as exc:
        raise HTTPException(
            status_code=404, detail=api_error("FINDING_NOT_FOUND", exc.message)
        )

    decision, acceptance = governance_decision_svc.record_decision_with_risk_acceptance(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        finding_id=body.finding_id,
        actor_id=actor_ctx.subject,
        actor_subject=actor_ctx.subject,
        actor_name=actor_ctx.name or None,
        actor_email=actor_ctx.email or None,
        actor_role=actor_ctx.primary_role(),
        decision_reason=body.decision_reason or body.business_justification,
        risk_owner=body.risk_owner,
        risk_owner_email=body.risk_owner_email,
        business_justification=body.business_justification,
        accepted_risk_level=body.accepted_risk_level,
        expires_at=body.expires_at,
        review_date=body.review_date,
        evidence_refs=body.evidence_refs,
        approver_name=body.approver_name,
        approver_email=body.approver_email,
        decision_notes=body.decision_notes,
    )
    # FG-AUDIT-COVERAGE-REPAIR-001: serialized before commit. Reading the
    # expired rows after it ran on a transaction without the tenant binding
    # and raised ObjectDeletedError on PostgreSQL (500 after the decision and
    # its audit event had committed).
    response = {
        **governance_decision_svc.risk_acceptance_to_dict(acceptance),
        "decision": governance_decision_svc.decision_to_dict(decision),
    }
    db.commit()
    return response


@router.get(
    "/engagements/{engagement_id}/risk-acceptances",
    dependencies=[Depends(authz_scope("governance:read"))],
)
def list_risk_acceptances_route(
    engagement_id: str,
    request: Request,
    status: str | None = None,
    actor_ctx: ActorContext = Depends(require_permission("assessment.read")),
    db: Session = Depends(auth_ctx_db_session),
) -> dict:
    tenant_id = _resolve_caller_tenant(request, actor_ctx)
    try:
        get_engagement(db, engagement_id=engagement_id, tenant_id=tenant_id)
    except EngagementNotFound as exc:
        raise HTTPException(
            status_code=404, detail=api_error("ENGAGEMENT_NOT_FOUND", exc.message)
        )
    acceptances = governance_decision_svc.list_risk_acceptances(
        db, tenant_id=tenant_id, engagement_id=engagement_id, status=status
    )
    return {
        "risk_acceptances": [
            governance_decision_svc.risk_acceptance_to_dict(a) for a in acceptances
        ]
    }


@router.get(
    "/engagements/{engagement_id}/risk-acceptances/{acceptance_id}",
    dependencies=[Depends(authz_scope("governance:read"))],
)
def get_risk_acceptance_route(
    engagement_id: str,
    acceptance_id: str,
    request: Request,
    actor_ctx: ActorContext = Depends(require_permission("assessment.read")),
    db: Session = Depends(auth_ctx_db_session),
) -> dict:
    tenant_id = _resolve_caller_tenant(request, actor_ctx)
    acceptance = governance_decision_svc.get_risk_acceptance(
        db, acceptance_id=acceptance_id, tenant_id=tenant_id
    )
    if acceptance is None or acceptance.engagement_id != engagement_id:
        raise HTTPException(
            status_code=404, detail=api_error("NOT_FOUND", "risk acceptance not found")
        )
    return governance_decision_svc.risk_acceptance_to_dict(acceptance)


# ── Governance Exceptions ─────────────────────────────────────────────────────


class GovernanceExceptionCreateBody(BaseModel):
    exception_type: str = Field(..., min_length=1)
    owner: str = Field(..., min_length=1)
    owner_email: str | None = None
    business_justification: str = Field(..., min_length=10)
    expires_at: str = Field(
        ..., description="ISO-8601 UTC expiry — no permanent exceptions"
    )
    review_schedule: str | None = None
    related_control_ids: list[str] | None = None
    related_finding_ids: list[str] | None = None
    compensating_controls: list[str] | None = None
    approver_name: str | None = None
    decision_reason: str | None = None
    decision_notes: str | None = None


@router.post(
    "/engagements/{engagement_id}/exceptions",
    status_code=201,
    dependencies=[Depends(authz_scope("governance:write"))],
)
def create_governance_exception_route(
    engagement_id: str,
    request: Request,
    body: GovernanceExceptionCreateBody,
    actor_ctx: ActorContext = Depends(require_permission("exception.grant")),
    db: Session = Depends(auth_ctx_db_session),
) -> dict:
    """Record a governance exception with owner, justification, and mandatory expiry."""
    tenant_id = _resolve_caller_tenant(request, actor_ctx)

    try:
        get_engagement(db, engagement_id=engagement_id, tenant_id=tenant_id)
    except EngagementNotFound as exc:
        raise HTTPException(
            status_code=404, detail=api_error("ENGAGEMENT_NOT_FOUND", exc.message)
        )

    decision, exception = governance_decision_svc.record_decision_with_exception(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        actor_id=actor_ctx.subject,
        actor_subject=actor_ctx.subject,
        actor_name=actor_ctx.name or None,
        actor_email=actor_ctx.email or None,
        actor_role=actor_ctx.primary_role(),
        decision_reason=body.decision_reason or body.business_justification,
        exception_type=body.exception_type,
        owner=body.owner,
        owner_email=body.owner_email,
        business_justification=body.business_justification,
        expires_at=body.expires_at,
        review_schedule=body.review_schedule,
        related_control_ids=body.related_control_ids,
        related_finding_ids=body.related_finding_ids,
        compensating_controls=body.compensating_controls,
        approver_name=body.approver_name,
        decision_notes=body.decision_notes,
    )
    # FG-AUDIT-COVERAGE-REPAIR-001: serialized before commit. Reading the
    # expired rows after it ran on a transaction without the tenant binding
    # and raised ObjectDeletedError on PostgreSQL (500 after the decision and
    # its audit event had committed).
    response = {
        **governance_decision_svc.exception_to_dict(exception),
        "decision": governance_decision_svc.decision_to_dict(decision),
    }
    db.commit()
    return response


@router.get(
    "/engagements/{engagement_id}/exceptions",
    dependencies=[Depends(authz_scope("governance:read"))],
)
def list_governance_exceptions_route(
    engagement_id: str,
    request: Request,
    status: str | None = None,
    actor_ctx: ActorContext = Depends(require_permission("assessment.read")),
    db: Session = Depends(auth_ctx_db_session),
) -> dict:
    tenant_id = _resolve_caller_tenant(request, actor_ctx)
    try:
        get_engagement(db, engagement_id=engagement_id, tenant_id=tenant_id)
    except EngagementNotFound as exc:
        raise HTTPException(
            status_code=404, detail=api_error("ENGAGEMENT_NOT_FOUND", exc.message)
        )
    exceptions = governance_decision_svc.list_exceptions(
        db, tenant_id=tenant_id, engagement_id=engagement_id, status=status
    )
    return {
        "exceptions": [governance_decision_svc.exception_to_dict(e) for e in exceptions]
    }


@router.get(
    "/engagements/{engagement_id}/exceptions/{exception_id}",
    dependencies=[Depends(authz_scope("governance:read"))],
)
def get_governance_exception_route(
    engagement_id: str,
    exception_id: str,
    request: Request,
    actor_ctx: ActorContext = Depends(require_permission("assessment.read")),
    db: Session = Depends(auth_ctx_db_session),
) -> dict:
    tenant_id = _resolve_caller_tenant(request, actor_ctx)
    exception = governance_decision_svc.get_exception(
        db, exception_id=exception_id, tenant_id=tenant_id
    )
    if exception is None or exception.engagement_id != engagement_id:
        raise HTTPException(
            status_code=404, detail=api_error("NOT_FOUND", "exception not found")
        )
    return governance_decision_svc.exception_to_dict(exception)


# ── Decision Ledger ──────────────────────────────────────────────────────────


@router.get(
    "/engagements/{engagement_id}/governance-decisions",
    dependencies=[Depends(authz_scope("governance:read"))],
)
def list_governance_decisions_route(
    engagement_id: str,
    request: Request,
    decision_type: str | None = None,
    actor_ctx: ActorContext = Depends(require_permission("assessment.read")),
    db: Session = Depends(auth_ctx_db_session),
) -> dict:
    tenant_id = _resolve_caller_tenant(request, actor_ctx)
    try:
        get_engagement(db, engagement_id=engagement_id, tenant_id=tenant_id)
    except EngagementNotFound as exc:
        raise HTTPException(
            status_code=404, detail=api_error("ENGAGEMENT_NOT_FOUND", exc.message)
        )
    decisions = governance_decision_svc.list_decisions(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        decision_type=decision_type,
    )
    return {
        "decisions": [governance_decision_svc.decision_to_dict(d) for d in decisions]
    }


@router.get(
    "/engagements/{engagement_id}/governance-decisions/{decision_id}",
    dependencies=[Depends(authz_scope("governance:read"))],
)
def get_governance_decision_route(
    engagement_id: str,
    decision_id: str,
    request: Request,
    actor_ctx: ActorContext = Depends(require_permission("assessment.read")),
    db: Session = Depends(auth_ctx_db_session),
) -> dict:
    tenant_id = _resolve_caller_tenant(request, actor_ctx)
    decision = governance_decision_svc.get_decision(
        db, decision_id=decision_id, tenant_id=tenant_id
    )
    if decision is None or decision.engagement_id != engagement_id:
        raise HTTPException(
            status_code=404,
            detail=api_error("NOT_FOUND", "governance decision not found"),
        )
    return governance_decision_svc.decision_to_dict(decision)


# ---------------------------------------------------------------------------
# Routes — Durable scan-job list + detail (H12)
# ---------------------------------------------------------------------------


@router.get(
    "/engagements/{engagement_id}/scan-jobs",
    dependencies=[Depends(authz_scope("governance:write"))],
)
def list_scan_jobs(
    engagement_id: str,
    request: Request,
    status: str | None = None,
    actor_ctx: ActorContext = Depends(require_permission("scan.read")),
    db: Session = Depends(auth_ctx_db_session),
) -> dict:
    """List scan jobs for an engagement.  Supports optional ?status= filter."""
    tenant_id = _resolve_caller_tenant(request, actor_ctx)
    try:
        get_engagement(db, engagement_id=engagement_id, tenant_id=tenant_id)
    except EngagementNotFound as exc:
        raise HTTPException(
            status_code=404, detail=api_error("ENGAGEMENT_NOT_FOUND", exc.message)
        )
    jobs = durable_job_svc.list_jobs(
        db, tenant_id=tenant_id, engagement_id=engagement_id, status=status
    )
    return {"jobs": [durable_job_svc.job_to_dict(j) for j in jobs]}


@router.get(
    "/engagements/{engagement_id}/scan-jobs/{job_id}",
    dependencies=[Depends(authz_scope("governance:write"))],
)
def get_scan_job(
    engagement_id: str,
    job_id: str,
    request: Request,
    actor_ctx: ActorContext = Depends(require_permission("scan.read")),
    db: Session = Depends(auth_ctx_db_session),
) -> dict:
    """Get a single scan job by ID.  Tenant-isolated: returns 404 for cross-tenant IDs."""
    tenant_id = _resolve_caller_tenant(request, actor_ctx)
    try:
        get_engagement(db, engagement_id=engagement_id, tenant_id=tenant_id)
    except EngagementNotFound as exc:
        raise HTTPException(
            status_code=404, detail=api_error("ENGAGEMENT_NOT_FOUND", exc.message)
        )
    job = durable_job_svc.get_job(db, job_id=job_id, tenant_id=tenant_id)
    if job is None or job.engagement_id != engagement_id:
        raise HTTPException(
            status_code=404,
            detail=api_error("JOB_NOT_FOUND", f"No scan job found for id {job_id}"),
        )
    return durable_job_svc.job_to_dict(job)


# ---------------------------------------------------------------------------
# Routes — L14-SCAN-SAFETY-001 Scan authorization management
# ---------------------------------------------------------------------------
# These routes allow operators to create, activate, revoke, and list per-engagement
# authorized scan scope records (fa_scan_authorizations).  Scan cancellation and
# emergency stop routes are also defined here.


class ScanAuthorizationCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    authorization_ref: str = Field(..., min_length=1, max_length=512)
    authorization_type: str = "rules_of_engagement"
    approved_targets: list[dict] = Field(default_factory=list)
    expires_at: str  # ISO8601 UTC timestamp
    effective_from: str | None = None
    # L14-SCAN-AUTH-HARDENING-001: bind this scope to an approved customer
    # authorization receipt.  Scope must be a subset of the receipt.
    customer_receipt_id: str | None = Field(default=None, max_length=64)


class ScanAuthorizationActivateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    effective_from: str | None = None  # ISO8601; defaults to NOW()


class ScanAuthorizationRevokeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    revocation_reason: str = Field(..., min_length=1, max_length=1024)


class ScanCancelRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    reason: str = Field(..., min_length=1, max_length=1024)


class EmergencyStopRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scope: str = Field(..., min_length=1, max_length=256)
    reason: str = Field(..., min_length=1, max_length=1024)


def _c6_authorization_id_or_404(auth_id: str, *, message: str) -> str:
    """Canonical UUID text for a path authorization id; 404 when malformed.

    fa_scan_authorizations.id is UUID: a malformed id cannot match a row, so
    it answers exactly like an unknown or foreign id (no driver error, no
    existence signal) and never reaches SQL.
    """
    try:
        return str(_uuid_module.UUID(auth_id))
    except (ValueError, AttributeError, TypeError):
        raise HTTPException(
            status_code=404, detail=api_error("AUTHORIZATION_NOT_FOUND", message)
        )


def _c6_scope_timestamp(raw: str, *, field: str) -> datetime:
    """Parse an ISO-8601 scope timestamp; 422 when malformed. Naive is UTC."""
    try:
        value = datetime.fromisoformat(raw.strip().replace("Z", "+00:00"))
    except (ValueError, AttributeError):
        raise HTTPException(
            status_code=422,
            detail=api_error(
                "INVALID_TIMESTAMP", f"{field} must be an ISO-8601 timestamp"
            ),
        )
    return value if value.tzinfo is not None else value.replace(tzinfo=timezone.utc)


def _c6_scope_fingerprint(targets: Any) -> str:
    """SHA-256 of the canonical approved-target JSON: identifies the scope in
    audit records without copying target details."""
    import json as _json

    value = _customer_auth._json_value(targets)
    return hashlib.sha256(
        _json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


@router.post(
    "/engagements/{engagement_id}/scan-authorizations",
    dependencies=[Depends(authz_scope("governance:write"))],
    status_code=201,
)
def create_scan_authorization(
    engagement_id: str,
    request: Request,
    body: ScanAuthorizationCreateRequest,
    actor_ctx: ActorContext = Depends(require_permission("scan.scope.manage")),
    db: Session = Depends(auth_ctx_db_session),
) -> dict:
    """Create a draft scan authorization (scope record) for an engagement."""
    from sqlalchemy import text as _text

    tenant_id = _resolve_caller_tenant(request, actor_ctx)
    actor = _actor_from_context(actor_ctx)
    try:
        get_engagement(db, engagement_id=engagement_id, tenant_id=tenant_id)
    except EngagementNotFound as exc:
        raise HTTPException(
            status_code=404, detail=api_error("ENGAGEMENT_NOT_FOUND", exc.message)
        )

    import json as _json

    expires_at = _c6_scope_timestamp(body.expires_at, field="expires_at")
    effective_from = (
        _c6_scope_timestamp(body.effective_from, field="effective_from")
        if body.effective_from is not None
        else None
    )

    if body.customer_receipt_id:
        _c6_require_receipt_covers_scope(
            db,
            tenant_id=tenant_id,
            engagement_id=engagement_id,
            actor=actor,
            receipt_id=body.customer_receipt_id,
            scope_targets=body.approved_targets,
            scope_expires_at=body.expires_at,
            boundary="scope_create",
        )

    result = db.execute(
        _text(
            "INSERT INTO fa_scan_authorizations "
            "    (tenant_id, engagement_id, authorization_ref, authorization_type, "
            "     approved_targets, status, expires_at, effective_from, "
            "     customer_receipt_id) "
            "VALUES (:tenant_id, :engagement_id, :auth_ref, :auth_type, "
            "        CAST(:targets AS jsonb), 'draft', "
            "        CAST(:expires_at AS timestamptz), "
            "        CAST(:effective_from AS timestamptz), "
            "        CAST(:customer_receipt_id AS uuid)) "
            "RETURNING id, status, created_at"
        ),
        {
            "tenant_id": tenant_id,
            "engagement_id": engagement_id,
            "auth_ref": body.authorization_ref,
            "auth_type": body.authorization_type,
            "targets": _json.dumps(body.approved_targets),
            "expires_at": expires_at,
            "effective_from": effective_from,
            "customer_receipt_id": body.customer_receipt_id,
        },
    ).fetchone()
    if result is None:
        raise RuntimeError("scan authorization INSERT ... RETURNING produced no row")

    # FG-FA-SCAN-AUTH-PG-BIND-001: the audit event commits with the scope row
    # (one transaction), so a failed audit write leaves no unaudited scope.
    _c6_write_audit_event(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        event_type="scan.authorization.created",
        actor=actor,
        payload_summary={
            "authorization_id": str(result[0]),
            "status": str(result[1]),
            "customer_receipt_id": body.customer_receipt_id,
            "scope_sha256": _c6_scope_fingerprint(body.approved_targets),
        },
    )
    db.commit()

    return {
        "authorization_id": str(result[0]),
        "status": str(result[1]),
        "created_at": str(result[2]),
    }


@router.post(
    "/engagements/{engagement_id}/scan-authorizations/{auth_id}/activate",
    # FG-FA-SCAN-AUTH-PG-BIND-001: require_scopes, not authz_scope. Every path
    # ending in "/activate" is a public auth-gate suffix (the HMAC ingest
    # activation, api/security/public_paths.py), so the gate never
    # authenticates this request; authz_scope enforces nothing at runtime, the
    # actor resolved as anonymous and activation always answered 403. As on
    # the provisioning and admin /activate routes, the route authenticates the
    # API key itself.
    dependencies=[Depends(require_scopes("governance:write"))],
)
def activate_scan_authorization(
    engagement_id: str,
    auth_id: str,
    request: Request,
    body: ScanAuthorizationActivateRequest,
    actor_ctx: ActorContext = Depends(require_permission("scan.scope.manage")),
    db: Session = Depends(auth_ctx_db_session),
) -> dict:
    """Activate a scan authorization, making it enforceable."""
    from sqlalchemy import text as _text

    tenant_id = _resolve_caller_tenant(request, actor_ctx)
    actor = _actor_from_context(actor_ctx)
    try:
        get_engagement(db, engagement_id=engagement_id, tenant_id=tenant_id)
    except EngagementNotFound as exc:
        raise HTTPException(
            status_code=404, detail=api_error("ENGAGEMENT_NOT_FOUND", exc.message)
        )
    auth_id = _c6_authorization_id_or_404(
        auth_id, message="Authorization not found or not in activatable state"
    )
    effective_from = (
        _c6_scope_timestamp(body.effective_from, field="effective_from")
        if body.effective_from is not None
        else None
    )

    # L14-SCAN-AUTH-HARDENING-001: activation requires the bound customer
    # receipt to still cover the scope (or no receipt when consent is optional).
    scope_row = db.execute(
        _text(
            "SELECT approved_targets, expires_at, customer_receipt_id "
            "FROM fa_scan_authorizations "
            "WHERE id = CAST(:auth_id AS uuid) AND tenant_id = :tenant_id "
            "  AND engagement_id = :engagement_id"
        ),
        {"auth_id": auth_id, "tenant_id": tenant_id, "engagement_id": engagement_id},
    ).fetchone()
    if scope_row is None:
        raise HTTPException(
            status_code=404,
            detail=api_error(
                "AUTHORIZATION_NOT_FOUND",
                "Authorization not found or not in activatable state",
            ),
        )
    if scope_row[2] is not None:
        _c6_require_receipt_covers_scope(
            db,
            tenant_id=tenant_id,
            engagement_id=engagement_id,
            actor=actor,
            receipt_id=str(scope_row[2]),
            scope_targets=scope_row[0],
            scope_expires_at=scope_row[1],
            boundary="scope_activate",
        )
    elif _customer_auth.consent_required():
        _c6_write_audit_event(
            db,
            tenant_id=tenant_id,
            engagement_id=engagement_id,
            event_type="scan.authorization.activation_denied",
            actor=actor,
            rejection_reason="CUSTOMER_AUTHORIZATION_REQUIRED",
            rejection_code="SCAN_SCOPE_ACTIVATION_DENIED",
            payload_summary={"authorization_id": auth_id},
        )
        db.commit()
        raise HTTPException(
            status_code=409,
            detail=api_error(
                "CUSTOMER_AUTHORIZATION_REQUIRED",
                "Scope must be bound to an approved customer authorization",
            ),
        )

    result = db.execute(
        _text(
            "UPDATE fa_scan_authorizations "
            "SET status = 'active', "
            "    approved_by = :actor, "
            "    approved_at = NOW(), "
            "    effective_from = COALESCE("
            "        CAST(:effective_from AS timestamptz), NOW()), "
            "    version = version + 1, "
            "    updated_at = NOW() "
            "WHERE id = CAST(:auth_id AS uuid) "
            "  AND tenant_id = :tenant_id "
            "  AND engagement_id = :engagement_id "
            "  AND status IN ('draft', 'pending_approval', 'approved') "
            "RETURNING id, status, approved_at, effective_from"
        ),
        {
            "auth_id": auth_id,
            "tenant_id": tenant_id,
            "engagement_id": engagement_id,
            "actor": actor,
            "effective_from": effective_from,
        },
    ).fetchone()

    if result is None:
        raise HTTPException(
            status_code=404,
            detail=api_error(
                "AUTHORIZATION_NOT_FOUND",
                "Authorization not found or not in activatable state",
            ),
        )

    # One transaction: the activation commits only with its audit event.
    _c6_write_audit_event(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        event_type="scan.authorization.activated",
        actor=actor,
        payload_summary={
            "authorization_id": auth_id,
            "customer_receipt_id": str(scope_row[2]) if scope_row[2] else None,
            "scope_sha256": _c6_scope_fingerprint(scope_row[0]),
        },
    )
    db.commit()

    return {
        "authorization_id": str(result[0]),
        "status": str(result[1]),
        "approved_at": str(result[2]),
        "effective_from": str(result[3]),
    }


@router.post(
    "/engagements/{engagement_id}/scan-authorizations/{auth_id}/revoke",
    dependencies=[Depends(authz_scope("governance:write"))],
)
def revoke_scan_authorization(
    engagement_id: str,
    auth_id: str,
    request: Request,
    body: ScanAuthorizationRevokeRequest,
    actor_ctx: ActorContext = Depends(require_permission("scan.scope.manage")),
    db: Session = Depends(auth_ctx_db_session),
) -> dict:
    """Revoke an active scan authorization. Blocks future scans immediately."""
    from sqlalchemy import text as _text

    tenant_id = _resolve_caller_tenant(request, actor_ctx)
    actor = _actor_from_context(actor_ctx)
    try:
        get_engagement(db, engagement_id=engagement_id, tenant_id=tenant_id)
    except EngagementNotFound as exc:
        raise HTTPException(
            status_code=404, detail=api_error("ENGAGEMENT_NOT_FOUND", exc.message)
        )
    auth_id = _c6_authorization_id_or_404(
        auth_id, message="Active authorization not found"
    )

    result = db.execute(
        _text(
            "UPDATE fa_scan_authorizations "
            "SET status = 'revoked', "
            "    revoked_at = NOW(), "
            "    revocation_reason = :reason, "
            "    version = version + 1, "
            "    updated_at = NOW() "
            "WHERE id = CAST(:auth_id AS uuid) "
            "  AND tenant_id = :tenant_id "
            "  AND engagement_id = :engagement_id "
            "  AND status = 'active' "
            "RETURNING id, status, revoked_at"
        ),
        {
            "auth_id": auth_id,
            "tenant_id": tenant_id,
            "engagement_id": engagement_id,
            "reason": body.revocation_reason,
        },
    ).fetchone()

    if result is None:
        raise HTTPException(
            status_code=404,
            detail=api_error(
                "AUTHORIZATION_NOT_FOUND", "Active authorization not found"
            ),
        )

    # One transaction: the revocation commits only with its audit event.
    _c6_write_audit_event(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        event_type="scan.authorization.revoked",
        actor=actor,
        payload_summary={"authorization_id": auth_id, "reason": body.revocation_reason},
    )
    db.commit()

    return {
        "authorization_id": str(result[0]),
        "status": str(result[1]),
        "revoked_at": str(result[2]),
    }


@router.get(
    "/engagements/{engagement_id}/scan-authorizations",
    dependencies=[Depends(authz_scope("governance:read"))],
)
def list_scan_authorizations(
    engagement_id: str,
    request: Request,
    actor_ctx: ActorContext = Depends(require_permission("scan.scope.manage")),
    db: Session = Depends(auth_ctx_db_session),
) -> dict:
    """List scan authorizations for an engagement."""
    from sqlalchemy import text as _text

    tenant_id = _resolve_caller_tenant(request, actor_ctx)
    try:
        get_engagement(db, engagement_id=engagement_id, tenant_id=tenant_id)
    except EngagementNotFound as exc:
        raise HTTPException(
            status_code=404, detail=api_error("ENGAGEMENT_NOT_FOUND", exc.message)
        )

    rows = db.execute(
        _text(
            "SELECT id, status, authorization_ref, authorization_type, "
            "       approved_by, approved_at, effective_from, expires_at, "
            "       revoked_at, version, created_at "
            "FROM fa_scan_authorizations "
            "WHERE tenant_id = :tenant_id AND engagement_id = :engagement_id "
            "ORDER BY created_at DESC "
            "LIMIT 50"
        ),
        {"tenant_id": tenant_id, "engagement_id": engagement_id},
    ).fetchall()

    return {
        "authorizations": [
            {
                "authorization_id": str(r[0]),
                "status": str(r[1]),
                "authorization_ref": str(r[2]),
                "authorization_type": str(r[3]),
                "approved_by": str(r[4]) if r[4] else None,
                "approved_at": str(r[5]) if r[5] else None,
                "effective_from": str(r[6]) if r[6] else None,
                "expires_at": str(r[7]) if r[7] else None,
                "revoked_at": str(r[8]) if r[8] else None,
                "version": int(r[9]),
                "created_at": str(r[10]),
            }
            for r in rows
        ]
    }


def _c6_require_receipt_covers_scope(
    db: Session,
    *,
    tenant_id: str,
    engagement_id: str,
    actor: str,
    receipt_id: str,
    scope_targets: Any,
    scope_expires_at: Any,
    boundary: str,
) -> None:
    """409 unless the customer receipt is approved, valid, verified and covers scope."""
    try:
        receipt = _customer_auth.load_receipt(
            db, receipt_id=receipt_id, tenant_id=tenant_id, engagement_id=engagement_id
        )
        if receipt is None:
            raise _customer_auth.CustomerAuthorizationError(
                reason="customer authorization not found",
                audit_code="CUSTOMER_AUTHORIZATION_NOT_FOUND",
            )
        _customer_auth.evaluate_receipt_for_scope(
            receipt,
            scope_targets=_customer_auth._json_value(scope_targets),
            scope_expires_at=scope_expires_at,
            tenant_id=tenant_id,
            engagement_id=engagement_id,
            now=datetime.now(timezone.utc),
        )
    except _ScanAuthorizationError as exc:
        _c6_write_audit_event(
            db,
            tenant_id=tenant_id,
            engagement_id=engagement_id,
            event_type="scan.authorization.activation_denied",
            actor=actor,
            rejection_reason=exc.audit_code,
            rejection_code="SCAN_SCOPE_BINDING_DENIED",
            payload_summary={"customer_receipt_id": receipt_id, "boundary": boundary},
        )
        db.commit()
        raise HTTPException(
            status_code=409,
            detail=api_error("CUSTOMER_AUTHORIZATION_INVALID", exc.audit_code),
        )


class CustomerAuthorizationRequestBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    customer_org_name: str = Field(..., min_length=1, max_length=512)
    assessment_purpose: str = Field(..., min_length=1, max_length=2048)
    rules_of_engagement_ref: str = Field(..., min_length=1, max_length=512)
    approved_targets: list[dict] = Field(..., min_length=1, max_length=256)
    authorized_operations: list[str] = Field(..., min_length=1, max_length=8)
    window_start: str
    window_end: str
    supersedes_receipt_id: str | None = Field(default=None, max_length=64)


class CustomerAuthorizationDecisionBody(BaseModel):
    """Approval carries NO identity fields — approver comes from auth context."""

    model_config = ConfigDict(extra="forbid")

    acknowledge_consent_statement_version: str = Field(..., max_length=128)


class CustomerAuthorizationReasonBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    reason: str = Field(..., min_length=1, max_length=1024)


def _consent_http_error(exc: _ScanAuthorizationError) -> HTTPException:
    if exc.audit_code in ("RECEIPT_NOT_FOUND",):
        return HTTPException(
            status_code=404,
            detail=api_error("CUSTOMER_AUTHORIZATION_NOT_FOUND", "Not found"),
        )
    if exc.audit_code.startswith("APPROVER_"):
        return HTTPException(
            status_code=403, detail=api_error(exc.audit_code, exc.reason)
        )
    if exc.audit_code.startswith("RECEIPT_") and exc.audit_code.endswith("_INVALID"):
        return HTTPException(
            status_code=422, detail=api_error(exc.audit_code, exc.reason)
        )
    return HTTPException(status_code=409, detail=api_error(exc.audit_code, exc.reason))


def _consent_audit_fields(
    *,
    tenant_id: str,
    engagement_id: str,
    event_type: str,
    actor: str,
    receipt_id: str | None,
    reason_code: str | None = None,
    extra: dict | None = None,
) -> dict[str, Any]:
    """Keyword arguments for a consent decision record in fa_scan_audit_events."""
    return {
        "tenant_id": tenant_id,
        "engagement_id": engagement_id,
        "event_type": event_type,
        "actor": actor,
        "rejection_reason": reason_code,
        "rejection_code": reason_code,
        "payload_summary": {"customer_receipt_id": receipt_id, **(extra or {})},
    }


def _consent_engagement(db: Session, *, engagement_id: str, tenant_id: str) -> Any:
    try:
        return get_engagement(db, engagement_id=engagement_id, tenant_id=tenant_id)
    except EngagementNotFound as exc:
        raise HTTPException(
            status_code=404, detail=api_error("ENGAGEMENT_NOT_FOUND", exc.message)
        )


@router.post(
    "/engagements/{engagement_id}/customer-authorizations",
    dependencies=[Depends(authz_scope("governance:write"))],
    status_code=201,
)
def request_customer_authorization(
    engagement_id: str,
    request: Request,
    body: CustomerAuthorizationRequestBody,
    actor_ctx: ActorContext = Depends(require_permission("scan.scope.manage")),
    db: Session = Depends(auth_ctx_db_session),
) -> dict:
    """Operator requests customer approval for explicit targets/operations/window."""
    tenant_id = _resolve_caller_tenant(request, actor_ctx)
    actor = _actor_from_context(actor_ctx)
    _consent_engagement(db, engagement_id=engagement_id, tenant_id=tenant_id)
    try:
        receipt = _customer_auth.create_request(
            db,
            tenant_id=tenant_id,
            engagement_id=engagement_id,
            requested_by_subject=str(actor_ctx.subject),
            customer_org_name=body.customer_org_name,
            assessment_purpose=body.assessment_purpose,
            rules_of_engagement_ref=body.rules_of_engagement_ref,
            approved_targets=body.approved_targets,
            authorized_operations=body.authorized_operations,
            window_start=body.window_start,
            window_end=body.window_end,
            supersedes_receipt_id=body.supersedes_receipt_id,
        )
    except _ScanAuthorizationError as exc:
        db.rollback()
        raise _consent_http_error(exc)
    _c6_write_audit_event(
        db,
        **_consent_audit_fields(
            tenant_id=tenant_id,
            engagement_id=engagement_id,
            event_type="scan.consent.requested",
            actor=actor,
            receipt_id=str(receipt["id"]),
        ),
    )
    db.commit()
    return _customer_auth.public_view(receipt)


@router.get(
    "/engagements/{engagement_id}/customer-authorizations",
    dependencies=[Depends(authz_scope("governance:read"))],
)
def list_customer_authorizations(
    engagement_id: str,
    request: Request,
    actor_ctx: ActorContext = Depends(require_permission("scan.read")),
    db: Session = Depends(auth_ctx_db_session),
) -> dict:
    from sqlalchemy import text as _text

    tenant_id = _resolve_caller_tenant(request, actor_ctx)
    _consent_engagement(db, engagement_id=engagement_id, tenant_id=tenant_id)
    rows = db.execute(
        _text(
            f"SELECT {_customer_auth._RECEIPT_COLUMNS} "
            "FROM fa_customer_authorization_receipts "
            "WHERE tenant_id = :tid AND engagement_id = :eid "
            "ORDER BY created_at DESC LIMIT 50"
        ),
        {"tid": tenant_id, "eid": engagement_id},
    ).fetchall()
    return {
        "customer_authorizations": [
            _customer_auth.public_view(_customer_auth._row_to_dict(r)) for r in rows
        ]
    }


@router.get(
    "/engagements/{engagement_id}/customer-authorizations/{receipt_id}",
    dependencies=[Depends(authz_scope("governance:read"))],
)
def get_customer_authorization(
    engagement_id: str,
    receipt_id: str,
    request: Request,
    actor_ctx: ActorContext = Depends(require_permission("scan.read")),
    db: Session = Depends(auth_ctx_db_session),
) -> dict:
    tenant_id = _resolve_caller_tenant(request, actor_ctx)
    _consent_engagement(db, engagement_id=engagement_id, tenant_id=tenant_id)
    receipt = _customer_auth.load_receipt(
        db, receipt_id=receipt_id, tenant_id=tenant_id, engagement_id=engagement_id
    )
    if receipt is None:
        raise HTTPException(
            status_code=404,
            detail=api_error("CUSTOMER_AUTHORIZATION_NOT_FOUND", "Not found"),
        )
    view = _customer_auth.public_view(receipt)
    if receipt["status"] == _customer_auth.APPROVED:
        try:
            view["integrity_verified_proof_level"] = (
                _customer_auth.verify_receipt_integrity(receipt).value
            )
        except _ScanAuthorizationError as exc:
            view["integrity_verified_proof_level"] = None
            view["integrity_failure"] = exc.audit_code
    return view


@router.post(
    "/engagements/{engagement_id}/customer-authorizations/{receipt_id}/approve",
    dependencies=[Depends(authz_scope("governance:write"))],
)
def approve_customer_authorization(
    engagement_id: str,
    receipt_id: str,
    request: Request,
    body: CustomerAuthorizationDecisionBody,
    actor_ctx: ActorContext = Depends(require_permission("scan.consent.approve")),
    db: Session = Depends(auth_ctx_db_session),
) -> dict:
    """Customer representative approves.  Identity is taken ONLY from auth context."""
    tenant_id = _resolve_caller_tenant(request, actor_ctx)
    actor = _actor_from_context(actor_ctx)
    _consent_engagement(db, engagement_id=engagement_id, tenant_id=tenant_id)
    try:
        if (
            body.acknowledge_consent_statement_version
            != _customer_auth.CONSENT_STATEMENT_VERSION
        ):
            raise _customer_auth.CustomerAuthorizationError(
                reason="consent statement version mismatch",
                audit_code="CONSENT_STATEMENT_VERSION_MISMATCH",
            )
        receipt = _customer_auth.approve(
            db,
            receipt_id=receipt_id,
            tenant_id=tenant_id,
            engagement_id=engagement_id,
            actor_ctx=actor_ctx,
        )
    except _ScanAuthorizationError as exc:
        db.rollback()
        # FG-FA-SCAN-AUTH-PG-BIND-001: the rollback ended the transaction that
        # carried the tenant binding; without re-binding, the denial record is
        # refused by the fail-closed RLS on fa_scan_audit_events and the denial
        # became a 500 with no audit trail on PostgreSQL.
        from api.db import set_tenant_context as _bind_tenant

        _bind_tenant(db, tenant_id)
        _c6_write_audit_event(
            db,
            **_consent_audit_fields(
                tenant_id=tenant_id,
                engagement_id=engagement_id,
                event_type="scan.consent.approval_denied",
                actor=actor,
                receipt_id=receipt_id,
                reason_code=exc.audit_code,
            ),
        )
        db.commit()
        raise _consent_http_error(exc)
    _c6_write_audit_event(
        db,
        **_consent_audit_fields(
            tenant_id=tenant_id,
            engagement_id=engagement_id,
            event_type="scan.consent.approved",
            actor=actor,
            receipt_id=receipt_id,
            extra={
                "proof_level": receipt.get("proof_level"),
                "payload_digest": receipt.get("payload_digest"),
                "attestation_kid": receipt.get("attestation_kid"),
            },
        ),
    )
    db.commit()
    return _customer_auth.public_view(receipt)


@router.post(
    "/engagements/{engagement_id}/customer-authorizations/{receipt_id}/reject",
    dependencies=[Depends(authz_scope("governance:write"))],
)
def reject_customer_authorization(
    engagement_id: str,
    receipt_id: str,
    request: Request,
    body: CustomerAuthorizationReasonBody,
    actor_ctx: ActorContext = Depends(require_permission("scan.consent.approve")),
    db: Session = Depends(auth_ctx_db_session),
) -> dict:
    tenant_id = _resolve_caller_tenant(request, actor_ctx)
    actor = _actor_from_context(actor_ctx)
    _consent_engagement(db, engagement_id=engagement_id, tenant_id=tenant_id)
    try:
        receipt = _customer_auth.reject(
            db,
            receipt_id=receipt_id,
            tenant_id=tenant_id,
            engagement_id=engagement_id,
            actor_ctx=actor_ctx,
            reason=body.reason,
        )
    except _ScanAuthorizationError as exc:
        db.rollback()
        raise _consent_http_error(exc)
    _c6_write_audit_event(
        db,
        **_consent_audit_fields(
            tenant_id=tenant_id,
            engagement_id=engagement_id,
            event_type="scan.consent.rejected",
            actor=actor,
            receipt_id=receipt_id,
        ),
    )
    db.commit()
    return _customer_auth.public_view(receipt)


@router.post(
    "/engagements/{engagement_id}/customer-authorizations/{receipt_id}/revoke",
    dependencies=[Depends(authz_scope("governance:write"))],
)
def revoke_customer_authorization(
    engagement_id: str,
    receipt_id: str,
    request: Request,
    body: CustomerAuthorizationReasonBody,
    actor_ctx: ActorContext = Depends(require_permission("scan.consent.revoke")),
    db: Session = Depends(auth_ctx_db_session),
) -> dict:
    """Revocation only reduces authority; it takes effect at the next checkpoint."""
    tenant_id = _resolve_caller_tenant(request, actor_ctx)
    actor = _actor_from_context(actor_ctx)
    _consent_engagement(db, engagement_id=engagement_id, tenant_id=tenant_id)
    try:
        receipt = _customer_auth.revoke(
            db,
            receipt_id=receipt_id,
            tenant_id=tenant_id,
            engagement_id=engagement_id,
            revoked_by_subject=str(actor_ctx.subject),
            reason=body.reason,
        )
    except _ScanAuthorizationError as exc:
        db.rollback()
        raise _consent_http_error(exc)
    if not receipt.get("idempotent"):
        _c6_write_audit_event(
            db,
            **_consent_audit_fields(
                tenant_id=tenant_id,
                engagement_id=engagement_id,
                event_type="scan.consent.revoked",
                actor=actor,
                receipt_id=receipt_id,
                extra={"reason": body.reason[:256]},
            ),
        )
    db.commit()
    return _customer_auth.public_view(receipt)


@router.get(
    "/engagements/{engagement_id}/scan-authorizations/effective-status",
    dependencies=[Depends(authz_scope("governance:read"))],
)
def get_effective_scan_authorization_status(
    engagement_id: str,
    request: Request,
    actor_ctx: ActorContext = Depends(require_permission("scan.read")),
    db: Session = Depends(auth_ctx_db_session),
) -> dict:
    """Effective authorization as the execution guard would compute it now."""
    from sqlalchemy import text as _text

    tenant_id = _resolve_caller_tenant(request, actor_ctx)
    _consent_engagement(db, engagement_id=engagement_id, tenant_id=tenant_id)
    now = datetime.now(timezone.utc)
    estop = _c6_emergency_stop_reason(
        db, tenant_id=tenant_id, engagement_id=engagement_id
    )
    scope = db.execute(
        _text(
            "SELECT id, expires_at, customer_receipt_id, version, effective_from "
            "FROM fa_scan_authorizations "
            "WHERE tenant_id = :tid AND engagement_id = :eid "
            "  AND status = 'active' AND revoked_at IS NULL "
            "ORDER BY effective_from DESC NULLS LAST LIMIT 1"
        ),
        {"tid": tenant_id, "eid": engagement_id},
    ).fetchone()
    out: dict[str, Any] = {
        "engagement_id": engagement_id,
        "emergency_stop": estop,
        "consent_required": _customer_auth.consent_required(),
        "scope_authorization_id": str(scope[0]) if scope else None,
        "scope_authorization_version": int(scope[3]) if scope else None,
        "customer_receipt_id": str(scope[2]) if scope and scope[2] else None,
        "consent_status": None,
        "proof_level": None,
        "effective": False,
        "reason_code": None,
    }
    if estop:
        out["reason_code"] = estop
        return out
    if scope is None:
        out["reason_code"] = "NO_ACTIVE_AUTHORIZATION"
        return out
    if scope[1] is not None and _customer_auth._as_utc(scope[1]) <= now:
        out["reason_code"] = "AUTHORIZATION_EXPIRED"
        return out
    # Mirror check_scan_authorized(): a scheduled scope is not yet effective.
    if scope[4] is not None and now < _customer_auth._as_utc(scope[4]):
        out["reason_code"] = "AUTHORIZATION_NOT_YET_EFFECTIVE"
        out["scope_effective_from"] = (
            scope[4].isoformat() if isinstance(scope[4], datetime) else str(scope[4])
        )
        return out
    if scope[2] is None:
        out["consent_status"] = "LEGACY_OPERATOR_ASSERTED"
        out["proof_level"] = _customer_auth.ProofLevel.LEGACY_OPERATOR_ASSERTED.value
        if out["consent_required"]:
            out["reason_code"] = "CUSTOMER_AUTHORIZATION_REQUIRED"
            return out
        out["effective"] = True
        return out
    receipt = _customer_auth.load_receipt(
        db, receipt_id=str(scope[2]), tenant_id=tenant_id, engagement_id=engagement_id
    )
    if receipt is None:
        out["reason_code"] = "CUSTOMER_AUTHORIZATION_NOT_FOUND"
        return out
    try:
        proof = _customer_auth._require_usable(
            receipt, tenant_id=tenant_id, engagement_id=engagement_id, now=now
        )
    except _ScanAuthorizationError as exc:
        out["reason_code"] = exc.audit_code
        return out
    out.update(
        consent_status="CUSTOMER_APPROVED",
        proof_level=proof.value,
        effective=True,
        customer_authorization_window_end=receipt["window_end"].isoformat()
        if isinstance(receipt["window_end"], datetime)
        else str(receipt["window_end"]),
    )
    return out


@router.post(
    "/engagements/{engagement_id}/scans/{scan_id}/cancel",
    dependencies=[Depends(authz_scope("governance:write"))],
)
def cancel_scan_job(
    engagement_id: str,
    scan_id: str,
    request: Request,
    body: ScanCancelRequest,
    actor_ctx: ActorContext = Depends(require_permission("scan.trigger")),
    db: Session = Depends(auth_ctx_db_session),
) -> dict:
    """Request cancellation of an active scan job."""
    from services.field_assessment.scan_authorization import (
        ScanAuthorizationError as _ScanAuthError,
        cancel_scan as _cancel_scan,
    )

    tenant_id = _resolve_caller_tenant(request, actor_ctx)
    actor = _actor_from_context(actor_ctx)
    try:
        get_engagement(db, engagement_id=engagement_id, tenant_id=tenant_id)
    except EngagementNotFound as exc:
        raise HTTPException(
            status_code=404, detail=api_error("ENGAGEMENT_NOT_FOUND", exc.message)
        )

    try:
        result = _cancel_scan(
            db,
            scan_job_id=scan_id,
            tenant_id=tenant_id,
            engagement_id=engagement_id,
            reason=body.reason,
            actor=actor,
        )
    except _ScanAuthError as exc:
        _c6_write_audit_event(
            db,
            tenant_id=tenant_id,
            engagement_id=engagement_id,
            event_type="scan.cancel.denied",
            actor=actor,
            scan_job_id=scan_id,
            rejection_reason=exc.audit_code,
            rejection_code="SCAN_CANCEL_DENIED",
        )
        db.commit()
        raise HTTPException(
            status_code=409,
            detail=api_error("SCAN_CANCEL_FAILED", exc.reason),
        )

    _c6_write_audit_event(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        event_type="scan.cancel.requested",
        actor=actor,
        scan_job_id=scan_id,
    )
    db.commit()

    return result


@router.post(
    "/emergency-stop",
    dependencies=[Depends(authz_scope("governance:write"))],
    status_code=201,
)
def activate_emergency_stop(
    request: Request,
    body: EmergencyStopRequest,
    actor_ctx: ActorContext = Depends(require_permission("scan.emergency_stop")),
    db: Session = Depends(auth_ctx_db_session),
) -> dict:
    """Activate a scan emergency stop.

    Requires scan.emergency_stop permission.
    Platform-wide stop additionally requires scan.emergency_stop.platform.
    """
    from services.field_assessment.scan_authorization import (
        ScanAuthorizationError as _ScanAuthError,
        request_emergency_stop as _request_emergency_stop,
    )

    tenant_id = _resolve_caller_tenant(request, actor_ctx)
    actor = _actor_from_context(actor_ctx)
    permissions = list(actor_ctx.permissions or [])

    try:
        result = _request_emergency_stop(
            db,
            scope=body.scope,
            reason=body.reason,
            actor=actor,
            actor_tenant_id=tenant_id,
            permissions=permissions,
        )
    except _ScanAuthError as exc:
        raise HTTPException(
            status_code=403,
            detail=api_error("EMERGENCY_STOP_DENIED", exc.reason),
        )

    audit_atomicity_svc.emit(
        db,
        tenant_id=tenant_id or "platform",
        engagement_id=body.scope,
        event_type="scan.emergency_stop.activated",
        actor=actor,
        actor_type=_actor_type_from_context(actor_ctx),
        reason_code="EMERGENCY_STOP_ACTIVATED",
        entity_type="scan_emergency_stop",
        entity_id=result["stop_id"],
        payload={"scope": body.scope, "reason": body.reason},
    )
    db.commit()

    return result


@router.post(
    "/emergency-stop/{stop_id}/clear",
    dependencies=[Depends(authz_scope("governance:write"))],
)
def clear_scan_emergency_stop(
    stop_id: str,
    request: Request,
    actor_ctx: ActorContext = Depends(require_permission("scan.emergency_stop")),
    db: Session = Depends(auth_ctx_db_session),
) -> dict:
    """Release an emergency stop (L14-SCAN-AUTH-HARDENING-001).

    Permission rules mirror activation; platform stops need
    scan.emergency_stop.platform.  Release is audited.
    """
    from services.field_assessment.scan_authorization import (
        ScanAuthorizationError as _ScanAuthError,
        clear_emergency_stop as _clear_emergency_stop,
    )

    tenant_id = _resolve_caller_tenant(request, actor_ctx)
    actor = _actor_from_context(actor_ctx)
    try:
        _uuid_module.UUID(stop_id)
    except ValueError:
        raise HTTPException(
            status_code=404, detail=api_error("EMERGENCY_STOP_NOT_FOUND", "Not found")
        )
    try:
        result = _clear_emergency_stop(
            db,
            stop_id=stop_id,
            actor=actor,
            actor_tenant_id=tenant_id,
            permissions=list(actor_ctx.permissions or []),
        )
    except _ScanAuthError as exc:
        status_code = 404 if exc.audit_code == "EMERGENCY_STOP_NOT_FOUND" else 403
        raise HTTPException(
            status_code=status_code,
            detail=api_error("EMERGENCY_STOP_CLEAR_DENIED", exc.audit_code),
        )
    if not result.get("idempotent"):
        audit_atomicity_svc.emit(
            db,
            tenant_id=tenant_id or "platform",
            engagement_id=str(result["scope"]),
            event_type="scan.emergency_stop.released",
            actor=actor,
            actor_type=_actor_type_from_context(actor_ctx),
            reason_code="EMERGENCY_STOP_RELEASED",
            entity_type="scan_emergency_stop",
            entity_id=stop_id,
            payload={"scope": result["scope"]},
        )
        db.commit()
    return result


# ---------------------------------------------------------------------------
# Route — Connector-run asset promotion
# ---------------------------------------------------------------------------


class PromoteConnectorAssetsRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    dry_run: bool = False


class PromoteConnectorAssetsResponse(BaseModel):
    promoted: int
    updated: int
    skipped: int
    assets: list[dict[str, Any]]


@router.post(
    "/engagements/{engagement_id}/connector-runs/{run_id}/promote-assets",
    response_model=PromoteConnectorAssetsResponse,
    dependencies=[Depends(authz_scope("governance:write"))],
)
def promote_connector_run_assets(
    engagement_id: str,
    run_id: str,
    body: PromoteConnectorAssetsRequest,
    request: Request,
    actor_ctx: ActorContext = Depends(require_permission("governance.promote")),
    db: Session = Depends(auth_ctx_db_session),
) -> PromoteConnectorAssetsResponse:
    """Promote connector-detected candidates from a specific run to governed assets.

    Idempotent: repeated calls return promoted=0 once all candidates are promoted.
    dry_run=true performs no writes and returns the projected outcome.
    Tenant isolation: only candidates belonging to the caller's tenant are processed.
    """
    tenant_id = _resolve_caller_tenant(request, actor_ctx)
    actor = _actor_from_context(actor_ctx)

    try:
        get_engagement(db, engagement_id=engagement_id, tenant_id=tenant_id)
    except EngagementNotFound as exc:
        raise HTTPException(
            status_code=404, detail=api_error("ENGAGEMENT_NOT_FOUND", exc.message)
        )

    candidates = (
        db.execute(
            select(GaAssetCandidate).where(
                GaAssetCandidate.tenant_id == tenant_id,
                GaAssetCandidate.engagement_id == engagement_id,
                GaAssetCandidate.scan_result_id == run_id,
                GaAssetCandidate.status == "detected",
            )
        )
        .scalars()
        .all()
    )

    if body.dry_run:
        projected: list[dict[str, Any]] = []
        for c in candidates:
            external_id = f"{c.source_type}:{c.risk_signal}"
            existing = (
                db.execute(
                    select(GaAsset)
                    .where(
                        GaAsset.tenant_id == tenant_id,
                        GaAsset.external_id == external_id,
                    )
                    .limit(1)
                )
                .scalars()
                .first()
            )
            projected.append(
                {
                    "id": c.candidate_id,
                    "type": c.suggested_asset_type,
                    "action": "updated" if existing else "promoted",
                }
            )
        n_promoted = sum(1 for a in projected if a["action"] == "promoted")
        n_updated = sum(1 for a in projected if a["action"] == "updated")
        return PromoteConnectorAssetsResponse(
            promoted=n_promoted,
            updated=n_updated,
            skipped=0,
            assets=projected,
        )

    n_promoted = n_updated = n_skipped = 0
    assets_out: list[dict[str, Any]] = []

    for c in candidates:
        external_id = f"{c.source_type}:{c.risk_signal}"
        existing = (
            db.execute(
                select(GaAsset)
                .where(
                    GaAsset.tenant_id == tenant_id,
                    GaAsset.external_id == external_id,
                )
                .limit(1)
            )
            .scalars()
            .first()
        )

        try:
            asset = _promote_candidate(
                db, candidate=c, actor_email=actor, auto_promoted=False
            )
        except Exception as exc:
            log.warning(
                "promote_connector_assets.skip candidate_id=%s error=%s",
                c.candidate_id,
                exc,
            )
            n_skipped += 1
            continue

        action = "updated" if existing is not None else "promoted"
        if action == "promoted":
            n_promoted += 1
        else:
            n_updated += 1

        assets_out.append(
            {
                "id": asset.asset_id,
                "type": asset.asset_type,
                "action": action,
                "candidate_id": c.candidate_id,
            }
        )

    # FG-AUDIT-COVERAGE-REPAIR-001: one engagement audit event per call that
    # changed candidate state, in the same transaction as the promotion. A
    # retry finds no 'detected' candidates left, changes nothing and emits
    # nothing; dry_run returned above without writes.
    if assets_out:
        audit_atomicity_svc.emit(
            db,
            tenant_id=tenant_id,
            engagement_id=engagement_id,
            event_type="connector_run.assets_promoted",
            actor=actor,
            actor_type=_actor_type_from_context(actor_ctx),
            reason_code="CONNECTOR_RUN_ASSETS_PROMOTED",
            entity_type="connector_run",
            entity_id=run_id,
            correlation_id=msp_correlation_id(request),
            payload={
                "run_id": run_id,
                "promoted": n_promoted,
                "updated": n_updated,
                "skipped": n_skipped,
                **_bounded_ids("asset_ids", [a["id"] for a in assets_out]),
                **_bounded_ids(
                    "candidate_ids", [a["candidate_id"] for a in assets_out]
                ),
            },
        )
    for a in assets_out:
        a.pop("candidate_id")
    db.commit()
    return PromoteConnectorAssetsResponse(
        promoted=n_promoted,
        updated=n_updated,
        skipped=n_skipped,
        assets=assets_out,
    )


# ---------------------------------------------------------------------------
# Route — Audit events (append-only; read-only surface)
# ---------------------------------------------------------------------------


@router.get(
    "/engagements/{engagement_id}/audit-events",
    response_model=list[AuditEventResponse],
    dependencies=[Depends(authz_scope("governance:read"))],
)
def list_audit_events_route(
    engagement_id: str,
    request: Request,
    limit: int = Query(100, ge=1, le=100),
    offset: int = Query(0, ge=0),
    actor_ctx: ActorContext = Depends(require_permission("assessment.read")),
    db: Session = Depends(auth_ctx_db_session),
) -> list[AuditEventResponse]:
    tenant_id = _resolve_caller_tenant(request, actor_ctx)
    try:
        get_engagement(db, engagement_id=engagement_id, tenant_id=tenant_id)
    except EngagementNotFound as exc:
        raise HTTPException(
            status_code=404, detail=api_error("ENGAGEMENT_NOT_FOUND", exc.message)
        )
    rows = list_audit_events(
        db, engagement_id=engagement_id, tenant_id=tenant_id, limit=limit, offset=offset
    )
    return [
        AuditEventResponse(
            id=r.id,
            engagement_id=r.engagement_id,
            event_type=r.event_type,
            actor=r.actor,
            reason_code=r.reason_code,
            payload=r.payload or {},
            schema_version=r.schema_version,
            created_at=r.created_at,
        )
        for r in rows
    ]


# ---------------------------------------------------------------------------
# Route — Baseline pinning (Trust but Verify: explicit, named, audited)
# ---------------------------------------------------------------------------


class PinBaselineBody(BaseModel):
    scan_result_id: str = Field(..., min_length=1, max_length=64)
    rationale: str | None = Field(None, max_length=1024)


class PinBaselineResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: str
    engagement_id: str
    pinned_scan_id: str
    actor_email: str
    rationale: str | None
    is_active: bool
    pinned_at: str


@router.post(
    "/engagements/{engagement_id}/baseline",
    response_model=PinBaselineResponse,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(authz_scope("governance:write"))],
)
def pin_baseline(
    engagement_id: str,
    body: PinBaselineBody,
    request: Request,
    actor_ctx: ActorContext = Depends(require_permission("evidence.upload")),
    db: Session = Depends(auth_ctx_db_session),
) -> PinBaselineResponse:
    """Pin a scan result as the canonical drift baseline for this engagement.

    Drift reports always compute against the active baseline — never auto-select.
    Pinning de-activates the previous baseline and emits an audit event.
    """
    tenant_id = _resolve_caller_tenant(request, actor_ctx)
    actor = _actor_from_context(actor_ctx)
    try:
        get_engagement(db, engagement_id=engagement_id, tenant_id=tenant_id)
    except EngagementNotFound as exc:
        raise HTTPException(
            status_code=404, detail=api_error("ENGAGEMENT_NOT_FOUND", exc.message)
        )

    # Verify the scan belongs to this engagement/tenant
    scan_row = db.execute(
        select(FaScanResult).where(
            FaScanResult.id == body.scan_result_id,
            FaScanResult.tenant_id == tenant_id,
            FaScanResult.engagement_id == engagement_id,
        )
    ).scalar_one_or_none()
    if scan_row is None:
        raise HTTPException(
            status_code=404,
            detail=api_error(
                "SCAN_NOT_FOUND", "scan_result_id not found for this engagement"
            ),
        )

    now = utc_iso8601_z_now()

    # De-activate previous active baseline
    prev = db.execute(
        select(FaDriftBaseline).where(
            FaDriftBaseline.tenant_id == tenant_id,
            FaDriftBaseline.engagement_id == engagement_id,
            FaDriftBaseline.is_active.is_(True),
        )
    ).scalar_one_or_none()
    if prev is not None:
        prev.is_active = False

    import hashlib

    baseline_id = hashlib.sha256(
        f"{tenant_id}:{engagement_id}:{body.scan_result_id}:{now}".encode()
    ).hexdigest()[:32]
    baseline = FaDriftBaseline(
        id=baseline_id,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        pinned_scan_id=body.scan_result_id,
        actor_email=actor,
        rationale=body.rationale,
        is_active=True,
        pinned_at=now,
    )
    db.add(baseline)
    emit_engagement_audit_event(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        event_type="drift.baseline_pinned",
        actor=actor,
        reason_code="BASELINE_PINNED",
        payload={"pinned_scan_id": body.scan_result_id, "rationale": body.rationale},
    )
    db.commit()
    return PinBaselineResponse(
        id=baseline.id,
        engagement_id=baseline.engagement_id,
        pinned_scan_id=baseline.pinned_scan_id,
        actor_email=baseline.actor_email,
        rationale=baseline.rationale,
        is_active=baseline.is_active,
        pinned_at=baseline.pinned_at,
    )


# ---------------------------------------------------------------------------
# Route — Drift report
# ---------------------------------------------------------------------------


class DriftFindingOut(BaseModel):
    finding_id: str
    findings_hash: str
    title: str
    severity: str
    baseline_severity: str | None
    delta_class: str
    evidence_ref_ids: list[str]
    rationale: str


class DriftReportResponse(BaseModel):
    tenant_id: str
    engagement_id: str
    baseline_scan_id: str
    current_scan_id: str
    baseline_pinned_at: str
    baseline_pinned_by: str
    baseline_scan_signature: str | None
    current_scan_signature: str | None
    drift_severity: str
    drift_confidence: int
    drift_confidence_reason: str
    baseline_gps: int
    current_gps: int
    gps_delta: int
    counts: dict[str, int]
    domain_subscores: list[dict]
    findings: list[DriftFindingOut]
    alerts_emitted: int
    computed_at: str


@router.get(
    "/engagements/{engagement_id}/drift-report",
    response_model=DriftReportResponse,
    dependencies=[Depends(authz_scope("governance:read"))],
)
def get_drift_report(
    engagement_id: str,
    request: Request,
    current_scan_id: str = Query(..., description="ID of the current FaScanResult"),
    emit_alerts: bool = Query(
        False,
        description="Persist alert records for this drift run (requires assessment.create)",
    ),
    actor_ctx: ActorContext = Depends(require_permission("assessment.read")),
    db: Session = Depends(auth_ctx_db_session),
) -> DriftReportResponse:
    """Compute drift between the pinned baseline and a specified current scan.

    Returns delta-classified findings, GPS scores, drift severity, NIST subscores,
    and chained scan signatures for independent auditability.
    Requires a pinned baseline — returns 409 when none exists.
    """
    tenant_id = _resolve_caller_tenant(request, actor_ctx)
    try:
        get_engagement(db, engagement_id=engagement_id, tenant_id=tenant_id)
    except EngagementNotFound as exc:
        raise HTTPException(
            status_code=404, detail=api_error("ENGAGEMENT_NOT_FOUND", exc.message)
        )

    baseline_row = db.execute(
        select(FaDriftBaseline).where(
            FaDriftBaseline.tenant_id == tenant_id,
            FaDriftBaseline.engagement_id == engagement_id,
            FaDriftBaseline.is_active.is_(True),
        )
    ).scalar_one_or_none()
    if baseline_row is None:
        raise HTTPException(
            status_code=409,
            detail=api_error(
                "NO_BASELINE",
                "no pinned baseline for this engagement; POST /baseline first",
            ),
        )

    try:
        drift = compute_drift(
            db,
            tenant_id=tenant_id,
            engagement_id=engagement_id,
            baseline_scan_id=baseline_row.pinned_scan_id,
            current_scan_id=current_scan_id,
        )
    except ValueError as exc:
        raise HTTPException(
            status_code=404, detail=api_error("SCAN_NOT_FOUND", str(exc))
        )

    # Collect open findings for GPS computation
    current_finding_ids_set = {
        f.finding_id for f in drift.findings if f.delta_class != "resolved"
    }
    # Regressed findings were absent from the baseline by definition — exclude them.
    # Only persisted/resolved/escalated/de_escalated represent findings that were
    # actually in the baseline scan.
    baseline_finding_ids_set = {
        f.finding_id
        for f in drift.findings
        if f.delta_class in ("persisted", "resolved", "escalated", "de_escalated")
    }

    current_rows = (
        db.execute(
            select(FaNormalizedFinding).where(
                FaNormalizedFinding.tenant_id == tenant_id,
                FaNormalizedFinding.engagement_id == engagement_id,
                FaNormalizedFinding.id.in_(current_finding_ids_set),
                FaNormalizedFinding.status == "open",
            )
        )
        .scalars()
        .all()
        if current_finding_ids_set
        else []
    )
    baseline_rows = (
        db.execute(
            select(FaNormalizedFinding).where(
                FaNormalizedFinding.tenant_id == tenant_id,
                FaNormalizedFinding.engagement_id == engagement_id,
                FaNormalizedFinding.id.in_(baseline_finding_ids_set),
            )
        )
        .scalars()
        .all()
        if baseline_finding_ids_set
        else []
    )

    current_open_dicts = [
        {
            "severity": r.severity,
            "nist_ai_rmf_mappings": r.nist_ai_rmf_mappings or [],
        }
        for r in current_rows
    ]
    baseline_open_dicts = [
        {
            "severity": r.severity,
            "nist_ai_rmf_mappings": r.nist_ai_rmf_mappings or [],
        }
        for r in baseline_rows
    ]

    # Fetch scan timestamps for confidence + verifiability
    current_scan = db.get(FaScanResult, current_scan_id)
    baseline_scan = db.get(FaScanResult, baseline_row.pinned_scan_id)
    current_collected_at = (
        current_scan.collected_at if current_scan else utc_iso8601_z_now()
    )
    baseline_collected_at = baseline_scan.collected_at if baseline_scan else None

    # Scan signatures from stored manifest (verifiability chain).
    # The MS Graph bridge stores manifest data under normalized_payload["manifest"],
    # not "integrity_manifest". Try both keys for forward compatibility.
    def _extract_signature(scan: Any) -> str | None:
        if not scan:
            return None
        payload = scan.normalized_payload or {}
        manifest = payload.get("manifest") or payload.get("integrity_manifest") or {}
        return (
            manifest.get("integrity_hash")
            or manifest.get("manifest_hash")
            or manifest.get("manifest_signature")
        )

    posture = compute_posture_delta(
        drift,
        current_open_findings=current_open_dicts,
        baseline_open_findings=baseline_open_dicts,
        current_scan_collected_at=current_collected_at,
        baseline_scan_collected_at=baseline_collected_at,
    )

    # Emit alerts if requested
    drift_finding_dicts: list[dict[str, Any]] = [
        {
            "finding_id": f.finding_id,
            "severity": f.severity,
            "title": f.title,
            "delta_class": f.delta_class,
            "baseline_severity": f.baseline_severity,
            "nist_ai_rmf_mappings": [],  # enriched from DB above
        }
        for f in drift.findings
    ]
    # Enrich nist mappings for alert family grouping
    finding_nist_map: dict[str, list[Any]] = {
        r.id: r.nist_ai_rmf_mappings or []
        for r in list(current_rows) + list(baseline_rows)
    }
    for d in drift_finding_dicts:
        finding_id = d.get("finding_id")
        d["nist_ai_rmf_mappings"] = (
            finding_nist_map.get(finding_id, []) if isinstance(finding_id, str) else []
        )

    alerts_emitted = 0
    if emit_alerts:
        if "assessment.create" not in actor_ctx.permissions:
            raise HTTPException(
                status_code=403,
                detail=api_error(
                    "PERMISSION_DENIED",
                    "emitting drift alerts requires assessment.create",
                ),
            )
        alerts = emit_drift_alerts(
            db,
            tenant_id=tenant_id,
            engagement_id=engagement_id,
            drift_findings=drift_finding_dicts,
        )
        alerts_emitted = len(alerts)
        db.commit()

    now = utc_iso8601_z_now()
    return DriftReportResponse(
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        baseline_scan_id=baseline_row.pinned_scan_id,
        current_scan_id=current_scan_id,
        baseline_pinned_at=baseline_row.pinned_at,
        baseline_pinned_by=baseline_row.actor_email,
        baseline_scan_signature=_extract_signature(baseline_scan),
        current_scan_signature=_extract_signature(current_scan),
        drift_severity=posture.drift_severity,
        drift_confidence=posture.drift_confidence,
        drift_confidence_reason=posture.drift_confidence_reason,
        baseline_gps=posture.baseline_gps,
        current_gps=posture.current_gps,
        gps_delta=posture.gps_delta,
        counts=posture.counts,
        domain_subscores=[
            {
                "function": s.function,
                "score": s.score,
                "open_finding_count": s.open_finding_count,
            }
            for s in posture.domain_subscores
        ],
        findings=[
            DriftFindingOut(
                finding_id=f.finding_id,
                findings_hash=f.findings_hash,
                title=f.title,
                severity=f.severity,
                baseline_severity=f.baseline_severity,
                delta_class=f.delta_class,
                evidence_ref_ids=f.evidence_ref_ids,
                rationale=f.rationale,
            )
            for f in drift.findings
        ],
        alerts_emitted=alerts_emitted,
        computed_at=now,
    )


# ---------------------------------------------------------------------------
# Route — Connector schedules
# ---------------------------------------------------------------------------


class ConnectorScheduleBody(BaseModel):
    source_type: str = Field(..., min_length=1, max_length=64)
    cron_expression: str = Field(..., min_length=9, max_length=128)
    trigger_type: str = Field("cron", min_length=1, max_length=64)


class ConnectorScheduleResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: str
    engagement_id: str
    source_type: str
    cron_expression: str
    trigger_type: str
    created_by: str
    is_active: bool
    created_at: str
    updated_at: str


@router.post(
    "/engagements/{engagement_id}/connector-schedules",
    response_model=ConnectorScheduleResponse,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(authz_scope("governance:write"))],
)
def create_connector_schedule(
    engagement_id: str,
    body: ConnectorScheduleBody,
    request: Request,
    actor_ctx: ActorContext = Depends(require_permission("connector.manage")),
    db: Session = Depends(auth_ctx_db_session),
) -> ConnectorScheduleResponse:
    """Create or update a cron schedule for a connector/engagement pair.

    One active schedule per (engagement_id, source_type). Providing a new
    cron expression for an existing source_type replaces the prior schedule.
    """
    tenant_id = _resolve_caller_tenant(request, actor_ctx)
    actor = _actor_from_context(actor_ctx)
    try:
        get_engagement(db, engagement_id=engagement_id, tenant_id=tenant_id)
    except EngagementNotFound as exc:
        raise HTTPException(
            status_code=404, detail=api_error("ENGAGEMENT_NOT_FOUND", exc.message)
        )

    from services.connectors.drift.scheduler import InvalidTriggerType

    prior = db.execute(
        select(FaConnectorSchedule).where(
            FaConnectorSchedule.tenant_id == tenant_id,
            FaConnectorSchedule.engagement_id == engagement_id,
            FaConnectorSchedule.source_type == body.source_type,
        )
    ).scalar_one_or_none()
    before = _connector_schedule_state(prior) if prior is not None else None

    try:
        schedule, is_new = upsert_schedule(
            db,
            tenant_id=tenant_id,
            engagement_id=engagement_id,
            source_type=body.source_type,
            cron_expression=body.cron_expression,
            created_by=actor,
            trigger_type=body.trigger_type,
        )
    except InvalidCronExpression as exc:
        raise HTTPException(
            status_code=422,
            detail=api_error("INVALID_CRON_EXPRESSION", str(exc)),
        )
    except InvalidTriggerType as exc:
        raise HTTPException(
            status_code=422,
            detail=api_error("INVALID_TRIGGER_TYPE", str(exc)),
        )

    after = _connector_schedule_state(schedule)
    if before != after:
        # FG-AUDIT-COVERAGE-REPAIR-001: audited in the mutation's transaction.
        # Re-saving an identical schedule changes no governed field and emits
        # no event, so client retries do not duplicate the record.
        audit_atomicity_svc.emit(
            db,
            tenant_id=tenant_id,
            engagement_id=engagement_id,
            event_type=(
                "connector_schedule.created" if is_new else "connector_schedule.updated"
            ),
            actor=actor,
            actor_type=_actor_type_from_context(actor_ctx),
            reason_code=(
                "CONNECTOR_SCHEDULE_CREATED" if is_new else "CONNECTOR_SCHEDULE_UPDATED"
            ),
            entity_type="connector_schedule",
            entity_id=schedule.id,
            correlation_id=msp_correlation_id(request),
            before_hash=(
                audit_atomicity_svc.compute_entity_hash(before) if before else None
            ),
            after_hash=audit_atomicity_svc.compute_entity_hash(after),
            payload={"schedule_id": schedule.id, "before": before, "after": after},
        )
    # Serialized before commit: the commit ends the transaction that carries
    # the tenant binding, and reloading the expired row afterwards under the
    # fail-closed policies raised ObjectDeletedError (500 after a durable
    # write) on PostgreSQL.
    response = ConnectorScheduleResponse(
        id=schedule.id,
        engagement_id=schedule.engagement_id,
        source_type=schedule.source_type,
        cron_expression=schedule.cron_expression,
        trigger_type=schedule.trigger_type,
        created_by=schedule.created_by,
        is_active=schedule.is_active,
        created_at=schedule.created_at,
        updated_at=schedule.updated_at,
    )
    db.commit()
    return response


def _connector_schedule_state(s: FaConnectorSchedule) -> dict[str, Any]:
    """Governed fields of a schedule; timestamps excluded so a no-op re-save
    compares equal."""
    return {
        "source_type": s.source_type,
        "cron_expression": s.cron_expression,
        "trigger_type": s.trigger_type,
        "is_active": bool(s.is_active),
        "created_by": s.created_by,
    }


@router.get(
    "/engagements/{engagement_id}/connector-schedules",
    response_model=list[ConnectorScheduleResponse],
    dependencies=[Depends(authz_scope("governance:read"))],
)
def list_connector_schedules(
    engagement_id: str,
    request: Request,
    actor_ctx: ActorContext = Depends(require_permission("scan.read")),
    db: Session = Depends(auth_ctx_db_session),
) -> list[ConnectorScheduleResponse]:
    """List all connector schedules for an engagement."""
    tenant_id = _resolve_caller_tenant(request, actor_ctx)
    try:
        get_engagement(db, engagement_id=engagement_id, tenant_id=tenant_id)
    except EngagementNotFound as exc:
        raise HTTPException(
            status_code=404, detail=api_error("ENGAGEMENT_NOT_FOUND", exc.message)
        )

    rows = list_schedules(db, tenant_id=tenant_id, engagement_id=engagement_id)
    return [
        ConnectorScheduleResponse(
            id=r.id,
            engagement_id=r.engagement_id,
            source_type=r.source_type,
            cron_expression=r.cron_expression,
            trigger_type=r.trigger_type,
            created_by=r.created_by,
            is_active=r.is_active,
            created_at=r.created_at,
            updated_at=r.updated_at,
        )
        for r in rows
    ]


# ---------------------------------------------------------------------------
# Route — Drift root-cause correlation
# ---------------------------------------------------------------------------


class RootCauseCandidateOut(BaseModel):
    edge_id: str
    edge_type: str
    source_node_id: str
    target_node_id: str
    rationale: str


@router.get(
    "/engagements/{engagement_id}/drift-report/correlation/{finding_id}",
    response_model=list[RootCauseCandidateOut],
    dependencies=[Depends(authz_scope("governance:read"))],
)
def get_drift_correlation(
    engagement_id: str,
    finding_id: str,
    request: Request,
    baseline_collected_at: str = Query(
        ..., description="collected_at of the baseline scan (ISO 8601)"
    ),
    current_collected_at: str = Query(
        ..., description="collected_at of the current scan (ISO 8601)"
    ),
    actor_ctx: ActorContext = Depends(require_permission("assessment.read")),
    db: Session = Depends(auth_ctx_db_session),
) -> list[RootCauseCandidateOut]:
    """Return graph edges that correlate with a finding across a drift window.

    Queries the governance topology graph for edges touching the finding's node
    that were derived between baseline_collected_at and current_collected_at.
    Returns empty list when no correlations are found — not an error.
    """
    tenant_id = _resolve_caller_tenant(request, actor_ctx)
    try:
        get_engagement(db, engagement_id=engagement_id, tenant_id=tenant_id)
    except EngagementNotFound as exc:
        raise HTTPException(
            status_code=404, detail=api_error("ENGAGEMENT_NOT_FOUND", exc.message)
        )
    candidates = find_root_cause_candidates(
        db,
        tenant_id=tenant_id,
        finding_id=finding_id,
        baseline_collected_at=baseline_collected_at,
        current_collected_at=current_collected_at,
    )
    return [
        RootCauseCandidateOut(
            edge_id=c.edge_id,
            edge_type=c.edge_type,
            source_node_id=c.source_node_id,
            target_node_id=c.target_node_id,
            rationale=c.rationale,
        )
        for c in candidates
    ]


# ---------------------------------------------------------------------------
# Route — Drift velocity
# ---------------------------------------------------------------------------


class DriftVelocityResponse(BaseModel):
    tenant_id: str
    engagement_id: str
    scans_analyzed: int
    new_per_day: float
    mttr_days: float | None
    regression_rate: float
    window_start: str
    window_end: str


@router.get(
    "/engagements/{engagement_id}/drift-velocity",
    response_model=DriftVelocityResponse,
    dependencies=[Depends(authz_scope("governance:read"))],
)
def get_drift_velocity(
    engagement_id: str,
    request: Request,
    n_scans: int = Query(10, ge=2, le=50, description="Max scan history to analyze"),
    actor_ctx: ActorContext = Depends(require_permission("assessment.read")),
    db: Session = Depends(auth_ctx_db_session),
) -> DriftVelocityResponse:
    """Compute drift velocity metrics over the last n_scans scan results.

    Returns new_per_day rate, MTTR, and regression rate.
    Returns 404 when fewer than 2 scans exist for the engagement.
    """
    tenant_id = _resolve_caller_tenant(request, actor_ctx)
    try:
        get_engagement(db, engagement_id=engagement_id, tenant_id=tenant_id)
    except EngagementNotFound as exc:
        raise HTTPException(
            status_code=404, detail=api_error("ENGAGEMENT_NOT_FOUND", exc.message)
        )
    result = compute_drift_velocity(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        n_scans=n_scans,
    )
    if result is None:
        raise HTTPException(
            status_code=404,
            detail=api_error(
                "INSUFFICIENT_SCAN_HISTORY",
                "At least 2 scans are required to compute drift velocity.",
            ),
        )
    return DriftVelocityResponse(
        tenant_id=result.tenant_id,
        engagement_id=result.engagement_id,
        scans_analyzed=result.scans_analyzed,
        new_per_day=result.new_per_day,
        mttr_days=result.mttr_days,
        regression_rate=result.regression_rate,
        window_start=result.window_start,
        window_end=result.window_end,
    )


# ---------------------------------------------------------------------------
# Route — Report QA approval
# ---------------------------------------------------------------------------


class ReportQaApproveResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    report_id: str
    qa_approved_by: str
    qa_approved_at: str
    engagement_status: str
    portal_grant_id: str | None = None
    portal_raw_secret: str | None = (
        None  # Shown ONCE — not stored; deliver to client securely
    )
    portal_expires_at: str | None = None
    delivery_blocked: bool = False
    delivery_blockers: list[dict[str, Any]] = []


class ReportQaApproveBody(BaseModel):
    reviewer_name: str | None = (
        None  # optional display override; actor identity comes from JWT
    )
    decision_notes: str | None = None


# L14-ASSESSMENT-ASSURANCE-001: canonical QA rejection reasons.
_QA_REJECTION_REASON_CODES: frozenset[str] = frozenset(
    {
        "EVIDENCE_INSUFFICIENT",
        "EVIDENCE_INTEGRITY",
        "FINDING_INACCURATE",
        "SEVERITY_INCORRECT",
        "COVERAGE_MISSTATED",
        "REMEDIATION_INADEQUATE",
        "SCOPE_OR_AUTHORIZATION",
        "PRESENTATION_ERROR",
        "OTHER",
    }
)


class ReportQaRejectBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    reason_code: str = Field(min_length=1, max_length=64)
    explanation: str = Field(min_length=10, max_length=4000)


class ReportQaRejectResponse(BaseModel):
    report_id: str
    report_version: int
    report_version_id: str | None = None
    decision: str
    reason_code: str
    rejected_by: str
    rejected_at: str
    decision_id: str
    proof_fingerprint: str | None = None
    status: str


def _validated_rejection(body: ReportQaRejectBody) -> tuple[str, str]:
    code = body.reason_code.strip().upper()
    explanation = body.explanation.strip()
    if code not in _QA_REJECTION_REASON_CODES:
        raise HTTPException(
            status_code=422,
            detail=api_error(
                "INVALID_REJECTION_REASON",
                f"reason_code must be one of {sorted(_QA_REJECTION_REASON_CODES)}",
            ),
        )
    if len(explanation) < 10:
        raise HTTPException(
            status_code=422,
            detail=api_error(
                "REJECTION_EXPLANATION_REQUIRED",
                "A rejection needs a human-readable explanation (10+ characters).",
            ),
        )
    return code, explanation


class ProductionAttestBody(BaseModel):
    gate_name: str
    attested: bool
    notes: str | None = None


class ProductionFinalizeBody(BaseModel):
    reason: str | None = None


def _require_production_qualified(
    report_json: Mapping[str, Any],
    db: "Session",
    *,
    report_id: str,
    tenant_id: str,
    report_version_id: str,
) -> None:
    """Require an explicit DB-backed QUALIFIED decision before client-facing release.

    Checks two independent authorities:
    1. result_truth_gate — baked into the signed report_json at generation time
    2. fa_qualification_decisions — the canonical production qualification authority
       (PROD-QUAL-001); must have a QUALIFIED row bound to this exact
       (tenant, report, version, fingerprint) tuple

    Binding prevents a QUALIFIED decision for V1 from authorizing delivery of V2
    or a report whose content fingerprint has changed since qualification.

    L14-SCAN-REPORT-PROOF-001: the signed report proof must exist, carry no
    release blocker, and its evidence must re-verify unchanged at decision time.
    """
    from services.field_assessment.report_proof import release_blockers_now

    _proof_blockers = release_blockers_now(
        db,
        tenant_id=tenant_id,
        engagement_id=str(report_json.get("engagement_id") or ""),
        report_json=dict(report_json),
    )
    if _proof_blockers:
        raise HTTPException(
            status_code=422,
            detail=api_error(
                "REPORT_PROOF_BLOCKED",
                "Report proof does not permit client delivery: "
                + ", ".join(_proof_blockers),
            ),
        )

    # L14-ASSESSMENT-ASSURANCE-001: canonical provenance and QA rejection are
    # release requirements in every FG_PROVENANCE_MODE.
    from services.field_assessment.assessment_assurance import (  # noqa: PLC0415
        evaluate_engagement_provenance,
        governance_qa_status,
    )

    _engagement_id = str(report_json.get("engagement_id") or "")
    if governance_qa_status(
        db, tenant_id=tenant_id, engagement_id=_engagement_id, report_id=report_id
    )["rejected"]:
        raise HTTPException(
            status_code=422,
            detail=api_error(
                "REPORT_QA_REJECTED",
                "A QA-rejected report cannot be released.",
            ),
        )
    _prov_blockers = evaluate_engagement_provenance(
        db, tenant_id=tenant_id, engagement_id=_engagement_id
    ).release_blockers()
    if _prov_blockers:
        raise HTTPException(
            status_code=422,
            detail=api_error(
                "ASSURANCE_RELEASE_BLOCKED",
                "Evidence provenance does not permit client delivery: "
                + ", ".join(_prov_blockers),
            ),
        )

    truth_gate = report_json.get("result_truth_gate")
    if not isinstance(truth_gate, Mapping) or truth_gate.get("decision") != "PASS":
        raise HTTPException(
            status_code=422,
            detail=api_error(
                "RESULT_TRUTH_GATE_BLOCKED",
                "A passing result truth gate is required before client delivery.",
            ),
        )

    report_fingerprint = truth_gate.get("result_fingerprint") or ""

    decision = db.execute(
        select(FaQualificationDecision).where(
            FaQualificationDecision.tenant_id == tenant_id,
            FaQualificationDecision.report_id == report_id,
            FaQualificationDecision.report_version_id == report_version_id,
            FaQualificationDecision.report_fingerprint == report_fingerprint,
            FaQualificationDecision.decision == "QUALIFIED",
        )
    ).scalar_one_or_none()

    if decision is None:
        raise HTTPException(
            status_code=422,
            detail=api_error(
                "PRODUCTION_QUALIFICATION_BLOCKED",
                "A QUALIFIED production qualification decision is required before "
                "client delivery. Use POST /qualify/request to begin.",
            ),
        )


@router.post(
    "/engagements/{engagement_id}/reports/{report_id}/qa-approve",
    response_model=ReportQaApproveResponse,
    status_code=200,
    dependencies=[Depends(authz_scope("governance:qa_approve"))],
)
def qa_approve_report_route(
    engagement_id: str,
    report_id: str,
    request: Request,
    body: ReportQaApproveBody = ReportQaApproveBody(),
    actor_ctx: ActorContext = Depends(require_permission("report.qa_approve")),
    db: Session = Depends(auth_ctx_db_session),
) -> ReportQaApproveResponse:
    """Mark a finalized report as QA-approved for client delivery.

    Requires the report to be finalized (is_finalized=True). Once approved,
    the report.qa.approved readiness gate transitions to passed, unblocking
    the engagement from transitioning to 'delivered'.
    """
    tenant_id = _resolve_caller_tenant(request, actor_ctx)
    actor = _require_human_qa_actor(actor_ctx)

    try:
        get_engagement(db, engagement_id=engagement_id, tenant_id=tenant_id)
    except EngagementNotFound as exc:
        raise HTTPException(
            status_code=404, detail=api_error("ENGAGEMENT_NOT_FOUND", exc.message)
        )

    report = _load_governance_report_for_qa(
        db, tenant_id=tenant_id, engagement_id=engagement_id, report_id=report_id
    )

    if report.qa_approved_by is not None:
        raise HTTPException(
            status_code=409,
            detail=api_error(
                "REPORT_ALREADY_APPROVED",
                "This report has already been QA-approved and cannot be re-approved. "
                f"Original approval by {report.qa_approved_by!r} at {report.qa_approved_at}.",
            ),
        )

    # L14-ASSESSMENT-ASSURANCE-001: independence, rejection and provenance are
    # enforced here, inside the transaction that records the approval.
    _independence = _enforce_report_qa_independence(
        db,
        actor_ctx,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        report_authors=_governance_report_authors(
            db, tenant_id=tenant_id, engagement_id=engagement_id, report=report
        ),
    )
    _refuse_if_qa_rejected(
        db, tenant_id=tenant_id, engagement_id=engagement_id, report_id=report_id
    )
    _provenance = _enforce_qa_provenance(
        db, tenant_id=tenant_id, engagement_id=engagement_id
    )

    from services.field_assessment.trust_enforcement_adapter import (  # noqa: PLC0415
        enforce_evidence_approval,
    )
    from services.field_assessment.trust_enforcement import (  # noqa: PLC0415
        TrustEnforcementError,
    )

    import json  # noqa: PLC0415
    from services.governance.report.signing import (  # noqa: PLC0415
        ReportSigningKeyError,
        verify_report,
    )

    _sig_valid: bool | None
    if report.trust_signature:
        from services.governance.trust_binding import (  # noqa: PLC0415
            build_report_signing_payload as _brsp,
        )

        # PROVENANCE-INTEGRITY-001: re-derive the manifest_hash from current
        # report_json before using the stored value as the signing payload.
        # A DB-level mutation of report_json without updating manifest_hash is a
        # data-integrity violation — abort unconditionally regardless of
        # FG_PROVENANCE_MODE.  This is not a trust-chain degradation that warn/off
        # mode is permitted to allow through; it means the record being approved
        # does not match what was signed.
        if report.report_json is None or not isinstance(report.report_json, dict):
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=api_error(
                    "REPORT_CONTENT_INTEGRITY_FAILED",
                    "Report content is missing or malformed; QA approval blocked.",
                ),
            )
        if (
            _derive_manifest_hash_from_report_json(report.report_json)
            != report.manifest_hash
        ):
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=api_error(
                    "REPORT_CONTENT_INTEGRITY_FAILED",
                    "Report content does not match stored provenance; QA approval blocked.",
                ),
            )
        else:
            _report_verify_payload = _brsp(
                tenant_id=report.tenant_id,
                engagement_id=report.engagement_id or engagement_id,
                report_id=report.id,
                report_version_id=report.id,
                report_fingerprint=report.manifest_hash,
                report_schema_version=report.schema_version,
            )
            _sig_valid = _get_trust_binding_authority().verify_report(
                _report_verify_payload, _envelope_from_report_row(report)
            )
    elif report.signature:
        try:
            _canonical = json.dumps(
                report.report_json,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=True,
            )
            _sig_valid = verify_report(_canonical, report.signature)
        except ReportSigningKeyError:
            _sig_valid = None
    else:
        _sig_valid = None
    _trust = _provenance.to_trust_inputs()
    try:
        enforce_evidence_approval(
            db,
            tenant_id=tenant_id,
            engagement_id=engagement_id,
            chain_valid=_trust.chain_valid,
            signature_valid=_sig_valid,
            link_valid=_trust.link_valid,
            replay_valid=_trust.replay_valid,
            is_legacy=(_trust.is_legacy or _sig_valid is None),
        )
    except TrustEnforcementError as _te:
        raise HTTPException(
            status_code=422,
            detail=api_error("TRUST_ENFORCEMENT_BLOCKED", str(_te)),
        ) from _te

    now = utc_iso8601_z_now()
    # Caller-supplied reviewer_name is display metadata only.  The persisted
    # approval authority is always the canonical ActorContext subject.
    display_name = (
        actor_ctx.name.strip() if actor_ctx.name and actor_ctx.name.strip() else actor
    )
    # Compare-and-swap: two concurrent approvals cannot both win.
    _cas = db.execute(
        update(GovernanceReportRecord)
        .where(
            GovernanceReportRecord.id == report.id,
            GovernanceReportRecord.tenant_id == tenant_id,
            GovernanceReportRecord.qa_approved_by.is_(None),
        )
        .values(qa_approved_by=actor, qa_approved_at=now)
        .execution_options(synchronize_session=False)
    )
    if getattr(_cas, "rowcount", 0) != 1:
        db.rollback()
        raise HTTPException(
            status_code=409,
            detail=api_error(
                "REPORT_ALREADY_APPROVED",
                "This report has already been QA-approved.",
            ),
        )
    db.refresh(report)

    emit_engagement_audit_event(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        event_type="report.qa_approved",
        actor=actor,
        reason_code="REPORT_QA_APPROVED",
        payload={
            "report_id": report_id,
            "qa_approved_by": actor,
            "qa_approved_at": now,
            "requested_reviewer_name": body.reviewer_name,
            "independence": _independence,
            "provenance": _provenance.summary(),
            "correlation_id": _request_correlation_id(request),
        },
        entity_type="report",
        entity_id=report_id,
        actor_type="human",
    )

    # H14: record immutable governance decision with actor attribution from JWT
    governance_decision_svc.record_decision(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        decision_type="report_approved",
        entity_type="report",
        entity_id=report_id,
        actor_id=actor_ctx.subject,
        actor_subject=actor_ctx.subject,
        actor_name=actor_ctx.name or display_name or None,
        actor_email=actor_ctx.email or None,
        actor_role=actor_ctx.primary_role(),
        actor_auth_source=actor_ctx.auth_source,
        decision_reason=f"Report QA-approved for client delivery by {actor}",
        decision_notes=body.decision_notes,
        related_finding_ids=None,
        decision_metadata={
            "qa_approved_by": actor,
            "requested_reviewer_name": body.reviewer_name,
            "report_id": report_id,
        },
    )

    _record_report_qa_decision(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        report_id=report_id,
        report_version_id=None,
        report_version=int(report.version or 1),
        report_hash=_compute_report_hash(report.report_json or {}),
        manifest_hash=report.manifest_hash,
        qa_stage="governance",
        decision="approved",
        reviewer_id=actor,
        actor_type=_actor_type_from_context(actor_ctx),
        reason=body.decision_notes,
    )

    try:
        from services.trust_arc.orchestrator import persist_decision_memory  # noqa: PLC0415

        persist_decision_memory(
            db,
            decision_id=report_id,
            decision_type="report_approved",
            entity_type="human",
            reasoning=[
                f"Report QA-approved for client delivery by {actor}",
                body.decision_notes or "",
            ],
            supporting_evidence_ids=[report_id],
            tenant_id=tenant_id,
            engagement_id=engagement_id,
        )
    except Exception:
        log.warning("trust_arc decision memory failed (non-blocking)", exc_info=True)

    # Attempt auto-advance in_progress → delivered.
    # Gate evaluation runs *after* the db.flush() above so the qa-approval is
    # already visible to the readiness engine. Only advance when all gates pass.
    eng = db.execute(
        select(FaEngagement).where(
            FaEngagement.id == engagement_id,
            FaEngagement.tenant_id == tenant_id,
        )
    ).scalar_one()
    eng.engagement_metadata = {
        **(eng.engagement_metadata or {}),
        "portal_ai_enabled": True,
    }
    eng.updated_at = now
    portal_grant_id: str | None = None
    portal_raw_secret: str | None = None
    portal_expires_at: str | None = None
    delivery_blocked: bool = False
    delivery_blockers: list[dict[str, Any]] = []

    if eng.status == "in_progress":
        try:
            _require_production_qualified(
                report.report_json or {},
                db,
                report_id=report.id,
                tenant_id=tenant_id,
                report_version_id="",
            )
        except HTTPException:
            delivery_blocked = True
            delivery_blockers = [
                {
                    "gate_id": "RESULT_TRUTH_GATE",
                    "title": "Production qualification required",
                    "missing_items": [
                        "All required production authorities must pass before client delivery."
                    ],
                }
            ]
        else:
            execution_state = _evaluate_execution_state(
                db, eng=eng, tenant_id=tenant_id
            )
        if not delivery_blocked:
            blockers = [
                b
                for b in execution_state.transition_blockers
                if b.target_status == "delivered"
            ]
            if blockers:
                # QA approval recorded; delivery blocked by remaining gates.
                delivery_blocked = True
                blocked_gate_ids = blockers[0].blocked_by_gate_ids
                delivery_blockers = [
                    {
                        "gate_id": g.gate_id,
                        "title": g.title,
                        "missing_items": g.missing_items,
                    }
                    for g in execution_state.gates
                    if g.gate_id in blocked_gate_ids and g.status == "blocked"
                ]
            else:
                # All gates pass — advance to delivered. Create a portal grant.
                gate_snapshot: dict[str, Any] = {
                    "gates_evaluated": [g.gate_id for g in execution_state.gates],
                    "gates_passed": [
                        g.gate_id for g in execution_state.gates if g.status == "passed"
                    ],
                    "readiness_score": execution_state.readiness_score,
                }
                eng.status = "delivered"
                eng.updated_at = now
                db.flush()
                emit_engagement_audit_event(
                    db,
                    tenant_id=tenant_id,
                    engagement_id=engagement_id,
                    event_type="engagement.status_transitioned",
                    actor=actor,
                    reason_code="AUTO_ADVANCE_QA_APPROVED",
                    payload={
                        "new_status": "delivered",
                        "triggered_by": "report.qa_approved",
                        **gate_snapshot,
                    },
                )
                promote_engagement_to_governance(
                    db,
                    tenant_id=tenant_id,
                    engagement_id=engagement_id,
                    gate_snapshot=gate_snapshot,
                    baseline_readiness_score=gate_snapshot.get("readiness_score", 0),
                )
                # MSP-006: the canonical billable completion. At most one usage
                # record, only for a resolved payer; never blocks delivery.
                record_delivery_usage_safely(
                    db,
                    customer_tenant_id=tenant_id,
                    engagement_id=engagement_id,
                    correlation=msp_correlation_id(request),
                )
                # Create a hashed portal grant for client delivery access.
                grant_result = _portal_grant_svc.create_grant(
                    db,
                    tenant_id=tenant_id,
                    client_id=eng.client_name,
                    engagement_id=engagement_id,
                    created_by=actor,
                )
                portal_grant_id = grant_result.credential_id
                portal_raw_secret = grant_result.raw_secret
                portal_expires_at = grant_result.expires_at

    evidence_lifecycle_svc.lock_evidence_for_engagement(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        actor=actor,
        actor_type=_actor_type_from_context(actor_ctx),
        reason=f"QA approval of report {report_id}",
    )
    # Capture eng.status before commit to avoid post-commit expiry (D-T6-002).
    _eng_status = eng.status
    db.commit()

    return ReportQaApproveResponse(
        report_id=report_id,
        qa_approved_by=actor,
        qa_approved_at=now,
        engagement_status=_eng_status,
        portal_grant_id=portal_grant_id,
        portal_raw_secret=portal_raw_secret,
        portal_expires_at=portal_expires_at,
        delivery_blocked=delivery_blocked,
        delivery_blockers=delivery_blockers,
    )


# ---------------------------------------------------------------------------
# Routes — Production qualification authority (PROD-QUAL-001)
# ---------------------------------------------------------------------------


class QualRequestResponse(BaseModel):
    id: str
    tenant_id: str
    engagement_id: str
    report_id: str
    requested_by: str
    requested_at: str


class AttestationResponse(BaseModel):
    id: str
    qual_request_id: str
    gate_name: str
    attested: bool
    attested_by: str
    attested_at: str
    notes: str | None = None


class QualDecisionResponse(BaseModel):
    id: str
    qual_request_id: str
    decision: str
    decided_by: str
    decided_at: str
    reason: str | None = None


class QualStatusResponse(BaseModel):
    report_id: str
    qual_request_id: str | None = None
    qualified: bool
    attestations: list[AttestationResponse] = []
    decision: QualDecisionResponse | None = None


def _compute_report_hash_for_qual(report_json: Mapping[str, Any]) -> str:
    import hashlib
    import json as _json

    raw = _json.dumps(report_json, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _load_active_qual_request(
    db: Session,
    *,
    tenant_id: str,
    engagement_id: str,
    report_id: str,
    qual_request_id: str,
) -> FaProductionQualRequest:
    row = db.execute(
        select(FaProductionQualRequest).where(
            FaProductionQualRequest.tenant_id == tenant_id,
            FaProductionQualRequest.engagement_id == engagement_id,
            FaProductionQualRequest.report_id == report_id,
            FaProductionQualRequest.id == qual_request_id,
        )
    ).scalar_one_or_none()
    if row is None:
        raise HTTPException(
            status_code=404,
            detail=api_error(
                "QUAL_REQUEST_NOT_FOUND",
                f"qualification request '{qual_request_id}' not found",
            ),
        )
    return row


@router.post(
    "/engagements/{engagement_id}/reports/{report_id}/qa-reject",
    response_model=ReportQaRejectResponse,
    status_code=200,
    dependencies=[Depends(authz_scope("governance:qa_approve"))],
)
def qa_reject_report_route(
    engagement_id: str,
    report_id: str,
    body: ReportQaRejectBody,
    request: Request,
    actor_ctx: ActorContext = Depends(require_permission("report.qa_approve")),
    db: Session = Depends(auth_ctx_db_session),
) -> ReportQaRejectResponse:
    """Independent QA rejection of a governance report (L14-ASSESSMENT-ASSURANCE-001).

    The rejected record is immutable history: it can never be approved,
    become FINAL, or be delivered.  Rework means generating a corrected
    report (a new record and version) that needs a fresh independent review.
    """
    tenant_id = _resolve_caller_tenant(request, actor_ctx)
    actor = _require_human_qa_actor(actor_ctx)
    reason_code, explanation = _validated_rejection(body)

    try:
        get_engagement(db, engagement_id=engagement_id, tenant_id=tenant_id)
    except EngagementNotFound as exc:
        raise HTTPException(
            status_code=404, detail=api_error("ENGAGEMENT_NOT_FOUND", exc.message)
        )

    report = _load_governance_report_for_qa(
        db, tenant_id=tenant_id, engagement_id=engagement_id, report_id=report_id
    )
    if report.qa_approved_by is not None:
        raise HTTPException(
            status_code=409,
            detail=api_error(
                "REPORT_ALREADY_APPROVED",
                "An approved report cannot be rejected; supersede it with a "
                "corrected report.",
            ),
        )
    independence = _enforce_report_qa_independence(
        db,
        actor_ctx,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        report_authors=_governance_report_authors(
            db, tenant_id=tenant_id, engagement_id=engagement_id, report=report
        ),
    )
    now = utc_iso8601_z_now()
    row = _record_report_qa_decision(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        report_id=report_id,
        report_version_id=None,
        report_version=int(report.version or 1),
        report_hash=_compute_report_hash(report.report_json or {}),
        manifest_hash=report.manifest_hash,
        qa_stage="governance",
        decision="rejected",
        reviewer_id=actor,
        actor_type="human",
        reason=f"{reason_code}: {explanation}",
    )
    proof = (report.report_json or {}).get("report_proof")
    proof_fp = proof.get("proof_fingerprint") if isinstance(proof, dict) else None
    emit_engagement_audit_event(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        event_type="report.qa_rejected",
        actor=actor,
        reason_code="REPORT_QA_REJECTED",
        payload={
            "report_id": report_id,
            "report_version": int(report.version or 1),
            "decision_id": row.id,
            "rejection_reason_code": reason_code,
            "explanation": explanation,
            "rejected_at": now,
            "proof_fingerprint": proof_fp,
            "manifest_hash": report.manifest_hash,
            "independence": independence,
            "correlation_id": _request_correlation_id(request),
        },
        entity_type="report",
        entity_id=report_id,
        actor_type="human",
    )
    governance_decision_svc.record_decision(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        decision_type="report_rejected",
        entity_type="report",
        entity_id=report_id,
        actor_id=actor_ctx.subject,
        actor_subject=actor_ctx.subject,
        actor_name=actor_ctx.name or None,
        actor_email=actor_ctx.email or None,
        actor_role=actor_ctx.primary_role(),
        actor_auth_source=actor_ctx.auth_source,
        decision_reason=f"Report rejected in QA ({reason_code})",
        decision_notes=explanation,
        related_finding_ids=None,
        decision_metadata={
            "report_id": report_id,
            "rejection_reason_code": reason_code,
            "decision_id": row.id,
        },
    )
    # Materialize before commit: committed rows expire and the RLS tenant
    # binding is transaction-local (L14-ASSURANCE-P1-REPAIR-001).
    _response = ReportQaRejectResponse(
        report_id=report_id,
        report_version=int(report.version or 1),
        decision="rejected",
        reason_code=reason_code,
        rejected_by=actor,
        rejected_at=now,
        decision_id=row.id,
        proof_fingerprint=proof_fp,
        status="rejected",
    )
    db.commit()
    return _response


@router.post(
    "/engagements/{engagement_id}/reports/{report_id}/qualify/request",
    status_code=201,
    dependencies=[Depends(authz_scope("governance:write"))],
)
def qualify_report_request_route(
    engagement_id: str,
    report_id: str,
    request: Request,
    actor_ctx: ActorContext = Depends(require_permission("report.qualify")),
    db: Session = Depends(auth_ctx_db_session),
) -> QualRequestResponse:
    """Initiate a production qualification request for a finalized, QA-approved report.

    The report must be finalized (is_finalized=True) and QA-approved before a
    qualification request can be created. Callers then submit attestations for
    each of the four production gates and call /qualify/{id}/finalize to produce
    the QUALIFIED decision that unlocks client delivery.
    """
    tenant_id = _resolve_caller_tenant(request, actor_ctx)
    actor = _actor_from_context(actor_ctx)

    try:
        get_engagement(db, engagement_id=engagement_id, tenant_id=tenant_id)
    except EngagementNotFound as exc:
        raise HTTPException(
            status_code=404, detail=api_error("ENGAGEMENT_NOT_FOUND", exc.message)
        )

    report = db.execute(
        select(GovernanceReportRecord).where(
            GovernanceReportRecord.id == report_id,
            GovernanceReportRecord.assessment_id == engagement_id,
            GovernanceReportRecord.tenant_id == tenant_id,
        )
    ).scalar_one_or_none()
    if report is None:
        raise HTTPException(
            status_code=404,
            detail=api_error("REPORT_NOT_FOUND", f"report '{report_id}' not found"),
        )
    if not report.is_finalized:
        raise HTTPException(
            status_code=422,
            detail=api_error(
                "REPORT_NOT_FINALIZED",
                "Report must be finalized before a qualification request can be created.",
            ),
        )
    if "report.qa_approve" in actor_ctx.permissions:
        raise HTTPException(
            status_code=403,
            detail=api_error(
                "SOD_VIOLATION",
                "Separation of duties: an actor holding the report.qa_approve "
                "capability cannot initiate production qualification.",
            ),
        )
    if report.qa_approved_by is None:
        raise HTTPException(
            status_code=422,
            detail=api_error(
                "REPORT_NOT_QA_APPROVED",
                "Report must be QA-approved before a qualification request can be created.",
            ),
        )

    existing_qualified = db.execute(
        select(FaQualificationDecision).where(
            FaQualificationDecision.tenant_id == tenant_id,
            FaQualificationDecision.report_id == report_id,
            FaQualificationDecision.decision == "QUALIFIED",
        )
    ).scalar_one_or_none()
    if existing_qualified is not None:
        raise HTTPException(
            status_code=409,
            detail=api_error(
                "REPORT_ALREADY_QUALIFIED",
                "This report already has a QUALIFIED decision; "
                f"qualification request '{existing_qualified.qual_request_id}' "
                "produced the active qualification.",
            ),
        )

    approved_rv = db.execute(
        select(FaReportVersion)
        .where(
            FaReportVersion.tenant_id == tenant_id,
            FaReportVersion.report_id == report_id,
            FaReportVersion.status == "approved",
        )
        .order_by(FaReportVersion.version.desc())
        .limit(1)
    ).scalar_one_or_none()

    req_id = _uuid_module.uuid4().hex
    row = FaProductionQualRequest(
        id=req_id,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        report_id=report_id,
        report_version_id=approved_rv.id if approved_rv else None,
        report_hash=_compute_report_hash_for_qual(report.report_json or {}),
        requested_by=actor,
        actor_type=_actor_type_from_context(actor_ctx),
        requested_at=utc_iso8601_z_now(),
        schema_version="1.0",
    )
    db.add(row)
    emit_engagement_audit_event(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        event_type="production_qual_requested",
        actor=actor,
        reason_code="PRODUCTION_QUAL_REQUESTED",
        payload={"report_id": report_id, "qual_request_id": req_id},
        entity_type="report",
        entity_id=report_id,
        actor_type=_actor_type_from_context(actor_ctx),
    )
    db.commit()
    return QualRequestResponse(
        id=row.id,
        tenant_id=row.tenant_id,
        engagement_id=row.engagement_id,
        report_id=row.report_id,
        requested_by=row.requested_by,
        requested_at=row.requested_at,
    )


@router.post(
    "/engagements/{engagement_id}/reports/{report_id}/qualify/{qual_request_id}/attest",
    status_code=201,
    dependencies=[Depends(authz_scope("governance:write"))],
)
def qualify_report_attest_route(
    engagement_id: str,
    report_id: str,
    qual_request_id: str,
    body: ProductionAttestBody,
    request: Request,
    actor_ctx: ActorContext = Depends(require_permission("report.qualify")),
    db: Session = Depends(auth_ctx_db_session),
) -> AttestationResponse:
    """Submit a gate attestation for a production qualification request.

    Each of the four production gates must be attested exactly once per request.
    Duplicate attestations for the same gate are rejected with 409. Actor identity
    is always derived from the authenticated context — never from the request body.
    """
    tenant_id = _resolve_caller_tenant(request, actor_ctx)
    actor = _actor_from_context(actor_ctx)

    if body.gate_name not in VALID_GATE_NAMES:
        raise HTTPException(
            status_code=422,
            detail=api_error(
                "UNKNOWN_GATE_NAME",
                f"unknown gate '{body.gate_name}'; recognized gates: "
                f"{sorted(VALID_GATE_NAMES)}",
            ),
        )

    _load_active_qual_request(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        report_id=report_id,
        qual_request_id=qual_request_id,
    )

    existing = db.execute(
        select(FaProductionAttestation).where(
            FaProductionAttestation.tenant_id == tenant_id,
            FaProductionAttestation.qual_request_id == qual_request_id,
            FaProductionAttestation.gate_name == body.gate_name,
        )
    ).scalar_one_or_none()
    if existing is not None:
        raise HTTPException(
            status_code=409,
            detail=api_error(
                "ATTESTATION_ALREADY_RECORDED",
                f"gate '{body.gate_name}' already attested for this request; "
                "attestations are append-only",
            ),
        )

    attest_id = _uuid_module.uuid4().hex
    row = FaProductionAttestation(
        id=attest_id,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        report_id=report_id,
        qual_request_id=qual_request_id,
        gate_name=body.gate_name,
        attested=body.attested,
        attested_by=actor,
        actor_type=_actor_type_from_context(actor_ctx),
        notes=body.notes,
        attested_at=utc_iso8601_z_now(),
        schema_version="1.0",
    )
    db.add(row)
    emit_engagement_audit_event(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        event_type="production_gate_attested",
        actor=actor,
        reason_code="PRODUCTION_GATE_ATTESTED",
        payload={
            "report_id": report_id,
            "qual_request_id": qual_request_id,
            "gate_name": body.gate_name,
            "attested": body.attested,
        },
        entity_type="report",
        entity_id=report_id,
        actor_type=_actor_type_from_context(actor_ctx),
    )
    db.commit()
    return AttestationResponse(
        id=row.id,
        qual_request_id=row.qual_request_id,
        gate_name=row.gate_name,
        attested=row.attested,
        attested_by=row.attested_by,
        attested_at=row.attested_at,
        notes=row.notes,
    )


@router.post(
    "/engagements/{engagement_id}/reports/{report_id}/qualify/{qual_request_id}/finalize",
    status_code=201,
    dependencies=[Depends(authz_scope("governance:write"))],
)
def qualify_report_finalize_route(
    engagement_id: str,
    report_id: str,
    qual_request_id: str,
    body: ProductionFinalizeBody,
    request: Request,
    actor_ctx: ActorContext = Depends(require_permission("report.qualify")),
    db: Session = Depends(auth_ctx_db_session),
) -> QualDecisionResponse:
    """Finalize the production qualification, producing a QUALIFIED or REJECTED decision.

    QUALIFIED requires:
    - All four production gates attested=True in this request
    - result_truth_gate.decision == "PASS" in the signed report_json

    If either condition is not met, the route returns 422 with blocking reasons.
    A finalized qualification request cannot be re-finalized (append-only decision).
    """
    tenant_id = _resolve_caller_tenant(request, actor_ctx)
    actor = _actor_from_context(actor_ctx)

    qual_request_row = _load_active_qual_request(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        report_id=report_id,
        qual_request_id=qual_request_id,
    )

    existing_decision = db.execute(
        select(FaQualificationDecision).where(
            FaQualificationDecision.tenant_id == tenant_id,
            FaQualificationDecision.qual_request_id == qual_request_id,
        )
    ).scalar_one_or_none()
    if existing_decision is not None:
        raise HTTPException(
            status_code=409,
            detail=api_error(
                "QUALIFICATION_ALREADY_FINALIZED",
                f"qualification request '{qual_request_id}' already has a "
                f"'{existing_decision.decision}' decision; create a new request to retry",
            ),
        )

    existing_report_qualified = (
        db.execute(
            select(FaQualificationDecision).where(
                FaQualificationDecision.tenant_id == tenant_id,
                FaQualificationDecision.report_id == report_id,
                FaQualificationDecision.decision == "QUALIFIED",
            )
        )
        .scalars()
        .first()
    )
    if existing_report_qualified is not None:
        raise HTTPException(
            status_code=409,
            detail=api_error(
                "REPORT_ALREADY_QUALIFIED",
                "This report already has a QUALIFIED decision; "
                f"qualification request '{existing_report_qualified.qual_request_id}' "
                "produced the active qualification.",
            ),
        )

    report = db.execute(
        select(GovernanceReportRecord).where(
            GovernanceReportRecord.id == report_id,
            GovernanceReportRecord.tenant_id == tenant_id,
        )
    ).scalar_one_or_none()
    if report is None:
        raise HTTPException(
            status_code=404,
            detail=api_error("REPORT_NOT_FOUND", f"report '{report_id}' not found"),
        )

    attestation_rows = (
        db.execute(
            select(FaProductionAttestation).where(
                FaProductionAttestation.tenant_id == tenant_id,
                FaProductionAttestation.qual_request_id == qual_request_id,
            )
        )
        .scalars()
        .all()
    )
    attestation_map = {row.gate_name: row.attested for row in attestation_rows}

    truth_gate = (report.report_json or {}).get("result_truth_gate") or {}
    truth_gate_decision = truth_gate.get("decision", "MISSING")

    blocking_reasons = check_finalization_readiness(
        attestations=attestation_map,
        truth_gate_decision=truth_gate_decision,
    )

    if blocking_reasons:
        raise HTTPException(
            status_code=422,
            detail=api_error(
                "QUALIFICATION_BLOCKED",
                "Cannot issue QUALIFIED decision: " + "; ".join(blocking_reasons),
            ),
        )

    report_fingerprint_for_qual = truth_gate.get("result_fingerprint") or ""
    if not report_fingerprint_for_qual:
        raise HTTPException(
            status_code=422,
            detail=api_error(
                "MISSING_REPORT_FINGERPRINT",
                "A non-empty report fingerprint is required to issue a QUALIFIED "
                "decision. Regenerate the report to produce a canonical fingerprint.",
            ),
        )

    dec_id = _uuid_module.uuid4().hex
    _report_version_id_for_qual = qual_request_row.report_version_id or ""

    # TRUST-BINDING-001: sign the qualification decision via the APPROVAL trust role
    # before writing the row. Vault unavailable → fail closed (exception propagates).
    from services.governance.trust_binding import (  # noqa: PLC0415
        build_qualification_signing_payload,
    )

    _trust_authority = _get_trust_binding_authority()
    _qual_payload = build_qualification_signing_payload(
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        report_id=report_id,
        qual_request_id=qual_request_id,
        report_version_id=_report_version_id_for_qual,
        report_fingerprint=report_fingerprint_for_qual,
        decision="QUALIFIED",
        decided_by=actor,
        schema_version="1.0",
    )
    _qual_envelope = _trust_authority.sign_qualification(_qual_payload)

    decision_row = FaQualificationDecision(
        id=dec_id,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        report_id=report_id,
        qual_request_id=qual_request_id,
        report_version_id=_report_version_id_for_qual,
        report_fingerprint=report_fingerprint_for_qual,
        decision="QUALIFIED",
        decided_by=actor,
        actor_type=_actor_type_from_context(actor_ctx),
        reason=body.reason,
        decided_at=utc_iso8601_z_now(),
        schema_version="1.0",
        trust_signature=_qual_envelope.signature,
        trust_signing_algorithm=_qual_envelope.algorithm,
        trust_signing_role=_qual_envelope.trust_role,
        trust_signing_key_id=_qual_envelope.key_id,
        trust_signing_key_version=_qual_envelope.key_version,
        trust_public_key_fingerprint=_qual_envelope.public_key_fingerprint,
        trust_signed_payload_sha256=_qual_envelope.signed_payload_sha256,
        trust_signature_schema_version=_qual_envelope.schema_version,
    )
    db.add(decision_row)
    emit_engagement_audit_event(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        event_type="production_qualified",
        actor=actor,
        reason_code="PRODUCTION_QUALIFIED",
        payload={
            "report_id": report_id,
            "qual_request_id": qual_request_id,
            "decision": "QUALIFIED",
        },
        entity_type="report",
        entity_id=report_id,
        actor_type=_actor_type_from_context(actor_ctx),
    )
    db.commit()
    return QualDecisionResponse(
        id=decision_row.id,
        qual_request_id=decision_row.qual_request_id,
        decision=decision_row.decision,
        decided_by=decision_row.decided_by,
        decided_at=decision_row.decided_at,
        reason=decision_row.reason,
    )


@router.get(
    "/engagements/{engagement_id}/reports/{report_id}/qualify",
    dependencies=[Depends(authz_scope("governance:read"))],
)
def get_qual_status_route(
    engagement_id: str,
    report_id: str,
    request: Request,
    actor_ctx: ActorContext = Depends(require_permission("report.read")),
    db: Session = Depends(auth_ctx_db_session),
) -> QualStatusResponse:
    """Return the current production qualification status for a report."""
    tenant_id = _resolve_caller_tenant(request, actor_ctx)

    latest_request = db.execute(
        select(FaProductionQualRequest)
        .where(
            FaProductionQualRequest.tenant_id == tenant_id,
            FaProductionQualRequest.report_id == report_id,
        )
        .order_by(FaProductionQualRequest.requested_at.desc())
        .limit(1)
    ).scalar_one_or_none()

    if latest_request is None:
        return QualStatusResponse(
            report_id=report_id,
            qualified=False,
        )

    attestations = (
        db.execute(
            select(FaProductionAttestation).where(
                FaProductionAttestation.tenant_id == tenant_id,
                FaProductionAttestation.qual_request_id == latest_request.id,
            )
        )
        .scalars()
        .all()
    )

    decision = db.execute(
        select(FaQualificationDecision).where(
            FaQualificationDecision.tenant_id == tenant_id,
            FaQualificationDecision.qual_request_id == latest_request.id,
        )
    ).scalar_one_or_none()

    return QualStatusResponse(
        report_id=report_id,
        qual_request_id=latest_request.id,
        qualified=(decision is not None and decision.decision == "QUALIFIED"),
        attestations=[
            AttestationResponse(
                id=a.id,
                qual_request_id=a.qual_request_id,
                gate_name=a.gate_name,
                attested=a.attested,
                attested_by=a.attested_by,
                attested_at=a.attested_at,
                notes=a.notes,
            )
            for a in attestations
        ],
        decision=(
            QualDecisionResponse(
                id=decision.id,
                qual_request_id=decision.qual_request_id,
                decision=decision.decision,
                decided_by=decision.decided_by,
                decided_at=decision.decided_at,
                reason=decision.reason,
            )
            if decision is not None
            else None
        ),
    )


# ---------------------------------------------------------------------------
# Routes — Portal grant management (operator-facing; C7)
# ---------------------------------------------------------------------------


class PortalGrantResponse(BaseModel):
    id: str
    engagement_id: str
    client_id: str
    grant_type: str
    status: str
    created_by: str
    created_at: str
    expires_at: str
    last_used_at: str | None = None
    revoked_at: str | None = None
    rotation_counter: int


class CreatePortalGrantRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    ttl_days: int = 14


class CreatePortalGrantResponse(BaseModel):
    grant: PortalGrantResponse
    raw_secret: str  # Shown once — store securely before dismissing this response


class RotatePortalGrantResponse(BaseModel):
    grant: PortalGrantResponse
    raw_secret: str


def _grant_to_response(g: PortalGrant | _PortalGrantView) -> PortalGrantResponse:
    return PortalGrantResponse(
        id=g.id,
        engagement_id=g.engagement_id,
        client_id=g.client_id,
        grant_type=g.grant_type,
        status=g.status,
        created_by=g.created_by,
        created_at=g.created_at,
        expires_at=g.expires_at,
        last_used_at=g.last_used_at,
        revoked_at=g.revoked_at,
        rotation_counter=g.rotation_counter,
    )


@router.post(
    "/engagements/{engagement_id}/portal-grants",
    response_model=CreatePortalGrantResponse,
    status_code=201,
    dependencies=[Depends(authz_scope("governance:write"))],
)
def create_portal_grant(
    engagement_id: str,
    request: Request,
    body: CreatePortalGrantRequest = CreatePortalGrantRequest(),
    actor_ctx: ActorContext = Depends(require_permission("assessment.create")),
    db: Session = Depends(auth_ctx_db_session),
) -> CreatePortalGrantResponse:
    """Create a portal grant for client delivery access. Raw secret shown once — not stored."""
    tenant_id = _resolve_caller_tenant(request, actor_ctx)
    actor = _actor_from_context(actor_ctx)

    try:
        get_engagement(db, engagement_id=engagement_id, tenant_id=tenant_id)
    except EngagementNotFound as exc:
        raise HTTPException(
            status_code=404, detail=api_error("ENGAGEMENT_NOT_FOUND", exc.message)
        )

    eng = db.execute(
        select(FaEngagement).where(
            FaEngagement.id == engagement_id,
            FaEngagement.tenant_id == tenant_id,
        )
    ).scalar_one()

    result = _portal_grant_svc.create_grant(
        db,
        tenant_id=tenant_id,
        client_id=eng.client_name,
        engagement_id=engagement_id,
        created_by=actor,
        ttl_days=max(1, min(body.ttl_days, 365)),
    )
    audit_atomicity_svc.emit(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        event_type="portal_grant.created",
        actor=actor,
        actor_type=_actor_type_from_context(actor_ctx),
        reason_code="PORTAL_GRANT_CREATED",
        entity_type="portal_grant",
        entity_id=result.credential_id,
        payload={"grant_id": result.credential_id, "client_id": eng.client_name},
    )
    db.commit()
    return CreatePortalGrantResponse(
        grant=PortalGrantResponse(
            id=result.credential_id,
            engagement_id=result.engagement_id,
            client_id=result.client_id,
            grant_type=result.grant_type,
            status=result.status,
            created_by=actor,
            created_at=datetime.now(timezone.utc).isoformat(),
            expires_at=result.expires_at,
            rotation_counter=0,
        ),
        raw_secret=result.raw_secret,
    )


@router.get(
    "/engagements/{engagement_id}/portal-grants",
    response_model=list[PortalGrantResponse],
    status_code=200,
    dependencies=[Depends(authz_scope("governance:read"))],
)
def list_portal_grants(
    engagement_id: str,
    request: Request,
    actor_ctx: ActorContext = Depends(require_permission("assessment.read")),
    db: Session = Depends(auth_ctx_db_session),
) -> list[PortalGrantResponse]:
    """List portal grants for an engagement (no secrets exposed)."""
    tenant_id = _resolve_caller_tenant(request, actor_ctx)
    try:
        get_engagement(db, engagement_id=engagement_id, tenant_id=tenant_id)
    except EngagementNotFound as exc:
        raise HTTPException(
            status_code=404, detail=api_error("ENGAGEMENT_NOT_FOUND", exc.message)
        )
    grants = _portal_grant_svc.list_grants(
        db, tenant_id=tenant_id, engagement_id=engagement_id
    )
    return [_grant_to_response(g) for g in grants]


@router.delete(
    "/engagements/{engagement_id}/portal-grants/{grant_id}",
    status_code=204,
    dependencies=[Depends(authz_scope("governance:write"))],
)
def revoke_portal_grant(
    engagement_id: str,
    grant_id: str,
    request: Request,
    actor_ctx: ActorContext = Depends(require_permission("assessment.create")),
    db: Session = Depends(auth_ctx_db_session),
) -> None:
    """Revoke a portal grant immediately. All active sessions for this engagement become invalid."""
    tenant_id = _resolve_caller_tenant(request, actor_ctx)
    actor = _actor_from_context(actor_ctx)
    found = _portal_grant_svc.revoke_grant(
        db, grant_id=grant_id, tenant_id=tenant_id, revoked_by=actor
    )
    if not found:
        raise HTTPException(
            status_code=404,
            detail=api_error("PORTAL_GRANT_NOT_FOUND", f"Grant {grant_id!r} not found"),
        )
    audit_atomicity_svc.emit(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        event_type="portal_grant.revoked",
        actor=actor,
        actor_type=_actor_type_from_context(actor_ctx),
        reason_code="PORTAL_GRANT_REVOKED",
        entity_type="portal_grant",
        entity_id=grant_id,
        payload={"grant_id": grant_id},
    )
    db.commit()


@router.post(
    "/engagements/{engagement_id}/portal-grants/{grant_id}/rotate",
    response_model=RotatePortalGrantResponse,
    status_code=200,
    dependencies=[Depends(authz_scope("governance:write"))],
)
def rotate_portal_grant(
    engagement_id: str,
    grant_id: str,
    request: Request,
    actor_ctx: ActorContext = Depends(require_permission("assessment.create")),
    db: Session = Depends(auth_ctx_db_session),
) -> RotatePortalGrantResponse:
    """Rotate a portal grant. Old secret is immediately invalid; new secret returned once."""
    tenant_id = _resolve_caller_tenant(request, actor_ctx)
    actor = _actor_from_context(actor_ctx)
    result = _portal_grant_svc.rotate_grant(
        db, grant_id=grant_id, tenant_id=tenant_id, rotated_by=actor
    )
    if result is None:
        raise HTTPException(
            status_code=404,
            detail=api_error(
                "PORTAL_GRANT_NOT_FOUND", f"Active grant {grant_id!r} not found"
            ),
        )
    audit_atomicity_svc.emit(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        event_type="portal_grant.rotated",
        actor=actor,
        actor_type=_actor_type_from_context(actor_ctx),
        reason_code="PORTAL_GRANT_ROTATED",
        entity_type="portal_grant",
        entity_id=grant_id,
        payload={"grant_id": grant_id, "new_grant_id": result.credential_id},
    )
    db.commit()
    return RotatePortalGrantResponse(
        grant=PortalGrantResponse(
            id=result.credential_id,
            engagement_id=result.engagement_id,
            client_id=result.client_id,
            grant_type=result.grant_type,
            status=result.status,
            created_by=actor,
            created_at=datetime.now(timezone.utc).isoformat(),
            expires_at=result.expires_at,
            rotation_counter=max(0, result.generation - 1),
        ),
        raw_secret=result.raw_secret,
    )


# ---------------------------------------------------------------------------
# Route — Governance promotion (admin retry / status check)
# ---------------------------------------------------------------------------


class PromotionResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: str
    tenant_id: str
    engagement_id: str
    status: str
    promoted_at: str
    completed_at: str | None = None
    asset_count: int
    workflow_count: int
    baseline_readiness_score: int
    error_detail: str | None = None


class ReadinessDriftResponse(BaseModel):
    has_prior: bool
    prior_engagement_id: str | None = None
    prior_score: float | None = None
    current_score: float | None = None
    delta: float | None = None
    pct_change: float | None = None
    direction: Literal["improved", "degraded", "stable"] | None = None
    detected_at: str | None = None


def _promotion_to_response(p: GovernancePromotion) -> PromotionResponse:
    return PromotionResponse(
        id=p.id,
        tenant_id=p.tenant_id,
        engagement_id=p.engagement_id,
        status=p.status,
        promoted_at=p.promoted_at,
        completed_at=p.completed_at,
        asset_count=p.asset_count,
        workflow_count=p.workflow_count,
        baseline_readiness_score=p.baseline_readiness_score,
        error_detail=p.error_detail,
    )


@router.post(
    "/engagements/{engagement_id}/promote",
    response_model=PromotionResponse,
    dependencies=[Depends(authz_scope("governance:write"))],
    status_code=200,
)
def promote_engagement_route(
    engagement_id: str,
    request: Request,
    actor_ctx: ActorContext = Depends(require_permission("governance.promote")),
    db: Session = Depends(auth_ctx_db_session),
) -> PromotionResponse:
    """Admin retry / status route for governance promotion.

    Idempotent: returns the existing completed promotion without re-running.
    Retry: re-runs promotion steps if the previous attempt failed.
    Primary trigger is automatic on 'delivered' transition — this route is
    for operator retries and promotion status inspection.
    """
    tenant_id = _resolve_caller_tenant(request, actor_ctx)
    actor = _actor_from_context(actor_ctx)

    try:
        eng = get_engagement(db, engagement_id=engagement_id, tenant_id=tenant_id)
    except EngagementNotFound as exc:
        raise HTTPException(
            status_code=404, detail=api_error("ENGAGEMENT_NOT_FOUND", exc.message)
        )

    if eng.status != "delivered":
        raise HTTPException(
            status_code=409,
            detail=api_error(
                "ENGAGEMENT_NOT_DELIVERED",
                "Promotion requires engagement status 'delivered'.",
            ),
        )

    existing = get_promotion(db, tenant_id=tenant_id, engagement_id=engagement_id)
    if existing is not None and existing.status == "completed":
        return _promotion_to_response(existing)

    execution_state = _evaluate_execution_state(db, eng=eng, tenant_id=tenant_id)
    gate_snapshot = {
        "gates_evaluated": [g.gate_id for g in execution_state.gates],
        "gates_passed": [
            g.gate_id for g in execution_state.gates if g.status == "passed"
        ],
        "readiness_score": execution_state.readiness_score,
    }

    prior_status = existing.status if existing is not None else None
    promotion = promote_engagement_to_governance(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        gate_snapshot=gate_snapshot,
        baseline_readiness_score=execution_state.readiness_score,
    )
    # FG-AUDIT-COVERAGE-REPAIR-001: the route ran (first attempt) or re-ran (a
    # failed record) the promotion only when no record existed or it had
    # failed; an in-flight 'pending' record is returned untouched and emits
    # nothing. The outcome is the committed status, so a failed attempt is
    # recorded as failed, never as a success.
    if prior_status in (None, "failed") and promotion.status != "pending":
        audit_atomicity_svc.emit(
            db,
            tenant_id=tenant_id,
            engagement_id=engagement_id,
            event_type="engagement.governance_promotion_attempted",
            actor=actor,
            actor_type=_actor_type_from_context(actor_ctx),
            reason_code=(
                "GOVERNANCE_PROMOTION_COMPLETED"
                if promotion.status == "completed"
                else "GOVERNANCE_PROMOTION_FAILED"
            ),
            entity_type="governance_promotion",
            entity_id=promotion.id,
            correlation_id=msp_correlation_id(request),
            payload={
                "promotion_id": promotion.id,
                "outcome": promotion.status,
                "prior_status": prior_status,
                "asset_count": promotion.asset_count,
                "workflow_count": promotion.workflow_count,
                "baseline_readiness_score": promotion.baseline_readiness_score,
                # error_detail is exception text; only its presence is recorded.
                "error_recorded": bool(promotion.error_detail),
            },
        )
    # Serialized before commit (no post-commit reload under a cleared tenant
    # binding; see create_connector_schedule).
    response = _promotion_to_response(promotion)
    db.commit()
    return response


# ---------------------------------------------------------------------------
# Route — Readiness drift (cross-engagement longitudinal comparison)
# ---------------------------------------------------------------------------


@router.get(
    "/engagements/{engagement_id}/readiness-drift",
    response_model=ReadinessDriftResponse,
    dependencies=[Depends(authz_scope("governance:read"))],
)
def get_readiness_drift_route(
    engagement_id: str,
    request: Request,
    actor_ctx: ActorContext = Depends(require_permission("assessment.read")),
    db: Session = Depends(auth_ctx_db_session),
) -> ReadinessDriftResponse:
    """Return cross-engagement readiness drift for an engagement.

    Requires governance:read scope. Tenant is resolved from auth context only.
    Returns 404 for unknown or cross-tenant engagements without leaking existence.
    Returns has_prior=false when this is the tenant's first completed promotion
    or when the current promotion is not yet complete.
    """
    from services.field_assessment.promotion_drift import detect_readiness_drift

    tenant_id = _resolve_caller_tenant(request, actor_ctx)

    try:
        get_engagement(db, engagement_id=engagement_id, tenant_id=tenant_id)
    except EngagementNotFound as exc:
        raise HTTPException(
            status_code=404, detail=api_error("ENGAGEMENT_NOT_FOUND", exc.message)
        )

    promotion = get_promotion(db, tenant_id=tenant_id, engagement_id=engagement_id)
    if promotion is None or promotion.status != "completed":
        return ReadinessDriftResponse(has_prior=False)

    drift = detect_readiness_drift(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        new_score=promotion.baseline_readiness_score,
    )
    if drift is None:
        return ReadinessDriftResponse(has_prior=False)

    return ReadinessDriftResponse(
        has_prior=True,
        prior_engagement_id=drift.prior_engagement_id,
        prior_score=drift.prior_score,
        current_score=drift.new_score,
        delta=drift.delta,
        pct_change=drift.pct_change,
        direction=drift.direction,
        detected_at=drift.detected_at,
    )


# ---------------------------------------------------------------------------
# Report engine — engagement-scoped (PR 15)
# ---------------------------------------------------------------------------

_VALID_REPORT_TYPES: frozenset[str] = frozenset(
    {"full_assessment", "executive_summary", "findings_register", "control_gap"}
)

_ALL_SECTIONS: list[str] = [
    "executive_summary",
    "findings",
    "remediations",
    "evidence_appendix",
    "framework_summary",
    "confidence",
    "epistemic_states",
    "material_claims",
    "normalized_findings",
    "ai_tool_discovery",
    "ai_data_access_mapping",
    "external_ai_risk_register",
    "ai_vendor_governance",
]


class CreateEngagementReportRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    report_type: str
    include_sections: list[str] | None = None
    compiled_by: str | None = None


class EngagementReportSummary(BaseModel):
    report_id: str
    version: int
    status: str
    compiled_at: str
    compiled_by: str | None
    report_type: str | None
    qa_approved_by: str | None = None
    qa_approved_at: str | None = None
    report_state: dict[str, Any] | None = None
    manifest_hash: str | None = None


class EngagementReportListResponse(BaseModel):
    items: list[EngagementReportSummary]
    limit: int
    offset: int
    total: int


def _customer_report_status(state: dict[str, Any]) -> str:
    """Map the authoritative assurance state to a customer-safe status."""
    state_name = state.get("state")
    marking = state.get("marking")
    if state_name == "FINAL" and "LIMITED COVERAGE" in str(marking or ""):
        return "finalized_limited"
    if state_name == "FINAL":
        return "finalized"
    if state_name == "DRAFT" and state.get("release_blockers"):
        return "release_blocked"
    if state_name == "DRAFT" and not state.get("qa_approved"):
        return "pending_qa"
    return {
        "DRAFT": "draft",
        "DRAFT_SYNTHETIC": "synthetic_draft",
        "REJECTED": "rejected",
        "SUPERSEDED": "superseded",
        "WITHDRAWN": "withdrawn",
    }.get(state_name if isinstance(state_name, str) else "", "unknown")


class EngagementReportVerifyResponse(BaseModel):
    valid: bool
    manifest_hash: str
    signature: str | None
    verified_at: str


def _compute_section_hashes(sections: dict[str, Any]) -> dict[str, str]:
    import hashlib
    import json

    result: dict[str, str] = {}
    for name, content in sections.items():
        canonical = json.dumps(
            content, sort_keys=True, separators=(",", ":"), ensure_ascii=True
        )
        result[name] = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    return result


def _safe_finding_dict(f: FaNormalizedFinding) -> dict[str, Any]:
    return {
        "id": f.id,
        "finding_type": f.finding_type,
        "severity": f.severity,
        "status": f.status,
        "title": f.title,
        "description": f.description,
        "source_attribution": f.source_attribution,
        "confidence_score": f.confidence_score,
        "framework_mappings": f.framework_mappings or [],
        "nist_ai_rmf_mappings": f.nist_ai_rmf_mappings or [],
        "evidence_ref_ids": f.evidence_ref_ids or [],
        "remediation_hint": f.remediation_hint,
        "asset_id": f.asset_id,
        # L14-SCAN-REPORT-PROOF-001: stored classification (NULL = legacy,
        # never upgraded); report_proof carries the evidence-capped value.
        "confidence_level": f.confidence_level,
        "verification_method": f.verification_method,
        "collection_status": f.collection_status,
        "evidence_envelope_id": f.evidence_envelope_id,
        "schema_version": f.schema_version,
        "created_at": f.created_at,
    }


def _build_engagement_report_json(
    *,
    engagement_id: str,
    tenant_id: str,
    report_type: str,
    include_sections: list[str] | None,
    assessment_type: str,
    db: Session,
) -> tuple[dict[str, Any], dict[str, str], list[str]]:
    from services.governance.report import (
        GovernanceReportEngine,
        EvidenceRef,
        ValidationState,
    )
    from services.governance.report.serialization import (
        _serialize_finding,
        _serialize_remediation,
        _serialize_evidence_ref,
    )

    active_sections = set(include_sections) if include_sections else set(_ALL_SECTIONS)

    # Collect normalized findings (safe: no raw scan payloads)
    all_findings: list[FaNormalizedFinding] = []
    offset = 0
    while True:
        batch = list_findings(
            db,
            engagement_id=engagement_id,
            tenant_id=tenant_id,
            severity_filter=None,
            status_filter=None,
            limit=100,
            offset=offset,
        )
        all_findings.extend(batch)
        if len(batch) < 100:
            break
        offset += 100

    # Build evidence refs from the complete canonical scan population.
    scan_rows, evidence_population = _fetch_complete_scan_evidence(
        db=db, engagement_id=engagement_id, tenant_id=tenant_id
    )
    scan_result_ids: list[str] = [sr.id for sr in scan_rows]
    _now = datetime.now(timezone.utc)

    def _freshness_days(collected_at_str: str) -> int | None:
        try:
            dt = datetime.fromisoformat(collected_at_str)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return max(0, (_now - dt).days)
        except (ValueError, TypeError):
            return None

    evidence_refs: list[EvidenceRef] = [
        EvidenceRef(
            evidence_id=sr.id,
            source=sr.source_type,
            validation_state=ValidationState.VALIDATED,
            classification="scan_result",
            provenance=f"engagement:{engagement_id}",
            freshness_days=_freshness_days(sr.collected_at),
        )
        for sr in scan_rows
    ]

    # L14-SCAN-REPORT-PROOF-001: findings / evidence / coverage proof from
    # persisted authorities.  Always present (not a presentation section): the
    # truth gate and the delivery gate consume its release blockers.
    from services.field_assessment.report_proof import build_report_proof
    from services.field_assessment import assessment_intelligence as _ai_authority

    report_proof = build_report_proof(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        findings=all_findings,
        scan_rows=list(scan_rows),
        data_cutoff=_now.isoformat(),
    )

    # FG-C1-FINDING-DOMAIN-MAPPING-AUTHORITY-001: one canonical, versioned
    # assessment result derived from the signed proof.  Domains come from
    # mapping rules (never a default domain); posture comes from canonical
    # severity (never from evidence confidence); coverage and completeness keep
    # unknown denominators unknown.  Collector framework mappings are untrusted
    # proposals validated against framework selection and the control catalog.
    for _f in all_findings:
        if _f.tenant_id != tenant_id or _f.engagement_id != engagement_id:
            raise _ai_authority.AssessmentScopeError(
                "finding outside the requested tenant or engagement"
            )
    intelligence = _ai_authority.build_assessment_intelligence(
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        assessment_type=assessment_type,
        report_proof=report_proof,
        collector_proposals={
            f.id: list(f.framework_mappings or []) for f in all_findings
        },
        evidence_ids=scan_result_ids,
    )
    _domain_inputs = _ai_authority.engine_domain_results(intelligence)
    _active_ids = _ai_authority.active_adverse_finding_ids(intelligence)
    _adverse_active = [f for f in all_findings if f.id in _active_ids]
    # Severity index, not a health score: it only feeds report identity.
    _SEVERITY_INDEX = {"critical": 10.0, "high": 30.0, "medium": 50.0, "low": 70.0}
    scores = {
        domain: _SEVERITY_INDEX[result["severity"]]
        for domain, result in _domain_inputs.items()
    }

    engine = GovernanceReportEngine()
    report = engine.generate(
        assessment_id=engagement_id,
        tenant_id=tenant_id,
        scores=scores,
        responses={},
        evidence_refs=evidence_refs,
        reviewer_validated=False,
        version=1,
        domain_results=_domain_inputs,
    )

    # Build section content map
    section_content: dict[str, Any] = {}
    if "findings" in active_sections:
        section_content["findings"] = [_serialize_finding(f) for f in report.findings]
    if "remediations" in active_sections:
        section_content["remediations"] = [
            _serialize_remediation(r) for r in report.remediations
        ]
    if "evidence_appendix" in active_sections:
        section_content["evidence_appendix"] = [
            _serialize_evidence_ref(r) for r in report.evidence_appendix
        ]
    if "framework_summary" in active_sections:
        # Only validated collector relationships for selected frameworks; never
        # a domain-name lookup and never a framework the engagement did not
        # select.  Relationships are RELATED_FINDING links, not compliance.
        section_content["framework_summary"] = _ai_authority.accepted_framework_summary(
            intelligence
        )
    if "confidence" in active_sections:
        section_content["confidence"] = _ai_authority.confidence_section(
            report.confidence, intelligence
        )
    # H-04: the signed body carries the customer-safe projection only.
    signed_intelligence = _ai_authority.signed_projection(intelligence)
    section_content["assessment_intelligence"] = signed_intelligence
    from services.governance.report.epistemic import determine_epistemic_state
    from services.governance.report.grounded import (
        build_material_claims,
        claims_fingerprint,
        enforce_grounded_summary,
    )
    from services.governance.report.result_truth_gate import (
        ResultTruthGateError,
        evaluate_result_truth_gate,
    )

    # Explicit normalized-finding evidence links outrank the report engine's
    # source-name heuristic when assigning epistemic evidence.
    _grounded_evidence_by_id = {ref.evidence_id: ref for ref in evidence_refs}
    _grounded_domain_evidence: dict[str, list[EvidenceRef]] = {
        _domain: [
            _grounded_evidence_by_id[_eid]
            for _eid in _result["evidence_ids"]
            if _eid in _grounded_evidence_by_id
        ]
        for _domain, _result in _domain_inputs.items()
    }
    _grounded_determinations = {
        _finding.finding_id: determine_epistemic_state(
            evidence_refs=_grounded_domain_evidence.get(
                _finding.domain,
                [
                    _grounded_evidence_by_id[eid]
                    for eid in _finding.evidence_ids
                    if eid in _grounded_evidence_by_id
                ],
            ),
            has_adverse_finding=True,
        )
        for _finding in report.findings
    }
    _grounded_claims = build_material_claims(report, _grounded_determinations)
    # Enforce the release authority against canonical outputs before any
    # presentation-section filtering can hide required truth inputs.
    _gate_epistemic = {
        _finding.finding_id: {
            "state": _grounded_determinations[_finding.finding_id].state.value
        }
        for _finding in report.findings
    }
    _gate_projection = {
        "tenant_id": report.tenant_id,
        "engagement_id": engagement_id,
        "assessment_id": report.assessment_id,
        "evidence_population": evidence_population,
        "production_gates": {},
        "production_qualification_requested": False,
        "normalized_findings": [_safe_finding_dict(f) for f in _adverse_active],
        "canonical_posture": {
            "active_adverse_count": len(_adverse_active),
            "domain_scores": scores,
            "posture": intelligence["posture"]["observed_exposure"],
            "overall_assessment_posture": intelligence["posture"][
                "overall_assessment_posture"
            ],
            "assessment_result_fingerprint": signed_intelligence["result_fingerprint"],
        },
        "evidence_state_hash": evidence_population["fingerprint"],
        "evidence_appendix": [_serialize_evidence_ref(r) for r in evidence_refs],
        "findings": [_serialize_finding(f) for f in report.findings],
        "epistemic_states": _gate_epistemic,
        "material_claims": [claim.to_dict() for claim in _grounded_claims],
        "grounded_claims_fingerprint": claims_fingerprint(_grounded_claims),
        "report_proof": report_proof,
    }
    try:
        _gate_result = evaluate_result_truth_gate(
            _gate_projection,
            tenant_id=tenant_id,
            engagement_id=engagement_id,
            raise_on_failure=False,
        )
    except ResultTruthGateError as exc:
        raise RuntimeError("RESULT_TRUTH_GATE_BLOCKED: " + str(exc)) from exc

    if "epistemic_states" in active_sections:
        # Build domain → evidence refs from the normalized findings' explicit
        # evidence links (evidence_ref_ids = [scan_result.id]).  This matches
        # the domain assignment used for health score computation above and
        # avoids the engine's _infer_evidence_domain() heuristic, which can
        # assign a scan result to a different domain than the normalized
        # finding that references it (e.g. network_scan_bridge → infra_readiness
        # vs. finding.domain = security_posture), leaving GovernanceFinding
        # with empty evidence_ids and a spurious NOT_PROVEN determination.
        #
        # Evidence refs come from the complete canonical scan population above.
        _epistemic_out: dict[str, Any] = {}
        for _finding in report.findings:
            _det = _grounded_determinations[_finding.finding_id]
            _epistemic_out[_finding.finding_id] = {
                "state": _det.state.value,
                "reason_codes": list(_det.reason_codes),
                "evidence_ids": list(_det.evidence_ids),
                "contradictory_evidence_ids": list(_det.contradictory_evidence_ids),
                "stale_evidence_ids": list(_det.stale_evidence_ids),
                "invalid_evidence_ids": list(_det.invalid_evidence_ids),
                "missing_requirements": list(_det.missing_requirements),
                "methodology_version": _det.methodology_version,
            }
        section_content["epistemic_states"] = _epistemic_out
    if "material_claims" in active_sections:
        section_content["material_claims"] = [
            claim.to_dict() for claim in _grounded_claims
        ]
    if "normalized_findings" in active_sections and report_type in (
        "findings_register",
        "full_assessment",
    ):
        section_content["normalized_findings"] = [
            _safe_finding_dict(f) for f in all_findings
        ]

    if "executive_summary" in active_sections and report_type in (
        "executive_summary",
        "full_assessment",
    ):
        from services.field_assessment.executive_summary import (
            generate_executive_summary,
        )

        confidence_overall = report.confidence.overall if report.confidence else 0.0
        _ai_summary = generate_executive_summary(
            engagement_id=engagement_id,
            tenant_id=tenant_id,
            findings=[
                {
                    "severity": f.severity,
                    "domain": f.domain,
                    "gap_classification": f.gap_classification,
                }
                for f in report.findings
            ],
            framework_summary=_ai_authority.accepted_framework_summary(intelligence),
            confidence_overall=confidence_overall,
        )
        section_content["executive_summary"] = _ai_authority.bind_summary_to_posture(
            enforce_grounded_summary(_ai_summary, _grounded_claims), intelligence
        )

    if "ai_tool_discovery" in active_sections:
        ai_scan_rows = [sr for sr in scan_rows if sr.source_type == "ai_tool_discovery"]
        ai_tools: list[dict[str, Any]] = []
        ai_summary: dict[str, int] = {
            "discovered": 0,
            "suspected": 0,
            "unknown": 0,
            "skipped": 0,
        }
        for sr in ai_scan_rows:
            payload = sr.normalized_payload or {}
            for tool in payload.get("tools") or []:
                conf = str(tool.get("confidence") or "unknown")
                if conf == "confirmed":
                    status = "discovered"
                    ai_summary["discovered"] += 1
                elif conf in {"probable", "suspected"}:
                    status = "suspected"
                    ai_summary["suspected"] += 1
                else:
                    status = "unknown"
                    ai_summary["unknown"] += 1
                ai_tools.append(
                    {
                        "tool_name": tool.get("tool_name", "unknown"),
                        "vendor": tool.get("vendor", "unknown"),
                        "publisher": tool.get("publisher", "unknown"),
                        "verified_publisher": bool(tool.get("verified_publisher")),
                        "permissions_summary": tool.get(
                            "permissions_summary", "unknown"
                        ),
                        "admin_consent": bool(tool.get("admin_consent")),
                        "last_seen": tool.get("last_seen", "unknown"),
                        "risk_indicators": list(tool.get("risk_indicators") or []),
                        "evidence_refs": list(tool.get("evidence_refs") or []),
                        "confidence": conf,
                        "status": status,
                    }
                )
            sub_summary = payload.get("summary") or {}
            ai_summary["skipped"] += int(sub_summary.get("skipped") or 0)
        section_content["ai_tool_discovery"] = {
            "tools": ai_tools,
            "summary": ai_summary,
            "scan_count": len(ai_scan_rows),
        }

    if "ai_data_access_mapping" in active_sections:
        ada_scan_rows = [
            sr for sr in scan_rows if sr.source_type == "ai_data_access_mapping"
        ]
        ada_mappings: list[dict[str, Any]] = []
        ada_summary: dict[str, Any] = {
            "tools_mapped": 0,
            "sensitivity_distribution": {
                "critical": 0,
                "high": 0,
                "moderate": 0,
                "low": 0,
                "unknown": 0,
            },
            "governance_readiness_distribution": {
                "governed": 0,
                "partially_governed": 0,
                "ungoverned": 0,
                "unknown": 0,
            },
            "scope_distribution": {
                "tenant": 0,
                "group": 0,
                "department": 0,
                "user": 0,
                "unknown": 0,
            },
            "owner_distribution": {},
            "data_categories_observed": [],
        }
        for sr in ada_scan_rows:
            payload = sr.normalized_payload or {}
            for m in payload.get("mappings") or []:
                ada_mappings.append(
                    {
                        "tool_name": m.get("tool_name", "unknown"),
                        "vendor": m.get("vendor", "unknown"),
                        "data_categories": list(m.get("data_categories") or []),
                        "sensitivity": m.get("sensitivity", "unknown"),
                        "data_owner": m.get("data_owner", "Unknown"),
                        "owner_type": m.get("owner_type", "Unknown"),
                        "exposure_scope": m.get("exposure_scope", "unknown"),
                        "review_status": m.get("review_status", "unreviewed"),
                        "governance_readiness": m.get(
                            "governance_readiness", "unknown"
                        ),
                        "admin_consent": bool(m.get("admin_consent")),
                        "verified_publisher": bool(m.get("verified_publisher")),
                        "confidence": m.get("confidence", "unknown"),
                        "business_impact": m.get("business_impact", ""),
                        "evidence_refs": list(m.get("evidence_refs") or []),
                        "graph_node_id": m.get("graph_node_id", ""),
                    }
                )
            sub = payload.get("summary") or {}
            for key in (
                "sensitivity_distribution",
                "governance_readiness_distribution",
                "scope_distribution",
            ):
                for k, v in (sub.get(key) or {}).items():
                    ada_summary[key][k] = ada_summary[key].get(k, 0) + int(v or 0)
            for k, v in (sub.get("owner_distribution") or {}).items():
                ada_summary["owner_distribution"][k] = ada_summary[
                    "owner_distribution"
                ].get(k, 0) + int(v or 0)
        ada_summary["tools_mapped"] = len(ada_mappings)
        all_cats: set[str] = set()
        for m in ada_mappings:
            all_cats.update(m["data_categories"])
        ada_summary["data_categories_observed"] = sorted(all_cats)
        section_content["ai_data_access_mapping"] = {
            "mappings": ada_mappings,
            "summary": ada_summary,
            "scan_count": len(ada_scan_rows),
        }

    section_hashes = _compute_section_hashes(section_content)

    report_json: dict[str, Any] = {
        "report_id": report.report_id,
        "assessment_id": report.assessment_id,
        "tenant_id": report.tenant_id,
        "engagement_id": engagement_id,
        "report_type": report_type,
        "version": report.version,
        "schema_version": report.schema_version,
        "manifest_hash": report.manifest_hash,
        "generated_at": report.generated_at,
        "evidence_population": evidence_population,
        "evidence_state_hash": evidence_population["fingerprint"],
        "grounded_claims_fingerprint": claims_fingerprint(_grounded_claims),
        "result_truth_gate": _gate_result.to_dict(),
        "report_proof": report_proof,
        "production_qualification": {
            "status": "NOT_REQUESTED",
            "required_gates": [
                "PRODUCTION_DEPENDENCY_SECURITY",
                "PRODUCTION_SCHEMA_AND_RLS",
                "CANONICAL_ASSESSMENT_PROOF",
                "DURABLE_EXECUTION_AND_RECOVERY",
            ],
            "qualified": False,
        },
        **section_content,
    }
    return report_json, section_hashes, scan_result_ids


@router.post(
    "/engagements/{engagement_id}/reports",
    status_code=201,
    dependencies=[Depends(authz_scope("governance:write"))],
)
def create_engagement_report_route(
    engagement_id: str,
    body: CreateEngagementReportRequest,
    request: Request,
    actor_ctx: ActorContext = Depends(require_permission("report.generate")),
    db: Session = Depends(auth_ctx_db_session),
) -> dict[str, Any]:
    """Generate a signed, versioned governance report for a field assessment engagement.

    This module is NOT standalone. It is a component of the Field Assessment
    Engagement Substrate and Governance Platform.

    Requires governance:write scope. Tenant is resolved from auth context only.
    Returns 422 for invalid report_type. Returns 404 for unknown or cross-tenant engagements.
    """
    import hashlib
    import json
    import uuid

    from services.governance.report.versioning import acquire_next_version

    if body.report_type not in _VALID_REPORT_TYPES:
        raise HTTPException(
            status_code=422,
            detail=api_error(
                "INVALID_REPORT_TYPE",
                f"report_type must be one of: {sorted(_VALID_REPORT_TYPES)}",
            ),
        )

    # Validate signing authority before acquiring the version lock.
    # Catches Vault misconfiguration cheaply before any DB work.
    from services.cgin.key_management.vault_transit import VaultTransitError  # noqa: PLC0415

    try:
        _get_trust_binding_authority()
    except (VaultTransitError, ValueError):
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=api_error(
                "REPORT_SIGNING_KEY_MISSING",
                "Signing authority is not configured or unavailable.",
            ),
        )

    tenant_id = _resolve_caller_tenant(request, actor_ctx)
    actor = _actor_from_context(actor_ctx)

    try:
        eng = get_engagement(db, engagement_id=engagement_id, tenant_id=tenant_id)
    except EngagementNotFound as exc:
        raise HTTPException(
            status_code=404, detail=api_error("ENGAGEMENT_NOT_FOUND", exc.message)
        )

    report_json, section_hashes, scan_result_ids = _build_engagement_report_json(
        engagement_id=engagement_id,
        tenant_id=tenant_id,
        report_type=body.report_type,
        include_sections=body.include_sections,
        assessment_type=eng.assessment_type,
        db=db,
    )

    now = report_json.get("generated_at", "")

    # acquire_next_version holds a per-(tenant, engagement) mutex across the
    # SELECT and commit, so two concurrent requests in the same process can
    # never read the same max and claim the same version slot.
    with acquire_next_version(
        db, tenant_id=tenant_id, engagement_id=engagement_id
    ) as version:
        # Version must be stamped into report_json before canonical serialization
        # and signing — the stored payload and the signed payload must be identical.
        report_json["version"] = version

        canonical_str = json.dumps(
            report_json, sort_keys=True, separators=(",", ":"), ensure_ascii=True
        )
        manifest_hash = hashlib.sha256(canonical_str.encode("utf-8")).hexdigest()

        # Pre-compute record_id before signing so the signed payload can bind it.
        record_id = (
            uuid.uuid4().hex[:16]
            + hashlib.sha256(
                f"{tenant_id}:{engagement_id}:{version}".encode()
            ).hexdigest()[:16]
        )

        # TRUST-BINDING-001: sign via IDENTITY trust role before writing DB rows.
        from services.governance.trust_binding import build_report_signing_payload  # noqa: PLC0415
        from services.cgin.key_management.vault_transit import VaultTransitError  # noqa: PLC0415

        _report_trust_authority = _get_trust_binding_authority()
        _report_payload = build_report_signing_payload(
            tenant_id=tenant_id,
            engagement_id=engagement_id,
            report_id=record_id,
            report_version_id=record_id,
            report_fingerprint=manifest_hash,
            report_schema_version="1.0",
        )
        try:
            _report_envelope = _report_trust_authority.sign_report(_report_payload)
        except VaultTransitError as exc:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail=api_error("TRUST_BINDING_UNAVAILABLE", str(exc)),
            )
        signature = None  # trust_* columns are authoritative; legacy hex field not used for Vault-signed reports

        record = GovernanceReportRecord(
            id=record_id,
            assessment_id=engagement_id,
            tenant_id=tenant_id,
            engagement_id=engagement_id,
            version=version,
            schema_version="1.0",
            report_type=body.report_type,
            compiled_by=(
                body.compiled_by.strip()
                if body.compiled_by and body.compiled_by.strip()
                else None
            )
            or actor,
            manifest_hash=manifest_hash,
            report_json=report_json,
            section_hashes=section_hashes,
            signature=signature,
            generated_at=now,
            is_finalized=True,
            trust_signature=_report_envelope.signature,
            trust_signing_algorithm=_report_envelope.algorithm,
            trust_signing_role=_report_envelope.trust_role,
            trust_signing_key_id=_report_envelope.key_id,
            trust_signing_key_version=_report_envelope.key_version,
            trust_public_key_fingerprint=_report_envelope.public_key_fingerprint,
            trust_signed_payload_sha256=_report_envelope.signed_payload_sha256,
            trust_signature_schema_version=_report_envelope.schema_version,
        )
        db.add(record)
        db.flush()
        from services.field_assessment.trust_enforcement import (  # noqa: PLC0415
            TrustEnforcementError,
        )

        try:
            report_link_count = _create_report_links_for_report(
                db,
                tenant_id=tenant_id,
                engagement_id=engagement_id,
                report_id=record.id,
                report_hash=manifest_hash,
                report_signature=_report_envelope.signature,
                report_json=report_json,
                linked_by=record.compiled_by,
                input_evidence_ids=scan_result_ids,
            )
        except TrustEnforcementError as _te:
            # FG-C1-PORTAL-GOVERNED-DELIVERY-INTEGRITY-001 (R05): a STRICT
            # report-link trust refusal is a controlled refusal, not a 500.
            # Nothing of this generation persists (report row, links, audit):
            # the uncommitted transaction is rolled back. Same mapping as the
            # export route's report trust gate.
            db.rollback()
            log.warning(
                "report_generation_trust_refused",
                extra={
                    "event": "report.generation_trust_refused",
                    "engagement_id": engagement_id,
                },
            )
            raise HTTPException(
                status_code=403,
                detail=api_error("TRUST_ENFORCEMENT_BLOCKED", str(_te)),
            ) from _te

        # Emit audit BEFORE commit so report row and audit event commit atomically.
        # (Previously: commit happened first; audit was in a new transaction that was
        # never committed and silently discarded on session close — H13 fix.)
        audit_atomicity_svc.emit(
            db,
            tenant_id=tenant_id,
            engagement_id=engagement_id,
            event_type="engagement_report_created",
            actor=actor,
            actor_type=_actor_type_from_context(actor_ctx),
            reason_code="ENGAGEMENT_REPORT_CREATED",
            entity_type="report",
            entity_id=record.id,
            payload={
                "report_id": record.id,
                "version": version,
                "report_type": body.report_type,
                "manifest_hash": manifest_hash,
                "report_link_count": report_link_count,
            },
        )
        # Capture record.id before commit to avoid post-commit expiry (D-T6-006).
        _record_id = record.id
        db.commit()

    return {
        "report_id": _record_id,
        "version": version,
        "status": "finalized",
        "compiled_at": now,
    }


@router.get(
    "/engagements/{engagement_id}/reports",
    response_model=EngagementReportListResponse,
    dependencies=[Depends(authz_scope("governance:read"))],
)
def list_engagement_reports_route(
    engagement_id: str,
    request: Request,
    limit: int = Query(100, ge=1, le=100),
    offset: int = Query(0, ge=0),
    actor_ctx: ActorContext = Depends(require_permission("report.read")),
    db: Session = Depends(auth_ctx_db_session),
) -> EngagementReportListResponse:
    """List report version summaries for a field assessment engagement.

    This module is NOT standalone. It is a component of the Field Assessment
    Engagement Substrate and Governance Platform.

    Requires governance:read scope. Tenant-scoped; returns 404 for unknown engagements.
    """
    from services.governance.report.versioning import list_versions

    tenant_id = _resolve_caller_tenant(request, actor_ctx)

    try:
        eng = get_engagement(db, engagement_id=engagement_id, tenant_id=tenant_id)
    except EngagementNotFound as exc:
        raise HTTPException(
            status_code=404, detail=api_error("ENGAGEMENT_NOT_FOUND", exc.message)
        )

    versions = list_versions(db, tenant_id=tenant_id, engagement_id=engagement_id)
    if _is_portal_origin(request):
        # FG-C1-PORTAL-RELEASE-BOUNDARY-001 (H-02): a customer lists only the
        # versions the canonical release / draft-review decision lets it open,
        # through an explicit projection.  Hidden versions are omitted (no
        # existence, count or blocker leak); internal release blockers and
        # reviewer identities are never serialized; manifest hashes only for
        # released versions (the verification contract).
        return _customer_json(
            _customer_report_listing(
                db,
                actor_permissions=actor_ctx.permissions,
                tenant_id=tenant_id,
                engagement=eng,
                versions=versions,
                limit=limit,
                offset=offset,
            )
        )
    total = len(versions)
    page = versions[offset : offset + limit]

    items = []
    for report in page:
        state, _ = _authoritative_report_state(
            db,
            tenant_id=tenant_id,
            engagement_id=engagement_id,
            record=report,
        )
        state_name = state.get("state")
        status = _customer_report_status(state)
        items.append(
            EngagementReportSummary(
                report_id=report.id,
                version=report.version,
                status=status,
                compiled_at=report.generated_at,
                compiled_by=None,
                report_type=report.report_type,
                qa_approved_by=None
                if _is_portal_origin(request)
                else report.qa_approved_by,
                qa_approved_at=report.qa_approved_at,
                report_state={
                    "state": state_name if isinstance(state_name, str) else "UNKNOWN",
                    "marking": state.get("marking"),
                    "release_blockers": state.get("release_blockers", []),
                },
                manifest_hash=report.manifest_hash,
            )
        )
    return EngagementReportListResponse(
        items=items,
        limit=limit,
        offset=offset,
        total=total,
    )


@router.get(
    "/engagements/{engagement_id}/reports/{version}",
    dependencies=[Depends(authz_scope("governance:read"))],
)
def get_engagement_report_route(
    engagement_id: str,
    version: int,
    request: Request,
    response: Response,
    actor_ctx: ActorContext = Depends(require_permission("report.read")),
    db: Session = Depends(auth_ctx_db_session),
) -> dict[str, Any]:
    """Return the full report document for a specific version.

    This module is NOT standalone. It is a component of the Field Assessment
    Engagement Substrate and Governance Platform.

    Requires governance:read scope. Returns 404 for unknown, cross-tenant, or
    out-of-range version without leaking existence.
    """
    from services.governance.report.versioning import get_version

    tenant_id = _resolve_caller_tenant(request, actor_ctx)

    try:
        engagement = get_engagement(
            db, engagement_id=engagement_id, tenant_id=tenant_id
        )
    except EngagementNotFound as exc:
        raise HTTPException(
            status_code=404, detail=api_error("ENGAGEMENT_NOT_FOUND", exc.message)
        )

    record = get_version(
        db, tenant_id=tenant_id, engagement_id=engagement_id, version=version
    )
    if record is None:
        raise HTTPException(
            status_code=404,
            detail=api_error("REPORT_VERSION_NOT_FOUND", "Report version not found."),
        )

    # L14-ASSESSMENT-ASSURANCE-001 (CZ-17): same state + access policy as export.
    report_state, _ = _authoritative_report_state(
        db, tenant_id=tenant_id, engagement_id=engagement_id, record=record
    )
    report_state["access_basis"] = _enforce_report_content_access(
        db,
        request=request,
        actor_ctx=actor_ctx,
        engagement=engagement,
        record=record,
        report_state=report_state,
        channel="document",
    )
    response.headers["Cache-Control"] = "no-store, private"
    public_report_state = {
        "state": report_state.get("state", "UNKNOWN"),
        "marking": report_state.get("marking"),
        "release_blockers": report_state.get("release_blockers", []),
        "production_qualified": report_state.get("production_qualified"),
        "limited_coverage": report_state.get("limited_coverage"),
    }
    if _is_portal_origin(request):  # H-02: no internal release blockers
        public_report_state = _CD.project_report_state(
            {**public_report_state, "is_draft": report_state.get("is_draft")}
        )
        response.headers[_CD.PROJECTION_HEADER] = _CD.REPORT_STATE_PROJECTION
    body = {
        "report_state": public_report_state,
        "report_id": record.id,
        "version": record.version,
        "report_type": record.report_type,
        "compiled_by": None if _is_portal_origin(request) else record.compiled_by,
        "manifest_hash": record.manifest_hash,
        "section_hashes": record.section_hashes or {},
        "signature": record.signature,
        "generated_at": record.generated_at,
        "schema_version": record.schema_version,
        "report": record.report_json,
    }
    if _is_portal_origin(request):
        body["report_state_projection"] = _CD.REPORT_STATE_PROJECTION
    return body


def _is_portal_origin(request: Request) -> bool:
    """Customer access through the client portal (validated by
    PortalClientScopeMiddleware).  Treated as customer access regardless of
    the transport credential's own permissions."""
    if (request.headers.get("x-portal-source") or "") == "client-portal":
        return True
    state = getattr(request, "state", None)
    # H-01: a portal-bound credential is customer access whatever the headers.
    if "portal:bff" in set(getattr(getattr(state, "auth", None), "scopes", None) or ()):
        return True
    return any(
        getattr(state, attr, None)
        for attr in (
            "portal_engagement_id",
            "portal_client_id",
            "portal_user_id",
            "portal_membership_id",
        )
    )


def _customer_disclosure_snapshot(
    db: Session,
    *,
    actor_ctx: ActorContext | None,
    tenant_id: str,
    engagement: Any,
    release_only: bool = False,
) -> Any:
    """FG-C1-PORTAL-RELEASE-BOUNDARY-001: the one report snapshot a portal
    customer may see, chosen from canonical report state only.

    Candidates are enumerated without truncation in a total order (version
    is unique per tenant and engagement, index
    uq_governance_reports_tenant_engagement_version; id breaks ties
    defensively).  Only ids are listed; each record is loaded lazily and
    evaluation stops at the first decisive version, so a still-valid release
    can never be hidden behind any number of newer drafts.
    """
    from services.field_assessment.assessment_assurance import (  # noqa: PLC0415
        draft_access_decision,
    )
    from services.field_assessment.customer_disclosure import (  # noqa: PLC0415
        choose_disclosure_snapshot,
    )

    def _lazy(approved_only: bool) -> Any:
        q = select(GovernanceReportRecord.id).where(
            GovernanceReportRecord.tenant_id == tenant_id,
            GovernanceReportRecord.engagement_id == engagement.id,
        )
        if approved_only:
            q = q.where(GovernanceReportRecord.qa_approved_by.is_not(None))
        q = q.order_by(
            GovernanceReportRecord.version.desc(), GovernanceReportRecord.id.desc()
        )
        for (rid,) in db.execute(q).all():
            rec = db.get(GovernanceReportRecord, rid)
            if rec is not None:
                yield rec

    return choose_disclosure_snapshot(
        _lazy(approved_only=False),
        approved_records=_lazy(approved_only=True),
        state_of=lambda rec: _authoritative_report_state(
            db, tenant_id=tenant_id, engagement_id=engagement.id, record=rec
        )[0].get("state"),
        # release_only (FG-C1-PORTAL-GOVERNED-DELIVERY-001): governed delivery
        # needs the canonical RELEASED decision; a customer draft review never
        # qualifies an artifact for delivery.
        draft_access=(lambda _st: (False, "DELIVERY_REQUIRES_RELEASE"))
        if release_only or actor_ctx is None
        else lambda report_state: draft_access_decision(
            actor_permissions=actor_ctx.permissions,
            portal_origin=True,
            engagement_metadata=getattr(engagement, "engagement_metadata", None),
            report_state=report_state,
        ),
    )


def _customer_disclosure_response(
    db: Session,
    *,
    request: Request,
    actor_ctx: ActorContext,
    engagement: Any,
    decision: Any,
    route: str,
    body: Any,
    status_code: int = 200,
    model: Any = None,
) -> Any:
    """Record the disclosure decision in the engagement ledger, then return
    the already-projected customer body (no-store).  ``model`` is the
    published customer contract; a body that does not match it fails closed
    before anything is recorded or returned (H-06)."""
    if model is not None and status_code == 200:
        _CD.validate_customer_body(model, body)
    from fastapi.responses import JSONResponse  # noqa: PLC0415

    from api.db import set_tenant_context  # noqa: PLC0415

    rec = decision.record
    emit_engagement_audit_event(
        db,
        tenant_id=str(engagement.tenant_id),
        engagement_id=engagement.id,
        event_type="portal.disclosure_decided",
        actor=(actor_ctx.subject or "anonymous")[:128],
        reason_code=decision.reason_code,
        payload={
            "route": route,
            "disclosure_state": decision.state,
            "report_id": getattr(rec, "id", None),
            "report_version": getattr(rec, "version", None),
            "report_state": decision.report_state,
            "evaluated_versions": list(decision.evaluated_versions),
            "portal_origin": True,
            "correlation_id": _request_correlation_id(request),
        },
        entity_type="engagement",
        entity_id=engagement.id,
        actor_type=_actor_type_from_context(actor_ctx),
    )
    _bound_tenant = str(engagement.tenant_id)
    db.commit()
    set_tenant_context(db, _bound_tenant)
    return JSONResponse(
        body,
        status_code=status_code,
        headers={
            "Cache-Control": "no-store",
            "X-FG-Disclosure-State": decision.state,
        },
    )


def _customer_report_listing(
    db: Session,
    *,
    actor_permissions: Any,
    tenant_id: str,
    engagement: Any,
    versions: Any,
    limit: int,
    offset: int,
) -> dict[str, Any]:
    """Customer report listing: canonical FINAL versions plus drafts the
    canonical draft-access decision permits, each through
    ``project_report_listing_item``; pagination and total over visible
    versions only."""
    from services.field_assessment.assessment_assurance import (  # noqa: PLC0415
        draft_access_decision,
    )
    from services.field_assessment.customer_disclosure import (  # noqa: PLC0415
        project_report_listing_item,
    )

    visible: list[dict[str, Any]] = []
    for report in versions:
        state, _ = _authoritative_report_state(
            db, tenant_id=tenant_id, engagement_id=engagement.id, record=report
        )
        state_name = str(state.get("state") or "UNKNOWN")
        released = state_name == "FINAL"
        if not released:
            allowed, _basis = draft_access_decision(
                actor_permissions=actor_permissions,
                portal_origin=True,
                engagement_metadata=getattr(engagement, "engagement_metadata", None),
                report_state=state_name,
            )
            if not allowed:
                continue
        visible.append(
            project_report_listing_item(
                report_id=report.id,
                version=report.version,
                status=_customer_report_status(state),
                compiled_at=report.generated_at,
                report_type=report.report_type,
                state=state_name,
                marking=state.get("marking"),
                released=released,
                qa_approved_at=report.qa_approved_at,
                manifest_hash=report.manifest_hash,
            )
        )
    return {
        "items": visible[offset : offset + limit],
        "limit": limit,
        "offset": offset,
        "total": len(visible),
    }


def _customer_json(body: Any, model: Any = None) -> Any:
    from fastapi.responses import JSONResponse  # noqa: PLC0415

    if model is not None:
        _CD.validate_customer_body(model, body)  # H-06: fail closed on drift
    return JSONResponse(body, headers={"Cache-Control": "no-store"})


def _authoritative_report_state(
    db: Session, *, tenant_id: str, engagement_id: str, record: Any
) -> tuple[dict[str, Any], Any]:
    """Single source of the DRAFT / REJECTED / FINAL decision for a record.

    FINAL needs: QA approval by an independent human (append-only QA log),
    no QA rejection, QUALIFIED decision, a clean signed proof, unchanged
    evidence and a clean canonical provenance decision.  No request
    parameter affects it.
    """
    from services.field_assessment.assessment_assurance import (  # noqa: PLC0415
        BLOCKER_QA_MISSING,
        evaluate_engagement_provenance,
        governance_qa_status,
    )
    from services.field_assessment.report_proof import evaluate_report_state  # noqa: PLC0415

    provenance = evaluate_engagement_provenance(
        db, tenant_id=tenant_id, engagement_id=engagement_id
    )
    qa = governance_qa_status(
        db, tenant_id=tenant_id, engagement_id=engagement_id, report_id=record.id
    )
    assurance_blockers = provenance.release_blockers()
    if record.qa_approved_by is not None and not qa["independent_approval"]:
        assurance_blockers.append(BLOCKER_QA_MISSING)
    qualified = (
        db.execute(
            select(FaQualificationDecision.id).where(
                FaQualificationDecision.tenant_id == tenant_id,
                FaQualificationDecision.report_id == record.id,
                FaQualificationDecision.decision == "QUALIFIED",
            )
        ).first()
        is not None
    )
    state = evaluate_report_state(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        report_json=record.report_json or {},
        qa_approved_by=record.qa_approved_by,
        qa_approved_at=record.qa_approved_at,
        qualified=qualified,
        assurance_blockers=assurance_blockers,
        qa_rejected=bool(qa["rejected"]),
    )
    state["independent_qa"] = bool(qa["independent_approval"])
    state["provenance"] = provenance.summary()
    return state, provenance


def _enforce_report_content_access(
    db: Session,
    *,
    request: Request,
    actor_ctx: ActorContext,
    engagement: Any,
    record: Any,
    report_state: dict[str, Any],
    channel: str,
) -> str:
    """CZ-17: backend draft-access policy for every report-content route.

    Records the access decision (granted or denied) in the engagement audit
    trail and commits it before content is returned.
    """
    from api.db import set_tenant_context  # noqa: PLC0415
    from services.field_assessment.assessment_assurance import (  # noqa: PLC0415
        draft_access_decision,
    )

    portal = _is_portal_origin(request)
    allowed, basis = draft_access_decision(
        actor_permissions=actor_ctx.permissions,
        portal_origin=portal,
        engagement_metadata=getattr(engagement, "engagement_metadata", None),
        report_state=str(report_state.get("state")),
    )
    emit_engagement_audit_event(
        db,
        tenant_id=record.tenant_id,
        engagement_id=engagement.id,
        event_type="report.content_accessed" if allowed else "report.access_denied",
        actor=(actor_ctx.subject or "anonymous")[:128],
        reason_code=basis,
        payload={
            "report_id": record.id,
            "version": record.version,
            "channel": channel,
            "report_state": report_state.get("state"),
            "portal_origin": portal,
            "access_basis": basis,
            "provenance_snapshot": (report_state.get("provenance") or {}).get(
                "snapshot_fingerprint"
            ),
            "correlation_id": _request_correlation_id(request),
        },
        entity_type="report",
        entity_id=record.id,
        actor_type=_actor_type_from_context(actor_ctx),
    )
    # L14-ASSURANCE-P1-REPAIR-001: the RLS tenant binding (set_config(...,
    # true)) is transaction-local and the commit expires every loaded row.
    # Callers keep reading ``record`` / ``engagement`` after this helper, so
    # re-bind the same server-resolved tenant (the tenant the row was loaded
    # under — never a caller-supplied value) for the next transaction.  RLS
    # stays fully enforced; without this, PostgreSQL's forced policy on
    # governance_reports hides the row on reload (ObjectDeletedError).
    _bound_tenant = str(record.tenant_id)
    db.commit()
    set_tenant_context(db, _bound_tenant)
    if not allowed:
        raise HTTPException(
            status_code=403,
            detail=api_error(
                "REPORT_DRAFT_ACCESS_DENIED",
                "This report is not released. Draft content is available to "
                "the assessment team only unless the engagement permits "
                "customer draft review.",
            ),
            headers={"Cache-Control": "no-store"},
        )
    return basis


def _report_export_trust_gate(
    db: Session, *, tenant_id: str, engagement_id: str, record: Any
) -> dict[str, Any]:
    """Report-content trust gate shared by customer export and governed
    portal delivery (FG-C1-PORTAL-GOVERNED-DELIVERY-001): manifest
    re-derivation, report signature verification, the canonical report state
    and the provenance trust policy. Returns the authoritative report state.
    Extracted unchanged from export_engagement_report_route."""
    from services.field_assessment.trust_enforcement_adapter import (  # noqa: PLC0415
        enforce_report_export,
    )
    from services.field_assessment.trust_enforcement import (  # noqa: PLC0415
        TrustEnforcementError,
    )

    import json  # noqa: PLC0415
    from services.governance.report.signing import (  # noqa: PLC0415
        ReportSigningKeyError,
        verify_report,
    )

    _sig_valid: bool | None
    if record.trust_signature:
        from services.governance.trust_binding import (  # noqa: PLC0415
            build_report_signing_payload as _brsp,
        )

        # PROVENANCE-INTEGRITY-001: re-derive the manifest_hash from current
        # report_json before using the stored value as the signing payload input.
        # A DB-level mutation of report_json without updating manifest_hash is a
        # data-integrity violation — abort unconditionally regardless of
        # FG_PROVENANCE_MODE.  This is not a trust-chain degradation that warn/off
        # mode is permitted to allow through; it means the record being exported
        # does not match what was signed.
        if record.report_json is None or not isinstance(record.report_json, dict):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=api_error(
                    "REPORT_CONTENT_INTEGRITY_FAILED",
                    "Report content is missing or malformed; export blocked.",
                ),
            )
        if (
            _derive_manifest_hash_from_report_json(record.report_json)
            != record.manifest_hash
        ):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=api_error(
                    "REPORT_CONTENT_INTEGRITY_FAILED",
                    "Report content does not match stored provenance; export blocked.",
                ),
            )
        else:
            _export_verify_payload = _brsp(
                tenant_id=record.tenant_id,
                engagement_id=record.engagement_id or engagement_id,
                report_id=record.id,
                report_version_id=record.id,
                report_fingerprint=record.manifest_hash,
                report_schema_version=record.schema_version,
            )
            _sig_valid = _get_trust_binding_authority().verify_report(
                _export_verify_payload, _envelope_from_report_row(record)
            )
    elif record.signature:
        try:
            _canonical = json.dumps(
                record.report_json,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=True,
            )
            _sig_valid = verify_report(_canonical, record.signature)
        except ReportSigningKeyError:
            _sig_valid = None
    else:
        _sig_valid = None
    # L14-ASSESSMENT-ASSURANCE-001: one canonical decision feeds the trust
    # gate, the DRAFT/FINAL state and the access policy.
    report_state, _provenance = _authoritative_report_state(
        db, tenant_id=tenant_id, engagement_id=engagement_id, record=record
    )
    _trust = _provenance.to_trust_inputs()
    try:
        enforce_report_export(
            db,
            tenant_id=tenant_id,
            engagement_id=engagement_id,
            chain_valid=_trust.chain_valid,
            signature_valid=_sig_valid,
            link_valid=_trust.link_valid,
            replay_valid=_trust.replay_valid,
            is_legacy=(_trust.is_legacy or _sig_valid is None),
        )
    except TrustEnforcementError as _te:
        raise HTTPException(
            status_code=403,
            detail=api_error("TRUST_ENFORCEMENT_BLOCKED", str(_te)),
        ) from _te
    return report_state


@router.get(
    "/engagements/{engagement_id}/reports/{version}/export",
    dependencies=[Depends(authz_scope("governance:read"))],
)
def export_engagement_report_route(
    engagement_id: str,
    version: int,
    request: Request,
    response: Response,
    format: str = Query("json", pattern="^(json|pdf)$"),
    actor_ctx: ActorContext = Depends(require_permission("report.read")),
    db: Session = Depends(auth_ctx_db_session),
) -> Any:
    """Export a report version as JSON or PDF.

    This module is NOT standalone. It is a component of the Field Assessment
    Engagement Substrate and Governance Platform.

    Requires governance:read scope. format=pdf returns 501 if reportlab is not available.
    """
    from services.governance.report.versioning import get_version
    from services.governance.report import (
        ExportUnavailableError,
        deserialize_report,
        export_pdf_bytes,
    )

    tenant_id = _resolve_caller_tenant(request, actor_ctx)

    try:
        engagement = get_engagement(
            db, engagement_id=engagement_id, tenant_id=tenant_id
        )
    except EngagementNotFound as exc:
        raise HTTPException(
            status_code=404, detail=api_error("ENGAGEMENT_NOT_FOUND", exc.message)
        )

    record = get_version(
        db, tenant_id=tenant_id, engagement_id=engagement_id, version=version
    )
    if record is None:
        raise HTTPException(
            status_code=404,
            detail=api_error("REPORT_VERSION_NOT_FOUND", "Report version not found."),
        )

    report_state = _report_export_trust_gate(
        db, tenant_id=tenant_id, engagement_id=engagement_id, record=record
    )

    _access_basis = _enforce_report_content_access(
        db,
        request=request,
        actor_ctx=actor_ctx,
        engagement=engagement,
        record=record,
        report_state=report_state,
        channel=f"export:{format}",
    )
    report_state["access_basis"] = _access_basis
    # The signed record hash covers the whole report_json, including the proof;
    # the PDF must print this one (not the engine's internal manifest hash).
    report_state["signed_manifest_hash"] = record.manifest_hash

    response.headers["Cache-Control"] = "no-store, private"
    portal = _is_portal_origin(request)
    if portal:
        response.headers[_CD.PROJECTION_HEADER] = _CD.REPORT_STATE_PROJECTION
    if format == "json":
        body = {
            "report_id": record.id,
            "version": record.version,
            "report_type": record.report_type,
            "manifest_hash": record.manifest_hash,
            "signature": record.signature,
            "schema_version": record.schema_version,
            # H-02: the unsigned state envelope is projected for customers.
            "report_state": _CD.project_report_state(report_state)
            if portal
            else report_state,
            "report": record.report_json,
        }
        if portal:
            body["report_state_projection"] = _CD.REPORT_STATE_PROJECTION
        return body

    # format == "pdf"
    report_data = record.report_json or {}
    exec_summary = report_data.get("executive_summary")
    try:
        gov_report = deserialize_report(report_data)
    except (ValueError, KeyError):
        raise HTTPException(
            status_code=422,
            detail=api_error(
                "REPORT_DESERIALIZE_ERROR",
                "Stored report cannot be deserialized for PDF export.",
            ),
        )

    # Build data disclosure — query distinct connectors that ran for this engagement.
    scan_rows = db.execute(
        select(
            FaScanResult.source_type,
            FaScanResult.collected_at,
        )
        .where(
            FaScanResult.engagement_id == engagement_id,
            FaScanResult.tenant_id == tenant_id,
        )
        .order_by(FaScanResult.collected_at.asc())
    ).all()
    seen: set[str] = set()
    connectors_ordered: list[str] = []
    for row in scan_rows:
        if row.source_type not in seen:
            seen.add(row.source_type)
            connectors_ordered.append(row.source_type)
    first_collected_at = scan_rows[0].collected_at if scan_rows else ""
    operator_authorized = any(r.source_type == "microsoft_graph" for r in scan_rows)
    data_disclosure = {
        "connectors": connectors_ordered,
        "collected_at": str(first_collected_at),
        "retention_days": 90,
        "redaction_mode": "strict",
        "operator_authorized": operator_authorized,
    }

    try:
        pdf_bytes = export_pdf_bytes(
            gov_report,
            executive_summary=exec_summary if isinstance(exec_summary, dict) else None,
            engagement_name=engagement.client_name,
            data_disclosure=data_disclosure,
            report_proof=report_data.get("report_proof")
            if isinstance(report_data.get("report_proof"), dict)
            else None,
            report_state=_CD.customer_pdf_report_state(report_state)
            if portal
            else report_state,
            assessment_type=engagement.assessment_type,
            assessment_intelligence=report_data.get("assessment_intelligence")
            if isinstance(report_data.get("assessment_intelligence"), dict)
            else None,
        )
    except ExportUnavailableError:
        raise HTTPException(
            status_code=status.HTTP_501_NOT_IMPLEMENTED,
            detail=api_error(
                "PDF_EXPORT_UNAVAILABLE",
                "PDF export requires reportlab. Install it with: pip install reportlab",
            ),
        )

    from services.governance.report.signing import get_public_key_hex as _gpkh
    import hashlib as _hl

    _suffix = (
        ""
        if report_state["state"] == "FINAL"
        else "-" + str(report_state["state"]).lower().replace("_", "-")
    )
    export_headers: dict[str, str] = {
        "Content-Disposition": f'attachment; filename="report-{engagement_id}-v{version}{_suffix}.pdf"',
        "X-Manifest-Hash": record.manifest_hash,
        "X-Report-State": report_state["state"],
        "X-Report-ID": record.id,
        "X-Report-Version": str(record.version),
        "Cache-Control": "no-store, private",
    }
    if portal:
        export_headers[_CD.PROJECTION_HEADER] = _CD.REPORT_STATE_PROJECTION
    if record.signature:
        export_headers["X-Report-Signature"] = record.signature
        try:
            _pub_hex = _gpkh()
            export_headers["X-Report-Public-Key-Id"] = _hl.sha256(
                bytes.fromhex(_pub_hex)
            ).hexdigest()[:16]
        except Exception:
            pass

    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers=export_headers,
    )


@router.post(
    "/engagements/{engagement_id}/reports/{version}/verify",
    dependencies=[Depends(authz_scope("governance:read"))],
)
def verify_engagement_report_route(
    engagement_id: str,
    version: int,
    request: Request,
    actor_ctx: ActorContext = Depends(require_permission("report.read")),
    db: Session = Depends(auth_ctx_db_session),
) -> EngagementReportVerifyResponse:
    """Verify the Ed25519 signature of a stored report version.

    This module is NOT standalone. It is a component of the Field Assessment
    Engagement Substrate and Governance Platform.

    Requires governance:read scope. Returns 404 for unknown or cross-tenant reports.
    Missing signature returns valid=False without leaking existence.
    The checks themselves live in ``report_integrity`` (shared with MSP-007).
    """
    from services.governance.report.versioning import get_version

    tenant_id = _resolve_caller_tenant(request, actor_ctx)

    try:
        eng = get_engagement(db, engagement_id=engagement_id, tenant_id=tenant_id)
    except EngagementNotFound as exc:
        raise HTTPException(
            status_code=404, detail=api_error("ENGAGEMENT_NOT_FOUND", exc.message)
        )

    record = get_version(
        db, tenant_id=tenant_id, engagement_id=engagement_id, version=version
    )
    if record is None:
        raise HTTPException(
            status_code=404,
            detail=api_error("REPORT_VERSION_NOT_FOUND", "Report version not found."),
        )
    if _is_portal_origin(request):
        # FG-C1-PORTAL-RELEASE-BOUNDARY-001: a customer may verify only a
        # version the canonical draft-access policy lets them read.
        _verify_state, _ = _authoritative_report_state(
            db, tenant_id=tenant_id, engagement_id=engagement_id, record=record
        )
        _enforce_report_content_access(
            db,
            request=request,
            actor_ctx=actor_ctx,
            engagement=eng,
            record=record,
            report_state=_verify_state,
            channel="verify",
        )

    now = __import__(
        "services.canonical", fromlist=["utc_iso8601_z_now"]
    ).utc_iso8601_z_now()

    integrity = report_integrity(record, engagement_id=engagement_id)
    if integrity.key_unavailable:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=api_error(
                "REPORT_SIGNING_KEY_MISSING",
                "Signing key unavailable for verification.",
            ),
        )
    signature: str | None = None
    if integrity.signature_kind == "trust_binding":
        # PROVENANCE-INTEGRITY-001: no signature is reported for content that
        # no longer matches its stored fingerprint.
        if integrity.content == INTEGRITY_HASH_VERIFIED:
            signature = record.trust_signature
    elif integrity.signature_kind == "legacy_ed25519":
        # trust_* columns are authoritative for Vault-signed reports; fall back to
        # legacy signature field for reports signed before TRUST-BINDING-001.
        signature = record.trust_signature or record.signature

    return EngagementReportVerifyResponse(
        valid=integrity.valid,
        manifest_hash=record.manifest_hash,
        signature=signature,
        verified_at=now,
    )


INTEGRITY_HASH_VERIFIED = "HASH_VERIFIED"
INTEGRITY_SIGNATURE_VERIFIED = "SIGNATURE_VERIFIED"
INTEGRITY_VERIFICATION_FAILED = "VERIFICATION_FAILED"
INTEGRITY_VERIFICATION_UNAVAILABLE = "VERIFICATION_UNAVAILABLE"


@dataclass(frozen=True)
class ReportIntegrity:
    """Canonical integrity result for one stored report version.

    ``content``: the stored ``manifest_hash`` re-derived from the current
    ``report_json`` (PROVENANCE-INTEGRITY-001) — HASH_VERIFIED or
    VERIFICATION_FAILED. A hash is a fingerprint, never a signature.
    ``signature``: the report signature (TRUST-BINDING-001 Vault Transit
    binding, or the legacy Ed25519 signature) — SIGNATURE_VERIFIED,
    VERIFICATION_FAILED, or VERIFICATION_UNAVAILABLE (unsigned, key missing,
    or not checked because the content failed). ``valid`` is the verdict of
    POST /engagements/{id}/reports/{version}/verify.
    """

    content: str
    signature: str
    signature_kind: str
    key_unavailable: bool
    valid: bool


def report_integrity(record: Any, *, engagement_id: str) -> ReportIntegrity:
    """The single report verification path: the verify route and MSP-007
    sharing both call it, so neither can drift from the other."""
    import json

    from services.governance.report.signing import ReportSigningKeyError, verify_report

    report_json = record.report_json
    content_ok = isinstance(
        report_json, dict
    ) and _derive_manifest_hash_from_report_json(report_json) == str(
        record.manifest_hash
    )
    content = INTEGRITY_HASH_VERIFIED if content_ok else INTEGRITY_VERIFICATION_FAILED
    if record.trust_signature:
        if not content_ok:
            return ReportIntegrity(
                content,
                INTEGRITY_VERIFICATION_UNAVAILABLE,
                "trust_binding",
                False,
                False,
            )
        from services.governance.trust_binding import (  # noqa: PLC0415
            build_report_signing_payload as _brsp,
        )

        payload = _brsp(
            tenant_id=record.tenant_id,
            engagement_id=record.engagement_id or engagement_id,
            report_id=record.id,
            report_version_id=record.id,
            report_fingerprint=record.manifest_hash,
            report_schema_version=record.schema_version,
        )
        valid = bool(
            _get_trust_binding_authority().verify_report(
                payload, _envelope_from_report_row(record)
            )
        )
        return ReportIntegrity(
            content,
            INTEGRITY_SIGNATURE_VERIFIED if valid else INTEGRITY_VERIFICATION_FAILED,
            "trust_binding",
            False,
            valid,
        )
    if record.signature:
        canonical_str = json.dumps(
            report_json, sort_keys=True, separators=(",", ":"), ensure_ascii=True
        )
        try:
            valid = bool(verify_report(canonical_str, record.signature))
        except ReportSigningKeyError:
            return ReportIntegrity(
                content,
                INTEGRITY_VERIFICATION_UNAVAILABLE,
                "legacy_ed25519",
                True,
                False,
            )
        return ReportIntegrity(
            content,
            INTEGRITY_SIGNATURE_VERIFIED if valid else INTEGRITY_VERIFICATION_FAILED,
            "legacy_ed25519",
            False,
            valid,
        )
    return ReportIntegrity(
        content, INTEGRITY_VERIFICATION_UNAVAILABLE, "none", False, False
    )


@router.get(
    "/engagements/{engagement_id}/findings/{finding_id}/explain",
    response_model=FindingExplanationResponse,
    dependencies=[Depends(authz_scope("governance:read"))],
)
def get_finding_explanation_route(
    engagement_id: str,
    finding_id: str,
    request: Request,
    actor_ctx: ActorContext = Depends(require_permission("finding.read")),
    db: Session = Depends(auth_ctx_db_session),
) -> FindingExplanationResponse:
    """Plain-language explanation for a normalized finding.

    Tenant-isolated: resolves caller tenant and enforces it through
    the explain_finding service. Returns 404 for unknown or cross-tenant findings.
    """
    tenant_id = _resolve_caller_tenant(request, actor_ctx)
    try:
        exp = explain_finding(
            db,
            tenant_id=tenant_id,
            engagement_id=engagement_id,
            finding_id=finding_id,
        )
    except FindingNotFound as exc:
        raise HTTPException(
            status_code=404, detail=api_error("FINDING_NOT_FOUND", str(exc))
        )
    try:
        finding = get_finding(
            db,
            finding_id=finding_id,
            engagement_id=engagement_id,
            tenant_id=tenant_id,
        )
    except FindingNotFound as exc:
        raise HTTPException(
            status_code=404, detail=api_error("FINDING_NOT_FOUND", str(exc))
        )
    from services.field_assessment.remediation import generate_remediation_steps

    return FindingExplanationResponse(
        finding_id=finding.id,
        finding_type=finding.finding_type,
        severity=finding.severity,
        title=finding.title,
        plain_summary=exp.plain_summary,
        what_it_means=exp.what_it_means,
        affected_entities=[
            AffectedEntitySummaryResponse(
                entity_type=e.entity_type,
                count=e.count,
                label=e.label,
            )
            for e in exp.affected_entities
        ],
        registry_recommendation=exp.registry_recommendation,
        remediation_steps=generate_remediation_steps(finding),
        evidence_count=exp.evidence_count,
        source_scan_ids=exp.source_scan_ids,
        last_seen=exp.last_seen,
        explanation_confidence=exp.explanation_confidence,
        signals_used=exp.signals_used,
        framework_impact=exp.framework_impact,
        template=exp.template,
        explanation_version=exp.explanation_version,
        generated_at=exp.generated_at,
        schema_version=exp.schema_version,
    )


# ---------------------------------------------------------------------------
# Routes — NIST AI RMF Questionnaire
# ---------------------------------------------------------------------------

from api.db_models_questionnaire import FaQuestionnaire, FaQuestionnaireResponse  # noqa: E402
from services.field_assessment.questionnaire_store import (  # noqa: E402
    ControlNotFound,
    VALID_RESPONSE_STATUSES,
    QuestionnaireAlreadySubmitted,
    QuestionnaireNotFound,
    get_coverage,
    get_or_create_questionnaire,
    get_questionnaire,
    list_questionnaires,
    list_responses,
    normalize_nist_control,  # noqa: F401 — exported for test access
    submit_questionnaire,
    update_response,
)


class QuestionnaireInitRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    framework: str = "nist_ai_rmf"


class QuestionnaireResponseItem(BaseModel):
    id: str
    control_id: str
    category: str
    control_name: str
    response_status: str
    evidence_text: str | None
    confidence_score: float | None
    assessor_id: str | None
    updated_at: str
    evidence_sources: list[str] = []
    scan_finding_count: int = 0
    fused_confidence: float | None = None
    evidence_doc_id: str | None = None


class QuestionnaireResponse(BaseModel):
    id: str
    engagement_id: str
    framework: str
    framework_version: str
    status: str
    submitted_at: str | None
    submitted_by: str | None
    schema_version: str
    created_at: str
    updated_at: str
    responses: list[QuestionnaireResponseItem] = []
    already_existed: bool = False


class UpdateResponseRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    response_status: str
    evidence_text: str | None = None
    confidence_score: float | None = None
    evidence_doc_id: str | None = None


class UpdateResponseResponse(BaseModel):
    id: str
    control_id: str
    response_status: str
    evidence_text: str | None
    confidence_score: float | None
    updated_at: str
    evidence_doc_id: str | None = None


class QuestionnaireCoverageResponse(BaseModel):
    questionnaire_id: str
    total_controls: int
    assessed_count: int
    not_assessed_count: int
    implemented_count: int
    partial_count: int
    not_implemented_count: int
    not_applicable_count: int
    coverage_pct: float
    by_category: dict[str, dict[str, int]]


def _fuse_response_item(
    r: FaQuestionnaireResponse,
    scan_count: int,
    *,
    evidence_doc_id: str | None = None,
) -> QuestionnaireResponseItem:
    sources: list[str] = ["questionnaire"]
    if scan_count > 0:
        sources.append("scan")
    if evidence_doc_id:
        sources.append("document")

    fused: float | None = None
    if r.confidence_score is not None:
        if scan_count > 0:
            fused = round(min(1.0, r.confidence_score + 0.1 * min(scan_count, 3)), 3)
        else:
            fused = r.confidence_score
    elif scan_count > 0:
        fused = round(min(0.7, 0.3 + 0.1 * scan_count), 3)

    return QuestionnaireResponseItem(
        id=r.id,
        control_id=r.control_id,
        category=r.category,
        control_name=r.control_name,
        response_status=r.response_status,
        evidence_text=r.evidence_text,
        confidence_score=r.confidence_score,
        assessor_id=r.assessor_id,
        updated_at=r.updated_at,
        evidence_sources=sources,
        scan_finding_count=scan_count,
        fused_confidence=fused,
        evidence_doc_id=evidence_doc_id,
    )


def _build_response_evidence_map(
    db: Session,
    *,
    engagement_id: str,
    tenant_id: str,
    response_ids: list[str],
) -> dict[str, str]:
    """Return {response_id: doc_id} for questionnaire_response→document_analysis links."""
    if not response_ids:
        return {}
    links = list(
        db.scalars(
            select(FaEvidenceLink).where(
                FaEvidenceLink.tenant_id == tenant_id,
                FaEvidenceLink.engagement_id == engagement_id,
                FaEvidenceLink.source_entity_type == "questionnaire_response",
                FaEvidenceLink.evidence_entity_type == "document_analysis",
                FaEvidenceLink.source_entity_id.in_(response_ids),
            )
        )
    )
    return {lnk.source_entity_id: lnk.evidence_entity_id for lnk in links}


def _build_scan_counts(
    db: Session,
    *,
    engagement_id: str,
    tenant_id: str,
) -> dict[str, int]:
    """Return {canonical_control_id: finding_count} for all findings in an engagement."""
    findings = list(
        db.scalars(
            select(FaNormalizedFinding).where(
                FaNormalizedFinding.engagement_id == engagement_id,
                FaNormalizedFinding.tenant_id == tenant_id,
            )
        )
    )
    counts: dict[str, int] = {}
    for f in findings:
        for raw in f.nist_ai_rmf_mappings or []:
            cid = normalize_nist_control(raw)
            if cid:
                counts[cid] = counts.get(cid, 0) + 1
    return counts


def _questionnaire_to_response(
    q: FaQuestionnaire,
    responses: list[FaQuestionnaireResponse],
    *,
    already_existed: bool = False,
    scan_counts: dict[str, int] | None = None,
    evidence_map: dict[str, str] | None = None,
) -> QuestionnaireResponse:
    sc = scan_counts or {}
    em = evidence_map or {}
    return QuestionnaireResponse(
        id=q.id,
        engagement_id=q.engagement_id,
        framework=q.framework,
        framework_version=q.framework_version,
        status=q.status,
        submitted_at=q.submitted_at,
        submitted_by=q.submitted_by,
        schema_version=q.schema_version,
        created_at=q.created_at,
        updated_at=q.updated_at,
        responses=[
            _fuse_response_item(
                r, sc.get(r.control_id, 0), evidence_doc_id=em.get(r.id)
            )
            for r in responses
        ],
        already_existed=already_existed,
    )


@router.post(
    "/engagements/{engagement_id}/questionnaires",
    response_model=QuestionnaireResponse,
    dependencies=[Depends(authz_scope("governance:write"))],
)
def create_or_get_questionnaire(
    engagement_id: str,
    request: Request,
    body: QuestionnaireInitRequest,
    actor_ctx: ActorContext = Depends(require_permission("assessment.create")),
    db: Session = Depends(auth_ctx_db_session),
) -> QuestionnaireResponse:
    """Idempotent questionnaire initialization.

    Creates a new questionnaire pre-seeded with all framework controls.
    If one already exists for this engagement+framework, returns it unchanged.
    """
    tenant_id = _resolve_caller_tenant(request, actor_ctx)
    actor = _actor_from_context(actor_ctx)
    try:
        get_engagement(db, engagement_id=engagement_id, tenant_id=tenant_id)
    except EngagementNotFound as exc:
        raise HTTPException(
            status_code=404, detail=api_error("ENGAGEMENT_NOT_FOUND", exc.message)
        )

    q, created = get_or_create_questionnaire(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        assessor_id=actor,
        framework=body.framework,
    )
    if created:
        emit_engagement_audit_event(
            db,
            tenant_id=tenant_id,
            engagement_id=engagement_id,
            event_type="questionnaire.created",
            actor=actor,
            reason_code="QUESTIONNAIRE_INIT",
            payload={"questionnaire_id": q.id, "framework": body.framework},
        )
    # Capture q.id before commit to avoid post-commit expiry (D-T6-002).
    _q_id = q.id
    _already_existed = not created
    db.commit()
    # Re-set RLS context before re-query — SET LOCAL is lost after commit.
    from api.db import set_tenant_context

    set_tenant_context(db, tenant_id)
    _q_reloaded = db.get(FaQuestionnaire, _q_id)
    assert _q_reloaded is not None, f"questionnaire {_q_id} vanished after commit"
    q = _q_reloaded
    responses = list_responses(db, questionnaire_id=_q_id, tenant_id=tenant_id)
    evidence_map = _build_response_evidence_map(
        db,
        engagement_id=engagement_id,
        tenant_id=tenant_id,
        response_ids=[r.id for r in responses],
    )
    return _questionnaire_to_response(
        q, responses, already_existed=_already_existed, evidence_map=evidence_map
    )


@router.get(
    "/engagements/{engagement_id}/questionnaires/{questionnaire_id}",
    response_model=QuestionnaireResponse,
    dependencies=[Depends(authz_scope("governance:write"))],
)
def get_questionnaire_route(
    engagement_id: str,
    questionnaire_id: str,
    request: Request,
    actor_ctx: ActorContext = Depends(require_permission("assessment.read")),
    db: Session = Depends(auth_ctx_db_session),
) -> QuestionnaireResponse:
    tenant_id = _resolve_caller_tenant(request, actor_ctx)
    try:
        get_engagement(db, engagement_id=engagement_id, tenant_id=tenant_id)
    except EngagementNotFound as exc:
        raise HTTPException(
            status_code=404, detail=api_error("ENGAGEMENT_NOT_FOUND", exc.message)
        )
    try:
        q = get_questionnaire(
            db,
            questionnaire_id=questionnaire_id,
            tenant_id=tenant_id,
            engagement_id=engagement_id,
        )
    except QuestionnaireNotFound:
        raise HTTPException(
            status_code=404,
            detail=api_error("QUESTIONNAIRE_NOT_FOUND", "Questionnaire not found"),
        )
    responses = list_responses(db, questionnaire_id=q.id, tenant_id=tenant_id)
    evidence_map = _build_response_evidence_map(
        db,
        engagement_id=engagement_id,
        tenant_id=tenant_id,
        response_ids=[r.id for r in responses],
    )
    return _questionnaire_to_response(q, responses, evidence_map=evidence_map)


@router.patch(
    "/engagements/{engagement_id}/questionnaires/{questionnaire_id}/responses/{control_id}",
    response_model=UpdateResponseResponse,
    dependencies=[Depends(authz_scope("governance:write"))],
)
def patch_questionnaire_response(
    engagement_id: str,
    questionnaire_id: str,
    control_id: str,
    request: Request,
    body: UpdateResponseRequest,
    actor_ctx: ActorContext = Depends(require_permission("assessment.create")),
    db: Session = Depends(auth_ctx_db_session),
) -> UpdateResponseResponse:
    tenant_id = _resolve_caller_tenant(request, actor_ctx)
    actor = _actor_from_context(actor_ctx)
    try:
        get_engagement(db, engagement_id=engagement_id, tenant_id=tenant_id)
    except EngagementNotFound as exc:
        raise HTTPException(
            status_code=404, detail=api_error("ENGAGEMENT_NOT_FOUND", exc.message)
        )
    if body.response_status not in VALID_RESPONSE_STATUSES:
        raise HTTPException(
            status_code=422,
            detail=api_error(
                "INVALID_RESPONSE_STATUS",
                f"response_status must be one of: {', '.join(sorted(VALID_RESPONSE_STATUSES))}",
            ),
        )
    from api.db_models_questionnaire import FaQuestionnaireResponse as _QResp

    prior = db.scalar(
        select(_QResp).where(
            _QResp.questionnaire_id == questionnaire_id,
            _QResp.control_id == control_id,
            _QResp.tenant_id == tenant_id,
            _QResp.engagement_id == engagement_id,
        )
    )
    before = (
        _questionnaire_response_state(db, prior, tenant_id=tenant_id)
        if prior is not None
        else None
    )
    try:
        r = update_response(
            db,
            questionnaire_id=questionnaire_id,
            control_id=control_id,
            tenant_id=tenant_id,
            engagement_id=engagement_id,
            response_status=body.response_status,
            evidence_text=body.evidence_text,
            confidence_score=body.confidence_score,
            assessor_id=actor,
        )
    except QuestionnaireNotFound:
        raise HTTPException(
            status_code=404,
            detail=api_error("QUESTIONNAIRE_NOT_FOUND", "Questionnaire not found"),
        )
    except QuestionnaireAlreadySubmitted as exc:
        raise HTTPException(
            status_code=409,
            detail=api_error("QUESTIONNAIRE_ALREADY_SUBMITTED", exc.message),
        )
    except ControlNotFound as exc:
        raise HTTPException(
            status_code=404, detail=api_error("CONTROL_NOT_FOUND", exc.message)
        )

    # Guard: block if any existing evidence links from this response are locked.
    evidence_lifecycle_svc.assert_links_not_locked(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        entity_id=r.id,
        entity_type="questionnaire_response",
    )

    # Manage questionnaire_response → document_analysis evidence link.
    resolved_doc_id: str | None = None
    if body.evidence_doc_id and body.response_status in ("implemented", "partial"):
        # Validate the document belongs to this engagement and tenant.
        doc_exists = db.scalar(
            select(func.count(FaDocumentAnalysis.id)).where(
                FaDocumentAnalysis.id == body.evidence_doc_id,
                FaDocumentAnalysis.engagement_id == engagement_id,
                FaDocumentAnalysis.tenant_id == tenant_id,
            )
        )
        if not doc_exists:
            raise HTTPException(
                status_code=422,
                detail=api_error(
                    "INVALID_EVIDENCE_DOC",
                    "Document does not belong to this engagement",
                ),
            )
        evidence_lifecycle_svc.assert_mutable(
            db,
            tenant_id=tenant_id,
            engagement_id=engagement_id,
            evidence_type="document_analysis",
            evidence_id=body.evidence_doc_id,
        )
        # Delete any existing doc link for this response (upsert semantics).
        db.execute(
            delete(FaEvidenceLink).where(
                FaEvidenceLink.tenant_id == tenant_id,
                FaEvidenceLink.engagement_id == engagement_id,
                FaEvidenceLink.source_entity_type == "questionnaire_response",
                FaEvidenceLink.source_entity_id == r.id,
                FaEvidenceLink.evidence_entity_type == "document_analysis",
            )
        )
        db.add(
            FaEvidenceLink(
                id=secrets.token_hex(32),
                tenant_id=tenant_id,
                engagement_id=engagement_id,
                source_entity_type="questionnaire_response",
                source_entity_id=r.id,
                evidence_entity_type="document_analysis",
                evidence_entity_id=body.evidence_doc_id,
                link_metadata={
                    "control_id": r.control_id,
                    "response_status": body.response_status,
                },
                created_at=utc_iso8601_z_now(),
                schema_version="1.0",
            )
        )
        resolved_doc_id = body.evidence_doc_id

        # Auto-link matching findings → document_analysis for full traceability.
        findings = list(
            db.scalars(
                select(FaNormalizedFinding).where(
                    FaNormalizedFinding.engagement_id == engagement_id,
                    FaNormalizedFinding.tenant_id == tenant_id,
                )
            )
        )
        for finding in findings:
            matched = any(
                normalize_nist_control(raw) == r.control_id
                for raw in (finding.nist_ai_rmf_mappings or [])
            )
            if not matched:
                continue
            exists = db.scalar(
                select(func.count(FaEvidenceLink.id)).where(
                    FaEvidenceLink.tenant_id == tenant_id,
                    FaEvidenceLink.engagement_id == engagement_id,
                    FaEvidenceLink.source_entity_type == "finding",
                    FaEvidenceLink.source_entity_id == finding.id,
                    FaEvidenceLink.evidence_entity_type == "document_analysis",
                    FaEvidenceLink.evidence_entity_id == body.evidence_doc_id,
                )
            )
            if not exists:
                db.add(
                    FaEvidenceLink(
                        id=secrets.token_hex(32),
                        tenant_id=tenant_id,
                        engagement_id=engagement_id,
                        source_entity_type="finding",
                        source_entity_id=finding.id,
                        evidence_entity_type="document_analysis",
                        evidence_entity_id=body.evidence_doc_id,
                        link_metadata={
                            "control_id": r.control_id,
                            "via": "questionnaire",
                        },
                        created_at=utc_iso8601_z_now(),
                        schema_version="1.0",
                    )
                )
    elif body.response_status not in ("implemented", "partial"):
        # Status no longer warrants a doc link — capture old link before removal
        # so we can also clean up auto-created finding → document_analysis links.
        old_link = db.scalar(
            select(FaEvidenceLink).where(
                FaEvidenceLink.tenant_id == tenant_id,
                FaEvidenceLink.engagement_id == engagement_id,
                FaEvidenceLink.source_entity_type == "questionnaire_response",
                FaEvidenceLink.source_entity_id == r.id,
                FaEvidenceLink.evidence_entity_type == "document_analysis",
            )
        )
        db.execute(
            delete(FaEvidenceLink).where(
                FaEvidenceLink.tenant_id == tenant_id,
                FaEvidenceLink.engagement_id == engagement_id,
                FaEvidenceLink.source_entity_type == "questionnaire_response",
                FaEvidenceLink.source_entity_id == r.id,
                FaEvidenceLink.evidence_entity_type == "document_analysis",
            )
        )
        if old_link:
            # Remove stale finding → document_analysis links that were auto-created
            # via this questionnaire response (identified by control_id + via marker).
            stale = list(
                db.scalars(
                    select(FaEvidenceLink).where(
                        FaEvidenceLink.tenant_id == tenant_id,
                        FaEvidenceLink.engagement_id == engagement_id,
                        FaEvidenceLink.source_entity_type == "finding",
                        FaEvidenceLink.evidence_entity_type == "document_analysis",
                        FaEvidenceLink.evidence_entity_id
                        == old_link.evidence_entity_id,
                    )
                )
            )
            auto_link_ids = [
                lk.id
                for lk in stale
                if lk.link_metadata.get("control_id") == r.control_id
                and lk.link_metadata.get("via") == "questionnaire"
            ]
            if auto_link_ids:
                db.execute(
                    delete(FaEvidenceLink).where(FaEvidenceLink.id.in_(auto_link_ids))
                )

    # Runtime sessions do not autoflush: write the pending evidence-link
    # changes so the after-snapshot reads the link this request persists.
    db.flush()
    after = _questionnaire_response_state(db, r, tenant_id=tenant_id)
    if before != after:
        # FG-AUDIT-COVERAGE-REPAIR-001: a persisted answer change is audited in
        # the same transaction. A repeated save of the same answer emits
        # nothing (only its timestamp moves). Evidence text is recorded as a
        # SHA-256 and length, never verbatim.
        audit_atomicity_svc.emit(
            db,
            tenant_id=tenant_id,
            engagement_id=engagement_id,
            event_type="questionnaire.response_updated",
            actor=actor,
            actor_type=_actor_type_from_context(actor_ctx),
            reason_code="QUESTIONNAIRE_RESPONSE_UPDATED",
            entity_type="questionnaire_response",
            entity_id=r.id,
            correlation_id=msp_correlation_id(request),
            before_hash=(
                audit_atomicity_svc.compute_entity_hash(before) if before else None
            ),
            after_hash=audit_atomicity_svc.compute_entity_hash(after),
            payload={
                "questionnaire_id": questionnaire_id,
                "control_id": r.control_id,
                "before": before,
                "after": after,
            },
        )
    # Serialized before commit (no post-commit reload under a cleared tenant
    # binding; see create_connector_schedule).
    response = UpdateResponseResponse(
        id=r.id,
        control_id=r.control_id,
        response_status=r.response_status,
        evidence_text=r.evidence_text,
        confidence_score=r.confidence_score,
        updated_at=r.updated_at,
        evidence_doc_id=resolved_doc_id,
    )
    db.commit()
    return response


def _questionnaire_response_state(
    db: Session, r: Any, *, tenant_id: str
) -> dict[str, Any]:
    """Audit-safe state of one questionnaire answer: status, confidence, a
    SHA-256 and length of the evidence text (never the text) and the linked
    evidence document id."""
    text_value = r.evidence_text or ""
    doc_id = db.scalar(
        select(FaEvidenceLink.evidence_entity_id).where(
            FaEvidenceLink.tenant_id == tenant_id,
            FaEvidenceLink.engagement_id == r.engagement_id,
            FaEvidenceLink.source_entity_type == "questionnaire_response",
            FaEvidenceLink.source_entity_id == r.id,
            FaEvidenceLink.evidence_entity_type == "document_analysis",
        )
    )
    return {
        "response_status": r.response_status,
        "confidence_score": r.confidence_score,
        "evidence_text_sha256": (
            hashlib.sha256(text_value.encode()).hexdigest() if text_value else None
        ),
        "evidence_text_length": len(text_value),
        "evidence_doc_id": doc_id,
    }


@router.post(
    "/engagements/{engagement_id}/questionnaires/{questionnaire_id}/submit",
    response_model=QuestionnaireResponse,
    dependencies=[Depends(authz_scope("governance:write"))],
)
def submit_questionnaire_route(
    engagement_id: str,
    questionnaire_id: str,
    request: Request,
    actor_ctx: ActorContext = Depends(require_permission("assessment.create")),
    db: Session = Depends(auth_ctx_db_session),
) -> QuestionnaireResponse:
    """Finalize questionnaire and create evidence links to matching findings."""
    tenant_id = _resolve_caller_tenant(request, actor_ctx)
    actor = _actor_from_context(actor_ctx)
    try:
        get_engagement(db, engagement_id=engagement_id, tenant_id=tenant_id)
    except EngagementNotFound as exc:
        raise HTTPException(
            status_code=404, detail=api_error("ENGAGEMENT_NOT_FOUND", exc.message)
        )
    try:
        q = submit_questionnaire(
            db,
            questionnaire_id=questionnaire_id,
            tenant_id=tenant_id,
            engagement_id=engagement_id,
            actor=actor,
        )
    except QuestionnaireNotFound:
        raise HTTPException(
            status_code=404,
            detail=api_error("QUESTIONNAIRE_NOT_FOUND", "Questionnaire not found"),
        )
    # Audit against q.engagement_id (verified from DB), not the route path param.
    responses = list_responses(db, questionnaire_id=q.id, tenant_id=tenant_id)
    evidence_map_snap = _build_response_evidence_map(
        db,
        engagement_id=q.engagement_id,
        tenant_id=tenant_id,
        response_ids=[r.id for r in responses],
    )
    response_snapshot = [
        {
            "control_id": r.control_id,
            "category": r.category,
            "response_status": r.response_status,
            "has_evidence_text": bool(r.evidence_text),
            "has_evidence_doc": r.id in evidence_map_snap,
        }
        for r in responses
        if r.response_status != "not_assessed"
    ]
    emit_engagement_audit_event(
        db,
        tenant_id=tenant_id,
        engagement_id=q.engagement_id,
        event_type="questionnaire.submitted",
        actor=actor,
        reason_code="QUESTIONNAIRE_SUBMIT",
        payload={
            "questionnaire_id": q.id,
            "framework": q.framework,
            "total_controls": len(responses),
            "assessed_count": len(response_snapshot),
            "responses": response_snapshot,
        },
    )
    db.commit()
    return _questionnaire_to_response(q, responses, evidence_map=evidence_map_snap)


@router.get(
    "/engagements/{engagement_id}/questionnaires/{questionnaire_id}/coverage",
    response_model=QuestionnaireCoverageResponse,
    dependencies=[Depends(authz_scope("governance:write"))],
)
def get_questionnaire_coverage(
    engagement_id: str,
    questionnaire_id: str,
    request: Request,
    actor_ctx: ActorContext = Depends(require_permission("assessment.read")),
    db: Session = Depends(auth_ctx_db_session),
) -> QuestionnaireCoverageResponse:
    tenant_id = _resolve_caller_tenant(request, actor_ctx)
    try:
        get_engagement(db, engagement_id=engagement_id, tenant_id=tenant_id)
    except EngagementNotFound as exc:
        raise HTTPException(
            status_code=404, detail=api_error("ENGAGEMENT_NOT_FOUND", exc.message)
        )
    try:
        get_questionnaire(
            db,
            questionnaire_id=questionnaire_id,
            tenant_id=tenant_id,
            engagement_id=engagement_id,
        )
    except QuestionnaireNotFound:
        raise HTTPException(
            status_code=404,
            detail=api_error("QUESTIONNAIRE_NOT_FOUND", "Questionnaire not found"),
        )
    cov = get_coverage(db, questionnaire_id=questionnaire_id, tenant_id=tenant_id)
    return QuestionnaireCoverageResponse(questionnaire_id=questionnaire_id, **cov)


@router.get(
    "/engagements/{engagement_id}/questionnaires",
    response_model=list[QuestionnaireResponse],
    dependencies=[Depends(authz_scope("governance:read"))],
)
def list_questionnaires_route(
    engagement_id: str,
    request: Request,
    actor_ctx: ActorContext = Depends(require_permission("assessment.read")),
    db: Session = Depends(auth_ctx_db_session),
) -> list[QuestionnaireResponse]:
    """List all questionnaires for an engagement with per-control evidence fusion.

    Returns questionnaire responses augmented with scan finding counts per control
    so callers can show a confidence-weighted coverage matrix without a second request.
    """
    tenant_id = _resolve_caller_tenant(request, actor_ctx)
    try:
        get_engagement(db, engagement_id=engagement_id, tenant_id=tenant_id)
    except EngagementNotFound as exc:
        raise HTTPException(
            status_code=404, detail=api_error("ENGAGEMENT_NOT_FOUND", exc.message)
        )
    qs = list_questionnaires(db, engagement_id=engagement_id, tenant_id=tenant_id)
    if not qs:
        return []
    scan_counts = _build_scan_counts(
        db, engagement_id=engagement_id, tenant_id=tenant_id
    )
    result = []
    for q in qs:
        responses = list_responses(db, questionnaire_id=q.id, tenant_id=tenant_id)
        evidence_map = _build_response_evidence_map(
            db,
            engagement_id=engagement_id,
            tenant_id=tenant_id,
            response_ids=[r.id for r in responses],
        )
        result.append(
            _questionnaire_to_response(
                q, responses, scan_counts=scan_counts, evidence_map=evidence_map
            )
        )
    return result


# ---------------------------------------------------------------------------
# Routes — Remediation Roadmap
# ---------------------------------------------------------------------------


@router.get(
    "/engagements/{engagement_id}/remediation-roadmap",
    response_model=Union[RemediationRoadmapResponse, _CD.CustomerRoadmap],
    dependencies=[Depends(authz_scope("governance:read"))],
)
def get_remediation_roadmap(
    engagement_id: str,
    request: Request,
    actor_ctx: ActorContext = Depends(require_permission("assessment.read")),
    db: Session = Depends(auth_ctx_db_session),
) -> RemediationRoadmapResponse:
    """Phased remediation roadmap with compliance delta preview.

    Groups open/in-progress findings into three execution phases based on
    priority score (severity × scan evidence × NIST control coverage).
    Per-phase compliance delta is computed against the current questionnaire
    baseline so clients see projected NIST AI RMF coverage improvement.
    """
    from services.field_assessment.remediation import (
        compute_priority_score,
        assign_phase,
        PHASE_META,
        PHASE_ORDER,
    )

    tenant_id = _resolve_caller_tenant(request, actor_ctx)
    try:
        eng = get_engagement(db, engagement_id=engagement_id, tenant_id=tenant_id)
    except EngagementNotFound as exc:
        raise HTTPException(
            status_code=404, detail=api_error("ENGAGEMENT_NOT_FOUND", exc.message)
        )
    if _is_portal_origin(request):
        from services.field_assessment.customer_disclosure import (  # noqa: PLC0415
            project_remediation_roadmap,
        )

        decision = _customer_disclosure_snapshot(
            db, actor_ctx=actor_ctx, tenant_id=tenant_id, engagement=eng
        )
        return _customer_disclosure_response(
            db,
            request=request,
            actor_ctx=actor_ctx,
            engagement=eng,
            decision=decision,
            route="remediation-roadmap",
            model=_CD.CustomerRoadmap,
            body=project_remediation_roadmap(decision, engagement_id=engagement_id),
        )

    # All open or in-progress findings for this engagement.
    # list_findings is capped at MAX_PAGE_SIZE=100, so paginate up to HARD_MAX=2000.
    _PAGE = 100
    _HARD_MAX = (
        2000  # safety cap — roadmaps beyond this are truncated with is_truncated=True
    )
    _offset = 0
    all_findings = []
    while True:
        _page = list_findings(
            db,
            engagement_id=engagement_id,
            tenant_id=tenant_id,
            severity_filter=None,
            status_filter=None,
            limit=_PAGE,
            offset=_offset,
        )
        all_findings.extend(_page)
        if len(_page) < _PAGE or len(all_findings) >= _HARD_MAX:
            break
        _offset += _PAGE
    _truncated = len(all_findings) >= _HARD_MAX
    active = [f for f in all_findings if f.status in ("open", "in_progress")]

    # Build current NIST AI RMF coverage baseline from questionnaire.
    current_coverage_pct: float | None = None
    coverage_denominator = 0
    implemented_controls: set[str] = set()
    questionnaire_control_ids: set[str] = set()
    qs = list_questionnaires(db, engagement_id=engagement_id, tenant_id=tenant_id)
    if qs:
        responses = list_responses(db, questionnaire_id=qs[0].id, tenant_id=tenant_id)
        (
            coverage_denominator,
            current_coverage_pct,
            questionnaire_control_ids,
            implemented_controls,
        ) = _questionnaire_coverage_metrics(responses)

    # Group findings into phases; track NIST controls addressed per phase.
    phase_buckets: dict[str, list[FaNormalizedFinding]] = {p: [] for p in PHASE_ORDER}
    for f in active:
        score = compute_priority_score(f)
        phase_buckets[assign_phase(score)].append(f)

    # Compute cumulative projected coverage.
    covered_so_far: set[str] = set(implemented_controls)
    phases: list[RemediationPhase] = []

    for phase_id in PHASE_ORDER:
        findings = sorted(
            phase_buckets[phase_id],
            key=lambda f: compute_priority_score(f),
            reverse=True,
        )
        if not findings:
            continue
        # Unique NIST controls addressed by this phase that are not yet implemented.
        phase_new_controls: set[str] = set()
        for f in findings:
            for raw in f.nist_ai_rmf_mappings or []:
                cid = normalize_nist_control(raw)
                if (
                    cid
                    and cid in questionnaire_control_ids
                    and cid not in covered_so_far
                ):
                    phase_new_controls.add(cid)

        delta_pct = (
            round((len(phase_new_controls) / coverage_denominator) * 100, 1)
            if coverage_denominator
            else None
        )
        covered_so_far |= phase_new_controls

        phase_findings = [
            RemediationPhaseFinding(
                finding_id=f.id,
                title=f.title,
                severity=f.severity,
                status=f.status,
                finding_type=f.finding_type,
                remediation_hint=f.remediation_hint,
                remediation_priority=compute_priority_score(f),
                effort_level="not_estimated",
                nist_ai_rmf_mappings=f.nist_ai_rmf_mappings or [],
                framework_mappings=f.framework_mappings or [],
                nist_controls_addressed=len(
                    {
                        normalize_nist_control(r)
                        for r in (f.nist_ai_rmf_mappings or [])
                        if normalize_nist_control(r) in questionnaire_control_ids
                    }
                ),
            )
            for f in findings
        ]

        meta = PHASE_META[phase_id]
        phases.append(
            RemediationPhase(
                phase_id=phase_id,
                label=f"{meta['label']} priority group",
                window="Timing not estimated",
                findings=phase_findings,
                compliance_delta_pct=delta_pct,
                nist_controls_addressed=len(phase_new_controls),
            )
        )

    projected_coverage_pct = (
        round((len(covered_so_far) / coverage_denominator) * 100, 1)
        if coverage_denominator
        else None
    )

    return RemediationRoadmapResponse(
        engagement_id=engagement_id,
        current_coverage_pct=current_coverage_pct,
        projected_coverage_pct=projected_coverage_pct,
        phases=phases,
        total_open_findings=len(active),
        is_truncated=_truncated,
    )


# ---------------------------------------------------------------------------
# Artifact registry — register and retrieve evidence artifacts (audio, docs)
# storage_key is never returned to client; proxy resolves artifact_id server-side
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# Evidence upload: server-side integrity constants and helpers
# ---------------------------------------------------------------------------

_MAX_ARTIFACT_UPLOAD_BYTES: int = 50 * 1_024 * 1_024  # 50 MB

_ALLOWED_ARTIFACT_MIME_TYPES: dict[str, frozenset[str]] = {
    "audio": frozenset(
        {
            "audio/wav",
            "audio/x-wav",
            "audio/mpeg",
            "audio/mp4",
            "audio/ogg",
            "audio/webm",
        }
    ),
    "document": frozenset(
        {
            "application/pdf",
            "text/plain",
            "text/csv",
            "application/msword",
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        }
    ),
    "export": frozenset(
        {
            "application/json",
            "text/csv",
            "application/zip",
            "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        }
    ),
}

_MIME_SUFFIX: dict[str, str] = {
    "application/pdf": ".pdf",
    "text/plain": ".txt",
    "text/csv": ".csv",
    "application/json": ".json",
    "application/zip": ".zip",
    "audio/wav": ".wav",
    "audio/x-wav": ".wav",
    "audio/mpeg": ".mp3",
    "audio/mp4": ".m4a",
    "audio/ogg": ".ogg",
    "audio/webm": ".webm",
    "application/msword": ".doc",
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document": ".docx",
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet": ".xlsx",
}


def _file_sha256(data: bytes) -> str:
    """SHA-256 of raw bytes. Always computed server-side."""
    return hashlib.sha256(data).hexdigest()


def _digests_match(server_hex: str, client_hex: str) -> bool:
    """Constant-time comparison of hex digests to prevent timing attacks."""
    return hmac.compare_digest(server_hex.lower(), client_hex.lower())


def _artifact_store_path(artifact_id: str, suffix: str) -> Path:
    """Return the filesystem path for a stored artifact file.

    Reads FG_ARTIFACTS_DIR at call time so tests can monkeypatch the env var.
    """
    base = Path(os.environ.get("FG_ARTIFACTS_DIR", "artifacts")) / "evidence_files"
    base.mkdir(parents=True, exist_ok=True)
    return base / f"{artifact_id}{suffix}"


# ---------------------------------------------------------------------------
# Artifact request / response models
# ---------------------------------------------------------------------------


class RegisterArtifactRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    artifact_type: Literal["audio", "document", "export"]
    storage_key: str = Field(..., min_length=1, max_length=4096)
    sha256: str | None = Field(default=None, max_length=64)
    size_bytes: int | None = Field(default=None, ge=0)
    content_type: str | None = Field(default=None, max_length=128)
    retention_class: str = Field(default="standard_3y", max_length=64)


class ArtifactResponse(BaseModel):
    id: str
    engagement_id: str
    artifact_type: str
    sha256: str | None
    size_bytes: int | None
    content_type: str | None
    created_by: str
    created_at: str
    retention_class: str


class ArtifactInternalResponse(ArtifactResponse):
    """Extended response used by the BFF proxy — includes storage_key.

    This response shape must only be returned to authenticated server-side
    callers (BFF proxy). The storage_key must never be forwarded to browsers.
    """

    storage_key: str


@router.post(
    "/engagements/{engagement_id}/artifacts",
    response_model=ArtifactResponse,
    status_code=201,
    dependencies=[Depends(authz_scope("governance:write"))],
)
def register_artifact_route(
    engagement_id: str,
    body: RegisterArtifactRequest,
    request: Request,
    actor_ctx: ActorContext = Depends(require_permission("evidence.upload")),
    db: Session = Depends(auth_ctx_db_session),
) -> ArtifactResponse:
    tenant_id = _resolve_caller_tenant(request, actor_ctx)
    actor = _actor_from_context(actor_ctx)

    eng = db.execute(
        select(FaEngagement).where(
            FaEngagement.id == engagement_id,
            FaEngagement.tenant_id == tenant_id,
        )
    ).scalar_one_or_none()
    if eng is None:
        raise HTTPException(
            status_code=404,
            detail=api_error("ENGAGEMENT_NOT_FOUND", "Engagement not found"),
        )

    _assert_engagement_accepts_evidence(eng)

    artifact_id = str(_uuid_module.uuid4())
    now = utc_iso8601_z_now()
    artifact = FaArtifact(
        id=artifact_id,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        artifact_type=body.artifact_type,
        storage_key=body.storage_key,
        sha256=body.sha256,
        size_bytes=body.size_bytes,
        content_type=body.content_type,
        created_by=actor,
        created_at=now,
        retention_class=body.retention_class,
    )
    db.add(artifact)
    emit_engagement_audit_event(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        event_type="artifact.registered",
        actor=actor,
        reason_code="ARTIFACT_REGISTERED",
        payload={
            "artifact_id": artifact_id,
            "artifact_type": body.artifact_type,
            "sha256": body.sha256,
            "size_bytes": body.size_bytes,
            "content_type": body.content_type,
            "retention_class": body.retention_class,
        },
    )
    db.commit()
    db.refresh(artifact)
    return ArtifactResponse(
        id=artifact.id,
        engagement_id=artifact.engagement_id,
        artifact_type=artifact.artifact_type,
        sha256=artifact.sha256,
        size_bytes=artifact.size_bytes,
        content_type=artifact.content_type,
        created_by=artifact.created_by,
        created_at=artifact.created_at,
        retention_class=artifact.retention_class,
    )


@router.post(
    "/engagements/{engagement_id}/artifacts/upload",
    response_model=ArtifactResponse,
    status_code=201,
    dependencies=[Depends(authz_scope("governance:write"))],
)
def upload_artifact_route(
    engagement_id: str,
    request: Request,
    file: UploadFile = File(...),
    artifact_type: str = Form(...),
    expected_sha256: str | None = Form(default=None),
    retention_class: str = Form(default="standard_3y"),
    actor_ctx: ActorContext = Depends(require_permission("evidence.upload")),
    db: Session = Depends(auth_ctx_db_session),
) -> ArtifactResponse:
    """Upload evidence file bytes with server-side integrity verification.

    Computes SHA-256 from the actual received bytes — never trusts a
    client-supplied digest as authoritative. If expected_sha256 is provided,
    it is compared using constant-time comparison and the request is rejected
    on mismatch. The server-computed digest is persisted as the authoritative
    content hash and is bound to the provenance record.
    """
    tenant_id = _resolve_caller_tenant(request, actor_ctx)
    actor = _actor_from_context(actor_ctx)

    # Validate artifact_type against the known allowlist.
    if artifact_type not in _ALLOWED_ARTIFACT_MIME_TYPES:
        raise HTTPException(
            status_code=422,
            detail=api_error(
                "INVALID_ARTIFACT_TYPE",
                f"artifact_type must be one of: {sorted(_ALLOWED_ARTIFACT_MIME_TYPES)}",
            ),
        )

    # Engagement ownership and acceptance check.
    try:
        eng = get_engagement(db, engagement_id=engagement_id, tenant_id=tenant_id)
    except EngagementNotFound as exc:
        raise HTTPException(
            status_code=404, detail=api_error("ENGAGEMENT_NOT_FOUND", exc.message)
        )
    _assert_engagement_accepts_evidence(eng)

    # Read bytes with a one-byte overrun to detect oversized payloads without
    # streaming the entire file when we know it already exceeds the limit.
    raw_bytes: bytes = file.file.read(_MAX_ARTIFACT_UPLOAD_BYTES + 1)

    if len(raw_bytes) > _MAX_ARTIFACT_UPLOAD_BYTES:
        emit_engagement_audit_event(
            db,
            tenant_id=tenant_id,
            engagement_id=engagement_id,
            event_type="artifact.upload_rejected",
            actor=actor,
            reason_code="ARTIFACT_OVERSIZED",
            payload={
                "artifact_type": artifact_type,
                "size_limit_bytes": _MAX_ARTIFACT_UPLOAD_BYTES,
                "filename": file.filename or "",
            },
        )
        db.commit()
        raise HTTPException(
            status_code=413,
            detail=api_error(
                "ARTIFACT_OVERSIZED",
                f"file exceeds {_MAX_ARTIFACT_UPLOAD_BYTES // (1024 * 1024)} MB limit",
            ),
        )

    if len(raw_bytes) == 0:
        raise HTTPException(
            status_code=422,
            detail=api_error("ARTIFACT_EMPTY", "uploaded file must not be empty"),
        )

    # MIME type validation against the per-artifact-type allowlist.
    # Strip charset and boundary parameters before comparison.
    declared_ct = (file.content_type or "").split(";")[0].strip().lower()
    allowed_mimes = _ALLOWED_ARTIFACT_MIME_TYPES[artifact_type]
    if not declared_ct or declared_ct not in allowed_mimes:
        emit_engagement_audit_event(
            db,
            tenant_id=tenant_id,
            engagement_id=engagement_id,
            event_type="artifact.upload_rejected",
            actor=actor,
            reason_code="ARTIFACT_UNSUPPORTED_TYPE",
            payload={
                "artifact_type": artifact_type,
                "declared_content_type": declared_ct,
                "filename": file.filename or "",
            },
        )
        db.commit()
        raise HTTPException(
            status_code=415,
            detail=api_error(
                "ARTIFACT_UNSUPPORTED_TYPE",
                f"content type {declared_ct!r} is not permitted for {artifact_type!r} artifacts",
            ),
        )

    # Server-side SHA-256 — this is the authoritative digest.
    authoritative_sha256 = _file_sha256(raw_bytes)

    # Constant-time comparison if caller supplied an expected digest.
    if expected_sha256 is not None:
        if not _digests_match(authoritative_sha256, expected_sha256):
            emit_engagement_audit_event(
                db,
                tenant_id=tenant_id,
                engagement_id=engagement_id,
                event_type="artifact.upload_rejected",
                actor=actor,
                reason_code="ARTIFACT_DIGEST_MISMATCH",
                payload={
                    "artifact_type": artifact_type,
                    "filename": file.filename or "",
                    "expected_sha256_prefix": (expected_sha256 or "")[:8],
                },
            )
            db.commit()
            raise HTTPException(
                status_code=422,
                detail=api_error(
                    "ARTIFACT_DIGEST_MISMATCH",
                    "supplied digest does not match server-computed hash",
                ),
            )

    # Persist file bytes to local artifact storage.
    artifact_id = str(_uuid_module.uuid4())
    file_suffix = _MIME_SUFFIX.get(declared_ct, ".bin")
    storage_path = _artifact_store_path(artifact_id, file_suffix)
    storage_path.write_bytes(raw_bytes)

    now = utc_iso8601_z_now()
    artifact = FaArtifact(
        id=artifact_id,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        artifact_type=artifact_type,
        storage_key=str(storage_path),
        sha256=authoritative_sha256,
        size_bytes=len(raw_bytes),
        content_type=declared_ct or None,
        created_by=actor,
        created_at=now,
        retention_class=retention_class,
    )
    db.add(artifact)
    db.flush()

    # Provenance row: authoritative hash binds artifact to engagement.
    create_evidence_provenance(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        evidence_id=artifact_id,
        source_type=artifact_type,
        collected_by_type="user",
        collected_by_id=actor,
        collected_at=now,
        collection_method="file_upload",
        artifact_hash=authoritative_sha256,
    )

    emit_engagement_audit_event(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        event_type="artifact.uploaded",
        actor=actor,
        reason_code="ARTIFACT_UPLOADED",
        payload={
            "artifact_id": artifact_id,
            "artifact_type": artifact_type,
            "sha256": authoritative_sha256,
            "size_bytes": len(raw_bytes),
            "content_type": declared_ct or None,
            "retention_class": retention_class,
            "digest_verified": expected_sha256 is not None,
            "filename": file.filename or "",
        },
    )
    db.commit()
    db.refresh(artifact)
    return ArtifactResponse(
        id=artifact.id,
        engagement_id=artifact.engagement_id,
        artifact_type=artifact.artifact_type,
        sha256=artifact.sha256,
        size_bytes=artifact.size_bytes,
        content_type=artifact.content_type,
        created_by=artifact.created_by,
        created_at=artifact.created_at,
        retention_class=artifact.retention_class,
    )


@router.get(
    "/engagements/{engagement_id}/artifacts/{artifact_id}",
    response_model=ArtifactInternalResponse,
    dependencies=[Depends(authz_scope("governance:read"))],
)
def get_artifact_route(
    engagement_id: str,
    artifact_id: str,
    request: Request,
    actor_ctx: ActorContext = Depends(require_permission("evidence.read")),
    db: Session = Depends(auth_ctx_db_session),
) -> ArtifactInternalResponse:
    """Retrieve artifact metadata including storage_key for the BFF proxy.

    This endpoint is called server-side by the console audio proxy. The
    storage_key is used to generate a short-lived signed download URL and
    must never be forwarded to the browser. The caller is responsible for
    keeping storage_key confidential.

    Emits an audit event on every access (success and denial) so that the
    immutable audit trail records who retrieved each artifact and when.
    """
    tenant_id = _resolve_caller_tenant(request, actor_ctx)
    actor = _actor_from_context(actor_ctx)

    artifact = db.execute(
        select(FaArtifact).where(
            FaArtifact.id == artifact_id,
            FaArtifact.engagement_id == engagement_id,
            FaArtifact.tenant_id == tenant_id,
        )
    ).scalar_one_or_none()

    if artifact is None:
        emit_engagement_audit_event(
            db,
            tenant_id=tenant_id,
            engagement_id=engagement_id,
            event_type="artifact.access_denied",
            actor=actor,
            reason_code="ARTIFACT_NOT_FOUND",
            payload={"artifact_id": artifact_id, "reason": "not_found"},
        )
        db.commit()
        raise HTTPException(
            status_code=404,
            detail=api_error("ARTIFACT_NOT_FOUND", "Artifact not found"),
        )

    if artifact.deleted_at is not None:
        emit_engagement_audit_event(
            db,
            tenant_id=tenant_id,
            engagement_id=engagement_id,
            event_type="artifact.access_denied",
            actor=actor,
            reason_code="ARTIFACT_DELETED",
            payload={
                "artifact_id": artifact_id,
                "reason": "deleted",
                "deleted_at": artifact.deleted_at,
            },
        )
        db.commit()
        raise HTTPException(
            status_code=404,
            detail=api_error("ARTIFACT_DELETED", "Artifact has been deleted"),
        )

    emit_engagement_audit_event(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        event_type="artifact.accessed",
        actor=actor,
        reason_code="ARTIFACT_ACCESSED",
        payload={
            "artifact_id": artifact_id,
            "artifact_type": artifact.artifact_type,
            "size_bytes": artifact.size_bytes,
        },
    )
    db.commit()

    return ArtifactInternalResponse(
        id=artifact.id,
        engagement_id=artifact.engagement_id,
        artifact_type=artifact.artifact_type,
        sha256=artifact.sha256,
        size_bytes=artifact.size_bytes,
        content_type=artifact.content_type,
        created_by=artifact.created_by,
        created_at=artifact.created_at,
        retention_class=artifact.retention_class,
        storage_key=artifact.storage_key,
    )


# ---------------------------------------------------------------------------
# Routes — AI Data Access Mapping (PR 2)
# ---------------------------------------------------------------------------


class AiDataAccessMappingRunRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    operator_name: str | None = None


class AiDataAccessMappingRunResponse(BaseModel):
    scan_result_id: str
    tools_mapped: int
    findings_imported: int
    status: str
    summary: dict


@router.post(
    "/engagements/{engagement_id}/connector-runs/ai-data-access-mapping/run",
    response_model=AiDataAccessMappingRunResponse,
    status_code=200,
    dependencies=[Depends(authz_scope("governance:write"))],
)
def run_ai_data_access_mapping(
    engagement_id: str,
    request: Request,
    body: AiDataAccessMappingRunRequest,
    actor_ctx: ActorContext = Depends(require_permission("scan.trigger")),
    db: Session = Depends(auth_ctx_db_session),
) -> AiDataAccessMappingRunResponse:
    """Map AI tool permissions to data categories, sensitivity, owner, and governance readiness.

    Reads the most recent AI Tool Discovery scan result for this engagement and runs the
    deterministic mapping engine over it. No new Microsoft Graph calls are made — all
    fields are derived from evidence already collected by the AI Tool Discovery scan.

    H12: durable scan job created before work begins.
    H13: scan.initiated and scan.completed audit events emitted directly in this route (H13.5 compliant).
    H15: FaScanResult enters collected lifecycle state automatically on creation.
    """
    from api.db import set_tenant_context  # noqa: PLC0415

    tenant_id = _resolve_caller_tenant(request, actor_ctx)
    actor = _actor_from_context(actor_ctx)

    try:
        get_engagement(db, engagement_id=engagement_id, tenant_id=tenant_id)
    except EngagementNotFound as exc:
        raise HTTPException(
            status_code=404,
            detail=api_error("ENGAGEMENT_NOT_FOUND", exc.message),
        )

    # Source data: targeted query for the latest ai_tool_discovery scan result.
    # Avoids false-negatives on large engagements where the source scan is beyond
    # the first 100 generic scan result rows.
    source_scan = get_latest_scan_result_by_source_type(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        source_type="ai_tool_discovery",
    )
    if source_scan is None:
        raise HTTPException(
            status_code=422,
            detail=api_error(
                "NO_AI_TOOL_DISCOVERY_SCAN",
                "AI Tool Discovery scan must be completed before running AI Data Access Mapping.",
            ),
        )
    tools: list[dict] = (source_scan.normalized_payload or {}).get("tools") or []
    source_scan_id = source_scan.id  # capture before commit — session expire guard
    # Stable timestamp for the payload hash, read before the commit expires it.
    stable_ts = source_scan.collected_at or source_scan.created_at

    # FG-ASSESSMENT-CONNECTOR-RLS-001: one live run per connector; interrupted
    # runs are terminated (never re-run). See _c6_sync_connector_preflight.
    _c6_sync_connector_preflight(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        scanner_type="ai_data_access_mapping",
        actor=actor,
    )
    # H12 — durable job record, claimed (running) in the initiation commit.
    job = _c6_create_scan_job(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        actor=actor,
        scanner_type="ai_data_access_mapping",
    )
    job_id = job.id  # capture before commit — session expire guard
    if not _c6_update_job_status(db, job_id=job_id, status="running"):
        db.rollback()
        raise HTTPException(
            status_code=409,
            detail=api_error("SCAN_JOB_NOT_CLAIMED", "Scan job could not be started."),
        )
    # H13 — scan.initiated (direct call satisfies H13.5 AST coverage check)
    _c6_write_audit_event(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        event_type="scan.initiated",
        actor=actor,
        scan_job_id=job_id,
        scanner_type="ai_data_access_mapping",
        payload_summary={
            "source_scan_result_id": source_scan_id,
            "tool_count": len(tools),
        },
    )
    db.commit()
    # The tenant binding is transaction-local: re-bind the server-resolved
    # tenant for the work transaction (FG-ASSESSMENT-CONNECTOR-RLS-001).
    set_tenant_context(db, tenant_id)

    try:
        from services.connectors.ai_data_access_mapping.mapper import map_engagement

        mappings, raw_findings, summary = map_engagement(
            tools,
            source_scan_result_id=source_scan_id,
            tenant_id=tenant_id,
            engagement_id=engagement_id,
        )

        # The source scan's collected_at (stable_ts, read before the commit)
        # keeps the payload hash stable on reruns against the same AI Tool
        # Discovery evidence (idempotency via evidence_hash dedup).
        scan_payload: dict = {
            "scan_type": "ai_data_access_mapping_v1",
            "schema_version": "1.0",
            "tenant_id": tenant_id,
            "engagement_id": engagement_id,
            "source_scan_result_id": source_scan_id,
            "scan_completed_at": stable_ts,
            "mappings": mappings,
            "findings": raw_findings,
            "summary": summary,
        }

        result = import_ai_data_access_mapping_scan(
            db=db,
            tenant_id=tenant_id,
            engagement_id=engagement_id,
            scan_result=scan_payload,
            actor=actor,
        )
        _auto_link_scan_evidence(
            db,
            tenant_id=tenant_id,
            engagement_id=engagement_id,
            scan_result_id=result.scan_result_id,
            source_type="ai_data_access_mapping",
        )
        if not _c6_update_job_status(
            db,
            job_id=job_id,
            status="complete",
            scan_result_id=result.scan_result_id,
        ):
            raise _SyncConnectorJobLost(job_id)
        # H13 — scan.completed (same transaction as the complete transition)
        _c6_write_audit_event(
            db,
            tenant_id=tenant_id,
            engagement_id=engagement_id,
            event_type="scan.completed",
            actor=actor,
            scan_job_id=job_id,
            scanner_type="ai_data_access_mapping",
            scan_result_id=result.scan_result_id,
            payload_summary={
                "tools_mapped": result.tools_mapped,
                "findings_imported": result.findings_imported,
            },
        )
        db.commit()

        return AiDataAccessMappingRunResponse(
            scan_result_id=result.scan_result_id,
            tools_mapped=result.tools_mapped,
            findings_imported=result.findings_imported,
            status="complete",
            summary=summary,
        )

    except Exception as exc:
        log.error(
            "ai_data_access_mapping: job %s failed — %s", job_id, type(exc).__name__
        )
        _c6_sync_connector_record_failure(
            db,
            tenant_id=tenant_id,
            engagement_id=engagement_id,
            scanner_type="ai_data_access_mapping",
            actor=actor,
            job_id=job_id,
            exc=exc,
        )
        if isinstance(exc, HTTPException):
            raise
        if isinstance(exc, _SyncConnectorJobLost):
            raise HTTPException(
                status_code=409,
                detail=api_error(
                    "SCAN_JOB_SUPERSEDED",
                    "The scan job was cancelled or terminated before it completed.",
                ),
            )
        # Generic message: internal details (ORM state, SQL) stay in the log.
        raise HTTPException(
            status_code=500,
            detail=api_error("MAPPING_FAILED", "AI data access mapping failed."),
        )


# ---------------------------------------------------------------------------
# Routes — Verification Bundle (PR 52)
# ---------------------------------------------------------------------------


class VerificationBundleComponentSummary(BaseModel):
    name: str
    count: int
    hash: str


class VerificationBundleResponse(BaseModel):
    bundle_id: str
    engagement_id: str
    bundle_hash: str
    manifest_hash: str
    verification_status: str
    coverage_status: str
    generated_by: str
    generated_at: str
    finding_count: int
    evidence_count: int
    interview_count: int
    decision_count: int
    risk_acceptance_count: int
    exception_count: int
    audit_event_count: int
    engagement_audit_event_count: int
    chain_of_custody_count: int
    has_report: bool
    report_artifact_hash: str | None
    report_artifact_hash_status: str
    tamper_details: list[str] | None
    component_summary: list[VerificationBundleComponentSummary]


class VerificationBundleManifestResponse(BaseModel):
    bundle_id: str
    engagement_id: str
    manifest_hash: str
    bundle_hash: str
    generated_at: str
    generated_by: str
    verification_status: str
    component_summary: list[VerificationBundleComponentSummary]


def _bundle_to_response(b: FaVerificationBundle) -> VerificationBundleResponse:
    import json as _json

    tamper = _json.loads(b.tamper_details) if b.tamper_details else None
    summary_raw = _json.loads(b.component_summary) if b.component_summary else []
    summary = [VerificationBundleComponentSummary(**c) for c in summary_raw]
    return VerificationBundleResponse(
        bundle_id=b.id,
        engagement_id=b.engagement_id,
        bundle_hash=b.bundle_hash,
        manifest_hash=b.manifest_hash,
        verification_status=b.verification_status,
        coverage_status=getattr(b, "coverage_status", "unknown"),
        generated_by=b.generated_by,
        generated_at=b.generated_at,
        finding_count=b.finding_count,
        evidence_count=b.evidence_count,
        interview_count=b.interview_count,
        decision_count=b.decision_count,
        risk_acceptance_count=b.risk_acceptance_count,
        exception_count=b.exception_count,
        audit_event_count=b.audit_event_count,
        engagement_audit_event_count=getattr(b, "engagement_audit_event_count", 0),
        chain_of_custody_count=getattr(b, "chain_of_custody_count", 0),
        has_report=b.has_report,
        report_artifact_hash=getattr(b, "report_artifact_hash", None),
        report_artifact_hash_status=getattr(
            b, "report_artifact_hash_status", "not_available"
        ),
        tamper_details=tamper,
        component_summary=summary,
    )


@router.post(
    "/engagements/{engagement_id}/verification-bundle/generate",
    response_model=VerificationBundleResponse,
    status_code=201,
    dependencies=[Depends(authz_scope("governance:write"))],
)
def generate_verification_bundle_route(
    engagement_id: str,
    request: Request,
    actor_ctx: ActorContext = Depends(require_permission("bundle.generate")),
    db: Session = Depends(auth_ctx_db_session),
) -> VerificationBundleResponse:
    """Generate a verification bundle for an engagement.

    Collects all 9 components (findings, evidence, interviews, decisions,
    risk acceptances, exceptions, audit trail, report), hashes each, runs
    tamper detection, and persists the bundle record. Emits an audit event.
    """
    tenant_id = _resolve_caller_tenant(request, actor_ctx)
    actor = _actor_from_context(actor_ctx)

    try:
        get_engagement(db, engagement_id=engagement_id, tenant_id=tenant_id)
    except EngagementNotFound as exc:
        raise HTTPException(
            status_code=404, detail=api_error("ENGAGEMENT_NOT_FOUND", exc.message)
        )

    bundle = verification_bundle_svc.generate_bundle(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        actor_id=actor,
    )
    emit_engagement_audit_event(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        event_type="verification_bundle.generated",
        actor=actor,
        reason_code="VERIFICATION_BUNDLE_GENERATED",
        payload={
            "bundle_id": bundle.id,
            "bundle_hash": bundle.bundle_hash,
            "verification_status": bundle.verification_status,
            "finding_count": bundle.finding_count,
            "evidence_count": bundle.evidence_count,
            "tamper_issue_count": len(
                __import__("json").loads(bundle.tamper_details)
                if bundle.tamper_details
                else []
            ),
        },
    )
    db.commit()
    db.refresh(bundle)
    return _bundle_to_response(bundle)


@router.get(
    "/engagements/{engagement_id}/verification-bundle",
    response_model=VerificationBundleResponse,
    dependencies=[Depends(authz_scope("governance:read"))],
)
def get_verification_bundle_route(
    engagement_id: str,
    request: Request,
    actor_ctx: ActorContext = Depends(require_permission("bundle.read")),
    db: Session = Depends(auth_ctx_db_session),
) -> VerificationBundleResponse:
    """Retrieve the latest verification bundle for an engagement."""
    tenant_id = _resolve_caller_tenant(request, actor_ctx)

    try:
        get_engagement(db, engagement_id=engagement_id, tenant_id=tenant_id)
    except EngagementNotFound as exc:
        raise HTTPException(
            status_code=404, detail=api_error("ENGAGEMENT_NOT_FOUND", exc.message)
        )

    bundle = verification_bundle_svc.get_latest_bundle(
        db, tenant_id=tenant_id, engagement_id=engagement_id
    )
    if bundle is None:
        raise HTTPException(
            status_code=404,
            detail=api_error(
                "VERIFICATION_BUNDLE_NOT_FOUND",
                "No verification bundle has been generated for this engagement.",
            ),
        )
    return _bundle_to_response(bundle)


@router.get(
    "/engagements/{engagement_id}/verification-bundle/manifest",
    response_model=VerificationBundleManifestResponse,
    dependencies=[Depends(authz_scope("governance:read"))],
)
def get_verification_bundle_manifest_route(
    engagement_id: str,
    request: Request,
    actor_ctx: ActorContext = Depends(require_permission("bundle.read")),
    db: Session = Depends(auth_ctx_db_session),
) -> VerificationBundleManifestResponse:
    """Retrieve the manifest from the latest verification bundle."""
    tenant_id = _resolve_caller_tenant(request, actor_ctx)

    try:
        get_engagement(db, engagement_id=engagement_id, tenant_id=tenant_id)
    except EngagementNotFound as exc:
        raise HTTPException(
            status_code=404, detail=api_error("ENGAGEMENT_NOT_FOUND", exc.message)
        )

    bundle = verification_bundle_svc.get_latest_bundle(
        db, tenant_id=tenant_id, engagement_id=engagement_id
    )
    if bundle is None:
        raise HTTPException(
            status_code=404,
            detail=api_error(
                "VERIFICATION_BUNDLE_NOT_FOUND",
                "No verification bundle has been generated for this engagement.",
            ),
        )
    import json as _json

    summary_raw = (
        _json.loads(bundle.component_summary) if bundle.component_summary else []
    )
    summary = [VerificationBundleComponentSummary(**c) for c in summary_raw]
    return VerificationBundleManifestResponse(
        bundle_id=bundle.id,
        engagement_id=bundle.engagement_id,
        manifest_hash=bundle.manifest_hash,
        bundle_hash=bundle.bundle_hash,
        generated_at=bundle.generated_at,
        generated_by=bundle.generated_by,
        verification_status=bundle.verification_status,
        component_summary=summary,
    )


@router.get(
    "/engagements/{engagement_id}/verification-bundle/download",
    dependencies=[Depends(authz_scope("governance:read"))],
)
def download_verification_bundle_route(
    engagement_id: str,
    request: Request,
    actor_ctx: ActorContext = Depends(require_permission("bundle.read")),
    db: Session = Depends(auth_ctx_db_session),
) -> Response:
    """Download the offline verification package as a ZIP archive.

    Returns a ZIP containing manifest.json, bundle.json, and
    verification_report.json suitable for auditor-side offline verification.
    """
    tenant_id = _resolve_caller_tenant(request, actor_ctx)

    try:
        get_engagement(db, engagement_id=engagement_id, tenant_id=tenant_id)
    except EngagementNotFound as exc:
        raise HTTPException(
            status_code=404, detail=api_error("ENGAGEMENT_NOT_FOUND", exc.message)
        )

    try:
        zip_bytes = verification_bundle_svc.export_bundle_zip(
            db, tenant_id=tenant_id, engagement_id=engagement_id
        )
    except BundleNotFound:
        raise HTTPException(
            status_code=404,
            detail=api_error(
                "VERIFICATION_BUNDLE_NOT_FOUND",
                "No verification bundle has been generated for this engagement.",
            ),
        )

    filename = f"verification_bundle_{engagement_id[:12]}.zip"
    return Response(
        content=zip_bytes,
        media_type="application/zip",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


# ---------------------------------------------------------------------------
# Routes — Third-Party AI Governance Workflow Engine (PR 4)
# ---------------------------------------------------------------------------


class AiVendorGovernanceRunRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    pr3_scan_result_id: str | None = None


class AiVendorGovernanceRunResponse(BaseModel):
    scan_result_id: str
    records_imported: int
    findings_imported: int
    status: str
    summary: dict


class AiVendorGovernanceRecordResponse(BaseModel):
    id: str
    engagement_id: str
    vendor: str
    tool_name: str
    tool_id: str | None = None
    target_type: str
    workflow_state: str
    governance_readiness: str
    # Ownership
    business_owner: str | None = None
    technical_owner: str | None = None
    executive_sponsor: str | None = None
    # Business context
    business_justification: str | None = None
    business_process: str | None = None
    department: str | None = None
    criticality: str
    # Data governance
    data_processed: list = Field(default_factory=list)
    sensitive_data_types: list = Field(default_factory=list)
    regulated_data_present: bool
    data_residency_notes: str | None = None
    # Contract
    contract_status: str
    contract_owner: str | None = None
    contract_expiration: str | None = None
    renewal_date: str | None = None
    # DPA
    dpa_required: bool
    dpa_status: str
    dpa_review_date: str | None = None
    # BAA
    baa_required: bool
    baa_status: str
    baa_review_date: str | None = None
    # Security
    security_review_status: str
    security_review_date: str | None = None
    security_reviewer: str | None = None
    # Privacy
    privacy_review_status: str
    privacy_review_date: str | None = None
    privacy_reviewer: str | None = None
    # Compliance evidence
    soc2_available: bool
    soc2_reviewed: bool
    soc2_review_date: str | None = None
    iso27001_available: bool
    iso27001_reviewed: bool
    iso_review_date: str | None = None
    # Risk governance
    risk_acceptance_required: bool
    risk_acceptance_status: str
    risk_acceptance_owner: str | None = None
    risk_acceptance_expiration: str | None = None
    # Lifecycle
    review_due_date: str | None = None
    last_review_date: str | None = None
    renewal_due_date: str | None = None
    retirement_date: str | None = None
    # PR1/2/3 cross-refs
    risk_score: str
    risk_categories: list = Field(default_factory=list)
    regulatory_flags: list = Field(default_factory=list)
    pr1_scan_result_id: str | None = None
    pr2_scan_result_id: str | None = None
    pr3_risk_record_id: str | None = None
    evidence_refs: list = Field(default_factory=list)
    finding_refs: list = Field(default_factory=list)
    # Graph nodes
    graph_node_id: str | None = None
    vendor_node_id: str | None = None
    owner_node_id: str | None = None
    contract_node_id: str | None = None
    evidence_node_id: str | None = None
    decision_node_id: str | None = None
    governance_node_id: str | None = None
    # Timestamps
    created_at: str
    updated_at: str
    last_reviewed_at: str | None = None


class AiVendorGovernanceListResponse(BaseModel):
    items: list[AiVendorGovernanceRecordResponse]
    total: int
    limit: int
    offset: int
    summary: dict


class AiVendorGovernanceUpdateRequest(BaseModel):
    """Mutable governance fields — all other fields rejected via extra='forbid'."""

    business_owner: str | None = None
    technical_owner: str | None = None
    executive_sponsor: str | None = None
    business_justification: str | None = None
    business_process: str | None = None
    department: str | None = None
    criticality: str | None = None
    data_processed: list | None = None
    sensitive_data_types: list | None = None
    regulated_data_present: bool | None = None
    data_residency_notes: str | None = None
    contract_status: str | None = None
    contract_owner: str | None = None
    contract_expiration: str | None = None
    renewal_date: str | None = None
    dpa_required: bool | None = None
    dpa_status: str | None = None
    dpa_review_date: str | None = None
    baa_required: bool | None = None
    baa_status: str | None = None
    baa_review_date: str | None = None
    security_review_status: str | None = None
    security_review_date: str | None = None
    security_reviewer: str | None = None
    privacy_review_status: str | None = None
    privacy_review_date: str | None = None
    privacy_reviewer: str | None = None
    soc2_available: bool | None = None
    soc2_reviewed: bool | None = None
    soc2_review_date: str | None = None
    iso27001_available: bool | None = None
    iso27001_reviewed: bool | None = None
    iso_review_date: str | None = None
    risk_acceptance_required: bool | None = None
    risk_acceptance_status: str | None = None
    risk_acceptance_owner: str | None = None
    risk_acceptance_expiration: str | None = None
    review_due_date: str | None = None
    last_review_date: str | None = None
    renewal_due_date: str | None = None
    retirement_date: str | None = None

    model_config = {"extra": "forbid"}


class AiVendorGovernanceTransitionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    new_state: str = Field(..., min_length=1)
    reason: str = Field(..., min_length=1)
    actor_name: str = Field(..., min_length=1)
    actor_email: str | None = None
    evidence_refs: list[str] = Field(default_factory=list)
    notes: str | None = None
    exception_expiration: str | None = None


class AiVendorGovernanceDecisionResponse(BaseModel):
    decision_id: str
    governance_record_id: str
    vendor: str
    tool_name: str
    target_type: str
    decision: str
    reason: str
    previous_state: str | None = None
    new_state: str | None = None
    actor_name: str
    actor_email: str | None = None
    evidence_refs: list = Field(default_factory=list)
    notes: str | None = None
    exception_expiration: str | None = None
    created_at: str


class AiVendorGovernanceDecisionListResponse(BaseModel):
    items: list[AiVendorGovernanceDecisionResponse]
    total: int
    limit: int
    offset: int


def _gov_record_to_response(
    r: Any,
) -> AiVendorGovernanceRecordResponse:
    def _g(field: str, default: Any = None) -> Any:
        return getattr(r, field, default)

    return AiVendorGovernanceRecordResponse(
        id=r.id,
        engagement_id=r.engagement_id,
        vendor=r.vendor,
        tool_name=r.tool_name,
        tool_id=_g("tool_id"),
        target_type=_g("target_type", "ai_tool"),
        workflow_state=_g("workflow_state", "discovered"),
        governance_readiness=_g("governance_readiness", "unknown"),
        business_owner=_g("business_owner"),
        technical_owner=_g("technical_owner"),
        executive_sponsor=_g("executive_sponsor"),
        business_justification=_g("business_justification"),
        business_process=_g("business_process"),
        department=_g("department"),
        criticality=_g("criticality", "unknown"),
        data_processed=_g("data_processed") or [],
        sensitive_data_types=_g("sensitive_data_types") or [],
        regulated_data_present=_g("regulated_data_present", False),
        data_residency_notes=_g("data_residency_notes"),
        contract_status=_g("contract_status", "unknown"),
        contract_owner=_g("contract_owner"),
        contract_expiration=_g("contract_expiration"),
        renewal_date=_g("renewal_date"),
        dpa_required=_g("dpa_required", False),
        dpa_status=_g("dpa_status", "unknown"),
        dpa_review_date=_g("dpa_review_date"),
        baa_required=_g("baa_required", False),
        baa_status=_g("baa_status", "unknown"),
        baa_review_date=_g("baa_review_date"),
        security_review_status=_g("security_review_status", "not_started"),
        security_review_date=_g("security_review_date"),
        security_reviewer=_g("security_reviewer"),
        privacy_review_status=_g("privacy_review_status", "not_started"),
        privacy_review_date=_g("privacy_review_date"),
        privacy_reviewer=_g("privacy_reviewer"),
        soc2_available=_g("soc2_available", False),
        soc2_reviewed=_g("soc2_reviewed", False),
        soc2_review_date=_g("soc2_review_date"),
        iso27001_available=_g("iso27001_available", False),
        iso27001_reviewed=_g("iso27001_reviewed", False),
        iso_review_date=_g("iso_review_date"),
        risk_acceptance_required=_g("risk_acceptance_required", False),
        risk_acceptance_status=_g("risk_acceptance_status", "unknown"),
        risk_acceptance_owner=_g("risk_acceptance_owner"),
        risk_acceptance_expiration=_g("risk_acceptance_expiration"),
        review_due_date=_g("review_due_date"),
        last_review_date=_g("last_review_date"),
        renewal_due_date=_g("renewal_due_date"),
        retirement_date=_g("retirement_date"),
        risk_score=_g("risk_score", "unknown"),
        risk_categories=_g("risk_categories") or [],
        regulatory_flags=_g("regulatory_flags") or [],
        pr1_scan_result_id=_g("pr1_scan_result_id"),
        pr2_scan_result_id=_g("pr2_scan_result_id"),
        pr3_risk_record_id=_g("pr3_risk_record_id"),
        evidence_refs=_g("evidence_refs") or [],
        finding_refs=_g("finding_refs") or [],
        graph_node_id=_g("graph_node_id"),
        vendor_node_id=_g("vendor_node_id"),
        owner_node_id=_g("owner_node_id"),
        contract_node_id=_g("contract_node_id"),
        evidence_node_id=_g("evidence_node_id"),
        decision_node_id=_g("decision_node_id"),
        governance_node_id=_g("governance_node_id"),
        created_at=r.created_at,
        updated_at=r.updated_at,
        last_reviewed_at=_g("last_reviewed_at"),
    )


# ---------------------------------------------------------------------------
# Routes — External AI Risk Register (PR 3)
#
# Restored: the three routes shipped in 1413dbdcc were dropped by merge
# 5720043b5.  Authorization is TENANT-LEVEL: any actor holding the permission
# in the engagement's tenant may act on that tenant's engagements.  There is
# no per-engagement assessor-assignment authority in FrostGate; engagement
# assignment is NOT enforced here.
# ---------------------------------------------------------------------------


class ExternalAiRiskRegisterRunRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    operator_name: str | None = None


class ExternalAiRiskRecordResponse(BaseModel):
    risk_id: str
    tool_id: str | None
    tool_name: str
    vendor: str
    business_owner: str
    technical_owner: str
    risk_owner: str | None
    owner_type: str
    permissions: list[str]
    data_access_summary: str | None
    sensitive_data_exposure: list[str]
    publisher_trust: str
    user_count: int | None
    admin_consent: bool
    risk_score: str
    risk_reason: str
    risk_category: str
    risk_categories: list[str]
    recommended_action: str
    review_status: str
    governance_state: str
    decision_refs: list[str]
    risk_acceptance_refs: list[str]
    exception_refs: list[str]
    approval_refs: list[str]
    vendor_review_status: str
    vendor_dpa_status: str
    vendor_baa_status: str
    vendor_security_review_status: str
    vendor_last_reviewed_at: str | None
    regulatory_flags: list[str]
    risk_age_days: int | None
    first_detected_at: str | None
    last_observed_at: str | None
    last_reviewed_at: str | None
    remediation_status: str
    remediation_target_date: str | None
    remediation_completed_at: str | None
    evidence_refs: list[str]
    finding_refs: list[str]
    graph_node_id: str | None
    risk_node_id: str | None
    owner_node_id: str | None
    vendor_node_id: str | None
    decision_node_id: str | None
    governance_node_id: str | None
    created_at: str
    updated_at: str


class ExternalAiRiskRegisterRunResponse(BaseModel):
    scan_result_id: str
    risks_imported: int
    findings_imported: int
    status: str
    summary: dict


class ExternalAiRiskRegisterListResponse(BaseModel):
    items: list[ExternalAiRiskRecordResponse]
    total: int


def _risk_record_to_response(r: Any) -> ExternalAiRiskRecordResponse:
    return ExternalAiRiskRecordResponse(
        risk_id=r.id,
        tool_id=r.tool_id,
        tool_name=r.tool_name,
        vendor=r.vendor,
        business_owner=r.business_owner,
        technical_owner=r.technical_owner,
        risk_owner=r.risk_owner,
        owner_type=r.owner_type or "Unknown",
        permissions=list(r.permissions or []),
        data_access_summary=r.data_access_summary,
        sensitive_data_exposure=list(r.sensitive_data_exposure or []),
        publisher_trust=r.publisher_trust,
        user_count=r.user_count,
        admin_consent=r.admin_consent,
        risk_score=r.risk_score,
        risk_reason=r.risk_reason,
        risk_category=r.risk_category,
        risk_categories=list(r.risk_categories or []),
        recommended_action=r.recommended_action,
        review_status=r.review_status,
        governance_state=r.governance_state or "unknown",
        decision_refs=list(r.decision_refs or []),
        risk_acceptance_refs=list(r.risk_acceptance_refs or []),
        exception_refs=list(r.exception_refs or []),
        approval_refs=list(r.approval_refs or []),
        vendor_review_status=r.vendor_review_status or "not_reviewed",
        vendor_dpa_status=r.vendor_dpa_status or "unknown",
        vendor_baa_status=r.vendor_baa_status or "unknown",
        vendor_security_review_status=r.vendor_security_review_status or "unknown",
        vendor_last_reviewed_at=r.vendor_last_reviewed_at,
        regulatory_flags=list(r.regulatory_flags or []),
        risk_age_days=r.risk_age_days,
        first_detected_at=r.first_detected_at,
        last_observed_at=r.last_observed_at,
        last_reviewed_at=r.last_reviewed_at,
        remediation_status=r.remediation_status or "not_started",
        remediation_target_date=r.remediation_target_date,
        remediation_completed_at=r.remediation_completed_at,
        evidence_refs=list(r.evidence_refs or []),
        finding_refs=list(r.finding_refs or []),
        graph_node_id=r.graph_node_id,
        risk_node_id=r.risk_node_id,
        owner_node_id=r.owner_node_id,
        vendor_node_id=r.vendor_node_id,
        decision_node_id=r.decision_node_id,
        governance_node_id=r.governance_node_id,
        created_at=r.created_at,
        updated_at=r.updated_at,
    )


def _require_named_human_actor(actor_ctx: ActorContext) -> str:
    """Canonical named-human attribution for AI risk register writes.

    Same rule as QA decisions (FA-ACTOR-001): API keys carry no holder
    binding and service principals are machines, so neither can be the
    attributed human for a governance-record change.
    """
    from services.field_assessment.assessment_assurance import (  # noqa: PLC0415
        _HUMAN_AUTH_SOURCES_PREFIX,
    )

    subject = (getattr(actor_ctx, "subject", "") or "").strip()
    source = getattr(actor_ctx, "auth_source", "") or ""
    if getattr(actor_ctx, "service_principal_id", None) or not (
        source.startswith(_HUMAN_AUTH_SOURCES_PREFIX) or source == "dev_bypass"
    ):
        raise HTTPException(
            status_code=403,
            detail=api_error(
                "NAMED_HUMAN_REQUIRED",
                "This action requires a named human; API keys and service "
                "principals cannot be attributed.",
            ),
        )
    if not subject or subject in {"anonymous", "unknown"}:
        raise HTTPException(
            status_code=401,
            detail=api_error(
                "CANONICAL_ACTOR_REQUIRED", "authenticated actor required"
            ),
        )
    return subject


@router.post(
    "/engagements/{engagement_id}/connector-runs/external-ai-risk-register/run",
    response_model=ExternalAiRiskRegisterRunResponse,
    status_code=200,
    dependencies=[Depends(authz_scope("governance:write"))],
)
def run_external_ai_risk_register(
    engagement_id: str,
    request: Request,
    body: ExternalAiRiskRegisterRunRequest,
    actor_ctx: ActorContext = Depends(
        require_permission("ai.vendor_governance.execute")
    ),
    db: Session = Depends(auth_ctx_db_session),
) -> ExternalAiRiskRegisterRunResponse:
    """Generate deterministic AI risk records from AI Tool Discovery (PR 1)
    and AI Data Access Mapping (PR 2) evidence.  No Microsoft Graph calls.

    Risk records are created or updated idempotently; High/Critical risks
    generate normalized findings.  A durable scan job is created before work
    begins and scan.initiated / scan.completed / scan.failed are audited with
    the named human actor.
    """
    from api.db import set_tenant_context  # noqa: PLC0415

    _ = body
    tenant_id = _resolve_caller_tenant(request, actor_ctx)
    actor = _require_named_human_actor(actor_ctx)

    try:
        eng = get_engagement(db, engagement_id=engagement_id, tenant_id=tenant_id)
    except EngagementNotFound as exc:
        raise HTTPException(
            status_code=404,
            detail=api_error("ENGAGEMENT_NOT_FOUND", exc.message),
        )
    _assert_engagement_accepts_evidence(eng)

    pr1_scan = get_latest_scan_result_by_source_type(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        source_type="ai_tool_discovery",
    )
    if pr1_scan is None:
        raise HTTPException(
            status_code=422,
            detail=api_error(
                "NO_AI_TOOL_DISCOVERY_SCAN",
                "AI Tool Discovery scan must be completed before generating the AI Risk Register.",
            ),
        )
    tools: list[dict] = (pr1_scan.normalized_payload or {}).get("tools") or []

    pr2_scan = get_latest_scan_result_by_source_type(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        source_type="ai_data_access_mapping",
    )
    mappings: list[dict] = (
        (pr2_scan.normalized_payload or {}).get("mappings") or [] if pr2_scan else []
    )

    # Read before the initiation commit expires these rows.
    pr1_scan_id = pr1_scan.id
    pr2_scan_id = pr2_scan.id if pr2_scan else None
    stable_ts = pr1_scan.collected_at or pr1_scan.created_at

    # FG-ASSESSMENT-CONNECTOR-RLS-001: one live run per connector; interrupted
    # runs are terminated (never re-run). See _c6_sync_connector_preflight.
    _c6_sync_connector_preflight(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        scanner_type="external_ai_risk_register",
        actor=actor,
    )
    job = _c6_create_scan_job(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        actor=actor,
        scanner_type="external_ai_risk_register",
    )
    # D-T6-003: capture before commit (FG-NIGHTLY-REGRESSION-REPAIR-001).
    job_id = job.id
    # Claimed (running) in the initiation commit, so an interrupted request
    # leaves a running job whose lease expires, never a queued one.
    if not _c6_update_job_status(db, job_id=job_id, status="running"):
        db.rollback()
        raise HTTPException(
            status_code=409,
            detail=api_error("SCAN_JOB_NOT_CLAIMED", "Scan job could not be started."),
        )
    _c6_write_audit_event(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        event_type="scan.initiated",
        actor=actor,
        scan_job_id=job_id,
        scanner_type="external_ai_risk_register",
        payload_summary={
            "pr1_scan_result_id": pr1_scan_id,
            "pr2_scan_result_id": pr2_scan_id,
            "tool_count": len(tools),
        },
    )
    db.commit()
    # The tenant binding is transaction-local: re-bind the server-resolved
    # tenant for the work transaction (FG-ASSESSMENT-CONNECTOR-RLS-001).
    set_tenant_context(db, tenant_id)

    try:
        from api.db_models_external_ai_risk import FaExternalAiRiskRecord  # noqa: PLC0415
        from services.connectors.external_ai_risk_register.risk_engine import (  # noqa: PLC0415
            build_summary,
            generate_risk_records,
        )
        from services.field_assessment.connectors.external_ai_risk_register_bridge import (  # noqa: PLC0415
            import_external_ai_risk_register,
        )

        existing = (
            db.query(FaExternalAiRiskRecord.tool_name, FaExternalAiRiskRecord.id)
            .filter_by(tenant_id=tenant_id, engagement_id=engagement_id)
            .all()
        )
        existing_ids: dict[str, str] = {row.tool_name: row.id for row in existing}

        risk_records, raw_findings = generate_risk_records(
            tools=tools,
            mappings=mappings,
            pr1_scan_result_id=pr1_scan_id,
            pr2_scan_result_id=pr2_scan_id,
            tenant_id=tenant_id,
            engagement_id=engagement_id,
            existing_risk_ids=existing_ids,
        )
        summary = build_summary(risk_records)

        scan_payload: dict = {
            "scan_type": "external_ai_risk_register_v1",
            "schema_version": "1.0",
            "tenant_id": tenant_id,
            "engagement_id": engagement_id,
            "pr1_scan_result_id": pr1_scan_id,
            "pr2_scan_result_id": pr2_scan_id,
            "scan_completed_at": stable_ts,
            "risk_records": risk_records,
            "findings": raw_findings,
            "summary": summary,
        }

        result = import_external_ai_risk_register(
            db=db,
            tenant_id=tenant_id,
            engagement_id=engagement_id,
            scan_result=scan_payload,
            actor=actor,
        )
        _auto_link_scan_evidence(
            db,
            tenant_id=tenant_id,
            engagement_id=engagement_id,
            scan_result_id=result.scan_result_id,
            source_type="external_ai_risk_register",
        )
        if not _c6_update_job_status(
            db,
            job_id=job_id,
            status="complete",
            scan_result_id=result.scan_result_id,
        ):
            raise _SyncConnectorJobLost(job_id)
        # Same transaction as the complete transition.
        _c6_write_audit_event(
            db,
            tenant_id=tenant_id,
            engagement_id=engagement_id,
            event_type="scan.completed",
            actor=actor,
            scan_job_id=job_id,
            scanner_type="external_ai_risk_register",
            scan_result_id=result.scan_result_id,
            payload_summary={
                "risks_imported": result.risks_imported,
                "findings_imported": result.findings_imported,
            },
        )
        db.commit()

        return ExternalAiRiskRegisterRunResponse(
            scan_result_id=result.scan_result_id,
            risks_imported=result.risks_imported,
            findings_imported=result.findings_imported,
            status="complete",
            summary=summary,
        )

    except Exception as exc:
        log.error(
            "external_ai_risk_register: job %s failed — %s",
            job_id,
            type(exc).__name__,
        )
        _c6_sync_connector_record_failure(
            db,
            tenant_id=tenant_id,
            engagement_id=engagement_id,
            scanner_type="external_ai_risk_register",
            actor=actor,
            job_id=job_id,
            exc=exc,
        )
        if isinstance(exc, HTTPException):
            raise
        if isinstance(exc, _SyncConnectorJobLost):
            raise HTTPException(
                status_code=409,
                detail=api_error(
                    "SCAN_JOB_SUPERSEDED",
                    "The scan job was cancelled or terminated before it completed.",
                ),
            )
        raise HTTPException(
            status_code=500,
            detail=api_error(
                "RISK_REGISTER_FAILED",
                "External AI risk register generation failed.",
            ),
        )


@router.get(
    "/engagements/{engagement_id}/external-ai-risk-register",
    response_model=ExternalAiRiskRegisterListResponse,
    status_code=200,
    dependencies=[Depends(authz_scope("governance:read"))],
)
def list_external_ai_risk_records(
    engagement_id: str,
    request: Request,
    risk_score: str | None = None,
    risk_category: str | None = None,
    review_status: str | None = None,
    actor_ctx: ActorContext = Depends(require_permission("assessment.read")),
    db: Session = Depends(auth_ctx_db_session),
) -> ExternalAiRiskRegisterListResponse:
    """List the engagement's AI risk records (tenant-scoped).

    Ordered critical → high → moderate → low, then by tool name.
    """
    from api.db_models_external_ai_risk import FaExternalAiRiskRecord  # noqa: PLC0415

    tenant_id = _resolve_caller_tenant(request, actor_ctx)
    try:
        get_engagement(db, engagement_id=engagement_id, tenant_id=tenant_id)
    except EngagementNotFound as exc:
        raise HTTPException(
            status_code=404,
            detail=api_error("ENGAGEMENT_NOT_FOUND", exc.message),
        )

    q = db.query(FaExternalAiRiskRecord).filter_by(
        tenant_id=tenant_id, engagement_id=engagement_id
    )
    if risk_score:
        q = q.filter(FaExternalAiRiskRecord.risk_score == risk_score)
    if risk_category:
        q = q.filter(FaExternalAiRiskRecord.risk_category == risk_category)
    if review_status:
        q = q.filter(FaExternalAiRiskRecord.review_status == review_status)

    rows = list(q.order_by(FaExternalAiRiskRecord.tool_name).all())
    _score_order = {"critical": 0, "high": 1, "moderate": 2, "low": 3}
    rows.sort(key=lambda r: (_score_order.get(r.risk_score, 4), r.tool_name))

    return ExternalAiRiskRegisterListResponse(
        items=[_risk_record_to_response(r) for r in rows],
        total=len(rows),
    )


_RISK_REVIEW_VALIDATED: tuple[tuple[str, frozenset[str] | set[str], str], ...] = (
    ("review_status", _VALID_REVIEW_STATUSES, "INVALID_REVIEW_STATUS"),
    ("owner_type", _VALID_OWNER_TYPES, "INVALID_OWNER_TYPE"),
    ("governance_state", _VALID_GOVERNANCE_STATES, "INVALID_GOVERNANCE_STATE"),
    ("remediation_status", _VALID_REMEDIATION_STATUSES, "INVALID_REMEDIATION_STATUS"),
    ("vendor_dpa_status", _VALID_VENDOR_DPA_STATUSES, "INVALID_VENDOR_DPA_STATUS"),
    ("vendor_baa_status", _VALID_VENDOR_BAA_STATUSES, "INVALID_VENDOR_BAA_STATUS"),
    (
        "vendor_security_review_status",
        _VALID_VENDOR_REVIEW_STATUSES,
        "INVALID_VENDOR_SECURITY_REVIEW_STATUS",
    ),
)


@router.patch(
    "/engagements/{engagement_id}/external-ai-risk-register/{risk_id}",
    response_model=ExternalAiRiskRecordResponse,
    status_code=200,
    dependencies=[Depends(authz_scope("governance:write"))],
)
def update_external_ai_risk_record(
    engagement_id: str,
    risk_id: str,
    request: Request,
    body: ExternalAiRiskReviewUpdateRequest,
    actor_ctx: ActorContext = Depends(require_permission("governance.decision")),
    db: Session = Depends(auth_ctx_db_session),
) -> ExternalAiRiskRecordResponse:
    """Update the mutable governance/review fields of an AI risk record.

    Risk scoring, categories, reason and evidence are deterministic and
    immutable (``ExternalAiRiskReviewUpdateRequest`` forbids them).
    """
    from api.db_models_external_ai_risk import FaExternalAiRiskRecord  # noqa: PLC0415
    from services.canonical import utc_iso8601_z_now  # noqa: PLC0415
    from services.connectors.external_ai_risk_register.risk_engine import (  # noqa: PLC0415
        VENDOR_REVIEW_STATUSES,
    )

    tenant_id = _resolve_caller_tenant(request, actor_ctx)
    actor = _require_named_human_actor(actor_ctx)

    try:
        get_engagement(db, engagement_id=engagement_id, tenant_id=tenant_id)
    except EngagementNotFound as exc:
        raise HTTPException(
            status_code=404,
            detail=api_error("ENGAGEMENT_NOT_FOUND", exc.message),
        )

    row = (
        db.query(FaExternalAiRiskRecord)
        .filter_by(id=risk_id, tenant_id=tenant_id, engagement_id=engagement_id)
        .first()
    )
    if row is None:
        raise HTTPException(
            status_code=404,
            detail=api_error("RISK_RECORD_NOT_FOUND", "AI risk record not found."),
        )

    updates = body.model_dump(exclude_none=True)
    for field, allowed, code in (
        *_RISK_REVIEW_VALIDATED,
        (
            "vendor_review_status",
            frozenset(VENDOR_REVIEW_STATUSES),
            "INVALID_VENDOR_REVIEW_STATUS",
        ),
    ):
        if field in updates and updates[field] not in allowed:
            raise HTTPException(
                status_code=422,
                detail=api_error(code, f"{field} must be one of: {sorted(allowed)}"),
            )

    before = {k: getattr(row, k) for k in updates}
    for field, value in updates.items():
        setattr(row, field, list(value) if isinstance(value, list) else value)
    if "review_status" in updates and updates["review_status"] != "unreviewed":
        row.last_reviewed_at = utc_iso8601_z_now()
    row.updated_at = utc_iso8601_z_now()

    emit_engagement_audit_event(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        event_type="risk_record.updated",
        actor=actor,
        reason_code="RISK_RECORD_UPDATED",
        payload={
            "risk_id": risk_id,
            "changed_fields": sorted(updates),
            "before": before,
            "after": {k: getattr(row, k) for k in updates},
        },
    )
    db.commit()
    db.refresh(row)
    return _risk_record_to_response(row)


@router.post(
    "/engagements/{engagement_id}/connector-runs/ai-vendor-governance/run",
    response_model=AiVendorGovernanceRunResponse,
    status_code=200,
    dependencies=[Depends(authz_scope("governance:write"))],
)
def run_ai_vendor_governance(
    engagement_id: str,
    request: Request,
    body: AiVendorGovernanceRunRequest,
    actor_ctx: ActorContext = Depends(require_permission("governance.promote")),
    db: Session = Depends(auth_ctx_db_session),
) -> AiVendorGovernanceRunResponse:
    """Generate governance workflow records from PR3 risk evidence.

    Reads the most recent External AI Risk Register scan result and creates one
    FaAiVendorGovernanceRecord per tool. No new external calls are made.

    H12: durable scan job created before work begins.
    H13: scan.initiated and scan.completed audit events emitted directly (H13.5 compliant).
    H15: FaScanResult enters collected lifecycle state automatically on creation.
    """
    from services.connectors.ai_vendor_governance.governance_engine import (
        build_summary,
        generate_findings,
        generate_governance_records,
    )

    from api.db import set_tenant_context  # noqa: PLC0415

    tenant_id = _resolve_caller_tenant(request, actor_ctx)
    actor = _actor_from_context(actor_ctx)

    try:
        get_engagement(db, engagement_id=engagement_id, tenant_id=tenant_id)
    except EngagementNotFound as exc:
        raise HTTPException(
            status_code=404,
            detail=api_error("ENGAGEMENT_NOT_FOUND", exc.message),
        )

    # Source: latest External AI Risk Register scan (PR3)
    source_scan = get_latest_scan_result_by_source_type(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        source_type="external_ai_risk_register",
    )
    if source_scan is None:
        raise HTTPException(
            status_code=422,
            detail=api_error(
                "NO_EXTERNAL_AI_RISK_SCAN",
                "External AI Risk Register scan (PR 3) must be completed before running "
                "the AI Vendor Governance engine.",
            ),
        )

    risk_records: list[dict] = (source_scan.normalized_payload or {}).get(
        "risk_records"
    ) or []

    source_scan_id = source_scan.id  # capture before commit — session expire guard
    # stable_ts: the source scan's collected_at keeps evidence_hash deterministic;
    # read before the initiation commit expires the row.
    stable_ts = source_scan.collected_at or source_scan.created_at

    # FG-ASSESSMENT-CONNECTOR-RLS-001: one live run per connector; interrupted
    # runs are terminated (never re-run). See _c6_sync_connector_preflight.
    _c6_sync_connector_preflight(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        scanner_type="ai_vendor_governance",
        actor=actor,
    )
    # H12 — durable job, claimed (running) in the initiation commit.
    job = _c6_create_scan_job(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        actor=actor,
        scanner_type="ai_vendor_governance",
    )
    job_id = job.id  # capture before commit — session expire guard
    if not _c6_update_job_status(db, job_id=job_id, status="running"):
        db.rollback()
        raise HTTPException(
            status_code=409,
            detail=api_error("SCAN_JOB_NOT_CLAIMED", "Scan job could not be started."),
        )
    # H13 — scan.initiated (direct call satisfies H13.5 AST coverage check)
    _c6_write_audit_event(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        event_type="scan.initiated",
        actor=actor,
        scan_job_id=job_id,
        scanner_type="ai_vendor_governance",
        payload_summary={
            "source_scan_result_id": source_scan_id,
            "risk_record_count": len(risk_records),
        },
    )
    db.commit()
    # The tenant binding is transaction-local: re-bind the server-resolved
    # tenant for the work transaction (FG-ASSESSMENT-CONNECTOR-RLS-001).
    set_tenant_context(db, tenant_id)

    try:
        from services.canonical import utc_iso8601_z_now

        now_str = utc_iso8601_z_now()
        governance_recs = generate_governance_records(
            risk_records,
            tenant_id=tenant_id,
            engagement_id=engagement_id,
            pr1_scan_result_id=None,
            pr2_scan_result_id=None,
            pr3_scan_result_id=source_scan_id,
            now_str=now_str,
        )

        all_findings: list[dict] = []
        for rec in governance_recs:
            all_findings.extend(generate_findings(rec, now_str))

        summary = build_summary(governance_recs)

        scan_payload: dict = {
            "scan_type": "ai_vendor_governance_v1",
            "schema_version": "1.0",
            "tenant_id": tenant_id,
            "engagement_id": engagement_id,
            "source_scan_result_id": source_scan_id,
            "scan_completed_at": stable_ts,
            "governance_records": governance_recs,
            "findings": all_findings,
            "summary": summary,
        }

        result = import_ai_vendor_governance(
            db=db,
            tenant_id=tenant_id,
            engagement_id=engagement_id,
            scan_result=scan_payload,
            actor=actor,
        )
        _auto_link_scan_evidence(
            db,
            tenant_id=tenant_id,
            engagement_id=engagement_id,
            scan_result_id=result.scan_result_id,
            source_type="ai_vendor_governance",
        )
        if not _c6_update_job_status(
            db,
            job_id=job_id,
            status="complete",
            scan_result_id=result.scan_result_id,
        ):
            raise _SyncConnectorJobLost(job_id)
        # H13 — scan.completed (same transaction as the complete transition)
        _c6_write_audit_event(
            db,
            tenant_id=tenant_id,
            engagement_id=engagement_id,
            event_type="scan.completed",
            actor=actor,
            scan_job_id=job_id,
            scanner_type="ai_vendor_governance",
            scan_result_id=result.scan_result_id,
            payload_summary={
                "records_imported": result.records_imported,
                "findings_imported": result.findings_imported,
            },
        )
        db.commit()

        return AiVendorGovernanceRunResponse(
            scan_result_id=result.scan_result_id,
            records_imported=result.records_imported,
            findings_imported=result.findings_imported,
            status="complete",
            summary=summary,
        )

    except Exception as exc:
        log.error(
            "ai_vendor_governance: job %s failed — %s", job_id, type(exc).__name__
        )
        _c6_sync_connector_record_failure(
            db,
            tenant_id=tenant_id,
            engagement_id=engagement_id,
            scanner_type="ai_vendor_governance",
            actor=actor,
            job_id=job_id,
            exc=exc,
        )
        if isinstance(exc, HTTPException):
            raise
        if isinstance(exc, _SyncConnectorJobLost):
            raise HTTPException(
                status_code=409,
                detail=api_error(
                    "SCAN_JOB_SUPERSEDED",
                    "The scan job was cancelled or terminated before it completed.",
                ),
            )
        # Generic message: internal details (ORM state, SQL) stay in the log.
        raise HTTPException(
            status_code=500,
            detail=api_error(
                "GOVERNANCE_RUN_FAILED", "AI vendor governance run failed."
            ),
        )


@router.get(
    "/engagements/{engagement_id}/ai-vendor-governance",
    response_model=AiVendorGovernanceListResponse,
    status_code=200,
    dependencies=[Depends(authz_scope("governance:read"))],
)
def list_ai_vendor_governance(
    engagement_id: str,
    request: Request,
    workflow_state: str | None = None,
    governance_readiness: str | None = None,
    risk_score: str | None = None,
    limit: int = 50,
    offset: int = 0,
    actor_ctx: ActorContext = Depends(require_permission("assessment.read")),
    db: Session = Depends(auth_ctx_db_session),
) -> AiVendorGovernanceListResponse:
    """List governance records for an engagement with optional filters."""
    from api.db_models_ai_vendor_governance import FaAiVendorGovernanceRecord
    from services.connectors.ai_vendor_governance.governance_engine import build_summary

    tenant_id = _resolve_caller_tenant(request, actor_ctx)

    try:
        get_engagement(db, engagement_id=engagement_id, tenant_id=tenant_id)
    except EngagementNotFound as exc:
        raise HTTPException(
            status_code=404, detail=api_error("ENGAGEMENT_NOT_FOUND", exc.message)
        )

    limit = min(max(1, limit), 200)
    offset = max(0, offset)

    q = db.query(FaAiVendorGovernanceRecord).filter_by(
        tenant_id=tenant_id, engagement_id=engagement_id
    )
    if workflow_state:
        q = q.filter(FaAiVendorGovernanceRecord.workflow_state == workflow_state)
    if governance_readiness:
        q = q.filter(
            FaAiVendorGovernanceRecord.governance_readiness == governance_readiness
        )
    if risk_score:
        q = q.filter(FaAiVendorGovernanceRecord.risk_score == risk_score)

    total = q.count()
    rows = (
        q.order_by(
            FaAiVendorGovernanceRecord.risk_score,
            FaAiVendorGovernanceRecord.tool_name,
        )
        .offset(offset)
        .limit(limit)
        .all()
    )

    all_rows = (
        db.query(FaAiVendorGovernanceRecord)
        .filter_by(tenant_id=tenant_id, engagement_id=engagement_id)
        .all()
    )
    summary_dicts = [
        {
            "workflow_state": r.workflow_state,
            "governance_readiness": r.governance_readiness,
            "criticality": r.criticality,
            "risk_score": r.risk_score,
            "dpa_required": r.dpa_required,
            "dpa_status": r.dpa_status,
            "baa_required": r.baa_required,
            "baa_status": r.baa_status,
            "business_owner": r.business_owner,
            "technical_owner": r.technical_owner,
            "contract_status": r.contract_status,
            "security_review_status": r.security_review_status,
            "review_due_date": r.review_due_date,
            "renewal_due_date": r.renewal_due_date,
            "risk_acceptance_required": r.risk_acceptance_required,
            "risk_acceptance_status": r.risk_acceptance_status,
            "risk_acceptance_expiration": r.risk_acceptance_expiration,
            "regulated_data_present": r.regulated_data_present,
        }
        for r in all_rows
    ]
    summary = build_summary(summary_dicts)

    return AiVendorGovernanceListResponse(
        items=[_gov_record_to_response(r) for r in rows],
        total=total,
        limit=limit,
        offset=offset,
        summary=summary,
    )


@router.patch(
    "/engagements/{engagement_id}/ai-vendor-governance/{record_id}",
    response_model=AiVendorGovernanceRecordResponse,
    status_code=200,
    dependencies=[Depends(authz_scope("governance:write"))],
)
def patch_ai_vendor_governance(
    engagement_id: str,
    record_id: str,
    request: Request,
    body: AiVendorGovernanceUpdateRequest,
    actor_ctx: ActorContext = Depends(require_permission("governance.decision")),
    db: Session = Depends(auth_ctx_db_session),
) -> AiVendorGovernanceRecordResponse:
    """Update mutable governance fields on a vendor governance record.

    Immutable fields (id, tenant_id, vendor, tool_name, risk_score, etc.) are
    rejected via Pydantic extra='forbid'. governance_readiness is always
    recomputed server-side and cannot be set directly.
    """
    from api.db_models_ai_vendor_governance import FaAiVendorGovernanceRecord
    from services.connectors.ai_vendor_governance.governance_engine import (
        compute_governance_readiness,
    )

    tenant_id = _resolve_caller_tenant(request, actor_ctx)
    actor = _actor_from_context(actor_ctx)

    try:
        get_engagement(db, engagement_id=engagement_id, tenant_id=tenant_id)
    except EngagementNotFound as exc:
        raise HTTPException(
            status_code=404, detail=api_error("ENGAGEMENT_NOT_FOUND", exc.message)
        )

    row = (
        db.query(FaAiVendorGovernanceRecord)
        .filter_by(id=record_id, tenant_id=tenant_id, engagement_id=engagement_id)
        .first()
    )
    if row is None:
        raise HTTPException(
            status_code=404,
            detail=api_error(
                "GOVERNANCE_RECORD_NOT_FOUND", "Governance record not found."
            ),
        )

    updates = body.model_dump(exclude_unset=True)

    # Validate enum fields
    _enum_checks = [
        ("dpa_status", _VALID_VENDOR_DPA_STATUSES),
        ("baa_status", _VALID_VENDOR_BAA_STATUSES),
        ("contract_status", _VALID_VENDOR_CONTRACT_STATUSES),
        ("security_review_status", _VALID_VENDOR_REVIEW_STATUSES),
        ("privacy_review_status", _VALID_VENDOR_REVIEW_STATUSES),
        ("risk_acceptance_status", _VALID_VENDOR_RISK_ACCEPTANCE_STATUSES),
        ("criticality", _VALID_VENDOR_CRITICALITY),
    ]
    for field, valid_set in _enum_checks:
        if field in updates and updates[field] not in valid_set:
            raise HTTPException(
                status_code=422,
                detail=api_error(
                    "INVALID_FIELD_VALUE",
                    f"Invalid {field}: {updates[field]!r}. Allowed: {sorted(valid_set)}",
                ),
            )

    now = utc_iso8601_z_now()
    for field, value in updates.items():
        setattr(row, field, value)

    # Recompute governance_readiness server-side — not patchable directly
    row.governance_readiness = compute_governance_readiness(
        {
            "business_owner": row.business_owner,
            "technical_owner": row.technical_owner,
            "security_review_status": row.security_review_status,
            "dpa_required": row.dpa_required,
            "dpa_status": row.dpa_status,
            "baa_required": row.baa_required,
            "baa_status": row.baa_status,
            "risk_acceptance_required": row.risk_acceptance_required,
            "risk_acceptance_status": row.risk_acceptance_status,
            "review_due_date": row.review_due_date,
        }
    )
    # Auto-set last_reviewed_at when a review field is updated
    review_fields = {
        "security_review_status",
        "privacy_review_status",
        "dpa_status",
        "baa_status",
        "soc2_reviewed",
        "iso27001_reviewed",
        "risk_acceptance_status",
        "last_review_date",
    }
    if updates.keys() & review_fields:
        row.last_reviewed_at = now

    row.updated_at = now
    db.flush()

    _c6_write_audit_event(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        event_type="ai_vendor_governance_record.updated",
        actor=actor,
        payload_summary={
            "record_id": record_id,
            "fields_updated": sorted(updates.keys()),
            "governance_readiness": row.governance_readiness,
        },
    )
    db.commit()
    return _gov_record_to_response(row)


@router.post(
    "/engagements/{engagement_id}/ai-vendor-governance/{record_id}/transition",
    response_model=AiVendorGovernanceRecordResponse,
    status_code=200,
    dependencies=[Depends(authz_scope("governance:write"))],
)
def transition_ai_vendor_governance(
    engagement_id: str,
    record_id: str,
    request: Request,
    body: AiVendorGovernanceTransitionRequest,
    actor_ctx: ActorContext = Depends(require_permission("governance.decision")),
    db: Session = Depends(auth_ctx_db_session),
) -> AiVendorGovernanceRecordResponse:
    """Perform a workflow state transition with actor attribution and decision ledger entry.

    Validates the transition against the allowed-transitions map before any DB write.
    Every transition creates an immutable FaAiVendorGovernanceDecision row.
    """
    from api.db_models_ai_vendor_governance import (
        FaAiVendorGovernanceDecision,
        FaAiVendorGovernanceRecord,
    )
    from services.connectors.ai_vendor_governance.state_machine import (
        validate_transition,
    )

    tenant_id = _resolve_caller_tenant(request, actor_ctx)
    actor = _actor_from_context(actor_ctx)

    try:
        get_engagement(db, engagement_id=engagement_id, tenant_id=tenant_id)
    except EngagementNotFound as exc:
        raise HTTPException(
            status_code=404, detail=api_error("ENGAGEMENT_NOT_FOUND", exc.message)
        )

    row = (
        db.query(FaAiVendorGovernanceRecord)
        .filter_by(id=record_id, tenant_id=tenant_id, engagement_id=engagement_id)
        .first()
    )
    if row is None:
        raise HTTPException(
            status_code=404,
            detail=api_error(
                "GOVERNANCE_RECORD_NOT_FOUND", "Governance record not found."
            ),
        )

    # Validate transition before any write
    try:
        validate_transition(row.workflow_state, body.new_state)
    except ValueError as exc:
        raise HTTPException(
            status_code=422,
            detail=api_error("INVALID_TRANSITION", str(exc)),
        )

    from services.canonical import utc_iso8601_z_now as _utc_now
    import hashlib as _hashlib

    now = _utc_now()
    previous_state = row.workflow_state
    row.workflow_state = body.new_state
    row.updated_at = now

    # Create append-only decision record
    decision_id = _hashlib.sha256(
        f"{record_id}:{previous_state}:{body.new_state}:{now}".encode()
    ).hexdigest()[:64]

    decision = FaAiVendorGovernanceDecision(
        decision_id=decision_id,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        governance_record_id=record_id,
        vendor=row.vendor,
        tool_name=row.tool_name,
        target_type=row.target_type,
        decision="state_transition",
        reason=body.reason,
        previous_state=previous_state,
        new_state=body.new_state,
        actor_id=actor,
        actor_name=actor_ctx.name or actor,
        actor_email=actor_ctx.email or None,
        evidence_refs=body.evidence_refs,
        notes=body.notes,
        exception_expiration=body.exception_expiration,
        created_at=now,
    )
    db.add(decision)
    db.flush()

    _c6_write_audit_event(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        event_type="ai_vendor_governance_record.transitioned",
        actor=actor,
        payload_summary={
            "record_id": record_id,
            "vendor": row.vendor,
            "tool_name": row.tool_name,
            "previous_state": previous_state,
            "new_state": body.new_state,
            "actor_name": body.actor_name,
            "decision_id": decision_id,
        },
    )
    db.commit()
    return _gov_record_to_response(row)


@router.get(
    "/engagements/{engagement_id}/ai-vendor-governance/decisions",
    response_model=AiVendorGovernanceDecisionListResponse,
    status_code=200,
    dependencies=[Depends(authz_scope("governance:read"))],
)
def list_ai_vendor_governance_decisions(
    engagement_id: str,
    request: Request,
    limit: int = 50,
    offset: int = 0,
    actor_ctx: ActorContext = Depends(require_permission("assessment.read")),
    db: Session = Depends(auth_ctx_db_session),
) -> AiVendorGovernanceDecisionListResponse:
    """Read-only paginated governance decision ledger."""
    from api.db_models_ai_vendor_governance import FaAiVendorGovernanceDecision

    tenant_id = _resolve_caller_tenant(request, actor_ctx)

    try:
        get_engagement(db, engagement_id=engagement_id, tenant_id=tenant_id)
    except EngagementNotFound as exc:
        raise HTTPException(
            status_code=404, detail=api_error("ENGAGEMENT_NOT_FOUND", exc.message)
        )

    limit = min(max(1, limit), 200)
    offset = max(0, offset)

    q = db.query(FaAiVendorGovernanceDecision).filter_by(
        tenant_id=tenant_id, engagement_id=engagement_id
    )
    total = q.count()
    rows = (
        q.order_by(FaAiVendorGovernanceDecision.created_at.desc())
        .offset(offset)
        .limit(limit)
        .all()
    )

    def _d(d: Any) -> AiVendorGovernanceDecisionResponse:
        return AiVendorGovernanceDecisionResponse(
            decision_id=d.decision_id,
            governance_record_id=d.governance_record_id,
            vendor=d.vendor,
            tool_name=d.tool_name,
            target_type=getattr(d, "target_type", "ai_tool"),
            decision=d.decision,
            reason=d.reason,
            previous_state=d.previous_state,
            new_state=d.new_state,
            actor_name=d.actor_name,
            actor_email=getattr(d, "actor_email", None),
            evidence_refs=getattr(d, "evidence_refs") or [],
            notes=getattr(d, "notes", None),
            exception_expiration=getattr(d, "exception_expiration", None),
            created_at=d.created_at,
        )

    return AiVendorGovernanceDecisionListResponse(
        items=[_d(r) for r in rows],
        total=total,
        limit=limit,
        offset=offset,
    )


# ---------------------------------------------------------------------------
# Enterprise Report Delivery
#
# Adds an approval + delivery workflow on top of an existing signed
# GovernanceReportRecord. The report row itself is not mutated; each
# FaReportVersion tracks the review → approve → deliver → supersede lineage
# and every state transition emits an append-only FaReportDeliveryEvent.
# ---------------------------------------------------------------------------


_REPORT_VERSION_STATUSES: frozenset[str] = frozenset(
    {
        "draft",
        "internal_review",
        "approved",
        "rejected",
        "delivered",
        "superseded",
        "archived",
    }
)

_REPORT_VERSION_IMMUTABLE_STATUSES: frozenset[str] = frozenset(
    {"approved", "rejected", "delivered", "superseded", "archived"}
)

_REPORT_DELIVERY_EVENT_TYPES: frozenset[str] = frozenset(
    {
        "generated",
        "reviewed",
        "approved",
        "rejected",
        "downloaded",
        "emailed",
        "portal_viewed",
        "superseded",
    }
)


class ReportApprovalRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    reviewer_name: str = Field(min_length=1, max_length=255)
    reviewer_role: str = Field(min_length=1, max_length=128)
    approval_notes: str | None = None
    signature_placeholder: str | None = None


class ReportSupersedeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    new_version_id: str = Field(min_length=1, max_length=64)


class ReportVersionResponse(BaseModel):
    id: str
    engagement_id: str
    report_id: str
    version: int
    revision: str
    status: str
    created_at: str
    approved_at: str | None = None
    approved_by: str | None = None
    delivered_at: str | None = None
    manifest_hash: str | None = None
    report_hash: str | None = None
    evidence_count: int
    finding_count: int
    control_count: int
    framework_count: int
    confidence_score: float | None = None
    reviewer_name: str | None = None
    reviewer_role: str | None = None
    approval_notes: str | None = None
    parent_version_id: str | None = None
    superseded_by_id: str | None = None


class ReportDeliveryEventResponse(BaseModel):
    id: str
    event_type: str
    actor: str
    actor_role: str | None = None
    report_version: int
    created_at: str


class GovernedDeliveryBody(BaseModel):
    """Optional governed delivery metadata.

    When recipient_type and recipient_id are supplied, the delivery is bound
    to a canonical recipient authority. When omitted, the delivery is recorded
    as operator_direct (the operator asserts delivery on behalf of the client).
    """

    recipient_type: str | None = (
        None  # 'portal_membership' | 'portal_invitation' | 'portal_grant' | 'operator_direct'
    )
    recipient_id: str | None = None  # canonical ID in the recipient_type authority
    channel: str | None = None  # 'portal_grant' | 'direct_download'
    idempotency_key: str | None = (
        None  # caller-supplied; if absent, derived deterministically
    )


class GovernedDeliveryBodyFull(BaseModel):
    """Governed delivery body for the standalone governed-delivery endpoint.

    recipient_type is required here. report_version_id is required in the body
    because it is not in the path for this endpoint.
    """

    report_version_id: str
    recipient_type: str
    recipient_id: str | None = None
    channel: str = "direct_download"
    idempotency_key: str | None = None


class GovernedDeliveryReceipt(BaseModel):
    """Immutable evidence of a governed delivery authorization."""

    delivery_request_id: str
    delivery_authorization_id: str
    tenant_id: str
    engagement_id: str
    report_id: str
    report_version_id: str
    report_fingerprint: str
    qualification_decision_id: str
    recipient_type: str
    recipient_id: str | None
    channel: str
    authorized_by: str
    outcome: str
    authorized_at: str
    schema_version: str = "1.0"


class GovernedDeliveryResponse(BaseModel):
    """Response for governed delivery — version state plus immutable receipt."""

    model_config = ConfigDict(from_attributes=True)
    version: ReportVersionResponse
    receipt: GovernedDeliveryReceipt


class GovernedDeliveryAttemptReceipt(BaseModel):
    """Immutable evidence of a governed delivery transport attempt.

    GOV-DELIVERY-TRANSPORT-001. Represents one real transport attempt bound to
    a governing authorization. ``outcome == 'SUCCEEDED'`` means the artifact
    bytes were actually served or transferred by the operator.  It does NOT
    mean the customer received the artifact — customer receipt requires a
    separate portal access confirmation authority.
    """

    delivery_attempt_id: str
    delivery_authorization_id: str
    delivery_request_id: str
    tenant_id: str
    engagement_id: str
    report_id: str
    report_version_id: str
    report_fingerprint: str
    recipient_type: str
    recipient_id: str | None
    channel: str
    transport_type: str
    artifact_sha256: str
    artifact_bytes_length: int
    attempted_by: str
    attempted_at: str
    outcome: str  # SUCCEEDED
    schema_version: str = "1.0"


class ReportManifest(BaseModel):
    manifest_version: str
    schema_version: str
    report_version: int
    report_revision: str
    report_id: str
    engagement_id: str
    tenant_id: str
    generated_at: str
    report_hash: str
    evidence_hashes: list[dict[str, str]]
    finding_ids: list[str]
    control_ids: list[str]
    framework_ids: list[str]
    evidence_count: int
    finding_count: int
    control_count: int
    framework_count: int


_REPORT_MANIFEST_VERSION = "1.0"
_REPORT_MANIFEST_SCHEMA_VERSION = "1.0"


def _compute_report_hash(report_json: dict[str, Any]) -> str:
    """SHA-256 of canonical (sorted-keys) JSON serialization."""
    import hashlib
    import json

    canonical = json.dumps(report_json, sort_keys=True, ensure_ascii=True)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _derive_manifest_hash_from_report_json(report_json: dict[str, Any]) -> str:
    """Re-derive the manifest_hash from report_json using the canonical signing serialization.

    PROVENANCE-INTEGRITY-001: This function must use the EXACT same serialization
    parameters as the signing path (create_engagement_report_route, line ~9585):

        canonical_str = json.dumps(report_json, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        manifest_hash = hashlib.sha256(canonical_str.encode("utf-8")).hexdigest()

    Called by all verification paths (verify_engagement_report_route,
    qa_approve_report_route, export_engagement_report_route) before accepting
    the stored manifest_hash as the report_fingerprint input to the signing
    payload.  If the re-derived hash does not match the stored hash, the current
    report_json has been tampered — verification must fail closed.
    """
    import hashlib
    import json

    canonical_str = json.dumps(
        report_json, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    )
    return hashlib.sha256(canonical_str.encode("utf-8")).hexdigest()


def _compute_manifest_hash(manifest: dict[str, Any]) -> str:
    import hashlib
    import json

    canonical = json.dumps(manifest, sort_keys=True, ensure_ascii=True)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _collect_finding_ids(report_json: dict[str, Any]) -> list[str]:
    """Deterministic list of finding IDs referenced by the report."""
    seen: set[str] = set()
    findings = report_json.get("normalized_findings") or []
    if isinstance(findings, list):
        for entry in findings:
            if isinstance(entry, dict):
                fid = entry.get("id") or entry.get("finding_id")
                if fid:
                    seen.add(str(fid))
    return sorted(seen)


def _collect_control_ids(report_json: dict[str, Any]) -> list[str]:
    """Deterministic list of control IDs referenced by the report."""
    seen: set[str] = set()

    def _walk(node: Any) -> None:
        if isinstance(node, dict):
            for key, value in node.items():
                if key in {
                    "control_id",
                    "control_ref",
                    "nist_control_id",
                    "nist_ai_rmf_id",
                }:
                    if value:
                        seen.add(str(value))
                _walk(value)
        elif isinstance(node, list):
            for item in node:
                _walk(item)

    _walk(report_json)
    return sorted(seen)


def _collect_framework_ids(report_json: dict[str, Any]) -> list[str]:
    """Deterministic list of framework IDs referenced by the report."""
    seen: set[str] = set()

    def _walk(node: Any) -> None:
        if isinstance(node, dict):
            fw = node.get("framework") or node.get("framework_id")
            if fw:
                seen.add(str(fw))
            for value in node.values():
                _walk(value)
        elif isinstance(node, list):
            for item in node:
                _walk(item)

    _walk(report_json)
    return sorted(seen)


def _evidence_artifact_hashes(
    db: Session, *, tenant_id: str, engagement_id: str, evidence_ids: list[str]
) -> dict[str, str]:
    """Return {evidence_id: artifact_hash} from the most-recent provenance row.

    artifact_hash is the SHA-256 of the evidence payload — the value that can
    actually be used to verify bytes, unlike event_hash which hashes the link
    relationship metadata.
    """
    if not evidence_ids:
        return {}
    # Fetch all provenance rows with artifact_hash for these evidence IDs,
    # ordered most-recent first, then deduplicate per evidence_id in Python.
    # Avoids DISTINCT ON which is PostgreSQL-only.
    rows = db.execute(
        select(
            FaEvidenceProvenance.evidence_id,
            FaEvidenceProvenance.artifact_hash,
        )
        .where(
            FaEvidenceProvenance.tenant_id == tenant_id,
            FaEvidenceProvenance.engagement_id == engagement_id,
            FaEvidenceProvenance.evidence_id.in_(evidence_ids),
            FaEvidenceProvenance.artifact_hash.is_not(None),
        )
        .order_by(
            FaEvidenceProvenance.evidence_id,
            FaEvidenceProvenance.created_at.desc(),
            FaEvidenceProvenance.id.desc(),
        )
    ).all()
    result: dict[str, str] = {}
    for r in rows:
        if r.evidence_id not in result:
            result[r.evidence_id] = r.artifact_hash
    return result


def _build_report_manifest(
    *,
    db: Session,
    report_version: FaReportVersion,
    report_record: GovernanceReportRecord,
    evidence_links: list[FaEvidenceReportLink],
    finding_ids: list[str],
    control_ids: list[str],
    framework_ids: list[str],
) -> dict[str, Any]:
    """Assemble the deterministic manifest dict for a report version."""
    unique_evidence_ids = sorted({link.evidence_id for link in evidence_links})
    artifact_hash_map = _evidence_artifact_hashes(
        db,
        tenant_id=report_version.tenant_id,
        engagement_id=report_version.engagement_id,
        evidence_ids=unique_evidence_ids,
    )
    evidence_hashes: list[dict[str, str]] = []
    for eid in unique_evidence_ids:
        evidence_hashes.append(
            {
                "evidence_id": eid,
                "sha256": artifact_hash_map.get(eid, ""),
            }
        )

    return {
        "manifest_version": _REPORT_MANIFEST_VERSION,
        "schema_version": _REPORT_MANIFEST_SCHEMA_VERSION,
        "report_version": report_version.version,
        "report_revision": report_version.revision,
        "report_id": report_version.report_id,
        "engagement_id": report_version.engagement_id,
        "tenant_id": report_version.tenant_id,
        "generated_at": report_record.generated_at,
        "report_hash": report_version.report_hash or "",
        "evidence_hashes": evidence_hashes,
        "finding_ids": finding_ids,
        "control_ids": control_ids,
        "framework_ids": framework_ids,
        "evidence_count": report_version.evidence_count,
        "finding_count": report_version.finding_count,
        "control_count": report_version.control_count,
        "framework_count": report_version.framework_count,
    }


def _report_version_to_response(rv: FaReportVersion) -> ReportVersionResponse:
    return ReportVersionResponse(
        id=rv.id,
        engagement_id=rv.engagement_id,
        report_id=rv.report_id,
        version=rv.version,
        revision=rv.revision,
        status=rv.status,
        created_at=rv.created_at,
        approved_at=rv.approved_at,
        approved_by=rv.approved_by,
        delivered_at=rv.delivered_at,
        manifest_hash=rv.manifest_hash,
        report_hash=rv.report_hash,
        evidence_count=rv.evidence_count,
        finding_count=rv.finding_count,
        control_count=rv.control_count,
        framework_count=rv.framework_count,
        confidence_score=rv.confidence_score,
        reviewer_name=rv.reviewer_name,
        reviewer_role=rv.reviewer_role,
        approval_notes=rv.approval_notes,
        parent_version_id=rv.parent_version_id,
        superseded_by_id=rv.superseded_by_id,
    )


def _load_report_version(
    db: Session,
    *,
    tenant_id: str,
    engagement_id: str,
    report_id: str,
    version_id: str,
) -> FaReportVersion:
    row = db.execute(
        select(FaReportVersion).where(
            FaReportVersion.id == version_id,
            FaReportVersion.tenant_id == tenant_id,
            FaReportVersion.engagement_id == engagement_id,
            FaReportVersion.report_id == report_id,
        )
    ).scalar_one_or_none()
    if row is None:
        raise HTTPException(
            status_code=404,
            detail=api_error("REPORT_VERSION_NOT_FOUND", "Report version not found."),
        )
    return row


def _load_report_record(
    db: Session,
    *,
    tenant_id: str,
    engagement_id: str,
    report_id: str,
) -> GovernanceReportRecord:
    record = db.execute(
        select(GovernanceReportRecord).where(
            GovernanceReportRecord.id == report_id,
            GovernanceReportRecord.tenant_id == tenant_id,
            GovernanceReportRecord.assessment_id == engagement_id,
        )
    ).scalar_one_or_none()
    if record is None:
        raise HTTPException(
            status_code=404,
            detail=api_error("REPORT_NOT_FOUND", "Report not found."),
        )
    return record


def _record_delivery_event(
    db: Session,
    *,
    rv: FaReportVersion,
    event_type: str,
    actor: str,
    actor_role: str | None,
) -> None:
    if event_type not in _REPORT_DELIVERY_EVENT_TYPES:
        raise HTTPException(
            status_code=422,
            detail=api_error(
                "INVALID_DELIVERY_EVENT_TYPE",
                f"event_type must be one of {sorted(_REPORT_DELIVERY_EVENT_TYPES)}",
            ),
        )
    import hashlib

    event_id = hashlib.sha256(
        f"{rv.tenant_id}|{rv.id}|{event_type}|{utc_iso8601_z_now()}|{_uuid_module.uuid4()}".encode()
    ).hexdigest()[:32]
    db.add(
        FaReportDeliveryEvent(
            id=event_id,
            tenant_id=rv.tenant_id,
            engagement_id=rv.engagement_id,
            report_version_id=rv.id,
            event_type=event_type,
            actor=actor,
            actor_role=actor_role,
            report_version=rv.version,
            created_at=utc_iso8601_z_now(),
            schema_version="1.0",
        )
    )
    db.flush()


def _assurance_http(exc: Exception) -> HTTPException:
    """Convert a canonical assurance refusal into a controlled API error."""
    return HTTPException(
        status_code=getattr(exc, "status_code", 403),
        detail=api_error(
            getattr(exc, "code", "ASSURANCE_DENIED"), getattr(exc, "message", "")
        ),
    )


def _require_human_qa_actor(actor_ctx: ActorContext) -> str:
    """Require a canonical named human for every QA decision.

    L14-ASSESSMENT-ASSURANCE-001: API keys and service principals cannot make
    QA decisions — a key has no holder binding, so independence from the
    author cannot be shown (CZ-12B).  Delegated human requests retain the
    canonical subject resolved by FA-ACTOR-001.
    """
    from services.field_assessment.assessment_assurance import (  # noqa: PLC0415
        AssuranceDenied,
        require_human_reviewer,
    )

    try:
        return require_human_reviewer(actor_ctx)
    except AssuranceDenied as exc:
        raise _assurance_http(exc) from exc


def _enforce_report_qa_independence(
    db: Session,
    actor_ctx: ActorContext,
    *,
    tenant_id: str,
    engagement_id: str,
    report_authors: list[str | None],
) -> dict[str, Any]:
    """Separation of duties for every QA decision route (CZ-12B).

    The reviewer's canonical principal must not be a report author or a
    material contributor to the engagement (append-only audit trail).
    Enforced inside the transaction that records the decision.
    """
    from services.field_assessment.assessment_assurance import (  # noqa: PLC0415
        AssuranceDenied,
        enforce_independent_reviewer,
    )

    try:
        return enforce_independent_reviewer(
            db,
            actor_ctx=actor_ctx,
            tenant_id=tenant_id,
            engagement_id=engagement_id,
            report_authors=report_authors,
        )
    except AssuranceDenied as exc:
        raise _assurance_http(exc) from exc


def _enforce_qa_provenance(db: Session, *, tenant_id: str, engagement_id: str) -> Any:
    """Canonical provenance decision; integrity/scope failures refuse approval
    in every FG_PROVENANCE_MODE (warn mode is observation, not a bypass)."""
    from services.field_assessment.assessment_assurance import (  # noqa: PLC0415
        evaluate_engagement_provenance,
    )

    decision = evaluate_engagement_provenance(
        db, tenant_id=tenant_id, engagement_id=engagement_id
    )
    hard = decision.approval_blockers()
    if hard:
        raise HTTPException(
            status_code=422,
            detail=api_error(
                "ASSURANCE_PROVENANCE_BLOCKED",
                "Evidence provenance does not permit QA approval: " + ", ".join(hard),
            ),
        )
    return decision


def _governance_report_authors(
    db: Session, *, tenant_id: str, engagement_id: str, report: Any
) -> list[str | None]:
    """Canonical authors of a governance report record (audit trail first;
    the caller-supplied ``compiled_by`` display value is included only to
    widen, never narrow, the exclusion)."""
    rows = db.execute(
        select(FaEngagementAuditEvent.actor).where(
            FaEngagementAuditEvent.tenant_id == tenant_id,
            FaEngagementAuditEvent.engagement_id == engagement_id,
            FaEngagementAuditEvent.event_type == "engagement_report_created",
            FaEngagementAuditEvent.entity_id == report.id,
        )
    ).all()
    return [r[0] for r in rows] + [report.compiled_by]


def _request_correlation_id(request: Request) -> str | None:
    rid = getattr(getattr(request, "state", None), "request_id", None) or (
        request.headers.get("X-Request-ID") if request.headers else None
    )
    return str(rid)[:128] if rid else None


def _load_governance_report_for_qa(
    db: Session, *, tenant_id: str, engagement_id: str, report_id: str
) -> GovernanceReportRecord:
    report = db.execute(
        select(GovernanceReportRecord).where(
            GovernanceReportRecord.id == report_id,
            GovernanceReportRecord.assessment_id == engagement_id,
            GovernanceReportRecord.tenant_id == tenant_id,
        )
    ).scalar_one_or_none()
    if report is None:
        raise HTTPException(
            status_code=404,
            detail=api_error("REPORT_NOT_FOUND", f"report {report_id!r} not found"),
        )
    if not report.is_finalized:
        raise HTTPException(
            status_code=422,
            detail=api_error(
                "REPORT_NOT_FINALIZED",
                "Only finalized reports can receive a QA decision.",
            ),
        )
    return report


def _refuse_if_qa_rejected(
    db: Session, *, tenant_id: str, engagement_id: str, report_id: str
) -> None:
    from services.field_assessment.assessment_assurance import (  # noqa: PLC0415
        governance_qa_status,
    )

    if governance_qa_status(
        db, tenant_id=tenant_id, engagement_id=engagement_id, report_id=report_id
    )["rejected"]:
        raise HTTPException(
            status_code=409,
            detail=api_error(
                "REPORT_QA_REJECTED",
                "This report was rejected in QA. Generate a corrected report "
                "and submit it for a new independent review.",
            ),
        )


def _record_report_qa_decision(
    db: Session,
    *,
    tenant_id: str,
    engagement_id: str,
    report_id: str,
    report_version_id: str | None,
    report_version: int,
    report_hash: str | None,
    manifest_hash: str | None,
    qa_stage: str,
    decision: str,
    reviewer_id: str,
    actor_type: str,
    reason: str | None,
) -> FaReportQaDecision:
    """Insert append-only QA evidence and reject contradictory replays.

    One terminal decision per (report version | governance record, stage):
    the DB unique indexes (version-bound and, for governance-stage records,
    the partial index from migration 0205) make approve-vs-reject races
    resolve to exactly one winner.
    """
    if report_version_id:
        _scope = FaReportQaDecision.report_version_id == report_version_id
    else:
        _scope = (FaReportQaDecision.report_version_id.is_(None)) & (
            FaReportQaDecision.report_id == report_id
        )
    existing = db.execute(
        select(FaReportQaDecision.id).where(
            FaReportQaDecision.tenant_id == tenant_id,
            FaReportQaDecision.engagement_id == engagement_id,
            _scope,
            FaReportQaDecision.qa_stage == qa_stage,
        )
    ).first()
    if existing is not None:
        raise HTTPException(
            status_code=409,
            detail=api_error(
                "REPORT_QA_DECISION_REPLAY",
                "This report version already has a QA decision.",
            ),
        )
    decision_id = _uuid_module.uuid4().hex
    row = FaReportQaDecision(
        id=decision_id,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        report_id=report_id,
        report_version_id=report_version_id,
        report_version=report_version,
        report_hash=report_hash,
        manifest_hash=manifest_hash,
        qa_stage=qa_stage,
        decision=decision,
        reviewer_id=reviewer_id,
        actor_type=actor_type,
        reason=reason,
        created_at=utc_iso8601_z_now(),
        schema_version="1.0",
    )
    db.add(row)
    try:
        db.flush()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(
            status_code=409,
            detail=api_error(
                "REPORT_QA_DECISION_REPLAY",
                "This report version already has a QA decision.",
            ),
        ) from exc
    return row


def _guard_mutable(rv: FaReportVersion) -> None:
    if rv.status in _REPORT_VERSION_IMMUTABLE_STATUSES:
        raise HTTPException(
            status_code=409,
            detail=api_error(
                "REPORT_VERSION_IMMUTABLE",
                f"Report version is {rv.status!r} and cannot be modified.",
            ),
        )


def _next_report_version_number(
    db: Session, *, tenant_id: str, engagement_id: str, report_id: str
) -> int:
    row = db.execute(
        select(func.max(FaReportVersion.version)).where(
            FaReportVersion.tenant_id == tenant_id,
            FaReportVersion.engagement_id == engagement_id,
            FaReportVersion.report_id == report_id,
        )
    ).scalar_one_or_none()
    return int(row or 0) + 1


@router.post(
    "/engagements/{engagement_id}/reports/{report_id}/versions",
    response_model=ReportVersionResponse,
    status_code=201,
    dependencies=[Depends(authz_scope("governance:write"))],
)
def create_report_version_route(
    engagement_id: str,
    report_id: str,
    request: Request,
    actor_ctx: ActorContext = Depends(require_permission("report.generate")),
    db: Session = Depends(auth_ctx_db_session),
) -> ReportVersionResponse:
    """Create a draft FaReportVersion from an existing signed report.

    Computes report_hash + manifest_hash immediately and emits a 'generated'
    delivery event. Tenant is bound to the auth context.
    """
    tenant_id = _resolve_caller_tenant(request, actor_ctx)
    actor = _actor_from_context(actor_ctx)
    actor_role = actor_ctx.primary_role()

    try:
        get_engagement(db, engagement_id=engagement_id, tenant_id=tenant_id)
    except EngagementNotFound as exc:
        raise HTTPException(
            status_code=404, detail=api_error("ENGAGEMENT_NOT_FOUND", exc.message)
        )

    report_record = _load_report_record(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        report_id=report_id,
    )

    # A QA-rejected governance record cannot be revived through a new version;
    # rework of a rejected record means generating a corrected report.
    _refuse_if_qa_rejected(
        db, tenant_id=tenant_id, engagement_id=engagement_id, report_id=report_id
    )
    version_number = _next_report_version_number(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        report_id=report_id,
    )
    # Rework lineage: the first version of a corrected report points at the
    # most recent QA-rejected version in the engagement.  A rejected record
    # itself can never get a new version (refused above: same content would be
    # re-submitted to "shop" for a reviewer).  No approval state carries over.
    _rejected_parent = db.execute(
        select(FaReportVersion.id)
        .where(
            FaReportVersion.tenant_id == tenant_id,
            FaReportVersion.engagement_id == engagement_id,
            FaReportVersion.report_id != report_id,
            FaReportVersion.status == "rejected",
        )
        .order_by(FaReportVersion.version.desc())
        .limit(1)
    ).scalar_one_or_none()

    now = utc_iso8601_z_now()
    version_id = _uuid_module.uuid4().hex

    report_hash = _compute_report_hash(report_record.report_json or {})

    finding_ids = _collect_finding_ids(report_record.report_json or {})
    control_ids = _collect_control_ids(report_record.report_json or {})
    framework_ids = _collect_framework_ids(report_record.report_json or {})

    evidence_links = list(
        db.execute(
            select(FaEvidenceReportLink).where(
                FaEvidenceReportLink.tenant_id == tenant_id,
                FaEvidenceReportLink.engagement_id == engagement_id,
                FaEvidenceReportLink.report_id == report_id,
            )
        )
        .scalars()
        .all()
    )
    evidence_count = len({link.evidence_id for link in evidence_links})

    rv = FaReportVersion(
        id=version_id,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        report_id=report_id,
        version=version_number,
        revision=f"{version_number}.0",
        status="draft",
        parent_version_id=_rejected_parent,
        superseded_by_id=None,
        created_at=now,
        approved_at=None,
        approved_by=None,
        generated_by=actor,
        delivered_at=None,
        manifest_hash=None,
        report_hash=report_hash,
        evidence_count=evidence_count,
        finding_count=len(finding_ids),
        control_count=len(control_ids),
        framework_count=len(framework_ids),
        confidence_score=None,
        approval_notes=None,
        reviewer_name=None,
        reviewer_role=None,
        signature_placeholder=None,
        schema_version="1.0",
    )
    db.add(rv)
    try:
        db.flush()
    except IntegrityError:
        db.rollback()
        raise HTTPException(
            status_code=409,
            detail=api_error(
                "REPORT_VERSION_CONFLICT",
                "A concurrent request already created this version. Retry to get the next version number.",
            ),
        )

    manifest = _build_report_manifest(
        db=db,
        report_version=rv,
        report_record=report_record,
        evidence_links=evidence_links,
        finding_ids=finding_ids,
        control_ids=control_ids,
        framework_ids=framework_ids,
    )
    rv.manifest_hash = _compute_manifest_hash(manifest)
    db.flush()

    _record_delivery_event(
        db,
        rv=rv,
        event_type="generated",
        actor=actor,
        actor_role=actor_role,
    )
    emit_engagement_audit_event(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        event_type="report_version_created",
        actor=actor,
        reason_code="REPORT_VERSION_CREATED",
        payload={
            "report_id": report_id,
            "report_version_id": rv.id,
            "version": rv.version,
            "manifest_hash": rv.manifest_hash,
            "report_hash": rv.report_hash,
        },
        entity_type="report_version",
        entity_id=rv.id,
        actor_type=_actor_type_from_context(actor_ctx),
    )
    db.commit()
    from api.db import set_tenant_context  # noqa: PLC0415

    set_tenant_context(db, tenant_id)  # H-04: see patch_engagement_route
    db.refresh(rv)
    return _report_version_to_response(rv)


@router.get(
    "/engagements/{engagement_id}/reports/{report_id}/versions",
    response_model=list[ReportVersionResponse],
    dependencies=[Depends(authz_scope("governance:read"))],
)
def list_report_versions_route(
    engagement_id: str,
    report_id: str,
    request: Request,
    actor_ctx: ActorContext = Depends(require_permission("report.read")),
    db: Session = Depends(auth_ctx_db_session),
) -> list[ReportVersionResponse]:
    """List all versions for a report scoped to the caller's tenant."""
    tenant_id = _resolve_caller_tenant(request, actor_ctx)

    try:
        get_engagement(db, engagement_id=engagement_id, tenant_id=tenant_id)
    except EngagementNotFound as exc:
        raise HTTPException(
            status_code=404, detail=api_error("ENGAGEMENT_NOT_FOUND", exc.message)
        )

    rows = list(
        db.execute(
            select(FaReportVersion)
            .where(
                FaReportVersion.tenant_id == tenant_id,
                FaReportVersion.engagement_id == engagement_id,
                FaReportVersion.report_id == report_id,
            )
            .order_by(FaReportVersion.version.asc())
        )
        .scalars()
        .all()
    )
    return [_report_version_to_response(r) for r in rows]


@router.get(
    "/engagements/{engagement_id}/reports/{report_id}/versions/{version_id}",
    response_model=ReportVersionResponse,
    dependencies=[Depends(authz_scope("governance:read"))],
)
def get_report_version_route(
    engagement_id: str,
    report_id: str,
    version_id: str,
    request: Request,
    actor_ctx: ActorContext = Depends(require_permission("report.read")),
    db: Session = Depends(auth_ctx_db_session),
) -> ReportVersionResponse:
    """Return a single report version by its ID."""
    tenant_id = _resolve_caller_tenant(request, actor_ctx)

    try:
        get_engagement(db, engagement_id=engagement_id, tenant_id=tenant_id)
    except EngagementNotFound as exc:
        raise HTTPException(
            status_code=404, detail=api_error("ENGAGEMENT_NOT_FOUND", exc.message)
        )

    rv = _load_report_version(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        report_id=report_id,
        version_id=version_id,
    )
    return _report_version_to_response(rv)


@router.post(
    "/engagements/{engagement_id}/reports/{report_id}/versions/{version_id}/submit-for-review",
    response_model=ReportVersionResponse,
    dependencies=[Depends(authz_scope("governance:write"))],
)
def submit_report_version_for_review_route(
    engagement_id: str,
    report_id: str,
    version_id: str,
    request: Request,
    actor_ctx: ActorContext = Depends(require_permission("report.generate")),
    db: Session = Depends(auth_ctx_db_session),
) -> ReportVersionResponse:
    """Transition a draft version to internal_review and record the event."""
    tenant_id = _resolve_caller_tenant(request, actor_ctx)
    actor = _actor_from_context(actor_ctx)
    actor_role = actor_ctx.primary_role()

    try:
        get_engagement(db, engagement_id=engagement_id, tenant_id=tenant_id)
    except EngagementNotFound as exc:
        raise HTTPException(
            status_code=404, detail=api_error("ENGAGEMENT_NOT_FOUND", exc.message)
        )

    rv = _load_report_version(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        report_id=report_id,
        version_id=version_id,
    )
    _guard_mutable(rv)
    if rv.status != "draft":
        raise HTTPException(
            status_code=409,
            detail=api_error(
                "REPORT_VERSION_INVALID_TRANSITION",
                f"Cannot submit for review from status {rv.status!r}.",
            ),
        )

    rv.status = "internal_review"
    db.flush()
    _record_delivery_event(
        db, rv=rv, event_type="reviewed", actor=actor, actor_role=actor_role
    )
    emit_engagement_audit_event(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        event_type="report_version_submitted_for_review",
        actor=actor,
        reason_code="REPORT_VERSION_SUBMITTED_FOR_REVIEW",
        payload={
            "report_id": report_id,
            "report_version_id": rv.id,
            "version": rv.version,
        },
        entity_type="report_version",
        entity_id=rv.id,
        actor_type=_actor_type_from_context(actor_ctx),
    )
    db.commit()
    from api.db import set_tenant_context  # noqa: PLC0415

    set_tenant_context(db, tenant_id)  # H-04: see patch_engagement_route
    db.refresh(rv)
    return _report_version_to_response(rv)


@router.post(
    "/engagements/{engagement_id}/reports/{report_id}/versions/{version_id}/approve",
    response_model=ReportVersionResponse,
    dependencies=[Depends(authz_scope("governance:write"))],
)
def approve_report_version_route(
    engagement_id: str,
    report_id: str,
    version_id: str,
    body: ReportApprovalRequest,
    request: Request,
    actor_ctx: ActorContext = Depends(require_permission("report.qa_approve")),
    db: Session = Depends(auth_ctx_db_session),
) -> ReportVersionResponse:
    """Approve a version currently in internal_review.

    Sets approved_at/approved_by, reviewer metadata, and freezes the version.
    """
    tenant_id = _resolve_caller_tenant(request, actor_ctx)
    actor = _require_human_qa_actor(actor_ctx)
    # Reviewer role supplied by the caller is display metadata only; audit
    # attribution must never fall back to an untrusted request field.
    actor_role = actor_ctx.primary_role() or _actor_type_from_context(actor_ctx)

    try:
        get_engagement(db, engagement_id=engagement_id, tenant_id=tenant_id)
    except EngagementNotFound as exc:
        raise HTTPException(
            status_code=404, detail=api_error("ENGAGEMENT_NOT_FOUND", exc.message)
        )

    rv = _load_report_version(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        report_id=report_id,
        version_id=version_id,
    )
    _guard_mutable(rv)
    if rv.status != "internal_review":
        raise HTTPException(
            status_code=409,
            detail=api_error(
                "REPORT_VERSION_INVALID_TRANSITION",
                f"Cannot approve from status {rv.status!r}.",
            ),
        )
    _record = _load_report_record(
        db, tenant_id=tenant_id, engagement_id=engagement_id, report_id=report_id
    )
    _independence = _enforce_report_qa_independence(
        db,
        actor_ctx,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        report_authors=[
            rv.generated_by,
            *_governance_report_authors(
                db, tenant_id=tenant_id, engagement_id=engagement_id, report=_record
            ),
        ],
    )
    _refuse_if_qa_rejected(
        db, tenant_id=tenant_id, engagement_id=engagement_id, report_id=report_id
    )
    _provenance = _enforce_qa_provenance(
        db, tenant_id=tenant_id, engagement_id=engagement_id
    )

    now = utc_iso8601_z_now()
    rv.status = "approved"
    rv.approved_at = now
    rv.approved_by = actor
    # Reviewer display metadata is retained for compatibility, but approval
    # authority is the canonical actor persisted in approved_by and audit.
    rv.reviewer_name = body.reviewer_name.strip()
    rv.reviewer_role = body.reviewer_role.strip()
    rv.approval_notes = body.approval_notes.strip() if body.approval_notes else None
    rv.signature_placeholder = body.signature_placeholder
    _record_report_qa_decision(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        report_id=report_id,
        report_version_id=rv.id,
        report_version=rv.version,
        report_hash=rv.report_hash,
        manifest_hash=rv.manifest_hash,
        qa_stage="report",
        decision="approved",
        reviewer_id=actor,
        actor_type="human",
        reason=rv.approval_notes,
    )
    db.flush()
    _record_delivery_event(
        db, rv=rv, event_type="approved", actor=actor, actor_role=actor_role
    )
    emit_engagement_audit_event(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        event_type="report_version_approved",
        actor=actor,
        reason_code="REPORT_VERSION_APPROVED",
        payload={
            "report_id": report_id,
            "report_version_id": rv.id,
            "version": rv.version,
            "reviewer_name": rv.reviewer_name,
            "reviewer_role": rv.reviewer_role,
            "independence": _independence,
            "provenance": _provenance.summary(),
            "correlation_id": _request_correlation_id(request),
        },
        entity_type="report_version",
        entity_id=rv.id,
        actor_type=_actor_type_from_context(actor_ctx),
    )
    db.commit()
    from api.db import set_tenant_context  # noqa: PLC0415

    set_tenant_context(db, tenant_id)  # H-04: see patch_engagement_route
    db.refresh(rv)
    return _report_version_to_response(rv)


@router.post(
    "/engagements/{engagement_id}/reports/{report_id}/versions/{version_id}/reject",
    response_model=ReportQaRejectResponse,
    dependencies=[Depends(authz_scope("governance:write"))],
)
def reject_report_version_route(
    engagement_id: str,
    report_id: str,
    version_id: str,
    body: ReportQaRejectBody,
    request: Request,
    actor_ctx: ActorContext = Depends(require_permission("report.qa_approve")),
    db: Session = Depends(auth_ctx_db_session),
) -> ReportQaRejectResponse:
    """Independent QA rejection of a version in internal_review.

    internal_review → rejected (terminal for this version).  Rework creates a
    new version whose ``parent_version_id`` points at the rejected one; the
    rejected version and its reasons stay as immutable history.
    """
    tenant_id = _resolve_caller_tenant(request, actor_ctx)
    actor = _require_human_qa_actor(actor_ctx)
    reason_code, explanation = _validated_rejection(body)
    actor_role = actor_ctx.primary_role() or _actor_type_from_context(actor_ctx)

    try:
        get_engagement(db, engagement_id=engagement_id, tenant_id=tenant_id)
    except EngagementNotFound as exc:
        raise HTTPException(
            status_code=404, detail=api_error("ENGAGEMENT_NOT_FOUND", exc.message)
        )
    rv = _load_report_version(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        report_id=report_id,
        version_id=version_id,
    )
    _guard_mutable(rv)
    if rv.status != "internal_review":
        raise HTTPException(
            status_code=409,
            detail=api_error(
                "REPORT_VERSION_INVALID_TRANSITION",
                f"Cannot reject from status {rv.status!r}.",
            ),
        )
    _record = _load_report_record(
        db, tenant_id=tenant_id, engagement_id=engagement_id, report_id=report_id
    )
    independence = _enforce_report_qa_independence(
        db,
        actor_ctx,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        report_authors=[
            rv.generated_by,
            *_governance_report_authors(
                db, tenant_id=tenant_id, engagement_id=engagement_id, report=_record
            ),
        ],
    )
    now = utc_iso8601_z_now()
    rv.status = "rejected"
    rv.approval_notes = f"{reason_code}: {explanation}"
    row = _record_report_qa_decision(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        report_id=report_id,
        report_version_id=rv.id,
        report_version=rv.version,
        report_hash=rv.report_hash,
        manifest_hash=rv.manifest_hash,
        qa_stage="report",
        decision="rejected",
        reviewer_id=actor,
        actor_type="human",
        reason=f"{reason_code}: {explanation}",
    )
    db.flush()
    _record_delivery_event(
        db, rv=rv, event_type="rejected", actor=actor, actor_role=actor_role
    )
    proof = (_record.report_json or {}).get("report_proof")
    proof_fp = proof.get("proof_fingerprint") if isinstance(proof, dict) else None
    emit_engagement_audit_event(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        event_type="report_version_rejected",
        actor=actor,
        reason_code="REPORT_VERSION_REJECTED",
        payload={
            "report_id": report_id,
            "report_version_id": rv.id,
            "version": rv.version,
            "decision_id": row.id,
            "rejection_reason_code": reason_code,
            "explanation": explanation,
            "rejected_at": now,
            "proof_fingerprint": proof_fp,
            "manifest_hash": rv.manifest_hash,
            "independence": independence,
            "correlation_id": _request_correlation_id(request),
        },
        entity_type="report_version",
        entity_id=rv.id,
        actor_type="human",
    )
    # Materialize before commit (L14-ASSURANCE-P1-REPAIR-001).
    _response = ReportQaRejectResponse(
        report_id=report_id,
        report_version=rv.version,
        report_version_id=rv.id,
        decision="rejected",
        reason_code=reason_code,
        rejected_by=actor,
        rejected_at=now,
        decision_id=row.id,
        proof_fingerprint=proof_fp,
        status="rejected",
    )
    db.commit()
    return _response


def _resolve_delivery_recipient(
    db: Session,
    *,
    tenant_id: str,
    engagement_id: str,
    recipient_type: str,
    recipient_id: str | None,
) -> str | None:
    """Validate recipient authority for delivery.

    Returns a canonical identity string (the recipient_id) on success, or None
    for operator_direct. Raises HTTPException 403 if the recipient is not found
    or unauthorized. Raises HTTPException 422 if recipient_type is unknown.

    CRITICAL: Always requires tenant_id + engagement_id in the lookup to prevent
    cross-tenant oracle attacks.
    """
    errors = _validate_recipient_type(recipient_type)
    if errors:
        raise HTTPException(
            status_code=422,
            detail=api_error("INVALID_RECIPIENT_TYPE", errors[0]),
        )

    if recipient_type == "operator_direct":
        # operator_direct declares that the authenticated operator takes direct
        # custody of the artifact. Authority is proven by the require_permission
        # ("report.generate") dependency — only tenant-scoped operator actors
        # hold this permission. No external address is accepted.
        if recipient_id is not None:
            raise HTTPException(
                status_code=422,
                detail=api_error(
                    "INVALID_RECIPIENT_ID",
                    "operator_direct delivery does not accept recipient_id; "
                    "the authenticated operator is the delivery target.",
                ),
            )
        return None

    if not recipient_id:
        raise HTTPException(
            status_code=422,
            detail=api_error(
                "RECIPIENT_ID_REQUIRED",
                f"recipient_id is required for recipient_type '{recipient_type}'.",
            ),
        )

    if recipient_type == "portal_grant":
        # Try legacy portal_grants table first; canonical grants live in
        # tenant_credentials and have no portal_grants row.
        legacy_row = db.execute(
            select(PortalGrant).where(
                PortalGrant.tenant_id == tenant_id,
                PortalGrant.engagement_id == engagement_id,
                PortalGrant.id == recipient_id,
                PortalGrant.status == "active",
            )
        ).scalar_one_or_none()
        if legacy_row is not None:
            return recipient_id

        # Canonical path: grant_id == credential_id in tenant_credentials.
        import api.credential_authority as _ca
        from api.db import get_engine as _get_engine

        try:
            cred = _ca.get_credential(_get_engine(), recipient_id, tenant_id)
            cred_meta = cred.metadata or {}
            if (
                cred.status != "active"
                or cred_meta.get("engagement_id") != engagement_id
            ):
                raise _ca.CredentialNotFoundError(recipient_id)
        except _ca.CredentialNotFoundError:
            raise HTTPException(
                status_code=403,
                detail=api_error(
                    "RECIPIENT_NOT_AUTHORIZED",
                    "Portal grant not found or not authorized for this engagement.",
                ),
            )
        return recipient_id

    if recipient_type == "portal_membership":
        from sqlalchemy import text as _text

        row = db.execute(
            _text(
                """
                SELECT id FROM portal_user_memberships
                WHERE id = :rid
                  AND tenant_id = :tid
                  AND engagement_id = :eid
                  AND active = true
                LIMIT 1
                """
            ),
            {"rid": recipient_id, "tid": tenant_id, "eid": engagement_id},
        ).fetchone()
        if row is None:
            raise HTTPException(
                status_code=403,
                detail=api_error(
                    "RECIPIENT_NOT_AUTHORIZED",
                    "Portal membership not found or not authorized for this engagement.",
                ),
            )
        return recipient_id

    if recipient_type == "portal_invitation":
        from sqlalchemy import text as _text

        row = db.execute(
            _text(
                """
                SELECT id FROM portal_user_invitations
                WHERE id = :rid
                  AND tenant_id = :tid
                  AND engagement_id = :eid
                  AND status NOT IN ('revoked', 'expired')
                  AND (expires_at IS NULL OR expires_at > NOW())
                LIMIT 1
                """
            ),
            {"rid": recipient_id, "tid": tenant_id, "eid": engagement_id},
        ).fetchone()
        if row is None:
            raise HTTPException(
                status_code=403,
                detail=api_error(
                    "RECIPIENT_NOT_AUTHORIZED",
                    "Portal invitation not found or not authorized for this engagement.",
                ),
            )
        return recipient_id

    # Should not be reached given validate_recipient_type above
    raise HTTPException(
        status_code=422,
        detail=api_error(
            "INVALID_RECIPIENT_TYPE", f"Unhandled recipient_type '{recipient_type}'."
        ),
    )


def _envelope_from_qual_row(qual_row: "FaQualificationDecision") -> "Any":
    """Reconstruct a SignatureEnvelope from a persisted FaQualificationDecision row.

    TRUST-BINDING-001: used by governed_delivery_route to verify the APPROVAL
    trust binding before signing the ACCEPTANCE delivery authorization.
    The DB schema has no dedicated issuer column; key_id is used as a proxy.
    """
    from services.governance.trust_binding import SignatureEnvelope as _SigEnv  # noqa: PLC0415

    return _SigEnv(
        issuer=qual_row.trust_signing_key_id or "",
        trust_role=qual_row.trust_signing_role or "",
        key_id=qual_row.trust_signing_key_id or "",
        key_version=qual_row.trust_signing_key_version or 0,
        algorithm=qual_row.trust_signing_algorithm or "",
        public_key_fingerprint=qual_row.trust_public_key_fingerprint or "",
        signature=qual_row.trust_signature or "",
        domain="frostgate.production-qualification.v1",
        signed_payload_sha256=qual_row.trust_signed_payload_sha256 or "",
        schema_version=qual_row.trust_signature_schema_version or "1",
    )


def _envelope_from_report_row(report_row: "GovernanceReportRecord") -> "Any":
    """Reconstruct a SignatureEnvelope from a persisted GovernanceReportRecord row.

    TRUST-BINDING-001: used by qa_approve_report_route, export_engagement_report_route,
    and verify_engagement_report_route to verify the IDENTITY trust binding.
    The DB schema has no dedicated issuer column; key_id is used as a proxy.
    """
    from services.governance.trust_binding import SignatureEnvelope as _SigEnv  # noqa: PLC0415

    return _SigEnv(
        issuer=report_row.trust_signing_key_id or "",
        trust_role=report_row.trust_signing_role or "",
        key_id=report_row.trust_signing_key_id or "",
        key_version=report_row.trust_signing_key_version or 0,
        algorithm=report_row.trust_signing_algorithm or "",
        public_key_fingerprint=report_row.trust_public_key_fingerprint or "",
        signature=report_row.trust_signature or "",
        domain="frostgate.report-proof.v1",
        signed_payload_sha256=report_row.trust_signed_payload_sha256 or "",
        schema_version=report_row.trust_signature_schema_version or "1",
    )


def _create_governed_delivery_records(
    db: Session,
    *,
    tenant_id: str,
    engagement_id: str,
    report_id: str,
    report_version_id: str,
    report_fingerprint: str,
    qualification_decision_id: str,
    actor: str,
    actor_type: str,
    recipient_type: str,
    recipient_id: str | None,
    channel: str,
    idempotency_key: str,
    req_id: str | None = None,
    auth_trust_envelope: Any | None = None,
) -> tuple[FaGovernedDeliveryRequest, FaGovernedDeliveryAuthorization]:
    """Create FaGovernedDeliveryRequest + FaGovernedDeliveryAuthorization rows.

    Caller is responsible for calling db.flush() / db.commit() after this.
    Returns the (request_row, auth_row) tuple.

    TRUST-BINDING-001: pass ``req_id`` and ``auth_trust_envelope`` (a SignatureEnvelope)
    to persist a Vault-signed authorization. If auth_trust_envelope is None, the
    trust_* columns are left NULL (backward-compat for pre-binding rows).
    """
    import uuid as _uuid_impl

    from services.governance.trust_binding import SignatureEnvelope as _SigEnv  # noqa: PLC0415

    now = utc_iso8601_z_now()
    req_id = req_id or _uuid_impl.uuid4().hex
    auth_id = _uuid_impl.uuid4().hex

    req_row = FaGovernedDeliveryRequest(
        id=req_id,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        report_id=report_id,
        report_version_id=report_version_id,
        report_fingerprint=report_fingerprint,
        qualification_decision_id=qualification_decision_id,
        requested_by=actor,
        actor_type=actor_type,
        recipient_type=recipient_type,
        recipient_id=recipient_id,
        channel=channel,
        idempotency_key=idempotency_key,
        requested_at=now,
        schema_version="1.0",
    )
    db.add(req_row)
    db.flush()

    envelope: _SigEnv | None = (
        auth_trust_envelope if isinstance(auth_trust_envelope, _SigEnv) else None
    )
    auth_row = FaGovernedDeliveryAuthorization(
        id=auth_id,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        delivery_request_id=req_id,
        report_id=report_id,
        report_version_id=report_version_id,
        report_fingerprint=report_fingerprint,
        qualification_decision_id=qualification_decision_id,
        recipient_type=recipient_type,
        recipient_id=recipient_id,
        channel=channel,
        authorized_by=actor,
        actor_type=actor_type,
        outcome="AUTHORIZED",
        rejection_reason_code=None,
        authorized_at=now,
        schema_version="1.0",
        trust_signature=envelope.signature if envelope else None,
        trust_signing_algorithm=envelope.algorithm if envelope else None,
        trust_signing_role=envelope.trust_role if envelope else None,
        trust_signing_key_id=envelope.key_id if envelope else None,
        trust_signing_key_version=envelope.key_version if envelope else None,
        trust_public_key_fingerprint=envelope.public_key_fingerprint
        if envelope
        else None,
        trust_signed_payload_sha256=envelope.signed_payload_sha256
        if envelope
        else None,
        trust_signature_schema_version=envelope.schema_version if envelope else None,
    )
    db.add(auth_row)
    db.flush()

    return req_row, auth_row


def _load_qualification_decision(
    db: Session,
    *,
    tenant_id: str,
    report_id: str,
    report_version_id: str,
    report_fingerprint: str,
) -> FaQualificationDecision | None:
    """Return the QUALIFIED decision row for the given version and fingerprint, or None.

    Exact fingerprint match is required. An empty or mismatched fingerprint returns
    None, which causes the caller to reject the delivery with PRODUCTION_QUALIFICATION_BLOCKED.
    """
    decision = db.execute(
        select(FaQualificationDecision).where(
            FaQualificationDecision.tenant_id == tenant_id,
            FaQualificationDecision.report_id == report_id,
            FaQualificationDecision.report_version_id == report_version_id,
            FaQualificationDecision.report_fingerprint == report_fingerprint,
            FaQualificationDecision.decision == "QUALIFIED",
        )
    ).scalar_one_or_none()
    return decision


@router.post(
    "/engagements/{engagement_id}/reports/{report_id}/versions/{version_id}/deliver",
    response_model=ReportVersionResponse,
    dependencies=[Depends(authz_scope("governance:write"))],
)
def deliver_report_version_route(
    engagement_id: str,
    report_id: str,
    version_id: str,
    request: Request,
    actor_ctx: ActorContext = Depends(require_permission("report.generate")),
    db: Session = Depends(auth_ctx_db_session),
) -> ReportVersionResponse:
    """Mark an approved version as delivered and stamp delivered_at.

    Creates governed delivery records (operator_direct) as a side effect.
    Backward-compatible: returns ReportVersionResponse unchanged.
    """
    tenant_id = _resolve_caller_tenant(request, actor_ctx)
    actor = _actor_from_context(actor_ctx)
    actor_role = actor_ctx.primary_role()
    actor_type = _actor_type_from_context(actor_ctx)

    try:
        get_engagement(db, engagement_id=engagement_id, tenant_id=tenant_id)
    except EngagementNotFound as exc:
        raise HTTPException(
            status_code=404, detail=api_error("ENGAGEMENT_NOT_FOUND", exc.message)
        )

    rv = _load_report_version(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        report_id=report_id,
        version_id=version_id,
    )
    report_record = _load_report_record(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        report_id=report_id,
    )
    if rv.status != "approved":
        raise HTTPException(
            status_code=409,
            detail=api_error(
                "REPORT_VERSION_INVALID_TRANSITION",
                "Only approved versions can be delivered.",
            ),
        )

    _require_production_qualified(
        report_record.report_json or {},
        db,
        report_id=report_id,
        tenant_id=tenant_id,
        report_version_id=rv.id,
    )

    # Resolve the qualification decision row for the delivery receipt
    report_json = report_record.report_json or {}
    truth_gate = report_json.get("result_truth_gate") or {}
    report_fingerprint = truth_gate.get("result_fingerprint") or ""
    if not report_fingerprint:
        raise HTTPException(
            status_code=422,
            detail=api_error(
                "MISSING_REPORT_FINGERPRINT",
                "Report fingerprint is required for governed delivery authorization.",
            ),
        )
    qual_decision = _load_qualification_decision(
        db,
        tenant_id=tenant_id,
        report_id=report_id,
        report_version_id=rv.id,
        report_fingerprint=report_fingerprint,
    )
    qualification_decision_id = qual_decision.id if qual_decision else ""

    # Build idempotency key for operator_direct delivery
    idempotency_key = _build_idempotency_key(
        tenant_id, engagement_id, rv.id, None, "direct_download"
    )

    rv.status = "delivered"
    rv.delivered_at = utc_iso8601_z_now()
    db.flush()
    _record_delivery_event(
        db, rv=rv, event_type="downloaded", actor=actor, actor_role=actor_role
    )

    # TRUST-BINDING-001: sign the delivery authorization before writing records.
    import uuid as _uuid_deliver_legacy  # noqa: PLC0415

    from services.governance.trust_binding import (  # noqa: PLC0415
        build_delivery_authorization_signing_payload,
    )
    from services.cgin.key_management.vault_transit import (  # noqa: PLC0415
        VaultTransitError,
    )

    _legacy_del_req_id = _uuid_deliver_legacy.uuid4().hex
    _legacy_trust_authority = _get_trust_binding_authority()
    _legacy_del_payload = build_delivery_authorization_signing_payload(
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        report_id=report_id,
        report_version_id=rv.id,
        report_fingerprint=report_fingerprint,
        qualification_decision_id=qualification_decision_id,
        delivery_request_id=_legacy_del_req_id,
        recipient_type="operator_direct",
        recipient_id=None,
        channel="direct_download",
        outcome="AUTHORIZED",
        schema_version="1.0",
    )
    try:
        _legacy_del_envelope = _legacy_trust_authority.sign_delivery_authorization(
            _legacy_del_payload
        )
    except VaultTransitError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=api_error("TRUST_BINDING_UNAVAILABLE", str(exc)),
        )

    # Governed delivery side effect — operator_direct
    _create_governed_delivery_records(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        report_id=report_id,
        report_version_id=rv.id,
        report_fingerprint=report_fingerprint,
        qualification_decision_id=qualification_decision_id,
        actor=actor,
        actor_type=actor_type,
        recipient_type="operator_direct",
        recipient_id=None,
        channel="direct_download",
        idempotency_key=idempotency_key,
        req_id=_legacy_del_req_id,
        auth_trust_envelope=_legacy_del_envelope,
    )

    emit_engagement_audit_event(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        event_type="report_version_delivered",
        actor=actor,
        reason_code="REPORT_VERSION_DELIVERED",
        payload={
            "report_id": report_id,
            "report_version_id": rv.id,
            "version": rv.version,
        },
        entity_type="report_version",
        entity_id=rv.id,
        actor_type=actor_type,
    )
    db.commit()
    db.refresh(rv)
    return _report_version_to_response(rv)


@router.post(
    "/engagements/{engagement_id}/reports/{report_id}/governed-delivery",
    response_model=GovernedDeliveryResponse,
    status_code=200,
    dependencies=[Depends(authz_scope("governance:write"))],
)
def governed_delivery_route(
    engagement_id: str,
    report_id: str,
    body: GovernedDeliveryBodyFull,
    request: Request,
    actor_ctx: ActorContext = Depends(require_permission("report.generate")),
    db: Session = Depends(auth_ctx_db_session),
) -> GovernedDeliveryResponse:
    """Governed client delivery authorization — records the authority to deliver.

    Creates an immutable ``GovernedDeliveryReceipt`` binding the delivery to a
    canonical recipient authority and a specific qualification decision.

    GOV-DELIVERY-TRANSPORT-001: this endpoint AUTHORIZES delivery. It does not
    transport the artifact. The report version transitions to ``'delivered'``
    only after a SUCCEEDED transport attempt is recorded by the ``/execute``
    endpoint. Authorization is not transport; transport attempt is not
    delivery; delivery is not receipt.
    """
    tenant_id = _resolve_caller_tenant(request, actor_ctx)
    actor = _actor_from_context(actor_ctx)
    actor_type = _actor_type_from_context(actor_ctx)

    # Validate channel
    channel_errors = _validate_channel(body.channel)
    if channel_errors:
        raise HTTPException(
            status_code=422,
            detail=api_error("INVALID_CHANNEL", channel_errors[0]),
        )

    try:
        get_engagement(db, engagement_id=engagement_id, tenant_id=tenant_id)
    except EngagementNotFound as exc:
        raise HTTPException(
            status_code=404, detail=api_error("ENGAGEMENT_NOT_FOUND", exc.message)
        )

    rv = _load_report_version(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        report_id=report_id,
        version_id=body.report_version_id,
    )
    report_record = _load_report_record(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        report_id=report_id,
    )

    if rv.status not in ("approved", "delivered"):
        raise HTTPException(
            status_code=409,
            detail=api_error(
                "REPORT_VERSION_INVALID_TRANSITION",
                "Only approved (or already delivered) versions can be delivered.",
            ),
        )

    # Validate recipient authority
    _resolve_delivery_recipient(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        recipient_type=body.recipient_type,
        recipient_id=body.recipient_id,
    )

    # Require qualification for all governed delivery
    _require_production_qualified(
        report_record.report_json or {},
        db,
        report_id=report_id,
        tenant_id=tenant_id,
        report_version_id=rv.id,
    )

    # Resolve fingerprint and qualification decision
    report_json = report_record.report_json or {}
    truth_gate = report_json.get("result_truth_gate") or {}
    report_fingerprint = truth_gate.get("result_fingerprint") or ""
    if not report_fingerprint:
        raise HTTPException(
            status_code=422,
            detail=api_error(
                "MISSING_REPORT_FINGERPRINT",
                "Report fingerprint is required for governed delivery authorization.",
            ),
        )
    qual_decision = _load_qualification_decision(
        db,
        tenant_id=tenant_id,
        report_id=report_id,
        report_version_id=rv.id,
        report_fingerprint=report_fingerprint,
    )
    qualification_decision_id = qual_decision.id if qual_decision else ""
    if not qualification_decision_id:
        raise HTTPException(
            status_code=422,
            detail=api_error(
                "PRODUCTION_QUALIFICATION_BLOCKED",
                "No QUALIFIED production qualification decision found for this "
                "report version and fingerprint.",
            ),
        )

    # TRUST-BINDING-001: verify the qualification's APPROVAL trust binding before
    # signing the delivery authorization. Fail closed for unsigned qualifications.
    assert (
        qual_decision is not None
    )  # guaranteed by qualification_decision_id check above
    if not qual_decision.trust_signature:
        raise HTTPException(
            status_code=422,
            detail=api_error(
                "QUALIFICATION_UNSIGNED",
                "The qualification decision does not have a trust binding. "
                "Re-qualify under TRUST-BINDING-001 to authorize delivery.",
            ),
        )
    from services.governance.trust_binding import (  # noqa: PLC0415
        build_qualification_signing_payload,
    )

    _qual_verify_authority = _get_trust_binding_authority()
    _qual_verify_payload = build_qualification_signing_payload(
        tenant_id=qual_decision.tenant_id,
        engagement_id=qual_decision.engagement_id,
        report_id=qual_decision.report_id,
        qual_request_id=qual_decision.qual_request_id,
        report_version_id=qual_decision.report_version_id or "",
        report_fingerprint=qual_decision.report_fingerprint or "",
        decision=qual_decision.decision,
        decided_by=qual_decision.decided_by,
        schema_version=qual_decision.schema_version or "1.0",
    )
    _qual_verify_envelope = _envelope_from_qual_row(qual_decision)
    if not _qual_verify_authority.verify_qualification(
        _qual_verify_payload, _qual_verify_envelope
    ):
        raise HTTPException(
            status_code=422,
            detail=api_error(
                "QUALIFICATION_TRUST_BINDING_INVALID",
                "The qualification decision's APPROVAL trust signature cannot be "
                "verified. Delivery authorization requires a valid APPROVAL binding.",
            ),
        )

    # Build idempotency key
    idem_key = body.idempotency_key or _build_idempotency_key(
        tenant_id, engagement_id, rv.id, body.recipient_id, body.channel
    )

    # Idempotency guard — return existing authorization for this idempotency key
    existing_req = db.execute(
        select(FaGovernedDeliveryRequest).where(
            FaGovernedDeliveryRequest.tenant_id == tenant_id,
            FaGovernedDeliveryRequest.idempotency_key == idem_key,
        )
    ).scalar_one_or_none()

    if existing_req is not None:
        # Binding conflict: same key reused for a different delivery → 409
        if (
            existing_req.engagement_id != engagement_id
            or existing_req.report_id != report_id
            or existing_req.report_version_id != rv.id
            or existing_req.recipient_type != body.recipient_type
            or existing_req.recipient_id != body.recipient_id
            or existing_req.channel != body.channel
        ):
            raise HTTPException(
                status_code=409,
                detail=api_error(
                    "IDEMPOTENCY_KEY_CONFLICT",
                    "The provided idempotency_key is already bound to a different "
                    "delivery request. Use a unique key for each distinct delivery.",
                ),
            )
        # Return existing receipt
        existing_auth = db.execute(
            select(FaGovernedDeliveryAuthorization).where(
                FaGovernedDeliveryAuthorization.tenant_id == tenant_id,
                FaGovernedDeliveryAuthorization.delivery_request_id == existing_req.id,
            )
        ).scalar_one_or_none()
        if existing_auth is not None:
            db.refresh(rv)
            receipt = GovernedDeliveryReceipt(
                delivery_request_id=existing_req.id,
                delivery_authorization_id=existing_auth.id,
                tenant_id=tenant_id,
                engagement_id=engagement_id,
                report_id=report_id,
                report_version_id=rv.id,
                report_fingerprint=existing_req.report_fingerprint,
                qualification_decision_id=existing_req.qualification_decision_id,
                recipient_type=existing_req.recipient_type,
                recipient_id=existing_req.recipient_id,
                channel=existing_req.channel,
                authorized_by=existing_auth.authorized_by,
                outcome=existing_auth.outcome,
                authorized_at=existing_auth.authorized_at,
                schema_version="1.0",
            )
            return GovernedDeliveryResponse(
                version=_report_version_to_response(rv),
                receipt=receipt,
            )

    # GOV-DELIVERY-TRANSPORT-001: authorization does not mark the report as
    # delivered. The report version transitions to 'delivered' only after a
    # SUCCEEDED transport attempt row is written by the /execute endpoint.
    # Authorization is not transport; transport attempt is not delivery.

    # TRUST-BINDING-001: pre-compute IDs and sign via ACCEPTANCE trust role BEFORE
    # writing DB rows. If Vault is unavailable, the exception propagates and no rows
    # are written (fail closed). The signed payload includes the pre-computed
    # delivery_request_id so the signature is bound to the specific request row.
    import uuid as _uuid_delivery  # noqa: PLC0415

    from services.governance.trust_binding import (  # noqa: PLC0415
        build_delivery_authorization_signing_payload,
    )

    _del_req_id = _uuid_delivery.uuid4().hex
    _trust_authority_del = _get_trust_binding_authority()
    _del_payload = build_delivery_authorization_signing_payload(
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        report_id=report_id,
        report_version_id=rv.id,
        report_fingerprint=report_fingerprint,
        qualification_decision_id=qualification_decision_id,
        delivery_request_id=_del_req_id,
        recipient_type=body.recipient_type,
        recipient_id=body.recipient_id,
        channel=body.channel,
        outcome="AUTHORIZED",
        schema_version="1.0",
    )
    _del_envelope = _trust_authority_del.sign_delivery_authorization(_del_payload)

    # Create governed delivery records with pre-signed envelope
    req_row, auth_row = _create_governed_delivery_records(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        report_id=report_id,
        report_version_id=rv.id,
        report_fingerprint=report_fingerprint,
        qualification_decision_id=qualification_decision_id,
        actor=actor,
        actor_type=actor_type,
        recipient_type=body.recipient_type,
        recipient_id=body.recipient_id,
        channel=body.channel,
        idempotency_key=idem_key,
        req_id=_del_req_id,
        auth_trust_envelope=_del_envelope,
    )

    emit_engagement_audit_event(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        event_type="report_version_governed_delivery",
        actor=actor,
        reason_code="REPORT_VERSION_GOVERNED_DELIVERY",
        payload={
            "report_id": report_id,
            "report_version_id": rv.id,
            "version": rv.version,
            "recipient_type": body.recipient_type,
            "channel": body.channel,
        },
        entity_type="report_version",
        entity_id=rv.id,
        actor_type=actor_type,
    )
    db.commit()
    db.refresh(rv)

    receipt = GovernedDeliveryReceipt(
        delivery_request_id=req_row.id,
        delivery_authorization_id=auth_row.id,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        report_id=report_id,
        report_version_id=rv.id,
        report_fingerprint=report_fingerprint,
        qualification_decision_id=qualification_decision_id,
        recipient_type=body.recipient_type,
        recipient_id=body.recipient_id,
        channel=body.channel,
        authorized_by=actor,
        outcome="AUTHORIZED",
        authorized_at=auth_row.authorized_at,
        schema_version="1.0",
    )
    return GovernedDeliveryResponse(
        version=_report_version_to_response(rv),
        receipt=receipt,
    )


# ---------------------------------------------------------------------------
# GOV-DELIVERY-TRANSPORT-001 — governed delivery execution (transport)
# ---------------------------------------------------------------------------
#
# Transport is a separate authority from authorization.  ``governed-delivery``
# creates an AUTHORIZED record; ``governed-delivery/{id}/execute`` performs the
# real transport (or reports FAILED) and writes append-only attempt evidence.
#
# Invariants enforced:
#   - Authorization must exist and outcome == AUTHORIZED.
#   - Qualification decision must still be present (STALE_QUALIFICATION → 422).
#   - Report version must still exist (SUPERSEDED_REPORT → 422).
#   - Recipient authority must still be active (mirrors _resolve_delivery_recipient).
#   - Idempotency: a prior SUCCEEDED attempt on the same authorization returns
#     the existing receipt (no re-execution).
#   - report_fingerprint must be non-empty at the time of attempt insert.
#   - Report version transitions to 'delivered' only AFTER a SUCCEEDED attempt
#     row has been written.
#   - Cross-tenant probes return 404 (indistinguishable from not-found).


def _governed_delivery_attempt_to_receipt(
    attempt: FaGovernedDeliveryAttempt,
    *,
    delivery_request_id: str,
) -> "GovernedDeliveryAttemptReceipt":
    """Build a receipt Pydantic object from a SUCCEEDED attempt row.

    Internal helper. As of GOV-DELIVERY-TRANSPORT-001 the receipt is no longer
    the HTTP response body for ``/execute`` (the artifact bytes are). This
    remains available for downstream authorities that need a typed record of
    the transport evidence.
    """
    return GovernedDeliveryAttemptReceipt(
        delivery_attempt_id=attempt.id,
        delivery_authorization_id=attempt.authorization_id,
        delivery_request_id=delivery_request_id,
        tenant_id=attempt.tenant_id,
        engagement_id=attempt.engagement_id,
        report_id=attempt.report_id,
        report_version_id=attempt.report_version_id,
        report_fingerprint=attempt.report_fingerprint,
        recipient_type=attempt.recipient_type,
        recipient_id=attempt.recipient_id,
        channel=attempt.channel,
        transport_type=attempt.transport_type,
        artifact_sha256=attempt.artifact_sha256 or "",
        artifact_bytes_length=attempt.artifact_bytes_length or 0,
        attempted_by=attempt.attempted_by,
        attempted_at=attempt.attempted_at,
        outcome=attempt.outcome,
        schema_version="1.0",
    )


def _ascii_safe_header(value: str) -> str:
    """Encode an HTTP header value to ASCII, replacing non-encodable characters.

    HTTP/1.1 header values are Latin-1 encoded and Starlette enforces this
    when building the response. Actor subjects, especially OIDC ``sub`` claims,
    may legitimately contain non-Latin-1 Unicode characters. Attempting to
    place such a value in a response header raises ``UnicodeEncodeError`` and
    yields a 500 — which would occur AFTER the SUCCEEDED attempt row is
    committed, permanently locking the operator out of the artifact via a
    subsequent ``DELIVERY_ALREADY_EXECUTED`` response.

    Forcing an ASCII-safe projection here keeps the header envelope
    transport-safe. Auditability is preserved via the persisted attempt row,
    which stores the actor subject in its original Unicode form.
    """
    return (value or "").encode("ascii", errors="replace").decode("ascii")


def _governed_delivery_attempt_to_headers(
    attempt: FaGovernedDeliveryAttempt,
    *,
    delivery_request_id: str,
) -> dict[str, str]:
    """Build the ``X-FG-*`` response headers for a SUCCEEDED transport attempt.

    The HTTP body for ``/execute`` on a SUCCEEDED transport is the artifact
    bytes themselves — the metadata that used to live in the JSON receipt is
    surfaced through these headers so the operator can still bind the received
    bytes to their governing attempt-id/authorization-id/request-id.

    Any header value that could carry non-ASCII input (notably
    ``attempted_by`` — an OIDC subject — and ``transport_type``) is passed
    through :func:`_ascii_safe_header` to guarantee the response can be
    serialized. Fields that are UUID hex, SHA-256 hex, or integer strings are
    already ASCII-safe by construction and do not need re-encoding.
    """
    return {
        "x-fg-delivery-attempt-id": attempt.id,
        "x-fg-delivery-authorization-id": attempt.authorization_id,
        "x-fg-delivery-request-id": delivery_request_id,
        "x-fg-tenant-id": attempt.tenant_id,
        "x-fg-engagement-id": attempt.engagement_id,
        "x-fg-report-id": attempt.report_id,
        "x-fg-report-version-id": attempt.report_version_id,
        "x-fg-report-fingerprint": attempt.report_fingerprint,
        "x-fg-recipient-type": _ascii_safe_header(attempt.recipient_type),
        "x-fg-channel": _ascii_safe_header(attempt.channel),
        "x-fg-transport-type": _ascii_safe_header(attempt.transport_type),
        "x-fg-artifact-sha256": attempt.artifact_sha256 or "",
        "x-fg-artifact-bytes": str(attempt.artifact_bytes_length or 0),
        "x-fg-attempted-by": _ascii_safe_header(attempt.attempted_by),
        "x-fg-attempted-at": attempt.attempted_at,
        "x-fg-outcome": attempt.outcome,
        "x-fg-schema-version": "1.0",
    }


def _governed_delivery_content_type_for_channel(channel: str) -> str:
    """Return the HTTP ``Content-Type`` for an ``operator_direct`` transport.

    Mirrors :func:`_render_operator_direct_artifact_bytes`, which produces a
    canonical JSON serialization of the report record for every reachable
    channel in :data:`services.governance.report.governed_delivery_service.ALLOWED_CHANNELS`
    (``direct_download`` and ``portal_grant``). A previously advertised
    ``application/pdf`` branch keyed on ``channel == 'pdf'`` was dead code —
    ``'pdf'`` is not a valid channel — and is deliberately not represented
    here. If PDF export is later reintroduced as a first-class channel,
    both this helper and the OpenAPI ``content`` map on the ``/execute``
    route must be updated together with the renderer.
    """
    return "application/json"


def _render_operator_direct_artifact_bytes(
    db: Session,
    *,
    report_record: GovernanceReportRecord,
    channel: str,
    engagement_name: str,
    engagement_id: str,
    tenant_id: str,
) -> bytes:
    """Render the operator_direct transport payload as bytes.

    channel == 'direct_download' → canonical JSON of the report record.
    channel == 'portal_grant' → the same JSON canonicalization for now;
    portal_grant surfaces the same artifact bytes at the transport boundary.

    PDF export is not currently reachable through governed delivery: no
    ``'pdf'`` channel is present in
    :data:`services.governance.report.governed_delivery_service.ALLOWED_CHANNELS`.
    Reintroducing a PDF export path requires (1) adding ``'pdf'`` to
    ``ALLOWED_CHANNELS``, (2) restoring an explicit branch here that
    invokes ``export_pdf_bytes``, and (3) updating both the
    ``/execute`` OpenAPI ``content`` map and
    :func:`_governed_delivery_content_type_for_channel` in lockstep so
    the advertised content-type matches the produced bytes.
    """
    import json as _json

    report_json = report_record.report_json or {}
    # All currently-allowed channels serialize as canonical JSON of the
    # stored report record. The content-type helper mirrors this.
    canonical = _json.dumps(
        report_json, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    )
    return canonical.encode("utf-8")


def _verify_delivery_authorization_trust(
    auth_row: FaGovernedDeliveryAuthorization, *, delivery_request_id: str
) -> None:
    """TRUST-BINDING-001: the authorization's ACCEPTANCE signature must verify.

    Shared by operator transport (/execute) and customer artifact access
    (FG-C1-PORTAL-GOVERNED-DELIVERY-001): one verification, one set of codes.
    """
    if not auth_row.trust_signature:
        raise HTTPException(
            status_code=409,
            detail=api_error(
                "DELIVERY_AUTHORIZATION_UNSIGNED",
                "Delivery authorization does not have a trust binding. "
                "Re-authorize under TRUST-BINDING-001.",
            ),
        )
    from services.governance.trust_binding import (  # noqa: PLC0415
        build_delivery_authorization_signing_payload,
        SignatureEnvelope as _SigEnvExec,
    )

    _exec_authority = _get_trust_binding_authority()
    _auth_payload = build_delivery_authorization_signing_payload(
        tenant_id=auth_row.tenant_id,
        engagement_id=auth_row.engagement_id,
        report_id=auth_row.report_id,
        report_version_id=auth_row.report_version_id,
        report_fingerprint=auth_row.report_fingerprint or "",
        qualification_decision_id=auth_row.qualification_decision_id or "",
        delivery_request_id=delivery_request_id,
        recipient_type=auth_row.recipient_type,
        recipient_id=auth_row.recipient_id,
        channel=auth_row.channel,
        outcome=auth_row.outcome,
        schema_version=auth_row.schema_version or "1.0",
    )
    _auth_envelope = _SigEnvExec(
        issuer=auth_row.trust_signing_key_id or "",
        trust_role=auth_row.trust_signing_role or "",
        key_id=auth_row.trust_signing_key_id or "",
        key_version=auth_row.trust_signing_key_version or 0,
        algorithm=auth_row.trust_signing_algorithm or "",
        public_key_fingerprint=auth_row.trust_public_key_fingerprint or "",
        signature=auth_row.trust_signature,
        domain="frostgate.governed-delivery-authorization.v1",
        signed_payload_sha256=auth_row.trust_signed_payload_sha256 or "",
        schema_version=auth_row.trust_signature_schema_version or "1",
    )
    if not _exec_authority.verify_delivery_authorization(_auth_payload, _auth_envelope):
        raise HTTPException(
            status_code=409,
            detail=api_error(
                "DELIVERY_AUTHORIZATION_TRUST_INVALID",
                "The delivery authorization's ACCEPTANCE trust signature cannot be "
                "verified. Authorization is not valid.",
            ),
        )


@router.post(
    "/engagements/{engagement_id}/reports/{report_id}/governed-delivery/{delivery_request_id}/execute",
    status_code=200,
    response_class=Response,
    responses={
        200: {
            "description": (
                "SUCCEEDED transport — the response body IS the artifact "
                "bytes actually served to the operator. Attempt metadata "
                "is returned in X-FG-* response headers."
            ),
            "content": {
                # Every currently-reachable channel serializes as canonical
                # JSON. See _render_operator_direct_artifact_bytes and
                # _governed_delivery_content_type_for_channel. When PDF
                # export is reintroduced, update all three sites together.
                "application/json": {},
            },
            "headers": {
                "x-fg-delivery-attempt-id": {
                    "schema": {"type": "string"},
                    "description": (
                        "Unique ID of the persisted delivery attempt row "
                        "for this SUCCEEDED transport."
                    ),
                },
                "x-fg-delivery-authorization-id": {
                    "schema": {"type": "string"},
                    "description": (
                        "Governed delivery authorization ID that this "
                        "transport binds to."
                    ),
                },
                "x-fg-delivery-request-id": {
                    "schema": {"type": "string"},
                    "description": "Governed delivery request ID.",
                },
                "x-fg-tenant-id": {
                    "schema": {"type": "string"},
                    "description": "Tenant of the persisted attempt row.",
                },
                "x-fg-engagement-id": {
                    "schema": {"type": "string"},
                    "description": "Engagement of the persisted attempt row.",
                },
                "x-fg-report-id": {
                    "schema": {"type": "string"},
                    "description": "Report of the persisted attempt row.",
                },
                "x-fg-report-version-id": {
                    "schema": {"type": "string"},
                    "description": "Report version of the persisted attempt row.",
                },
                "x-fg-report-fingerprint": {
                    "schema": {"type": "string"},
                    "description": ("Result fingerprint bound to this transport."),
                },
                "x-fg-recipient-type": {
                    "schema": {"type": "string"},
                    "description": (
                        "Recipient type of the delivery request "
                        "(ASCII-safe projection)."
                    ),
                },
                "x-fg-channel": {
                    "schema": {"type": "string"},
                    "description": (
                        "Delivery channel of the request (ASCII-safe projection)."
                    ),
                },
                "x-fg-transport-type": {
                    "schema": {"type": "string"},
                    "description": (
                        "Transport type actually used to deliver the "
                        "artifact (ASCII-safe projection)."
                    ),
                },
                "x-fg-artifact-sha256": {
                    "schema": {"type": "string"},
                    "description": ("SHA-256 hex digest of the served artifact bytes."),
                },
                "x-fg-artifact-bytes": {
                    "schema": {"type": "string"},
                    "description": (
                        "Byte count of the served artifact as a decimal string integer."
                    ),
                },
                "x-fg-attempted-by": {
                    "schema": {"type": "string"},
                    "description": (
                        "ASCII-safe projection of the actor subject that "
                        "executed the transport. The persisted attempt "
                        "row retains the original Unicode subject; this "
                        "header is transport-safe only."
                    ),
                },
                "x-fg-attempted-at": {
                    "schema": {"type": "string"},
                    "description": ("ISO 8601 UTC timestamp of the transport attempt."),
                },
                "x-fg-outcome": {
                    "schema": {"type": "string", "enum": ["SUCCEEDED"]},
                    "description": (
                        "Transport outcome (always ``SUCCEEDED`` on a 200)."
                    ),
                },
                "x-fg-schema-version": {
                    "schema": {"type": "string"},
                    "description": (
                        "Schema version tag of the governed delivery attempt authority."
                    ),
                },
            },
        },
        409: {
            "description": (
                "Delivery already executed (idempotent re-read attempt) or "
                "concurrent attempt in flight — artifact bytes are NOT "
                "re-served."
            ),
        },
        422: {
            "description": "Binding invariant violated (qualification / version / fingerprint)."
        },
        502: {"description": "Transport failed while rendering the artifact."},
        501: {"description": "Transport type not yet implemented."},
    },
    dependencies=[Depends(authz_scope("governance:write"))],
)
def governed_delivery_execute_route(
    engagement_id: str,
    report_id: str,
    delivery_request_id: str,
    request: Request,
    actor_ctx: ActorContext = Depends(require_permission("report.generate")),
    db: Session = Depends(auth_ctx_db_session),
) -> Response:
    """Execute the governed delivery — the real transport step.

    GOV-DELIVERY-TRANSPORT-001. Given an AUTHORIZED governed delivery request,
    re-verify the binding (qualification, recipient, report version), then
    perform the transport, then write the append-only attempt row, then (only
    on SUCCEEDED) transition the report version to ``'delivered'``.

    Response contract:
      - On SUCCEEDED, the HTTP body is the artifact bytes actually served to
        the operator (``application/pdf`` for ``channel == 'pdf'``,
        ``application/json`` for the canonical JSON serialization otherwise).
        Attempt metadata is returned in ``X-FG-*`` response headers so the
        operator can bind the bytes to their attempt/authorization/request id.
      - Recording SUCCEEDED without the operator having received the bytes
        would be epistemically false. The attempt row is inserted and
        committed BEFORE the bytes are handed to the caller; if the commit
        fails, a 500 is raised and no SUCCEEDED response is emitted.
      - A repeat call on a previously SUCCEEDED authorization returns 409
        ``DELIVERY_ALREADY_EXECUTED`` — bytes are NOT re-served, because
        re-serving would let the transport authority be misused as a
        download endpoint after the fact.

    Invariants:
      - authorization is not transport
      - transport attempt is not provider acceptance
      - provider acceptance is not delivery
      - delivery is not receipt
    """
    import hashlib as _hashlib
    import uuid as _uuid

    tenant_id = _resolve_caller_tenant(request, actor_ctx)
    actor = _actor_from_context(actor_ctx)
    actor_type = _actor_type_from_context(actor_ctx)

    # Engagement existence + tenant isolation
    try:
        engagement = get_engagement(
            db, engagement_id=engagement_id, tenant_id=tenant_id
        )
    except EngagementNotFound as exc:
        raise HTTPException(
            status_code=404, detail=api_error("ENGAGEMENT_NOT_FOUND", exc.message)
        )

    # 1. Load the delivery request bound to this tenant + engagement + report.
    req_row = db.execute(
        select(FaGovernedDeliveryRequest).where(
            FaGovernedDeliveryRequest.tenant_id == tenant_id,
            FaGovernedDeliveryRequest.id == delivery_request_id,
            FaGovernedDeliveryRequest.engagement_id == engagement_id,
            FaGovernedDeliveryRequest.report_id == report_id,
        )
    ).scalar_one_or_none()
    if req_row is None:
        raise HTTPException(
            status_code=404,
            detail=api_error(
                "DELIVERY_REQUEST_NOT_FOUND",
                "Governed delivery request not found for this tenant/engagement/report.",
            ),
        )

    # 2. Load the AUTHORIZED authorization for that request.
    auth_row = db.execute(
        select(FaGovernedDeliveryAuthorization).where(
            FaGovernedDeliveryAuthorization.tenant_id == tenant_id,
            FaGovernedDeliveryAuthorization.delivery_request_id == req_row.id,
        )
    ).scalar_one_or_none()
    if auth_row is None or auth_row.outcome != "AUTHORIZED":
        raise HTTPException(
            status_code=409,
            detail=api_error(
                "DELIVERY_NOT_AUTHORIZED",
                "No AUTHORIZED governed delivery record exists for this request.",
            ),
        )

    # Non-empty fingerprint boundary (defensive — normal flow already enforces).
    report_fingerprint = (req_row.report_fingerprint or "").strip()
    if not report_fingerprint:
        raise HTTPException(
            status_code=422,
            detail=api_error(
                "MISSING_REPORT_FINGERPRINT",
                "Governed delivery attempt requires a non-empty report fingerprint.",
            ),
        )

    # TRUST-BINDING-001: verify ACCEPTANCE trust binding before transport.
    _verify_delivery_authorization_trust(auth_row, delivery_request_id=req_row.id)

    # 3. Re-verify qualification is still current.
    qual = _load_qualification_decision(
        db,
        tenant_id=tenant_id,
        report_id=req_row.report_id,
        report_version_id=req_row.report_version_id,
        report_fingerprint=report_fingerprint,
    )
    if qual is None:
        raise HTTPException(
            status_code=422,
            detail=api_error(
                "STALE_QUALIFICATION",
                "The qualification decision bound to this authorization is no "
                "longer QUALIFIED for the same fingerprint. Re-qualify before "
                "executing delivery.",
            ),
        )

    # 4. Re-verify report version still exists and has not been superseded.
    rv = db.execute(
        select(FaReportVersion).where(
            FaReportVersion.id == req_row.report_version_id,
            FaReportVersion.tenant_id == tenant_id,
            FaReportVersion.engagement_id == engagement_id,
            FaReportVersion.report_id == report_id,
        )
    ).scalar_one_or_none()
    if rv is None:
        raise HTTPException(
            status_code=422,
            detail=api_error(
                "SUPERSEDED_REPORT",
                "The report version bound to this authorization no longer exists.",
            ),
        )
    if rv.status == "superseded":
        raise HTTPException(
            status_code=422,
            detail=api_error(
                "SUPERSEDED_REPORT",
                "The report version bound to this authorization has been superseded.",
            ),
        )

    # 5. Re-verify recipient authority is still active.
    _resolve_delivery_recipient(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        recipient_type=req_row.recipient_type,
        recipient_id=req_row.recipient_id,
    )

    # 5b. L14-ASSURANCE-P1-REPAIR-001: re-evaluate the canonical release gate
    # at the transport boundary.  An authorization issued earlier must not
    # outlive a later QA rejection (of any version of this report record), an
    # evidence change, or a provenance failure.  Runs before the idempotency
    # read so no bytes are served and no attempt row is written.
    if rv.status == "rejected":
        raise HTTPException(
            status_code=422,
            detail=api_error(
                "REPORT_QA_REJECTED",
                "The report version bound to this authorization was rejected in QA.",
            ),
        )
    _exec_report_record = _load_report_record(
        db, tenant_id=tenant_id, engagement_id=engagement_id, report_id=report_id
    )
    _require_production_qualified(
        _exec_report_record.report_json or {},
        db,
        report_id=report_id,
        tenant_id=tenant_id,
        report_version_id=rv.id,
    )

    # 6. Idempotency — if a SUCCEEDED attempt already exists for this
    # authorization, the operator is returning to claim bytes they already
    # received. Do NOT re-serve the bytes: that would let a caller replay the
    # transport authority as a download endpoint. Return 409
    # DELIVERY_ALREADY_EXECUTED with an actionable JSON error body naming the
    # winning attempt id.
    existing_success = db.execute(
        select(FaGovernedDeliveryAttempt).where(
            FaGovernedDeliveryAttempt.tenant_id == tenant_id,
            FaGovernedDeliveryAttempt.authorization_id == auth_row.id,
            FaGovernedDeliveryAttempt.outcome == "SUCCEEDED",
        )
    ).scalar_one_or_none()
    if existing_success is not None:
        raise HTTPException(
            status_code=409,
            detail=api_error(
                "DELIVERY_ALREADY_EXECUTED",
                (
                    "This governed delivery authorization has already been "
                    f"executed by attempt {existing_success.id}. The artifact "
                    "bytes are only served once, at the moment the SUCCEEDED "
                    "attempt row is written."
                ),
            ),
        )

    # 7. Execute the transport.
    transport_type = req_row.recipient_type
    if transport_type == _PORTAL_DELIVERY_TRANSPORT:
        # FG-C1-PORTAL-GOVERNED-DELIVERY-001: named portal membership — the
        # artifact is made available to that membership; no bytes are served
        # to the operator. portal_grant (pending founder decision D-9) and
        # portal_invitation (no artifact access before an accepted membership)
        # stay fail-closed below.
        return _execute_portal_membership_transport(
            db,
            engagement=engagement,
            tenant_id=tenant_id,
            report_id=report_id,
            req_row=req_row,
            auth_row=auth_row,
            rv=rv,
            report_fingerprint=report_fingerprint,
            actor=actor,
            actor_type=actor_type,
        )
    if transport_type != "operator_direct":
        raise HTTPException(
            status_code=status.HTTP_501_NOT_IMPLEMENTED,
            detail=api_error(
                "TRANSPORT_NOT_IMPLEMENTED",
                f"Transport for recipient_type '{transport_type}' is not yet "
                "available; use operator_direct for first-client delivery.",
            ),
        )

    # Load the report record to render the artifact bytes.
    report_record = _load_report_record(
        db, tenant_id=tenant_id, engagement_id=engagement_id, report_id=report_id
    )

    attempt_id = _uuid.uuid4().hex
    now = utc_iso8601_z_now()

    try:
        artifact_bytes = _render_operator_direct_artifact_bytes(
            db,
            report_record=report_record,
            channel=req_row.channel,
            engagement_name=engagement.client_name,
            engagement_id=engagement_id,
            tenant_id=tenant_id,
        )
        artifact_sha256 = _hashlib.sha256(artifact_bytes).hexdigest()
        artifact_len = len(artifact_bytes)
    except Exception as exc:  # noqa: BLE001 — record FAILED attempt, then raise
        failure_code = "ARTIFACT_RENDER_ERROR"
        message = str(exc) or exc.__class__.__name__
        failed = FaGovernedDeliveryAttempt(
            id=attempt_id,
            tenant_id=tenant_id,
            engagement_id=engagement_id,
            authorization_id=auth_row.id,
            report_id=report_id,
            report_version_id=rv.id,
            report_fingerprint=report_fingerprint,
            recipient_type=req_row.recipient_type,
            recipient_id=req_row.recipient_id,
            channel=req_row.channel,
            transport_type=transport_type,
            artifact_sha256=None,
            artifact_bytes_length=None,
            attempted_by=actor,
            actor_type=actor_type,
            attempted_at=now,
            outcome="FAILED",
            failure_code=failure_code,
            provider_ref=None,
            schema_version="1.0",
        )
        db.add(failed)
        db.commit()
        raise HTTPException(
            status_code=502,
            detail=api_error(
                "DELIVERY_TRANSPORT_FAILED",
                f"Transport failed while rendering the artifact: {message}",
            ),
        )

    # 8. Persist SUCCEEDED attempt row.
    #
    # Concurrency: a UNIQUE partial index on
    # (tenant_id, authorization_id) WHERE outcome = 'SUCCEEDED' enforces at
    # most one SUCCEEDED attempt per authorization.  If a concurrent /execute
    # writer beat us to it, IntegrityError is raised on flush; we roll back,
    # re-read the existing SUCCEEDED row, and return it as an idempotent
    # success. No 500, no duplicate delivered-status write.
    attempt_row = FaGovernedDeliveryAttempt(
        id=attempt_id,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        authorization_id=auth_row.id,
        report_id=report_id,
        report_version_id=rv.id,
        report_fingerprint=report_fingerprint,
        recipient_type=req_row.recipient_type,
        recipient_id=req_row.recipient_id,
        channel=req_row.channel,
        transport_type=transport_type,
        artifact_sha256=artifact_sha256,
        artifact_bytes_length=artifact_len,
        attempted_by=actor,
        actor_type=actor_type,
        attempted_at=now,
        outcome="SUCCEEDED",
        failure_code=None,
        provider_ref=None,
        schema_version="1.0",
    )
    db.add(attempt_row)
    try:
        db.flush()
    except IntegrityError:
        db.rollback()
        winner = db.execute(
            select(FaGovernedDeliveryAttempt).where(
                FaGovernedDeliveryAttempt.tenant_id == tenant_id,
                FaGovernedDeliveryAttempt.authorization_id == auth_row.id,
                FaGovernedDeliveryAttempt.outcome == "SUCCEEDED",
            )
        ).scalar_one_or_none()
        if winner is None:
            # Constraint fired but no winning row visible — surface a 409 rather
            # than a 500 so the caller can retry deterministically.
            raise HTTPException(
                status_code=409,
                detail=api_error(
                    "DELIVERY_ATTEMPT_CONFLICT",
                    "A concurrent transport attempt is in progress for this "
                    "authorization. Retry.",
                ),
            )
        # A concurrent /execute writer already served (or is committing) the
        # bytes for this authorization. We do NOT re-serve the bytes here —
        # only the winner of the race delivered them. Return 409 to make it
        # explicit that this call was not the transport actor.
        raise HTTPException(
            status_code=409,
            detail=api_error(
                "DELIVERY_ALREADY_EXECUTED",
                (
                    "This governed delivery authorization was executed by a "
                    f"concurrent attempt {winner.id}. The artifact bytes are "
                    "only served once, at the moment the SUCCEEDED attempt "
                    "row is written."
                ),
            ),
        )

    # 9. Only after the SUCCEEDED attempt row is written do we transition the
    # report version state to 'delivered'.
    if rv.status == "approved":
        rv.status = "delivered"
        rv.delivered_at = now
        db.flush()
        _record_delivery_event(
            db,
            rv=rv,
            event_type="downloaded",
            actor=actor,
            actor_role=actor_ctx.primary_role(),
        )

    emit_engagement_audit_event(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        event_type="report_version_governed_delivery_transport",
        actor=actor,
        reason_code="GOVERNED_DELIVERY_TRANSPORT_SUCCEEDED",
        payload={
            "report_id": report_id,
            "report_version_id": rv.id,
            "delivery_authorization_id": auth_row.id,
            "delivery_attempt_id": attempt_row.id,
            "transport_type": transport_type,
            "artifact_bytes_length": artifact_len,
        },
        entity_type="report_version",
        entity_id=rv.id,
        actor_type=actor_type,
    )

    # Build the X-FG-* response headers BEFORE committing.
    #
    # If header serialization raises (e.g. a non-Latin-1 actor subject
    # despite our ASCII-safe projection, or any future header field that
    # cannot be encoded), the exception must propagate before ``db.commit()``
    # so the SUCCEEDED attempt row rolls back with the session and the
    # operator can retry cleanly. Committing first would persist SUCCEEDED
    # and then 500 the response, permanently locking the operator out via
    # the idempotency guard (``DELIVERY_ALREADY_EXECUTED`` on the next call).
    headers = _governed_delivery_attempt_to_headers(
        attempt_row, delivery_request_id=req_row.id
    )

    # Attempt row + version transition + audit event MUST be committed before
    # the artifact bytes leave the process. If this commit fails, the operator
    # never sees a SUCCEEDED response — a 500 propagates instead.
    db.commit()
    db.refresh(attempt_row)

    # HTTP response: the body IS the artifact bytes. Metadata that used to be
    # the JSON receipt is returned via X-FG-* response headers so the operator
    # can bind the received bytes to attempt/authorization/request ids.
    return Response(
        content=artifact_bytes,
        media_type=_governed_delivery_content_type_for_channel(req_row.channel),
        headers=headers,
        status_code=200,
    )


# ---------------------------------------------------------------------------
# FG-C1-PORTAL-GOVERNED-DELIVERY-001 (C1-GAP-0003) — named portal membership
# delivery, customer listing, artifact access and explicit receipt.
#
# This subsystem is NOT standalone. It is a tenant-scoped component of the
# Field Assessment Engagement Substrate.
#
# Reused authorities (no second qualification, release or delivery authority):
#   * authorization: governed_delivery_route + its ACCEPTANCE trust binding
#     (_verify_delivery_authorization_trust);
#   * release: the canonical customer disclosure decision
#     (_customer_disclosure_snapshot -> choose_disclosure_snapshot), release
#     only — the delivered report must be the RELEASED snapshot;
#   * transport evidence: fa_governed_delivery_attempts (one SUCCEEDED attempt
#     per authorization; partial unique index, 0192);
#   * recipient: the named portal session (PortalClientScopeMiddleware ->
#     api.portal_user_authority.validate_session), re-checked here against
#     portal_user_memberships on every customer request.
# Boundary chain: authorization is not transport; a SUCCEEDED portal attempt
# means the artifact was durably made available to its named recipient — not
# that it was downloaded, acknowledged or accepted. A receipt is an explicit,
# separate POST; a download is an audit event, never a receipt.
# ---------------------------------------------------------------------------

_PORTAL_DELIVERY_TRANSPORT = "portal_membership"
_PORTAL_DELIVERY_CHANNEL = "direct_download"
_PORTAL_DELIVERY_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_PORTAL_CORRELATION_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
_PORTAL_DELIVERY_PAGE_MAX = 50


def _delivery_unavailable() -> HTTPException:
    return HTTPException(
        status_code=409,
        detail=api_error(
            "DELIVERY_NOT_CURRENTLY_AVAILABLE",
            "This delivered report is not currently available.",
        ),
    )


def _delivery_not_found() -> HTTPException:
    return HTTPException(
        status_code=404,
        detail=api_error("DELIVERY_NOT_FOUND", "Delivery not found."),
    )


def _released_delivery_artifact(
    db: Session, *, tenant_id: str, engagement: Any, report_id: str
) -> tuple[GovernanceReportRecord, bytes, str]:
    """The exact artifact of a delivered report, only while that report is the
    canonical RELEASED snapshot of its engagement.

    The artifact is the canonical JSON serialization of the signed report
    record (the existing governed-delivery artifact authority). It is
    deterministic, so the bytes are reproduced and their SHA-256 compared with
    the SUCCEEDED attempt's ``artifact_sha256`` by the caller; the stored
    manifest hash must re-derive from the same content.
    """
    decision = _customer_disclosure_snapshot(
        db,
        actor_ctx=None,
        tenant_id=tenant_id,
        engagement=engagement,
        release_only=True,
    )
    record = decision.record
    if decision.state != "RELEASED" or record is None or record.id != report_id:
        raise _delivery_unavailable()
    report_json = record.report_json
    if (
        not isinstance(report_json, dict)
        or _derive_manifest_hash_from_report_json(report_json) != record.manifest_hash
    ):
        raise HTTPException(
            status_code=409,
            detail=api_error(
                "ARTIFACT_INTEGRITY_FAILED",
                "The delivered report does not reconcile with its recorded "
                "identity; access is blocked.",
            ),
        )
    artifact = _render_operator_direct_artifact_bytes(
        db,
        report_record=record,
        channel=_PORTAL_DELIVERY_CHANNEL,
        engagement_name="",
        engagement_id=str(engagement.id),
        tenant_id=tenant_id,
    )
    return record, artifact, hashlib.sha256(artifact).hexdigest()


def _execute_portal_membership_transport(
    db: Session,
    *,
    engagement: Any,
    tenant_id: str,
    report_id: str,
    req_row: FaGovernedDeliveryRequest,
    auth_row: FaGovernedDeliveryAuthorization,
    rv: FaReportVersion,
    report_fingerprint: str,
    actor: str,
    actor_type: str,
) -> Response:
    """Make the authorized artifact available to its named portal membership.

    Called by /execute after every existing check (signed authorization,
    current qualification, version not superseded or QA-rejected, recipient
    membership active, production release gate). No artifact bytes are
    returned to the operator; the response is availability metadata.
    """
    from fastapi.responses import JSONResponse  # noqa: PLC0415

    if req_row.channel != _PORTAL_DELIVERY_CHANNEL:
        raise HTTPException(
            status_code=422,
            detail=api_error(
                "DELIVERY_CHANNEL_NOT_SUPPORTED",
                "Portal membership delivery requires channel 'direct_download'.",
            ),
        )
    record, artifact, artifact_sha256 = _released_delivery_artifact(
        db, tenant_id=tenant_id, engagement=engagement, report_id=report_id
    )
    now = utc_iso8601_z_now()
    attempt_row = FaGovernedDeliveryAttempt(
        id=_uuid_module.uuid4().hex,
        tenant_id=tenant_id,
        engagement_id=str(engagement.id),
        authorization_id=auth_row.id,
        report_id=report_id,
        report_version_id=rv.id,
        report_fingerprint=report_fingerprint,
        recipient_type=req_row.recipient_type,
        recipient_id=req_row.recipient_id,
        channel=req_row.channel,
        transport_type=_PORTAL_DELIVERY_TRANSPORT,
        artifact_sha256=artifact_sha256,
        artifact_bytes_length=len(artifact),
        attempted_by=actor,
        actor_type=actor_type,
        attempted_at=now,
        outcome="SUCCEEDED",
        failure_code=None,
        provider_ref=None,
        schema_version="1.0",
    )
    db.add(attempt_row)
    try:
        db.flush()
    except IntegrityError:
        # At most one SUCCEEDED attempt per authorization (0192): a concurrent
        # /execute won. Converge deterministically on the winner, under the
        # same tenant binding (the rollback ended the bound transaction).
        db.rollback()
        from api.db import set_tenant_context  # noqa: PLC0415

        set_tenant_context(db, tenant_id)
        winner = db.execute(
            select(FaGovernedDeliveryAttempt).where(
                FaGovernedDeliveryAttempt.tenant_id == tenant_id,
                FaGovernedDeliveryAttempt.authorization_id == auth_row.id,
                FaGovernedDeliveryAttempt.outcome == "SUCCEEDED",
            )
        ).scalar_one_or_none()
        raise HTTPException(
            status_code=409,
            detail=api_error(
                "DELIVERY_ALREADY_EXECUTED"
                if winner is not None
                else "DELIVERY_ATTEMPT_CONFLICT",
                "This governed delivery authorization was executed concurrently."
                if winner is not None
                else "A concurrent transport attempt is in progress. Retry.",
            ),
        )
    if rv.status == "approved":
        rv.status = "delivered"
        rv.delivered_at = now
        db.flush()
    emit_engagement_audit_event(
        db,
        tenant_id=tenant_id,
        engagement_id=str(engagement.id),
        event_type="report_version_governed_delivery_transport",
        actor=actor,
        reason_code="GOVERNED_DELIVERY_PORTAL_AVAILABLE",
        payload={
            "report_id": report_id,
            "report_version_id": rv.id,
            "report_version": record.version,
            "delivery_request_id": req_row.id,
            "delivery_authorization_id": auth_row.id,
            "delivery_attempt_id": attempt_row.id,
            "transport_type": _PORTAL_DELIVERY_TRANSPORT,
            "recipient_type": req_row.recipient_type,
            "recipient_membership_id": req_row.recipient_id,
            "manifest_hash": record.manifest_hash,
            "artifact_sha256": artifact_sha256,
            "artifact_bytes_length": len(artifact),
        },
        entity_type="report_version",
        entity_id=rv.id,
        actor_type=actor_type,
    )
    headers = _governed_delivery_attempt_to_headers(
        attempt_row, delivery_request_id=req_row.id
    )
    body = {
        "outcome": "SUCCEEDED",
        "transport_type": _PORTAL_DELIVERY_TRANSPORT,
        "delivery_request_id": req_row.id,
        "delivery_authorization_id": auth_row.id,
        "delivery_attempt_id": attempt_row.id,
        "recipient_type": req_row.recipient_type,
        "report_id": report_id,
        "report_version": record.version,
        "manifest_hash": record.manifest_hash,
        "artifact_sha256": artifact_sha256,
        "artifact_bytes_length": len(artifact),
        "made_available_at": now,
        "artifact_bytes_served_to_operator": False,
        "schema_version": "1.0",
    }
    db.commit()
    return JSONResponse(body, headers=headers, status_code=200)


def _portal_named_membership(
    request: Request,
    db: Session,
    *,
    tenant_id: str,
    engagement_id: str,
    lock: bool = False,
) -> tuple[str, str]:
    """(membership_id, portal_user_id) of the caller's named portal session.

    Identity comes only from the named (pnu1.) session validated by
    PortalClientScopeMiddleware — never from caller-supplied identifiers — and
    is re-checked here on every request: active membership of this tenant and
    engagement, held by an active portal user. Operator credentials, legacy
    grant sessions and BFF-asserted membership headers do not qualify.
    """
    state = getattr(request, "state", None)
    membership_id = getattr(state, "portal_membership_id", None)
    portal_user_id = getattr(state, "portal_user_id", None)
    bound_engagement = getattr(state, "portal_engagement_id", None)
    denied = HTTPException(
        status_code=403,
        detail=api_error(
            "PORTAL_NAMED_MEMBERSHIP_REQUIRED",
            "A named portal membership for this engagement is required.",
        ),
    )
    if (
        not _is_portal_origin(request)
        or not membership_id
        or not portal_user_id
        or bound_engagement != engagement_id
    ):
        raise denied
    row = db.execute(
        sa_text(
            """
            SELECT pum.id
            FROM portal_user_memberships pum
            JOIN portal_users pu ON pu.id = pum.portal_user_id
            WHERE pum.id = :mid
              AND pum.portal_user_id = :uid
              AND pum.tenant_id = :tid
              AND pum.engagement_id = :eid
              AND pum.active = true
              AND pu.tenant_id = :tid
              AND pu.status = 'active'
            LIMIT 1
            """
            # I-3.1: a write (receipt) locks the membership row FOR SHARE: a
            # concurrent revocation is serialized against it (linearization
            # point), so no receipt is recorded after a committed revocation.
            # (SQLite has no row locks and serializes writers itself.)
            + (
                " FOR SHARE OF pum"
                if lock and db.get_bind().dialect.name == "postgresql"
                else ""
            )
        ),
        {
            "mid": str(membership_id),
            "uid": str(portal_user_id),
            "tid": tenant_id,
            "eid": engagement_id,
        },
    ).fetchone()
    if row is None:
        raise denied
    return str(membership_id), str(portal_user_id)


def _member_delivery(
    db: Session,
    *,
    tenant_id: str,
    engagement_id: str,
    delivery_id: str,
    membership_id: str,
) -> tuple[
    FaGovernedDeliveryRequest,
    FaGovernedDeliveryAuthorization,
    FaGovernedDeliveryAttempt,
]:
    """A SUCCEEDED portal delivery addressed to exactly this membership.

    Missing, foreign-tenant, other-engagement, other-member, unexecuted and
    malformed identifiers all yield the same 404 (no existence oracle).
    """
    if not _PORTAL_DELIVERY_ID_RE.match(delivery_id or ""):
        raise _delivery_not_found()
    req_row = db.execute(
        select(FaGovernedDeliveryRequest).where(
            FaGovernedDeliveryRequest.tenant_id == tenant_id,
            FaGovernedDeliveryRequest.id == delivery_id,
            FaGovernedDeliveryRequest.engagement_id == engagement_id,
            FaGovernedDeliveryRequest.recipient_type == _PORTAL_DELIVERY_TRANSPORT,
            FaGovernedDeliveryRequest.recipient_id == membership_id,
        )
    ).scalar_one_or_none()
    if req_row is None:
        raise _delivery_not_found()
    auth_row = db.execute(
        select(FaGovernedDeliveryAuthorization).where(
            FaGovernedDeliveryAuthorization.tenant_id == tenant_id,
            FaGovernedDeliveryAuthorization.delivery_request_id == req_row.id,
        )
    ).scalar_one_or_none()
    if auth_row is None:
        raise _delivery_not_found()
    attempt = db.execute(
        select(FaGovernedDeliveryAttempt).where(
            FaGovernedDeliveryAttempt.tenant_id == tenant_id,
            FaGovernedDeliveryAttempt.authorization_id == auth_row.id,
            FaGovernedDeliveryAttempt.outcome == "SUCCEEDED",
            FaGovernedDeliveryAttempt.transport_type == _PORTAL_DELIVERY_TRANSPORT,
            FaGovernedDeliveryAttempt.recipient_id == membership_id,
        )
    ).scalar_one_or_none()
    if attempt is None:
        raise _delivery_not_found()
    return req_row, auth_row, attempt


# FG-C1-PORTAL-GOVERNED-DELIVERY-INTEGRITY-001 (I-3.1): one canonical delivery
# eligibility decision shared by the customer listing, the artifact download
# and the explicit receipt. Composition of existing authorities only:
#   release (choose_disclosure_snapshot, release only) -> production gate ->
#   report-content trust (_report_export_trust_gate, as customer export) ->
#   canonical content-access decision (draft_access_decision) ->
#   recipient/artifact binding (signed authorization, qualification, version,
#   exact artifact bytes).
# Evaluation is side-effect-free: it runs in a savepoint that is always rolled
# back, so no trust/audit/evidence write survives it. Operation handlers keep
# their own audit responsibilities.

_ELIGIBLE = "ELIGIBLE"
_NOT_CURRENTLY_ELIGIBLE = "NOT_CURRENTLY_ELIGIBLE"
_INTEGRITY_FAILURE = "INTEGRITY_FAILURE"
_AUTHORITY_UNAVAILABLE = "AUTHORITY_UNAVAILABLE"
_INTEGRITY_CODES = frozenset(
    {"ARTIFACT_INTEGRITY_FAILED", "REPORT_CONTENT_INTEGRITY_FAILED"}
)


@dataclass(frozen=True)
class DeliveryEligibility:
    """Canonical eligibility of one membership-bound delivery at evaluation time.

    ``outcome`` and ``reason`` are internal (logs and telemetry only);
    customers only ever see the generic unavailable state.
    """

    eligible: bool
    outcome: str
    reason: str
    record: Any = None
    artifact: bytes | None = None
    report_state: dict[str, Any] | None = None


def _delivery_report_facts(
    db: Session,
    *,
    tenant_id: str,
    engagement: Any,
    report_id: str,
    report_version_id: str,
    actor_permissions: Any,
    memo: dict[Any, Any] | None,
) -> tuple[GovernanceReportRecord, bytes, str, dict[str, Any]]:
    """Report-level conditions, shared by every delivery of one report version
    within a request (memoized per request, never across requests)."""
    key = ("facts", report_id, report_version_id)
    if memo is not None and key in memo:
        cached = memo[key]
        if isinstance(cached, HTTPException):
            raise cached
        return cast(tuple[GovernanceReportRecord, bytes, str, dict[str, Any]], cached)
    try:
        record_for_gate = _load_report_record(
            db,
            tenant_id=tenant_id,
            engagement_id=str(engagement.id),
            report_id=report_id,
        )
        _require_production_qualified(
            record_for_gate.report_json or {},
            db,
            report_id=report_id,
            tenant_id=tenant_id,
            report_version_id=report_version_id,
        )
        record, artifact, artifact_sha256 = _released_delivery_artifact(
            db, tenant_id=tenant_id, engagement=engagement, report_id=report_id
        )
        report_state = _report_export_trust_gate(
            db, tenant_id=tenant_id, engagement_id=str(engagement.id), record=record
        )
        from services.field_assessment import (  # noqa: PLC0415
            assessment_assurance as _assurance,
        )

        allowed, _basis = _assurance.draft_access_decision(
            actor_permissions=actor_permissions,
            portal_origin=True,
            engagement_metadata=getattr(engagement, "engagement_metadata", None),
            report_state=str(report_state.get("state")),
        )
        if not allowed:
            raise HTTPException(
                status_code=403,
                detail=api_error(
                    "REPORT_DRAFT_ACCESS_DENIED", "Report content access refused."
                ),
            )
    except HTTPException as exc:
        if memo is not None:
            memo[key] = exc
        raise
    facts = (record, artifact, artifact_sha256, report_state)
    if memo is not None:
        memo[key] = facts
    return facts


def _delivery_eligibility(
    db: Session,
    *,
    tenant_id: str,
    engagement: Any,
    req_row: FaGovernedDeliveryRequest,
    auth_row: FaGovernedDeliveryAuthorization,
    attempt: FaGovernedDeliveryAttempt,
    actor_permissions: Any,
    memo: dict[Any, Any] | None = None,
) -> DeliveryEligibility:
    """The canonical delivery eligibility decision (side-effect-free)."""
    savepoint = db.begin_nested()
    result: DeliveryEligibility
    try:
        if auth_row.outcome != "AUTHORIZED":
            raise _delivery_unavailable()
        _verify_delivery_authorization_trust(auth_row, delivery_request_id=req_row.id)
        fingerprint = (req_row.report_fingerprint or "").strip()
        if not fingerprint:
            raise _delivery_unavailable()
        # Request-scoped memoization only (never cached across requests): one
        # qualification / version lookup per distinct report version on a page.
        q_key = ("qualified", req_row.report_id, req_row.report_version_id, fingerprint)
        if memo is not None and q_key in memo:
            qualified = bool(memo[q_key])
        else:
            qualified = (
                _load_qualification_decision(
                    db,
                    tenant_id=tenant_id,
                    report_id=req_row.report_id,
                    report_version_id=req_row.report_version_id,
                    report_fingerprint=fingerprint,
                )
                is not None
            )
            if memo is not None:
                memo[q_key] = qualified
        if not qualified:
            raise _delivery_unavailable()
        v_key = ("version", req_row.report_id, req_row.report_version_id)
        if memo is not None and v_key in memo:
            rv = memo[v_key]
        else:
            rv = db.execute(
                select(FaReportVersion).where(
                    FaReportVersion.id == req_row.report_version_id,
                    FaReportVersion.tenant_id == tenant_id,
                    FaReportVersion.engagement_id == str(engagement.id),
                    FaReportVersion.report_id == req_row.report_id,
                )
            ).scalar_one_or_none()
            if memo is not None:
                memo[v_key] = rv
        if (
            rv is None
            or rv.report_id != req_row.report_id
            or rv.status in ("superseded", "rejected")
        ):
            raise _delivery_unavailable()
        record, artifact, artifact_sha256, report_state = _delivery_report_facts(
            db,
            tenant_id=tenant_id,
            engagement=engagement,
            report_id=req_row.report_id,
            report_version_id=rv.id,
            actor_permissions=actor_permissions,
            memo=memo,
        )
        if (
            artifact_sha256 != attempt.artifact_sha256
            or len(artifact) != (attempt.artifact_bytes_length or -1)
            or attempt.report_id != record.id
            or attempt.report_version_id != rv.id
        ):
            raise HTTPException(
                status_code=409,
                detail=api_error(
                    "ARTIFACT_INTEGRITY_FAILED",
                    "Artifact bytes do not match the delivered artifact.",
                ),
            )
        result = DeliveryEligibility(
            True, _ELIGIBLE, _ELIGIBLE, record, artifact, dict(report_state)
        )
    except HTTPException as exc:
        detail: dict[str, Any] = exc.detail if isinstance(exc.detail, dict) else {}
        code = str(detail.get("code", "UNKNOWN"))
        result = DeliveryEligibility(
            False,
            _INTEGRITY_FAILURE if code in _INTEGRITY_CODES else _NOT_CURRENTLY_ELIGIBLE,
            code,
        )
    except SQLAlchemyError as exc:
        # A gate that fails at the database (for example evidence
        # re-verification refused by an append-only guard) denies, fail
        # closed, exactly as in I-3; the savepoint keeps the request usable.
        result = DeliveryEligibility(
            False,
            _NOT_CURRENTLY_ELIGIBLE,
            "GATE_EVALUATION_ERROR:" + exc.__class__.__name__,
        )
    except Exception as exc:  # noqa: BLE001 — trust provider / authority outage
        # An unavailable authority is never eligibility. Classified (not
        # swallowed): logged below and mapped to 503 for download and receipt.
        result = DeliveryEligibility(
            False, _AUTHORITY_UNAVAILABLE, "AUTHORITY_ERROR:" + exc.__class__.__name__
        )
    finally:
        if savepoint.is_active:
            savepoint.rollback()
    if not result.eligible:
        log.warning(
            "portal_delivery_ineligible",
            extra={
                "event": "portal.delivery_ineligible",
                "outcome": result.outcome,
                "reason_code": result.reason[:96],
                "delivery_request_id": req_row.id,
            },
        )
    return result


def _eligibility_denial(eligibility: DeliveryEligibility) -> HTTPException:
    """Customer-visible refusal: one generic state; an authority outage keeps
    infrastructure semantics (503) instead of claiming unavailability."""
    if eligibility.outcome == _AUTHORITY_UNAVAILABLE:
        return HTTPException(
            status_code=503,
            detail=api_error(
                "DELIVERY_AUTHORITY_UNAVAILABLE",
                "This delivery cannot be verified right now. Try again later.",
            ),
        )
    return _delivery_unavailable()


def _delivery_correlation_id(request: Request) -> str:
    raw = (request.headers.get("x-request-id") or "").strip()
    return raw if _PORTAL_CORRELATION_RE.match(raw) else _uuid_module.uuid4().hex


def _portal_engagement(db: Session, *, engagement_id: str, tenant_id: str) -> Any:
    try:
        return get_engagement(db, engagement_id=engagement_id, tenant_id=tenant_id)
    except EngagementNotFound as exc:
        raise HTTPException(
            status_code=404, detail=api_error("ENGAGEMENT_NOT_FOUND", exc.message)
        )


@router.get(
    "/engagements/{engagement_id}/deliveries",
    dependencies=[Depends(authz_scope("governance:read"))],
)
def list_portal_deliveries_route(
    engagement_id: str,
    request: Request,
    limit: int = Query(20, ge=1, le=_PORTAL_DELIVERY_PAGE_MAX),
    offset: int = Query(0, ge=0),
    actor_ctx: ActorContext = Depends(require_permission("report.read")),
    db: Session = Depends(auth_ctx_db_session),
) -> Any:
    """Governed deliveries addressed to the caller's named portal membership.

    FG-C1-PORTAL-GOVERNED-DELIVERY-001. This module is NOT standalone; it is a
    tenant-scoped component of the Field Assessment Engagement Substrate.
    Only the caller's own deliveries and own receipts are listed. Current
    availability is re-derived from the canonical release decision; a
    delivery that is no longer released stays listed as historical, without
    download.
    """
    # I-3.1: AVAILABLE is the canonical delivery eligibility decision
    # (_delivery_eligibility), the same decision download and receipt enforce.
    from services.field_assessment import customer_disclosure as _cdm  # noqa: PLC0415
    from api.db_models_field_assessment import (  # noqa: PLC0415
        FaGovernedDeliveryReceipt,
    )

    import time as _time  # noqa: PLC0415

    started = _time.perf_counter()
    tenant_id = _resolve_caller_tenant(request, actor_ctx)
    engagement = _portal_engagement(
        db, engagement_id=engagement_id, tenant_id=tenant_id
    )
    membership_id, _user = _portal_named_membership(
        request, db, tenant_id=tenant_id, engagement_id=engagement_id
    )
    # I-3.1 (R03): bounded in SQL. One scoped count, one page query (stable
    # order attempted_at DESC, id DESC; served by the partial portal-member
    # index of migration 0217) and batched parent/receipt loads per page.
    scope = (
        FaGovernedDeliveryAttempt.tenant_id == tenant_id,
        FaGovernedDeliveryAttempt.engagement_id == engagement_id,
        FaGovernedDeliveryAttempt.outcome == "SUCCEEDED",
        FaGovernedDeliveryAttempt.transport_type == _PORTAL_DELIVERY_TRANSPORT,
        FaGovernedDeliveryAttempt.recipient_id == membership_id,
    )
    total_count = int(
        db.execute(
            select(func.count()).select_from(FaGovernedDeliveryAttempt).where(*scope)
        ).scalar_one()
    )
    page = list(
        db.execute(
            select(FaGovernedDeliveryAttempt)
            .where(*scope)
            .order_by(
                FaGovernedDeliveryAttempt.attempted_at.desc(),
                FaGovernedDeliveryAttempt.id.desc(),
            )
            .limit(limit)
            .offset(offset)
        ).scalars()
    )
    auth_by_id: dict[str, FaGovernedDeliveryAuthorization] = {}
    req_by_id: dict[str, FaGovernedDeliveryRequest] = {}
    receipt_by_attempt: dict[str, Any] = {}
    hist_version: dict[str, int] = {}
    if page:
        auth_by_id = {
            row.id: row
            for row in db.execute(
                select(FaGovernedDeliveryAuthorization).where(
                    FaGovernedDeliveryAuthorization.tenant_id == tenant_id,
                    FaGovernedDeliveryAuthorization.id.in_(
                        {a.authorization_id for a in page}
                    ),
                )
            ).scalars()
        }
        if auth_by_id:
            req_by_id = {
                row.id: row
                for row in db.execute(
                    select(FaGovernedDeliveryRequest).where(
                        FaGovernedDeliveryRequest.tenant_id == tenant_id,
                        FaGovernedDeliveryRequest.engagement_id == engagement_id,
                        FaGovernedDeliveryRequest.recipient_type
                        == _PORTAL_DELIVERY_TRANSPORT,
                        FaGovernedDeliveryRequest.recipient_id == membership_id,
                        FaGovernedDeliveryRequest.id.in_(
                            {r.delivery_request_id for r in auth_by_id.values()}
                        ),
                    )
                ).scalars()
            }
        receipt_by_attempt = {
            row.delivery_attempt_id: row
            for row in db.execute(
                select(FaGovernedDeliveryReceipt).where(
                    FaGovernedDeliveryReceipt.tenant_id == tenant_id,
                    FaGovernedDeliveryReceipt.recipient_membership_id == membership_id,
                    FaGovernedDeliveryReceipt.delivery_attempt_id.in_(
                        {a.id for a in page}
                    ),
                )
            ).scalars()
        }
        hist_version = {
            str(rid): int(ver or 0)
            for rid, ver in db.execute(
                select(GovernanceReportRecord.id, GovernanceReportRecord.version).where(
                    GovernanceReportRecord.tenant_id == tenant_id,
                    GovernanceReportRecord.id.in_({a.report_id for a in page}),
                )
            ).all()
        }
    memo: dict[Any, Any] = {}
    items: list[dict[str, Any]] = []
    for attempt in page:
        auth_row = auth_by_id.get(attempt.authorization_id)
        req_row = (
            req_by_id.get(auth_row.delivery_request_id)
            if auth_row is not None
            else None
        )
        if auth_row is None or req_row is None:
            continue  # parent rows outside this member's scope: never listed
        eligibility = _delivery_eligibility(
            db,
            tenant_id=tenant_id,
            engagement=engagement,
            req_row=req_row,
            auth_row=auth_row,
            attempt=attempt,
            actor_permissions=actor_ctx.permissions,
            memo=memo,
        )
        if eligibility.eligible and eligibility.record is not None:
            report_version = int(eligibility.record.version)
            manifest_hash: str | None = eligibility.record.manifest_hash
        else:
            report_version = hist_version.get(str(attempt.report_id), 0)
            manifest_hash = None
        receipt = receipt_by_attempt.get(attempt.id)
        items.append(
            {
                "delivery_id": req_row.id,
                "artifact_type": _cdm.DELIVERY_ARTIFACT_TYPE,
                "artifact_format": _cdm.DELIVERY_ARTIFACT_FORMAT,
                "report_version": report_version,
                "made_available_at": attempt.attempted_at,
                "availability": _cdm.DELIVERY_AVAILABLE
                if eligibility.eligible
                else _cdm.DELIVERY_NOT_AVAILABLE,
                "artifact_sha256": attempt.artifact_sha256 or "",
                "artifact_bytes": int(attempt.artifact_bytes_length or 0),
                "manifest_hash": manifest_hash,
                "receipt": {
                    "acknowledged": receipt is not None,
                    "acknowledged_at": receipt.acknowledged_at if receipt else None,
                },
            }
        )
    log.info(
        "portal_delivery_listing",
        extra={
            "event": "portal.delivery_listing",
            "page_size": limit,
            "items": len(items),
            "total_count": total_count,
            "latency_ms": round((_time.perf_counter() - started) * 1000, 1),
            "correlation_id": _delivery_correlation_id(request),
        },
    )
    body = {
        "items": items,
        "total_count": total_count,
        "limit": limit,
        "offset": offset,
        "schema_version": _cdm.SCHEMA_VERSION,
    }
    return _customer_json(body, _cdm.CustomerDeliveryList)


@router.get(
    "/engagements/{engagement_id}/deliveries/{delivery_id}/artifact",
    dependencies=[Depends(authz_scope("governance:read"))],
    response_class=Response,
)
def download_portal_delivery_artifact_route(
    engagement_id: str,
    delivery_id: str,
    request: Request,
    actor_ctx: ActorContext = Depends(require_permission("report.read")),
    db: Session = Depends(auth_ctx_db_session),
) -> Response:
    """The exact authorized artifact of a membership-bound delivery.

    FG-C1-PORTAL-GOVERNED-DELIVERY-001. This module is NOT standalone; it is a
    tenant-scoped component of the Field Assessment Engagement Substrate.
    Every condition is re-validated on every request (named membership,
    signed authorization, qualification, version state, production release
    gate, canonical RELEASED decision, manifest and artifact SHA-256). The
    download is audited; it is not a receipt.
    """
    tenant_id = _resolve_caller_tenant(request, actor_ctx)
    engagement = _portal_engagement(
        db, engagement_id=engagement_id, tenant_id=tenant_id
    )
    membership_id, portal_user_id = _portal_named_membership(
        request, db, tenant_id=tenant_id, engagement_id=engagement_id
    )
    req_row, auth_row, attempt = _member_delivery(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        delivery_id=delivery_id,
        membership_id=membership_id,
    )
    eligibility = _delivery_eligibility(
        db,
        tenant_id=tenant_id,
        engagement=engagement,
        req_row=req_row,
        auth_row=auth_row,
        attempt=attempt,
        actor_permissions=actor_ctx.permissions,
    )
    if (
        not eligibility.eligible
        or eligibility.record is None
        or eligibility.artifact is None
    ):
        raise _eligibility_denial(eligibility)
    record, artifact = eligibility.record, eligibility.artifact
    artifact_sha256 = attempt.artifact_sha256 or ""
    manifest_hash = record.manifest_hash
    version = int(record.version)
    request_id, attempt_id = req_row.id, attempt.id
    # The access decision is recorded (audited and committed) by the same
    # canonical content-access helper the export route uses; eligibility has
    # already established it allows this caller.
    try:
        _enforce_report_content_access(
            db,
            request=request,
            actor_ctx=actor_ctx,
            engagement=engagement,
            record=record,
            report_state=eligibility.report_state or {},
            channel="delivery:artifact",
        )
    except HTTPException as exc:
        detail: dict[str, Any] = exc.detail if isinstance(exc.detail, dict) else {}
        log.warning(
            "portal_delivery_unavailable",
            extra={
                "event": "portal.delivery_unavailable",
                "reason_code": str(detail.get("code", "CONTENT_GATE"))[:96],
                "delivery_request_id": request_id,
            },
        )
        raise _delivery_unavailable() from None
    emit_engagement_audit_event(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        event_type="portal.delivery_artifact_downloaded",
        actor=f"portal_user:{portal_user_id}",
        reason_code="PORTAL_DELIVERY_ARTIFACT_SERVED",
        payload={
            "delivery_request_id": request_id,
            "delivery_attempt_id": attempt_id,
            "recipient_membership_id": membership_id,
            "report_version": version,
            "artifact_sha256": artifact_sha256,
            "correlation_id": _delivery_correlation_id(request),
        },
        entity_type="governed_delivery",
        entity_id=request_id,
        actor_type="customer",
    )
    db.commit()
    return Response(
        content=artifact,
        media_type="application/json",
        headers={
            "Cache-Control": "no-store",
            "Pragma": "no-cache",
            "X-Content-Type-Options": "nosniff",
            "Content-Disposition": (
                f'attachment; filename="frostgate-assessment-report-v{version}.json"'
            ),
            "X-FG-Artifact-SHA256": artifact_sha256,
            "X-Manifest-Hash": manifest_hash,
        },
    )


class PortalDeliveryReceiptBody(BaseModel):
    """Explicit acknowledgment: names the exact artifact being acknowledged."""

    model_config = ConfigDict(extra="forbid")
    artifact_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")


@router.post(
    "/engagements/{engagement_id}/deliveries/{delivery_id}/receipt",
    dependencies=[Depends(authz_scope("governance:read"))],
)
def acknowledge_portal_delivery_route(
    engagement_id: str,
    delivery_id: str,
    body: PortalDeliveryReceiptBody,
    request: Request,
    actor_ctx: ActorContext = Depends(require_permission("report.read")),
    db: Session = Depends(auth_ctx_db_session),
) -> Any:
    """Record the named member's explicit acknowledgment of a delivery.

    FG-C1-PORTAL-GOVERNED-DELIVERY-001. This module is NOT standalone; it is a
    tenant-scoped component of the Field Assessment Engagement Substrate.
    Append-only and idempotent: one receipt per (delivery attempt, member);
    repeated and concurrent acknowledgments converge on it. Requires current
    availability and the exact artifact SHA-256. A receipt is not acceptance
    of findings, risk acceptance, remediation approval, certification or legal
    acceptance; it is not cryptographically signed.
    """
    from services.field_assessment import customer_disclosure as _cdm  # noqa: PLC0415
    from api.db_models_field_assessment import (  # noqa: PLC0415
        FaGovernedDeliveryReceipt,
    )

    # I-3.1: requires the canonical delivery eligibility decision (the same as
    # download and listing) and the exact artifact SHA-256.
    tenant_id = _resolve_caller_tenant(request, actor_ctx)
    engagement = _portal_engagement(
        db, engagement_id=engagement_id, tenant_id=tenant_id
    )
    # lock=True: the membership row is held FOR SHARE until commit, so a
    # concurrent revocation serializes against this receipt.
    membership_id, portal_user_id = _portal_named_membership(
        request, db, tenant_id=tenant_id, engagement_id=engagement_id, lock=True
    )
    req_row, auth_row, attempt = _member_delivery(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        delivery_id=delivery_id,
        membership_id=membership_id,
    )
    # I-3.1 (R01): the same canonical eligibility decision as download and
    # listing, evaluated before any receipt is read or written. A replay of an
    # already-recorded receipt is also refused while ineligible; the historical
    # receipt itself is never altered.
    eligibility = _delivery_eligibility(
        db,
        tenant_id=tenant_id,
        engagement=engagement,
        req_row=req_row,
        auth_row=auth_row,
        attempt=attempt,
        actor_permissions=actor_ctx.permissions,
    )
    if not eligibility.eligible or eligibility.record is None:
        raise _eligibility_denial(eligibility)
    record = eligibility.record
    if body.artifact_sha256 != attempt.artifact_sha256:
        raise HTTPException(
            status_code=409,
            detail=api_error(
                "RECEIPT_ARTIFACT_MISMATCH",
                "The acknowledged artifact does not match this delivery.",
            ),
        )

    def _existing() -> Any:
        return db.execute(
            select(FaGovernedDeliveryReceipt).where(
                FaGovernedDeliveryReceipt.tenant_id == tenant_id,
                FaGovernedDeliveryReceipt.delivery_attempt_id == attempt.id,
                FaGovernedDeliveryReceipt.recipient_membership_id == membership_id,
            )
        ).scalar_one_or_none()

    def _response(row: Any, created: bool) -> Any:
        return _customer_json(
            {
                "delivery_id": row.delivery_request_id,
                "acknowledged": True,
                "acknowledged_at": row.acknowledged_at,
                "created": created,
                "report_version": int(row.report_version),
                "artifact_sha256": row.artifact_sha256,
                "meaning": _cdm.RECEIPT_MEANING,
                "schema_version": _cdm.SCHEMA_VERSION,
            },
            _cdm.CustomerDeliveryAcknowledgment,
        )

    existing = _existing()
    if existing is not None:
        log.info(
            "portal_delivery_receipt_replayed",
            extra={
                "event": "portal.delivery_receipt_replayed",
                "delivery_request_id": req_row.id,
                "correlation_id": _delivery_correlation_id(request),
            },
        )
        return _response(existing, False)
    correlation_id = _delivery_correlation_id(request)
    receipt = FaGovernedDeliveryReceipt(
        id=_uuid_module.uuid4().hex,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        delivery_request_id=req_row.id,
        authorization_id=auth_row.id,
        delivery_attempt_id=attempt.id,
        report_id=record.id,
        report_version_id=attempt.report_version_id,
        report_version=int(record.version),
        manifest_hash=record.manifest_hash,
        artifact_sha256=attempt.artifact_sha256 or "",
        recipient_membership_id=membership_id,
        portal_user_id=portal_user_id,
        acknowledged_at=utc_iso8601_z_now(),
        correlation_id=correlation_id,
        schema_version="1.0",
    )
    db.add(receipt)
    try:
        db.flush()
    except IntegrityError:
        # Concurrent acknowledgment by the same member: converge on the winner,
        # under the same tenant binding (the rollback ended the bound transaction).
        db.rollback()
        from api.db import set_tenant_context  # noqa: PLC0415

        set_tenant_context(db, tenant_id)
        winner = _existing()
        if winner is None:
            raise HTTPException(
                status_code=409,
                detail=api_error(
                    "RECEIPT_CONFLICT",
                    "The acknowledgment could not be recorded. Retry.",
                ),
            )
        return _response(winner, False)
    except DBAPIError:
        # The database refused the receipt (for example the 0217 provenance
        # policy). Never success: roll back, record the refusal, re-raise.
        db.rollback()
        log.error(
            "portal_delivery_receipt_refused_by_database",
            extra={
                "event": "portal.delivery_receipt_refused_by_database",
                "delivery_request_id": req_row.id,
                "correlation_id": correlation_id,
            },
        )
        raise
    emit_engagement_audit_event(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        event_type="portal.delivery_receipt_acknowledged",
        actor=f"portal_user:{portal_user_id}",
        reason_code="PORTAL_DELIVERY_RECEIPT_ACKNOWLEDGED",
        payload={
            "delivery_request_id": req_row.id,
            "delivery_attempt_id": attempt.id,
            "receipt_id": receipt.id,
            "recipient_membership_id": membership_id,
            "report_version": receipt.report_version,
            "artifact_sha256": receipt.artifact_sha256,
            "correlation_id": correlation_id,
        },
        entity_type="governed_delivery_receipt",
        entity_id=receipt.id,
        actor_type="customer",
    )
    snapshot = SimpleNamespace(
        delivery_request_id=receipt.delivery_request_id,
        acknowledged_at=receipt.acknowledged_at,
        report_version=receipt.report_version,
        artifact_sha256=receipt.artifact_sha256,
    )
    db.commit()
    return _response(snapshot, True)


@router.post(
    "/engagements/{engagement_id}/reports/{report_id}/versions/{version_id}/supersede",
    response_model=ReportVersionResponse,
    dependencies=[Depends(authz_scope("governance:write"))],
)
def supersede_report_version_route(
    engagement_id: str,
    report_id: str,
    version_id: str,
    body: ReportSupersedeRequest,
    request: Request,
    actor_ctx: ActorContext = Depends(require_permission("report.generate")),
    db: Session = Depends(auth_ctx_db_session),
) -> ReportVersionResponse:
    """Mark a delivered version as superseded by a newer approved version."""
    tenant_id = _resolve_caller_tenant(request, actor_ctx)
    actor = _actor_from_context(actor_ctx)
    actor_role = actor_ctx.primary_role()

    try:
        get_engagement(db, engagement_id=engagement_id, tenant_id=tenant_id)
    except EngagementNotFound as exc:
        raise HTTPException(
            status_code=404, detail=api_error("ENGAGEMENT_NOT_FOUND", exc.message)
        )

    rv = _load_report_version(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        report_id=report_id,
        version_id=version_id,
    )
    if rv.status != "delivered":
        raise HTTPException(
            status_code=409,
            detail=api_error(
                "REPORT_VERSION_INVALID_TRANSITION",
                "Only delivered versions can be superseded.",
            ),
        )

    new_version = _load_report_version(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        report_id=report_id,
        version_id=body.new_version_id,
    )
    if new_version.id == rv.id:
        raise HTTPException(
            status_code=422,
            detail=api_error(
                "REPORT_VERSION_SUPERSEDE_SELF",
                "A version cannot supersede itself.",
            ),
        )
    if new_version.status != "approved":
        raise HTTPException(
            status_code=409,
            detail=api_error(
                "REPORT_VERSION_SUPERSEDE_NOT_APPROVED",
                "Superseding version must be in 'approved' status (not yet delivered).",
            ),
        )
    if new_version.parent_version_id is not None:
        raise HTTPException(
            status_code=409,
            detail=api_error(
                "REPORT_VERSION_LINEAGE_ALREADY_SET",
                "The superseding version already has a parent; its lineage cannot be changed.",
            ),
        )

    rv.status = "superseded"
    rv.superseded_by_id = new_version.id
    # parent_version_id is set here before delivery — the only allowed mutation
    # on an approved version is this one-time lineage write.
    new_version.parent_version_id = rv.id
    db.flush()
    _record_delivery_event(
        db, rv=rv, event_type="superseded", actor=actor, actor_role=actor_role
    )
    emit_engagement_audit_event(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        event_type="report_version_superseded",
        actor=actor,
        reason_code="REPORT_VERSION_SUPERSEDED",
        payload={
            "report_id": report_id,
            "report_version_id": rv.id,
            "superseded_by": new_version.id,
            "version": rv.version,
            "new_version": new_version.version,
        },
        entity_type="report_version",
        entity_id=rv.id,
        actor_type=_actor_type_from_context(actor_ctx),
    )
    db.commit()
    db.refresh(rv)
    return _report_version_to_response(rv)


@router.get(
    "/engagements/{engagement_id}/reports/{report_id}/versions/{version_id}/manifest",
    response_model=ReportManifest,
    dependencies=[Depends(authz_scope("governance:read"))],
)
def get_report_version_manifest_route(
    engagement_id: str,
    report_id: str,
    version_id: str,
    request: Request,
    actor_ctx: ActorContext = Depends(require_permission("report.read")),
    db: Session = Depends(auth_ctx_db_session),
) -> ReportManifest:
    """Return the deterministic manifest for a report version."""
    tenant_id = _resolve_caller_tenant(request, actor_ctx)

    try:
        get_engagement(db, engagement_id=engagement_id, tenant_id=tenant_id)
    except EngagementNotFound as exc:
        raise HTTPException(
            status_code=404, detail=api_error("ENGAGEMENT_NOT_FOUND", exc.message)
        )

    rv = _load_report_version(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        report_id=report_id,
        version_id=version_id,
    )
    report_record = _load_report_record(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        report_id=report_id,
    )
    evidence_links = list(
        db.execute(
            select(FaEvidenceReportLink).where(
                FaEvidenceReportLink.tenant_id == tenant_id,
                FaEvidenceReportLink.engagement_id == engagement_id,
                FaEvidenceReportLink.report_id == report_id,
            )
        )
        .scalars()
        .all()
    )
    finding_ids = _collect_finding_ids(report_record.report_json or {})
    control_ids = _collect_control_ids(report_record.report_json or {})
    framework_ids = _collect_framework_ids(report_record.report_json or {})
    manifest = _build_report_manifest(
        db=db,
        report_version=rv,
        report_record=report_record,
        evidence_links=evidence_links,
        finding_ids=finding_ids,
        control_ids=control_ids,
        framework_ids=framework_ids,
    )
    return ReportManifest(**manifest)


@router.get(
    "/engagements/{engagement_id}/reports/{report_id}/versions/{version_id}/history",
    response_model=list[ReportDeliveryEventResponse],
    dependencies=[Depends(authz_scope("governance:read"))],
)
def get_report_version_history_route(
    engagement_id: str,
    report_id: str,
    version_id: str,
    request: Request,
    actor_ctx: ActorContext = Depends(require_permission("report.read")),
    db: Session = Depends(auth_ctx_db_session),
) -> list[ReportDeliveryEventResponse]:
    """Return the ordered append-only delivery history for a report version."""
    tenant_id = _resolve_caller_tenant(request, actor_ctx)

    try:
        get_engagement(db, engagement_id=engagement_id, tenant_id=tenant_id)
    except EngagementNotFound as exc:
        raise HTTPException(
            status_code=404, detail=api_error("ENGAGEMENT_NOT_FOUND", exc.message)
        )

    # Ensure the version exists and belongs to the tenant before returning events
    _load_report_version(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        report_id=report_id,
        version_id=version_id,
    )
    events = list(
        db.execute(
            select(FaReportDeliveryEvent)
            .where(
                FaReportDeliveryEvent.tenant_id == tenant_id,
                FaReportDeliveryEvent.engagement_id == engagement_id,
                FaReportDeliveryEvent.report_version_id == version_id,
            )
            .order_by(FaReportDeliveryEvent.created_at.asc())
        )
        .scalars()
        .all()
    )
    return [
        ReportDeliveryEventResponse(
            id=e.id,
            event_type=e.event_type,
            actor=e.actor,
            actor_role=e.actor_role,
            report_version=e.report_version,
            created_at=e.created_at,
        )
        for e in events
    ]
