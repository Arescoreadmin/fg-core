"""Customer disclosure authority — FG-C1-PORTAL-RELEASE-BOUNDARY-001 (C1-GAP-0002).

This subsystem is NOT standalone. It is a tenant-scoped component of the Field Assessment Engagement Substrate.

One canonical answer to: "may a client-portal (customer) request see this
engagement information, and in which form?"

Invariants (each is enforced here or at the call sites listed in
``docs/architecture/customer_disclosure_authority.md``):

* Tenant membership does not imply engagement membership; engagement
  membership does not imply disclosure authority.  The portal scope
  middleware proves the binding; this module decides disclosure.
* No permissive default: a portal-origin request to an engagement route that
  is not registered here as customer-visible is denied
  (``DISCLOSURE_ROUTE_NOT_REGISTERED``).
* Report existence does not imply visibility; QA approval does not imply
  release.  Substantive content (findings, aggregates, remediation) is served
  only from one report version's stored snapshot, chosen by
  :func:`choose_disclosure_snapshot` from the canonical report state
  (``_authoritative_report_state`` / ``draft_access_decision``).  Live
  operator tables are never the customer source.
* No fallback to operator serialization: customer DTOs are built from field
  allowlists below; unknown fields are dropped, never passed through.
* A FINAL release is never implicitly replaced by a later draft; a FINAL that
  is later QA-rejected stops being FINAL (withdrawal) and the next FINAL or
  nothing is disclosed.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from types import SimpleNamespace
from typing import Any, Callable, Iterable, Literal, Mapping

from pydantic import BaseModel, ConfigDict

SCHEMA_VERSION = "1.0"
ENGAGEMENT_PREFIX = "/field-assessment/engagements"

# ── Route classifications ───────────────────────────────────────────────────
CUSTOMER_SAFE_PRE_RELEASE = "CUSTOMER_SAFE_PRE_RELEASE"
RELEASED_SNAPSHOT_ONLY = "RELEASED_SNAPSHOT_ONLY"
AUTHORIZED_DRAFT_REVIEW_ONLY = "AUTHORIZED_DRAFT_REVIEW_ONLY"
OPERATOR_ONLY = "OPERATOR_ONLY"
DENIED = "DENIED"

CUSTOMER_VISIBLE_CLASSES = frozenset(
    {CUSTOMER_SAFE_PRE_RELEASE, RELEASED_SNAPSHOT_ONLY, AUTHORIZED_DRAFT_REVIEW_ONLY}
)

# ── Reason codes (stable; used in API errors, audit and telemetry) ──────────
REASON_ROUTE_NOT_REGISTERED = "DISCLOSURE_ROUTE_NOT_REGISTERED"
REASON_OPERATOR_ONLY = "DISCLOSURE_OPERATOR_ONLY"
REASON_METHOD_DENIED = "DISCLOSURE_METHOD_DENIED"
REASON_PRE_RELEASE_METADATA = "DISCLOSURE_PRE_RELEASE_METADATA"
REASON_RELEASED = "DISCLOSURE_RELEASED_SNAPSHOT"
REASON_DRAFT_REVIEW = "DISCLOSURE_AUTHORIZED_DRAFT_REVIEW"
REASON_NOT_RELEASED = "DISCLOSURE_NOT_RELEASED"
REASON_REPORT_GOVERNED = "DISCLOSURE_REPORT_ACCESS_GOVERNED"

# Snapshot states exposed to customers.
STATE_RELEASED = "RELEASED"
STATE_DRAFT_REVIEW = "DRAFT_REVIEW"
STATE_NOT_RELEASED = "NOT_RELEASED"

DENIAL_CODE = "PORTAL_DISCLOSURE_DENIED"


@dataclass(frozen=True)
class RouteDisclosure:
    template: str  # relative to ENGAGEMENT_PREFIX; "" is the list route
    methods: frozenset[str]
    classification: str
    rationale: str
    regex: re.Pattern[str] = field(compare=False, repr=False)


def _compile(template: str) -> re.Pattern[str]:
    out = ["^", re.escape(ENGAGEMENT_PREFIX)]
    for part in [p for p in template.split("/") if p]:
        out.append("/")
        if part == "{version}":
            out.append(r"\d+")
        elif part.startswith("{") and part.endswith("}"):
            out.append(r"[^/]+")
        else:
            out.append(re.escape(part))
    out.append("/?$")
    return re.compile("".join(out))


def _route(
    template: str, methods: Iterable[str], classification: str, rationale: str
) -> RouteDisclosure:
    return RouteDisclosure(
        template=template,
        methods=frozenset(m.upper() for m in methods),
        classification=classification,
        rationale=rationale,
        regex=_compile(template),
    )


_READ = ("GET", "HEAD")

# The ONLY customer-visible engagement routes.  Every other route under
# ENGAGEMENT_PREFIX is OPERATOR_ONLY for portal-origin requests (default deny).
CUSTOMER_ROUTE_REGISTRY: tuple[RouteDisclosure, ...] = (
    _route(
        "",
        _READ,
        CUSTOMER_SAFE_PRE_RELEASE,
        "Engagement list limited to the bound engagement; customer engagement DTO.",
    ),
    _route(
        "/{engagement_id}",
        _READ,
        CUSTOMER_SAFE_PRE_RELEASE,
        "Engagement identity and lifecycle status; customer engagement DTO.",
    ),
    _route(
        "/{engagement_id}/summary",
        _READ,
        RELEASED_SNAPSHOT_ONLY,
        "Aggregates computed from the disclosed report snapshot only.",
    ),
    _route(
        "/{engagement_id}/findings",
        _READ,
        RELEASED_SNAPSHOT_ONLY,
        "Findings from the disclosed report snapshot only.",
    ),
    _route(
        "/{engagement_id}/findings/{finding_id}",
        _READ,
        RELEASED_SNAPSHOT_ONLY,
        "A finding that exists in the disclosed report snapshot.",
    ),
    _route(
        "/{engagement_id}/remediation-roadmap",
        _READ,
        RELEASED_SNAPSHOT_ONLY,
        "Remediation grouping of the disclosed snapshot's open findings.",
    ),
    _route(
        "/{engagement_id}/reports",
        _READ,
        CUSTOMER_SAFE_PRE_RELEASE,
        "Report version metadata only (state, marking, release blockers, "
        "manifest hash); handler nulls operator identities for portal origin.",
    ),
    _route(
        "/{engagement_id}/reports/{version}",
        _READ,
        AUTHORIZED_DRAFT_REVIEW_ONLY,
        "Report content; canonical draft_access_decision per version.",
    ),
    _route(
        "/{engagement_id}/reports/{version}/export",
        _READ,
        AUTHORIZED_DRAFT_REVIEW_ONLY,
        "Report export; canonical draft_access_decision per version.",
    ),
    _route(
        "/{engagement_id}/reports/{version}/verify",
        ("POST",),
        AUTHORIZED_DRAFT_REVIEW_ONLY,
        "Signature verification of a version the customer may access.",
    ),
    # FG-C1-PORTAL-GOVERNED-DELIVERY-001 (C1-GAP-0003): governed deliveries
    # addressed to the caller's own named portal membership only.  Artifact
    # access additionally requires the canonical RELEASED decision for the
    # delivered report (choose_disclosure_snapshot) at every request.
    _route(
        "/{engagement_id}/deliveries",
        _READ,
        RELEASED_SNAPSHOT_ONLY,
        "Deliveries addressed to the caller's named membership; customer "
        "delivery DTO; current availability from the canonical release decision.",
    ),
    _route(
        "/{engagement_id}/deliveries/{delivery_id}/artifact",
        _READ,
        RELEASED_SNAPSHOT_ONLY,
        "The exact authorized artifact bytes of a membership-bound delivery; "
        "served only while the delivered report is the RELEASED snapshot.",
    ),
    _route(
        "/{engagement_id}/deliveries/{delivery_id}/receipt",
        ("POST",),
        RELEASED_SNAPSHOT_ONLY,
        "Explicit, append-only acknowledgment of a membership-bound delivery.",
    ),
    # FG-C1-CUSTOMER-REMEDIATION-LOOP-001 (C1-GAP-0005): governed remediation of
    # findings in the canonical RELEASED snapshot by the caller's own named
    # membership. Writes need portal_role evidence_submitter; verification and
    # closure are operator-only routes (remediation-queue, never registered).
    _route(
        "/{engagement_id}/remediation",
        _READ,
        RELEASED_SNAPSHOT_ONLY,
        "Released findings with their governed remediation status.",
    ),
    _route(
        "/{engagement_id}/remediation/{finding_id}",
        _READ,
        RELEASED_SNAPSHOT_ONLY,
        "One released finding with its customer-visible remediation history.",
    ),
    _route(
        "/{engagement_id}/remediation/{finding_id}/owner",
        ("POST",),
        RELEASED_SNAPSHOT_ONLY,
        "Record the accountable owner (a named evidence-submitting member).",
    ),
    _route(
        "/{engagement_id}/remediation/{finding_id}/progress",
        ("POST",),
        RELEASED_SNAPSHOT_ONLY,
        "Record remediation progress (a customer statement, not verification).",
    ),
    _route(
        "/{engagement_id}/remediation/{finding_id}/evidence",
        ("POST",),
        RELEASED_SNAPSHOT_ONLY,
        "Submit corrective-action evidence (an assertion with a recorded digest).",
    ),
    # FG-C1-CUSTOMER-REMEDIATION-CLOSEOUT-001 (I-4.1): evidence file
    # attachments through the canonical artifact authority; read back only
    # through the finding's own remediation (engagement members).
    _route(
        "/{engagement_id}/remediation/{finding_id}/evidence-attachments",
        ("POST",),
        RELEASED_SNAPSHOT_ONLY,
        "Submit corrective-action evidence with attached files (server SHA-256 "
        "bound into the remediation ledger; never assessment evidence).",
    ),
    _route(
        "/{engagement_id}/remediation/{finding_id}/attachments/{artifact_id}",
        _READ,
        RELEASED_SNAPSHOT_ONLY,
        "A file attached to this finding's remediation evidence, re-verified "
        "against its recorded SHA-256 on every read.",
    ),
    _route(
        "/{engagement_id}/remediation/{finding_id}/verification-request",
        ("POST",),
        RELEASED_SNAPSHOT_ONLY,
        "Owner requests independent verification; never verifies or closes.",
    ),
)

# Explicitly DENIED customer actions (recorded for the inventory; the default
# for any unregistered route is OPERATOR_ONLY, which is equally denied).
CUSTOMER_DENIED_ACTIONS: tuple[RouteDisclosure, ...] = (
    _route(
        "/{engagement_id}/findings/{finding_id}",
        ("PATCH",),
        DENIED,
        "Customers cannot change assessor findings; status changes are an "
        "assessor workflow (previously denied by finding.close permission).",
    ),
)


@dataclass(frozen=True)
class RouteDecision:
    allowed: bool
    classification: str
    reason_code: str
    template: str | None


# Closeout F-03: non-engagement portal-origin surface.  Must equal the portal
# BFF's PROXY_RULES and PORTAL_WRITE_PATTERNS (apps/portal/app/api/core/
# [...path]/route.ts); tests/security/test_portal_disclosure_parity.py fails
# on drift.  (method, path regex); HEAD is treated as GET.
PORTAL_NON_ENGAGEMENT_RULES: tuple[tuple[str, str], ...] = (
    ("GET", r"^/portal(/.*)?$"),
    ("GET", r"^/governance/assets(/.*)?$"),
    ("POST", r"^/governance/assets/[^/]+/attestations$"),
    ("POST", r"^/ui/ai/chat(/.*)?$"),
)
_NON_ENGAGEMENT_COMPILED = tuple(
    (m, re.compile(rx)) for m, rx in PORTAL_NON_ENGAGEMENT_RULES
)


def classify_portal_route(method: str, path: str) -> RouteDecision:
    """Fail-closed classification of a portal-origin request.

    Engagement routes follow CUSTOMER_ROUTE_REGISTRY.  Every other
    portal-origin request must match PORTAL_NON_ENGAGEMENT_RULES (the exact
    surface the portal BFF forwards, closeout F-03); anything else is denied,
    so core no longer relies on the BFF's method filtering.  Content of those
    tenant-level portal surfaces is governed by their own authorities.
    """
    m = (method or "").upper()
    if not (path == ENGAGEMENT_PREFIX or path.startswith(ENGAGEMENT_PREFIX + "/")):
        mm = "GET" if m == "HEAD" else m
        for rule_method, rx in _NON_ENGAGEMENT_COMPILED:
            if rule_method == mm and rx.match(path):
                return RouteDecision(True, "", "", None)
        return RouteDecision(False, OPERATOR_ONLY, REASON_ROUTE_NOT_REGISTERED, None)
    path_matched: RouteDisclosure | None = None
    for entry in CUSTOMER_ROUTE_REGISTRY:
        if entry.regex.match(path):
            if m in entry.methods:
                return RouteDecision(
                    True, entry.classification, "", entry.template or "/"
                )
            path_matched = entry
    for entry in CUSTOMER_DENIED_ACTIONS:
        if entry.regex.match(path) and m in entry.methods:
            return RouteDecision(False, DENIED, REASON_METHOD_DENIED, entry.template)
    if path_matched is not None:
        return RouteDecision(
            False, DENIED, REASON_METHOD_DENIED, path_matched.template or "/"
        )
    return RouteDecision(False, OPERATOR_ONLY, REASON_ROUTE_NOT_REGISTERED, None)


def classify_route_template(method: str, template: str) -> str:
    """Inventory classification for a FastAPI route template (full path)."""
    if not template.startswith(ENGAGEMENT_PREFIX):
        return ""
    rel = template[len(ENGAGEMENT_PREFIX) :]
    for entry in CUSTOMER_ROUTE_REGISTRY + CUSTOMER_DENIED_ACTIONS:
        if _normalize_template(entry.template) == _normalize_template(rel) and (
            method.upper() in entry.methods
        ):
            return entry.classification
    return OPERATOR_ONLY


def _normalize_template(t: str) -> str:
    return re.sub(r"\{[^}]+\}", "{}", t.rstrip("/"))


# ── Snapshot selection ──────────────────────────────────────────────────────


@dataclass(frozen=True)
class SnapshotDecision:
    state: str  # RELEASED | DRAFT_REVIEW | NOT_RELEASED
    reason_code: str
    record: Any = None
    report_state: str | None = None
    evaluated_versions: tuple[int, ...] = ()

    @property
    def disclosed(self) -> bool:
        return self.record is not None


def choose_disclosure_snapshot(
    records: Iterable[Any],
    *,
    state_of: Callable[[Any], str | None],
    draft_access: Callable[[str], tuple[bool, str]],
    approved_records: Iterable[Any] | None = None,
) -> SnapshotDecision:
    """Choose the single report version whose snapshot may be disclosed.

    ``records`` must be ordered newest version first and may be lazy; it is
    consumed at most once.  ``approved_records`` (QA-approved versions only,
    same order) lets the caller enumerate FINAL candidates with its own
    query; without it they are filtered from ``records`` (which is then
    materialised).  Neither is truncated here.  ``state_of`` returns the
    canonical report state (FINAL/DRAFT/DRAFT_SYNTHETIC/REJECTED), or None
    when no state is recorded (kept as the string "None", never FINAL);
    ``draft_access`` is the canonical ``draft_access_decision`` bound to the
    portal origin and engagement policy.

    1. The newest FINAL version wins.  FINAL requires QA approval
       (``evaluate_report_state``), so only QA-approved versions are evaluated
       for this step.
    2. Otherwise the newest version the canonical draft-access decision
       permits (customer draft review) is disclosed, labelled DRAFT_REVIEW.
    3. Otherwise nothing is disclosed.
    """
    evaluated: list[int] = []
    states: dict[int, str] = {}
    # id() is only unique among live objects. Records may arrive lazily and be
    # held weakly by the ORM session, so an evaluated record could be freed and
    # its id() reused by a later record, which would then inherit the cached
    # state (a FINAL version hidden, or a state misattributed). Every evaluated
    # record is pinned for the duration of this decision.
    pinned: list[Any] = []

    def _state(rec: Any) -> str:
        key = id(rec)
        if key not in states:
            pinned.append(rec)
            states[key] = str(state_of(rec))
            evaluated.append(int(getattr(rec, "version", 0) or 0))
        return states[key]

    if approved_records is None:
        records = list(records)
        approved_records = [
            r for r in records if getattr(r, "qa_approved_by", None) is not None
        ]
    for rec in approved_records:
        if getattr(rec, "qa_approved_by", None) is None:
            continue
        if _state(rec) == "FINAL":
            return SnapshotDecision(
                STATE_RELEASED, REASON_RELEASED, rec, "FINAL", tuple(evaluated)
            )
    for rec in records:
        st = _state(rec)
        allowed, _basis = draft_access(st)
        if allowed and st != "FINAL":
            return SnapshotDecision(
                STATE_DRAFT_REVIEW, REASON_DRAFT_REVIEW, rec, st, tuple(evaluated)
            )
    return SnapshotDecision(
        STATE_NOT_RELEASED, REASON_NOT_RELEASED, None, None, tuple(evaluated)
    )


# ── Customer-safe DTO projections (field allowlists; no passthrough) ────────

# ── Customer response contract (H-06) ───────────────────────────────────────
# Portal-origin responses are validated against these models before they are
# returned (extra fields forbidden: an unreviewed field fails closed instead
# of being serialized) and are published in the core OpenAPI contract as the
# alternative 200 schema of each customer route.  Withheld values are null,
# never zero.


class _CustomerModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class CustomerDisclosure(_CustomerModel):
    state: Literal["RELEASED", "DRAFT_REVIEW", "NOT_RELEASED"]
    basis: str
    report_version: int | None
    report_generated_at: str | None
    is_draft: bool


class CustomerEngagement(_CustomerModel):
    id: str
    client_name: str | None
    client_domain: str | None
    assessment_type: str | None
    status: str | None
    scheduled_date: str | None
    created_at: str | None
    updated_at: str | None
    engagement_metadata: dict[str, Any]
    schema_version: str


class CustomerEngagementList(_CustomerModel):
    items: list[CustomerEngagement]
    cursor: str | None
    total_count: int


class CustomerFinding(_CustomerModel):
    id: str
    finding_id: str
    engagement_id: str
    finding_type: str | None
    severity: str | None
    status: str | None
    title: str | None
    description: str | None
    framework_mappings: Any = None
    nist_ai_rmf_mappings: Any = None
    remediation_hint: str | None
    confidence_level: str | None
    verification_method: str | None
    confidence_score: float | None
    remediation_priority: Any = None
    effort_level: Any = None
    report_version: int | None
    created_at: str | None
    schema_version: str
    disclosure: CustomerDisclosure | None = None


class CustomerFindingList(_CustomerModel):
    items: list[CustomerFinding]
    total_count: int | None
    disclosure: CustomerDisclosure


class CustomerSummary(_CustomerModel):
    engagement_id: str
    tenant_id: str
    client_name: str | None
    status: str | None
    schema_version: str
    total_scan_results: int | None
    total_document_analyses: int | None
    total_observations: int | None
    total_evidence_links: int | None
    total_findings: int | None
    findings_by_severity: dict[str, int]
    open_findings_count: int | None
    resolved_findings_count: int | None
    high_findings_count: int | None
    critical_findings_count: int | None
    disclosure: CustomerDisclosure


# Governed portal delivery (FG-C1-PORTAL-GOVERNED-DELIVERY-001).
DELIVERY_AVAILABLE = "AVAILABLE"
DELIVERY_NOT_AVAILABLE = "NOT_CURRENTLY_AVAILABLE"
DELIVERY_ARTIFACT_TYPE = "assessment_report"
DELIVERY_ARTIFACT_FORMAT = "application/json"
RECEIPT_MEANING = (
    "Acknowledges that this portal user received the identified report "
    "artifact. It is not acceptance of findings, risk acceptance, approval of "
    "remediation, certification or legal acceptance, and it does not state "
    "that every page was reviewed."
)


class CustomerDeliveryReceiptStatus(_CustomerModel):
    acknowledged: bool
    acknowledged_at: str | None


class CustomerDelivery(_CustomerModel):
    delivery_id: str
    artifact_type: Literal["assessment_report"]
    artifact_format: Literal["application/json"]
    report_version: int
    made_available_at: str
    availability: Literal["AVAILABLE", "NOT_CURRENTLY_AVAILABLE"]
    artifact_sha256: str
    artifact_bytes: int
    manifest_hash: str | None
    receipt: CustomerDeliveryReceiptStatus


class CustomerDeliveryList(_CustomerModel):
    items: list[CustomerDelivery]
    total_count: int
    limit: int
    offset: int
    schema_version: str


# Governed customer remediation (FG-C1-CUSTOMER-REMEDIATION-LOOP-001, I-4).
class CustomerRemediationStatus(_CustomerModel):
    code: str
    label: str
    next_action: str | None


class CustomerRemediationEvent(_CustomerModel):
    event_id: str
    sequence: int
    event_type: str
    actor_kind: Literal["customer_member", "verifier", "closure_authority"]
    by_you: bool
    from_state: str | None
    to_state: str | None
    recorded_at: str
    report_version: int | None
    content_sha256: str
    details: dict[str, Any]


class CustomerRemediationVerification(_CustomerModel):
    requested: bool
    latest_outcome: str | None
    latest_rationale: str | None
    latest_method: str | None
    latest_limitations: list[str]
    decided_at: str | None
    independently_verified: bool


class CustomerRemediation(_CustomerModel):
    remediation_id: str | None
    state: str
    status: CustomerRemediationStatus
    owner_assigned: bool
    owner_is_you: bool
    evidence_count: int
    verification: CustomerRemediationVerification
    closed: bool
    closed_at: str | None
    history: list[CustomerRemediationEvent]
    evidence_meaning: str
    verified_meaning: str
    schema_version: str


class CustomerRemediationListItem(_CustomerModel):
    finding: CustomerFinding
    remediation_id: str | None
    state: str
    status: CustomerRemediationStatus


class CustomerRemediationList(_CustomerModel):
    engagement_id: str
    items: list[CustomerRemediationListItem]
    total_count: int | None
    limit: int
    offset: int
    can_act: bool
    disclosure: CustomerDisclosure
    schema_version: str


class CustomerRemediationDetail(_CustomerModel):
    finding: CustomerFinding
    remediation: CustomerRemediation
    can_act: bool
    schema_version: str


class CustomerRemediationActionResult(_CustomerModel):
    finding: CustomerFinding
    remediation: CustomerRemediation
    event_id: str
    created: bool
    schema_version: str


class CustomerDeliveryAcknowledgment(_CustomerModel):
    delivery_id: str
    acknowledged: Literal[True]
    acknowledged_at: str
    created: bool
    report_version: int
    artifact_sha256: str
    meaning: str
    schema_version: str


class CustomerRoadmap(_CustomerModel):
    engagement_id: str
    current_coverage_pct: float | None
    projected_coverage_pct: float | None
    phases: list[dict[str, Any]]
    total_open_findings: int | None
    is_truncated: bool
    schema_version: str
    disclosure: CustomerDisclosure


def validate_customer_body(model: type[BaseModel], body: Mapping[str, Any]) -> None:
    """Fail closed when a customer body does not match its published contract."""
    model.model_validate(body)


_ENGAGEMENT_FIELDS = (
    "id",
    "client_name",
    "client_domain",
    "assessment_type",
    "status",
    "scheduled_date",
    "created_at",
    "updated_at",
)
# engagement_metadata keys a customer may see (portal feature flags only).
_ENGAGEMENT_METADATA_KEYS = ("portal_ai_enabled",)

_FINDING_FIELDS = (
    "finding_type",
    "severity",
    "status",
    "title",
    "description",
    "framework_mappings",
    "nist_ai_rmf_mappings",
    "remediation_hint",
    "confidence_level",
    "verification_method",
)


def project_engagement(eng: Any) -> dict[str, Any]:
    out = {k: getattr(eng, k, None) for k in _ENGAGEMENT_FIELDS}
    meta = getattr(eng, "engagement_metadata", None) or {}
    out["engagement_metadata"] = {
        k: meta[k] for k in _ENGAGEMENT_METADATA_KEYS if k in meta
    }
    out["schema_version"] = SCHEMA_VERSION
    return out


def disclosure_block(decision: SnapshotDecision) -> dict[str, Any]:
    rec = decision.record
    return {
        "state": decision.state,
        "basis": decision.reason_code,
        "report_version": getattr(rec, "version", None) if rec is not None else None,
        "report_generated_at": (
            getattr(rec, "generated_at", None) if rec is not None else None
        ),
        "is_draft": decision.state == STATE_DRAFT_REVIEW,
    }


def snapshot_findings(record: Any) -> list[Mapping[str, Any]]:
    rj = getattr(record, "report_json", None) or {}
    items = rj.get("normalized_findings") if isinstance(rj, dict) else None
    return [f for f in (items or []) if isinstance(f, Mapping) and f.get("id")]


def _finding_namespace(f: Mapping[str, Any], snapshot_at: str) -> SimpleNamespace:
    ns = SimpleNamespace(**{k: f.get(k) for k in _FINDING_FIELDS})
    ns.id = f.get("id")
    ns.confidence_score = f.get("confidence_score")
    ns.evidence_ref_ids = f.get("evidence_ref_ids") or []
    # Priority ages from the snapshot, never from the live row.
    ns.updated_at = snapshot_at
    return ns


def project_finding(
    f: Mapping[str, Any], *, engagement_id: str, record: Any
) -> dict[str, Any]:
    from services.field_assessment.remediation import (  # noqa: PLC0415
        compute_effort_level,
        compute_priority_score,
    )

    snapshot_at = str(getattr(record, "generated_at", "") or "")
    ns = _finding_namespace(f, snapshot_at)
    out: dict[str, Any] = {k: f.get(k) for k in _FINDING_FIELDS}
    out["framework_mappings"] = list(out.get("framework_mappings") or [])
    out["nist_ai_rmf_mappings"] = list(out.get("nist_ai_rmf_mappings") or [])
    out.update(
        {
            "id": f.get("id"),
            "finding_id": f.get("id"),
            "engagement_id": engagement_id,
            "confidence_score": f.get("confidence_score"),
            "remediation_priority": compute_priority_score(ns),
            "effort_level": compute_effort_level(ns),
            "report_version": getattr(record, "version", None),
            "created_at": snapshot_at,
            "schema_version": SCHEMA_VERSION,
        }
    )
    return out


def project_findings(
    record: Any,
    *,
    engagement_id: str,
    severity: str | None = None,
    status: str | None = None,
) -> list[dict[str, Any]]:
    out = []
    for f in snapshot_findings(record):
        if severity and f.get("severity") != severity:
            continue
        if status and f.get("status") != status:
            continue
        out.append(project_finding(f, engagement_id=engagement_id, record=record))
    return out


_RESOLVED = ("resolved", "remediated", "false_positive")


def project_summary(decision: SnapshotDecision, *, engagement: Any) -> dict[str, Any]:
    base = {
        "engagement_id": getattr(engagement, "id", None),
        "client_name": getattr(engagement, "client_name", None),
        "status": getattr(engagement, "status", None),
        "schema_version": SCHEMA_VERSION,
        # Operator-side collection counts are never customer aggregates.
        "total_scan_results": None,
        "total_document_analyses": None,
        "total_observations": None,
        "total_evidence_links": None,
        "disclosure": disclosure_block(decision),
    }
    if not decision.disclosed:
        base.update(
            {
                "total_findings": None,
                "findings_by_severity": {},
                "open_findings_count": None,
                "resolved_findings_count": None,
                "high_findings_count": None,
                "critical_findings_count": None,
            }
        )
        return base
    findings = snapshot_findings(decision.record)
    by_sev: dict[str, int] = {}
    for f in findings:
        sev = str(f.get("severity") or "unknown")
        by_sev[sev] = by_sev.get(sev, 0) + 1
    base.update(
        {
            "total_findings": len(findings),
            "findings_by_severity": by_sev,
            "open_findings_count": sum(
                1 for f in findings if f.get("status") == "open"
            ),
            "resolved_findings_count": sum(
                1 for f in findings if f.get("status") in _RESOLVED
            ),
            "high_findings_count": by_sev.get("high", 0),
            "critical_findings_count": by_sev.get("critical", 0),
        }
    )
    return base


def project_report_listing_item(
    *,
    report_id: str,
    version: int,
    status: str,
    compiled_at: str,
    report_type: str | None,
    state: str,
    marking: str | None,
    released: bool,
    qa_approved_at: str | None,
    manifest_hash: str | None,
) -> dict[str, Any]:
    """Customer report-listing entry (explicit fields only).

    Only versions the customer may open are listed (released, or a draft the
    canonical draft-access decision permits).  Keys of the operator listing
    that carry reviewer identity stay present but null for schema
    compatibility.  ``release_blockers`` (internal assurance reasons) is never
    serialized.  The manifest hash is the customer's verification reference
    for a version it may open (the download carries the same value in
    X-Manifest-Hash — the #816 draft-review contract); the release date only
    exists for released versions."""
    return {
        "report_id": report_id,
        "version": int(version),
        "status": status,
        "compiled_at": compiled_at,
        "compiled_by": None,
        "report_type": report_type,
        "qa_approved_by": None,
        "qa_approved_at": qa_approved_at if released else None,
        "report_state": {"state": state, "marking": marking},
        "manifest_hash": manifest_hash,
    }


_CUSTOMER_REPORT_STATE_KEYS = (
    "state",
    "marking",
    "is_draft",
    "access_basis",
    "signed_manifest_hash",
    "production_qualified",
    "limited_coverage",
    "qa_approved",
    "qa_approved_at",
)
WITHHELD_BLOCKERS = "not disclosed in the client portal"
# Closeout F-02: marks the customer report_state as a projection beside the
# signed report body (the signature covers ``report`` only, never the
# envelope), in JSON bodies and in the X-FG-Report-State-Projection header.
REPORT_STATE_PROJECTION = "CUSTOMER_PROJECTION_NOT_COVERED_BY_SIGNATURE"
PROJECTION_HEADER = "X-FG-Report-State-Projection"
CUSTOMER_RENDERING_NOTE = (
    "Rendered for the client portal: reviewer identity and internal release "
    "reasons are not shown. This PDF is a rendering; the signed report content "
    "is identified by the SHA-256 above."
)
CUSTOMER_QA_REVIEWER = "an independent QA reviewer"


def project_report_state(state: Mapping[str, Any]) -> dict[str, Any]:
    """Customer view of the canonical report state envelope (hardening H-02).

    The envelope is not part of the signed report; reviewer identity,
    internal release blockers, QA internals and provenance fingerprints are
    never serialized for portal origin."""
    return {k: state.get(k) for k in _CUSTOMER_REPORT_STATE_KEYS if k in state}


def customer_pdf_report_state(state: Mapping[str, Any]) -> dict[str, Any]:
    """State handed to the PDF renderer for portal origin: the reviewer is
    named by role, never by internal subject identifier, and internal release
    blockers are stated as withheld (never rendered as "None")."""
    out = dict(state)
    if out.get("qa_approved_by"):
        out["qa_approved_by"] = CUSTOMER_QA_REVIEWER
    out["release_blockers"] = (
        [WITHHELD_BLOCKERS] if state.get("release_blockers") else []
    )
    out["customer_rendering_note"] = CUSTOMER_RENDERING_NOTE
    return out


def project_remediation_roadmap(
    decision: SnapshotDecision, *, engagement_id: str
) -> dict[str, Any]:
    from services.field_assessment.remediation import (  # noqa: PLC0415
        PHASE_META,
        PHASE_ORDER,
        assign_phase,
        compute_priority_score,
    )

    result: dict[str, Any] = {
        "engagement_id": engagement_id,
        # Coverage is derived from live questionnaire state; not part of the
        # disclosed snapshot, so it is not disclosed.
        "current_coverage_pct": None,
        "projected_coverage_pct": None,
        "phases": [],
        # Withheld is null, never a misleading zero (H-06).
        "total_open_findings": None,
        "is_truncated": False,
        "schema_version": SCHEMA_VERSION,
        "disclosure": disclosure_block(decision),
    }
    if not decision.disclosed:
        return result
    rec = decision.record
    snapshot_at = str(getattr(rec, "generated_at", "") or "")
    active = [
        f for f in snapshot_findings(rec) if f.get("status") in ("open", "in_progress")
    ]
    buckets: dict[str, list[tuple[int, Mapping[str, Any]]]] = {
        p: [] for p in PHASE_ORDER
    }
    for f in active:
        score = compute_priority_score(_finding_namespace(f, snapshot_at))
        buckets[assign_phase(score)].append((score, f))
    for phase_id in PHASE_ORDER:
        rows = sorted(buckets[phase_id], key=lambda t: t[0], reverse=True)
        if not rows:
            continue
        result["phases"].append(
            {
                "phase_id": phase_id,
                "label": f"{PHASE_META[phase_id]['label']} priority group",
                "window": "Timing not estimated",
                "compliance_delta_pct": None,
                "nist_controls_addressed": 0,
                "findings": [
                    {
                        "finding_id": f.get("id"),
                        "title": f.get("title"),
                        "severity": f.get("severity"),
                        "status": f.get("status"),
                        "finding_type": f.get("finding_type"),
                        "remediation_hint": f.get("remediation_hint"),
                        "remediation_priority": score,
                        "effort_level": "not_estimated",
                        "nist_ai_rmf_mappings": list(
                            f.get("nist_ai_rmf_mappings") or []
                        ),
                        "framework_mappings": list(f.get("framework_mappings") or []),
                        "nist_controls_addressed": 0,
                    }
                    for score, f in rows
                ],
            }
        )
    result["total_open_findings"] = len(active)
    return result


def route_inventory(app_routes: Iterable[Any]) -> list[dict[str, str]]:
    """Machine-readable disclosure inventory for every engagement route."""
    rows = []
    for r in app_routes:
        path = getattr(r, "path", "") or ""
        if not path.startswith(ENGAGEMENT_PREFIX):
            continue
        for method in sorted((getattr(r, "methods", None) or set()) - {"HEAD"}):
            rows.append(
                {
                    "method": method,
                    "path": path,
                    "classification": classify_route_template(method, path),
                }
            )
    rows.sort(key=lambda d: (d["path"], d["method"]))
    return rows
