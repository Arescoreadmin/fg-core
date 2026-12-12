# api/db_models_field_assessment.py
"""SQLAlchemy ORM models for the Field Assessment Engagement Substrate.

Infrastructure note (PR 103):
  Extends Base.metadata with seven field assessment tables.
  Imported by api.db._ensure_models_imported() so init_db() creates the tables.

Tenant isolation:
  All queries must include a tenant_id predicate.
  No DEFAULT on tenant_id — store layer always provides an explicit value.

Append-only contract:
  fa_engagement_audit_events is append-only. No UPDATE or DELETE.
  fa_scan_audit_events is append-only. No UPDATE or DELETE.
  fa_evidence_lifecycle_events is append-only. No UPDATE or DELETE.
  fa_evidence_provenance is append-only. No UPDATE or DELETE.
  fa_evidence_report_links is append-only. No UPDATE or DELETE.

Lifecycle states (H15):
  Evidence tables carry lifecycle_state in ('collected', 'locked', 'legal_hold').
  'collected' is the default; 'locked' is applied at QA approval via
  EvidenceLifecycleService.lock_evidence_for_engagement(); 'legal_hold' is
  operator-applied. Locked and legal-hold evidence cannot be mutated or deleted.

Tables:
  fa_engagements                 — top-level engagement tracking
  fa_scan_results                — structured scan ingestion
  fa_document_analyses           — document analysis records
  fa_field_observations          — structured assessor observations
  fa_normalized_findings         — core governance finding objects
  fa_evidence_links              — evidence relationship graph
  fa_engagement_audit_events     — append-only audit trail
  fa_quarantined_scans           — rejected scan ingest attempts (audit trail)
  fa_artifacts                   — artifact registry (audio, documents); storage keys never client-visible
  fa_verified_targets            — C6: pre-validated scanner targets (SSRF-safe)
  fa_scan_jobs                   — C6: durable job records (H12-ready)
  fa_scan_audit_events           — C6: append-only scanner audit trail
  fa_evidence_lifecycle_events   — H15: append-only chain-of-custody trail for lifecycle transitions
  fa_legal_holds                 — H15: legal hold application and removal audit record
  fa_evidence_provenance         — PR 1.1: append-only chain-of-custody provenance ledger
  fa_evidence_report_links       — PR 1.4: append-only evidence-to-report link authority
  fa_report_versions             — Enterprise Report Delivery: report lifecycle version rows
  fa_report_delivery_events      — Enterprise Report Delivery: append-only delivery audit trail
  fa_production_qual_requests    — PROD-QUAL-001: qualification initiation records (append-only)
  fa_production_attestations     — PROD-QUAL-001: individual gate attestations (append-only)
  fa_qualification_decisions     — PROD-QUAL-001: finalized qualification decisions (append-only)
  fa_governed_delivery_requests  — GOV-DELIVERY-001: governed delivery request records (append-only)
  fa_governed_delivery_authorizations — GOV-DELIVERY-001: governed delivery authorization records (append-only)
  fa_governed_delivery_attempts  — GOV-DELIVERY-TRANSPORT-001: transport attempt evidence (append-only)
  fa_remediation_events          — I-4: governed customer remediation ledger (append-only)
"""

from __future__ import annotations

from sqlalchemy import (
    Boolean,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    event as sa_event,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column

try:
    from sqlalchemy import JSON
except ImportError:  # pragma: no cover
    from sqlalchemy import JSON  # type: ignore[assignment]

from api.db_models import Base


# ---------------------------------------------------------------------------
# Schema-history-tolerant column types (L14-SCAN-RUNNER-INTEGRITY-001)
#
# SQLAlchemy's psycopg dialect renders an explicit cast on every bound String
# parameter (BindTyping.RENDER_CASTS → ``%(x)s::VARCHAR``).  PostgreSQL cannot
# assign VARCHAR to UUID, TIMESTAMPTZ or an enum, and the ORM sends unset columns
# as ``NULL::VARCHAR`` too.
#
# The physical type of these columns depends on how the database was built:
# init_db() runs ``Base.metadata.create_all()`` BEFORE numbered migrations, so a
# fresh database gets VARCHAR from the ORM, while older databases have UUID /
# TIMESTAMPTZ / fa_collection_status_enum from migrations 0201/0202.  These types
# therefore keep the ORM DDL as VARCHAR (create_all never references a type that
# a later migration creates) and bind parameters WITHOUT a cast, so PostgreSQL
# infers the column's actual type.  Python always sees ``str``.  On SQLite they
# are plain strings.
# ---------------------------------------------------------------------------

from datetime import datetime as _datetime  # noqa: E402

from sqlalchemy.types import TypeDecorator, UserDefinedType  # noqa: E402


class _PgUncastString(UserDefinedType):
    """VARCHAR DDL; bound values are sent untyped (no ``::VARCHAR`` cast)."""

    cache_ok = True

    def __init__(self, length: int = 64) -> None:
        self.length = length

    def get_col_spec(self, **kw):
        return f"VARCHAR({self.length})"


class _SchemaTolerantString(TypeDecorator):
    impl = String(64)
    cache_ok = True
    _length = 64

    def load_dialect_impl(self, dialect):
        if dialect.name == "postgresql":
            return dialect.type_descriptor(_PgUncastString(self._length))
        return dialect.type_descriptor(String(self._length))


class PgUuidString(_SchemaTolerantString):
    """UUID (0201) or VARCHAR (create_all) column; always ``str`` in Python."""

    cache_ok = True

    def process_result_value(self, value, dialect):
        return None if value is None else str(value)


class PgTimestamptzString(_SchemaTolerantString):
    """TIMESTAMPTZ (0201) or VARCHAR (create_all) column; ISO-8601 ``str``."""

    cache_ok = True

    def process_result_value(self, value, dialect):
        if isinstance(value, _datetime):
            return value.isoformat()
        return value


class PgCollectionStatus(_SchemaTolerantString):
    """fa_collection_status_enum (0202) or VARCHAR (create_all) column."""

    cache_ok = True

    impl = String(32)
    _length = 32

    def process_result_value(self, value, dialect):
        return None if value is None else str(value)


class FaEngagement(Base):
    """Top-level field assessment engagement record."""

    __tablename__ = "fa_engagements"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    client_name: Mapped[str] = mapped_column(String(255), nullable=False)
    client_domain: Mapped[str | None] = mapped_column(String(255), nullable=True)
    assessor_id: Mapped[str] = mapped_column(String(128), nullable=False)
    assessment_type: Mapped[str] = mapped_column(String(64), nullable=False)
    status: Mapped[str] = mapped_column(
        String(64), nullable=False, default="in_progress"
    )
    scheduled_date: Mapped[str | None] = mapped_column(String(64), nullable=True)
    client_access_code: Mapped[str | None] = mapped_column(String(64), nullable=True)
    engagement_metadata: Mapped[dict] = mapped_column(
        JSON, nullable=False, default=dict
    )
    schema_version: Mapped[str] = mapped_column(
        String(16), nullable=False, default="1.0"
    )
    created_at: Mapped[str] = mapped_column(String(64), nullable=False)
    updated_at: Mapped[str] = mapped_column(String(64), nullable=False)

    __table_args__ = (
        Index("ix_fa_engagements_tenant_status", "tenant_id", "status"),
        Index("ix_fa_engagements_tenant_created", "tenant_id", "created_at"),
    )


class FaScanResult(Base):
    """Structured scan ingestion record."""

    __tablename__ = "fa_scan_results"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    engagement_id: Mapped[str] = mapped_column(String(64), nullable=False)
    source_type: Mapped[str] = mapped_column(String(64), nullable=False)
    schema_version: Mapped[str] = mapped_column(
        String(16), nullable=False, default="1.0"
    )
    collected_at: Mapped[str] = mapped_column(String(64), nullable=False)
    evidence_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    lifecycle_state: Mapped[str] = mapped_column(
        String(32), nullable=False, default="collected"
    )
    raw_payload: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    normalized_payload: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    object_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    finding_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    created_at: Mapped[str] = mapped_column(String(64), nullable=False)

    __table_args__ = (
        UniqueConstraint(
            "engagement_id",
            "tenant_id",
            "evidence_hash",
            name="uq_fa_scan_evidence",
        ),
        Index("ix_fa_scan_results_engagement_tenant", "engagement_id", "tenant_id"),
        Index("ix_fa_scan_results_tenant_source", "tenant_id", "source_type"),
    )


class FaDocumentAnalysis(Base):
    """Document analysis record."""

    __tablename__ = "fa_document_analyses"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    engagement_id: Mapped[str] = mapped_column(String(64), nullable=False)
    document_name: Mapped[str] = mapped_column(String(512), nullable=False)
    document_classification: Mapped[str] = mapped_column(String(64), nullable=False)
    document_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    version_label: Mapped[str | None] = mapped_column(String(128), nullable=True)
    approved_by: Mapped[str | None] = mapped_column(String(255), nullable=True)
    approval_date: Mapped[str | None] = mapped_column(String(64), nullable=True)
    freshness_date: Mapped[str | None] = mapped_column(String(64), nullable=True)
    analysis_findings: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    gaps_identified: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    schema_version: Mapped[str] = mapped_column(
        String(16), nullable=False, default="1.0"
    )
    created_at: Mapped[str] = mapped_column(String(64), nullable=False)
    updated_at: Mapped[str] = mapped_column(String(64), nullable=False)
    lifecycle_state: Mapped[str] = mapped_column(
        String(32), nullable=False, default="collected"
    )

    __table_args__ = (
        Index("ix_fa_doc_analyses_engagement_tenant", "engagement_id", "tenant_id"),
    )


class FaFieldObservation(Base):
    """Structured assessor observation record."""

    __tablename__ = "fa_field_observations"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    engagement_id: Mapped[str] = mapped_column(String(64), nullable=False)
    domain: Mapped[str] = mapped_column(String(64), nullable=False)
    observation_type: Mapped[str] = mapped_column(String(64), nullable=False)
    severity: Mapped[str] = mapped_column(String(32), nullable=False)
    title: Mapped[str] = mapped_column(String(512), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    interview_role: Mapped[str | None] = mapped_column(String(255), nullable=True)
    structured_evidence: Mapped[dict] = mapped_column(
        JSON, nullable=False, default=dict
    )
    linked_finding_ids: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    assessor_id: Mapped[str] = mapped_column(String(128), nullable=False)
    schema_version: Mapped[str] = mapped_column(
        String(16), nullable=False, default="1.0"
    )
    created_at: Mapped[str] = mapped_column(String(64), nullable=False)
    updated_at: Mapped[str | None] = mapped_column(String(64), nullable=True)
    deleted_at: Mapped[str | None] = mapped_column(String(64), nullable=True)
    lifecycle_state: Mapped[str] = mapped_column(
        String(32), nullable=False, default="collected"
    )

    __table_args__ = (
        Index("ix_fa_field_obs_engagement_tenant", "engagement_id", "tenant_id"),
        Index("ix_fa_field_obs_tenant_domain", "tenant_id", "domain"),
    )


class FaNormalizedFinding(Base):
    """Core governance finding object — deduplicated via findings_hash."""

    __tablename__ = "fa_normalized_findings"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    engagement_id: Mapped[str] = mapped_column(String(64), nullable=False)
    finding_type: Mapped[str] = mapped_column(String(128), nullable=False)
    findings_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    severity: Mapped[str] = mapped_column(String(32), nullable=False)
    status: Mapped[str] = mapped_column(String(64), nullable=False, default="open")
    title: Mapped[str] = mapped_column(String(512), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    source_attribution: Mapped[str] = mapped_column(String(255), nullable=False)
    confidence_score: Mapped[int] = mapped_column(Integer, nullable=False, default=80)
    framework_mappings: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    nist_ai_rmf_mappings: Mapped[list] = mapped_column(
        JSON, nullable=False, default=list
    )
    evidence_ref_ids: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    remediation_hint: Mapped[str | None] = mapped_column(Text, nullable=True)
    asset_id: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    # Evidence confidence + collection truth (columns added by migrations 0201 and
    # 0202; mapped by L14-SCAN-RUNNER-INTEGRITY-001).  NULL = legacy finding,
    # never classified — must be treated as unverified, never upgraded silently.
    confidence_level: Mapped[str | None] = mapped_column(String(32), nullable=True)
    verification_method: Mapped[str | None] = mapped_column(String(64), nullable=True)
    confidence_justification: Mapped[str | None] = mapped_column(Text, nullable=True)
    evidence_envelope_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    collection_status: Mapped[str | None] = mapped_column(
        PgCollectionStatus(), nullable=True
    )
    schema_version: Mapped[str] = mapped_column(
        String(16), nullable=False, default="1.0"
    )
    created_at: Mapped[str] = mapped_column(String(64), nullable=False)
    updated_at: Mapped[str] = mapped_column(String(64), nullable=False)

    __table_args__ = (
        UniqueConstraint("tenant_id", "findings_hash", name="uq_fa_finding_hash"),
        Index("ix_fa_findings_engagement_tenant", "engagement_id", "tenant_id"),
        Index("ix_fa_findings_tenant_severity", "tenant_id", "severity"),
        Index("ix_fa_findings_tenant_status", "tenant_id", "status"),
        Index("ix_fa_findings_asset", "asset_id"),
    )


class FaEvidenceLink(Base):
    """Evidence relationship graph edge."""

    __tablename__ = "fa_evidence_links"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    engagement_id: Mapped[str] = mapped_column(String(64), nullable=False)
    source_entity_type: Mapped[str] = mapped_column(String(64), nullable=False)
    source_entity_id: Mapped[str] = mapped_column(String(64), nullable=False)
    evidence_entity_type: Mapped[str] = mapped_column(String(64), nullable=False)
    evidence_entity_id: Mapped[str] = mapped_column(String(64), nullable=False)
    link_metadata: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    created_at: Mapped[str] = mapped_column(String(64), nullable=False)
    schema_version: Mapped[str] = mapped_column(
        String(16), nullable=False, default="1.0"
    )
    lifecycle_state: Mapped[str] = mapped_column(
        String(32), nullable=False, default="collected"
    )

    __table_args__ = (
        UniqueConstraint(
            "tenant_id",
            "engagement_id",
            "source_entity_id",
            "source_entity_type",
            "evidence_entity_id",
            "evidence_entity_type",
            name="uq_fa_evidence_link",
        ),
        Index("ix_fa_evidence_links_engagement_tenant", "engagement_id", "tenant_id"),
        Index("ix_fa_evidence_links_source_entity", "tenant_id", "source_entity_id"),
        Index(
            "ix_fa_evidence_links_evidence_entity", "tenant_id", "evidence_entity_id"
        ),
    )


class FaEngagementAuditEvent(Base):
    """Append-only audit event for engagement lifecycle mutations.

    Schema v1.0: original columns only (transaction_id and friends are NULL).
    Schema v2.0: emitted by AuditAtomicityService; all correlation columns populated.
    """

    __tablename__ = "fa_engagement_audit_events"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    engagement_id: Mapped[str] = mapped_column(String(64), nullable=False)
    event_type: Mapped[str] = mapped_column(String(128), nullable=False)
    actor: Mapped[str] = mapped_column(String(128), nullable=False)
    reason_code: Mapped[str] = mapped_column(String(64), nullable=False)
    payload: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    schema_version: Mapped[str] = mapped_column(
        String(16), nullable=False, default="1.0"
    )
    created_at: Mapped[str] = mapped_column(String(64), nullable=False)
    # H13 transaction correlation columns (nullable; schema v2.0+ only)
    transaction_id: Mapped[str | None] = mapped_column(
        String(64), nullable=True, index=True
    )
    correlation_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    before_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    after_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    entity_type: Mapped[str | None] = mapped_column(String(64), nullable=True)
    entity_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    actor_type: Mapped[str | None] = mapped_column(String(32), nullable=True)

    __table_args__ = (
        Index(
            "ix_fa_audit_events_engagement_tenant_time",
            "engagement_id",
            "tenant_id",
            "created_at",
        ),
        Index("ix_fa_audit_events_tenant_type", "tenant_id", "event_type"),
        Index("ix_fa_audit_events_entity", "entity_type", "entity_id"),
    )


class FaQuarantinedScan(Base):
    """Audit record for scan ingest attempts rejected by validation or quarantine.

    The raw payload is NOT stored — only its hash and the rejection metadata.
    This preserves an audit trail without persisting untrusted / malicious data.

    Schema note (PR 4): new table added to Base.metadata; auto-created by
    init_db() → create_all() in both SQLite (tests) and Postgres (production).
    No SQL migration file is needed for this table.
    """

    __tablename__ = "fa_quarantined_scans"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    engagement_id: Mapped[str] = mapped_column(String(64), nullable=False)
    source_type: Mapped[str] = mapped_column(String(64), nullable=False)
    schema_version: Mapped[str] = mapped_column(String(16), nullable=False)
    quarantine_reason: Mapped[str] = mapped_column(String(64), nullable=False)
    quarantine_detail: Mapped[str] = mapped_column(Text, nullable=False)
    payload_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    object_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    schema_version_deprecated: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[str] = mapped_column(String(64), nullable=False)

    __table_args__ = (
        Index("ix_fa_quarantined_engagement_tenant", "engagement_id", "tenant_id"),
        Index("ix_fa_quarantined_tenant_reason", "tenant_id", "quarantine_reason"),
    )


class FaArtifact(Base):
    """Artifact registry — opaque handle for evidence objects stored in blob storage.

    The storage_key (blob URL) is never returned to client browsers. The proxy
    route resolves artifact_id → storage_key server-side, issues a short-lived
    signed download URL, and streams the content without exposing the key.

    Retention columns mirror the Evidence Provenance Ledger spec from ENTERPRISE_PLAN.md.
    """

    __tablename__ = "fa_artifacts"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    engagement_id: Mapped[str] = mapped_column(String(64), nullable=False)
    artifact_type: Mapped[str] = mapped_column(String(64), nullable=False)
    storage_key: Mapped[str] = mapped_column(Text, nullable=False)
    sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
    size_bytes: Mapped[int | None] = mapped_column(Integer, nullable=True)
    content_type: Mapped[str | None] = mapped_column(String(128), nullable=True)
    created_by: Mapped[str] = mapped_column(String(255), nullable=False)
    created_at: Mapped[str] = mapped_column(String(64), nullable=False)
    deleted_at: Mapped[str | None] = mapped_column(String(64), nullable=True)
    retention_class: Mapped[str] = mapped_column(
        String(64), nullable=False, default="standard_3y"
    )
    legal_hold: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    scheduled_purge_at: Mapped[str | None] = mapped_column(String(64), nullable=True)
    purge_completed_at: Mapped[str | None] = mapped_column(String(64), nullable=True)

    __table_args__ = (
        Index("ix_fa_artifacts_tenant_engagement", "tenant_id", "engagement_id"),
        Index("ix_fa_artifacts_tenant_type", "tenant_id", "artifact_type"),
    )


class FaVerifiedTarget(Base):
    """C6: Pre-validated scanner target. Storage of the validation result prevents
    re-validation on every scan and creates an immutable record that a target was
    approved before any network activity. verification_method='platform_validation'
    means SafeTargetValidationService cleared the target; future methods may include
    'manual' (operator override) or 'dns_txt' (domain ownership proof)."""

    __tablename__ = "fa_verified_targets"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    engagement_id: Mapped[str] = mapped_column(String(64), nullable=False)
    target: Mapped[str] = mapped_column(String(2048), nullable=False)
    target_type: Mapped[str] = mapped_column(String(32), nullable=False)
    verification_method: Mapped[str] = mapped_column(
        String(64), nullable=False, default="platform_validation"
    )
    verification_status: Mapped[str] = mapped_column(
        String(32), nullable=False, default="verified"
    )
    verified_at: Mapped[str] = mapped_column(String(64), nullable=False)
    verified_by: Mapped[str] = mapped_column(String(255), nullable=False)
    resolved_ips: Mapped[str | None] = mapped_column(Text, nullable=True)  # JSON array
    rejection_reason: Mapped[str | None] = mapped_column(String(1024), nullable=True)
    rejection_code: Mapped[str | None] = mapped_column(String(64), nullable=True)
    ownership_evidence: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[str] = mapped_column(String(64), nullable=False)

    __table_args__ = (
        Index("ix_fa_vt_tenant_engagement", "tenant_id", "engagement_id"),
        Index("ix_fa_vt_tenant_status", "tenant_id", "verification_status"),
    )


class FaScanJob(Base):
    """H12: Durable scan job record. All nine scan routes create a row before
    launching a background task so job state survives process restarts.

    Lifecycle states: queued → running → complete | failed | dead_letter | cancelled
    Lease model: lease_owner (hostname:pid) + lease_expires_at guard against
        orphaned workers. DurableJobService.recover_orphans() requeues or
        dead-letters jobs whose leases have lapsed.
    Retry policy: attempt_count < max_retries → requeue (retryable scanner types
        only); otherwise → dead_letter.  next_retry_at carries the backoff target.
    Idempotency: idempotency_key (unique, partial) prevents duplicate submissions."""

    __tablename__ = "fa_scan_jobs"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    engagement_id: Mapped[str] = mapped_column(String(64), nullable=False)
    verified_target_ids: Mapped[str] = mapped_column(
        Text, nullable=False
    )  # JSON array; '[]' for MSAL scans
    scanner_type: Mapped[str] = mapped_column(String(64), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="queued")
    attempt_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    max_retries: Mapped[int] = mapped_column(Integer, nullable=False, default=3)
    idempotency_key: Mapped[str | None] = mapped_column(String(255), nullable=True)
    lease_owner: Mapped[str | None] = mapped_column(String(255), nullable=True)
    lease_acquired_at: Mapped[str | None] = mapped_column(String(64), nullable=True)
    lease_expires_at: Mapped[str | None] = mapped_column(String(64), nullable=True)
    next_retry_at: Mapped[str | None] = mapped_column(String(64), nullable=True)
    started_at: Mapped[str | None] = mapped_column(String(64), nullable=True)
    completed_at: Mapped[str | None] = mapped_column(String(64), nullable=True)
    failure_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    scan_result_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    scan_metadata: Mapped[str | None] = mapped_column(Text, nullable=True)  # JSON blob
    # Canonical CollectionStatus (migration 0202 adds the Postgres enum column;
    # mapped by L14-SCAN-RUNNER-INTEGRITY-001).  NULL = legacy → treat as UNKNOWN.
    collection_status: Mapped[str | None] = mapped_column(
        PgCollectionStatus(), nullable=True
    )
    actor: Mapped[str] = mapped_column(String(255), nullable=False)
    created_at: Mapped[str] = mapped_column(String(64), nullable=False)

    __table_args__ = (
        Index("ix_fa_scan_jobs_tenant_engagement", "tenant_id", "engagement_id"),
        Index("ix_fa_scan_jobs_tenant_status", "tenant_id", "status"),
        Index("ix_fa_scan_jobs_engagement_status", "engagement_id", "status"),
    )


class FaScanAuditEvent(Base):
    """C6: Append-only scanner audit trail. Written on every scan initiation,
    validation rejection, completion, and failure. No UPDATE or DELETE permitted.
    payload_summary stores lightweight metadata (no credentials, no raw findings)."""

    __tablename__ = "fa_scan_audit_events"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    engagement_id: Mapped[str] = mapped_column(String(64), nullable=False)
    scan_job_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    event_type: Mapped[str] = mapped_column(String(64), nullable=False)
    actor: Mapped[str] = mapped_column(String(255), nullable=False)
    target: Mapped[str | None] = mapped_column(String(2048), nullable=True)
    resolved_ips: Mapped[str | None] = mapped_column(Text, nullable=True)  # JSON array
    scanner_type: Mapped[str | None] = mapped_column(String(64), nullable=True)
    rejection_reason: Mapped[str | None] = mapped_column(String(1024), nullable=True)
    rejection_code: Mapped[str | None] = mapped_column(String(64), nullable=True)
    scan_result_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    payload_summary: Mapped[str | None] = mapped_column(Text, nullable=True)  # JSON
    created_at: Mapped[str] = mapped_column(String(64), nullable=False)

    __table_args__ = (
        Index("ix_fa_scan_audit_tenant_engagement", "tenant_id", "engagement_id"),
        Index("ix_fa_scan_audit_tenant_event", "tenant_id", "event_type"),
        Index("ix_fa_scan_audit_job", "scan_job_id"),
    )


class FaEvidenceLifecycleEvent(Base):
    """H15: Append-only chain-of-custody trail for evidence lifecycle transitions.

    One row per state transition. Written inside the same DB transaction as the
    transition itself via AuditAtomicityService. No UPDATE or DELETE permitted.
    """

    __tablename__ = "fa_evidence_lifecycle_events"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    engagement_id: Mapped[str] = mapped_column(String(64), nullable=False)
    evidence_type: Mapped[str] = mapped_column(String(64), nullable=False)
    evidence_id: Mapped[str] = mapped_column(String(64), nullable=False)
    old_state: Mapped[str] = mapped_column(String(32), nullable=False)
    new_state: Mapped[str] = mapped_column(String(32), nullable=False)
    actor: Mapped[str] = mapped_column(String(255), nullable=False)
    actor_type: Mapped[str] = mapped_column(String(32), nullable=False)
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    transaction_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    created_at: Mapped[str] = mapped_column(String(64), nullable=False)
    schema_version: Mapped[str] = mapped_column(
        String(16), nullable=False, default="1.0"
    )

    __table_args__ = (
        Index("ix_fa_lifecycle_events_engagement_tenant", "engagement_id", "tenant_id"),
        Index("ix_fa_lifecycle_events_evidence", "evidence_type", "evidence_id"),
    )


class FaLegalHold(Base):
    """H15: Legal hold application and removal audit record.

    One row per apply/remove action. The current hold state is encoded in the
    evidence item's lifecycle_state column; this table is the authoritative
    attribution record (who applied the hold and why).
    """

    __tablename__ = "fa_legal_holds"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    engagement_id: Mapped[str] = mapped_column(String(64), nullable=False)
    evidence_type: Mapped[str] = mapped_column(String(64), nullable=False)
    evidence_id: Mapped[str] = mapped_column(String(64), nullable=False)
    action: Mapped[str] = mapped_column(String(16), nullable=False)  # applied | removed
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    actor: Mapped[str] = mapped_column(String(255), nullable=False)
    actor_type: Mapped[str] = mapped_column(String(32), nullable=False)
    transaction_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    created_at: Mapped[str] = mapped_column(String(64), nullable=False)
    schema_version: Mapped[str] = mapped_column(
        String(16), nullable=False, default="1.0"
    )

    __table_args__ = (
        Index("ix_fa_legal_holds_engagement_tenant", "engagement_id", "tenant_id"),
        Index("ix_fa_legal_holds_evidence", "evidence_type", "evidence_id"),
    )


class FaEvidenceProvenance(Base):
    """PR 1.1: Append-only chain-of-custody provenance ledger for FA evidence.

    Every provenance row answers: where did this evidence come from, who
    collected it, when, what artifact backs it, has it been reviewed, and
    was it used in a report?

    Append-only. No UPDATE or DELETE permitted. Amendments (e.g. review
    decisions) create a new row with previous_hash linking to the prior
    record and chain_status='active'; the prior row is not mutated.
    """

    __tablename__ = "fa_evidence_provenance"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    engagement_id: Mapped[str] = mapped_column(String(64), nullable=False)
    evidence_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    finding_id: Mapped[str | None] = mapped_column(String(64), nullable=True)

    source_type: Mapped[str] = mapped_column(String(64), nullable=False)
    source_system: Mapped[str | None] = mapped_column(String(255), nullable=True)
    source_reference: Mapped[str | None] = mapped_column(String(255), nullable=True)
    source_uri_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    artifact_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)

    collected_by_type: Mapped[str] = mapped_column(String(64), nullable=False)
    collected_by_id: Mapped[str | None] = mapped_column(String(255), nullable=True)
    collected_at: Mapped[str] = mapped_column(String(64), nullable=False)

    collection_method: Mapped[str] = mapped_column(String(64), nullable=False)
    collection_context_json: Mapped[dict] = mapped_column(
        JSON, nullable=False, default=dict
    )

    classification: Mapped[str | None] = mapped_column(String(64), nullable=True)
    retention_policy: Mapped[str | None] = mapped_column(String(32), nullable=True)
    freshness_at_collection: Mapped[str | None] = mapped_column(
        String(32), nullable=True
    )
    trust_level: Mapped[str] = mapped_column(
        String(32), nullable=False, default="unverified"
    )

    review_status: Mapped[str] = mapped_column(
        String(32), nullable=False, default="pending"
    )
    reviewed_by: Mapped[str | None] = mapped_column(String(255), nullable=True)
    reviewed_at: Mapped[str | None] = mapped_column(String(64), nullable=True)
    review_notes: Mapped[str | None] = mapped_column(Text, nullable=True)

    chain_status: Mapped[str] = mapped_column(
        String(32), nullable=False, default="active"
    )
    used_in_report_ids: Mapped[list] = mapped_column(JSON, nullable=False, default=list)

    previous_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    event_hash: Mapped[str] = mapped_column(String(64), nullable=False)

    # PR 1.3: Evidence Authority signing fields (null on legacy rows — not invalid)
    signature: Mapped[str | None] = mapped_column(Text, nullable=True)
    signing_key_id: Mapped[str | None] = mapped_column(Text, nullable=True)
    signed_at: Mapped[str | None] = mapped_column(String(64), nullable=True)
    signature_version: Mapped[str | None] = mapped_column(Text, nullable=True)
    authority_version: Mapped[str | None] = mapped_column(Text, nullable=True)

    created_at: Mapped[str] = mapped_column(String(64), nullable=False)
    schema_version: Mapped[str] = mapped_column(
        String(16), nullable=False, default="1.0"
    )

    __table_args__ = (
        Index(
            "ix_fa_evidence_provenance_tenant_engagement",
            "tenant_id",
            "engagement_id",
        ),
        Index(
            "ix_fa_evidence_provenance_tenant_evidence",
            "tenant_id",
            "evidence_id",
        ),
        Index(
            "ix_fa_evidence_provenance_tenant_finding",
            "tenant_id",
            "finding_id",
        ),
        Index(
            "ix_fa_evidence_provenance_tenant_review",
            "tenant_id",
            "review_status",
        ),
        Index(
            "ix_fa_evidence_provenance_tenant_trust",
            "tenant_id",
            "trust_level",
        ),
        Index("ix_fa_evidence_provenance_artifact_hash", "artifact_hash"),
        Index("ix_fa_evidence_provenance_event_hash", "event_hash"),
    )


class FaEvidenceReportLink(Base):
    """PR 1.4: Append-only evidence-to-report link authority record.

    Each row proves: evidence_id → report_id relationship, signed by
    FrostGate authority. Append-only — amendments create new rows.
    """

    __tablename__ = "fa_evidence_report_links"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    engagement_id: Mapped[str] = mapped_column(String(64), nullable=False)
    evidence_id: Mapped[str] = mapped_column(String(64), nullable=False)
    provenance_record_id: Mapped[str | None] = mapped_column(String(64), nullable=True)

    report_id: Mapped[str] = mapped_column(String(64), nullable=False)
    report_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    report_signature: Mapped[str | None] = mapped_column(Text, nullable=True)

    linked_at: Mapped[str] = mapped_column(String(64), nullable=False)
    linked_by: Mapped[str | None] = mapped_column(String(255), nullable=True)

    authority_version: Mapped[str | None] = mapped_column(Text, nullable=True)
    link_version: Mapped[str | None] = mapped_column(Text, nullable=True)

    event_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    previous_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)

    signature: Mapped[str | None] = mapped_column(Text, nullable=True)
    signing_key_id: Mapped[str | None] = mapped_column(Text, nullable=True)
    signed_at: Mapped[str | None] = mapped_column(String(64), nullable=True)
    signature_version: Mapped[str | None] = mapped_column(Text, nullable=True)

    created_at: Mapped[str] = mapped_column(String(64), nullable=False)
    schema_version: Mapped[str] = mapped_column(
        String(16), nullable=False, default="1.0"
    )

    __table_args__ = (
        Index(
            "ix_fa_evidence_report_links_tenant_engagement",
            "tenant_id",
            "engagement_id",
        ),
        Index(
            "ix_fa_evidence_report_links_tenant_evidence",
            "tenant_id",
            "evidence_id",
        ),
        Index(
            "ix_fa_evidence_report_links_tenant_report",
            "tenant_id",
            "report_id",
        ),
        Index("ix_fa_evidence_report_links_event_hash", "event_hash"),
    )


class FaReportVersion(Base):
    """Enterprise Report Delivery — versioned report row for CIO/CISO/Audit delivery.

    Tracks the review → approval → delivery → supersede lineage on top of an
    existing GovernanceReportRecord. Not append-only; row mutates through status
    transitions. Once status is 'approved' or 'delivered', mutation is blocked at
    the route layer to preserve the artifact for external stakeholders.
    """

    __tablename__ = "fa_report_versions"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    engagement_id: Mapped[str] = mapped_column(String(64), nullable=False)
    report_id: Mapped[str] = mapped_column(String(64), nullable=False)
    version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    revision: Mapped[str] = mapped_column(String(32), nullable=False, default="1.0")
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="draft")
    parent_version_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    superseded_by_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    created_at: Mapped[str] = mapped_column(String(64), nullable=False)
    approved_at: Mapped[str | None] = mapped_column(String(64), nullable=True)
    approved_by: Mapped[str | None] = mapped_column(String(255), nullable=True)
    generated_by: Mapped[str] = mapped_column(String(255), nullable=False)
    delivered_at: Mapped[str | None] = mapped_column(String(64), nullable=True)
    manifest_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    report_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    evidence_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    finding_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    control_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    framework_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    confidence_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    approval_notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    reviewer_name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    reviewer_role: Mapped[str | None] = mapped_column(String(128), nullable=True)
    signature_placeholder: Mapped[str | None] = mapped_column(Text, nullable=True)
    schema_version: Mapped[str] = mapped_column(
        String(16), nullable=False, default="1.0"
    )

    __table_args__ = (
        Index(
            "ix_fa_report_versions_tenant_engagement",
            "tenant_id",
            "engagement_id",
        ),
        Index(
            "ix_fa_report_versions_tenant_report",
            "tenant_id",
            "report_id",
        ),
        Index(
            "ix_fa_report_versions_tenant_status",
            "tenant_id",
            "status",
        ),
    )


class FaReportQaDecision(Base):
    """Append-only, version-bound evidence for a material report QA decision."""

    __tablename__ = "fa_report_qa_decisions"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    engagement_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    report_id: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    report_version_id: Mapped[str | None] = mapped_column(
        String(64), nullable=True, index=True
    )
    report_version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    report_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    manifest_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    qa_stage: Mapped[str] = mapped_column(String(64), nullable=False)
    decision: Mapped[str] = mapped_column(String(32), nullable=False)
    reviewer_id: Mapped[str] = mapped_column(String(255), nullable=False)
    actor_type: Mapped[str] = mapped_column(String(32), nullable=False)
    reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[str] = mapped_column(String(64), nullable=False)
    schema_version: Mapped[str] = mapped_column(
        String(16), nullable=False, default="1.0"
    )

    __table_args__ = (
        Index(
            "ix_fa_report_qa_decisions_tenant_engagement", "tenant_id", "engagement_id"
        ),
        Index(
            "ix_fa_report_qa_decisions_version_stage", "report_version_id", "qa_stage"
        ),
        UniqueConstraint(
            "tenant_id",
            "report_version_id",
            "qa_stage",
            name="uq_fa_report_qa_decisions_version_stage",
        ),
        # L14-ASSESSMENT-ASSURANCE-001 (migration 0205): one terminal decision
        # per governance report record and stage (report_version_id IS NULL).
        Index(
            "uq_fa_report_qa_decisions_governance_stage",
            "tenant_id",
            "report_id",
            "qa_stage",
            unique=True,
            postgresql_where=text("report_version_id IS NULL"),
            sqlite_where=text("report_version_id IS NULL"),
        ),
    )


@sa_event.listens_for(FaReportQaDecision, "before_update")
def _block_report_qa_decision_update(mapper, connection, target):
    raise RuntimeError("fa_report_qa_decisions is append-only — updates are forbidden")


@sa_event.listens_for(FaReportQaDecision, "before_delete")
def _block_report_qa_decision_delete(mapper, connection, target):
    raise RuntimeError("fa_report_qa_decisions is append-only — deletes are forbidden")


class FaReportDeliveryEvent(Base):
    """Enterprise Report Delivery — append-only audit trail for report lifecycle.

    Every state transition (generated, reviewed, approved, delivered, downloaded,
    emailed, portal_viewed, superseded) writes one row here. Append-only via
    Postgres trigger (see migration 0150); ORM-level guard by convention.
    """

    __tablename__ = "fa_report_delivery_events"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    engagement_id: Mapped[str] = mapped_column(String(64), nullable=False)
    report_version_id: Mapped[str] = mapped_column(String(64), nullable=False)
    event_type: Mapped[str] = mapped_column(String(64), nullable=False)
    actor: Mapped[str] = mapped_column(String(255), nullable=False)
    actor_role: Mapped[str | None] = mapped_column(String(128), nullable=True)
    report_version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    created_at: Mapped[str] = mapped_column(String(64), nullable=False)
    schema_version: Mapped[str] = mapped_column(
        String(16), nullable=False, default="1.0"
    )

    __table_args__ = (
        Index(
            "ix_fa_report_delivery_events_tenant_engagement",
            "tenant_id",
            "engagement_id",
        ),
        Index(
            "ix_fa_report_delivery_events_tenant_version",
            "tenant_id",
            "report_version_id",
        ),
        Index(
            "ix_fa_report_delivery_events_tenant_type",
            "tenant_id",
            "event_type",
        ),
    )


class FaProductionQualRequest(Base):
    """Append-only qualification initiation record (PROD-QUAL-001).

    One row is created per qualification attempt on a report. Subsequent attempts
    after a REJECTED decision each produce a new row with a new id. The DB-backed
    authority is read by _require_production_qualified() at delivery time.
    """

    __tablename__ = "fa_production_qual_requests"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    engagement_id: Mapped[str] = mapped_column(String(64), nullable=False)
    report_id: Mapped[str] = mapped_column(String(255), nullable=False)
    report_version_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    report_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    requested_by: Mapped[str] = mapped_column(String(255), nullable=False)
    actor_type: Mapped[str] = mapped_column(String(32), nullable=False)
    requested_at: Mapped[str] = mapped_column(String(64), nullable=False)
    schema_version: Mapped[str] = mapped_column(
        String(16), nullable=False, default="1.0"
    )

    __table_args__ = (
        Index(
            "ix_fa_production_qual_requests_tenant_report",
            "tenant_id",
            "report_id",
        ),
        Index(
            "ix_fa_production_qual_requests_tenant_engagement",
            "tenant_id",
            "engagement_id",
        ),
    )


@sa_event.listens_for(FaProductionQualRequest, "before_update")
def _block_qual_request_update(mapper, connection, target):
    raise RuntimeError(
        "fa_production_qual_requests is append-only — updates are forbidden"
    )


@sa_event.listens_for(FaProductionQualRequest, "before_delete")
def _block_qual_request_delete(mapper, connection, target):
    raise RuntimeError(
        "fa_production_qual_requests is append-only — deletes are forbidden"
    )


class FaProductionAttestation(Base):
    """Append-only gate attestation record (PROD-QUAL-001).

    One row per gate per qualification request. The unique constraint on
    (tenant_id, qual_request_id, gate_name) enforces one attestation per gate.
    """

    __tablename__ = "fa_production_attestations"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    engagement_id: Mapped[str] = mapped_column(String(64), nullable=False)
    report_id: Mapped[str] = mapped_column(String(255), nullable=False)
    qual_request_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    gate_name: Mapped[str] = mapped_column(String(128), nullable=False)
    attested: Mapped[bool] = mapped_column(Boolean, nullable=False)
    attested_by: Mapped[str] = mapped_column(String(255), nullable=False)
    actor_type: Mapped[str] = mapped_column(String(32), nullable=False)
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    attested_at: Mapped[str] = mapped_column(String(64), nullable=False)
    schema_version: Mapped[str] = mapped_column(
        String(16), nullable=False, default="1.0"
    )

    __table_args__ = (
        Index(
            "ix_fa_production_attestations_tenant_report",
            "tenant_id",
            "report_id",
        ),
        UniqueConstraint(
            "tenant_id",
            "qual_request_id",
            "gate_name",
            name="uq_fa_production_attestations_request_gate",
        ),
    )


@sa_event.listens_for(FaProductionAttestation, "before_update")
def _block_attestation_update(mapper, connection, target):
    raise RuntimeError(
        "fa_production_attestations is append-only — updates are forbidden"
    )


@sa_event.listens_for(FaProductionAttestation, "before_delete")
def _block_attestation_delete(mapper, connection, target):
    raise RuntimeError(
        "fa_production_attestations is append-only — deletes are forbidden"
    )


class FaQualificationDecision(Base):
    """Append-only finalized qualification decision (PROD-QUAL-001).

    One row per qualification request. Decision is either QUALIFIED or REJECTED.
    The unique constraint on (tenant_id, qual_request_id) makes replay-rejection
    enforceable at the DB level. The delivery gate queries this table for a
    QUALIFIED decision on the report.

    TRUST-BINDING-001: trust_* columns record the Vault Transit APPROVAL-role
    signature over the canonical qualification payload. New rows MUST be signed;
    historical rows (pre-TRUST-BINDING-001) are nullable for backward compat.
    """

    __tablename__ = "fa_qualification_decisions"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    engagement_id: Mapped[str] = mapped_column(String(64), nullable=False)
    report_id: Mapped[str] = mapped_column(String(255), nullable=False)
    qual_request_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    report_version_id: Mapped[str] = mapped_column(
        String(64), nullable=False, default=""
    )
    report_fingerprint: Mapped[str] = mapped_column(
        String(64), nullable=False, default=""
    )
    decision: Mapped[str] = mapped_column(String(32), nullable=False)
    decided_by: Mapped[str] = mapped_column(String(255), nullable=False)
    actor_type: Mapped[str] = mapped_column(String(32), nullable=False)
    reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    decided_at: Mapped[str] = mapped_column(String(64), nullable=False)
    schema_version: Mapped[str] = mapped_column(
        String(16), nullable=False, default="1.0"
    )
    # TRUST-BINDING-001 — Vault Transit APPROVAL-role signature (nullable for
    # backward compat with pre-binding rows; mandatory for new rows).
    trust_signature: Mapped[str | None] = mapped_column(Text, nullable=True)
    trust_signing_algorithm: Mapped[str | None] = mapped_column(
        String(32), nullable=True
    )
    trust_signing_role: Mapped[str | None] = mapped_column(String(64), nullable=True)
    trust_signing_key_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    trust_signing_key_version: Mapped[int | None] = mapped_column(
        Integer, nullable=True
    )
    trust_public_key_fingerprint: Mapped[str | None] = mapped_column(
        String(64), nullable=True
    )
    trust_signed_payload_sha256: Mapped[str | None] = mapped_column(
        String(64), nullable=True
    )
    trust_signature_schema_version: Mapped[str | None] = mapped_column(
        String(8), nullable=True
    )

    __table_args__ = (
        Index(
            "ix_fa_qualification_decisions_tenant_report",
            "tenant_id",
            "report_id",
        ),
        Index(
            "ix_fa_qualification_decisions_version_binding",
            "tenant_id",
            "report_id",
            "report_version_id",
            "report_fingerprint",
        ),
        UniqueConstraint(
            "tenant_id",
            "qual_request_id",
            name="uq_fa_qualification_decisions_request",
        ),
    )


@sa_event.listens_for(FaQualificationDecision, "before_update")
def _block_qualification_decision_update(mapper, connection, target):
    raise RuntimeError(
        "fa_qualification_decisions is append-only — updates are forbidden"
    )


@sa_event.listens_for(FaQualificationDecision, "before_delete")
def _block_qualification_decision_delete(mapper, connection, target):
    raise RuntimeError(
        "fa_qualification_decisions is append-only — deletes are forbidden"
    )


class FaGovernedDeliveryRequest(Base):
    """Append-only governed delivery request (GOV-DELIVERY-001).

    One row per delivery operation. Bound to a specific qualification decision
    and report version. The idempotency_key prevents duplicate delivery records
    for the same (tenant, engagement, version, recipient, channel) tuple.
    """

    __tablename__ = "fa_governed_delivery_requests"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    engagement_id: Mapped[str] = mapped_column(String(64), nullable=False)
    report_id: Mapped[str] = mapped_column(String(255), nullable=False)
    report_version_id: Mapped[str] = mapped_column(String(64), nullable=False)
    report_fingerprint: Mapped[str] = mapped_column(
        String(64), nullable=False, default=""
    )
    qualification_decision_id: Mapped[str] = mapped_column(
        String(64), nullable=False, default=""
    )
    requested_by: Mapped[str] = mapped_column(String(255), nullable=False)
    actor_type: Mapped[str] = mapped_column(String(32), nullable=False)
    recipient_type: Mapped[str] = mapped_column(String(64), nullable=False)
    recipient_id: Mapped[str | None] = mapped_column(String(255), nullable=True)
    channel: Mapped[str] = mapped_column(
        String(64), nullable=False, default="direct_download"
    )
    idempotency_key: Mapped[str] = mapped_column(
        String(128), nullable=False, default=""
    )
    requested_at: Mapped[str] = mapped_column(String(64), nullable=False)
    schema_version: Mapped[str] = mapped_column(
        String(16), nullable=False, default="1.0"
    )

    __table_args__ = (
        Index(
            "ix_fa_governed_delivery_requests_tenant_engagement",
            "tenant_id",
            "engagement_id",
        ),
        Index(
            "ix_fa_governed_delivery_requests_tenant_version",
            "tenant_id",
            "report_version_id",
        ),
        UniqueConstraint(
            "tenant_id",
            "idempotency_key",
            name="uq_fa_governed_delivery_requests_idempotency",
        ),
    )


@sa_event.listens_for(FaGovernedDeliveryRequest, "before_update")
def _block_governed_delivery_request_update(mapper, connection, target):
    raise RuntimeError(
        "fa_governed_delivery_requests is append-only — updates are forbidden"
    )


@sa_event.listens_for(FaGovernedDeliveryRequest, "before_delete")
def _block_governed_delivery_request_delete(mapper, connection, target):
    raise RuntimeError(
        "fa_governed_delivery_requests is append-only — deletes are forbidden"
    )


class FaGovernedDeliveryAuthorization(Base):
    """Append-only governed delivery authorization record (GOV-DELIVERY-001).

    One row per delivery request, recording the authorization decision.
    outcome is AUTHORIZED or REJECTED; AUTHORIZED means the request was
    validated and authorized for transport. No transport has occurred.
    The unique constraint on (tenant_id, delivery_request_id) enforces one
    authorization per request.

    TRUST-BINDING-001: trust_* columns record the Vault Transit ACCEPTANCE-role
    signature over the canonical delivery authorization payload. New rows MUST
    be signed; historical rows (pre-TRUST-BINDING-001) are nullable for backward
    compat.
    """

    __tablename__ = "fa_governed_delivery_authorizations"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    engagement_id: Mapped[str] = mapped_column(String(64), nullable=False)
    delivery_request_id: Mapped[str] = mapped_column(String(64), nullable=False)
    report_id: Mapped[str] = mapped_column(String(255), nullable=False)
    report_version_id: Mapped[str] = mapped_column(String(64), nullable=False)
    report_fingerprint: Mapped[str] = mapped_column(
        String(64), nullable=False, default=""
    )
    qualification_decision_id: Mapped[str] = mapped_column(
        String(64), nullable=False, default=""
    )
    recipient_type: Mapped[str] = mapped_column(String(64), nullable=False)
    recipient_id: Mapped[str | None] = mapped_column(String(255), nullable=True)
    channel: Mapped[str] = mapped_column(String(64), nullable=False)
    authorized_by: Mapped[str] = mapped_column(String(255), nullable=False)
    actor_type: Mapped[str] = mapped_column(String(32), nullable=False)
    outcome: Mapped[str] = mapped_column(String(32), nullable=False)
    rejection_reason_code: Mapped[str | None] = mapped_column(
        String(128), nullable=True
    )
    authorized_at: Mapped[str] = mapped_column(String(64), nullable=False)
    schema_version: Mapped[str] = mapped_column(
        String(16), nullable=False, default="1.0"
    )
    # TRUST-BINDING-001 — Vault Transit ACCEPTANCE-role signature (nullable for
    # backward compat with pre-binding rows; mandatory for new rows).
    trust_signature: Mapped[str | None] = mapped_column(Text, nullable=True)
    trust_signing_algorithm: Mapped[str | None] = mapped_column(
        String(32), nullable=True
    )
    trust_signing_role: Mapped[str | None] = mapped_column(String(64), nullable=True)
    trust_signing_key_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    trust_signing_key_version: Mapped[int | None] = mapped_column(
        Integer, nullable=True
    )
    trust_public_key_fingerprint: Mapped[str | None] = mapped_column(
        String(64), nullable=True
    )
    trust_signed_payload_sha256: Mapped[str | None] = mapped_column(
        String(64), nullable=True
    )
    trust_signature_schema_version: Mapped[str | None] = mapped_column(
        String(8), nullable=True
    )

    __table_args__ = (
        Index(
            "ix_fa_governed_delivery_authorizations_tenant_engagement",
            "tenant_id",
            "engagement_id",
        ),
        Index(
            "ix_fa_governed_delivery_authorizations_tenant_version",
            "tenant_id",
            "report_version_id",
        ),
        UniqueConstraint(
            "tenant_id",
            "delivery_request_id",
            name="uq_fa_governed_delivery_authorizations_request",
        ),
    )


@sa_event.listens_for(FaGovernedDeliveryAuthorization, "before_update")
def _block_governed_delivery_authorization_update(mapper, connection, target):
    raise RuntimeError(
        "fa_governed_delivery_authorizations is append-only — updates are forbidden"
    )


@sa_event.listens_for(FaGovernedDeliveryAuthorization, "before_delete")
def _block_governed_delivery_authorization_delete(mapper, connection, target):
    raise RuntimeError(
        "fa_governed_delivery_authorizations is append-only — deletes are forbidden"
    )


class FaGovernedDeliveryAttempt(Base):
    """Append-only transport attempt evidence (GOV-DELIVERY-TRANSPORT-001).

    Records one real transport attempt bound to a governing authorization.
    outcome is SUCCEEDED or FAILED.

    SUCCEEDED means the artifact bytes were actually served or transferred.
    SUCCEEDED != customer receipt. Customer receipt evidence requires portal
    access confirmation (a separate concern).

    Non-empty ``report_fingerprint`` is required at the service layer before
    insert; SUCCEEDED rows additionally carry ``artifact_sha256`` and
    ``artifact_bytes_length`` computed over the served bytes.

    This is NOT standalone. It is a component of the Field Assessment
    Engagement Substrate and Governance Platform.
    """

    __tablename__ = "fa_governed_delivery_attempts"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    engagement_id: Mapped[str] = mapped_column(String(64), nullable=False)
    authorization_id: Mapped[str] = mapped_column(String(64), nullable=False)
    report_id: Mapped[str] = mapped_column(String(255), nullable=False)
    report_version_id: Mapped[str] = mapped_column(String(64), nullable=False)
    report_fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)
    recipient_type: Mapped[str] = mapped_column(String(64), nullable=False)
    recipient_id: Mapped[str | None] = mapped_column(String(255), nullable=True)
    channel: Mapped[str] = mapped_column(String(64), nullable=False)
    transport_type: Mapped[str] = mapped_column(String(64), nullable=False)
    artifact_sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
    artifact_bytes_length: Mapped[int | None] = mapped_column(Integer, nullable=True)
    attempted_by: Mapped[str] = mapped_column(String(255), nullable=False)
    actor_type: Mapped[str] = mapped_column(String(32), nullable=False)
    attempted_at: Mapped[str] = mapped_column(String(64), nullable=False)
    outcome: Mapped[str] = mapped_column(String(32), nullable=False)
    failure_code: Mapped[str | None] = mapped_column(String(128), nullable=True)
    provider_ref: Mapped[str | None] = mapped_column(String(255), nullable=True)
    schema_version: Mapped[str] = mapped_column(
        String(16), nullable=False, default="1.0"
    )

    __table_args__ = (
        Index(
            "ix_fa_governed_delivery_attempts_tenant_auth",
            "tenant_id",
            "authorization_id",
        ),
        Index(
            "ix_fa_governed_delivery_attempts_tenant_version",
            "tenant_id",
            "report_version_id",
        ),
        Index(
            "ix_fa_governed_delivery_attempts_tenant_engagement",
            "tenant_id",
            "engagement_id",
        ),
    )


@sa_event.listens_for(FaGovernedDeliveryAttempt, "before_update")
def _block_governed_delivery_attempt_update(mapper, connection, target):
    raise RuntimeError(
        "fa_governed_delivery_attempts is append-only — updates are forbidden"
    )


@sa_event.listens_for(FaGovernedDeliveryAttempt, "before_delete")
def _block_governed_delivery_attempt_delete(mapper, connection, target):
    raise RuntimeError(
        "fa_governed_delivery_attempts is append-only — deletes are forbidden"
    )


class FaGovernedDeliveryReceipt(Base):
    """Append-only customer acknowledgment of a delivered artifact
    (FG-C1-PORTAL-GOVERNED-DELIVERY-001, C1-GAP-0003).

    One row records that an authenticated portal user, acting through an
    active named portal membership, explicitly acknowledged receipt of the
    exact artifact made available by one SUCCEEDED governed delivery attempt.

    A receipt is not acceptance of findings, risk acceptance, remediation
    approval, certification, legal acceptance or evidence that every page was
    reviewed. It is not cryptographically signed. Downloads are audit events,
    never receipts.

    Idempotency identity: one receipt per (tenant, delivery attempt, recipient
    membership) — the attempt is immutable, so a repeat acknowledgment of the
    same delivery by the same membership is the same receipt.

    This is NOT standalone. It is a tenant-scoped component of the Field
    Assessment Engagement Substrate.
    """

    __tablename__ = "fa_governed_delivery_receipts"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(255), nullable=False)
    engagement_id: Mapped[str] = mapped_column(String(64), nullable=False)
    delivery_request_id: Mapped[str] = mapped_column(String(64), nullable=False)
    authorization_id: Mapped[str] = mapped_column(String(64), nullable=False)
    delivery_attempt_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("fa_governed_delivery_attempts.id"), nullable=False
    )
    report_id: Mapped[str] = mapped_column(String(255), nullable=False)
    report_version_id: Mapped[str] = mapped_column(String(64), nullable=False)
    report_version: Mapped[int] = mapped_column(Integer, nullable=False)
    manifest_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    artifact_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    recipient_membership_id: Mapped[str] = mapped_column(String(255), nullable=False)
    portal_user_id: Mapped[str] = mapped_column(String(255), nullable=False)
    acknowledged_at: Mapped[str] = mapped_column(String(64), nullable=False)
    correlation_id: Mapped[str] = mapped_column(String(128), nullable=False)
    schema_version: Mapped[str] = mapped_column(
        String(16), nullable=False, default="1.0"
    )

    __table_args__ = (
        UniqueConstraint(
            "tenant_id",
            "delivery_attempt_id",
            "recipient_membership_id",
            name="uq_fa_governed_delivery_receipts_attempt_member",
        ),
        Index(
            "ix_fa_governed_delivery_receipts_tenant_member",
            "tenant_id",
            "engagement_id",
            "recipient_membership_id",
        ),
    )


@sa_event.listens_for(FaGovernedDeliveryReceipt, "before_update")
def _block_governed_delivery_receipt_update(mapper, connection, target):
    raise RuntimeError(
        "fa_governed_delivery_receipts is append-only — updates are forbidden"
    )


@sa_event.listens_for(FaGovernedDeliveryReceipt, "before_delete")
def _block_governed_delivery_receipt_delete(mapper, connection, target):
    raise RuntimeError(
        "fa_governed_delivery_receipts is append-only — deletes are forbidden"
    )


# ---------------------------------------------------------------------------
# FG-C1-CUSTOMER-REMEDIATION-LOOP-001 (I-4) — governed remediation ledger
# ---------------------------------------------------------------------------


class FaRemediationEvent(Base):
    """Append-only, release-bound decision and evidence ledger of the governed
    customer remediation loop (FG-C1-CUSTOMER-REMEDIATION-LOOP-001, C1-GAP-0005).

    The remediation identity and current state are the canonical Remediation
    Authority task (``fa_rem_task``, migration 0144) and its state machine;
    verification records are ``fa_rem_verification``.  This table is the
    engagement- and release-bound history of every material decision: who
    (server-derived identity only), what, the state before and after, the
    disclosed report version the customer acted on, the submitted evidence
    document and its server-computed SHA-256, and a per-remediation hash chain.

    A customer evidence submission is an assertion with a recorded digest; it
    is not verified evidence.  Only a VERIFICATION_DECIDED event with outcome
    VERIFIED by an authorized human verifier, followed by a REMEDIATION_CLOSED
    event by a different authorized human, closes a finding.

    This is NOT standalone. It is a tenant-scoped component of the Field
    Assessment Engagement Substrate.
    """

    __tablename__ = "fa_remediation_events"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(255), nullable=False)
    engagement_id: Mapped[str] = mapped_column(String(64), nullable=False)
    finding_id: Mapped[str] = mapped_column(String(64), nullable=False)
    # The canonical Remediation Authority task (fa_rem_task.id). The foreign
    # key and same-tenant parent check are enforced by migration 0220.
    remediation_id: Mapped[str] = mapped_column(String(64), nullable=False)
    sequence: Mapped[int] = mapped_column(Integer, nullable=False)
    event_type: Mapped[str] = mapped_column(String(48), nullable=False)
    actor_kind: Mapped[str] = mapped_column(String(32), nullable=False)
    actor_id: Mapped[str] = mapped_column(String(255), nullable=False)
    membership_id: Mapped[str | None] = mapped_column(String(255), nullable=True)
    from_state: Mapped[str | None] = mapped_column(String(32), nullable=True)
    to_state: Mapped[str | None] = mapped_column(String(32), nullable=True)
    report_id: Mapped[str | None] = mapped_column(String(255), nullable=True)
    report_version: Mapped[int | None] = mapped_column(Integer, nullable=True)
    manifest_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    payload: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    internal_payload: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    content_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    prev_event_sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
    event_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    idempotency_key: Mapped[str] = mapped_column(String(128), nullable=False)
    correlation_id: Mapped[str] = mapped_column(String(128), nullable=False)
    recorded_at: Mapped[str] = mapped_column(String(64), nullable=False)
    schema_version: Mapped[str] = mapped_column(
        String(16), nullable=False, default="1.0"
    )

    __table_args__ = (
        UniqueConstraint(
            "tenant_id",
            "remediation_id",
            "sequence",
            name="uq_fa_remediation_events_sequence",
        ),
        UniqueConstraint(
            "tenant_id",
            "remediation_id",
            "idempotency_key",
            name="uq_fa_remediation_events_idempotency",
        ),
        Index(
            "uq_fa_remediation_events_opened",
            "tenant_id",
            "engagement_id",
            "finding_id",
            unique=True,
            sqlite_where=text("event_type = 'REMEDIATION_OPENED'"),
            postgresql_where=text("event_type = 'REMEDIATION_OPENED'"),
        ),
        Index(
            "ix_fa_remediation_events_engagement",
            "tenant_id",
            "engagement_id",
            "event_type",
            "recorded_at",
        ),
    )


@sa_event.listens_for(FaRemediationEvent, "before_update")
def _block_remediation_event_update(mapper, connection, target):
    raise RuntimeError("fa_remediation_events is append-only — updates are forbidden")


@sa_event.listens_for(FaRemediationEvent, "before_delete")
def _block_remediation_event_delete(mapper, connection, target):
    raise RuntimeError("fa_remediation_events is append-only — deletes are forbidden")


# ---------------------------------------------------------------------------
# L14-SCAN-INTEGRITY-001 — canonical scanner evidence envelopes + custody
# ---------------------------------------------------------------------------


class FaScanEvidenceEnvelope(Base):
    """Canonical scanner evidence envelope with SHA-256 payload digest.

    One row per scanner execution.  The row binds the payload digest to the
    scanner identity, tenant, engagement, and authorization reference.  The
    raw payload itself is stored in fa_scan_results; this row carries only the
    digest and provenance metadata.

    payload_digest format: ``"sha256:<hex>"`` (algorithm-prefixed).
    provenance_status lifecycle: UNVERIFIED → VERIFIED_INTEGRITY_ONLY or
        VERIFIED_AUTHENTIC after digest check; INVALID on mismatch.

    L14-SCAN-INTEGRITY-001 (migration 0201).
    """

    __tablename__ = "fa_scan_evidence_envelopes"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    engagement_id: Mapped[str] = mapped_column(String(64), nullable=False)
    scan_result_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    scan_job_id: Mapped[str | None] = mapped_column(PgUuidString(), nullable=True)

    schema_version: Mapped[str] = mapped_column(
        String(16), nullable=False, default="1.0"
    )
    scanner_id: Mapped[str] = mapped_column(String(128), nullable=False)
    scanner_version: Mapped[str | None] = mapped_column(String(64), nullable=True)
    authorization_ref: Mapped[str | None] = mapped_column(PgUuidString(), nullable=True)
    authorization_version: Mapped[int | None] = mapped_column(Integer, nullable=True)

    collected_at: Mapped[str] = mapped_column(PgTimestamptzString(), nullable=False)
    collection_status: Mapped[str] = mapped_column(
        String(32), nullable=False, default="complete"
    )
    source_type: Mapped[str] = mapped_column(String(128), nullable=False)
    source_id: Mapped[str | None] = mapped_column(String(255), nullable=True)

    payload_digest: Mapped[str] = mapped_column(Text, nullable=False)
    canonicalization_ver: Mapped[str] = mapped_column(
        String(16), nullable=False, default="1.0"
    )
    provenance_status: Mapped[str] = mapped_column(
        String(32), nullable=False, default="UNVERIFIED"
    )
    signature_ref: Mapped[str | None] = mapped_column(Text, nullable=True)

    data_sensitivity: Mapped[str] = mapped_column(
        String(32), nullable=False, default="internal"
    )
    correlation_id: Mapped[str | None] = mapped_column(String(255), nullable=True)

    # L14-SCAN-RUNNER-INTEGRITY-001 (migration 0204): runtime capture metadata.
    # observation_path locates the digested sub-payload inside the stored
    # fa_scan_results.raw_payload (e.g. "hosts[2]"; "$" = whole payload).
    observation_path: Mapped[str | None] = mapped_column(String(255), nullable=True)
    customer_receipt_id: Mapped[str | None] = mapped_column(
        PgUuidString(), nullable=True
    )
    authorization_proof_level: Mapped[str | None] = mapped_column(
        String(64), nullable=True
    )
    payload_size_bytes: Mapped[int | None] = mapped_column(Integer, nullable=True)

    created_at: Mapped[str] = mapped_column(PgTimestamptzString(), nullable=False)
    updated_at: Mapped[str] = mapped_column(PgTimestamptzString(), nullable=False)

    __table_args__ = (
        Index(
            "uq_fa_scan_evidence_env_observation",
            "tenant_id",
            "scan_result_id",
            "source_type",
            "source_id",
            unique=True,
        ),
        Index(
            "ix_fa_scan_evidence_env_tenant_eng",
            "tenant_id",
            "engagement_id",
        ),
        Index(
            "ix_fa_scan_evidence_env_scan_result",
            "scan_result_id",
        ),
        Index(
            "ix_fa_scan_evidence_env_provenance",
            "provenance_status",
        ),
    )


class FaEvidenceCustodyEvent(Base):
    """Append-only chain-of-custody event for scanner evidence envelopes.

    One row per custody transition.  Records who handled evidence, when,
    and what state transition occurred.  The DB trigger
    ``fa_evidence_custody_append_only_trigger`` prevents UPDATE and DELETE
    at the database level (defence in depth).

    L14-SCAN-INTEGRITY-001 (migration 0201).
    """

    __tablename__ = "fa_evidence_custody_events"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    evidence_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    tenant_id: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    engagement_id: Mapped[str] = mapped_column(String(64), nullable=False)
    event_type: Mapped[str] = mapped_column(String(64), nullable=False)
    actor: Mapped[str] = mapped_column(String(255), nullable=False)
    actor_type: Mapped[str] = mapped_column(
        String(32), nullable=False, default="system"
    )
    from_state: Mapped[str | None] = mapped_column(String(64), nullable=True)
    to_state: Mapped[str | None] = mapped_column(String(64), nullable=True)
    reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    correlation_id: Mapped[str | None] = mapped_column(String(255), nullable=True)
    digest_ref: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[str] = mapped_column(String(64), nullable=False)

    __table_args__ = (
        Index(
            "ix_fa_evidence_custody_tenant_eng",
            "tenant_id",
            "engagement_id",
        ),
        Index("ix_fa_evidence_custody_evidence", "evidence_id"),
    )


_ENVELOPE_IMMUTABLE_FIELDS = (
    "tenant_id",
    "engagement_id",
    "scan_job_id",
    "scanner_id",
    "source_type",
    "source_id",
    "observation_path",
    "payload_digest",
    "canonicalization_ver",
    "schema_version",
    "collected_at",
    "collection_status",
    "authorization_ref",
    "authorization_version",
    "customer_receipt_id",
    "authorization_proof_level",
)


@sa_event.listens_for(FaScanEvidenceEnvelope, "before_update")
def _block_envelope_digest_mutation(mapper, connection, target):
    """Captured evidence identity and digest are immutable (mirrors the 0204 trigger).

    The only permitted changes: provenance_status may move to INVALID (one-way)
    and scan_result_id may become NULL (FK ON DELETE SET NULL).
    """
    from sqlalchemy import inspect as _sa_inspect

    state = _sa_inspect(target)
    for name in _ENVELOPE_IMMUTABLE_FIELDS:
        hist = state.attrs[name].history
        if hist.has_changes() and hist.deleted:
            raise ValueError(f"fa_scan_evidence_envelopes.{name} is immutable")
    prov = state.attrs["provenance_status"].history
    if prov.has_changes() and prov.deleted:
        if target.provenance_status != "INVALID" or prov.deleted[0] == "INVALID":
            raise ValueError("provenance_status may only transition to INVALID")
    sr = state.attrs["scan_result_id"].history
    if sr.has_changes() and sr.deleted and target.scan_result_id is not None:
        raise ValueError("fa_scan_evidence_envelopes.scan_result_id is immutable")


@sa_event.listens_for(FaEvidenceCustodyEvent, "before_update")
def _block_custody_event_update(mapper, connection, target):
    raise RuntimeError(
        "fa_evidence_custody_events is append-only — updates are forbidden"
    )


@sa_event.listens_for(FaEvidenceCustodyEvent, "before_delete")
def _block_custody_event_delete(mapper, connection, target):
    raise RuntimeError(
        "fa_evidence_custody_events is append-only — deletes are forbidden"
    )
