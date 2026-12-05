# api/db_models_governance_report.py
"""SQLAlchemy ORM model for deterministic governance report records.

Infrastructure note (PR 98):
  This file extends Base.metadata with governance_reports table.
  Imported by api.db._ensure_models_imported() so init_db() creates the table.

Immutability contract:
  Once is_finalized=True, report_json and manifest_hash are treated as immutable.
  Enforced at the manager layer (governance_report_manager.py) everywhere and,
  on PostgreSQL, by the 0083 governance_report_immutability_guard trigger.

Tenant isolation:
  All queries must include a tenant_id predicate.
  No DEFAULT 'public' on tenant_id — manager always provides an explicit value.

Schema:
  governance_reports(
    id TEXT PK,
    assessment_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    engagement_id TEXT,
    version INTEGER DEFAULT 1,
    schema_version TEXT DEFAULT '1.0',
    report_type TEXT,
    compiled_by TEXT,
    manifest_hash TEXT NOT NULL,
    report_json JSONB NOT NULL,
    section_hashes JSONB,
    signature TEXT,
    generated_at TEXT NOT NULL,
    is_finalized BOOLEAN DEFAULT FALSE,
    qa_approved_by TEXT,
    qa_approved_at TEXT,
    trust_signature TEXT,
    trust_signing_algorithm TEXT,
    trust_signing_role TEXT,
    trust_signing_key_id TEXT,
    trust_signing_key_version INTEGER,
    trust_public_key_fingerprint TEXT,
    trust_signed_payload_sha256 TEXT,
    trust_signature_schema_version TEXT
  )
"""

from __future__ import annotations

import math
from typing import Any

from sqlalchemy import JSON, Boolean, Index, Integer, String, Text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column, validates

from api.db_models import Base

# FG-C1-PG-RUNTIME-INTEGRITY-001 (C1-GAP-0028): the canonical schema (0055,
# 0064) stores report content as JSONB. construct_schema runs ORM create_all
# before the migrations, so the ORM must declare JSONB on PostgreSQL too: a
# json column has no equality operator and breaks the 0083 immutability
# trigger on every update of a finalized report. SQLite keeps generic JSON.
# Migration 0215 converts existing json columns (identity-preserving or abort).
ReportJSON = JSON().with_variant(JSONB(), "postgresql")


class ReportContentRepresentationError(ValueError):
    """Report content holds a number JSONB would not return unchanged."""


def unrepresentable_number_path(value: Any, path: str = "$") -> str | None:
    """Path of the first number JSONB would return changed, or None.

    Report verification re-derives manifest_hash from the content Python reads
    back. JSONB stores numbers as exact decimals without exponent or sign of
    zero, so a float Python writes in exponent form (abs >= 1e16, e.g.
    ``1e+16``) comes back as an int, and ``-0.0`` comes back as ``0.0``: the
    re-derived hash would never match the signed one. Non-finite floats are
    not JSON. Content holding any of these is refused before it is hashed,
    signed or stored, on every backend, so a report's identity cannot depend
    on the database it was written to (FG-C1-PG-RUNTIME-INTEGRITY-001 H-02).
    """
    if isinstance(value, float):
        if (
            not math.isfinite(value)
            or (value == 0.0 and math.copysign(1.0, value) < 0)
            or "e+" in repr(value)
        ):
            return path
        return None
    if isinstance(value, dict):
        for key, item in value.items():
            found = unrepresentable_number_path(item, f"{path}.{key}")
            if found:
                return found
    elif isinstance(value, (list, tuple)):
        for index, item in enumerate(value):
            found = unrepresentable_number_path(item, f"{path}[{index}]")
            if found:
                return found
    return None


class GovernanceReportRecord(Base):
    """Deterministic governance report record.

    report_json stores the canonical serialized GovernanceReport dict.
    manifest_hash is the SHA-256 over all deterministic fields (excluding itself).
    is_finalized=True marks the record as immutable — manager layer enforces this.
    """

    __tablename__ = "governance_reports"

    @validates("report_json", "section_hashes")
    def _refuse_unrepresentable_numbers(self, key: str, value: Any) -> Any:
        found = unrepresentable_number_path(value)
        if found:
            raise ReportContentRepresentationError(
                f"governance report {key} holds a number PostgreSQL JSONB would"
                f" return changed ({found}); refusing content whose verification"
                " would break"
            )
        return value

    id: Mapped[str] = mapped_column(String(255), primary_key=True)
    assessment_id: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    tenant_id: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    engagement_id: Mapped[str | None] = mapped_column(
        String(255), nullable=True, index=True
    )
    version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    schema_version: Mapped[str] = mapped_column(
        String(32), nullable=False, default="1.0"
    )
    report_type: Mapped[str | None] = mapped_column(Text, nullable=True)
    compiled_by: Mapped[str | None] = mapped_column(Text, nullable=True)
    manifest_hash: Mapped[str] = mapped_column(Text, nullable=False)
    report_json: Mapped[dict] = mapped_column(ReportJSON, nullable=False)
    section_hashes: Mapped[dict | None] = mapped_column(ReportJSON, nullable=True)
    signature: Mapped[str | None] = mapped_column(Text, nullable=True)
    generated_at: Mapped[str] = mapped_column(String(64), nullable=False)
    is_finalized: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    qa_approved_by: Mapped[str | None] = mapped_column(String(255), nullable=True)
    qa_approved_at: Mapped[str | None] = mapped_column(String(64), nullable=True)
    # TRUST-BINDING-001 — Vault Transit IDENTITY-role signature (nullable for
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
            "ix_governance_reports_assessment",
            "assessment_id",
            "tenant_id",
        ),
        Index("ix_governance_reports_tenant", "tenant_id"),
        Index(
            "ix_governance_reports_tenant_engagement_version",
            "tenant_id",
            "engagement_id",
            "version",
        ),
        Index(
            "ix_governance_reports_tenant_engagement_type",
            "tenant_id",
            "engagement_id",
            "report_type",
        ),
        Index(
            "ix_governance_reports_tenant_engagement_finalized",
            "tenant_id",
            "engagement_id",
            "is_finalized",
        ),
        # Version uniqueness for engagement-scoped reports is enforced in PostgreSQL
        # via migration 0065 (partial unique index WHERE engagement_id IS NOT NULL).
        # A full ORM UniqueConstraint is deliberately omitted: in SQLite, NULL=NULL
        # for UNIQUE evaluation, so a non-partial constraint would incorrectly
        # conflict between legacy assessment-scoped records (engagement_id=NULL)
        # that share the same (tenant_id, version=1) pair.
        # The application-layer retry loop in create_engagement_report_route
        # handles the rare race on any backend.
    )
