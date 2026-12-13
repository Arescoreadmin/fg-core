"""Customer remediation evidence attachments — FG-C1-CUSTOMER-REMEDIATION-CLOSEOUT-001 (I-4.1).

This subsystem is NOT standalone. It is a tenant-scoped component of the Field
Assessment Engagement Substrate.

A file a customer attaches to remediation evidence is stored through the
canonical artifact authority: one ``fa_artifacts`` row (``artifact_type``
``remediation_evidence``, migration 0221) whose bytes go through
``services.field_assessment.artifact_intake``. Its server-computed SHA-256,
size, content type and display name are bound into the
``EVIDENCE_SUBMITTED`` payload of the remediation ledger (0220), so the hash
chain covers them.

Boundaries:

* an attachment is a customer assertion, never assessment evidence: no
  evidence provenance row, no report input, no change to an issued report;
* it is readable only through its remediation: the engagement's own named
  members (customer route) and the verifier of that remediation (operator
  route); every other path answers "not found";
* integrity is re-verified from the stored bytes at every read and at the
  verification decision: the ledger digest, the artifact row and the bytes
  must agree.

Limits are sized for the portal BFF (a serverless request body stays below
4.5 MB): at most :data:`MAX_FILES` files and :data:`MAX_TOTAL_BYTES` bytes in
one submission. The content-type allowlist is mirrored exactly by the portal
(``apps/portal/lib/remediationAttachments.ts``; parity is tested).
"""

from __future__ import annotations

import json
import re
import unicodedata
import uuid
from dataclasses import dataclass
from typing import Any, BinaryIO, Mapping, Sequence

from sqlalchemy import select
from sqlalchemy.orm import Session

from api.db_models_field_assessment import FaArtifact
from services.field_assessment import artifact_intake as intake

ARTIFACT_TYPE = "remediation_evidence"
RETENTION_CLASS = "standard_3y"
MAX_FILES = 5
MAX_TOTAL_BYTES = 4 * 1024 * 1024
MAX_FILENAME_CHARS = 120

# Exact allowlist (the portal mirrors it; tests/security parity).
ALLOWED_CONTENT_TYPES: frozenset[str] = frozenset(
    {
        "application/pdf",
        "image/png",
        "image/jpeg",
        "text/plain",
        "text/csv",
        "application/json",
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    }
)

# Leading-byte signatures: a declared type must match the bytes.
_SIGNATURES: dict[str, tuple[bytes, ...]] = {
    "application/pdf": (b"%PDF-",),
    "image/png": (b"\x89PNG\r\n\x1a\n",),
    "image/jpeg": (b"\xff\xd8\xff",),
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document": (
        b"PK\x03\x04",
    ),
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet": (
        b"PK\x03\x04",
    ),
}
_TEXT_TYPES = frozenset({"text/plain", "text/csv", "application/json"})

_ID_NAMESPACE = uuid.UUID("6f1c2d4e-8a1b-4c7d-9e2f-0a1b2c3d4e5f")
_HEX64 = re.compile(r"^[0-9a-f]{64}$")

# Integrity results (re-derived from stored bytes at every check).
BYTES_MATCH = "BYTES_MATCH"
RECORD_MISSING = "RECORD_MISSING"
RECORD_MISMATCH = "RECORD_MISMATCH"
BYTES_UNAVAILABLE = "BYTES_UNAVAILABLE"
BYTES_MISMATCH = "BYTES_MISMATCH"


class AttachmentRejected(Exception):
    """A refused attachment (HTTP status, stable code, audit reason)."""

    def __init__(self, status: int, code: str, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message


@dataclass(frozen=True)
class ScreenedFile:
    filename: str
    content_type: str
    data: bytes
    sha256: str

    @property
    def size_bytes(self) -> int:
        return len(self.data)


def safe_filename(raw: str | None) -> str:
    """Display name only (never a path): last path segment, printable,
    bounded. Storage never uses it."""
    name = (raw or "").replace("\\", "/").rsplit("/", 1)[-1]
    name = unicodedata.normalize("NFC", name)
    name = "".join(
        ch for ch in name if unicodedata.category(ch)[0] != "C" and ch not in '"<>'
    ).strip(" .")
    return (name or "attachment")[:MAX_FILENAME_CHARS]


def content_matches_type(data: bytes, content_type: str) -> bool:
    """True when the bytes are plausibly of the declared allowlisted type."""
    if content_type in _SIGNATURES:
        return any(data.startswith(sig) for sig in _SIGNATURES[content_type])
    if content_type in _TEXT_TYPES:
        if b"\x00" in data:
            return False
        try:
            text = data.decode("utf-8-sig")
        except UnicodeDecodeError:
            return False
        if content_type == "application/json":
            try:
                json.loads(text)
            except ValueError:
                return False
        return True
    return False


def screen(
    files: Sequence[tuple[str | None, str | None, bytes]],
    expected_sha256: Sequence[str],
) -> list[ScreenedFile]:
    """Validate one submission: (filename, declared type, bytes) per file.

    Raises :class:`AttachmentRejected` on the first violation; nothing is
    stored by this function."""
    if not files:
        raise AttachmentRejected(
            422, "ATTACHMENT_REQUIRED", "Attach at least one file."
        )
    if len(files) > MAX_FILES:
        raise AttachmentRejected(
            413,
            "ATTACHMENT_TOO_MANY",
            f"At most {MAX_FILES} files can be attached to one submission.",
        )
    if expected_sha256 and len(expected_sha256) != len(files):
        raise AttachmentRejected(
            422,
            "ATTACHMENT_DIGEST_COUNT",
            "Provide one expected SHA-256 per file, or none.",
        )
    out: list[ScreenedFile] = []
    total = 0
    for i, (name, declared, data) in enumerate(files):
        total += len(data)
        if total > MAX_TOTAL_BYTES:
            raise AttachmentRejected(
                413,
                "ATTACHMENT_OVERSIZED",
                f"Attachments exceed the {MAX_TOTAL_BYTES // (1024 * 1024)} MB limit.",
            )
        if not data:
            raise AttachmentRejected(
                422, "ATTACHMENT_EMPTY", "An attached file is empty."
            )
        ct = intake.normalize_content_type(declared)
        if ct not in ALLOWED_CONTENT_TYPES:
            raise AttachmentRejected(
                415,
                "ATTACHMENT_UNSUPPORTED_TYPE",
                "This file type cannot be attached.",
            )
        if not content_matches_type(data, ct):
            raise AttachmentRejected(
                415,
                "ATTACHMENT_CONTENT_MISMATCH",
                "The file content does not match its declared type.",
            )
        sha = intake.file_sha256(data)
        if expected_sha256:
            claimed = (expected_sha256[i] or "").strip().lower()
            if not _HEX64.match(claimed) or not intake.digests_match(sha, claimed):
                raise AttachmentRejected(
                    422,
                    "ATTACHMENT_DIGEST_MISMATCH",
                    "A supplied digest does not match the received file.",
                )
        out.append(ScreenedFile(safe_filename(name), ct, data, sha))
    return out


def screen_streams(
    files: Sequence[tuple[str | None, str | None, BinaryIO]],
    expected_sha256: Sequence[str],
) -> list[ScreenedFile]:
    """Reject excess files before reading; bound total allocation to the limit + 1."""
    if len(files) > MAX_FILES:
        raise AttachmentRejected(
            413,
            "ATTACHMENT_TOO_MANY",
            f"At most {MAX_FILES} files can be attached to one submission.",
        )
    raw: list[tuple[str | None, str | None, bytes]] = []
    total = 0
    for name, declared, stream in files:
        data = stream.read(MAX_TOTAL_BYTES - total + 1)
        total += len(data)
        if total > MAX_TOTAL_BYTES:
            raise AttachmentRejected(
                413,
                "ATTACHMENT_OVERSIZED",
                f"Attachments exceed the {MAX_TOTAL_BYTES // (1024 * 1024)} MB limit.",
            )
        raw.append((name, declared, data))
    return screen(raw, expected_sha256)


def attachment_id(tenant_id: str, remediation_id: str, key: str, index: int) -> str:
    """Deterministic per (tenant, remediation, idempotency key, position), so a
    replayed submission produces the identical ledger payload."""
    return str(
        uuid.uuid5(
            _ID_NAMESPACE, f"{tenant_id}\x1f{remediation_id}\x1f{key}\x1f{index}"
        )
    )


def ledger_entries(
    tenant_id: str, remediation_id: str, key: str, files: Sequence[ScreenedFile]
) -> list[dict[str, Any]]:
    """The attachment records bound into the EVIDENCE_SUBMITTED payload."""
    return [
        {
            "artifact_id": attachment_id(tenant_id, remediation_id, key, i),
            "filename": f.filename,
            "content_type": f.content_type,
            "size_bytes": f.size_bytes,
            "sha256": f.sha256,
        }
        for i, f in enumerate(files)
    ]


def bound_attachment(
    events: Sequence[Any], artifact_id: str
) -> Mapping[str, Any] | None:
    """The ledger record of ``artifact_id`` in this remediation, if any."""
    for ev in events:
        if ev.event_type != "EVIDENCE_SUBMITTED":
            continue
        for att in (ev.payload or {}).get("attachments") or []:
            if isinstance(att, Mapping) and att.get("artifact_id") == artifact_id:
                return att
    return None


def all_attachments(events: Sequence[Any]) -> list[tuple[str, Mapping[str, Any]]]:
    """(evidence event id, attachment record) for every bound attachment."""
    out: list[tuple[str, Mapping[str, Any]]] = []
    for ev in events:
        if ev.event_type != "EVIDENCE_SUBMITTED":
            continue
        for att in (ev.payload or {}).get("attachments") or []:
            if isinstance(att, Mapping):
                out.append((ev.id, att))
    return out


def _row(
    db: Session, *, tenant_id: str, engagement_id: str, artifact_id: str
) -> FaArtifact | None:
    return db.execute(
        select(FaArtifact).where(
            FaArtifact.id == artifact_id,
            FaArtifact.tenant_id == tenant_id,
            FaArtifact.engagement_id == engagement_id,
            FaArtifact.artifact_type == ARTIFACT_TYPE,
        )
    ).scalar_one_or_none()


def verified_bytes(
    db: Session, *, tenant_id: str, engagement_id: str, att: Mapping[str, Any]
) -> tuple[str, bytes | None, FaArtifact | None]:
    """(integrity result, bytes when BYTES_MATCH, row) for one bound attachment.

    The ledger record is authoritative; the artifact row and the stored bytes
    must both agree with it."""
    row = _row(
        db,
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        artifact_id=str(att.get("artifact_id") or ""),
    )
    if row is None or row.deleted_at is not None:
        return RECORD_MISSING, None, row
    size = int(att.get("size_bytes") or 0)
    if (
        row.sha256 != att.get("sha256")
        or row.size_bytes != size
        or row.content_type != att.get("content_type")
    ):
        return RECORD_MISMATCH, None, row
    try:
        data = intake.artifact_store().read(row.storage_key, max_bytes=max(size, 1))
    except intake.ArtifactStoreError:
        return BYTES_UNAVAILABLE, None, row
    if len(data) != size or not intake.digests_match(
        intake.file_sha256(data), str(att.get("sha256") or "")
    ):
        return BYTES_MISMATCH, None, row
    return BYTES_MATCH, data, row


def integrity_map(
    db: Session, *, tenant_id: str, engagement_id: str, events: Sequence[Any]
) -> dict[str, str]:
    """artifact_id -> integrity result for every attachment of a remediation."""
    return {
        str(att.get("artifact_id")): verified_bytes(
            db, tenant_id=tenant_id, engagement_id=engagement_id, att=att
        )[0]
        for _, att in all_attachments(events)
    }


def store_files(
    db: Session,
    *,
    tenant_id: str,
    engagement_id: str,
    entries: Sequence[Mapping[str, Any]],
    files: Sequence[ScreenedFile],
    created_by: str,
    created_at: str,
    written: list[str],
) -> list[FaArtifact]:
    """Write bytes and their ``fa_artifacts`` rows (same transaction as the
    ledger event). Every storage key written is appended to ``written`` so
    the caller can remove the bytes if the transaction does not commit."""
    store = intake.artifact_store()
    rows: list[FaArtifact] = []
    for entry, f in zip(entries, files, strict=True):
        key = store.put(
            str(entry["artifact_id"]),
            intake.MIME_SUFFIX.get(f.content_type, ".bin"),
            f.data,
        )
        written.append(key)
        row = FaArtifact(
            id=str(entry["artifact_id"]),
            tenant_id=tenant_id,
            engagement_id=engagement_id,
            artifact_type=ARTIFACT_TYPE,
            storage_key=key,
            sha256=f.sha256,
            size_bytes=f.size_bytes,
            content_type=f.content_type,
            created_by=created_by[:255],
            created_at=created_at,
            retention_class=RETENTION_CLASS,
            legal_hold=False,
        )
        db.add(row)
        rows.append(row)
    db.flush()
    return rows


def download_headers(att: Mapping[str, Any]) -> dict[str, str]:
    """Headers for serving attachment bytes: never rendered inline."""
    name = safe_filename(str(att.get("filename") or "attachment"))
    ascii_name = name.encode("ascii", "ignore").decode() or "attachment"
    return {
        "Cache-Control": "no-store",
        "Pragma": "no-cache",
        "X-Content-Type-Options": "nosniff",
        "Content-Security-Policy": "sandbox; default-src 'none'",
        "Content-Disposition": f'attachment; filename="{ascii_name}"',
        "X-FG-Artifact-SHA256": str(att.get("sha256") or ""),
    }
