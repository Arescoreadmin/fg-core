"""Canonical artifact intake primitives for ``fa_artifacts``.

This subsystem is NOT standalone. It is a tenant-scoped component of the Field
Assessment Engagement Substrate.

One authority, shared by every route that stores artifact bytes (the operator
evidence upload, ``POST /field-assessment/engagements/{eid}/artifacts/upload``,
and governed customer remediation attachments, FG-C1-CUSTOMER-REMEDIATION-
CLOSEOUT-001):

* the authoritative SHA-256 is always computed by the server from the received
  bytes; a client digest is only ever compared, in constant time;
* declared content types are normalized before any allowlist comparison;
* both workflows use the same filesystem layout and path authority.
  Remediation attachments use :class:`LocalArtifactStore` for atomic writes
  and bounded reads; operator uploads retain their existing path-based write
  behavior through the extracted path helper. Durable production storage is
  an activation prerequisite and is NOT provisioned here (artifacts live
  under ``FG_ARTIFACTS_DIR``).

Callers own authorization, the allowlists and their audit events.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import uuid
from pathlib import Path

# File-name suffix by normalized content type (unknown types store as .bin).
MIME_SUFFIX: dict[str, str] = {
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
    "image/png": ".png",
    "image/jpeg": ".jpg",
}

STORE_SUBDIR = "evidence_files"


class ArtifactStoreError(Exception):
    """Stored bytes are unavailable (missing, outside the store, oversized)."""


def file_sha256(data: bytes) -> str:
    """SHA-256 of raw bytes. Always computed server-side."""
    return hashlib.sha256(data).hexdigest()


def digests_match(server_hex: str, client_hex: str) -> bool:
    """Constant-time comparison of hex digests to prevent timing attacks."""
    return hmac.compare_digest(server_hex.lower(), client_hex.lower())


def normalize_content_type(declared: str | None) -> str:
    """Media type without parameters (charset, boundary), lower-cased."""
    return (declared or "").split(";")[0].strip().lower()


def store_root() -> Path:
    """Read at call time so tests (and operators) can point it elsewhere."""
    return Path(os.environ.get("FG_ARTIFACTS_DIR", "artifacts")) / STORE_SUBDIR


def artifact_store_path(artifact_id: str, suffix: str) -> Path:
    """Filesystem path of a stored artifact (creates the store directory)."""
    base = store_root()
    base.mkdir(parents=True, exist_ok=True)
    return base / f"{artifact_id}{suffix}"


class LocalArtifactStore:
    """Local filesystem byte store (``FG_ARTIFACTS_DIR/evidence_files``)."""

    kind = "local_filesystem"

    def put(self, artifact_id: str, suffix: str, data: bytes) -> str:
        """Write bytes atomically under a new name; return the storage key.

        A partially written file is never visible under the final name, and
        an existing artifact is never overwritten."""
        path = artifact_store_path(artifact_id, suffix)
        tmp = path.with_name(f".{path.name}.{uuid.uuid4().hex}.part")
        try:
            with open(tmp, "xb") as fh:
                fh.write(data)
                fh.flush()
                os.fsync(fh.fileno())
            os.link(tmp, path)  # fails if the final name already exists
        finally:
            tmp.unlink(missing_ok=True)
        return str(path)

    def _resolve(self, storage_key: str) -> Path:
        root = store_root().resolve()
        try:
            path = Path(storage_key).resolve()
        except (OSError, RuntimeError, ValueError) as exc:
            raise ArtifactStoreError("storage key unresolvable") from exc
        if path.parent != root:
            raise ArtifactStoreError("storage key outside the artifact store")
        return path

    def read(self, storage_key: str, *, max_bytes: int) -> bytes:
        """Stored bytes; refuses keys outside the store and oversized files."""
        path = self._resolve(storage_key)
        try:
            with open(path, "rb") as fh:
                data = fh.read(max_bytes + 1)
        except OSError as exc:
            raise ArtifactStoreError("stored bytes unavailable") from exc
        if len(data) > max_bytes:
            raise ArtifactStoreError("stored bytes exceed the recorded bound")
        return data

    def remove(self, storage_key: str) -> None:
        """Best-effort removal of bytes whose database row was never committed."""
        try:
            self._resolve(storage_key).unlink(missing_ok=True)
        except (ArtifactStoreError, OSError):
            pass


def artifact_store() -> LocalArtifactStore:
    """The configured artifact byte store (the local filesystem store today)."""
    return LocalArtifactStore()
