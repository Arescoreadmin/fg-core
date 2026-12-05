"""Stable synthetic trust identity for cross-process PostgreSQL proofs (TEST ONLY).

This subsystem is NOT standalone. It is a tenant-scoped component of the Field Assessment Engagement Substrate.

``services.governance.trust_binding_fake.TrustBindingFake`` generates a new
Ed25519 key per process, so a report signed in one process can never verify
in another. Proving that a signature survives a schema migration across
application processes needs the same synthetic identity in every process.

``StableSyntheticTrustBackend`` implements the canonical
``TrustBindingBackend`` protocol (sign / verify per trust role) with keys
derived deterministically from a synthetic seed, and is used through the
canonical ``TrustBindingAuthority``; nothing in the signing or verification
path is replaced. It refuses production and staging environments exactly as
the fake does. The seed is synthetic test material, never a production key.

``derive_public_key`` and ``independent_verify_report`` re-implement the
public contract (key derivation, the domain-separated signing bytes and the
manifest hash) without importing the application, for independent checks.
"""

from __future__ import annotations

import base64
import hashlib
import json
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

ISSUER = "stable-synthetic-test-only"
_KDF_LABEL = b"frostgate.test.stable-trust-identity.v1"
REPORT_DOMAIN = "frostgate.report-proof.v1"


def _private_key(seed: bytes, role_value: str) -> Ed25519PrivateKey:
    material = hashlib.sha256(
        _KDF_LABEL + b"\0" + seed + b"\0" + role_value.encode()
    ).digest()
    return Ed25519PrivateKey.from_private_bytes(material)


def derive_public_key(seed: bytes, role_value: str) -> bytes:
    """Raw Ed25519 public key for *role_value* under *seed*."""
    return _private_key(seed, role_value).public_key().public_bytes_raw()


class StableSyntheticTrustBackend:
    """Deterministic per-role Ed25519 backend; same seed → same keys in every process."""

    def __init__(self, seed: bytes) -> None:
        from services.governance.trust_binding_fake import _assert_not_production

        _assert_not_production()
        if len(seed) < 16:
            raise ValueError("synthetic seed must be at least 16 bytes")
        self._seed = seed

    def sign(self, role: Any, payload: bytes) -> Any:
        from services.cgin.key_management.vault_transit import ManagedSignature

        priv = _private_key(self._seed, role.value)
        pub_raw = priv.public_key().public_bytes_raw()
        return ManagedSignature(
            issuer=ISSUER,
            trust_role=role,
            key_id=f"stable-{role.value}",
            key_version=1,
            algorithm="ed25519",
            public_key_fingerprint=hashlib.sha256(pub_raw).hexdigest(),
            signature="vault:v1:" + base64.b64encode(priv.sign(payload)).decode(),
        )

    def verify(self, role: Any, payload: bytes, signature: str) -> bool:
        parts = signature.split(":", 2)
        if len(parts) != 3 or parts[:2] != ["vault", "v1"]:
            return False
        try:
            pub = Ed25519PublicKey.from_public_bytes(
                derive_public_key(self._seed, role.value)
            )
            pub.verify(base64.b64decode(parts[2], validate=True), payload)
            return True
        except Exception:
            return False


def install(seed: bytes) -> Any:
    """Make the canonical test trust authority use the stable identity in this process."""
    import api.field_assessment as fa
    from services.governance.trust_binding import TrustBindingAuthority

    fa._TEST_TRUST_AUTHORITY = TrustBindingAuthority(StableSyntheticTrustBackend(seed))
    return fa._TEST_TRUST_AUTHORITY


def manifest_hash(report_json: Any) -> str:
    canonical = json.dumps(
        report_json, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def independent_verify_report(row: dict[str, Any], public_key: bytes) -> bool:
    """Verify a stored report row from its public contract alone.

    *row* holds the persisted columns (``report_json`` parsed). The manifest
    hash is re-derived from the content, the domain-separated signing bytes
    are rebuilt from the row, their SHA-256 must equal the stored
    ``trust_signed_payload_sha256``, the stored fingerprint must name
    *public_key*, and the Ed25519 signature must verify under *public_key*.
    """
    if manifest_hash(row["report_json"]) != row["manifest_hash"]:
        return False
    payload = {
        "domain": REPORT_DOMAIN,
        "tenant_id": row["tenant_id"],
        "engagement_id": row["engagement_id"],
        "report_id": row["id"],
        "report_version_id": row["id"],
        "report_fingerprint": row["manifest_hash"],
        "report_schema_version": row["schema_version"],
    }
    signing_bytes = (
        f"{REPORT_DOMAIN}\n"
        + json.dumps(payload, sort_keys=True, separators=(",", ":"))
    ).encode()
    if hashlib.sha256(signing_bytes).hexdigest() != row["trust_signed_payload_sha256"]:
        return False
    if hashlib.sha256(public_key).hexdigest() != row["trust_public_key_fingerprint"]:
        return False
    parts = str(row["trust_signature"] or "").split(":", 2)
    if len(parts) != 3 or parts[:2] != ["vault", "v1"]:
        return False
    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(
            base64.b64decode(parts[2], validate=True), signing_bytes
        )
        return True
    except Exception:
        return False


def independent_verify_legacy(
    report_json: Any, signature_hex: str, public_key: bytes
) -> bool:
    """The legacy Ed25519 contract: signature over SHA-256 of the canonical JSON."""
    canonical = json.dumps(
        report_json, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    )
    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(
            bytes.fromhex(signature_hex),
            hashlib.sha256(canonical.encode("utf-8")).digest(),
        )
        return True
    except Exception:
        return False
