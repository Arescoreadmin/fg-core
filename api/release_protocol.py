"""Release authorization protocol (FG-PRODUCTION-RELEASE-AUTHORITY-001B).

Pure, database-free authority for the documents that govern schema execution:

* Message types (each with its own signing domain, so a signature for one
  purpose can never be presented as another): ``trust_policy``,
  ``build_attestation``, ``bootstrap_approval``, ``release_approval``,
  ``revocation``, ``recovery_approval``, ``trust_update`` and the unsigned
  ``execution_receipt``.
* Envelope: ``{"protocol", "version", "type", "payload", "signatures"}``.
  Signed bytes = ``b"FG-RELEASE-AUTHORITY/v1\\n" + type + b"\\n" +
  canonical_json(payload)`` (``api.signed_artifacts.canonical_json``: sorted
  keys, compact separators, NaN refused). Algorithm: Ed25519 only
  (``cryptography``); no algorithm negotiation.
* Strict parsing: bounded size, duplicate keys refused, floats/NaN refused,
  unknown fields refused, every field type- and format-checked.
* Trust: keys are trusted only through a ``trust_policy`` whose roots are
  pinned independently (configuration fingerprints at bootstrap, the database
  thereafter). A public key inside an approval is never trusted.
* Migration manifest over the exact bytes of the artifact's migrations, read
  once (snapshot) so the verified bytes are the executed bytes.
* Execution receipts: canonical, digest-chained, **unsigned** (integrity is
  relative to an externally recorded digest; see the record). Version 2
  (001B.1) binds the security epoch and trust-policy digest it ran under; a
  receipt is execution-authenticated only by a separate
  ``execution_attestation`` from a dedicated ``execution_attest`` key.
* 001B.1: revocation applies to key material (fingerprints) as well as key
  ids; a trust update may not reintroduce revoked material; the security
  state (policy chain + revocations) has a canonical digest; the offline
  verifier reports each claim separately and never current authority.

No private key is read here; signing exists only in tests and operator tools.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from api.signed_artifacts import canonical_json

PROTOCOL = "frostgate.release-authority"
PROTOCOL_VERSION = 1
DOMAIN = b"FG-RELEASE-AUTHORITY/v1\n"
MAX_DOCUMENT_BYTES = 65_536
MAX_DEPTH = 8
ALGORITHM = "ed25519"

TRUST_POLICY = "trust_policy"
BUILD_ATTESTATION = "build_attestation"
BOOTSTRAP_APPROVAL = "bootstrap_approval"
RELEASE_APPROVAL = "release_approval"
REVOCATION = "revocation"
RECOVERY_APPROVAL = "recovery_approval"
TRUST_UPDATE = "trust_update"
EXECUTION_RECEIPT = "execution_receipt"
# 001B.1: a signed statement by a dedicated execution key that a receipt
# records what the migrator committed (see EXECUTION_ATTESTATION_FIELDS).
EXECUTION_ATTESTATION = "execution_attestation"
SIGNED_TYPES = (
    TRUST_POLICY,
    BUILD_ATTESTATION,
    BOOTSTRAP_APPROVAL,
    RELEASE_APPROVAL,
    REVOCATION,
    RECOVERY_APPROVAL,
    TRUST_UPDATE,
    EXECUTION_ATTESTATION,
)

# Which key purpose may sign which message type. Roots sign trust policies,
# trust updates and bootstrap approvals; operational keys sign the rest.
PURPOSE_FOR_TYPE: Mapping[str, str] = {
    BUILD_ATTESTATION: "build_attest",
    RELEASE_APPROVAL: "release_approve",
    REVOCATION: "revoke",
    RECOVERY_APPROVAL: "recovery_approve",
    EXECUTION_ATTESTATION: "execution_attest",
}
ROOT_SIGNED_TYPES = (TRUST_POLICY, TRUST_UPDATE, BOOTSTRAP_APPROVAL)
PURPOSES = frozenset(PURPOSE_FOR_TYPE.values())
# An execution key must hold no other purpose: an approval key can never
# become an execution key (or the reverse) by accident of policy authoring.
DEDICATED_PURPOSES = frozenset({"execution_attest"})

HARD_MAX_VALIDITY_SECONDS = 7 * 24 * 3600
HARD_MAX_SKEW_SECONDS = 300


class ReleaseAuthorityError(Exception):
    """A fail-closed decision with a stable, sanitized reason code."""

    def __init__(self, code: str, detail: str = "") -> None:
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {detail}" if detail else code)


def _fail(code: str, detail: str = "") -> ReleaseAuthorityError:
    return ReleaseAuthorityError(code, detail)


# ---------------------------------------------------------------------------
# Strict JSON
# ---------------------------------------------------------------------------


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise _fail("authorization_invalid", f"duplicate field {k[:40]}")
        out[k] = v
    return out


def _reject_float(raw: str) -> Any:
    raise _fail("authorization_invalid", "non-integer number")


def _reject_constant(raw: str) -> Any:
    raise _fail("authorization_invalid", "non-finite number")


def _depth(value: Any, d: int = 0) -> int:
    if d > MAX_DEPTH:
        raise _fail("authorization_invalid", "nesting too deep")
    if isinstance(value, dict):
        return max([d] + [_depth(v, d + 1) for v in value.values()])
    if isinstance(value, list):
        return max([d] + [_depth(v, d + 1) for v in value])
    return d


def parse_document(raw: bytes) -> dict[str, Any]:
    """Strictly parse one bounded JSON object."""
    if not isinstance(raw, (bytes, bytearray)):
        raise _fail("authorization_invalid", "not bytes")
    if len(raw) == 0:
        raise _fail("authorization_missing")
    if len(raw) > MAX_DOCUMENT_BYTES:
        raise _fail("authorization_invalid", "document too large")
    try:
        text = bytes(raw).decode("utf-8")
        doc = json.loads(
            text,
            object_pairs_hook=_no_duplicates,
            parse_float=_reject_float,
            parse_constant=_reject_constant,
        )
    except ReleaseAuthorityError:
        raise
    except (UnicodeDecodeError, ValueError):
        raise _fail("authorization_invalid", "not strict JSON") from None
    if not isinstance(doc, dict):
        raise _fail("authorization_invalid", "not an object")
    _depth(doc)
    return doc


def load_document(path: str | Path) -> dict[str, Any]:
    p = Path(path)
    try:
        if p.stat().st_size > MAX_DOCUMENT_BYTES:
            raise _fail("authorization_invalid", "document too large")
        return parse_document(p.read_bytes())
    except FileNotFoundError:
        raise _fail("authorization_missing") from None
    except OSError:
        raise _fail("authorization_missing", "unreadable") from None


# ---------------------------------------------------------------------------
# Field validators
# ---------------------------------------------------------------------------

_UUID = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$"
)
# Release ids as the canonical executor records them (receipts, execution
# attestations, the recovery anchor): a signed approval's RFC 4122 v4 id, or
# the deterministic v5 id the migrator gives a governed trust update
# (uuid5(NAMESPACE_URL, "fg-trust-update:" + successor digest)). Signed
# approvals themselves stay v4-only (``_UUID``).
EXECUTED_RELEASE_ID = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[45][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$"
)
_DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
_COMMIT = re.compile(r"^[0-9a-f]{40}$")
_TS = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
_IDENT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:@/+-]{0,127}$")
_REPO = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,99}/[A-Za-z0-9][A-Za-z0-9._-]{0,99}$")
_VERSION = re.compile(r"^[0-9]{4}[0-9A-Za-z_]{0,28}$")
_ROLE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,62}$")
_KEY_ID = re.compile(r"^[a-z0-9][a-z0-9._-]{2,63}$")


def _obj(
    v: Any, where: str, required: Iterable[str], optional: Iterable[str] = ()
) -> dict[str, Any]:
    if not isinstance(v, dict):
        raise _fail("authorization_invalid", f"{where} not an object")
    req, opt = set(required), set(optional)
    missing = req - v.keys()
    unknown = v.keys() - req - opt
    if missing:
        raise _fail("authorization_invalid", f"{where} missing {sorted(missing)[0]}")
    if unknown:
        raise _fail(
            "authorization_invalid", f"{where} unknown field {sorted(unknown)[0][:40]}"
        )
    return v


def _str(v: Any, where: str, pattern: re.Pattern[str]) -> str:
    if not isinstance(v, str) or not pattern.match(v):
        raise _fail("authorization_invalid", f"{where} malformed")
    return v


def _int(v: Any, where: str, lo: int, hi: int) -> int:
    if not isinstance(v, int) or isinstance(v, bool) or not lo <= v <= hi:
        raise _fail("authorization_invalid", f"{where} out of range")
    return v


def _ts(v: Any, where: str) -> datetime:
    s = _str(v, where, _TS)
    try:
        return datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
    except ValueError:
        raise _fail("authorization_invalid", f"{where} invalid time") from None


def _opt(v: Any, fn: Any, *a: Any) -> Any:
    return None if v is None else fn(v, *a)


def _str_list(
    v: Any, where: str, pattern: re.Pattern[str], lo: int, hi: int, unique: bool = True
) -> list[str]:
    if not isinstance(v, list) or not lo <= len(v) <= hi:
        raise _fail("authorization_invalid", f"{where} length")
    out = [_str(x, where, pattern) for x in v]
    if unique and len(set(out)) != len(out):
        raise _fail("authorization_invalid", f"{where} duplicates")
    return out


def _b64(v: Any, where: str, length: int) -> bytes:
    if not isinstance(v, str) or len(v) > 200:
        raise _fail("authorization_invalid", f"{where} malformed")
    try:
        raw = base64.b64decode(v, validate=True)
    except ValueError:
        raise _fail("authorization_invalid", f"{where} malformed") from None
    if len(raw) != length or base64.b64encode(raw).decode() != v:
        raise _fail("authorization_invalid", f"{where} malformed")
    return raw


def _validity(p: Mapping[str, Any]) -> tuple[datetime, datetime, datetime]:
    issued = _ts(p["issued_at"], "issued_at")
    nbf = _ts(p["not_before"], "not_before")
    exp = _ts(p["expires_at"], "expires_at")
    if not issued <= nbf < exp:
        raise _fail("authorization_invalid", "validity window inverted")
    return issued, nbf, exp


_TARGET_FIELDS = ("environment", "service", "database_id", "schema_revision")


def _target(v: Any, where: str = "target", revision: bool = True) -> dict[str, Any]:
    t = _obj(v, where, _TARGET_FIELDS if revision else _TARGET_FIELDS[:3])
    _str(t["environment"], f"{where}.environment", _IDENT)
    _str(t["service"], f"{where}.service", _IDENT)
    _str(t["database_id"], f"{where}.database_id", _DIGEST)
    if revision:
        _str(t["schema_revision"], f"{where}.schema_revision", _VERSION)
    return t


def _artifact(v: Any) -> dict[str, Any]:
    a = _obj(v, "artifact", ("digest", "attestation_digest"))
    _str(a["digest"], "artifact.digest", _DIGEST)
    _str(a["attestation_digest"], "artifact.attestation_digest", _DIGEST)
    return a


def _manifest_claim(v: Any) -> dict[str, Any]:
    m = _obj(v, "migration_manifest", ("digest", "apply"))
    _str(m["digest"], "migration_manifest.digest", _DIGEST)
    _str_list(m["apply"], "migration_manifest.apply", _VERSION, 0, 512)
    if m["apply"] != sorted(m["apply"]):
        raise _fail("authorization_invalid", "migration_manifest.apply not ordered")
    return m


def _predecessor(v: Any) -> dict[str, Any]:
    p = _obj(
        v, "predecessor", ("ledger_fingerprint", "schema_fingerprint", "ledger_head")
    )
    _str(p["ledger_fingerprint"], "predecessor.ledger_fingerprint", _DIGEST)
    _str(p["schema_fingerprint"], "predecessor.schema_fingerprint", _DIGEST)
    _opt(p["ledger_head"], _str, "predecessor.ledger_head", _VERSION)
    return p


def _approver(v: Any) -> dict[str, Any]:
    a = _obj(v, "approver", ("identity",))
    _str(a["identity"], "approver.identity", _IDENT)
    return a


_COMMON = ("release_id", "issued_at", "not_before", "expires_at", "approver")


def _validate_payload(kind: str, p: Any) -> dict[str, Any]:
    if kind == TRUST_POLICY or kind == TRUST_UPDATE:
        p = _obj(
            p,
            "payload",
            (
                "policy_version",
                "issued_at",
                "roots",
                "root_threshold",
                "signers",
                "thresholds",
                "max_validity_seconds",
                "max_clock_skew_seconds",
                "previous_policy_digest",
            ),
        )
        _int(p["policy_version"], "policy_version", 1, 1_000_000)
        _ts(p["issued_at"], "issued_at")
        roots = p["roots"]
        if not isinstance(roots, list) or not 1 <= len(roots) <= 8:
            raise _fail("authorization_invalid", "roots length")
        ids = []
        for r in roots:
            r = _obj(r, "roots[]", ("key_id", "public_key"))
            ids.append(_str(r["key_id"], "roots[].key_id", _KEY_ID))
            _b64(r["public_key"], "roots[].public_key", 32)
        _int(p["root_threshold"], "root_threshold", 1, len(roots))
        signers = p["signers"]
        if not isinstance(signers, list) or not 1 <= len(signers) <= 64:
            raise _fail("authorization_invalid", "signers length")
        for s in signers:
            s = _obj(
                s,
                "signers[]",
                (
                    "key_id",
                    "public_key",
                    "purposes",
                    "environments",
                    "services",
                    "not_before",
                    "not_after",
                ),
            )
            ids.append(_str(s["key_id"], "signers[].key_id", _KEY_ID))
            _b64(s["public_key"], "signers[].public_key", 32)
            purposes = _str_list(s["purposes"], "signers[].purposes", _KEY_ID, 1, 8)
            for purpose in purposes:
                if purpose not in PURPOSES:
                    raise _fail("authorization_invalid", "unknown purpose")
            if len(purposes) > 1 and DEDICATED_PURPOSES & set(purposes):
                raise _fail("authorization_invalid", "dedicated purpose shared")
            _str_list(s["environments"], "signers[].environments", _IDENT, 1, 16)
            _str_list(s["services"], "signers[].services", _IDENT, 1, 16)
            nbf = _ts(s["not_before"], "signers[].not_before")
            if (
                s["not_after"] is not None
                and _ts(s["not_after"], "signers[].not_after") <= nbf
            ):
                raise _fail("authorization_invalid", "signer window inverted")
        if len(set(ids)) != len(ids):
            raise _fail("authorization_invalid", "duplicate key_id")
        th = _obj(p["thresholds"], "thresholds", (), PURPOSES)
        for k, v in th.items():
            _int(v, f"thresholds.{k}", 1, 8)
        _int(
            p["max_validity_seconds"],
            "max_validity_seconds",
            60,
            HARD_MAX_VALIDITY_SECONDS,
        )
        _int(
            p["max_clock_skew_seconds"],
            "max_clock_skew_seconds",
            0,
            HARD_MAX_SKEW_SECONDS,
        )
        _opt(p["previous_policy_digest"], _str, "previous_policy_digest", _DIGEST)
        return p
    if kind == BUILD_ATTESTATION:
        p = _obj(
            p,
            "payload",
            (
                "repository",
                "commit",
                "artifact_digest",
                "migration_manifest_digest",
                "builder",
                "built_at",
            ),
        )
        _str(p["repository"], "repository", _REPO)
        _str(p["commit"], "commit", _COMMIT)
        _str(p["artifact_digest"], "artifact_digest", _DIGEST)
        _str(p["migration_manifest_digest"], "migration_manifest_digest", _DIGEST)
        b = _obj(p["builder"], "builder", ("identity", "run_id"))
        _str(b["identity"], "builder.identity", _IDENT)
        _str(b["run_id"], "builder.run_id", _IDENT)
        _ts(p["built_at"], "built_at")
        return p
    if kind in (RELEASE_APPROVAL, BOOTSTRAP_APPROVAL):
        fields = _COMMON + (
            "repository",
            "commit",
            "artifact",
            "migration_manifest",
            "predecessor",
            "target",
            "operation",
            "runtime_role",
        )
        extra = (
            ("trust_policy_version", "supersedes")
            if kind == RELEASE_APPROVAL
            else ("trust_policy_digest", "bootstrap_migration")
        )
        p = _obj(p, "payload", fields + extra)
        _str(p["release_id"], "release_id", _UUID)
        _validity(p)
        _approver(p["approver"])
        _str(p["repository"], "repository", _REPO)
        _str(p["commit"], "commit", _COMMIT)
        _artifact(p["artifact"])
        _manifest_claim(p["migration_manifest"])
        _predecessor(p["predecessor"])
        _target(p["target"])
        expected_op = "schema_apply" if kind == RELEASE_APPROVAL else "schema_bootstrap"
        if p["operation"] != expected_op:
            raise _fail("operation_mismatch")
        _str(p["runtime_role"], "runtime_role", _ROLE)
        if kind == RELEASE_APPROVAL:
            _int(p["trust_policy_version"], "trust_policy_version", 1, 1_000_000)
            _opt(p["supersedes"], _str, "supersedes", _UUID)
        else:
            _str(p["trust_policy_digest"], "trust_policy_digest", _DIGEST)
            bm = _obj(
                p["bootstrap_migration"], "bootstrap_migration", ("version", "sha256")
            )
            _str(bm["version"], "bootstrap_migration.version", _VERSION)
            _str(bm["sha256"], "bootstrap_migration.sha256", _DIGEST)
        return p
    if kind == REVOCATION:
        p = _obj(
            p,
            "payload",
            (
                "revocation_id",
                "kind",
                "subject",
                "target",
                "reason_code",
                "issued_at",
                "effective_at",
                "approver",
            ),
        )
        _str(p["revocation_id"], "revocation_id", _UUID)
        if p["kind"] == "release":
            _str(p["subject"], "subject", _UUID)
        elif p["kind"] == "signer":
            _str(p["subject"], "subject", _KEY_ID)
        else:
            raise _fail("authorization_invalid", "revocation kind")
        _target(p["target"], revision=False)
        _str(p["reason_code"], "reason_code", _KEY_ID)
        _ts(p["issued_at"], "issued_at")
        _ts(p["effective_at"], "effective_at")
        _approver(p["approver"])
        return p
    if kind == RECOVERY_APPROVAL:
        p = _obj(p, "payload", _COMMON + ("recovers", "action", "observed", "target"))
        _str(p["release_id"], "release_id", _UUID)
        _validity(p)
        _approver(p["approver"])
        r = _obj(p["recovers"], "recovers", ("release_id", "authorization_digest"))
        _str(r["release_id"], "recovers.release_id", _UUID)
        _str(r["authorization_digest"], "recovers.authorization_digest", _DIGEST)
        if p["action"] not in ("mark_failed", "accept_restored_state"):
            raise _fail("authorization_invalid", "recovery action")
        o = _obj(
            p["observed"],
            "observed",
            (
                "ledger_fingerprint",
                "schema_fingerprint",
                "database_sequence",
                "register_sequence",
            ),
        )
        _str(o["ledger_fingerprint"], "observed.ledger_fingerprint", _DIGEST)
        _str(o["schema_fingerprint"], "observed.schema_fingerprint", _DIGEST)
        _int(o["database_sequence"], "observed.database_sequence", 0, 2**62)
        _int(o["register_sequence"], "observed.register_sequence", 0, 2**62)
        _target(p["target"], revision=False)
        return p
    if kind == EXECUTION_ATTESTATION:
        p = _obj(p, "payload", EXECUTION_ATTESTATION_FIELDS)
        _int(p["attestation_version"], "attestation_version", 1, 1)
        _str(p["receipt_digest"], "receipt_digest", _DIGEST)
        _int(p["receipt_sequence"], "receipt_sequence", 1, 2**62)
        _str(p["database_id"], "database_id", _DIGEST)
        # C2.3B: a trust update's executed release id is the executor's v5 id
        # (v4-only made every trust-update execution attestation invalid)
        _str(p["release_id"], "release_id", EXECUTED_RELEASE_ID)
        _str(p["attempt_id"], "attempt_id", _UUID)
        _opt(p["artifact_digest"], _str, "artifact_digest", _DIGEST)
        ex = _obj(p["executor"], "executor", ("identity", "run_id"))
        _str(ex["identity"], "executor.identity", _IDENT)
        _str(ex["run_id"], "executor.run_id", _IDENT)
        sec = _obj(p["security"], "security", ("epoch", "trust_policy_digest"))
        _int(sec["epoch"], "security.epoch", 1, 2**62)
        _str(sec["trust_policy_digest"], "security.trust_policy_digest", _DIGEST)
        r = _obj(
            p["result"],
            "result",
            ("ledger_fingerprint", "schema_fingerprint", "ledger_head"),
        )
        _str(r["ledger_fingerprint"], "result.ledger_fingerprint", _DIGEST)
        _str(r["schema_fingerprint"], "result.schema_fingerprint", _DIGEST)
        _opt(r["ledger_head"], _str, "result.ledger_head", _VERSION)
        if p["outcome"] not in ("succeeded", "failed"):
            raise _fail("authorization_invalid", "outcome")
        _ts(p["issued_at"], "issued_at")
        return p
    raise _fail("authorization_invalid", "unsupported type")


EXECUTION_ATTESTATION_FIELDS = (
    "attestation_version",
    "receipt_digest",
    "receipt_sequence",
    "database_id",
    "release_id",
    "attempt_id",
    "artifact_digest",
    "executor",
    "security",
    "result",
    "outcome",
    "issued_at",
)


# ---------------------------------------------------------------------------
# Envelopes and signatures
# ---------------------------------------------------------------------------


def signing_bytes(kind: str, payload: Mapping[str, Any]) -> bytes:
    if kind not in SIGNED_TYPES:
        raise _fail("authorization_invalid", "unsupported type")
    return DOMAIN + kind.encode("ascii") + b"\n" + canonical_json(payload)


def digest(kind: str, payload: Mapping[str, Any]) -> str:
    """The identity of a document: domain-separated hash of its payload."""
    return (
        "sha256:"
        + hashlib.sha256(
            DOMAIN + kind.encode("ascii") + b"\n" + canonical_json(payload)
        ).hexdigest()
    )


def key_fingerprint(public_key: bytes) -> str:
    return hashlib.sha256(public_key).hexdigest()


@dataclass(frozen=True)
class Envelope:
    kind: str
    payload: dict[str, Any]
    signatures: tuple[tuple[str, bytes], ...]
    digest: str


def parse_envelope(doc: Mapping[str, Any], expected_kind: str) -> Envelope:
    d = _obj(doc, "envelope", ("protocol", "version", "type", "payload", "signatures"))
    if d["protocol"] != PROTOCOL:
        raise _fail("authorization_invalid", "protocol")
    if d["version"] != PROTOCOL_VERSION or isinstance(d["version"], bool):
        raise _fail("unsupported_version")
    if d["type"] != expected_kind:
        raise _fail("authorization_type_mismatch")
    payload = _validate_payload(expected_kind, d["payload"])
    sigs = d["signatures"]
    if not isinstance(sigs, list) or not 1 <= len(sigs) <= 8:
        raise _fail("authorization_invalid", "signatures length")
    parsed: list[tuple[str, bytes]] = []
    for s in sigs:
        s = _obj(s, "signatures[]", ("key_id", "alg", "sig"))
        if s["alg"] != ALGORITHM:
            raise _fail("unsupported_algorithm")
        parsed.append(
            (
                _str(s["key_id"], "signatures[].key_id", _KEY_ID),
                _b64(s["sig"], "signatures[].sig", 64),
            )
        )
    if len({k for k, _ in parsed}) != len(parsed):
        raise _fail("authorization_invalid", "duplicate signer")
    return Envelope(
        expected_kind, payload, tuple(parsed), digest(expected_kind, payload)
    )


def _verify(public_key: bytes, sig: bytes, message: bytes) -> bool:
    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(sig, message)
        return True
    except (InvalidSignature, ValueError):
        return False


# ---------------------------------------------------------------------------
# Trust policy
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Signer:
    key_id: str
    public_key: bytes
    purposes: frozenset[str]
    environments: frozenset[str]
    services: frozenset[str]
    not_before: datetime
    not_after: datetime | None


@dataclass(frozen=True)
class TrustPolicy:
    version: int
    digest: str
    roots: Mapping[str, bytes]
    root_threshold: int
    signers: Mapping[str, Signer]
    thresholds: Mapping[str, int]
    max_validity_seconds: int
    max_clock_skew_seconds: int
    previous_policy_digest: str | None
    document: dict[str, Any] = field(repr=False, compare=False)

    @property
    def root_fingerprints(self) -> frozenset[str]:
        return frozenset(key_fingerprint(k) for k in self.roots.values())


def _root_signatures_ok(
    env: Envelope, roots: Mapping[str, bytes], threshold: int
) -> bool:
    msg = signing_bytes(env.kind, env.payload)
    valid = {
        kid
        for kid, sig in env.signatures
        if kid in roots and _verify(roots[kid], sig, msg)
    }
    return len(valid) >= threshold


def load_trust_policy(
    doc: Mapping[str, Any], *, pinned_root_fingerprints: frozenset[str]
) -> TrustPolicy:
    """A trust policy is trusted only when its root set equals the
    independently pinned fingerprints and a threshold of those roots signed
    it. Used at bootstrap and to re-verify the database copy on every run."""
    env = parse_envelope(doc, TRUST_POLICY)
    policy = _policy_from(env, doc)
    if (
        not pinned_root_fingerprints
        or policy.root_fingerprints != pinned_root_fingerprints
    ):
        raise _fail("trust_root_mismatch")
    if not _root_signatures_ok(env, policy.roots, policy.root_threshold):
        raise _fail("signature_invalid", "trust policy")
    return policy


def verify_policy_chain(
    docs: Sequence[Mapping[str, Any]], *, pinned_root_fingerprints: frozenset[str]
) -> TrustPolicy:
    """Re-verify the recorded chain on every run: the first policy is signed
    by a threshold of its own roots, each successor by a threshold of its
    predecessor's roots, and the LATEST roots must equal the independently
    pinned fingerprints. A tampered or substituted record breaks the chain."""
    if not docs:
        raise _fail("bootstrap_required")
    env = parse_envelope(docs[0], TRUST_POLICY)
    current = _policy_from(env, docs[0])
    if not _root_signatures_ok(env, current.roots, current.root_threshold):
        raise _fail("signature_invalid", "trust policy")
    for doc in docs[1:]:
        current = apply_trust_update(current, doc)
    if (
        not pinned_root_fingerprints
        or current.root_fingerprints != pinned_root_fingerprints
    ):
        raise _fail("trust_root_mismatch")
    return current


def apply_trust_update(current: TrustPolicy, doc: Mapping[str, Any]) -> TrustPolicy:
    """Rotation: a successor policy must be signed by a threshold of the
    CURRENT roots, increase the version and chain to the current digest."""
    env = parse_envelope(doc, TRUST_UPDATE)
    successor = _policy_from(env, doc)
    if successor.version <= current.version:
        raise _fail("trust_policy_stale")
    if successor.previous_policy_digest != current.digest:
        raise _fail("trust_policy_chain_mismatch")
    if not _root_signatures_ok(env, current.roots, current.root_threshold):
        raise _fail("signer_untrusted", "trust update")
    return successor


def chain_policies(docs: Sequence[Mapping[str, Any]]) -> list[TrustPolicy]:
    """Every policy of a chain (historical authenticity only: the caller has
    verified the chain); used to resolve revoked key ids to key material."""
    out = [_policy_from(parse_envelope(docs[0], TRUST_POLICY), docs[0])]
    out += [_policy_from(parse_envelope(d, TRUST_UPDATE), d) for d in docs[1:]]
    return out


def revoked_key_material(
    policies: Iterable[TrustPolicy], revoked_ids: Iterable[str]
) -> frozenset[str]:
    """Public-key fingerprints of every key ever listed under a revoked id,
    as a root or a signer, in any policy of the chain."""
    ids = set(revoked_ids)
    fps: set[str] = set()
    for p in policies:
        for kid, s in p.signers.items():
            if kid in ids:
                fps.add(key_fingerprint(s.public_key))
        for kid, pub in p.roots.items():
            if kid in ids:
                fps.add(key_fingerprint(pub))
    return frozenset(fps)


def revoked_material_times(
    policies: Iterable[TrustPolicy], revoked_signers: Mapping[str, datetime]
) -> dict[str, datetime]:
    """Public-key fingerprint -> the EARLIEST effective revocation of any key
    id that ever listed that material (signer or root, any policy of the
    chain). Material is revoked from the first revocation of any id holding
    it, so a signer id revoked at time w always has its material revoked at
    or before w: the material check implies the id check (both are kept).
    (C2.3B closeout: a mapping that kept the last revocation read, in
    effective-time order the LATEST, let material revoked earlier under
    another id sign valid-looking history until its later revocation.)"""
    out: dict[str, datetime] = {}
    for kid, when in revoked_signers.items():
        for fp in revoked_key_material(policies, {kid}):
            prev = out.get(fp)
            out[fp] = when if prev is None or when < prev else prev
    return out


def refuse_revoked_reintroduction(
    successor: TrustPolicy,
    revoked_ids: frozenset[str],
    revoked_fingerprints: frozenset[str],
) -> None:
    """A trust update may not list revoked key material or a revoked key id,
    under any id or as a root. There is no reinstatement path."""
    for kid, s in successor.signers.items():
        if kid in revoked_ids or key_fingerprint(s.public_key) in revoked_fingerprints:
            raise _fail("revoked_key_reintroduced", kid)
    for kid, pub in successor.roots.items():
        if kid in revoked_ids or key_fingerprint(pub) in revoked_fingerprints:
            raise _fail("revoked_key_reintroduced", kid)


def security_state_digest(
    policy_digests: Sequence[str], revocation_digests: Iterable[str]
) -> str:
    """Identity of the security state: the ordered trust-policy chain and the
    set of revocations. Equal digests mean equal security state."""
    body = (
        "FG-SECURITY-STATE/v1\n"
        + ",".join(policy_digests)
        + "\n"
        + ",".join(sorted(revocation_digests))
    )
    return "sha256:" + hashlib.sha256(body.encode()).hexdigest()


def _policy_from(env: Envelope, doc: Mapping[str, Any]) -> TrustPolicy:
    p = env.payload
    roots = {r["key_id"]: base64.b64decode(r["public_key"]) for r in p["roots"]}
    signers = {
        s["key_id"]: Signer(
            s["key_id"],
            base64.b64decode(s["public_key"]),
            frozenset(s["purposes"]),
            frozenset(s["environments"]),
            frozenset(s["services"]),
            _ts(s["not_before"], "not_before"),
            None if s["not_after"] is None else _ts(s["not_after"], "not_after"),
        )
        for s in p["signers"]
    }
    return TrustPolicy(
        version=p["policy_version"],
        digest=digest(TRUST_POLICY, p),
        roots=roots,
        root_threshold=p["root_threshold"],
        signers=signers,
        thresholds=dict(p["thresholds"]),
        max_validity_seconds=p["max_validity_seconds"],
        max_clock_skew_seconds=p["max_clock_skew_seconds"],
        previous_policy_digest=p["previous_policy_digest"],
        document=json.loads(json.dumps(doc)),  # the signed envelope as received
    )


def verify_signed(
    env: Envelope,
    policy: TrustPolicy,
    *,
    now: datetime,
    environment: str,
    service: str,
    revoked_keys: frozenset[str] = frozenset(),
    revoked_fingerprints: frozenset[str] = frozenset(),
) -> tuple[str, ...]:
    """Verify an operational message against the trusted policy. Returns the
    verified signer key ids (at least the purpose threshold). Untrusted,
    wrong-purpose, out-of-scope, inactive, retired or revoked keys never count.
    Revocation applies to the key id AND to the public key material, so a
    revoked key listed again under another id is still revoked."""
    if env.kind in ROOT_SIGNED_TYPES:
        raise _fail("authorization_type_mismatch")
    purpose = PURPOSE_FOR_TYPE[env.kind]
    msg = signing_bytes(env.kind, env.payload)
    verified: list[str] = []
    reasons: list[str] = []
    for key_id, sig in env.signatures:
        s = policy.signers.get(key_id)
        if s is None:
            reasons.append("signer_untrusted")
        elif (
            key_id in revoked_keys
            or key_fingerprint(s.public_key) in revoked_fingerprints
        ):
            reasons.append("signer_revoked")
        elif purpose not in s.purposes:
            reasons.append("signer_purpose_mismatch")
        elif environment not in s.environments or service not in s.services:
            reasons.append("signer_scope_mismatch")
        elif now < s.not_before or (s.not_after is not None and now >= s.not_after):
            reasons.append("signer_inactive")
        elif not _verify(s.public_key, sig, msg):
            reasons.append("signature_invalid")
        else:
            verified.append(key_id)
    if len(verified) < policy.thresholds.get(purpose, 1):
        priority = (
            "signature_invalid",
            "signer_revoked",
            "signer_inactive",
            "signer_scope_mismatch",
            "signer_purpose_mismatch",
            "signer_untrusted",
        )
        raise _fail(
            next((r for r in priority if r in reasons), "signature_threshold_unmet")
        )
    return tuple(sorted(verified))


def verify_root_signed(
    env: Envelope, policy_roots: Mapping[str, bytes], threshold: int
) -> None:
    if env.kind not in ROOT_SIGNED_TYPES:
        raise _fail("authorization_type_mismatch")
    if not _root_signatures_ok(env, policy_roots, threshold):
        raise _fail("signature_invalid")


def check_validity(
    payload: Mapping[str, Any], policy: TrustPolicy, now: datetime
) -> None:
    """Admission validity. Times are UTC seconds; skew is bounded by the
    signed policy (never by configuration)."""
    issued, nbf, exp = _validity(payload)
    skew = policy.max_clock_skew_seconds
    if (exp - issued).total_seconds() > policy.max_validity_seconds:
        raise _fail("authorization_validity_excessive")
    if (issued - now).total_seconds() > skew:
        raise _fail("authorization_issued_in_future")
    if (nbf - now).total_seconds() > skew:
        raise _fail("authorization_not_yet_valid")
    if now >= exp:
        raise _fail("authorization_expired")


# ---------------------------------------------------------------------------
# Migration manifest (snapshot of exact bytes)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class MigrationSnapshot:
    version: str
    relpath: str
    sha256: str
    size: int
    sql: str = field(repr=False)


@dataclass(frozen=True)
class Manifest:
    entries: tuple[MigrationSnapshot, ...]
    digest: str

    def versions(self) -> list[str]:
        return [e.version for e in self.entries]

    def by_version(self) -> dict[str, MigrationSnapshot]:
        return {e.version: e for e in self.entries}

    def document(self) -> dict[str, Any]:
        return {
            "manifest_version": 1,
            "migrations": [
                {
                    "order": i,
                    "version": e.version,
                    "path": e.relpath,
                    "sha256": e.sha256,
                    "size": e.size,
                }
                for i, e in enumerate(self.entries)
            ],
        }


def build_manifest() -> Manifest:
    """Snapshot the artifact's migrations through the canonical loader
    (api.db_migrations._load_migrations): each file is read exactly once and
    the executed SQL is these bytes, so a file changed after verification is
    never executed. Symlinks, paths outside the directory, non-UTF-8 bytes and
    duplicate versions are refused."""
    from api.db_migrations import _load_migrations, _migrations_dir

    base = _migrations_dir().resolve()
    entries: list[MigrationSnapshot] = []
    for m in _load_migrations():
        p = Path(m.path)
        if p.is_symlink() or p.resolve().parent != base:
            raise _fail("manifest_invalid", "unexpected path")
        raw = p.read_bytes()
        try:
            sql = raw.decode("utf-8")
        except UnicodeDecodeError:
            raise _fail("manifest_invalid", "non-utf8 migration") from None
        entries.append(
            MigrationSnapshot(
                m.version,
                f"migrations/postgres/{p.name}",
                "sha256:" + hashlib.sha256(raw).hexdigest(),
                len(raw),
                sql,
            )
        )
    if [e.version for e in entries] != sorted(e.version for e in entries):
        raise _fail("manifest_invalid", "order")
    doc = {
        "manifest_version": 1,
        "migrations": [
            {
                "order": i,
                "version": e.version,
                "path": e.relpath,
                "sha256": e.sha256,
                "size": e.size,
            }
            for i, e in enumerate(entries)
        ],
    }
    return Manifest(
        tuple(entries),
        "sha256:"
        + hashlib.sha256(
            b"FG-MIGRATION-MANIFEST/v1\n" + canonical_json(doc)
        ).hexdigest(),
    )


# ---------------------------------------------------------------------------
# Execution receipts (unsigned, digest-chained)
# ---------------------------------------------------------------------------

RECEIPT_FIELDS = (
    "receipt_version",
    "sequence",
    "previous_receipt_digest",
    "release_id",
    "kind",
    "authorization_digest",
    "signer_key_ids",
    "repository",
    "commit",
    "artifact_digest",
    "migration_manifest_digest",
    "target",
    "predecessor",
    "applied",
    "result",
    "attempt_id",
    "started_at",
    "finished_at",
    "outcome",
    "outcome_code",
    "recovery_of",
    "authentication",
)
# 001B.1 (receipt_version 2): binds the security state the execution ran
# under: {"epoch": external security epoch, "trust_policy_digest": active}.
RECEIPT_FIELDS_V2 = RECEIPT_FIELDS + ("security",)
RECEIPT_AUTHENTICATION = "unsigned-digest-chain"


def receipt_digest(receipt: Mapping[str, Any]) -> str:
    return (
        "sha256:"
        + hashlib.sha256(
            DOMAIN + EXECUTION_RECEIPT.encode() + b"\n" + canonical_json(receipt)
        ).hexdigest()
    )


def utc(ts: datetime) -> str:
    return ts.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def execution_attestation_payload(
    receipt: Mapping[str, Any],
    digest_: str,
    *,
    executor: Mapping[str, str],
    issued_at: datetime,
) -> dict[str, Any]:
    """The exact claims an execution attestation signs for a v2 receipt."""
    return {
        "attestation_version": 1,
        "receipt_digest": digest_,
        "receipt_sequence": receipt["sequence"],
        "database_id": receipt["target"]["database_id"],
        "release_id": receipt["release_id"],
        "attempt_id": receipt["attempt_id"],
        "artifact_digest": receipt["artifact_digest"],
        "executor": dict(executor),
        "security": dict(receipt["security"]),
        "result": dict(receipt["result"]),
        "outcome": receipt["outcome"],
        "issued_at": utc(issued_at),
    }


# ---------------------------------------------------------------------------
# Offline receipt-chain verification (no database access)
# ---------------------------------------------------------------------------


def _policy_index(
    docs: Sequence[Mapping[str, Any]], pinned_root_fingerprints: frozenset[str]
) -> tuple[TrustPolicy, list[TrustPolicy]]:
    latest = verify_policy_chain(
        list(docs), pinned_root_fingerprints=pinned_root_fingerprints
    )
    return latest, chain_policies(docs)


def verify_receipt_chain(
    receipts: list[Mapping[str, Any]],
    *,
    policy_chain: list[Mapping[str, Any]],
    pinned_root_fingerprints: frozenset[str],
    approvals: Mapping[str, Mapping[str, Any]] | None = None,
    register_head_digest: str | None = None,
    revocations: Sequence[Mapping[str, Any]] | None = None,
    attestations: Mapping[str, Mapping[str, Any]] | None = None,
    expect_environment: str | None = None,
) -> dict[str, Any]:
    """Independently verify exported receipts, reporting each claim separately.

    * structure / digest integrity / chain continuity: every receipt, always.
    * approval authenticity: for each receipt whose approval is supplied, a
      valid signature under the policy version the approval itself cites (the
      historical policy, not the latest), by a key authorized for that purpose
      and not revoked at issuance; and the receipt's scope equals the approval.
    * execution authentication: receipts are unsigned digest chains. A v2
      receipt is execution-authenticated only by a supplied
      ``execution_attestation`` from a dedicated ``execution_attest`` key of
      the policy the receipt names, binding every execution claim.
    * external head: only when the externally recorded head digest is given.
    * current authority: never established here. Historical authenticity is
      not permission to act now; a signer revoked after issuance is reported,
      not retro-invalidated.
    """
    approvals = approvals or {}
    attestations = attestations or {}
    latest, chain = _policy_index(policy_chain, pinned_root_fingerprints)
    by_version = {p.version: p for p in chain}
    by_digest = {p.digest: p for p in chain}
    first = chain[0]

    # signed revocations (historical): key id / release id -> effective time
    revoked_signers: dict[str, datetime] = {}
    revoked_releases: dict[str, datetime] = {}
    for doc in revocations or ():
        env = parse_envelope(doc, REVOCATION)
        _verify_historical(env, chain, env.payload["target"])
        when = _ts(env.payload["effective_at"], "effective_at")
        target = (
            revoked_signers if env.payload["kind"] == "signer" else revoked_releases
        )
        subject = env.payload["subject"]
        target[subject] = min(when, target.get(subject, when))
    revoked_material = revoked_material_times(chain, revoked_signers)

    checks: list[str] = []
    authorized = 0
    attested = 0
    revoked_since: list[str] = []
    prev_digest: str | None = None
    prev_result: Mapping[str, Any] | None = None
    prev_epoch = 0
    for i, item in enumerate(receipts, start=1):
        r = item["receipt"] if "receipt" in item else item
        recorded = item.get("receipt_digest") if "receipt" in item else None
        version = r.get("receipt_version")
        expected = {1: RECEIPT_FIELDS, 2: RECEIPT_FIELDS_V2}.get(
            version if isinstance(version, int) else -1
        )
        if expected is None or set(r.keys()) != set(expected):
            raise _fail("receipt_invalid", f"fields at {i}")
        if r["sequence"] != i or r["previous_receipt_digest"] != prev_digest:
            raise _fail("receipt_chain_broken", f"sequence {i}")
        d = receipt_digest(r)
        if recorded is not None and recorded != d:
            raise _fail("receipt_digest_mismatch", f"sequence {i}")
        if r["authentication"] != RECEIPT_AUTHENTICATION:
            # a receipt is never self-authenticating: only a separate signed
            # execution attestation can authenticate it
            raise _fail("receipt_invalid", "authentication")
        if expect_environment is not None and (
            r["target"]["environment"] != expect_environment
        ):
            raise _fail("receipt_environment_mismatch", f"sequence {i}")
        if prev_result is not None and dict(r["predecessor"]) != {
            "ledger_fingerprint": prev_result["ledger_fingerprint"],
            "schema_fingerprint": prev_result["schema_fingerprint"],
        }:
            raise _fail("receipt_continuity_broken", f"sequence {i}")
        receipt_policy: TrustPolicy | None = None
        if version == 2:
            sec = r["security"]
            receipt_policy = by_digest.get(sec.get("trust_policy_digest"))
            if receipt_policy is None:
                raise _fail("receipt_trust_policy_unknown", f"sequence {i}")
            if not isinstance(sec.get("epoch"), int) or sec["epoch"] < prev_epoch:
                raise _fail("receipt_security_epoch_regressed", f"sequence {i}")
            prev_epoch = sec["epoch"]
        approval = approvals.get(r["release_id"])
        if approval is not None:
            kind = str(approval.get("type") or "")
            env = parse_envelope(approval, kind)
            if env.digest != r["authorization_digest"]:
                raise _fail("receipt_authorization_mismatch", f"sequence {i}")
            if kind == BOOTSTRAP_APPROVAL:
                verify_root_signed(env, first.roots, first.root_threshold)
            else:
                issued = _ts(env.payload["issued_at"], "issued_at")
                policy = latest
                if kind == RELEASE_APPROVAL:
                    policy = by_version.get(env.payload["trust_policy_version"])  # type: ignore[assignment]
                    if policy is None:
                        raise _fail("receipt_trust_policy_unknown", f"sequence {i}")
                    if receipt_policy is not None and receipt_policy is not policy:
                        raise _fail("receipt_scope_mismatch", f"policy at {i}")
                elif kind == RECOVERY_APPROVAL and receipt_policy is not None:
                    # C2.3B: a recovery approval names no policy version; its
                    # historical trust context is the policy the migrator
                    # admitted it under, which the v2 receipt binds. Verifying
                    # it under the LATEST policy made a legitimate rotation
                    # turn authentic recovery history into invalid evidence.
                    policy = receipt_policy
                verify_signed(
                    env,
                    policy,
                    now=issued,
                    environment=r["target"]["environment"],
                    service=r["target"]["service"],
                    revoked_keys=frozenset(
                        k for k, w in revoked_signers.items() if w <= issued
                    ),
                    revoked_fingerprints=frozenset(
                        f for f, w in revoked_material.items() if w <= issued
                    ),
                )
                for k, s in policy.signers.items():
                    if any(k == sk for sk, _ in env.signatures) and (
                        k in revoked_signers
                        or key_fingerprint(s.public_key) in revoked_material
                    ):
                        revoked_since.append(f"{i}:{k}")
            p = env.payload
            if kind in (RELEASE_APPROVAL, BOOTSTRAP_APPROVAL):
                same = (
                    p["commit"] == r["commit"]
                    and p["artifact"]["digest"] == r["artifact_digest"]
                    and p["migration_manifest"]["digest"]
                    == r["migration_manifest_digest"]
                    and p["target"]["database_id"] == r["target"]["database_id"]
                    and p["predecessor"]["ledger_fingerprint"]
                    == r["predecessor"]["ledger_fingerprint"]
                    and p["predecessor"]["schema_fingerprint"]
                    == r["predecessor"]["schema_fingerprint"]
                )
                if not same:
                    raise _fail("receipt_scope_mismatch", f"sequence {i}")
                if r["outcome"] == "succeeded" and (
                    r["applied"] != p["migration_manifest"]["apply"]
                    or r["result"]["ledger_head"] != p["target"]["schema_revision"]
                ):
                    raise _fail("receipt_scope_mismatch", f"applied at {i}")
            authorized += 1
            checks.append(f"{i}:authorized")
        if r["release_id"] in revoked_releases and r["outcome"] == "succeeded":
            if r["kind"] == "release":
                raise _fail("receipt_release_revoked", f"sequence {i}")
        att = attestations.get(d)
        if att is not None:
            if version != 2 or receipt_policy is None:
                raise _fail("execution_attestation_unsupported", f"sequence {i}")
            aenv = parse_envelope(att, EXECUTION_ATTESTATION)
            attested_at = _ts(aenv.payload["issued_at"], "issued_at")
            # D8: an attestation witnesses the execution it describes. It is
            # signed after the receipt's (database clock) finish, within the
            # receipt policy's clock skew, and no later than the policy's
            # maximum validity: a key holder cannot back-fill history later.
            finished = _ts(r["finished_at"], "finished_at")
            if not (
                finished - timedelta(seconds=receipt_policy.max_clock_skew_seconds)
                <= attested_at
                <= finished + timedelta(seconds=receipt_policy.max_validity_seconds)
            ):
                raise _fail("execution_attestation_untimely", f"sequence {i}")
            # D8: same historical rule as approvals. A signer revoked at or
            # before issuance never counts; one revoked later is reported in
            # signers_revoked_since_issuance, not retro-invalidated (a routine
            # revocation must not turn retained history into invalid evidence)
            verify_signed(
                aenv,
                receipt_policy,
                now=attested_at,
                environment=r["target"]["environment"],
                service=r["target"]["service"],
                revoked_keys=frozenset(
                    k for k, w in revoked_signers.items() if w <= attested_at
                ),
                revoked_fingerprints=frozenset(
                    f for f, w in revoked_material.items() if w <= attested_at
                ),
            )
            for k, s in receipt_policy.signers.items():
                if any(k == sk for sk, _ in aenv.signatures) and (
                    k in revoked_signers
                    or key_fingerprint(s.public_key) in revoked_material
                ):
                    revoked_since.append(f"{i}:{k}:execution_attest")
            expected_claims = execution_attestation_payload(
                r,
                d,
                executor=aenv.payload["executor"],
                issued_at=attested_at,
            )
            if aenv.payload != expected_claims:
                raise _fail("execution_attestation_mismatch", f"sequence {i}")
            attested += 1
            checks.append(f"{i}:execution_attested")
        if (
            r["outcome"] == "failed"
            and r["result"]["schema_fingerprint"]
            != r["predecessor"]["schema_fingerprint"]
        ):
            raise _fail(
                "receipt_continuity_broken", f"failed release changed schema at {i}"
            )
        prev_digest, prev_result = d, r["result"]
        checks.append(f"{i}:chained")
    if register_head_digest is not None and register_head_digest != prev_digest:
        raise _fail("receipt_head_mismatch")
    n = len(receipts)
    return {
        "verified": True,
        "receipts": n,
        "head_digest": prev_digest,
        "trust_policy_version": latest.version,
        "authenticated_by": "external head digest"
        if register_head_digest
        else "none (integrity only)",
        "claims": {
            "structure": "verified",
            "digest_integrity": "verified",
            "chain_continuity": "verified",
            "approval_authenticity": f"{authorized}/{n} receipts (approvals supplied)",
            "execution_authentication": f"{attested}/{n} receipts attested"
            if attested
            else "none (receipts are unsigned digest chains)",
            "external_head": "bound" if register_head_digest else "not_supplied",
            "revocation_history": "supplied"
            if revocations is not None
            else "not_supplied",
            "signers_revoked_since_issuance": revoked_since,
            "environment": expect_environment or "not_asserted",
            "current_authority": "not_established (historical evidence only)",
        },
        "checks": checks,
    }


def _verify_historical(
    env: Envelope, chain: Sequence[TrustPolicy], target: Mapping[str, Any]
) -> None:
    """A document is historically authentic when SOME policy of the verified
    chain authorized its signer for its purpose at issuance."""
    issued = _ts(env.payload["issued_at"], "issued_at")
    last: ReleaseAuthorityError | None = None
    for policy in reversed(chain):
        try:
            verify_signed(
                env,
                policy,
                now=issued,
                environment=target["environment"],
                service=target["service"],
            )
            return
        except ReleaseAuthorityError as exc:
            last = exc
    raise last or _fail("signer_untrusted")
