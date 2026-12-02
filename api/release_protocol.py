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
  relative to an externally recorded digest; see the record).

No private key is read here; signing exists only in tests and operator tools.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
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
SIGNED_TYPES = (
    TRUST_POLICY,
    BUILD_ATTESTATION,
    BOOTSTRAP_APPROVAL,
    RELEASE_APPROVAL,
    REVOCATION,
    RECOVERY_APPROVAL,
    TRUST_UPDATE,
)

# Which key purpose may sign which message type. Roots sign trust policies,
# trust updates and bootstrap approvals; operational keys sign the rest.
PURPOSE_FOR_TYPE: Mapping[str, str] = {
    BUILD_ATTESTATION: "build_attest",
    RELEASE_APPROVAL: "release_approve",
    REVOCATION: "revoke",
    RECOVERY_APPROVAL: "recovery_approve",
}
ROOT_SIGNED_TYPES = (TRUST_POLICY, TRUST_UPDATE, BOOTSTRAP_APPROVAL)
PURPOSES = frozenset(PURPOSE_FOR_TYPE.values())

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
            for purpose in _str_list(
                s["purposes"], "signers[].purposes", _KEY_ID, 1, 8
            ):
                if purpose not in PURPOSES:
                    raise _fail("authorization_invalid", "unknown purpose")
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
    raise _fail("authorization_invalid", "unsupported type")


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
) -> tuple[str, ...]:
    """Verify an operational message against the trusted policy. Returns the
    verified signer key ids (at least the purpose threshold). Untrusted,
    wrong-purpose, out-of-scope, inactive, retired or revoked keys never count."""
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
        elif key_id in revoked_keys:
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


def receipt_digest(receipt: Mapping[str, Any]) -> str:
    return (
        "sha256:"
        + hashlib.sha256(
            DOMAIN + EXECUTION_RECEIPT.encode() + b"\n" + canonical_json(receipt)
        ).hexdigest()
    )


def utc(ts: datetime) -> str:
    return ts.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


# ---------------------------------------------------------------------------
# Offline receipt-chain verification (no database access)
# ---------------------------------------------------------------------------


def verify_receipt_chain(
    receipts: list[Mapping[str, Any]],
    *,
    policy_chain: list[Mapping[str, Any]],
    pinned_root_fingerprints: frozenset[str],
    approvals: Mapping[str, Mapping[str, Any]] | None = None,
    register_head_digest: str | None = None,
) -> dict[str, Any]:
    """Independently verify exported receipts.

    Establishes: structure; contiguous sequence; digest chain (each recorded
    digest recomputed, each link to its predecessor); for every receipt whose
    approval is supplied, a valid signature by a key the pinned trust chain
    authorizes for that purpose (bootstrap approvals: by its roots), and that
    the receipt's authorization digest, commit, artifact, manifest, target
    database, predecessor fingerprints and applied set are the approved ones;
    continuity (each receipt's predecessor is the previous receipt's result,
    so a schema change outside the governed path breaks the chain); and,
    when given, that the head equals the externally recorded register digest.

    Receipts are unsigned: this proves integrity relative to the externally
    recorded head digest and authorization relative to the signed approvals,
    not that the migrator executed as claimed."""
    approvals = approvals or {}
    checks: list[str] = []
    policy = verify_policy_chain(
        list(policy_chain), pinned_root_fingerprints=pinned_root_fingerprints
    )
    first_env = parse_envelope(policy_chain[0], TRUST_POLICY)
    first = _policy_from(first_env, policy_chain[0])
    prev_digest: str | None = None
    prev_result: Mapping[str, Any] | None = None
    for i, item in enumerate(receipts, start=1):
        r = item["receipt"] if "receipt" in item else item
        recorded = item.get("receipt_digest") if "receipt" in item else None
        if set(r.keys()) != set(RECEIPT_FIELDS):
            raise _fail("receipt_invalid", f"fields at {i}")
        if r["sequence"] != i or r["previous_receipt_digest"] != prev_digest:
            raise _fail("receipt_chain_broken", f"sequence {i}")
        d = receipt_digest(r)
        if recorded is not None and recorded != d:
            raise _fail("receipt_digest_mismatch", f"sequence {i}")
        if r["authentication"] != "unsigned-digest-chain":
            raise _fail("receipt_invalid", "authentication")
        if prev_result is not None and dict(r["predecessor"]) != {
            "ledger_fingerprint": prev_result["ledger_fingerprint"],
            "schema_fingerprint": prev_result["schema_fingerprint"],
        }:
            raise _fail("receipt_continuity_broken", f"sequence {i}")
        doc = approvals.get(r["release_id"])
        if doc is not None:
            kind = str(doc.get("type") or "")
            env = parse_envelope(doc, kind)
            if env.digest != r["authorization_digest"]:
                raise _fail("receipt_authorization_mismatch", f"sequence {i}")
            if kind == BOOTSTRAP_APPROVAL:
                verify_root_signed(env, first.roots, first.root_threshold)
            else:
                verify_signed(
                    env,
                    policy,
                    now=_ts(env.payload["issued_at"], "issued_at"),
                    environment=r["target"]["environment"],
                    service=r["target"]["service"],
                )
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
            checks.append(f"{i}:authorized")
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
    return {
        "verified": True,
        "receipts": len(receipts),
        "head_digest": prev_digest,
        "trust_policy_version": policy.version,
        "authenticated_by": "external head digest"
        if register_head_digest
        else "none (integrity only)",
        "checks": checks,
    }
