"""Test-only support for FG-PRODUCTION-RELEASE-AUTHORITY-001B.

Ephemeral synthetic Ed25519 keys, document signing, a file-backed replay
register (single host, cross-process via flock — a test stand-in for the
restore-independent production register, which does not exist yet) and a
synthetic artifact verifier. Nothing here is importable by product code, and
no environment variable can select it: tests pass it to
``api.schema_migrator.run(..., authorities=...)`` explicitly.
"""

from __future__ import annotations

import base64
import copy
import fcntl
import hashlib
import json
import uuid
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Iterator

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from api import release_protocol as rp
from api.release_state import RegisterHead, SecurityState, VerifiedArtifact

REPO = "Arescoreadmin/fg-core"
COMMIT = "c28a7a6788369f1b348efc98580a49e0daf8bea9"
ARTIFACT = "sha256:" + hashlib.sha256(b"synthetic-oci-image").hexdigest()

# Migration versions derived from the repository, so adding a migration does
# not silently change what these release-authority proofs exercise: the
# release-authority bootstrap is 0214; everything after 0213 is applied by a
# governed release on the 0213 template; synthetic migrations use versions
# above the real head.
_MIGRATION_VERSIONS = sorted(
    p.name.split("_", 1)[0]
    for p in (Path(__file__).resolve().parents[1] / "migrations" / "postgres").glob(
        "*.sql"
    )
    if not p.name.endswith(".rollback.sql")
)
HEAD = _MIGRATION_VERSIONS[-1]
AFTER_0212 = [v for v in _MIGRATION_VERSIONS if v > "0212"]
AFTER_0213 = [v for v in _MIGRATION_VERSIONS if v > "0213"]
NEXT = f"{int(HEAD) + 1:04d}"
NEXT2 = f"{int(HEAD) + 2:04d}"


def ts(dt: datetime) -> str:
    return dt.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def now() -> datetime:
    return datetime.now(UTC).replace(microsecond=0)


@dataclass
class Key:
    key_id: str
    private: Ed25519PrivateKey = field(
        default_factory=Ed25519PrivateKey.generate, repr=False
    )

    @property
    def public(self) -> bytes:
        return self.private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)

    @property
    def public_b64(self) -> str:
        return base64.b64encode(self.public).decode()

    @property
    def fingerprint(self) -> str:
        return hashlib.sha256(self.public).hexdigest()


def sign(
    kind: str, payload: dict[str, Any], *keys: Key, key_ids: list[str] | None = None
) -> dict[str, Any]:
    msg = rp.signing_bytes(kind, payload)
    sigs = [
        {
            "key_id": (key_ids[i] if key_ids else k.key_id),
            "alg": "ed25519",
            "sig": base64.b64encode(k.private.sign(msg)).decode(),
        }
        for i, k in enumerate(keys)
    ]
    return {
        "protocol": rp.PROTOCOL,
        "version": rp.PROTOCOL_VERSION,
        "type": kind,
        "payload": payload,
        "signatures": sigs,
    }


@dataclass
class Trust:
    """A synthetic trust world: one root, one operational key per purpose."""

    environment: str = "test-env"
    service: str = "schema-migrator"
    root: Key = field(default_factory=lambda: Key("root-1"))
    approver: Key = field(default_factory=lambda: Key("approver-1"))
    builder: Key = field(default_factory=lambda: Key("builder-1"))
    revoker: Key = field(default_factory=lambda: Key("revoker-1"))
    recoverer: Key = field(default_factory=lambda: Key("recoverer-1"))
    executor: Key = field(default_factory=lambda: Key("executor-1"))
    version: int = 1

    def signer(self, key: Key, purpose: str, **over: Any) -> dict[str, Any]:
        s = {
            "key_id": key.key_id,
            "public_key": key.public_b64,
            "purposes": [purpose],
            "environments": [self.environment],
            "services": [self.service],
            "not_before": ts(now() - timedelta(days=1)),
            "not_after": None,
        }
        s.update(over)
        return s

    def policy_payload(
        self,
        *,
        roots: list[Key] | None = None,
        previous: str | None = None,
        extra_signers: list[dict[str, Any]] | None = None,
        **over: Any,
    ) -> dict[str, Any]:
        p = {
            "policy_version": self.version,
            "issued_at": ts(now() - timedelta(minutes=5)),
            "roots": [
                {"key_id": r.key_id, "public_key": r.public_b64}
                for r in (roots or [self.root])
            ],
            "root_threshold": 1,
            "signers": [
                self.signer(self.approver, "release_approve"),
                self.signer(self.builder, "build_attest"),
                self.signer(self.revoker, "revoke"),
                self.signer(self.recoverer, "recovery_approve"),
                self.signer(self.executor, "execution_attest"),
            ]
            + (extra_signers or []),
            "thresholds": {},
            "max_validity_seconds": 86400,
            "max_clock_skew_seconds": 120,
            "previous_policy_digest": previous,
        }
        p.update(over)
        return p

    def policy(self, **over: Any) -> dict[str, Any]:
        return sign(rp.TRUST_POLICY, self.policy_payload(**over), self.root)

    def env(self, su_url: str, runtime_role: str, **extra: str) -> dict[str, str]:
        e = {
            "FG_DB_MIGRATION_URL": su_url,
            "FG_DB_RUNTIME_ROLE": runtime_role,
            "FG_RELEASE_ENVIRONMENT": self.environment,
            "FG_RELEASE_SERVICE": self.service,
            "FG_RELEASE_ROOT_KEYS_SHA256": self.root.fingerprint,
            "FG_MIGRATOR_LOCK_TIMEOUT_SECONDS": "20",
            "FG_ENV": "test",
        }
        e.update(extra)
        return {k: v for k, v in e.items() if v != ""}

    def attestation(self, manifest_digest: str, **over: Any) -> dict[str, Any]:
        p = {
            "repository": REPO,
            "commit": COMMIT,
            "artifact_digest": ARTIFACT,
            "migration_manifest_digest": manifest_digest,
            "builder": {"identity": "github-actions/release-images", "run_id": "run-1"},
            "built_at": ts(now() - timedelta(minutes=10)),
        }
        p.update(over)
        return sign(rp.BUILD_ATTESTATION, p, self.builder)

    def approval_payload(
        self,
        kind: str,
        *,
        status: dict[str, Any],
        attestation: dict[str, Any],
        runtime_role: str,
        policy_digest: str | None = None,
        **over: Any,
    ) -> dict[str, Any]:
        t = now()
        p: dict[str, Any] = {
            "release_id": str(uuid.uuid4()),
            "issued_at": ts(t - timedelta(minutes=1)),
            "not_before": ts(t - timedelta(minutes=1)),
            "expires_at": ts(t + timedelta(hours=1)),
            "approver": {"identity": "founder@example.com"},
            "repository": REPO,
            "commit": COMMIT,
            "artifact": {
                "digest": ARTIFACT,
                "attestation_digest": rp.digest(
                    rp.BUILD_ATTESTATION, attestation["payload"]
                ),
            },
            "migration_manifest": {
                "digest": status["migration_manifest_digest"],
                "apply": status["pending_versions"],
            },
            "predecessor": {
                "ledger_fingerprint": status["ledger_fingerprint"],
                "schema_fingerprint": status["schema_fingerprint"],
                "ledger_head": status["database_head_before"],
            },
            "target": {
                "environment": self.environment,
                "service": self.service,
                "database_id": status["database_id"],
                "schema_revision": status["artifact_head"],
            },
            "runtime_role": runtime_role,
        }
        if kind == rp.RELEASE_APPROVAL:
            p.update(
                operation="schema_apply",
                trust_policy_version=self.version,
                supersedes=None,
            )
        else:
            p.update(
                operation="schema_bootstrap",
                trust_policy_digest=policy_digest,
                bootstrap_migration={"version": "0214", "sha256": _file_sha("0214")},
            )
        p.update(over)
        return p

    def approval(self, **kw: Any) -> dict[str, Any]:
        return sign(
            rp.RELEASE_APPROVAL,
            self.approval_payload(rp.RELEASE_APPROVAL, **kw),
            self.approver,
        )

    def bootstrap(self, **kw: Any) -> dict[str, Any]:
        return sign(
            rp.BOOTSTRAP_APPROVAL,
            self.approval_payload(rp.BOOTSTRAP_APPROVAL, **kw),
            self.root,
        )

    def revocation(
        self, *, kind: str, subject: str, database_id: str, **over: Any
    ) -> dict[str, Any]:
        p = {
            "revocation_id": str(uuid.uuid4()),
            "kind": kind,
            "subject": subject,
            "target": {
                "environment": self.environment,
                "service": self.service,
                "database_id": database_id,
            },
            "reason_code": "compromised",
            "issued_at": ts(now() - timedelta(minutes=1)),
            "effective_at": ts(now() - timedelta(minutes=1)),
            "approver": {"identity": "founder@example.com"},
        }
        p.update(over)
        return sign(rp.REVOCATION, p, self.revoker)

    def recovery(
        self,
        *,
        recovers: str,
        recovers_digest: str,
        action: str,
        status: dict[str, Any],
        database_sequence: int,
        register_sequence: int,
        **over: Any,
    ) -> dict[str, Any]:
        t = now()
        p = {
            "release_id": str(uuid.uuid4()),
            "issued_at": ts(t - timedelta(minutes=1)),
            "not_before": ts(t - timedelta(minutes=1)),
            "expires_at": ts(t + timedelta(hours=1)),
            "approver": {"identity": "founder@example.com"},
            "recovers": {
                "release_id": recovers,
                "authorization_digest": recovers_digest,
            },
            "action": action,
            "observed": {
                "ledger_fingerprint": status["ledger_fingerprint"],
                "schema_fingerprint": status["schema_fingerprint"],
                "database_sequence": database_sequence,
                "register_sequence": register_sequence,
            },
            "target": {
                "environment": self.environment,
                "service": self.service,
                "database_id": status["database_id"],
            },
        }
        p.update(over)
        return sign(rp.RECOVERY_APPROVAL, p, self.recoverer)


def _file_sha(version: str) -> str:
    from api.db_migrations import _load_migrations

    m = next(x for x in _load_migrations() if x.version == version)
    return "sha256:" + hashlib.sha256(Path(m.path).read_bytes()).hexdigest()


def write(tmp: Path, name: str, doc: dict[str, Any]) -> str:
    p = tmp / name
    p.write_text(json.dumps(doc))
    return str(p)


class SyntheticArtifactVerifier:
    """Stands in for a deployment controller that verified the OCI digest."""

    def __init__(
        self, digest: str = ARTIFACT, commit: str = COMMIT, repository: str = REPO
    ) -> None:
        self.identity = VerifiedArtifact(repository, commit, digest, "synthetic-test")

    def verified_identity(self) -> VerifiedArtifact:
        return self.identity


class FileReplayRegister:
    """Cross-process synthetic register: one JSON file, exclusive flock."""

    _EMPTY: dict[str, Any] = {
        "sequence": 0,
        "receipt_digest": None,
        "pending": None,
        "pending_digest": None,
        "epoch": 0,
        "security_epoch": 0,
        "policies": [],
        "revocations": [],
    }

    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        self.lock = self.path.with_suffix(".lock")
        if not self.path.exists():
            self.path.write_text(
                json.dumps({"databases": {}, "releases": {}, "revoked": []})
            )
        self.fail_on: set[str] = set()

    @contextmanager
    def _state(self) -> Iterator[dict[str, Any]]:
        with open(self.lock, "a+") as lk:
            fcntl.flock(lk, fcntl.LOCK_EX)
            state = json.loads(self.path.read_text())
            before = copy.deepcopy(state)
            yield state
            if state != before:
                tmp = self.path.with_suffix(".tmp")
                tmp.write_text(json.dumps(state))
                tmp.replace(self.path)

    def _db(
        self, state: dict[str, Any], database_id: str, create: bool = True
    ) -> dict[str, Any]:
        if not create and database_id not in state["databases"]:
            return copy.deepcopy(self._EMPTY)  # a read never creates state
        return state["databases"].setdefault(
            database_id,
            {
                "sequence": 0,
                "receipt_digest": None,
                "pending": None,
                "pending_digest": None,
                "epoch": 0,
                "security_epoch": 0,
                "policies": [],
                "revocations": [],
            },
        )

    def _maybe_fail(self, op: str) -> None:
        if op in self.fail_on:
            raise rp.ReleaseAuthorityError("replay_authority_unavailable")

    def head(self, database_id: str) -> RegisterHead:
        self._maybe_fail("head")
        with self._state() as s:
            d = self._db(s, database_id, create=False)
            return RegisterHead(
                d["sequence"],
                d["receipt_digest"],
                d["pending"],
                d["epoch"],
                d["pending_digest"],
                d["security_epoch"],
            )

    def security_state(self, database_id: str) -> SecurityState:
        self._maybe_fail("security_state")
        with self._state() as s:
            d = self._db(s, database_id, create=False)
            return SecurityState(
                d["security_epoch"],
                tuple(copy.deepcopy(d["policies"])),
                tuple(copy.deepcopy(d["revocations"])),
            )

    def advance_security(
        self,
        *,
        database_id: str,
        expected_epoch: int,
        kind: str,
        document: dict[str, Any],
    ) -> int:
        self._maybe_fail("advance_security")
        with self._state() as s:
            d = self._db(s, database_id)
            bucket = d["policies"] if kind == "trust_policy" else d["revocations"]
            if kind not in ("trust_policy", "revocation"):
                raise rp.ReleaseAuthorityError("authorization_invalid")
            if document in bucket:  # idempotent retry after a lost response
                return int(d["security_epoch"])
            if d["security_epoch"] != expected_epoch:
                raise rp.ReleaseAuthorityError("security_state_conflict")
            bucket.append(copy.deepcopy(document))
            d["security_epoch"] += 1
            epoch = int(d["security_epoch"])
        if "advance_security_lost_response" in self.fail_on:
            raise rp.ReleaseAuthorityError("replay_authority_unavailable")
        return epoch

    def reserve(
        self,
        *,
        database_id: str,
        release_id: str,
        authorization_digest: str,
        expected_sequence: int,
        expected_security_epoch: int,
    ) -> None:
        self._maybe_fail("reserve")
        with self._state() as s:
            d = self._db(s, database_id)
            if d["security_epoch"] != expected_security_epoch:
                raise rp.ReleaseAuthorityError("security_state_changed")
            if release_id in s["revoked"]:
                raise rp.ReleaseAuthorityError("release_revoked")
            if release_id in s["releases"]:
                raise rp.ReleaseAuthorityError("release_replayed")
            if d["pending"] is not None:
                raise rp.ReleaseAuthorityError("recovery_required")
            if d["sequence"] != expected_sequence:
                raise rp.ReleaseAuthorityError("restore_detected")
            d["pending"], d["pending_digest"] = release_id, authorization_digest
            s["releases"][release_id] = "reserved"

    def finalize(
        self,
        *,
        database_id: str,
        release_id: str,
        sequence: int,
        receipt_digest: str,
        outcome: str,
    ) -> None:
        self._maybe_fail("finalize")
        with self._state() as s:
            d = self._db(s, database_id)
            if d["pending"] != release_id or sequence != d["sequence"] + 1:
                raise rp.ReleaseAuthorityError("register_conflict")
            d.update(
                sequence=sequence,
                receipt_digest=receipt_digest,
                pending=None,
                pending_digest=None,
            )
            s["releases"][release_id] = outcome

    def revoke(self, *, release_id: str) -> None:
        self._maybe_fail("revoke")
        with self._state() as s:
            if release_id not in s["revoked"]:
                s["revoked"].append(release_id)

    def recover(
        self,
        *,
        database_id: str,
        release_id: str,
        action: str,
        sequence: int,
        receipt_digest: str | None,
    ) -> None:
        self._maybe_fail("recover")
        if action not in ("mark_failed", "accept_restored_state"):
            # Never rely on the caller having validated the action.
            raise rp.ReleaseAuthorityError("authorization_invalid")
        with self._state() as s:
            d = self._db(s, database_id)
            if action == "mark_failed":
                if d["pending"] != release_id:
                    raise rp.ReleaseAuthorityError("recovery_target_mismatch")
                s["releases"][release_id] = "abandoned"
                d.update(pending=None, pending_digest=None)
                if receipt_digest is not None:
                    d.update(sequence=sequence, receipt_digest=receipt_digest)
            else:
                d.update(
                    sequence=sequence,
                    receipt_digest=receipt_digest,
                    pending=None,
                    pending_digest=None,
                    epoch=d["epoch"] + 1,
                )

    def snapshot(self) -> dict[str, Any]:
        return json.loads(self.path.read_text())

    def overwrite(self, state: dict[str, Any]) -> None:
        """Test-only: simulate an external rollback or reset of the register
        (what a production adapter must make impossible or detectable)."""
        with self._state() as s:
            s.clear()
            s.update(copy.deepcopy(state))


class SyntheticExecutionAttestor:
    """Stands in for a dedicated execution-signing service (Stage C)."""

    def __init__(self, key: Key, *, fail: bool = False, tamper: bool = False) -> None:
        self.key, self.fail, self.tamper = key, fail, tamper

    def identity(self) -> dict[str, str]:
        return {"identity": "synthetic-migrator", "run_id": "run-1"}

    def attest(self, payload: dict[str, Any]) -> dict[str, Any]:
        if self.fail:
            raise rp.ReleaseAuthorityError("execution_signer_unavailable")
        p = dict(payload)
        if self.tamper:
            p["outcome"] = "failed"
        return sign(rp.EXECUTION_ATTESTATION, p, self.key)
