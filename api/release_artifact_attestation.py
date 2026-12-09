"""Stage C1 artifact provenance: GitHub artifact attestation verifier.

FG-PRODUCTION-RELEASE-AUTHORITY-001C1 (FG-C1-PRODUCTION-ACCEPTANCE-OPERATIONS-001,
founder decision D-4). Implements ``api.release_state.ArtifactIdentityVerifier``
on top of GitHub artifact attestations (SLSA build provenance signed through
Sigstore with a Fulcio certificate bound to the repository, workflow, ref and
commit). No proprietary cryptography: signature, certificate chain and
transparency-log checks are delegated to the pinned ``gh attestation verify``
verifier. This adapter then re-checks every binding it relies on from the
verifier's JSON output and fails closed on anything missing or different.

Refusals (``ReleaseAuthorityError`` codes, never exception text):

* ``artifact_verifier_unavailable``  verifier missing, timed out or crashed;
* ``artifact_attestation_invalid``   verifier rejected the attestation, or its
                                     output is not the expected JSON shape;
* ``artifact_attestation_mismatch``  a binding differs: subject digest,
                                     repository, commit, ref, signer workflow,
                                     OIDC issuer, predicate type or runner;
* ``artifact_reference_invalid``     the expected identity is malformed.

The commit binds the tree (a Git commit hash covers its tree). A pass proves
only which build produced the artifact. It is not a release authorization: the
signed release approval is still required, and nothing here is production
evidence until it runs against a real attested image.
"""

from __future__ import annotations

import json
import re
import subprocess
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from typing import Any

from api.release_protocol import ReleaseAuthorityError
from api.release_state import VerifiedArtifact

METHOD = "github-artifact-attestation"
GITHUB_OIDC_ISSUER = "https://token.actions.githubusercontent.com"
SLSA_PROVENANCE_V1 = "https://slsa.dev/provenance/v1"
DEFAULT_TIMEOUT_SECONDS = 60.0

_DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
_COMMIT = re.compile(r"^[0-9a-f]{40}$")
_REPO = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,99}/[A-Za-z0-9][A-Za-z0-9._-]{0,99}$")
_WORKFLOW = re.compile(r"^\.github/workflows/[A-Za-z0-9._-]+\.ya?ml$")
_REF = re.compile(r"^refs/(?:heads|tags)/[A-Za-z0-9._/-]{1,200}$")
_IMAGE = re.compile(r"^[a-z0-9.-]+(?::[0-9]+)?/[a-z0-9._/-]+$")

Runner = Callable[[Sequence[str], float], "subprocess.CompletedProcess[str]"]


def _subprocess_runner(
    argv: Sequence[str], timeout: float
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603 - fixed argv, no shell
        list(argv), capture_output=True, text=True, timeout=timeout, check=False
    )


def _fail(code: str) -> ReleaseAuthorityError:
    return ReleaseAuthorityError(code)


@dataclass(frozen=True)
class AttestationPolicy:
    """Who may have built the artifact. Fixed by the deployment, not the caller."""

    repository: str
    signer_workflow: str  # e.g. .github/workflows/release-images.yml
    allowed_refs: frozenset[str]  # e.g. {"refs/heads/main"}
    oidc_issuer: str = GITHUB_OIDC_ISSUER
    predicate_type: str = SLSA_PROVENANCE_V1

    def __post_init__(self) -> None:
        if not _REPO.match(self.repository) or not _WORKFLOW.match(
            self.signer_workflow
        ):
            raise _fail("artifact_reference_invalid")
        if not self.allowed_refs or not all(_REF.match(r) for r in self.allowed_refs):
            raise _fail("artifact_reference_invalid")
        if self.oidc_issuer != GITHUB_OIDC_ISSUER:
            raise _fail("artifact_reference_invalid")


@dataclass
class GitHubAttestationArtifactVerifier:
    """Verify that ``image@digest`` was built from ``commit`` by the policy's workflow."""

    policy: AttestationPolicy
    image: str  # registry/name without tag or digest, e.g. ghcr.io/owner/frostgate-core
    artifact_digest: str  # sha256:<64 hex>
    commit: str  # 40-hex source commit the release approval names
    runner: Runner = _subprocess_runner
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS
    gh_binary: str = "gh"
    last_result: dict[str, Any] | None = field(default=None, init=False)

    def _argv(self) -> list[str]:
        p = self.policy
        return [
            self.gh_binary,
            "attestation",
            "verify",
            f"oci://{self.image}@{self.artifact_digest}",
            "--repo",
            p.repository,
            "--signer-workflow",
            f"{p.repository}/{p.signer_workflow}",
            "--cert-oidc-issuer",
            p.oidc_issuer,
            "--source-digest",
            self.commit,
            "--predicate-type",
            p.predicate_type,
            "--deny-self-hosted-runners",
            "--format",
            "json",
        ]

    def verified_identity(self) -> VerifiedArtifact:
        self.last_result = None  # a refusal never leaves an earlier pass behind
        if not (
            _IMAGE.match(self.image)
            and _DIGEST.match(self.artifact_digest)
            and _COMMIT.match(self.commit)
        ):
            raise _fail("artifact_reference_invalid")
        argv = self._argv()
        try:
            proc = self.runner(argv, self.timeout_seconds)
        except (OSError, subprocess.SubprocessError):
            raise _fail("artifact_verifier_unavailable") from None
        if proc.returncode != 0:
            raise _fail("artifact_attestation_invalid")
        try:
            results = json.loads(proc.stdout)
        except (TypeError, ValueError):
            raise _fail("artifact_attestation_invalid") from None
        if not isinstance(results, list) or not results:
            raise _fail("artifact_attestation_invalid")
        bindings = [self._check(r) for r in results]
        self.last_result = {
            "method": METHOD,
            "image": self.image,
            "artifact_digest": self.artifact_digest,
            "commit": self.commit,
            "policy": {
                "repository": self.policy.repository,
                "signer_workflow": self.policy.signer_workflow,
                "allowed_refs": sorted(self.policy.allowed_refs),
                "oidc_issuer": self.policy.oidc_issuer,
                "predicate_type": self.policy.predicate_type,
            },
            "attestations": bindings,
        }
        return VerifiedArtifact(
            self.policy.repository, self.commit, self.artifact_digest, METHOD
        )

    def _check(self, result: Any) -> dict[str, str]:
        """Every returned attestation must satisfy every binding (fail closed)."""
        try:
            vr = result["verificationResult"]
            statement = vr["statement"]
            cert = vr["signature"]["certificate"]
            subjects = statement["subject"]
            predicate_type = statement["predicateType"]
            fields = {
                k: cert[k]
                for k in (
                    "sourceRepositoryURI",
                    "sourceRepositoryDigest",
                    "sourceRepositoryRef",
                    "buildSignerURI",
                    "runnerEnvironment",
                    "issuer",
                )
            }
        except (KeyError, TypeError):
            raise _fail("artifact_attestation_invalid") from None
        if not isinstance(subjects, list) or not all(
            isinstance(v, str) for v in fields.values()
        ):
            raise _fail("artifact_attestation_invalid")
        p = self.policy
        repo_uri = f"https://github.com/{p.repository}"
        want_hex = self.artifact_digest.split(":", 1)[1]
        subject_ok = any(
            isinstance(s, dict)
            and isinstance(s.get("digest"), dict)
            and s["digest"].get("sha256") == want_hex
            for s in subjects
        )
        ref = fields["sourceRepositoryRef"]
        signer_ok = ref in p.allowed_refs and (
            fields["buildSignerURI"] == f"{repo_uri}/{p.signer_workflow}@{ref}"
        )
        if not (
            subject_ok
            and predicate_type == p.predicate_type
            and fields["sourceRepositoryURI"] == repo_uri
            and fields["sourceRepositoryDigest"] == self.commit
            and signer_ok
            and fields["runnerEnvironment"] == "github-hosted"
            and fields["issuer"] == p.oidc_issuer
        ):
            raise _fail("artifact_attestation_mismatch")
        return {"predicate_type": predicate_type, **fields}
