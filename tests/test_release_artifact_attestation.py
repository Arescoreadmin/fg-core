"""Stage C1 artifact provenance — GitHubAttestationArtifactVerifier.

FG-PRODUCTION-RELEASE-AUTHORITY-001C1 under FG-C1-PRODUCTION-ACCEPTANCE-OPERATIONS-001
(D-4). Offline: a deterministic stand-in replaces the ``gh attestation verify``
process and returns its JSON shape. This proves the adapter's argv, binding
checks and fail-closed refusals; it is not evidence that a real image is
attested (that needs the release workflow attestation step and a real run).
"""

from __future__ import annotations

import copy
import hashlib
import json
import subprocess
from collections.abc import Sequence
from typing import Any

import pytest

from api.release_artifact_attestation import (
    GITHUB_OIDC_ISSUER,
    METHOD,
    SLSA_PROVENANCE_V1,
    AttestationPolicy,
    GitHubAttestationArtifactVerifier,
)
from api.release_protocol import ReleaseAuthorityError
from api.release_state import ArtifactIdentityVerifier, VerifiedArtifact

REPO = "Arescoreadmin/fg-core"
WORKFLOW = ".github/workflows/release-images.yml"
REF = "refs/heads/main"
COMMIT = "c28a7a6788369f1b348efc98580a49e0daf8bea9"
HEX = hashlib.sha256(b"synthetic-oci-image").hexdigest()
DIGEST = f"sha256:{HEX}"
IMAGE = "ghcr.io/arescoreadmin/frostgate-core"
POLICY = AttestationPolicy(REPO, WORKFLOW, frozenset({REF}))

# Required CI: fg-fast selects -m "smoke or contract or security".
pytestmark = pytest.mark.security


def _result(**cert_over: Any) -> dict[str, Any]:
    cert = {
        "sourceRepositoryURI": f"https://github.com/{REPO}",
        "sourceRepositoryDigest": COMMIT,
        "sourceRepositoryRef": REF,
        "buildSignerURI": f"https://github.com/{REPO}/{WORKFLOW}@{REF}",
        "runnerEnvironment": "github-hosted",
        "issuer": GITHUB_OIDC_ISSUER,
    }
    cert.update(cert_over)
    return {
        "verificationResult": {
            "statement": {
                "_type": "https://in-toto.io/Statement/v1",
                "subject": [{"name": IMAGE, "digest": {"sha256": HEX}}],
                "predicateType": SLSA_PROVENANCE_V1,
                "predicate": {},
            },
            "signature": {"certificate": cert},
        }
    }


class FakeGh:
    """Records argv; returns a fixed result, or raises like a missing binary."""

    def __init__(self, stdout: Any = None, rc: int = 0, exc: Exception | None = None):
        self.stdout = json.dumps([_result()]) if stdout is None else stdout
        self.rc = rc
        self.exc = exc
        self.calls: list[tuple[list[str], float]] = []

    def __call__(
        self, argv: Sequence[str], timeout: float
    ) -> subprocess.CompletedProcess[str]:
        self.calls.append((list(argv), timeout))
        if self.exc is not None:
            raise self.exc
        return subprocess.CompletedProcess(list(argv), self.rc, self.stdout, "")


def _verifier(gh: FakeGh, **over: Any) -> GitHubAttestationArtifactVerifier:
    kw: dict[str, Any] = {
        "policy": POLICY,
        "image": IMAGE,
        "artifact_digest": DIGEST,
        "commit": COMMIT,
        "runner": gh,
    }
    kw.update(over)
    return GitHubAttestationArtifactVerifier(**kw)


def _code(v: GitHubAttestationArtifactVerifier) -> str:
    with pytest.raises(ReleaseAuthorityError) as ei:
        v.verified_identity()
    assert v.last_result is None
    return ei.value.code


def test_valid_attestation_yields_the_bound_identity() -> None:
    gh = FakeGh()
    v = _verifier(gh)
    as_protocol: ArtifactIdentityVerifier = v  # structural conformance (mypy)
    assert as_protocol is v
    assert v.verified_identity() == VerifiedArtifact(REPO, COMMIT, DIGEST, METHOD)
    assert v.last_result is not None
    assert v.last_result["attestations"][0]["sourceRepositoryDigest"] == COMMIT


def test_verifier_argv_pins_every_binding() -> None:
    gh = FakeGh()
    _verifier(gh, timeout_seconds=7.5).verified_identity()
    ((argv, timeout),) = gh.calls
    assert timeout == 7.5
    assert argv[:4] == ["gh", "attestation", "verify", f"oci://{IMAGE}@{DIGEST}"]
    pairs = dict(zip(argv[4::2], argv[5::2], strict=False))
    assert pairs["--repo"] == REPO
    assert pairs["--signer-workflow"] == f"{REPO}/{WORKFLOW}"
    assert pairs["--cert-oidc-issuer"] == GITHUB_OIDC_ISSUER
    assert pairs["--source-digest"] == COMMIT
    assert pairs["--predicate-type"] == SLSA_PROVENANCE_V1
    assert "--deny-self-hosted-runners" in argv
    assert argv[-2:] == ["--format", "json"]


# Each case: the verifier accepted, but the attestation names something else.
_MISMATCH: dict[str, dict[str, Any]] = {
    "other_repository": {"sourceRepositoryURI": "https://github.com/attacker/fg-core"},
    "other_commit": {"sourceRepositoryDigest": "0" * 40},
    "unapproved_ref": {
        "sourceRepositoryRef": "refs/heads/feature",
        "buildSignerURI": f"https://github.com/{REPO}/{WORKFLOW}@refs/heads/feature",
    },
    "other_workflow": {
        "buildSignerURI": f"https://github.com/{REPO}/.github/workflows/ci.yml@{REF}"
    },
    "signer_ref_differs_from_source_ref": {
        "buildSignerURI": f"https://github.com/{REPO}/{WORKFLOW}@refs/heads/dev"
    },
    "workflow_in_fork": {
        "buildSignerURI": f"https://github.com/attacker/fg-core/{WORKFLOW}@{REF}"
    },
    "self_hosted_runner": {"runnerEnvironment": "self-hosted"},
    "other_issuer": {"issuer": "https://issuer.example.invalid"},
}


@pytest.mark.parametrize("name", sorted(_MISMATCH))
def test_binding_mismatch_is_refused(name: str) -> None:
    gh = FakeGh(stdout=json.dumps([_result(**_MISMATCH[name])]))
    assert _code(_verifier(gh)) == "artifact_attestation_mismatch"


def test_subject_digest_mismatch_is_refused() -> None:
    r = _result()
    r["verificationResult"]["statement"]["subject"][0]["digest"]["sha256"] = "f" * 64
    assert _code(_verifier(FakeGh(stdout=json.dumps([r])))) == (
        "artifact_attestation_mismatch"
    )


def test_other_predicate_type_is_refused() -> None:
    r = _result()
    r["verificationResult"]["statement"]["predicateType"] = "https://spdx.dev/Document"
    assert _code(_verifier(FakeGh(stdout=json.dumps([r])))) == (
        "artifact_attestation_mismatch"
    )


def test_one_bad_attestation_among_good_ones_is_refused() -> None:
    bad = _result(sourceRepositoryDigest="1" * 40)
    gh = FakeGh(stdout=json.dumps([_result(), bad]))
    assert _code(_verifier(gh)) == "artifact_attestation_mismatch"


@pytest.mark.parametrize(
    "stdout",
    [
        "",
        "not json",
        "[]",
        "{}",
        json.dumps([{}]),
        json.dumps([{"verificationResult": {"statement": {}}}]),
        json.dumps([_result(runnerEnvironment=None)]),
    ],
)
def test_malformed_or_empty_verifier_output_is_refused(stdout: str) -> None:
    assert _code(_verifier(FakeGh(stdout=stdout))) == "artifact_attestation_invalid"


def test_missing_certificate_field_is_refused() -> None:
    r = _result()
    del r["verificationResult"]["signature"]["certificate"]["runnerEnvironment"]
    assert _code(_verifier(FakeGh(stdout=json.dumps([r])))) == (
        "artifact_attestation_invalid"
    )


def test_verifier_rejection_is_refused_even_with_plausible_output() -> None:
    # gh exits non-zero on a missing, invalid or revoked attestation.
    assert _code(_verifier(FakeGh(rc=1))) == "artifact_attestation_invalid"


@pytest.mark.parametrize(
    "exc",
    [
        FileNotFoundError("gh"),
        PermissionError("gh"),
        subprocess.TimeoutExpired(["gh"], 60),
    ],
)
def test_unavailable_verifier_fails_closed(exc: Exception) -> None:
    assert _code(_verifier(FakeGh(exc=exc))) == "artifact_verifier_unavailable"


@pytest.mark.parametrize(
    "over",
    [
        {"artifact_digest": "sha256:short"},
        {"artifact_digest": HEX},
        {"commit": "abc"},
        {"image": "ghcr.io/x/y:latest"},
        {"image": "ghcr.io/x/y@sha256:" + HEX},
        {"image": "--repo=attacker/x"},
    ],
)
def test_malformed_expected_identity_is_refused_before_running(over: dict) -> None:
    gh = FakeGh()
    assert _code(_verifier(gh, **over)) == "artifact_reference_invalid"
    assert gh.calls == []


@pytest.mark.parametrize(
    "args",
    [
        ("not a repo", WORKFLOW, frozenset({REF})),
        (REPO, "release-images.yml", frozenset({REF})),
        (REPO, WORKFLOW, frozenset()),
        (REPO, WORKFLOW, frozenset({"main"})),
    ],
)
def test_malformed_policy_is_refused(args: tuple) -> None:
    with pytest.raises(ReleaseAuthorityError, match="artifact_reference_invalid"):
        AttestationPolicy(*args)


def test_policy_refuses_a_non_github_issuer() -> None:
    with pytest.raises(ReleaseAuthorityError, match="artifact_reference_invalid"):
        AttestationPolicy(REPO, WORKFLOW, frozenset({REF}), oidc_issuer="https://x")


def test_refusal_carries_no_verifier_output() -> None:
    gh = FakeGh(stdout=json.dumps([_result(sourceRepositoryDigest="2" * 40)]))
    with pytest.raises(ReleaseAuthorityError) as ei:
        _verifier(gh).verified_identity()
    assert str(ei.value) == "artifact_attestation_mismatch"


def test_refusal_after_a_pass_clears_the_earlier_record() -> None:
    gh = FakeGh()
    v = _verifier(gh)
    v.verified_identity()
    first = copy.deepcopy(v.last_result)
    assert first is not None
    gh.stdout = json.dumps([_result(sourceRepositoryDigest="3" * 40)])
    assert _code(v) == "artifact_attestation_mismatch"
