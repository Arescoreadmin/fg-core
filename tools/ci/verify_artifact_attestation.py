#!/usr/bin/env python3
"""Verify a pushed release image against its GitHub artifact attestation.

Stage C1 (FG-PRODUCTION-RELEASE-AUTHORITY-001C1, founder decision D-4). Thin
command-line wrapper around ``GitHubAttestationArtifactVerifier`` so the
release workflow checks the image it just built and pushed with the same
verifier that release authority uses, not a separate code path.

The trust policy is fixed here, never taken from the environment: the
canonical repository, the release-images workflow, and either ``main`` or a
``vX.Y.Z`` tag. A caller can only narrow it, by naming the one ref that ran.

Exit codes: 0 when the outcome is the one asked for (verified identity, or an
attestation refusal with ``--expect-refusal``), 1 otherwise, 2 for a ref outside
the release policy.
Output is a single JSON line with the verified identity or the refusal code;
verifier output is never echoed. A pass proves which build produced the image.
It is not a release authorization and not production evidence.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Sequence

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from api.release_artifact_attestation import (  # noqa: E402
    AttestationPolicy,
    GitHubAttestationArtifactVerifier,
)
from api.release_protocol import ReleaseAuthorityError  # noqa: E402

CANONICAL_REPOSITORY = "Arescoreadmin/fg-core"
RELEASE_WORKFLOW = ".github/workflows/release-images.yml"
_ATTESTATION_REFUSALS = frozenset(
    {"artifact_attestation_invalid", "artifact_attestation_mismatch"}
)
_RELEASE_REF = re.compile(r"^(?:refs/heads/main|refs/tags/v[0-9]+\.[0-9]+\.[0-9]+)$")


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--image", required=True, help="registry/owner/name, no tag")
    parser.add_argument("--digest", required=True, help="sha256:<64 hex>")
    parser.add_argument("--commit", required=True, help="40-hex source commit")
    parser.add_argument(
        "--ref", required=True, help="refs/heads/main or refs/tags/vX.Y.Z"
    )
    parser.add_argument(
        "--expect-refusal",
        action="store_true",
        help="succeed only if verification is refused (negative control)",
    )
    args = parser.parse_args(argv)

    if not _RELEASE_REF.fullmatch(args.ref):
        print(json.dumps({"result": "refused", "code": "artifact_reference_invalid"}))
        return 2

    try:
        policy = AttestationPolicy(
            repository=CANONICAL_REPOSITORY,
            signer_workflow=RELEASE_WORKFLOW,
            allowed_refs=frozenset({args.ref}),
        )
        verifier = GitHubAttestationArtifactVerifier(
            policy=policy,
            image=args.image,
            artifact_digest=args.digest,
            commit=args.commit,
        )
        identity = verifier.verified_identity()
    except ReleaseAuthorityError as exc:
        print(json.dumps({"result": "refused", "code": exc.code}))
        # A negative control passes only on a real attestation refusal: an
        # unavailable verifier or a malformed request proves nothing.
        return 0 if args.expect_refusal and exc.code in _ATTESTATION_REFUSALS else 1

    print(
        json.dumps(
            {
                "result": "verified",
                "repository": identity.repository,
                "commit": identity.commit,
                "artifact_digest": identity.artifact_digest,
                "method": identity.method,
            }
        )
    )
    return 1 if args.expect_refusal else 0


if __name__ == "__main__":
    raise SystemExit(main())
