"""Stage C1 release workflow attestation integration.

FG-PRODUCTION-RELEASE-AUTHORITY-001C1 under FG-C1-PRODUCTION-ACCEPTANCE-OPERATIONS-001
(D-4). Two offline proofs:

* ``tools/ci/verify_artifact_attestation.py`` runs the real
  ``GitHubAttestationArtifactVerifier`` binding checks under a fixed trust
  policy (only the ``gh`` process is replaced), and its negative control
  passes only on a genuine attestation refusal;
* ``release-images.yml`` attests the exact digests it pushed, with minimal
  permissions and a SHA-pinned action, then verifies them with that wrapper.

Neither is evidence that a real image is attested: that needs a real run of
the release workflow.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest
import yaml

import tools.ci.verify_artifact_attestation as cli
from api.release_artifact_attestation import GitHubAttestationArtifactVerifier
from tests.test_release_artifact_attestation import (
    COMMIT,
    DIGEST,
    IMAGE,
    REF,
    FakeGh,
    _result,
)

pytestmark = pytest.mark.security

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / ".github" / "workflows" / "release-images.yml"
ATTEST_ACTION = re.compile(r"^actions/attest-build-provenance@[0-9a-f]{40}$")


# ---------------------------------------------------------------------------
# Command-line wrapper
# ---------------------------------------------------------------------------


def _run(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    gh: FakeGh,
    *extra: str,
    ref: str = REF,
    commit: str = COMMIT,
) -> tuple[int, dict[str, Any], list[GitHubAttestationArtifactVerifier]]:
    built: list[GitHubAttestationArtifactVerifier] = []

    def factory(**kw: Any) -> GitHubAttestationArtifactVerifier:
        v = GitHubAttestationArtifactVerifier(runner=gh, **kw)
        built.append(v)
        return v

    monkeypatch.setattr(cli, "GitHubAttestationArtifactVerifier", factory)
    argv = ["--image", IMAGE, "--digest", DIGEST, "--commit", commit, "--ref", ref]
    rc = cli.main([*argv, *extra])
    lines = capsys.readouterr().out.strip().splitlines()
    assert len(lines) == 1
    return rc, json.loads(lines[0]), built


def test_cli_verifies_under_the_fixed_canonical_policy(monkeypatch, capsys) -> None:
    rc, out, built = _run(monkeypatch, capsys, FakeGh())
    assert rc == 0
    assert out == {
        "result": "verified",
        "repository": "Arescoreadmin/fg-core",
        "commit": COMMIT,
        "artifact_digest": DIGEST,
        "method": "github-artifact-attestation",
    }
    policy = built[0].policy
    assert policy.repository == cli.CANONICAL_REPOSITORY == "Arescoreadmin/fg-core"
    assert policy.signer_workflow == ".github/workflows/release-images.yml"
    assert policy.allowed_refs == frozenset({REF})


@pytest.mark.parametrize(
    "ref",
    [
        "refs/heads/feature",
        "refs/heads/main-x",
        "refs/tags/v1.2",
        "refs/tags/latest",
        "refs/pull/1/merge",
    ],
)
def test_cli_refuses_refs_outside_the_release_policy(monkeypatch, capsys, ref) -> None:
    gh = FakeGh()
    rc, out, built = _run(monkeypatch, capsys, gh, ref=ref)
    assert rc == 2
    assert out == {"result": "refused", "code": "artifact_reference_invalid"}
    assert built == [] and gh.calls == []


def test_cli_accepts_a_semver_release_tag(monkeypatch, capsys) -> None:
    tag = "refs/tags/v1.2.3"
    signer = f"https://github.com/Arescoreadmin/fg-core/.github/workflows/release-images.yml@{tag}"
    gh = FakeGh(
        stdout=json.dumps([_result(sourceRepositoryRef=tag, buildSignerURI=signer)])
    )
    rc, out, _ = _run(monkeypatch, capsys, gh, ref=tag)
    assert rc == 0 and out["result"] == "verified"


def test_cli_refusal_exits_nonzero_without_verifier_output(monkeypatch, capsys) -> None:
    rc, out, _ = _run(
        monkeypatch,
        capsys,
        FakeGh(stdout=json.dumps([_result(runnerEnvironment="self-hosted")])),
    )
    assert rc == 1
    assert out == {"result": "refused", "code": "artifact_attestation_mismatch"}


def test_negative_control_passes_only_on_an_attestation_refusal(
    monkeypatch, capsys
) -> None:
    # The verifier rejects the wrong commit: the control passes.
    rc, out, _ = _run(
        monkeypatch,
        capsys,
        FakeGh(rc=1, stdout=""),
        "--expect-refusal",
        commit="0" * 40,
    )
    assert rc == 0 and out["code"] == "artifact_attestation_invalid"
    # A forged output naming the wrong commit is also a real refusal.
    rc, out, _ = _run(
        monkeypatch, capsys, FakeGh(), "--expect-refusal", commit="0" * 40
    )
    assert rc == 0 and out["code"] == "artifact_attestation_mismatch"


def test_negative_control_fails_when_the_verifier_is_unavailable(
    monkeypatch, capsys
) -> None:
    rc, out, _ = _run(
        monkeypatch, capsys, FakeGh(exc=FileNotFoundError("gh")), "--expect-refusal"
    )
    assert rc == 1 and out["code"] == "artifact_verifier_unavailable"


def test_negative_control_fails_when_verification_passes(monkeypatch, capsys) -> None:
    rc, out, _ = _run(monkeypatch, capsys, FakeGh(), "--expect-refusal")
    assert rc == 1 and out["result"] == "verified"


def test_negative_control_fails_on_a_malformed_request(monkeypatch, capsys) -> None:
    rc, out, _ = _run(monkeypatch, capsys, FakeGh(), "--expect-refusal", commit="xyz")
    assert rc == 1 and out["code"] == "artifact_reference_invalid"


# ---------------------------------------------------------------------------
# release-images.yml
# ---------------------------------------------------------------------------


def _wf() -> dict[Any, Any]:
    data = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
    assert isinstance(data, dict)
    return data


def _steps(job: str) -> list[dict[str, Any]]:
    return list(_wf()["jobs"][job]["steps"])


def _index(steps: list[dict[str, Any]], name: str) -> int:
    return next(i for i, s in enumerate(steps) if s.get("name") == name)


def test_triggers_are_unchanged_and_deploy_nothing() -> None:
    wf = _wf()
    on = wf.get(True, wf.get("on"))
    assert isinstance(on, dict)
    assert set(on) == {"push", "workflow_dispatch"}
    assert on["push"] == {"branches": ["main"], "tags": ["v*.*.*"]}
    assert wf["permissions"] == {"contents": "read"}
    executable = " ".join(
        f"{s.get('uses', '')} {s.get('run', '')}".lower()
        for job in wf["jobs"].values()
        for s in job["steps"]
    )
    assert "railway" not in executable and "deploy" not in executable


def test_permissions_are_minimal_per_job() -> None:
    jobs = _wf()["jobs"]
    assert jobs["release-gate"]["permissions"] == {"contents": "read"}
    assert jobs["build-and-push"]["permissions"] == {
        "contents": "read",
        "packages": "write",
        "id-token": "write",
        "attestations": "write",
    }
    assert jobs["build-and-push"]["needs"] == "release-gate"


def test_attestation_binds_the_exact_pushed_digests() -> None:
    steps = _steps("build-and-push")
    attests = [s for s in steps if "attest-build-provenance" in str(s.get("uses", ""))]
    assert len(attests) == 2
    for step, kind in zip(attests, ("core", "sidecar")):
        assert ATTEST_ACTION.fullmatch(step["uses"]), step["uses"]
        assert (
            step["with"]["subject-name"]
            == f"${{{{ steps.digests.outputs.{kind}_name }}}}"
        )
        assert (
            step["with"]["subject-digest"]
            == f"${{{{ steps.digests.outputs.{kind}_digest }}}}"
        )
        assert "subject-path" not in step["with"]
    push = _index(steps, "Push images")
    resolve = _index(steps, "Resolve pushed image digests")
    first_attest = steps.index(attests[0])
    verify = _index(steps, "Verify attestations bind the pushed images")
    assert push < resolve < first_attest < verify
    assert steps[resolve]["id"] == "digests"
    run = steps[resolve]["run"]
    # Exact digest from the push record, expected image names, and the
    # registry must serve that digest for the pushed tag.
    assert "artifacts/release/image-digests.txt" in run
    assert "sha256:[0-9a-f]{64}" in run
    assert "frostgate-core" in run and "frostgate-supervisor-sidecar" in run
    assert "docker buildx imagetools inspect" in run
    assert run.count("exit 1") >= 3


def test_verification_runs_the_repository_verifier_with_a_negative_control() -> None:
    steps = _steps("build-and-push")
    step = steps[_index(steps, "Verify attestations bind the pushed images")]
    run = step["run"]
    assert "set -euo pipefail" in run
    calls = run.count("tools/ci/verify_artifact_attestation.py")
    assert calls == 3
    assert run.count("--expect-refusal") == 1
    assert '--commit "$GITHUB_SHA" --ref "$GITHUB_REF"' in run
    assert step["env"]["GH_TOKEN"] == "${{ github.token }}"
    assert "if" not in step and "continue-on-error" not in step
