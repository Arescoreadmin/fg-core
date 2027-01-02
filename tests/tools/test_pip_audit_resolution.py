"""Offline proof that the gate constrains pip-audit's real requirements resolver."""

import json
import subprocess
import warnings
from pathlib import Path
from zipfile import ZipFile

import pytest
from pip_audit import _virtual_env

# pip-api's vendored parser imports deprecated stdlib modules on Python 3.12.
# Scope the compatibility filter to that import, not resolver/test execution.
with warnings.catch_warnings():
    warnings.filterwarnings(
        "ignore", message="module 'sre_.*' is deprecated", category=DeprecationWarning
    )
    from pip_audit._dependency_source.requirement import (
        RequirementSource,
        RequirementSourceError,
    )

from tools.ci import pip_audit_gate as gate


def _wheel(directory: Path, name: str, version: str, requires: str = "") -> None:
    info = f"{name}-{version}.dist-info"
    with ZipFile(directory / f"{name}-{version}-py3-none-any.whl", "w") as wheel:
        wheel.writestr(
            f"{info}/METADATA",
            f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n"
            + (f"Requires-Dist: {requires}\n" if requires else ""),
        )
        wheel.writestr(
            f"{info}/WHEEL",
            "Wheel-Version: 1.0\nGenerator: synthetic-test\n"
            "Root-Is-Purelib: true\nTag: py3-none-any\n",
        )
        wheel.writestr(f"{info}/RECORD", "")


@pytest.fixture
def offline_resolver(tmp_path, monkeypatch):
    # Spaces also exercise quoting in the generated requirements file.
    wheels = tmp_path / "local wheels"
    wheels.mkdir()
    _wheel(wheels, "pillow", "13.0.0")
    _wheel(wheels, "pillow", "13.1.0")
    _wheel(wheels, "fg_synthetic_report", "1.0", "pillow>=13.0.0")
    monkeypatch.setenv("PIP_CONFIG_FILE", "/dev/null")
    monkeypatch.setenv("PIP_NO_INDEX", "1")
    monkeypatch.setenv("PIP_FIND_LINKS", wheels.as_uri())
    monkeypatch.setenv("PIP_DISABLE_PIP_VERSION_CHECK", "1")
    monkeypatch.delenv("PIP_CONSTRAINT", raising=False)
    monkeypatch.delenv("PIP_REQUIREMENT", raising=False)
    # Skip only pip-audit's tool-upgrade bootstrap. ensurepip supplies pip in
    # its disposable venv; leave its actual pip --dry-run --report resolution
    # and package-report parsing intact. No shared environment is installed into.
    original_run = _virtual_env.run

    def offline_run(command, **kwargs):
        if "--upgrade" in command:
            return None
        return original_run(command, **kwargs)

    monkeypatch.setattr(_virtual_env, "run", offline_run)
    return tmp_path


@pytest.mark.parametrize("version", ["13.0.0", "13.1.0"])
def test_gate_constraints_reach_real_pip_audit_resolution(offline_resolver, version):
    requirements = offline_resolver / "application requirements.txt"
    requirements.write_text(f"fg_synthetic_report==1.0\npillow=={version}\n")
    # Control: both versions are valid without the canonical constraints.
    control = list(RequirementSource([requirements]).collect())
    assert any(d.name == "pillow" and str(d.version) == version for d in control)
    captured = []

    def resolving_runner(command, capture_output, text):
        assert command[1:5] == ["-m", "pip_audit", "-f", "json"]
        wrapper = Path(command[command.index("-r") + 1])
        captured.append(wrapper)
        assert f'-c "{gate.CONSTRAINTS}"' in wrapper.read_text()
        try:
            resolved = list(RequirementSource([wrapper]).collect())
        except RequirementSourceError as exc:
            return subprocess.CompletedProcess(command, 2, "", str(exc))
        return subprocess.CompletedProcess(
            command,
            0,
            json.dumps(
                {
                    "dependencies": [
                        {"name": d.name, "version": str(d.version), "vulns": []}
                        for d in resolved
                    ]
                }
            ),
            "",
        )

    if version == "13.0.0":
        with pytest.raises(gate.GateError, match="scanner error rc=2"):
            gate.run_pip_audit([str(requirements)], runner=resolving_runner)
    else:
        result = gate.run_pip_audit([str(requirements)], runner=resolving_runner)
        assert any(
            d["name"] == "pillow" and d["version"] == version
            for d in result["dependencies"]
        )
    assert captured and not captured[0].exists()


def test_missing_canonical_constraints_fails_closed(tmp_path, monkeypatch):
    monkeypatch.setattr(gate, "CONSTRAINTS", tmp_path / "missing.txt")

    def unexpected_runner(*args, **kwargs):
        pytest.fail("resolver must not run without canonical constraints")

    with pytest.raises(gate.GateError, match="audit requirements unavailable"):
        gate.run_pip_audit(["requirements.txt"], runner=unexpected_runner)
