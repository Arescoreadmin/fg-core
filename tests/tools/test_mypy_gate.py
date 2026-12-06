"""Regression tests for the canonical mypy gate (tools/ci/mypy_gate.sh).

FG-MYPY-GATE-TOOLCHAIN-RECOVERY-001: the strict gate used to run whichever
``mypy`` was first on PATH and to skip type checking when none was found, so a
mypy that could not read SQLAlchemy 2.1's typing (1.5.1) went unnoticed.

The gate script is copied into a disposable root with a fake virtualenv whose
``python`` answers the gate's version probe and its ``-m mypy .`` run, so each
case is deterministic and nothing here depends on the developer's machine.
"""

from __future__ import annotations

import importlib.metadata
import os
import shutil
import stat
import subprocess
from pathlib import Path

import pytest
from packaging.requirements import Requirement
from packaging.version import Version

REPO = Path(__file__).resolve().parents[2]
GATE = REPO / "tools" / "ci" / "mypy_gate.sh"
PIN = "2.4.1"


def _write_exec(path: Path, body: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(body, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


def _root(
    tmp_path: Path,
    *,
    installed: str | None = PIN,
    mypy_rc: int = 0,
    location: str | None = None,
) -> Path:
    """A disposable repo root: the gate, a pin and a fake venv python."""
    root = tmp_path / "repo"
    (root / "tools" / "ci").mkdir(parents=True)
    shutil.copy(GATE, root / "tools" / "ci" / "mypy_gate.sh")
    (root / "requirements-dev.txt").write_text(
        f"pytest==9.2.0\nmypy=={PIN}\npip-audit==2.10.1\n", encoding="utf-8"
    )
    venv = root / ".venv"
    loc = location or f"{venv.resolve()}/lib/python3.12/site-packages/mypy/__init__.py"
    probe = (
        "  exit 1\n"
        if installed is None
        else f"  printf '%s\\n%s\\n' '{installed}' '{loc}'\n  exit 0\n"
    )
    _write_exec(
        venv / "bin" / "python",
        "#!/usr/bin/env bash\n"
        'echo "python $*" >> "$GATE_LOG"\n'
        'if [ "$1" = "-c" ]; then\n'
        f"{probe}"
        "fi\n"
        'if [ "$1" = "-m" ] && [ "$2" = "mypy" ]; then\n'
        '  echo "venv-mypy-ran" >> "$GATE_LOG"\n'
        f"  exit {mypy_rc}\n"
        "fi\n"
        "exit 3\n",
    )
    return root


def _run(root: Path, mode: str, tmp_path: Path) -> tuple[int, str, str]:
    log = tmp_path / "gate.log"
    log.write_text("", encoding="utf-8")
    # A user-level mypy that would pass if the gate ever consulted PATH.
    shadow = tmp_path / "userbin"
    _write_exec(
        shadow / "mypy",
        '#!/usr/bin/env bash\necho "path-mypy-ran" >> "$GATE_LOG"\nexit 0\n',
    )
    env = {
        **os.environ,
        "PATH": f"{shadow}{os.pathsep}{os.environ.get('PATH', '')}",
        "GATE_LOG": str(log),
    }
    env.pop("VENV_DIR", None)
    proc = subprocess.run(
        ["bash", str(root / "tools" / "ci" / "mypy_gate.sh"), mode],
        capture_output=True,
        text=True,
        env=env,
        timeout=60,
    )
    return proc.returncode, proc.stdout + proc.stderr, log.read_text(encoding="utf-8")


def test_missing_mypy_fails_strict_mode(tmp_path: Path) -> None:
    rc, out, log = _run(_root(tmp_path, installed=None), "strict", tmp_path)
    assert rc != 0
    assert "mypy is not installed" in out
    assert "venv-mypy-ran" not in log


def test_mismatched_mypy_version_fails_strict_mode(tmp_path: Path) -> None:
    rc, out, log = _run(_root(tmp_path, installed="1.5.1"), "strict", tmp_path)
    assert rc != 0
    assert f"pins mypy=={PIN}" in out
    assert "venv-mypy-ran" not in log


def test_type_errors_fail_strict_mode(tmp_path: Path) -> None:
    rc, _out, log = _run(_root(tmp_path, mypy_rc=1), "strict", tmp_path)
    assert rc == 1
    assert "venv-mypy-ran" in log


def test_pinned_mypy_with_clean_result_passes(tmp_path: Path) -> None:
    rc, out, log = _run(_root(tmp_path), "strict", tmp_path)
    assert rc == 0, out
    assert f"mypy {PIN}" in out
    assert "venv-mypy-ran" in log


def test_user_level_mypy_cannot_satisfy_the_gate(tmp_path: Path) -> None:
    # venv lacks mypy; a passing mypy is first on PATH
    rc, _out, log = _run(_root(tmp_path, installed=None), "strict", tmp_path)
    assert rc != 0
    assert "path-mypy-ran" not in log
    # venv python imports mypy from outside the virtualenv (e.g. user site)
    rc, out, log = _run(
        _root(
            tmp_path / "outside",
            location="/home/someone/.local/lib/python3.12/site-packages/mypy/__init__.py",
        ),
        "strict",
        tmp_path,
    )
    assert rc != 0
    assert "outside" in out
    assert "path-mypy-ran" not in log and "venv-mypy-ran" not in log


@pytest.mark.parametrize("installed", [None, "1.5.1"])
def test_fast_mode_warns_and_never_claims_strict_acceptance(
    tmp_path: Path, installed: str | None
) -> None:
    rc, out, _log = _run(_root(tmp_path, installed=installed), "fast", tmp_path)
    assert rc == 0
    assert "not strict acceptance" in out


def test_missing_pin_is_a_configuration_error_in_every_mode(tmp_path: Path) -> None:
    root = _root(tmp_path)
    (root / "requirements-dev.txt").write_text("pytest==9.2.0\n", encoding="utf-8")
    for mode in ("strict", "fast"):
        rc, out, _log = _run(root, mode, tmp_path)
        assert rc != 0
        assert "no 'mypy==<version>' pin" in out


def test_every_mypy_caller_uses_the_canonical_gate() -> None:
    codex = (REPO / "codex_gates.sh").read_text(encoding="utf-8")
    assert "tools/ci/mypy_gate.sh strict" in codex
    assert "tools/ci/mypy_gate.sh fast" in codex
    assert "command -v mypy" not in codex
    assert "mypy is not in requirements-dev.txt" not in codex
    preflight = (REPO / "tools" / "ci" / "pr_preflight_gate.sh").read_text(
        encoding="utf-8"
    )
    assert "bash tools/ci/mypy_gate.sh strict" in preflight
    smart = (REPO / "tools" / "ci" / "fg_smart_gate.py").read_text(encoding="utf-8")
    assert '["bash", "tools/ci/mypy_gate.sh", "strict"]' in smart
    assert '["mypy", "."]' not in smart


def test_strict_gate_keeps_every_existing_gate() -> None:
    codex = (REPO / "codex_gates.sh").read_text(encoding="utf-8")
    for gate in (
        "ruff check .",
        "ruff format --check .",
        "tools/ci/mypy_gate.sh strict",
        "pytest -q",
        "python -m pip check",
        "basic secret scan",
    ):
        assert gate in codex, gate
    assert codex.index("tools/ci/mypy_gate.sh") < codex.index("pytest -q")


def test_pinned_mypy_satisfies_sqlalchemy_declared_minimum() -> None:
    """SQLAlchemy declares the mypy it supports; the pin must satisfy it."""
    pins = [
        line.split("==", 1)[1].strip()
        for line in (REPO / "requirements-dev.txt").read_text().splitlines()
        if line.startswith("mypy==")
    ]
    assert len(pins) == 1
    declared = [
        Requirement(r)
        for r in importlib.metadata.requires("sqlalchemy") or []
        if Requirement(r).name == "mypy"
    ]
    assert declared, "SQLAlchemy no longer declares a mypy requirement"
    for req in declared:
        assert req.specifier.contains(Version(pins[0])), (pins[0], str(req))
