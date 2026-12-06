#!/usr/bin/env bash
# mypy_gate.sh — the canonical mypy gate (FG-MYPY-GATE-TOOLCHAIN-RECOVERY-001).
#
# Runs mypy over the whole repository with the project virtualenv's mypy, at
# the exact version pinned in requirements-dev.txt (the dependency authority).
# A user-level or system mypy on PATH can never satisfy the gate: mypy is run
# as "${VENV_DIR}/bin/python -m mypy" with the user site disabled, and the
# imported module must live inside the virtualenv.
#
# Usage: tools/ci/mypy_gate.sh [strict|fast]   (default: strict)
#   strict  missing mypy, a version other than the pin, or any type error fails.
#   fast    the same problems are reported as warnings and do not fail; a fast
#           run is never strict acceptance.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

MODE="${1:-strict}"
VENV_DIR="${VENV_DIR:-.venv}"
REQUIREMENTS="${MYPY_REQUIREMENTS_FILE:-requirements-dev.txt}"
PY="${VENV_DIR}/bin/python"

case "$MODE" in
  strict | fast) ;;
  *)
    echo "ERROR: unknown mypy gate mode: ${MODE} (expected strict or fast)" >&2
    exit 2
    ;;
esac

problem() {
  if [ "$MODE" = "fast" ]; then
    echo "WARN: $* (fast mode: mypy gate not enforced; not strict acceptance)"
    exit 0
  fi
  echo "ERROR: $*" >&2
  exit 1
}

# A missing or unreadable pin is a configuration error in every mode.
required="$(sed -n 's/^mypy==\([^[:space:]#;]*\).*$/\1/p' "$REQUIREMENTS" 2>/dev/null | head -n 1)"
if [ -z "$required" ]; then
  echo "ERROR: no 'mypy==<version>' pin in ${REQUIREMENTS}" >&2
  exit 1
fi

[ -x "$PY" ] || problem "virtualenv python missing at ${PY}"

export PYTHONNOUSERSITE=1
probe="$("$PY" -c 'import os, mypy, mypy.version; print(mypy.version.__version__); print(os.path.realpath(mypy.__file__))' 2>/dev/null)" ||
  problem "mypy is not installed in ${VENV_DIR} (requirements pin mypy==${required}; run make venv)"
installed="$(printf '%s\n' "$probe" | sed -n 1p)"
location="$(printf '%s\n' "$probe" | sed -n 2p)"
venv_real="$(cd "$VENV_DIR" && pwd -P)"

case "$location" in
  "$venv_real"/*) ;;
  *) problem "mypy imported from ${location}, outside ${VENV_DIR}" ;;
esac
[ "$installed" = "$required" ] ||
  problem "mypy ${installed} installed in ${VENV_DIR}; ${REQUIREMENTS} pins mypy==${required} (run make venv)"

echo "==> mypy ${installed} (${VENV_DIR}; pinned in ${REQUIREMENTS})"
if [ "$MODE" = "fast" ]; then
  "$PY" -m mypy . || echo "WARN: mypy failed in fast mode (non-blocking; not strict acceptance)"
else
  "$PY" -m mypy .
fi
