#!/usr/bin/env python3
"""Release gate enforcement for FrostGate production releases.

This script provides a hard block on releases:
- Runs gap_audit
- Runs generate_scorecard
- Runs contracts-gen and verifies no diff
- Runs fg-contract
- Runs lint checks (ruff format --check)
- Fails release if ANY Production-blocking gaps exist
- Fails release if Production Readiness < 100%
- Outputs single-screen failure summary

FAIL-CLOSED: No release without explicit pass.
"""

from __future__ import annotations

import json
import os
import re
import signal
import subprocess
import sys
import time
from collections.abc import Mapping
from datetime import datetime
from pathlib import Path

from gap_audit import (
    parse_gap_matrix,
    run_gap_audit,
)
from generate_scorecard import generate_scorecard as gen_scorecard_content

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.append(str(_REPO_ROOT))

from services.error_sanitizer import sanitize_error_detail  # noqa: E402

# Per-check wall-clock budgets (seconds). Every check stays bounded; a check
# not listed uses the default. db-postgres-verify builds the migrate image and
# recreates its database, measured in FG-RELEASE-GATE-REPAIR-001 (record in
# docs/security/FG_RELEASE_GATE_REPAIR_001.md).
DEFAULT_CHECK_TIMEOUT_SECONDS = 120
CHECK_TIMEOUT_SECONDS: dict[str, int] = {"db-postgres-verify": 300}

# Bounded diagnostics: console shows the sanitized tail, evidence keeps more.
CONSOLE_TAIL_LINES = 15
EVIDENCE_TAIL_LINES = 200
MAX_LINE_CHARS = 400
EVIDENCE_DIR = Path("artifacts/release-gate")

_SENSITIVE_NAME = re.compile(
    r"(?i)(PASSWORD|PASSWD|SECRET|TOKEN|PEPPER|API[_-]?KEY|ENCRYPTION[_-]?KEY|"
    r"PRIVATE[_-]?KEY|CREDENTIAL|DSN|DATABASE[_-]?URL|DB[_-]?URL)"
)
_NAME_VALUE = re.compile(
    # name segments capped at 64 characters: bounded backtracking on long lines
    r"(?i)\b([A-Z0-9_]{0,64}(?:PASSWORD|PASSWD|SECRET|TOKEN|PEPPER|API[_-]?KEY|"
    r"ENCRYPTION[_-]?KEY|PRIVATE[_-]?KEY|CREDENTIAL|DSN|DATABASE[_-]?URL|DB[_-]?URL)"
    r"[A-Z0-9_]{0,64})(\s{0,8}[=:]\s{0,8})(\"[^\"]*\"|'[^']*'|\S+)"
)
_MIN_SECRET_VALUE_LEN = 6


def _sensitive_values(env: Mapping[str, str] | None = None) -> list[str]:
    """Values of sensitive-named environment variables, longest first."""
    source: Mapping[str, str] = os.environ if env is None else env
    vals = {
        v
        for k, v in source.items()
        if _SENSITIVE_NAME.search(k) and len(v) >= _MIN_SECRET_VALUE_LEN
    }
    return sorted(vals, key=len, reverse=True)


# linear: anchored on the literal "://", so it is safe on unbounded lines
_URL_USERINFO = re.compile(r"://[^\s/@\"'<>]+@")


def sanitize_diagnostic(text: str, env: Mapping[str, str] | None = None) -> str:
    """Redact secrets from subprocess output while keeping the error itself.

    Per line: exact values of sensitive environment variables (generated CI
    credentials match no pattern), NAME=value pairs for sensitive names and
    URL user-info are removed on the full line with linear-time operations;
    the line is then bounded and passed to the canonical sanitizer
    (services.error_sanitizer: URL credentials, auth headers, JWTs, long hex),
    whose patterns are not linear-time and therefore only ever see a bounded
    line. Per-line application keeps the final exception line, which the
    canonical traceback rule would otherwise remove. Callers bound the number
    of lines (see run_check).
    """
    values = _sensitive_values(env)
    out = []
    for line in text.splitlines():
        for value in values:
            line = line.replace(value, "[REDACTED]")
        line = _NAME_VALUE.sub(lambda m: f"{m.group(1)}{m.group(2)}[REDACTED]", line)
        line = _URL_USERINFO.sub("://[REDACTED]@", line)
        truncated = len(line) > MAX_LINE_CHARS
        line = sanitize_error_detail(line[:MAX_LINE_CHARS]) or ""
        out.append(line + ("…" if truncated else ""))
    return "\n".join(out)


def _tail(text: str, n: int) -> list[str]:
    lines = [ln for ln in text.splitlines() if ln.strip()]
    return lines[-n:]


def run_check(cmd: list[str], description: str, timeout: int | None = None) -> dict:
    """Run one readiness check; return a structured, sanitized, bounded result.

    The command runs in its own process group so a timeout terminates the
    whole tree (make, docker compose, pytest), not only the direct child.
    """
    budget = timeout or CHECK_TIMEOUT_SECONDS.get(
        description, DEFAULT_CHECK_TIMEOUT_SECONDS
    )
    record: dict = {
        "check": description,
        "command": sanitize_diagnostic(" ".join(cmd)).replace("\n", " "),
        "timeout_seconds": budget,
        "exit_code": None,
        "duration_seconds": None,
        "classification": None,
        "stdout_tail": [],
        "stderr_tail": [],
    }
    started = time.monotonic()
    try:
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            errors="replace",
            start_new_session=True,
        )
    except FileNotFoundError:
        record.update(classification="command_not_found", duration_seconds=0.0)
        return record
    except Exception as e:  # pragma: no cover - defensive
        record.update(
            classification="launch_error",
            duration_seconds=0.0,
            stderr_tail=[sanitize_diagnostic(f"{type(e).__name__}: {e}")],
        )
        return record
    try:
        out, err = proc.communicate(timeout=budget)
        record["exit_code"] = proc.returncode
        record["classification"] = "passed" if proc.returncode == 0 else "failed"
    except subprocess.TimeoutExpired:
        for sig in (signal.SIGTERM, signal.SIGKILL):
            try:
                os.killpg(proc.pid, sig)
            except ProcessLookupError:
                break
            try:
                out, err = proc.communicate(timeout=10)
                break
            except subprocess.TimeoutExpired:
                continue
        else:  # pragma: no cover - SIGKILL always reaps
            out, err = "", ""
        record["exit_code"] = proc.returncode
        record["classification"] = "timeout"
    record["duration_seconds"] = round(time.monotonic() - started, 2)
    # bound first (line count), then sanitize only what is kept
    for key, raw in (("stdout_tail", out), ("stderr_tail", err)):
        kept = "\n".join(_tail(raw or "", EVIDENCE_TAIL_LINES))
        record[key] = sanitize_diagnostic(kept).splitlines()
    return record


def _write_evidence(record: dict) -> str | None:
    """Persist the sanitized record; never fails the gate on I/O problems."""
    try:
        EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)
        name = re.sub(r"[^a-z0-9-]+", "-", record["check"].lower()).strip("-")
        path = EVIDENCE_DIR / f"{name}.json"
        path.write_text(json.dumps(record, indent=1) + "\n", encoding="utf-8")
        return str(path)
    except OSError:
        return None


def format_failure(record: dict, evidence: str | None = None) -> str:
    """Compact console summary of a failed check (sanitized, bounded)."""
    cls = record["classification"]
    head = f"{record['check']} {cls}"
    if cls == "timeout":
        head = f"{record['check']} timed out after {record['timeout_seconds']}s"
    elif cls == "command_not_found":
        head = f"{record['check']} command not found: {record['command']}"
    lines = [
        head,
        f"exit_code={record['exit_code']} duration={record['duration_seconds']}s",
    ]
    tail = (record["stderr_tail"] or [])[-CONSOLE_TAIL_LINES:] or (
        record["stdout_tail"] or []
    )[-CONSOLE_TAIL_LINES:]
    if tail:
        lines.append("last diagnostic lines (sanitized):")
        lines.extend(f"  {ln}" for ln in tail)
    if evidence:
        lines.append(f"evidence: {evidence}")
    return "\n".join(lines)


def calculate_readiness_score(
    open_count: int,
    total_count: int,
) -> float:
    """Calculate readiness percentage.

    Returns 100.0 if no gaps of this severity exist (vacuously true).
    """
    if total_count == 0:
        return 100.0
    return ((total_count - open_count) / total_count) * 100.0


def run_command(cmd: list[str], description: str) -> tuple[bool, str]:
    """Run a shell command and return (success, output).

    Returns a tuple of (passed, message). On failure the message is a
    sanitized, bounded summary (classification, exit code, duration, the last
    diagnostic lines) and the full sanitized record is written under
    artifacts/release-gate/.
    """
    record = run_check(cmd, description)
    if record["classification"] == "passed":
        return True, ""
    return False, format_failure(record, _write_evidence(record))


def run_readiness_checks(
    scorecard_path: Path | None = None,
) -> list[tuple[str, bool, str]]:
    """Run all readiness checks and return results.

    Returns list of (check_name, passed, error_message) tuples.

    Args:
        scorecard_path: Path to scorecard for drift check (optional)
    """
    results: list[tuple[str, bool, str]] = []

    # Check 1: contracts-gen (generate contracts)
    passed, msg = run_command(
        ["make", "contracts-gen"],
        "contracts-gen",
    )
    results.append(("contracts-gen", passed, msg))

    # Check 2: git diff --exit-code contracts/ (verify no uncommitted contract changes)
    if passed:  # Only check diff if generation succeeded
        passed, msg = run_command(
            ["git", "diff", "--exit-code", "contracts/"],
            "contracts diff check",
        )
        if not passed and not msg:
            msg = "contracts diff check failed: uncommitted contract changes detected"
        results.append(("contracts-diff", passed, msg))
    else:
        results.append(("contracts-diff", False, "Skipped (contracts-gen failed)"))

    # Check 3: fg-contract (contract validation)
    passed, msg = run_command(
        ["make", "fg-contract"],
        "fg-contract",
    )
    results.append(("fg-contract", passed, msg))

    # Check 4: lint check (ruff format --check)
    passed, msg = run_command(
        ["make", "fg-lint"],
        "fg-lint",
    )
    results.append(("fg-lint", passed, msg))

    # Check 5: Postgres verification lane
    passed, msg = run_command(
        ["make", "db-postgres-verify"],
        "db-postgres-verify",
    )
    results.append(("db-postgres-verify", passed, msg))

    # Check 6: scorecard drift check (generate and verify no changes)
    if scorecard_path is not None:
        passed, msg = run_command(
            ["make", "generate-scorecard"],
            "generate-scorecard",
        )
        results.append(("generate-scorecard", passed, msg))

        if passed:
            passed, msg = run_command(
                ["git", "diff", "--exit-code", str(scorecard_path)],
                "scorecard drift check",
            )
            if not passed and not msg:
                msg = (
                    "scorecard drift check failed: GAP_SCORECARD.md differs from committed version. "
                    "Run 'make generate-scorecard' and commit the updated scorecard."
                )
            results.append(("scorecard-drift", passed, msg))
        else:
            results.append(
                ("scorecard-drift", False, "Skipped (generate-scorecard failed)")
            )

    return results


def run_release_gate(
    matrix_path: Path,
    waivers_path: Path,
    today: datetime | None = None,
    skip_subprocess_checks: bool = False,
    scorecard_path: Path | None = None,
    skip_evidence_verification: bool = False,
    repo_root: Path | None = None,
) -> tuple[bool, str]:
    """Run release gate checks.

    Args:
        matrix_path: Path to GAP_MATRIX.md
        waivers_path: Path to RISK_WAIVERS.md
        today: Override for current date (for testing)
        skip_subprocess_checks: Skip subprocess-based checks (for unit tests)
        scorecard_path: Path to GAP_SCORECARD.md for drift check
        skip_evidence_verification: Skip deep evidence verification (for unit tests)
        repo_root: Repository root for evidence verification (defaults to cwd)

    Returns:
        Tuple of (passed: bool, summary: str)
    """
    if today is None:
        today = datetime.now()

    lines: list[str] = []

    # Run gap audit
    # Note: skip_evidence_verification is independent of skip_subprocess_checks
    # to allow testing evidence verification without running make commands
    result = run_gap_audit(
        matrix_path,
        waivers_path,
        today,
        repo_root=repo_root,
        skip_evidence_verification=skip_evidence_verification,
    )

    # Parse full matrix to get totals (including closed gaps for scoring)
    # For now, treat all parsed gaps as open (adjust when we have closure tracking)
    all_gaps = parse_gap_matrix(matrix_path)

    # Count by severity (all gaps = total, result gaps = open)
    total_blocking = sum(1 for g in all_gaps if g.severity == "Production-blocking")
    total_launch = sum(1 for g in all_gaps if g.severity == "Launch-risk")

    open_blocking = len(result.blocking_gaps)
    open_launch = len(result.launch_risk_gaps)

    # Calculate scores
    prod_readiness = calculate_readiness_score(open_blocking, total_blocking)
    launch_readiness = calculate_readiness_score(open_launch, total_launch)

    # Build summary
    lines.append("=" * 60)
    lines.append("RELEASE GATE CHECK")
    lines.append("=" * 60)
    lines.append("")

    # Readiness scores (gap-matrix closure only; see GATE VERDICT below)
    lines.append("READINESS SCORES (gap-matrix closure only, not the gate verdict):")
    lines.append(f"  Production Readiness: {prod_readiness:.1f}%")
    lines.append(f"  Launch Readiness: {launch_readiness:.1f}%")
    lines.append("")

    # Blocking conditions
    blocking_reasons: list[str] = []

    if result.blocking_gaps:
        blocking_reasons.append(
            f"{len(result.blocking_gaps)} Production-blocking gap(s)"
        )
        lines.append("PRODUCTION-BLOCKING GAPS:")
        for gap in result.blocking_gaps:
            lines.append(f"  - {gap.id}: {gap.description}")
        lines.append("")

    if result.validation_errors:
        blocking_reasons.append(f"{len(result.validation_errors)} validation error(s)")
        lines.append("VALIDATION ERRORS:")
        for error in result.validation_errors:
            lines.append(f"  - {error}")
        lines.append("")

    if result.expired_waivers:
        blocking_reasons.append(f"{len(result.expired_waivers)} expired waiver(s)")
        lines.append("EXPIRED WAIVERS:")
        for waiver in result.expired_waivers:
            lines.append(f"  - {waiver.gap_id}: Expired {waiver.expiration}")
        lines.append("")

    if result.invalid_waiver_attempts:
        blocking_reasons.append(
            f"{len(result.invalid_waiver_attempts)} invalid waiver attempt(s)"
        )
        lines.append("INVALID WAIVER ATTEMPTS:")
        for waiver in result.invalid_waiver_attempts:
            lines.append(f"  - {waiver.gap_id}: Production-blocking cannot be waived")
        lines.append("")

    # Evidence verification errors (blocking)
    if result.evidence_verification_errors:
        blocking_reasons.append(
            f"{len(result.evidence_verification_errors)} evidence verification error(s)"
        )
        lines.append("EVIDENCE VERIFICATION ERRORS:")
        for error in result.evidence_verification_errors[:5]:  # Show first 5
            lines.append(f"  - {error}")
        if len(result.evidence_verification_errors) > 5:
            lines.append(
                f"  ... and {len(result.evidence_verification_errors) - 5} more"
            )
        lines.append("")

    # Owner/evidence mismatch errors (blocking)
    if result.owner_evidence_mismatches:
        blocking_reasons.append(
            f"{len(result.owner_evidence_mismatches)} owner/evidence mismatch(es)"
        )
        lines.append("OWNER/EVIDENCE MISMATCH ERRORS:")
        for error in result.owner_evidence_mismatches[:5]:  # Show first 5
            lines.append(f"  - {error}")
        if len(result.owner_evidence_mismatches) > 5:
            lines.append(f"  ... and {len(result.owner_evidence_mismatches) - 5} more")
        lines.append("")

    if prod_readiness < 100.0:
        blocking_reasons.append(f"Production Readiness {prod_readiness:.1f}% < 100%")

    # Run additional readiness checks (contracts, lint, scorecard drift)
    checks_run = checks_passed = 0
    if not skip_subprocess_checks:
        lines.append("READINESS CHECKS:")
        check_results = run_readiness_checks(scorecard_path=scorecard_path)
        for check_name, check_passed, check_msg in check_results:
            checks_run += 1
            checks_passed += int(check_passed)
            status = "PASS" if check_passed else "FAIL"
            lines.append(f"  [{status}] {check_name}")
            if not check_passed:
                blocking_reasons.append(f"Readiness check '{check_name}' failed")
                if check_msg:
                    # already sanitized and bounded by run_command
                    for msg_line in check_msg.split("\n"):
                        lines.append(f"        {msg_line}")
        lines.append("")

    # Warnings (non-blocking)
    if result.expiring_soon_waivers:
        lines.append("WAIVERS EXPIRING SOON:")
        for waiver in result.expiring_soon_waivers:
            lines.append(f"  - {waiver.gap_id}: Expires {waiver.expiration}")
        lines.append("")

    if result.launch_risk_gaps:
        lines.append("LAUNCH-RISK GAPS (not blocking release):")
        for gap in result.launch_risk_gaps:
            lines.append(f"  - {gap.id}: {gap.description}")
        lines.append("")

    # Final verdict
    lines.append("-" * 60)

    passed = len(blocking_reasons) == 0

    lines.append("GATE VERDICT:")
    lines.append(
        f"  Gap-matrix closure: Production {prod_readiness:.1f}%, Launch {launch_readiness:.1f}%"
    )
    if skip_subprocess_checks:
        lines.append("  Mandatory readiness checks: not run")
    else:
        lines.append(
            f"  Mandatory readiness checks: {checks_passed}/{checks_run} passed"
        )
    lines.append(f"  Release gate: {'PASSED' if passed else 'BLOCKED'}")
    lines.append(
        f"  Image build and publication: {'eligible' if passed else 'not eligible'}"
    )
    lines.append("  Production deployment authorization: not granted by this gate")
    lines.append("  Production activation readiness: not assessed by this gate")
    lines.append("")

    if passed:
        lines.append("RELEASE GATE: PASSED")
        lines.append("")
        lines.append(
            "Image build and publication may proceed. This is not production "
            "deployment authorization."
        )
    else:
        lines.append("RELEASE GATE: BLOCKED")
        lines.append("")
        lines.append("Release blocked for the following reasons:")
        for reason in blocking_reasons:
            lines.append(f"  - {reason}")
        lines.append("")
        lines.append("ACTION REQUIRED:")
        lines.append("  1. Remediate Production-blocking gaps, OR")
        lines.append("  2. Escalate to leadership with explicit risk acceptance")
        lines.append("")
        lines.append("No release without explicit approval.")

    lines.append("=" * 60)

    return passed, "\n".join(lines)


def main() -> int:
    """Run release gate and return exit code."""
    matrix_path = Path("docs/GAP_MATRIX.md")
    waivers_path = Path("docs/RISK_WAIVERS.md")
    scorecard_path = Path("docs/GAP_SCORECARD.md")

    # Check if matrix exists
    if not matrix_path.exists():
        print("=" * 60)
        print("RELEASE GATE: BLOCKED")
        print("=" * 60)
        print()
        print("ERROR: docs/GAP_MATRIX.md not found")
        print("Cannot release without production readiness matrix.")
        print()
        print("FAIL-CLOSED: Release blocked by default.")
        print("=" * 60)
        return 1

    # Generate scorecard (deterministic, no timestamps)
    try:
        scorecard_content = gen_scorecard_content(matrix_path, waivers_path)
        scorecard_path.write_text(scorecard_content)
        print(f"Generated: {scorecard_path}")
    except Exception as e:
        print(f"WARNING: Failed to generate scorecard: {e}")

    passed, summary = run_release_gate(
        matrix_path,
        waivers_path,
        scorecard_path=scorecard_path,
    )
    print(summary)

    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
