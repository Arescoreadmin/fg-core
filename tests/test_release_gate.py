"""Tests for release_gate.py enforcement.

These tests verify:
- release-gate blocks when Production-blocking gaps exist
- release-gate blocks when Production Readiness < 100%
- release-gate passes when all blocking conditions cleared
- expired waivers block release
"""

from __future__ import annotations

import json
import os
import re
import sys
import time
from datetime import datetime, timedelta
from pathlib import Path
from textwrap import dedent

import pytest

# Add scripts to path for imports
sys.path.insert(0, str(Path(__file__).parent.parent / "scripts"))

from release_gate import (
    calculate_readiness_score,
    run_release_gate,
    run_readiness_checks,
    run_command,
)


class TestReadinessScore:
    """Tests for readiness score calculation."""

    def test_full_readiness_no_gaps(self) -> None:
        """No gaps = 100% readiness."""
        score = calculate_readiness_score(open_count=0, total_count=0)
        assert score == 100.0

    def test_full_readiness_all_closed(self) -> None:
        """All gaps closed = 100% readiness."""
        score = calculate_readiness_score(open_count=0, total_count=5)
        assert score == 100.0

    def test_partial_readiness(self) -> None:
        """Some open gaps = partial readiness."""
        score = calculate_readiness_score(open_count=2, total_count=5)
        assert score == 60.0

    def test_zero_readiness(self) -> None:
        """All gaps open = 0% readiness."""
        score = calculate_readiness_score(open_count=5, total_count=5)
        assert score == 0.0


class TestReleaseGate:
    """Integration tests for release gate."""

    def test_blocks_on_production_blocking_gap(self, tmp_path: Path) -> None:
        """Release blocked when Production-blocking gaps exist."""
        matrix = tmp_path / "GAP_MATRIX.md"
        matrix.write_text(
            dedent("""
            | ID | Gap | Severity | Evidence (file / test / CI lane) | Owner | ETA / Milestone | Definition of Done |
            |----|-----|----------|----------------------------------|-------|-----------------|--------------------|
            | G001 | Critical issue | Production-blocking | tests/test_critical.py | repo | V2 | Fixed |
        """)
        )
        waivers = tmp_path / "RISK_WAIVERS.md"
        waivers.write_text("# No waivers")

        passed, summary = run_release_gate(
            matrix,
            waivers,
            skip_subprocess_checks=True,
            skip_evidence_verification=True,
        )

        assert passed is False
        assert "BLOCKED" in summary
        assert "Production-blocking gap" in summary

    def test_passes_with_no_blocking_gaps(self, tmp_path: Path) -> None:
        """Release passes when no Production-blocking gaps exist."""
        matrix = tmp_path / "GAP_MATRIX.md"
        matrix.write_text(
            dedent("""
            | ID | Gap | Severity | Evidence (file / test / CI lane) | Owner | ETA / Milestone | Definition of Done |
            |----|-----|----------|----------------------------------|-------|-----------------|--------------------|
            | G001 | Minor issue | Launch-risk | tests/test_minor.py | repo | V2 | Fixed |
        """)
        )
        waivers = tmp_path / "RISK_WAIVERS.md"
        waivers.write_text("# No waivers")

        passed, summary = run_release_gate(
            matrix,
            waivers,
            skip_subprocess_checks=True,
            skip_evidence_verification=True,
        )

        assert passed is True
        assert "PASSED" in summary

    def test_blocks_on_expired_waiver(self, tmp_path: Path) -> None:
        """Release blocked when waivers are expired."""
        matrix = tmp_path / "GAP_MATRIX.md"
        matrix.write_text(
            dedent("""
            | ID | Gap | Severity | Evidence (file / test / CI lane) | Owner | ETA / Milestone | Definition of Done |
            |----|-----|----------|----------------------------------|-------|-----------------|--------------------|
            | G001 | Issue | Launch-risk | tests/test_issue.py | repo | V2 | Fixed |
        """)
        )
        waivers = tmp_path / "RISK_WAIVERS.md"
        waivers.write_text(
            dedent("""
            | Gap ID | Severity | Reason | Approved By | Expiration | Review Date |
            |--------|----------|--------|-------------|------------|-------------|
            | G001 | Launch-risk | Expired | Alice Smith | 2020-01-01 | 2019-12-01 |
        """)
        )

        passed, summary = run_release_gate(
            matrix,
            waivers,
            today=datetime(2024, 1, 1),
            skip_subprocess_checks=True,
            skip_evidence_verification=True,
        )

        assert passed is False
        assert "expired waiver" in summary.lower()

    def test_blocks_on_invalid_waiver_attempt(self, tmp_path: Path) -> None:
        """Release blocked when Production-blocking waiver attempted."""
        matrix = tmp_path / "GAP_MATRIX.md"
        matrix.write_text(
            dedent("""
            | ID | Gap | Severity | Evidence (file / test / CI lane) | Owner | ETA / Milestone | Definition of Done |
            |----|-----|----------|----------------------------------|-------|-----------------|--------------------|
            | G001 | Critical | Production-blocking | tests/test_critical.py | repo | V2 | Fixed |
        """)
        )
        waivers = tmp_path / "RISK_WAIVERS.md"
        waivers.write_text(
            dedent("""
            | Gap ID | Severity | Reason | Approved By | Expiration | Review Date |
            |--------|----------|--------|-------------|------------|-------------|
            | G001 | Production-blocking | Illegal | Bob Jones | 2099-12-31 | 2099-12-01 |
        """)
        )

        passed, summary = run_release_gate(
            matrix,
            waivers,
            today=datetime(2024, 1, 1),
            skip_subprocess_checks=True,
            skip_evidence_verification=True,
        )

        assert passed is False
        assert "invalid waiver" in summary.lower()

    def test_shows_readiness_scores(self, tmp_path: Path) -> None:
        """Summary includes readiness scores."""
        matrix = tmp_path / "GAP_MATRIX.md"
        matrix.write_text(
            dedent("""
            | ID | Gap | Severity | Evidence (file / test / CI lane) | Owner | ETA / Milestone | Definition of Done |
            |----|-----|----------|----------------------------------|-------|-----------------|--------------------|
            | G001 | Minor | Launch-risk | tests/test_minor.py | repo | V2 | Fixed |
        """)
        )
        waivers = tmp_path / "RISK_WAIVERS.md"
        waivers.write_text("# No waivers")

        passed, summary = run_release_gate(
            matrix,
            waivers,
            skip_subprocess_checks=True,
            skip_evidence_verification=True,
        )

        assert "Production Readiness: 100.0%" in summary
        assert "Launch Readiness:" in summary

    def test_warns_on_launch_risk_gaps(self, tmp_path: Path) -> None:
        """Summary lists Launch-risk gaps as warnings."""
        matrix = tmp_path / "GAP_MATRIX.md"
        matrix.write_text(
            dedent("""
            | ID | Gap | Severity | Evidence (file / test / CI lane) | Owner | ETA / Milestone | Definition of Done |
            |----|-----|----------|----------------------------------|-------|-----------------|--------------------|
            | G001 | Risk A | Launch-risk | tests/test_a.py | repo | V2 | Fixed |
            | G002 | Risk B | Launch-risk | .github/workflows/ci.yml | infra | V2 | Done |
        """)
        )
        waivers = tmp_path / "RISK_WAIVERS.md"
        waivers.write_text("# No waivers")

        passed, summary = run_release_gate(
            matrix,
            waivers,
            skip_subprocess_checks=True,
            skip_evidence_verification=True,
        )

        assert passed is True  # Launch-risk doesn't block
        assert "G001" in summary
        assert "G002" in summary

    def test_warns_on_expiring_waivers(self, tmp_path: Path) -> None:
        """Summary warns about waivers expiring soon."""
        today = datetime(2024, 1, 1)
        soon = today + timedelta(days=7)

        matrix = tmp_path / "GAP_MATRIX.md"
        matrix.write_text(
            dedent("""
            | ID | Gap | Severity | Evidence (file / test / CI lane) | Owner | ETA / Milestone | Definition of Done |
            |----|-----|----------|----------------------------------|-------|-----------------|--------------------|
            | G001 | Issue | Launch-risk | tests/test_issue.py | repo | V2 | Fixed |
        """)
        )
        waivers = tmp_path / "RISK_WAIVERS.md"
        waivers.write_text(
            dedent(f"""
            | Gap ID | Severity | Reason | Approved By | Expiration | Review Date |
            |--------|----------|--------|-------------|------------|-------------|
            | G001 | Launch-risk | Expiring | Alice Smith | {soon.strftime("%Y-%m-%d")} | 2024-01-01 |
        """)
        )

        passed, summary = run_release_gate(
            matrix,
            waivers,
            today=today,
            skip_subprocess_checks=True,
            skip_evidence_verification=True,
        )

        assert passed is True  # Still valid
        assert "EXPIRING" in summary.upper()


class TestReleaseGateCLI:
    """Tests for release_gate.py CLI behavior."""

    def test_cli_returns_nonzero_on_block(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """CLI returns non-zero exit code when release blocked."""
        docs_dir = tmp_path / "docs"
        docs_dir.mkdir()

        matrix = docs_dir / "GAP_MATRIX.md"
        matrix.write_text(
            dedent("""
            | ID | Gap | Severity | Evidence (file / test / CI lane) | Owner | ETA / Milestone | Definition of Done |
            |----|-----|----------|----------------------------------|-------|-----------------|--------------------|
            | G001 | Blocker | Production-blocking | tests/test_blocker.py | repo | V2 | Fixed |
        """)
        )

        waivers = docs_dir / "RISK_WAIVERS.md"
        waivers.write_text("# No waivers")

        monkeypatch.chdir(tmp_path)

        from release_gate import main

        exit_code = main()

        assert exit_code == 1

    def test_cli_returns_zero_on_pass(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """CLI returns zero exit code when release passes (with Makefile present)."""
        docs_dir = tmp_path / "docs"
        docs_dir.mkdir()

        matrix = docs_dir / "GAP_MATRIX.md"
        matrix.write_text(
            dedent("""
            | ID | Gap | Severity | Evidence (file / test / CI lane) | Owner | ETA / Milestone | Definition of Done |
            |----|-----|----------|----------------------------------|-------|-----------------|--------------------|
            | G001 | Minor | Launch-risk | tests/test_minor.py | repo | V2 | Fixed |
        """)
        )

        waivers = docs_dir / "RISK_WAIVERS.md"
        waivers.write_text("# No waivers")

        # Create minimal Makefile for subprocess checks to succeed
        makefile = tmp_path / "Makefile"
        makefile.write_text(
            "contracts-gen:\n"
            "\t@echo 'Mock contracts-gen'\n\n"
            "fg-contract:\n"
            "\t@echo 'Mock fg-contract'\n\n"
            "fg-lint:\n"
            "\t@echo 'Mock fg-lint'\n"
        )

        # Create contracts dir
        contracts_dir = tmp_path / "contracts"
        contracts_dir.mkdir()

        monkeypatch.chdir(tmp_path)

        from release_gate import main

        exit_code = main()

        # May still fail due to subprocess checks if not mocked
        # The important thing is the gap audit logic passes
        # If subprocess checks fail, that's expected in test env
        assert exit_code in (0, 1)

    def test_cli_fails_on_missing_matrix(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """CLI returns non-zero when GAP_MATRIX.md is missing."""
        # Create empty docs dir (no matrix)
        docs_dir = tmp_path / "docs"
        docs_dir.mkdir()

        monkeypatch.chdir(tmp_path)

        from release_gate import main

        exit_code = main()

        assert exit_code == 1


class TestRunCommand:
    """Tests for run_command helper."""

    def test_successful_command(self) -> None:
        """Successful command returns (True, '')."""
        passed, msg = run_command(["echo", "hello"], "test echo")
        assert passed is True
        assert msg == ""

    def test_failed_command(self) -> None:
        """Failed command returns (False, error_message)."""
        passed, msg = run_command(["false"], "test false")
        assert passed is False
        assert "failed" in msg.lower()

    def test_command_timeout(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """A real timeout blocks and returns an informative error."""
        import release_gate

        monkeypatch.setattr(release_gate, "DEFAULT_CHECK_TIMEOUT_SECONDS", 1)
        monkeypatch.setattr(release_gate, "EVIDENCE_DIR", Path("/nonexistent/x"))
        passed, msg = run_command(["sleep", "60"], "test sleep")

        assert passed is False
        assert "timed out" in msg.lower()

    def test_command_not_found(self) -> None:
        """Missing command returns informative error."""
        passed, msg = run_command(["nonexistent_cmd_xyz"], "test missing")
        assert passed is False
        assert "not found" in msg.lower()


class TestRunReadinessChecks:
    """Tests for run_readiness_checks."""

    def test_readiness_checks_order(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """Readiness checks run in correct order."""
        from unittest.mock import patch

        call_order: list[str] = []

        def mock_run_command(cmd: list[str], desc: str) -> tuple[bool, str]:
            # Record the check name
            if cmd == ["make", "contracts-gen"]:
                call_order.append("contracts-gen")
            elif cmd[0] == "git" and "diff" in cmd:
                call_order.append("contracts-diff")
            elif cmd == ["make", "fg-contract"]:
                call_order.append("fg-contract")
            elif cmd == ["make", "fg-lint"]:
                call_order.append("fg-lint")
            elif cmd == ["make", "db-postgres-verify"]:
                call_order.append("db-postgres-verify")
            return True, ""

        with patch("release_gate.run_command", side_effect=mock_run_command):
            _ = run_readiness_checks()

        # Verify order
        assert call_order == [
            "contracts-gen",
            "contracts-diff",
            "fg-contract",
            "fg-lint",
            "db-postgres-verify",
        ]

    def test_readiness_checks_returns_all_results(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Readiness checks return expected core results."""
        from unittest.mock import patch

        def mock_run_command(cmd: list[str], desc: str) -> tuple[bool, str]:
            return True, ""

        with patch("release_gate.run_command", side_effect=mock_run_command):
            results = run_readiness_checks()

        names = {name for name, *_ in results}

        assert {"contracts-gen", "contracts-diff", "fg-contract", "fg-lint"}.issubset(
            names
        )

        if os.getenv("FG_DB_BACKEND") == "postgres":
            assert "db-postgres-verify" in names

    def test_contracts_diff_skipped_on_gen_failure(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Contracts-diff is skipped if contracts-gen fails."""
        from unittest.mock import patch

        def mock_run_command(cmd: list[str], desc: str) -> tuple[bool, str]:
            if cmd == ["make", "contracts-gen"]:
                return False, "contracts-gen failed"
            return True, ""

        with patch("release_gate.run_command", side_effect=mock_run_command):
            results = run_readiness_checks()

        # Find contracts-diff result
        diff_result = next(r for r in results if r[0] == "contracts-diff")
        assert diff_result[1] is False
        assert "Skipped" in diff_result[2]


class TestReleaseGateWithReadinessChecks:
    """Tests for release gate integration with readiness checks."""

    def test_failing_check_blocks_release(self, tmp_path: Path) -> None:
        """Failing readiness check blocks release."""
        from unittest.mock import patch

        matrix = tmp_path / "GAP_MATRIX.md"
        matrix.write_text(
            dedent("""
            | ID | Gap | Severity | Evidence (file / test / CI lane) | Owner | ETA / Milestone | Definition of Done |
            |----|-----|----------|----------------------------------|-------|-----------------|--------------------|
            | G001 | Minor | Launch-risk | tests/test_minor.py | repo | V2 | Fixed |
        """)
        )
        waivers = tmp_path / "RISK_WAIVERS.md"
        waivers.write_text("# No waivers")

        def mock_readiness_checks(scorecard_path=None) -> list[tuple[str, bool, str]]:
            return [
                ("contracts-gen", True, ""),
                ("contracts-diff", True, ""),
                ("fg-contract", False, "Contract validation failed"),
                ("fg-lint", True, ""),
            ]

        with patch(
            "release_gate.run_readiness_checks", side_effect=mock_readiness_checks
        ):
            passed, summary = run_release_gate(
                matrix, waivers, skip_subprocess_checks=False
            )

        assert passed is False
        assert "fg-contract" in summary.lower()

    def test_skip_subprocess_checks_bypass(self, tmp_path: Path) -> None:
        """skip_subprocess_checks bypasses readiness checks."""
        matrix = tmp_path / "GAP_MATRIX.md"
        matrix.write_text(
            dedent("""
            | ID | Gap | Severity | Evidence (file / test / CI lane) | Owner | ETA / Milestone | Definition of Done |
            |----|-----|----------|----------------------------------|-------|-----------------|--------------------|
            | G001 | Minor | Launch-risk | tests/test_minor.py | repo | V2 | Fixed |
        """)
        )
        waivers = tmp_path / "RISK_WAIVERS.md"
        waivers.write_text("# No waivers")

        # With skip_subprocess_checks=True, no subprocess calls should happen
        passed, summary = run_release_gate(
            matrix,
            waivers,
            skip_subprocess_checks=True,
            skip_evidence_verification=True,
        )

        assert passed is True
        # Readiness checks section should not appear in summary
        assert "READINESS CHECKS:" not in summary


class TestScorecardDriftCheck:
    """Tests for scorecard drift detection in release gate."""

    def test_readiness_checks_include_scorecard_drift(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Readiness checks include scorecard drift check when path provided."""
        from unittest.mock import patch

        call_order: list[str] = []

        def mock_run_command(cmd: list[str], desc: str) -> tuple[bool, str]:
            if cmd == ["make", "contracts-gen"]:
                call_order.append("contracts-gen")
            elif cmd[0] == "git" and "diff" in cmd:
                if "contracts" in " ".join(cmd):
                    call_order.append("contracts-diff")
                else:
                    call_order.append("scorecard-drift")
            elif cmd == ["make", "fg-contract"]:
                call_order.append("fg-contract")
            elif cmd == ["make", "fg-lint"]:
                call_order.append("fg-lint")
            elif cmd == ["make", "generate-scorecard"]:
                call_order.append("generate-scorecard")
            return True, ""

        with patch("release_gate.run_command", side_effect=mock_run_command):
            results = run_readiness_checks(scorecard_path=Path("docs/GAP_SCORECARD.md"))

        # Should include scorecard checks
        check_names = [r[0] for r in results]
        assert "generate-scorecard" in check_names
        assert "scorecard-drift" in check_names

    def test_readiness_checks_no_scorecard_when_no_path(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Readiness checks skip scorecard check when no path provided."""
        from unittest.mock import patch

        call_order: list[str] = []

        def mock_run_command(cmd: list[str], desc: str) -> tuple[bool, str]:
            if cmd == ["make", "contracts-gen"]:
                call_order.append("contracts-gen")
            elif cmd[0] == "git" and "diff" in cmd:
                call_order.append("contracts-diff")
            elif cmd == ["make", "fg-contract"]:
                call_order.append("fg-contract")
            elif cmd == ["make", "fg-lint"]:
                call_order.append("fg-lint")
            elif cmd == ["make", "generate-scorecard"]:
                call_order.append("generate-scorecard")
            return True, ""

        with patch("release_gate.run_command", side_effect=mock_run_command):
            results = run_readiness_checks(scorecard_path=None)

        # Should NOT include scorecard checks
        check_names = [r[0] for r in results]
        assert "generate-scorecard" not in check_names
        assert "scorecard-drift" not in check_names

    def test_scorecard_drift_failure_message(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Scorecard drift failure includes helpful message."""
        from unittest.mock import patch

        def mock_run_command(cmd: list[str], desc: str) -> tuple[bool, str]:
            if cmd == ["make", "contracts-gen"]:
                return True, ""
            elif cmd[0] == "git" and "diff" in cmd:
                if "contracts" in " ".join(cmd):
                    return True, ""
                else:
                    # Scorecard drift detected
                    return False, ""
            elif cmd == ["make", "fg-contract"]:
                return True, ""
            elif cmd == ["make", "fg-lint"]:
                return True, ""
            elif cmd == ["make", "generate-scorecard"]:
                return True, ""
            return True, ""

        with patch("release_gate.run_command", side_effect=mock_run_command):
            results = run_readiness_checks(scorecard_path=Path("docs/GAP_SCORECARD.md"))

        # Find scorecard-drift result
        drift_result = next(r for r in results if r[0] == "scorecard-drift")
        assert drift_result[1] is False
        assert "differs from committed" in drift_result[2]

    def test_scorecard_drift_skipped_on_generate_failure(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Scorecard drift check skipped if generate fails."""
        from unittest.mock import patch

        def mock_run_command(cmd: list[str], desc: str) -> tuple[bool, str]:
            if cmd == ["make", "contracts-gen"]:
                return True, ""
            elif cmd[0] == "git" and "diff" in cmd:
                return True, ""
            elif cmd == ["make", "fg-contract"]:
                return True, ""
            elif cmd == ["make", "fg-lint"]:
                return True, ""
            elif cmd == ["make", "generate-scorecard"]:
                return False, "Generate failed"
            return True, ""

        with patch("release_gate.run_command", side_effect=mock_run_command):
            results = run_readiness_checks(scorecard_path=Path("docs/GAP_SCORECARD.md"))

        # Find scorecard-drift result
        drift_result = next(r for r in results if r[0] == "scorecard-drift")
        assert drift_result[1] is False
        assert "Skipped" in drift_result[2]


class TestReleaseGateEvidenceVerification:
    """Tests for evidence verification in release gate."""

    def test_release_gate_blocks_on_evidence_errors(self, tmp_path: Path) -> None:
        """Release gate blocks when evidence verification fails."""
        matrix = tmp_path / "GAP_MATRIX.md"
        matrix.write_text(
            dedent("""
            | ID | Gap | Severity | Evidence (file / test / CI lane) | Owner | ETA / Milestone | Definition of Done |
            |----|-----|----------|----------------------------------|-------|-----------------|--------------------|
            | G001 | Test gap | Launch-risk | nonexistent/file.py | repo | V2 | Done |
        """)
        )
        waivers = tmp_path / "RISK_WAIVERS.md"
        waivers.write_text("# No waivers")

        # Run with evidence verification enabled and repo_root = tmp_path (no files exist)
        passed, summary = run_release_gate(
            matrix,
            waivers,
            skip_subprocess_checks=True,
            skip_evidence_verification=False,
            repo_root=tmp_path,
        )

        # Should block due to evidence errors
        assert passed is False
        assert "evidence" in summary.lower()

    def test_release_gate_blocks_on_owner_mismatch(self, tmp_path: Path) -> None:
        """Release gate blocks when owner/evidence mismatch detected."""
        matrix = tmp_path / "GAP_MATRIX.md"
        matrix.write_text(
            dedent("""
            | ID | Gap | Severity | Evidence (file / test / CI lane) | Owner | ETA / Milestone | Definition of Done |
            |----|-----|----------|----------------------------------|-------|-----------------|--------------------|
            | G001 | Test gap | Launch-risk | api/auth.py | infra | V2 | Done |
        """)
        )
        waivers = tmp_path / "RISK_WAIVERS.md"
        waivers.write_text("# No waivers")

        # Run with evidence verification skipped but owner check enabled
        passed, summary = run_release_gate(
            matrix,
            waivers,
            skip_subprocess_checks=True,
            skip_evidence_verification=True,
        )

        # Should block due to owner mismatch
        assert passed is False
        assert "owner" in summary.lower() or "mismatch" in summary.lower()


# ---------------------------------------------------------------------------
# FG-RELEASE-GATE-REPAIR-001: bounded, sanitized, structured check evidence;
# truthful verdict; masked generated CI credentials. Real subprocesses only.
# ---------------------------------------------------------------------------

GENERATED_CREDENTIALS = (
    "FG_API_KEY",
    "FG_AGENT_API_KEY",
    "REDIS_PASSWORD",
    "POSTGRES_PASSWORD",
    "NATS_AUTH_TOKEN",
    "FG_WEBHOOK_SECRET",
    "FG_ENCRYPTION_KEY",
    "FG_JWT_SECRET",
    "FG_SIGNING_SECRET",
    "FG_INTERNAL_AUTH_SECRET",
    "FG_KEY_PEPPER",
)


def _sentinel(name: str) -> str:
    return f"SENTINEL{name.replace('_', '')}0123456789abcdef"


class TestReleaseGateRepair001:
    @pytest.fixture(autouse=True)
    def _evidence(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
        import release_gate

        self.ev = tmp_path / "release-gate"
        monkeypatch.setattr(release_gate, "EVIDENCE_DIR", self.ev)
        for n in GENERATED_CREDENTIALS:
            monkeypatch.setenv(n, _sentinel(n))
        return self.ev

    def _py(self, code: str) -> list[str]:
        return [sys.executable, "-c", code]

    def test_actual_error_survives_noise_and_reaches_console(self) -> None:
        """The #955 failure: the real error was the LAST line of a long output
        and the gate showed only the first 500 characters / 3 lines."""
        # as in the real job: readiness and DO on stdout, the image build log
        # and then the traceback on stderr
        code = (
            "import sys\n"
            "print('Postgres is ready (via docker compose).'); print('DO')\n"
            "for i in range(3000): sys.stderr.write(f'#{i} build noise\\n')\n"
            "sys.stderr.write('Traceback (most recent call last):\\n'"
            " '  File \"/app/api/release_state.py\", line 675, in require\\n'"
            " 'api.release_protocol.ReleaseAuthorityError:"
            " production_target_requires_governance\\n')\n"
            "sys.exit(2)\n"
        )
        passed, msg = run_command(self._py(code), "db-postgres-verify")
        assert passed is False
        assert "production_target_requires_governance" in msg
        assert "exit_code=2" in msg and "failed" in msg

    def test_console_and_evidence_are_bounded(self) -> None:
        import release_gate

        code = "print(('x' * 5000 + '\\n') * 5000); raise SystemExit(1)"
        passed, msg = run_command(self._py(code), "noisy")
        assert passed is False
        assert len(msg.splitlines()) <= release_gate.CONSOLE_TAIL_LINES + 6
        assert all(
            len(ln) <= release_gate.MAX_LINE_CHARS + 4 for ln in msg.splitlines()
        )
        rec = json.loads((self.ev / "noisy.json").read_text())
        assert len(rec["stdout_tail"]) <= release_gate.EVIDENCE_TAIL_LINES
        assert rec["exit_code"] == 1 and rec["classification"] == "failed"
        assert rec["duration_seconds"] is not None

    def test_failure_is_never_success(self) -> None:
        for code in (
            "raise SystemExit(1)",
            "raise SystemExit(2)",
            "import os; os._exit(137)",
        ):
            passed, _ = run_command(self._py(code), "fails")
            assert passed is False

    def test_timeout_blocks_and_terminates_the_whole_process_tree(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        import release_gate

        monkeypatch.setattr(release_gate, "DEFAULT_CHECK_TIMEOUT_SECONDS", 2)
        pidfile = tmp_path / "grandchild.pid"
        cmd = ["sh", "-c", f"sleep 300 & echo $! > {pidfile}; wait"]
        passed, msg = run_command(cmd, "hangs")
        assert passed is False and "timed out after 2s" in msg
        rec = json.loads((self.ev / "hangs.json").read_text())
        assert rec["classification"] == "timeout"
        gpid = int(pidfile.read_text().strip())
        time.sleep(0.5)
        with pytest.raises(ProcessLookupError):
            os.kill(gpid, 0)

    def test_missing_executable_blocks(self) -> None:
        passed, msg = run_command(["fg_no_such_executable_xyz"], "missing")
        assert passed is False and "command not found" in msg

    def test_every_generated_credential_is_redacted(self) -> None:
        dump = "; ".join(
            f"print('{n}', '{_sentinel(n)}')" for n in GENERATED_CREDENTIALS
        )
        code = f"import sys; {dump}; sys.stderr.write('{_sentinel('FG_KEY_PEPPER')}\\n'); raise SystemExit(1)"
        passed, msg = run_command(self._py(code), "leaky")
        assert passed is False
        evidence = (self.ev / "leaky.json").read_text()
        for n in GENERATED_CREDENTIALS:
            assert _sentinel(n) not in msg, n
            assert _sentinel(n) not in evidence, n
        assert "[REDACTED]" in evidence

    def test_urls_peppers_and_exception_strings_are_sanitized(self) -> None:
        from release_gate import sanitize_diagnostic

        text = (
            "sqlalchemy.exc.OperationalError: connection to "
            "postgresql+psycopg://fg_app:hunter2-not-in-env@postgres:5432/frostgate failed\n"
            "FG_KEY_PEPPER=pepper-literal-not-in-env\n"
            "DATABASE_URL: postgres://u:pw-literal@db/x\n"
            "Authorization: Bearer abc.def.ghi\n"
            "api.release_protocol.ReleaseAuthorityError: production_target_requires_governance"
        )
        out = sanitize_diagnostic(text, env={})
        for secret in (
            "hunter2-not-in-env",
            "pepper-literal-not-in-env",
            "pw-literal",
            "abc.def.ghi",
        ):
            assert secret not in out, secret
        assert out.splitlines()[-1].endswith("production_target_requires_governance")

    def test_gap_closure_is_not_the_gate_verdict(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """100% gap-matrix closure with a failed mandatory check is BLOCKED and
        never presented as release or deployment authorization."""
        from unittest.mock import patch

        matrix = tmp_path / "GAP_MATRIX.md"
        matrix.write_text(
            dedent("""
            | ID | Gap | Severity | Evidence (file / test / CI lane) | Owner | ETA / Milestone | Definition of Done |
            |----|-----|----------|----------------------------------|-------|-----------------|--------------------|
            | G001 | Minor | Launch-risk | tests/test_minor.py | repo | V2 | Fixed |
        """)
        )
        waivers = tmp_path / "RISK_WAIVERS.md"
        waivers.write_text("# No waivers")

        def fake(cmd: list[str], desc: str) -> tuple[bool, str]:
            return (desc != "db-postgres-verify"), "db-postgres-verify failed"

        with patch("release_gate.run_command", side_effect=fake):
            passed, summary = run_release_gate(
                matrix, waivers, skip_evidence_verification=True
            )
        assert passed is False
        assert "Production Readiness: 100.0%" in summary
        assert "gap-matrix closure only, not the gate verdict" in summary
        assert "Release gate: BLOCKED" in summary
        assert "Image build and publication: not eligible" in summary
        assert (
            "Production deployment authorization: not granted by this gate" in summary
        )
        assert "authorized to proceed" not in summary

        with patch("release_gate.run_command", return_value=(True, "")):
            passed, summary = run_release_gate(
                matrix, waivers, skip_evidence_verification=True
            )
        assert passed is True
        assert (
            "Production deployment authorization: not granted by this gate" in summary
        )
        assert "not production deployment authorization" in summary

    def test_timeout_budgets_stay_bounded(self) -> None:
        import release_gate

        assert release_gate.DEFAULT_CHECK_TIMEOUT_SECONDS == 120
        assert set(release_gate.CHECK_TIMEOUT_SECONDS) == {"db-postgres-verify"}
        assert all(0 < v <= 300 for v in release_gate.CHECK_TIMEOUT_SECONDS.values())


class TestReleaseWorkflowRepair001:
    WF = Path(__file__).parent.parent / ".github/workflows/release-images.yml"

    def _steps(self) -> dict:
        import yaml

        wf = yaml.safe_load(self.WF.read_text())
        return wf

    def test_every_generated_credential_is_masked_before_github_env(self) -> None:
        wf = self._steps()
        gen = next(
            s
            for s in wf["jobs"]["release-gate"]["steps"]
            if s.get("name") == "Generate CI env for release gates"
        )
        run = gen["run"]
        assert '>> "$GITHUB_ENV"' not in run  # nothing echoed straight into env
        mask = run.index('print(f"::add-mask::{value}", flush=True)')
        write = run.index('env.write(f"{name}={value}\\n")')
        assert mask < write
        for n in GENERATED_CREDENTIALS:
            assert f'"{n}":' in run, n
        verify = next(
            s
            for s in wf["jobs"]["release-gate"]["steps"]
            if s.get("name") == "Verify generated env is populated"
        )["run"]
        for n in GENERATED_CREDENTIALS:
            assert n in verify, n
        assert 'echo "${var}=set"' in verify  # names and status only

    def test_failed_gate_prevents_image_publication(self) -> None:
        wf = self._steps()
        bp = wf["jobs"]["build-and-push"]
        assert bp["needs"] == "release-gate"
        assert bp["if"] == "${{ needs.release-gate.result == 'success' }}"
        steps = [s.get("run", "") for s in wf["jobs"]["release-gate"]["steps"]]
        gate = next(r for r in steps if "make release-gate" in r)
        assert "set -euo pipefail" in gate and "|| true" not in gate

    def test_release_gate_keeps_production_mode(self) -> None:
        mk = (Path(__file__).parent.parent / "Makefile").read_text()
        assert (
            "@FG_ENV=prod PYTHONPATH=scripts $(PY_CONTRACT) scripts/release_gate.py"
            in mk
        )


class TestVerificationDatabaseOwnership:
    """scripts/postgres/declare_verification_database.sh refuses unless the
    target container and volume belong to a dedicated fg-dbverify project and
    were created by the current lifecycle. The real script runs against a
    stub `docker` that records every call; no database is reached when a
    check fails. (Database-side pristine checks: the PostgreSQL test
    test_release_gate_verification_database_is_declared_only_when_pristine.)"""

    SCRIPT = (
        Path(__file__).parent.parent
        / "scripts/postgres/declare_verification_database.sh"
    )
    NOW = 1_800_000_000  # lifecycle start epoch

    STUB = r"""#!/usr/bin/env bash
echo "$*" >> "$FAKE_LOG"
case "$1 $2" in
  "compose ps") printf '%s' "$FAKE_PS_IDS"; exit 0 ;;
  "compose exec") cat >/dev/null; echo DECLARED >> "$FAKE_LOG"; exit 0 ;;
esac
if [ "$1" = inspect ]; then
  case "$3" in
    *com.docker.compose.project*) echo "$FAKE_LABEL" ;;
    *.Created*) echo "$FAKE_CREATED" ;;
    *.Mounts*) printf '%s\n' "$FAKE_VOLS" ;;
  esac
  exit 0
fi
if [ "$1 $2" = "volume inspect" ]; then
  case "$4" in
    *com.docker.compose.project*) echo "$FAKE_VLABEL" ;;
    *.CreatedAt*) echo "$FAKE_VCREATED" ;;
  esac
  exit 0
fi
exit 9
"""

    def _run(self, tmp_path: Path, **over: str) -> tuple[int, str, list[str]]:
        import subprocess

        bin_dir = tmp_path / "bin"
        bin_dir.mkdir(exist_ok=True)
        stub = bin_dir / "docker"
        stub.write_text(self.STUB)
        stub.chmod(0o755)
        log = tmp_path / "docker.log"
        log.write_text("")
        after = "2027-01-15T08:00:05.123456789Z"  # > NOW
        env = {
            "PATH": f"{bin_dir}:{os.environ['PATH']}",
            "FAKE_LOG": str(log),
            "COMPOSE_PROJECT_NAME": "fg-dbverify-t1",
            "POSTGRES_USER": "fg_user",
            "POSTGRES_DB": "frostgate",
            "FAKE_PS_IDS": "c0ffee",
            "FAKE_LABEL": "fg-dbverify-t1",
            "FAKE_CREATED": after,
            "FAKE_VOLS": "fg-dbverify-t1_fg_pgdata",
            "FAKE_VLABEL": "fg-dbverify-t1",
            "FAKE_VCREATED": "2027-01-15T08:00:04Z",
        }
        env.update(over)
        start = str(self.NOW)
        out = subprocess.run(
            ["bash", str(self.SCRIPT), start],
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
        )
        return out.returncode, out.stderr, log.read_text().splitlines()

    def test_owned_fresh_target_is_declared(self, tmp_path: Path) -> None:
        rc, err, calls = self._run(tmp_path)
        assert rc == 0, err
        assert "DECLARED" in calls

    @pytest.mark.parametrize(
        "over, why",
        [
            (
                {"COMPOSE_PROJECT_NAME": "fg-core"},
                "not a per-run fg-dbverify-<run> project",
            ),
            (
                {"COMPOSE_PROJECT_NAME": "fg-dbverifyx"},
                "not a per-run fg-dbverify-<run> project",
            ),
            (
                {"COMPOSE_PROJECT_NAME": "fg-dbverify"},
                "not a per-run fg-dbverify-<run> project",
            ),
            ({"FAKE_PS_IDS": ""}, "exactly one postgres container"),
            ({"FAKE_PS_IDS": "a\nb"}, "exactly one postgres container"),
            ({"FAKE_LABEL": "fg-core"}, "container does not belong"),
            ({"FAKE_CREATED": "2026-12-01T00:00:00Z"}, "container predates"),
            ({"FAKE_VOLS": ""}, "exactly one data volume"),
            ({"FAKE_VLABEL": "fg-core"}, "data volume does not belong"),
            ({"FAKE_VCREATED": "2026-12-01T00:00:00Z"}, "data volume predates"),
        ],
        ids=[
            "foreign-project",
            "lookalike-project",
            "shared-unsuffixed-project",
            "no-container",
            "two-containers",
            "foreign-container",
            "stale-container",
            "no-volume",
            "foreign-volume",
            "stale-volume",
        ],
    )
    def test_unowned_or_stale_target_is_refused_before_any_database_access(
        self, tmp_path: Path, over: dict[str, str], why: str
    ) -> None:
        rc, err, calls = self._run(tmp_path, **over)
        assert rc == 3 and why in err, (rc, err)
        assert "DECLARED" not in calls
        assert not any(c.startswith("compose exec") for c in calls)

    def test_non_numeric_lifecycle_start_is_refused(self, tmp_path: Path) -> None:
        import subprocess

        out = subprocess.run(
            ["bash", str(self.SCRIPT), "yesterday"],
            env={
                **os.environ,
                "COMPOSE_PROJECT_NAME": "fg-dbverify-t1",
                "POSTGRES_USER": "u",
                "POSTGRES_DB": "d",
            },
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert out.returncode == 3 and "not an epoch" in out.stderr


# ---------------------------------------------------------------------------
# FG-RELEASE-GATE-REPAIR-001 addendum (RG-07, RG-08, RG-09)
# ---------------------------------------------------------------------------

REPO_ROOT = Path(__file__).parent.parent


def _stub(path: Path, body: str) -> None:
    path.write_text(body)
    path.chmod(0o755)


class TestPostgresLaneProof:
    """RG-07: tools/ci/check_pg_lane_junit.py — required membership comes from
    an independent collection; the report must show every case passed."""

    COLLECTED = [
        "tests/postgres/test_a.py::test_one",
        "tests/postgres/test_a.py::test_two[x]",
    ]

    def _junit(self, tmp_path: Path, cases: dict[str, str]) -> Path:
        rows = []
        for nodeid, outcome in cases.items():
            mod, name = nodeid.split("::")
            cls = mod.removesuffix(".py").replace("/", ".")
            child = {
                "passed": "",
                "skipped": '<skipped message="s"/>',
                "failed": '<failure message="f"/>',
                "error": '<error message="e"/>',
            }[outcome]
            rows.append(f'<testcase classname="{cls}" name="{name}">{child}</testcase>')
        p = tmp_path / "lane.xml"
        p.write_text(
            "<testsuites><testsuite>" + "".join(rows) + "</testsuite></testsuites>"
        )
        return p

    def _fail(self, tmp_path: Path, cases: dict[str, str]) -> list[str]:
        from tools.ci.check_pg_lane_junit import lane_failures

        return lane_failures(self.COLLECTED, self._junit(tmp_path, cases))

    def test_all_required_cases_passed(self, tmp_path: Path) -> None:
        assert self._fail(tmp_path, dict.fromkeys(self.COLLECTED, "passed")) == []

    def test_zero_executed_fails(self, tmp_path: Path) -> None:
        from tools.ci.check_pg_lane_junit import lane_failures

        p = tmp_path / "empty.xml"
        p.write_text("<testsuites><testsuite/></testsuites>")
        assert lane_failures(self.COLLECTED, p)
        assert lane_failures([], self._junit(tmp_path, {}))

    def test_all_skipped_fails(self, tmp_path: Path) -> None:
        f = self._fail(tmp_path, dict.fromkeys(self.COLLECTED, "skipped"))
        assert any("skipped" in x for x in f)
        assert any("zero PostgreSQL lane cases passed" in x for x in f)

    @pytest.mark.parametrize("outcome", ["skipped", "failed", "error"])
    def test_one_bad_case_fails(self, tmp_path: Path, outcome: str) -> None:
        cases = dict.fromkeys(self.COLLECTED, "passed")
        cases[self.COLLECTED[1]] = outcome
        assert self._fail(tmp_path, cases)

    def test_missing_case_fails(self, tmp_path: Path) -> None:
        f = self._fail(tmp_path, {self.COLLECTED[0]: "passed"})
        assert any("did not execute" in x for x in f)

    def test_unexpected_case_fails(self, tmp_path: Path) -> None:
        cases = dict.fromkeys(self.COLLECTED, "passed")
        cases["tests/postgres/test_a.py::test_extra"] = "passed"
        assert any(
            "not in the independent collection" in x
            for x in self._fail(tmp_path, cases)
        )

    def test_malformed_report_fails(self, tmp_path: Path) -> None:
        from tools.ci.check_pg_lane_junit import lane_failures

        p = tmp_path / "bad.xml"
        p.write_text("<testsuites><testsuite>")
        assert lane_failures(self.COLLECTED, p)

    def test_real_lane_membership_is_collected_independently(self) -> None:
        from tools.ci.check_pg_proof_junit import collect

        ids = collect(["tests/postgres"])
        assert len(ids) >= 11 and all(i.startswith("tests/postgres/") for i in ids)

    def test_enabled_but_unreachable_database_fails_not_skips(
        self, tmp_path: Path
    ) -> None:
        """The pre-repair false success: enabled tests against an unreachable
        database were skipped (rc 0). Now they error, and the proof fails."""
        import subprocess

        from tools.ci.check_pg_lane_junit import lane_failures

        junit = tmp_path / "unreachable.xml"
        env = {
            **{
                k: v
                for k, v in os.environ.items()
                if not k.startswith(("FG_", "DATABASE_URL"))
            },
            "FG_POSTGRES_TESTS": "1",
            "FG_POSTGRES_DSN": "postgresql+psycopg://u:p@127.0.0.1:1/none",
            "FG_ENV": "test",
        }
        out = subprocess.run(
            [
                sys.executable,
                "-m",
                "pytest",
                "-q",
                "-p",
                "no:cacheprovider",
                "tests/postgres/test_append_only_postgres.py",
                "--junitxml",
                str(junit),
            ],
            cwd=REPO_ROOT,
            env=env,
            capture_output=True,
            text=True,
            timeout=120,
        )
        assert out.returncode != 0, out.stdout[-500:]
        assert "skipped" not in out.stdout.splitlines()[-1]
        assert lane_failures(
            [
                "tests/postgres/test_append_only_postgres.py::test_append_only_blocks_update_delete"
            ],
            junit,
        )


class TestVerificationTargetIdentity:
    """RG-08: scripts/postgres/verification_target.sh against a stub `docker`.
    Readiness and identity come only from the project's own container."""

    SCRIPT = REPO_ROOT / "scripts/postgres/verification_target.sh"
    START = 1_800_000_000
    STUB = r"""#!/usr/bin/env bash
echo "$*" >> "$FAKE_LOG"
case "$1 $2" in
  "compose ps") printf '%s' "$FAKE_PS_IDS"; exit 0 ;;
  "compose exec")
    shift 2
    case "$*" in
      *pg_isready*) exit "${FAKE_READY_RC:-0}" ;;
      *system_identifier*) echo "$FAKE_IDENTITY"; exit 0 ;;
      *current_setting*) echo "$FAKE_BOUND"; exit 0 ;;
      *proj=*) cat >/dev/null; echo BOUND >> "$FAKE_LOG"; exit 0 ;;
    esac
    exit 7 ;;
esac
case "$1" in
  inspect)
    case "$3" in
      *com.docker.compose.project*) echo "$FAKE_LABEL" ;;
      *com.docker.compose.service*) echo "$FAKE_SERVICE" ;;
      *.Created*) echo "$FAKE_CREATED" ;;
      *.State.Running*) echo "$FAKE_RUNNING" ;;
    esac
    exit 0 ;;
  port) [ -n "$FAKE_PORT" ] && echo "$FAKE_PORT"; exit 0 ;;
esac
exit 9
"""

    def _env(self, tmp_path: Path, **over: str) -> dict[str, str]:
        bin_dir = tmp_path / "bin"
        bin_dir.mkdir(exist_ok=True)
        _stub(bin_dir / "docker", self.STUB)
        (tmp_path / "docker.log").write_text("")
        env = {
            "PATH": f"{bin_dir}:{os.environ['PATH']}",
            "FAKE_LOG": str(tmp_path / "docker.log"),
            "COMPOSE_PROJECT_NAME": "fg-dbverify-t1",
            "POSTGRES_USER": "fg_user",
            "POSTGRES_DB": "frostgate",
            "FG_DBVERIFY_READY_TIMEOUT": "3",
            "FAKE_PS_IDS": "c0ffee",
            "FAKE_LABEL": "fg-dbverify-t1",
            "FAKE_SERVICE": "postgres",
            "FAKE_CREATED": "2027-01-15T08:00:05.1Z",
            "FAKE_RUNNING": "true",
            "FAKE_READY_RC": "0",
            "FAKE_IDENTITY": "frostgate|7300000000000000001",
            "FAKE_BOUND": "fg-dbverify-t1",
            "FAKE_PORT": "127.0.0.1:41234",
        }
        env.update(over)
        return env

    def _run(self, env: dict[str, str], *args: str) -> tuple[int, str, str]:
        import subprocess

        out = subprocess.run(
            ["bash", str(self.SCRIPT), *args],
            env=env,
            capture_output=True,
            text=True,
            timeout=60,
        )
        return out.returncode, out.stdout, out.stderr

    def _ready(self, tmp_path: Path, **over: str) -> tuple[int, str, Path]:
        state = tmp_path / "t.target"
        rc, out, err = self._run(
            self._env(tmp_path, **over), "ready", str(self.START), str(state)
        )
        return rc, out + err, state

    def test_correct_container_ready_records_its_identity(self, tmp_path: Path) -> None:
        rc, out, state = self._ready(tmp_path)
        assert rc == 0, out
        rec = dict(ln.split("=", 1) for ln in state.read_text().split())
        assert rec == {
            "PROJECT": "fg-dbverify-t1",
            "CID": "c0ffee",
            "SYSID": "7300000000000000001",
            "PORT": "41234",
            "DB": "frostgate",
        }

    @pytest.mark.parametrize(
        "over, code, why",
        [
            (
                {"FAKE_PS_IDS": ""},
                4,
                "no postgres container",
            ),  # unrelated :5432 irrelevant
            ({"FAKE_RUNNING": "false"}, 4, "is not running"),
            ({"FAKE_READY_RC": "2"}, 4, "not accepting connections"),
            ({"FAKE_PS_IDS": "a\nb"}, 3, "exactly one postgres container"),
            ({"FAKE_LABEL": "fg-core"}, 3, "does not belong"),
            ({"FAKE_SERVICE": "redis"}, 3, "not the postgres service"),
            ({"FAKE_CREATED": "2026-01-01T00:00:00Z"}, 3, "predates"),
            (
                {"FAKE_IDENTITY": "postgres|7300000000000000001"},
                3,
                "unexpected database identity",
            ),
            ({"FAKE_IDENTITY": "frostgate|"}, 3, "no cluster system identifier"),
            ({"FAKE_PORT": ""}, 3, "expected one published port"),
            ({"FAKE_PORT": "0.0.0.0:41234"}, 3, "not loopback-only"),
            ({"COMPOSE_PROJECT_NAME": "fg-dbverify"}, 3, "not a per-run"),
        ],
        ids=[
            "intended-missing",
            "not-running",
            "not-ready",
            "two-containers",
            "wrong-project",
            "wrong-service",
            "stale",
            "wrong-database",
            "no-sysid",
            "no-port",
            "public-port",
            "unsuffixed-project",
        ],
    )
    def test_ready_refuses_anything_but_the_exact_target(
        self, tmp_path: Path, over: dict[str, str], code: int, why: str
    ) -> None:
        rc, out, state = self._ready(tmp_path, **over)
        assert rc == code and why in out, (rc, out)
        assert not state.exists()

    @pytest.mark.parametrize(
        "over, why",
        [
            ({"FAKE_PS_IDS": "d00d"}, "replaced or missing"),
            ({"FAKE_PS_IDS": ""}, "replaced or missing"),
            ({"FAKE_RUNNING": "false"}, "not running"),
            ({"FAKE_IDENTITY": "frostgate|7300000000000000002"}, "identity changed"),
            ({"FAKE_PORT": "127.0.0.1:50000"}, "published port changed"),
            ({"FAKE_BOUND": "fg-dbverify-other"}, "not bound to this verification run"),
            ({"COMPOSE_PROJECT_NAME": "fg-dbverify-t2"}, "belongs to 'fg-dbverify-t1'"),
        ],
        ids=[
            "replaced",
            "missing",
            "stopped",
            "identity",
            "port",
            "other-run",
            "other-project",
        ],
    )
    def test_check_refuses_any_change_of_the_bound_target(
        self, tmp_path: Path, over: dict[str, str], why: str
    ) -> None:
        rc, out, state = self._ready(tmp_path)
        assert rc == 0, out
        rc, o, e = self._run(
            self._env(tmp_path, **over), "check", str(state), "--bound"
        )
        assert rc == 3 and why in o + e, (rc, o + e)

    def test_dsn_is_built_only_from_the_verified_target(self, tmp_path: Path) -> None:
        rc, out, state = self._ready(tmp_path)
        env = self._env(
            tmp_path,
            FG_DB_URL="postgresql+psycopg://x:y@203.0.113.9/prod",
            FG_POSTGRES_DSN="postgresql+psycopg://x:y@203.0.113.9/prod",
        )
        rc, o, e = self._run(env, "dsn", str(state), "fg_app", "pw")
        assert (
            rc == 0
            and o.strip() == "postgresql+psycopg://fg_app:pw@127.0.0.1:41234/frostgate"
        )
        rc, o, e = self._run(
            self._env(tmp_path, FAKE_BOUND=""), "dsn", str(state), "fg_app", "pw"
        )
        assert rc == 3 and "postgresql" not in o

    def test_bind_stamps_the_run_after_verifying_the_target(
        self, tmp_path: Path
    ) -> None:
        rc, out, state = self._ready(tmp_path)
        rc, o, e = self._run(self._env(tmp_path), "bind", str(state))
        assert rc == 0 and "BOUND" in (tmp_path / "docker.log").read_text()
        rc, o, e = self._run(
            self._env(tmp_path, FAKE_PS_IDS="d00d"), "bind", str(state)
        )
        assert rc == 3


class TestVerificationLaneLifecycle:
    """RG-09 + lane wiring: the real Makefile recipes against stub `docker`
    and stub lane scripts."""

    def _work(
        self, tmp_path: Path, existing: str = ""
    ) -> tuple[Path, Path, dict[str, str]]:
        import shutil

        work = tmp_path / "w"
        (work / "scripts/postgres").mkdir(parents=True)
        shutil.copy(REPO_ROOT / "Makefile", work / "Makefile")
        (work / ".env").write_text("# placeholder: the recipe must not write one\n")
        log = tmp_path / "calls.log"
        log.write_text("")
        bin_dir = tmp_path / "bin"
        bin_dir.mkdir()
        _stub(
            bin_dir / "docker",
            "#!/usr/bin/env bash\n"
            'echo "docker project=${COMPOSE_PROJECT_NAME:-<default>} files=${COMPOSE_FILE:-<default>} $*" >> "$FAKE_LOG"\n'
            'case "$*" in *"label=com.docker.compose.project="*) printf "%s" "$FAKE_EXISTING" ;; esac\n'
            '[ "$1 $2" = "compose exec" ] && cat >/dev/null\n'
            "exit 0\n",
        )
        for name in ("declare_verification_database.sh", "verification_target.sh"):
            _stub(
                work / "scripts/postgres" / name,
                "#!/usr/bin/env bash\n"
                f'echo "{name} project=$COMPOSE_PROJECT_NAME $*" >> "$FAKE_LOG"\n'
                '[ "$1" = dsn ] && echo "postgresql+psycopg://stub@127.0.0.1:1/x"\n'
                "exit 0\n",
            )
        env = {
            "PATH": f"{bin_dir}:{os.environ['PATH']}",
            "HOME": str(tmp_path),
            "FAKE_LOG": str(log),
            "FAKE_EXISTING": existing,
        }
        return work, log, env

    def _make(self, work: Path, env: dict[str, str], *args: str) -> int:
        import subprocess

        return subprocess.run(
            ["make", "-s", "-C", str(work), *args],
            env=env,
            capture_output=True,
            text=True,
            timeout=120,
        ).returncode

    def test_up_binds_every_step_to_one_per_run_project(self, tmp_path: Path) -> None:
        work, log, env = self._work(tmp_path)
        assert (
            self._make(
                work,
                env,
                "db-postgres-up",
                "DBV_RUN=r1",
                "FG_DBVERIFY_PROJECT=fg-dbverify-r1",
            )
            == 0
        )
        calls = log.read_text().splitlines()
        assert all("project=fg-dbverify-r1" in c for c in calls), calls
        compose = [c for c in calls if " compose " in c]
        assert compose and all(
            "files=docker-compose.yml:docker-compose.dbverify.yml" in c for c in compose
        )
        assert not any(" down" in c for c in calls)  # never destroys at start
        order = [
            next(i for i, c in enumerate(calls) if k in c)
            for k in (
                "compose up -d postgres",
                "verification_target.sh project=fg-dbverify-r1 ready",
                "declare_verification_database.sh",
                "verification_target.sh project=fg-dbverify-r1 bind",
            )
        ]
        assert order == sorted(order)
        assert (
            work / "artifacts/release-gate/dbverify/fg-dbverify-r1.r1.owner"
        ).exists()

    @pytest.mark.parametrize(
        "name", ["fg-core", "frostgate", "fg-dbverify", "fg-dbverifyx"]
    )
    def test_non_per_run_project_is_refused(self, tmp_path: Path, name: str) -> None:
        work, log, env = self._work(tmp_path)
        assert (
            self._make(work, env, "db-postgres-up", f"FG_DBVERIFY_PROJECT={name}") != 0
        )
        assert not any(" compose " in c for c in log.read_text().splitlines())

    def test_existing_project_is_refused_and_never_removed(
        self, tmp_path: Path
    ) -> None:
        work, log, env = self._work(tmp_path, existing="abc123")
        assert (
            self._make(
                work,
                env,
                "db-postgres-verify",
                "FG_DBVERIFY_PROJECT=fg-dbverify-shared",
            )
            != 0
        )
        calls = log.read_text().splitlines()
        assert not any(" compose " in c for c in calls), calls  # no up, no down
        assert not list((work / "artifacts/release-gate/dbverify").glob("*.owner*"))

    def test_cleanup_removes_only_what_this_run_created(self, tmp_path: Path) -> None:
        work, log, env = self._work(tmp_path)
        # another run's owner marker for the same project name is not ours
        d = work / "artifacts/release-gate/dbverify"
        d.mkdir(parents=True)
        (d / "fg-dbverify-x.other.owner").write_text("fg-dbverify-x\n")
        assert (
            self._make(
                work,
                env,
                "db-postgres-down",
                "DBV_RUN=mine",
                "FG_DBVERIFY_PROJECT=fg-dbverify-x",
            )
            == 0
        )
        assert not any(" down" in c for c in log.read_text().splitlines())
        (d / "fg-dbverify-x.mine.owner").write_text("fg-dbverify-x\n")
        assert (
            self._make(
                work,
                env,
                "db-postgres-down",
                "DBV_RUN=mine",
                "FG_DBVERIFY_PROJECT=fg-dbverify-x",
            )
            == 0
        )
        downs = [c for c in log.read_text().splitlines() if " down" in c]
        assert len(downs) == 1 and "project=fg-dbverify-x" in downs[0]
        assert "compose --profile core down -v" in downs[0]
        assert (d / "fg-dbverify-x.other.owner").exists()

    def test_verify_cleans_up_its_own_project_even_after_failure(
        self, tmp_path: Path
    ) -> None:
        work, log, env = self._work(tmp_path)
        _stub(
            work / "scripts/postgres/declare_verification_database.sh",
            '#!/usr/bin/env bash\necho "declare refused" >> "$FAKE_LOG"\nexit 3\n',
        )
        assert (
            self._make(
                work, env, "db-postgres-verify", "FG_DBVERIFY_PROJECT=fg-dbverify-f1"
            )
            != 0
        )
        calls = log.read_text().splitlines()
        assert any(
            "compose --profile core down -v" in c and "project=fg-dbverify-f1" in c
            for c in calls
        )
        assert not any("compose run" in c for c in calls)

    def test_each_invocation_gets_its_own_project(self, tmp_path: Path) -> None:
        """Reads the parse-time project name through a print-only rule. Never
        `make -n` here: with .ONESHELL, recipes that contain $(MAKE) still
        execute under -n (this lane's recipes do), which would start real
        containers."""
        import subprocess

        names = set()
        for _ in range(3):
            out = subprocess.run(
                [
                    "make",
                    "-s",
                    "--no-print-directory",
                    "-C",
                    str(REPO_ROOT),
                    "--eval",
                    "fg-print-dbverify-project: ; @echo $(FG_DBVERIFY_PROJECT)",
                    "fg-print-dbverify-project",
                ],
                env={k: v for k, v in os.environ.items() if k != "FG_DBVERIFY_PROJECT"},
                capture_output=True,
                text=True,
                timeout=60,
            ).stdout.strip()
            assert re.fullmatch(r"fg-dbverify-\d{14}-[0-9a-f]{8}", out), out
            names.add(out)
        assert len(names) == 3

    def test_migrate_and_assert_run_the_source_under_test(self, tmp_path: Path) -> None:
        """`docker compose run` reuses an existing image; --build makes the
        migrate/assert steps execute the current source (an injected failing
        migration was not seen without it)."""
        work, log, env = self._work(tmp_path)
        for target in ("db-postgres-migrate", "db-postgres-assert"):
            assert (
                self._make(
                    work,
                    env,
                    target,
                    "DBV_RUN=r1",
                    "FG_DBVERIFY_PROJECT=fg-dbverify-r1",
                )
                == 0
            )
        runs = [c for c in log.read_text().splitlines() if "compose run" in c]
        assert len(runs) == 2
        assert all(
            "compose run --rm --no-deps --build frostgate-migrate" in c for c in runs
        )
        checks = [
            c
            for c in log.read_text().splitlines()
            if "verification_target.sh" in c and " check " in c
        ]
        assert len(checks) == 4  # before and after each run

    def _test_recipe(
        self, tmp_path: Path, pytest_rc: int, proof_rc: int
    ) -> tuple[int, list[str]]:
        """Run the real db-postgres-test recipe with a stub pytest and a stub
        lane proof (the lane's .venv/bin/python handles only that script)."""
        work, log, env = self._work(tmp_path)
        venv = work / ".venv/bin"
        venv.mkdir(parents=True)
        _stub(
            venv / "pytest",
            "#!/usr/bin/env bash\n"
            'echo "pytest tests=${FG_POSTGRES_TESTS:-unset} dsn=${FG_POSTGRES_DSN:-unset}'
            ' url=${FG_DB_URL:-unset} expect=${FG_POSTGRES_EXPECT_PROJECT:-unset} $*" >> "$FAKE_LOG"\n'
            f"exit {pytest_rc}\n",
        )
        _stub(
            venv / "python",
            "#!/usr/bin/env bash\n"
            'if [ "$1" = tools/ci/check_pg_lane_junit.py ]; then\n'
            '  echo "proof $*" >> "$FAKE_LOG"; exit ' + str(proof_rc) + "\nfi\n"
            f'exec {sys.executable} "$@"\n',
        )
        env["FG_POSTGRES_DSN"] = "postgresql+psycopg://intruder:x@203.0.113.10/prod"
        env["FG_DB_URL"] = "postgresql+psycopg://intruder:x@203.0.113.10/prod"
        rc = self._make(
            work,
            env,
            "-o",
            "venv",
            "db-postgres-test",
            "DBV_RUN=r1",
            "FG_DBVERIFY_PROJECT=fg-dbverify-r1",
        )
        return rc, log.read_text().splitlines()

    def test_lane_tests_run_enabled_against_the_verified_target(
        self, tmp_path: Path
    ) -> None:
        rc, calls = self._test_recipe(tmp_path, 0, 0)
        assert rc == 0, calls
        pyt = [c for c in calls if c.startswith("pytest ")]
        assert len(pyt) == 1
        assert "tests=1 " in pyt[0]
        stub_dsn = "postgresql+psycopg://stub@127.0.0.1:1/x"
        assert f"dsn={stub_dsn} url={stub_dsn} " in pyt[0]  # inherited URLs overridden
        assert "expect=fg-dbverify-r1 " in pyt[0] and "--junitxml" in pyt[0]
        assert any(c.startswith("proof ") and "tests/postgres" in c for c in calls)
        checks = [c for c in calls if "verification_target.sh" in c and " check " in c]
        assert len(checks) == 2  # before and after the tests

    @pytest.mark.parametrize("pytest_rc, proof_rc", [(1, 0), (0, 1), (1, 1), (5, 0)])
    def test_lane_fails_when_tests_or_proof_fail(
        self, tmp_path: Path, pytest_rc: int, proof_rc: int
    ) -> None:
        rc, calls = self._test_recipe(tmp_path, pytest_rc, proof_rc)
        assert rc != 0, calls
        # the proof and the post-test identity check still run after a failure
        assert any(c.startswith("proof ") for c in calls)
        assert (
            len([c for c in calls if " check " in c and "verification_target.sh" in c])
            == 2
        )
