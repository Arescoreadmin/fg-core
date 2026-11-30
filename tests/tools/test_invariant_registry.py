from __future__ import annotations

from pathlib import Path

import pytest

from tools.testing.security.check_invariant_coverage import (
    validate_critical_coverage,
    validate_path_mapping,
    validate_route_prefix_registrations,
)


def test_critical_invariant_without_enforcement_fails() -> None:
    with pytest.raises(SystemExit):
        validate_critical_coverage(
            [{"id": "INV-X", "severity": "critical", "enforced_by": []}]
        )


def test_new_protected_path_requires_mapping() -> None:
    with pytest.raises(SystemExit):
        validate_path_mapping(["migrations/new.sql"], {"security/": ["INV-1"]})


def test_new_api_route_module_requires_mapping(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    api_dir = tmp_path / "api"
    api_dir.mkdir(parents=True, exist_ok=True)
    (api_dir / "x.py").write_text(
        "from fastapi import APIRouter\nrouter = APIRouter(prefix='/x')\n",
        encoding="utf-8",
    )
    with pytest.raises(SystemExit):
        validate_route_prefix_registrations(["api/x.py"], {})


# ---------------------------------------------------------------------------
# FG-OFFER-A-RLS-001 — enforcing tests must exist and PostgreSQL proofs must
# stay members of the mandatory CI workflow
# ---------------------------------------------------------------------------


def test_enforcing_test_that_does_not_exist_fails(tmp_path):
    import pytest

    from tools.testing.security.check_invariant_coverage import validate_enforcing_tests

    wf = tmp_path / "ci.yml"
    wf.write_text("", encoding="utf-8")
    inv = [
        {
            "id": "INV-X",
            "enforced_by": [
                {
                    "test_nodeid": "tests/tools/test_invariant_registry.py::test_no_such_test",
                    "lane": "fg-fast",
                }
            ],
        }
    ]
    with pytest.raises(SystemExit, match="enforcing test not found"):
        validate_enforcing_tests(inv, wf)


def test_migrations_replay_module_must_be_in_the_workflow(tmp_path):
    import pytest

    from tools.testing.security.check_invariant_coverage import validate_enforcing_tests

    nodeid = (
        "tests/test_offer_a_rls_postgres.py::"
        "test_three_construction_paths_converge_on_one_catalog"
    )
    inv = [
        {
            "id": "INV-X",
            "enforced_by": [{"test_nodeid": nodeid, "lane": "migrations-replay"}],
        }
    ]
    wf = tmp_path / "ci.yml"
    wf.write_text(
        "pytest -q tests/test_rls_fail_closed_postgres.py\n", encoding="utf-8"
    )
    with pytest.raises(SystemExit, match="is not a member of"):
        validate_enforcing_tests(inv, wf)
    wf.write_text("pytest -q tests/test_offer_a_rls_postgres.py\n", encoding="utf-8")
    validate_enforcing_tests(inv, wf)


def test_real_invariants_reference_existing_tests_in_the_real_workflow():
    from pathlib import Path

    import yaml

    from tools.testing.security.check_invariant_coverage import validate_enforcing_tests

    invariants = yaml.safe_load(
        Path("tools/testing/policy/invariants.yaml").read_text(encoding="utf-8")
    )
    validate_enforcing_tests(invariants, Path(".github/workflows/ci.yml"))
