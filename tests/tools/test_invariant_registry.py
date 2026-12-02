from __future__ import annotations

from pathlib import Path

import pytest
from uuid import uuid4

from tools.testing.security.check_invariant_coverage import (
    validate_critical_coverage,
    validate_path_mapping,
    validate_route_prefix_registrations,
)

# Required PR lane (fg-fast selects -m 'smoke or contract or security');
# FG-RISK-ACCEPTANCE-PG-BIND-001 — these static controls otherwise ran only
# in the fg-full shards.
pytestmark = pytest.mark.security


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
    wf.write_text(_workflow("tests/test_rls_fail_closed_postgres.py"), encoding="utf-8")
    with pytest.raises(SystemExit, match="is not a member of"):
        validate_enforcing_tests(inv, wf)
    wf.write_text(_workflow("tests/test_offer_a_rls_postgres.py"), encoding="utf-8")
    validate_enforcing_tests(inv, wf)
    # a bare mention outside a PostgreSQL proof step is not membership
    wf.write_text("pytest -q tests/test_offer_a_rls_postgres.py\n", encoding="utf-8")
    with pytest.raises(SystemExit, match="no PostgreSQL proof step"):
        validate_enforcing_tests(inv, wf)


def _workflow(pg16: str, pg18: str | None = None) -> str:
    """A minimal workflow with the mandatory PG16 and PG18 proof steps."""
    import yaml

    steps = [
        {"env": {"FG_EXPECT_PG_MAJOR": major}, "run": f"pytest -q {mods}"}
        for major, mods in (("16", pg16), ("18", pg16 if pg18 is None else pg18))
    ]
    return yaml.safe_dump({"jobs": {"replay": {"steps": steps}}})


def test_one_sided_postgres_omission_fails(tmp_path):
    """FG-RISK-ACCEPTANCE-PG-BIND-001: dropping a proof module from only the
    PG16 step or only the PG18 step must fail (it used to pass: membership was
    a substring test over the whole workflow)."""
    import pytest

    from tools.testing.security.check_invariant_coverage import validate_enforcing_tests

    mod = "tests/test_risk_acceptance_runtime_postgres.py"
    inv = [
        {
            "id": "INV-X",
            "enforced_by": [
                {
                    "test_nodeid": f"{mod}::test_runtime_role_is_the_production_shape",
                    "lane": "migrations-replay",
                }
            ],
        }
    ]
    other = "tests/test_offer_a_rls_postgres.py"
    wf = tmp_path / "ci.yml"
    wf.write_text(_workflow(f"{mod} {other}", other), encoding="utf-8")
    with pytest.raises(SystemExit, match="PostgreSQL 18 step"):
        validate_enforcing_tests(inv, wf)
    wf.write_text(_workflow(other, f"{mod} {other}"), encoding="utf-8")
    with pytest.raises(SystemExit, match="PostgreSQL 16 step"):
        validate_enforcing_tests(inv, wf)
    wf.write_text(_workflow(f"{mod} {other}"), encoding="utf-8")
    validate_enforcing_tests(inv, wf)


_MOD = "tests/test_risk_acceptance_runtime_postgres.py"
_OTHER = "tests/test_offer_a_rls_postgres.py"


def _steps(**pg18: object) -> list[dict[str, object]]:
    """PG16 and PG18 proof steps that both run _MOD; ``pg18`` overrides the
    PG18 step (``None`` values delete a key)."""
    steps: list[dict[str, object]] = [
        {"env": {"FG_EXPECT_PG_MAJOR": m}, "run": f"pytest -q {_MOD} {_OTHER}"}
        for m in ("16", "18")
    ]
    steps[1].update(pg18)
    steps[1] = {k: v for k, v in steps[1].items() if v is not None}
    return steps


@pytest.mark.parametrize(
    "steps, job_extra",
    [
        pytest.param(_steps()[:1], {}, id="whole-pg18-step-removed"),
        pytest.param(_steps(**{"if": "false"}), {}, id="step-if-false"),
        pytest.param(_steps(**{"if": "${{ false }}"}), {}, id="step-if-expr-false"),
        pytest.param(_steps(**{"continue-on-error": True}), {}, id="continue-on-error"),
        pytest.param(_steps(), {"if": "false"}, id="job-if-false"),
        pytest.param(
            _steps(run=f"pytest -q {_OTHER}  # {_MOD}"), {}, id="shell-comment-only"
        ),
        pytest.param(
            _steps(run=f"pytest -q {_OTHER} --ignore={_MOD}"), {}, id="ignore-eq"
        ),
        pytest.param(
            _steps(run=f"pytest -q {_OTHER} --deselect {_MOD}"), {}, id="deselect"
        ),
        pytest.param(
            _steps(run=f"echo {_MOD} && pytest -q {_OTHER}"), {}, id="echo-only"
        ),
    ],
)
def test_postgres_proof_step_cannot_be_removed_disabled_or_faked(
    tmp_path, steps, job_extra
):
    """PR #950 assurance: the per-major check used to discover majors from the
    steps present, so removing or disabling the whole PG18 step — or leaving
    the module only in a comment, ``echo`` or ``--ignore`` — passed."""
    import yaml

    from tools.testing.security.check_invariant_coverage import validate_enforcing_tests

    inv = [
        {
            "id": "INV-X",
            "enforced_by": [
                {
                    "test_nodeid": f"{_MOD}::test_runtime_role_is_the_production_shape",
                    "lane": "migrations-replay",
                }
            ],
        }
    ]
    wf = tmp_path / "ci.yml"
    wf.write_text(
        yaml.safe_dump({"jobs": {"replay": {**job_extra, "steps": steps}}}),
        encoding="utf-8",
    )
    # job-if-false disables both majors, so PostgreSQL 16 is reported first
    with pytest.raises(SystemExit, match="PostgreSQL 1[68]"):
        validate_enforcing_tests(inv, wf)


def test_postgres_proof_step_positive_controls(tmp_path):
    """The real shapes still pass: ``if: !cancelled()``, folded multi-line
    runs, pytest flags, a node id argument; a YAML comment is never membership."""
    import yaml

    from tools.testing.security.check_invariant_coverage import validate_enforcing_tests

    nodeid = f"{_MOD}::test_runtime_role_is_the_production_shape"
    inv = [
        {
            "id": "INV-X",
            "enforced_by": [{"test_nodeid": nodeid, "lane": "migrations-replay"}],
        }
    ]
    steps = _steps(
        **{
            "if": "${{ !cancelled() }}",
            "run": f"pytest -q -s\n{nodeid}\n--junitxml x.xml",
        }
    )
    wf = tmp_path / "ci.yml"
    wf.write_text(yaml.safe_dump({"jobs": {"r": {"steps": steps}}}), encoding="utf-8")
    validate_enforcing_tests(inv, wf)
    text = yaml.safe_dump({"jobs": {"r": {"steps": _steps(run=f"pytest -q {_OTHER}")}}})
    wf.write_text(text.replace("jobs:", f"# {_MOD}\njobs:"), encoding="utf-8")
    with pytest.raises(SystemExit, match="PostgreSQL 18 step"):
        validate_enforcing_tests(inv, wf)


def test_real_invariants_reference_existing_tests_in_the_real_workflow():
    from pathlib import Path

    import yaml

    from tools.testing.security.check_invariant_coverage import validate_enforcing_tests

    invariants = yaml.safe_load(
        Path("tools/testing/policy/invariants.yaml").read_text(encoding="utf-8")
    )
    validate_enforcing_tests(invariants, Path(".github/workflows/ci.yml"))


def _junit(path, cases):
    """cases: (classname, name, outcome) with outcome passed|skipped|failure."""
    import xml.etree.ElementTree as ET

    suite = ET.Element("testsuite")
    for classname, name, outcome in cases:
        case = ET.SubElement(suite, "testcase", classname=classname, name=name)
        if outcome != "passed":
            ET.SubElement(case, outcome)
    root = ET.Element("testsuites")
    root.append(suite)
    ET.ElementTree(root).write(path)
    return path


def _inv(tmp_path):
    import yaml

    inv = tmp_path / "inv.yaml"
    inv.write_text(
        yaml.safe_dump(
            [
                {
                    "id": "INV-X",
                    "enforced_by": [
                        {
                            "test_nodeid": "tests/test_a.py::test_one",
                            "lane": "migrations-replay",
                        },
                        {
                            "test_nodeid": "tests/test_b.py::test_two",
                            "lane": "migrations-replay",
                        },
                        {
                            "test_nodeid": "tests/tools/test_c.py::test_three",
                            "lane": "fg-fast",
                        },
                    ],
                }
            ]
        ),
        encoding="utf-8",
    )
    return inv


# the independent, unfiltered collection: test_two has two parametrized cases
_COLLECTED = [
    "tests/test_a.py::test_one",
    "tests/test_b.py::test_two[p1]",
    "tests/test_b.py::test_two[p2]",
]
_OK = [
    ("tests.test_a", "test_one", "passed"),
    ("tests.test_b", "test_two[p1]", "passed"),
    ("tests.test_b", "test_two[p2]", "passed"),
]


def test_pg_proof_junit_requires_every_enforcing_test_to_run_on_every_major(
    tmp_path,
):
    """FG-RISK-ACCEPTANCE-RLS-001 / 001B.1: a -k/-m filter, conftest hook or
    skip that drops a mandatory PostgreSQL proof case at run time fails, per
    major and per parametrized case."""
    from tools.ci.check_pg_proof_junit import failures

    inv = _inv(tmp_path)
    j16 = _junit(tmp_path / "16.xml", _OK)

    def check(pg18, **kw):
        return failures(
            inv,
            {"16": j16, "18": _junit(tmp_path / f"{uuid4()}.xml", pg18)},
            collected=kw.pop("collected", _COLLECTED),
            **kw,
        )

    assert check(_OK) == []
    cases = {
        "dropped-on-18": (_OK[:1], {"test_two[p1]", "test_two[p2]"}),
        "filtered-one-param": (_OK[:2], {"test_two[p2]"}),
        "skipped-param": (
            [*_OK[:2], ("tests.test_b", "test_two[p2]", "skipped")],
            {"test_two[p2] skipped"},
        ),
        "failed-param": (
            [*_OK[:2], ("tests.test_b", "test_two[p2]", "failure")],
            {"test_two[p2] failed"},
        ),
        "error-param": (
            [*_OK[:2], ("tests.test_b", "test_two[p2]", "error")],
            {"test_two[p2] failed"},
        ),
        "contradictory-duplicate": (
            [*_OK, ("tests.test_b", "test_two[p1]", "failure")],
            {"test_two[p1] failed"},
        ),
        "parameters-not-collapsed": (
            [*_OK[:1], ("tests.test_b", "test_two", "passed")],
            {"test_two[p1]", "test_two[p2]"},
        ),
        "similar-name": (
            [
                *_OK[:1],
                *[
                    ("tests.test_b", n, "passed")
                    for n in ("test_two_x[p1]", "test_two_x[p2]")
                ],
            ],
            {"test_two[p1]", "test_two[p2]"},
        ),
        "other-module": (
            [
                *_OK[:1],
                *[
                    ("tests.test_bb", n, "passed")
                    for n in ("test_two[p1]", "test_two[p2]")
                ],
            ],
            {"test_two[p1]", "test_two[p2]"},
        ),
    }
    for label, (pg18, expected) in cases.items():
        got = check(pg18)
        assert got and all(g.startswith("PostgreSQL 18: INV-X") for g in got), (
            label,
            got,
        )
        assert all(any(e in g for g in got) for e in expected), (label, got)
    assert check(_OK, collected=_COLLECTED + ["tests/test_b.py::test_two[p3]"]) != []
    # a registered test the independent collection does not contain
    got = check(_OK, collected=_COLLECTED[1:])
    assert any("tests/test_a.py::test_one is not collected" in g for g in got), got


def test_pg_proof_junit_refuses_missing_duplicate_unexpected_majors_and_bad_reports(
    tmp_path,
):
    from tools.ci.check_pg_proof_junit import failures, main

    inv = _inv(tmp_path)
    j = _junit(tmp_path / "ok.xml", _OK)
    run = lambda junits: failures(inv, junits, collected=_COLLECTED)  # noqa: E731
    assert run({"16": j}) == ["PostgreSQL 18: required major has no JUnit report"]
    assert "PostgreSQL 17: unexpected major" in run({"16": j, "17": j, "18": j})
    assert run({"16": j, "18": tmp_path / "absent.xml"}) == [
        f"PostgreSQL 18: no JUnit report at {tmp_path / 'absent.xml'}"
    ]
    (tmp_path / "bad.xml").write_text("<testsuites><testsuite>", encoding="utf-8")
    assert "malformed JUnit report" in run({"16": j, "18": tmp_path / "bad.xml"})[0]
    empty = _junit(tmp_path / "empty.xml", [])
    assert "empty JUnit report" in run({"16": j, "18": empty})[0]
    coll = tmp_path / "collection.txt"
    coll.write_text("\n".join(_COLLECTED) + "\n\n3 tests collected\n", encoding="utf-8")
    base = ["--invariants", str(inv), "--collection", str(coll)]
    assert main([*base, f"16={j}", f"18={j}"]) == 0
    with pytest.raises(SystemExit):
        main([*base, f"16={j}", f"16={j}", f"18={j}"])  # duplicate major
    assert main([*base, f"16={j}"]) == 1  # missing major
    assert main([*base, "--require-majors", "16", f"16={j}"]) == 0


def test_pg_proof_junit_resolves_class_based_node_ids_exactly(tmp_path):
    from tools.ci.check_pg_proof_junit import _nodeid

    assert (
        _nodeid("tests.tools.test_invariant_registry", "test_x[a]")
        == "tests/tools/test_invariant_registry.py::test_x[a]"
    )
    assert (
        _nodeid("tests.tools.test_invariant_registry.TestK", "test_x")
        == "tests/tools/test_invariant_registry.py::TestK::test_x"
    )


def test_pg_proof_junit_independent_collection_expands_the_real_registry():
    """The real registry: every migrations-replay entry is collected by an
    unfiltered collection of its module, including every parametrized case."""
    from pathlib import Path

    from tools.ci.check_pg_proof_junit import collect, expand, required_tests

    registered = required_tests(Path("tools/testing/policy/invariants.yaml"))
    modules = sorted({n.split("::")[0] for ids in registered.values() for n in ids})
    required, missing = expand(registered, collect(modules))
    assert missing == []
    cases = required["INV-RELEASE-TRUST-CONTINUITY-001"]
    assert any(
        c.startswith(
            "tests/test_release_trust_continuity_postgres.py::"
            "test_tampered_empty_authority_is_never_adopted["
        )
        for c in cases
    )


def test_pg_proof_junit_reads_the_real_registry():
    from pathlib import Path

    from tools.ci.check_pg_proof_junit import required_tests

    required = required_tests(Path("tools/testing/policy/invariants.yaml"))
    assert (
        "tests/test_risk_acceptance_rls_postgres.py::test_foreign_and_missing_parents_are_denied"
        in required["INV-RISK-ACCEPTANCE-RLS-001"]
    )
    assert all(n.startswith("tests/") for ids in required.values() for n in ids)


def test_pg_proof_junit_step_runs_on_both_majors_in_the_real_workflow():
    """Removing or narrowing the execution-proof step must not go unnoticed."""
    from pathlib import Path

    import yaml

    wf = yaml.safe_load(Path(".github/workflows/ci.yml").read_text(encoding="utf-8"))
    steps = [
        step
        for job in wf["jobs"].values()
        for step in job.get("steps") or []
        if "tools/ci/check_pg_proof_junit.py" in str(step.get("run", ""))
    ]
    assert len(steps) == 1, steps
    run = steps[0]["run"]
    assert "16=artifacts/ci/junit/" in run and "18=artifacts/ci/junit/" in run
    assert "!cancelled()" in str(steps[0].get("if", ""))
