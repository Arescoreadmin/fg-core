"""Adversarial tests for tools/ci/run_security_shards.py.

FG-CI-SECURITY-LANE-CAPACITY-001. A fake pytest (stdlib only) plays the
collector and the shard runner so every fail-closed guard is exercised in
milliseconds: missing shard, missing result, duplicate assignment, unexpected
ID, collection failure, unexpected skip, test failure, setup/teardown error,
malformed report, child failure, cancellation, partial execution, resource
selection failure and inventory drift.
"""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import textwrap
import time
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

import pytest

from tools.ci import run_security_shards as rss

ALLOWED_SKIP = "tests/security/test_p.py::test_skip[a-b]"

INVENTORY = [
    "tests/security/test_a.py::test_one",
    "tests/security/test_a.py::test_two[x::y-1.5]",
    "tests/security/test_a.py::TestK::test_three",
    "tests/security/test_b.py::test_one",
    "tests/security/test_b.py::test_two",
    "tests/security/test_c.py::TestK::TestInner::test_deep[p]",
    "tests/security/test_d.py::test_one",
    "tests/security/test_e.py::test_one",
    ALLOWED_SKIP,
]

FAKE_PYTEST = textwrap.dedent(
    r"""
    import json, os, re, sys, time

    spec = json.load(open(os.environ["FAKE_SPEC"]))
    argv = sys.argv[1:]
    shard = os.environ.get("FG_SECURITY_SHARD_INDEX")

    def key(nodeid):
        path, br, params = nodeid.partition("[")
        names = path.split("::")
        names[0] = re.sub(r"\.py$", "", names[0].replace("/", "."))
        names[-1] += br + params
        return ".".join(names[:-1]), names[-1]

    if "--collect-only" in argv:
        counter = spec["state_dir"] + "/collect_count"
        n = int(open(counter).read()) if os.path.exists(counter) else 0
        open(counter, "w").write(str(n + 1))
        if spec.get("collect_rc", 0):
            print("ERROR tests/security/test_a.py - ImportError")
            print("1 error in 0.1s")
            sys.exit(spec["collect_rc"])
        inv = spec["inventory"] if n == 0 else spec.get("inventory_after", spec["inventory"])
        for nodeid in inv:
            print(nodeid)
        print()
        print(f"{len(inv)} tests collected in 0.01s")
        sys.exit(0)

    if spec.get("pidfile_dir"):
        import signal as _signal

        def _term(signum, frame):
            open(os.path.join(spec["pidfile_dir"], f"shard-{shard}.term"), "w").write("1")
            sys.exit(143)

        _signal.signal(_signal.SIGTERM, _term)
        open(os.path.join(spec["pidfile_dir"], f"shard-{shard}.pid"), "w").write(str(os.getpid()))
    if spec.get("sleep"):
        time.sleep(spec["sleep"])

    junit = argv[argv.index("--junitxml") + 1]
    argfile = [a for a in argv if a.startswith("@")][0][1:]
    nodeids = [l for l in open(argfile).read().splitlines() if l]
    assert "--basetemp" in argv and os.environ["TMPDIR"].endswith("tmp")
    nodeids = [n for n in nodeids if n not in spec.get("omit", [])]
    nodeids += spec.get("extra", {}).get(shard, [])
    outcomes = spec.get("outcomes", {})
    cases, counts = [], {}
    for nodeid in nodeids:
        cls, name = key(nodeid)
        o = outcomes.get(nodeid, "passed")
        body = {
            "passed": "",
            "failed": '<failure message="assert 0">tb</failure>',
            "error_setup": '<error message="failed on setup with &quot;boom&quot;">tb</error>',
            "error_teardown": '<error message="failed on teardown with &quot;boom&quot;">tb</error>',
            "skipped": '<skipped type="pytest.skip" message="nope">x</skipped>',
            "xfailed": '<skipped type="pytest.xfail" message="known" />',
            "xpassed": "",
        }[o]
        cases.append(f'<testcase classname="{cls}" name="{name}" time="0.01">{body}</testcase>')
        word = {"error_setup": "errors", "error_teardown": "errors"}.get(o, o)
        if o == "error_teardown":
            counts["passed"] = counts.get("passed", 0) + 1
        counts[word] = counts.get(word, 0) + 1
    for nodeid in spec.get("duplicate", []):
        if nodeid in nodeids:
            cls, name = key(nodeid)
            cases.append(f'<testcase classname="{cls}" name="{name}" time="0.01"></testcase>')
    if shard not in spec.get("no_junit", []):
        if shard in spec.get("malformed_junit", []):
            open(junit, "w").write("<testsuites><testsuite>")
        else:
            open(junit, "w").write(
                '<?xml version="1.0"?><testsuites name="pytest tests"><testsuite name="pytest">'
                + "".join(cases) + "</testsuite></testsuites>"
            )
    if shard not in spec.get("no_summary", []):
        parts = [f"{v} {k}" for k, v in sorted(counts.items())]
        print(", ".join(parts) + " in 0.05s")
    rc = spec.get("rc", {}).get(shard)
    if rc is None:
        rc = 1 if any(o in ("failed", "error_setup", "error_teardown") for o in
                      (outcomes.get(n, "passed") for n in nodeids)) else 0
    if rc < 0:
        os.kill(os.getpid(), -rc)
    sys.exit(rc)
    """
)


def _resources(
    cpus: int = 4, mem_gib: float = 16.0, disk_gib: float = 50.0
) -> rss.Resources:
    return rss.Resources(
        affinity_cpus=cpus,
        cgroup_cpu_quota=None,
        cgroup_cpu_max_raw=None,
        mem_available_bytes=int(mem_gib * 2**30),
        cgroup_memory_max_bytes=None,
        cgroup_memory_current_bytes=None,
        cgroup_path="/test",
        tmp_path="/tmp",
        tmp_free_bytes=int(disk_gib * 2**30),
    )


@pytest.fixture
def harness(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    fake = tmp_path / "fake_pytest.py"
    fake.write_text(FAKE_PYTEST)
    state = tmp_path / "state"
    state.mkdir()
    monkeypatch.setattr(rss, "SKIP_ALLOWLIST", frozenset({ALLOWED_SKIP}))
    monkeypatch.setattr(rss, "probe_resources", lambda **_: _resources())
    base_spec: dict[str, Any] = {
        "inventory": INVENTORY,
        "state_dir": str(state),
        "outcomes": {ALLOWED_SKIP: "skipped"},
    }

    def run(
        spec_update: dict[str, Any] | None = None,
        shards: int = 3,
        extra_args: tuple[str, ...] = (),
    ) -> tuple[int, Path]:
        spec = json.loads(json.dumps(base_spec))
        for k, v in (spec_update or {}).items():
            if k == "outcomes":
                spec["outcomes"].update(v)
            else:
                spec[k] = v
        spec_path = tmp_path / "spec.json"
        spec_path.write_text(json.dumps(spec))
        monkeypatch.setenv("FAKE_SPEC", str(spec_path))
        (state / "collect_count").unlink(missing_ok=True)
        junit = tmp_path / "out" / "fg-security.xml"
        code = rss.main(
            [
                "--shards",
                str(shards),
                "--cwd",
                str(tmp_path),
                "--work-dir",
                "work",
                "--durations",
                "missing.json",
                "--tmp-dir",
                str(tmp_path),
                *extra_args,
                "--pytest-cmd",
                sys.executable,
                str(fake),
                "--",
                "--durations=25",
                "--junitxml",
                str(junit),
            ]
        )
        return code, junit

    return run


def _manifest(junit: Path) -> dict[str, Any]:
    return json.loads((junit.parent.parent / "work" / "manifest.json").read_text())


def _gate_text(junit: Path) -> str:
    return "\n".join(_manifest(junit)["gate_errors"])


# ---------------------------------------------------------------------------
# Positive path
# ---------------------------------------------------------------------------


def test_clean_run_passes_and_merges_in_canonical_order(harness) -> None:
    code, junit = harness()
    assert code == rss.EXIT_PASS, _gate_text(junit)
    root = ET.parse(junit).getroot()
    suite = root.find("testsuite")
    assert suite is not None
    assert (suite.get("tests"), suite.get("failures"), suite.get("errors")) == (
        str(len(INVENTORY)),
        "0",
        "0",
    )
    assert suite.get("skipped") == "1"
    got = [(t.get("classname"), t.get("name")) for t in root.iter("testcase")]
    assert got == [rss.junit_key(n) for n in INVENTORY]
    man = _manifest(junit)
    assert man["selected_shards"] == 3
    assert sum(s["tests"] for s in man["shards"]) == len(INVENTORY)
    assert man["inventory_sha256"] == rss.inventory_sha256(INVENTORY)


def test_single_shard_fallback_still_accounts(harness) -> None:
    code, junit = harness(shards=1)
    assert code == rss.EXIT_PASS, _gate_text(junit)


def test_stale_merged_junit_is_removed_before_running(harness, tmp_path: Path) -> None:
    junit = tmp_path / "out" / "fg-security.xml"
    junit.parent.mkdir(parents=True)
    junit.write_text("<testsuite tests='9999' failures='0' errors='0'/>")
    code, junit = harness({"collect_rc": 2})
    assert code == rss.EXIT_GATE_FAIL
    assert "9999" not in junit.read_text()


# ---------------------------------------------------------------------------
# Fail-closed cases (one per required failure class)
# ---------------------------------------------------------------------------


def test_missing_shard_report_fails(harness) -> None:
    code, junit = harness({"no_junit": ["1"]})
    assert code == rss.EXIT_GATE_FAIL
    text = _gate_text(junit)
    assert "shard 1: junit report missing" in text
    assert "missing result" in text


def test_missing_shard_outcome_in_accounting_fails(tmp_path: Path) -> None:
    parts, _ = rss.partition(INVENTORY, 2, {})
    junit = tmp_path / "j.xml"
    log = tmp_path / "l.log"
    _write_junit(junit, parts[0])
    log.write_text(f"{len(parts[0])} passed in 1s\n")
    acct = rss.account(
        INVENTORY,
        [rss.ShardOutcome(0, 0, junit, log, parts[0])],
        skip_allowlist=frozenset(),
    )
    assert any("node assigned to no shard" in e for e in acct.errors)
    assert any("missing result" in e for e in acct.errors)


def test_missing_test_result_fails(harness) -> None:
    code, junit = harness({"omit": [INVENTORY[3]]})
    assert code == rss.EXIT_GATE_FAIL
    assert f"missing result: {INVENTORY[3]}" in _gate_text(junit)


def test_duplicate_assignment_fails(tmp_path: Path) -> None:
    with pytest.raises(rss.GateError, match="duplicate assignment"):
        rss.validate_partition(INVENTORY, [INVENTORY, [INVENTORY[0]]])
    junit, log = tmp_path / "j.xml", tmp_path / "l.log"
    _write_junit(junit, INVENTORY)
    log.write_text(f"{len(INVENTORY)} passed in 1s\n")
    acct = rss.account(
        INVENTORY,
        [
            rss.ShardOutcome(0, 0, junit, log, INVENTORY),
            rss.ShardOutcome(1, 0, junit, log, [INVENTORY[0]]),
        ],
        skip_allowlist=frozenset(),
    )
    assert any("duplicate assignment" in e for e in acct.errors)


def test_duplicate_result_fails(harness) -> None:
    code, junit = harness({"duplicate": INVENTORY})
    assert code == rss.EXIT_GATE_FAIL
    assert "duplicate result for" in _gate_text(junit)


def test_unexpected_test_id_fails(harness) -> None:
    code, junit = harness({"extra": {"0": ["tests/security/test_zz.py::test_new"]}})
    assert code == rss.EXIT_GATE_FAIL
    assert "unexpected test ID ('tests.security.test_zz', 'test_new')" in _gate_text(
        junit
    )


def test_partition_outside_inventory_fails() -> None:
    with pytest.raises(rss.GateError, match="unexpected node"):
        rss.validate_partition(INVENTORY[:2], [INVENTORY[:3]])
    with pytest.raises(rss.GateError, match="misses"):
        rss.validate_partition(INVENTORY, [INVENTORY[:2]])


def test_collection_failure_fails(harness) -> None:
    code, junit = harness({"collect_rc": 2})
    assert code == rss.EXIT_GATE_FAIL
    assert "collection failed" in _gate_text(junit)
    suite = ET.parse(junit).getroot().find("testsuite")
    assert suite is not None and suite.get("errors") == "1"


@pytest.mark.parametrize(
    ("output", "rc", "match"),
    [
        ("a.py::t\n\n1 test collected in 0.1s", 2, "exited 2"),
        ("\n0 tests collected in 0.1s", 0, "empty inventory"),
        ("a.py::t\n\n2 tests collected in 0.1s", 0, "reported 2"),
        ("a.py::t\na.py::t\n\n2 tests collected in 0.1s", 0, "duplicate node"),
        ("not-a-node\n\n1 test collected in 0.1s", 0, "malformed node"),
        ("a.py::t\n\n1 test collected, 1 error in 0.1s", 0, "reported"),
        ("a.py::t\n\nwarnings summary", 0, "no .tests collected."),
        ("a.py::t", 0, "no terminator"),
    ],
)
def test_collect_output_parser_fails_closed(output: str, rc: int, match: str) -> None:
    with pytest.raises(rss.CollectionError, match=match):
        rss.parse_collect_output(output, rc)


def test_inventory_drift_between_collection_and_execution_fails(harness) -> None:
    code, junit = harness(
        {"inventory_after": INVENTORY + ["tests/security/test_f.py::t"]}
    )
    assert code == rss.EXIT_GATE_FAIL
    assert "inventory drift" in _gate_text(junit)


def test_unexpected_skip_fails(harness) -> None:
    code, junit = harness({"outcomes": {INVENTORY[0]: "skipped"}})
    assert code == rss.EXIT_GATE_FAIL
    assert f"unexpected skip: {INVENTORY[0]}" in _gate_text(junit)


def test_allowlisted_skip_that_runs_fails(harness) -> None:
    # Identity, not count: swapping which test skips keeps the count at 1.
    code, junit = harness(
        {"outcomes": {ALLOWED_SKIP: "passed", INVENTORY[1]: "skipped"}}
    )
    assert code == rss.EXIT_GATE_FAIL
    text = _gate_text(junit)
    assert "allowlisted skip did not skip" in text
    assert f"unexpected skip: {INVENTORY[1]}" in text


@pytest.mark.parametrize("outcome", ["xfailed", "xpassed"])
def test_unauthorized_xfail_and_xpass_fail(harness, outcome: str) -> None:
    code, junit = harness({"outcomes": {INVENTORY[2]: outcome}})
    assert code == rss.EXIT_GATE_FAIL
    assert outcome in _gate_text(junit)


def test_junit_xfail_is_rejected_even_if_summary_is_silent(tmp_path: Path) -> None:
    junit, log = tmp_path / "j.xml", tmp_path / "l.log"
    c, n = rss.junit_key(INVENTORY[0])
    junit.write_text(
        f'<testsuites><testsuite><testcase classname="{c}" name="{n}">'
        '<skipped type="pytest.xfail" message="known" /></testcase>'
        "</testsuite></testsuites>"
    )
    log.write_text("0 passed in 1s\n")
    acct = rss.account(
        INVENTORY[:1],
        [rss.ShardOutcome(0, 0, junit, log, INVENTORY[:1])],
        skip_allowlist=frozenset(),
    )
    assert f"unauthorized xfailed: {INVENTORY[0]}" in acct.errors


def test_test_failure_fails(harness) -> None:
    code, junit = harness({"outcomes": {INVENTORY[4]: "failed"}})
    assert code == rss.EXIT_GATE_FAIL
    text = _gate_text(junit)
    assert f"failed: {INVENTORY[4]}" in text
    assert "pytest exited 1" in text


@pytest.mark.parametrize("phase", ["error_setup", "error_teardown"])
def test_setup_and_teardown_errors_fail(harness, phase: str) -> None:
    code, junit = harness({"outcomes": {INVENTORY[5]: phase}})
    assert code == rss.EXIT_GATE_FAIL
    assert f"error: {INVENTORY[5]}" in _gate_text(junit)


def test_teardown_error_with_exit_zero_still_fails(harness) -> None:
    code, junit = harness(
        {"outcomes": {INVENTORY[5]: "error_teardown"}, "rc": {"0": 0, "1": 0, "2": 0}}
    )
    # Even if a broken child reported rc 0, the junit error is authoritative.
    assert code == rss.EXIT_GATE_FAIL


def test_malformed_report_fails(harness) -> None:
    code, junit = harness({"malformed_junit": ["2"]})
    assert code == rss.EXIT_GATE_FAIL
    assert "shard 2: junit report malformed" in _gate_text(junit)


def test_missing_summary_line_fails(harness) -> None:
    code, junit = harness({"no_summary": ["0"]})
    assert code == rss.EXIT_GATE_FAIL
    assert "shard 0: no pytest summary line" in _gate_text(junit)


@pytest.mark.parametrize("rc", [1, 3, -9])
def test_child_process_failure_fails_even_with_clean_junit(harness, rc: int) -> None:
    code, junit = harness({"rc": {"1": rc}})
    assert code == rss.EXIT_GATE_FAIL
    assert f"shard 1: pytest exited {rc}" in _gate_text(junit)


def test_result_from_another_shard_fails(tmp_path: Path) -> None:
    a, b = INVENTORY[0], INVENTORY[3]
    j0, l0 = tmp_path / "j0.xml", tmp_path / "l0.log"
    j1, l1 = tmp_path / "j1.xml", tmp_path / "l1.log"
    _write_junit(j0, [a, b])
    l0.write_text("2 passed in 1s\n")
    _write_junit(j1, [])
    l1.write_text("0 passed in 1s\n")
    acct = rss.account(
        [a, b],
        [rss.ShardOutcome(0, 0, j0, l0, [a]), rss.ShardOutcome(1, 0, j1, l1, [b])],
        skip_allowlist=frozenset(),
    )
    assert any("which belongs to another shard" in e for e in acct.errors)


def test_parent_process_loss_cancels(harness) -> None:
    code, junit = harness(extra_args=("--parent-pid", "999999999"))
    assert code == rss.EXIT_CANCELLED
    assert "partial run is never PASS" in _gate_text(junit)


def test_partial_execution_fails(tmp_path: Path) -> None:
    parts, _ = rss.partition(INVENTORY, 2, {})
    outs = []
    for i, part in enumerate(parts):
        junit, log = tmp_path / f"j{i}.xml", tmp_path / f"l{i}.log"
        _write_junit(junit, part[: len(part) // 2])
        log.write_text(f"{len(part) // 2} passed in 1s\n")
        outs.append(rss.ShardOutcome(i, None if i else 0, junit, log, part))
    acct = rss.account(INVENTORY, outs, skip_allowlist=frozenset())
    assert any("did not complete" in e for e in acct.errors)
    assert any("missing result" in e for e in acct.errors)


def test_resource_selection_failure_fails(harness, monkeypatch) -> None:
    monkeypatch.setattr(rss, "probe_resources", lambda **_: _resources(mem_gib=0.5))
    code, junit = harness()
    assert code == rss.EXIT_RESOURCES
    assert "resource selection failed" in _gate_text(junit)
    suite = ET.parse(junit).getroot().find("testsuite")
    assert suite is not None and suite.get("errors") == "1"


def test_resource_selection_is_bounded_and_deterministic() -> None:
    assert rss.select_concurrency(3, _resources(cpus=4))[0] == 3
    n, reason = rss.select_concurrency(3, _resources(cpus=3))
    assert n == 2 and "3 rejected (cpu" in reason
    n, reason = rss.select_concurrency(3, _resources(cpus=2))
    assert n == 1 and "2 rejected" in reason
    n, reason = rss.select_concurrency(3, _resources(cpus=32, mem_gib=5.0))
    assert n == 2 and "memory" in reason
    n, reason = rss.select_concurrency(3, _resources(cpus=32, disk_gib=1.5))
    assert n == 1 and "disk" in reason
    unknown = _resources()
    unknown.mem_available_bytes = None
    unknown.probe_errors.append("MemAvailable missing")
    n, reason = rss.select_concurrency(3, unknown)
    assert n == 1 and "unverifiable" in reason
    for bad in (0, -1, rss.MAX_SHARDS + 1):
        with pytest.raises(rss.ResourceSelectionError):
            rss.select_concurrency(bad, _resources())
    with pytest.raises(rss.ResourceSelectionError, match="not even 1"):
        rss.select_concurrency(3, _resources(disk_gib=0.5))


def test_probe_reads_cgroup_hierarchy(tmp_path: Path) -> None:
    proc = tmp_path / "proc"
    (proc / "self").mkdir(parents=True)
    (proc / "self" / "cgroup").write_text("0::/a/b\n")
    (proc / "meminfo").write_text("MemTotal: 100 kB\nMemAvailable:  8388608 kB\n")
    cg = tmp_path / "cg"
    (cg / "a" / "b").mkdir(parents=True)
    (cg / "a" / "b" / "memory.max").write_text("max\n")
    (cg / "a" / "cpu.max").write_text("200000 100000\n")
    (cg / "a" / "memory.max").write_text(str(4 * 2**30))
    (cg / "a" / "memory.current").write_text(str(1 * 2**30))
    res = rss.probe_resources(proc_root=proc, cgroup_root=cg, tmp_path=str(tmp_path))
    assert res.cgroup_cpu_quota == 2.0
    assert res.effective_cpus == 2.0
    assert res.effective_memory_bytes == 3 * 2**30
    assert res.mem_available_bytes == 8 * 2**30
    assert not res.probe_errors
    (proc / "meminfo").write_text("MemTotal: 100 kB\n")
    res = rss.probe_resources(proc_root=proc, cgroup_root=cg, tmp_path=str(tmp_path))
    assert any("MemAvailable" in e for e in res.probe_errors)


def test_work_dir_without_marker_is_refused(tmp_path: Path) -> None:
    (tmp_path / "keep.txt").write_text("user data")
    with pytest.raises(rss.GateError, match="refusing"):
        rss._prepare_work_dir(tmp_path)
    assert (tmp_path / "keep.txt").exists()


# ---------------------------------------------------------------------------
# Identity, partition and parsing details
# ---------------------------------------------------------------------------


def test_junit_key_matches_pytest_mangling() -> None:
    assert rss.junit_key("tests/security/test_a.py::test_two[x::y-1.5]") == (
        "tests.security.test_a",
        "test_two[x::y-1.5]",
    )
    assert rss.junit_key(
        "tests/security/test_c.py::TestK::TestInner::test_deep[p]"
    ) == (
        "tests.security.test_c.TestK.TestInner",
        "test_deep[p]",
    )


def test_junit_identity_collision_fails(tmp_path: Path) -> None:
    clash = ["a/b.py::t", "a.b.py::t"]
    junit, log = tmp_path / "j.xml", tmp_path / "l.log"
    _write_junit(junit, clash[:1])
    log.write_text("1 passed in 1s\n")
    acct = rss.account(
        clash, [rss.ShardOutcome(0, 0, junit, log, clash)], skip_allowlist=frozenset()
    )
    assert any("identity collision" in e for e in acct.errors)


def test_partition_is_deterministic_balanced_and_file_grouped() -> None:
    durations = {
        "tests/security/test_a.py": 30.0,
        "tests/security/test_b.py": 20.0,
        "tests/security/test_c.py": 10.0,
    }
    parts, loads = rss.partition(INVENTORY, 3, durations)
    again, _ = rss.partition(list(INVENTORY), 3, dict(reversed(durations.items())))
    assert parts == again
    owners: dict[str, set[int]] = {}
    for i, part in enumerate(parts):
        for nodeid in part:
            owners.setdefault(nodeid.split("::")[0], set()).add(i)
        assert part == [n for n in INVENTORY if n in part]  # canonical order
    assert all(len(v) == 1 for v in owners.values())
    assert sorted(loads) == [13.0, 20.0, 30.0]


def test_summary_parser() -> None:
    log = "....\n3 passed, 1 skipped, 2 warnings in 4.20s\n"
    assert rss.parse_summary(log) == {"passed": 3, "skipped": 1, "warnings": 2}
    assert rss.parse_summary("=== 1 failed, 1 error in 1.00s ===") == {
        "failed": 1,
        "errors": 1,
    }
    assert rss.parse_summary("no summary") is None


def test_summary_and_junit_pass_counts_must_agree(tmp_path: Path) -> None:
    junit, log = tmp_path / "j.xml", tmp_path / "l.log"
    _write_junit(junit, INVENTORY[:2])
    log.write_text("3 passed in 1s\n")
    acct = rss.account(
        INVENTORY[:2],
        [rss.ShardOutcome(0, 0, junit, log, INVENTORY[:2])],
        skip_allowlist=frozenset(),
    )
    assert any("summary passed=3" in e for e in acct.errors)


def test_junitxml_passthrough_validation(tmp_path: Path) -> None:
    base = ["--cwd", str(tmp_path), "--"]
    assert (
        rss.main([*base, "--junitxml", "a.xml", "--junitxml", "b.xml"])
        == rss.EXIT_USAGE
    )
    assert rss.main([*base, "--junitxml"]) == rss.EXIT_USAGE


# ---------------------------------------------------------------------------
# Cancellation (real subprocess, real signals)
# ---------------------------------------------------------------------------


def test_cancellation_kills_and_reaps_every_shard(tmp_path: Path) -> None:
    fake = tmp_path / "fake_pytest.py"
    fake.write_text(FAKE_PYTEST)
    pids = tmp_path / "pids"
    pids.mkdir()
    state = tmp_path / "state"
    state.mkdir()
    spec = tmp_path / "spec.json"
    spec.write_text(
        json.dumps(
            {
                "inventory": INVENTORY,
                "state_dir": str(state),
                "sleep": 120,
                "pidfile_dir": str(pids),
                "outcomes": {ALLOWED_SKIP: "skipped"},
            }
        )
    )
    repo = Path(rss.__file__).resolve().parents[2]
    junit = tmp_path / "out" / "fg-security.xml"
    env = {**os.environ, "FAKE_SPEC": str(spec), "PYTHONPATH": str(repo)}
    proc = subprocess.Popen(
        [
            sys.executable,
            str(repo / "tools/ci/run_security_shards.py"),
            "--shards",
            "2",
            "--cwd",
            str(tmp_path),
            "--work-dir",
            "work",
            "--durations",
            "missing.json",
            "--tmp-dir",
            str(tmp_path),
            "--pytest-cmd",
            sys.executable,
            str(fake),
            "--",
            "--junitxml",
            str(junit),
        ],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    )
    deadline = time.monotonic() + 60
    while len(list(pids.glob("*.pid"))) < 2 and time.monotonic() < deadline:
        if proc.poll() is not None:
            break
        time.sleep(0.1)
    shard_pids = [int(p.read_text()) for p in pids.glob("*.pid")]
    assert len(shard_pids) == 2, proc.communicate(timeout=30)[0].decode()
    proc.send_signal(signal.SIGTERM)
    out, _ = proc.communicate(timeout=60)
    assert proc.returncode == rss.EXIT_CANCELLED, out.decode()
    assert b"CANCELLING" in out
    for pid in shard_pids:
        assert not Path(f"/proc/{pid}").exists(), f"shard pid {pid} survived"
    # Graceful SIGTERM reached every shard before any SIGKILL.
    assert len(list(pids.glob("*.term"))) == 2
    suite = ET.parse(junit).getroot().find("testsuite")
    assert suite is not None and suite.get("errors") == "1"
    man = json.loads((tmp_path / "work" / "manifest.json").read_text())
    assert man["result"] == "FAIL"
    assert any("partial run is never PASS" in e for e in man["gate_errors"])


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _write_junit(path: Path, nodeids: list[str]) -> None:
    cases = "".join(
        f'<testcase classname="{c}" name="{n}" time="0.1" />'
        for c, n in (rss.junit_key(x) for x in nodeids)
    )
    path.write_text(f"<testsuites><testsuite>{cases}</testsuite></testsuites>")


def test_qualification_receipts_have_exact_outcomes_and_verified_hashes(
    harness,
) -> None:
    import hashlib

    code, junit = harness()
    assert code == rss.EXIT_PASS
    work = junit.parent.parent / "work"
    outcomes = json.loads((work / "outcomes.json").read_text())
    assert set(outcomes) == set(INVENTORY)
    assert outcomes == {
        n: "skipped" if n == ALLOWED_SKIP else "passed" for n in INVENTORY
    }
    assert (work / "executed.txt").read_text().splitlines() == sorted(INVENTORY)
    entries = (work / "SHA256SUMS").read_text().splitlines()
    paths = []
    for entry in entries:
        digest, name = entry.split("  ", 1)
        assert hashlib.sha256((work / name).read_bytes()).hexdigest() == digest
        paths.append(name)
    assert {"manifest.json", "inventory.txt", "executed.txt", "outcomes.json"} <= set(
        paths
    )
    for i in range(3):
        assert {
            f"shard-{i}/{n}" for n in ("nodeids.txt", "pytest.log", "junit.xml")
        } <= set(paths)


def test_reversed_file_order_keeps_membership_outcomes_and_within_file_order(
    harness,
) -> None:
    code, junit = harness()
    assert code == rss.EXIT_PASS
    work = junit.parent.parent / "work"
    before = json.loads((work / "outcomes.json").read_text())
    canonical = [
        (work / f"shard-{i}/nodeids.txt").read_text().splitlines() for i in range(3)
    ]
    code, junit = harness(extra_args=("--reverse-file-order",))
    assert code == rss.EXIT_PASS
    assert _manifest(junit)["file_order"] == "reversed"
    assert json.loads((work / "outcomes.json").read_text()) == before
    for i, original in enumerate(canonical):
        groups: dict[str, list[str]] = {}
        for node in original:
            groups.setdefault(node.split("::", 1)[0], []).append(node)
        expected = [node for group in reversed(list(groups.values())) for node in group]
        assert (work / f"shard-{i}/nodeids.txt").read_text().splitlines() == expected
