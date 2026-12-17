#!/usr/bin/env python3
"""Fail-closed parallel shard coordinator for the fg-security pytest lane.

FG-CI-SECURITY-LANE-CAPACITY-001 (REPAIR, Option A). ``make fg-security-pytest``
used to run ``tests/security -m "not slow"`` in one pytest process. That
CPU-bound suite now outgrows the fg-required 2400 s lane cap on slow runners
while three of the runner's vCPUs sit idle. This coordinator runs the same
inventory as N process-isolated pytest shards on one machine and accepts the
result only if the sharded run is provably equivalent to a complete serial run.

Pipeline
--------
1. Resources: nproc/affinity, cgroup ``cpu.max`` and ``memory.max`` (every
   level from the leaf cgroup up), ``MemAvailable`` and the temp filesystem's
   free space are recorded. Concurrency is the largest of requested, then
   ``requested - 1`` ... ``1`` that fits all budgets (deterministic, bounded
   fallback). The choice and the reason are printed. Falling back never skips
   tests; it only changes how many processes run them.
2. Inventory: ``pytest --collect-only -q`` with the same root, marker, extra
   arguments and environment (including ``PYTEST_ADDOPTS`` quarantine
   deselects) as execution. Any collection error, empty inventory, duplicate
   or malformed node ID fails the gate.
3. Partition: node IDs are grouped by file (module-scoped fixtures and
   per-file shared state stay in one process) and files are packed by
   longest-processing-time-first using per-file durations, with a stable
   ``(-weight, path)`` order and lowest-index tie-break. Each shard runs its
   node IDs explicitly, in canonical collection order, via a pytest argument
   file. Duration weights affect balance only, never membership.
4. Execution: each shard runs in its own process group (own session) with its
   own ``--basetemp``, ``TMPDIR``, ``FG_STATE_DIR``, ``FG_SQLITE_PATH``,
   ``COVERAGE_FILE``, pytest cache dir, junit file and log file. All shards
   run to completion (no fail-fast, no retries). SIGTERM/SIGINT/SIGHUP, or the
   loss of the parent process, terminate then kill and reap every shard group.
5. Accounting (fail closed). PASS only if every shard exited 0, every junit
   file exists and parses, every expected node has exactly one terminal
   result, the executed set equals the expected set, no unexpected or
   duplicate IDs exist, the skipped set equals ``SKIP_ALLOWLIST`` by node ID,
   there are no xfail/xpass results, no failures or errors (setup, call or
   teardown), the pytest summary of every shard agrees with its junit, and a
   post-run re-collection matches the pre-run inventory.
6. The shard junit files are merged into one ``--junit`` file (the path the
   serial lane wrote) so downstream consumers are unchanged. A failed or
   cancelled run writes an extra ``<error>`` testcase so a partial merge can
   never read as clean.

``FG_SECURITY_SHARDS=1`` in the Makefile bypasses this tool and runs the
original single-process command unchanged.

Regenerating the duration table (balance input only)::

    python tools/ci/run_security_shards.py --write-durations-from-junit \
        path/to/fg-security.xml --durations tools/ci/fg_security_durations.json
"""

from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from types import FrameType
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]

DEFAULT_ROOT = "tests/security"
DEFAULT_MARKER = "not slow"
DEFAULT_DURATIONS = "tools/ci/fg_security_durations.json"
DEFAULT_WORK_DIR = "artifacts/ci/fg-security-shards"
WORK_DIR_MARKER = ".fg-security-shards"

# Skips are verified by node-ID identity, not by count. This compose file is
# not present in the repository, so the test skips by design.
SKIP_ALLOWLIST: frozenset[str] = frozenset(
    {
        "tests/security/test_plane_boundary_enforcement.py::"
        "test_direct_core_blocked_core_not_on_public_network"
        "[docker-compose.lockdown.yml-compose_path1]",
    }
)
# No xfail or xpass result is authorised in this lane.
XFAIL_ALLOWLIST: frozenset[str] = frozenset()

MAX_SHARDS = 8
# Budgets used for concurrency selection. Measured local peak RSS per shard is
# recorded in the manifest; these budgets are deliberately above it.
SHARD_MEMORY_BUDGET_BYTES = 1536 * 1024 * 1024
SHARD_DISK_BUDGET_BYTES = 1024 * 1024 * 1024
MEMORY_HEADROOM_FRACTION = 0.70
CPU_RESERVE = 1
FALLBACK_SECONDS_PER_TEST = 1.0
TERMINATE_GRACE_SECONDS = 10.0
POLL_SECONDS = 0.5
LOG_TAIL_LINES_ON_FAILURE = 150

EXIT_PASS = 0
EXIT_GATE_FAIL = 1
EXIT_USAGE = 2
EXIT_RESOURCES = 3
EXIT_CANCELLED = 4

_SUMMARY_RE = re.compile(r"^=*\s*(?P<body>\d+ [a-z]+.*?) in [0-9.]+s")
_SUMMARY_ITEM_RE = re.compile(r"(\d+) ([a-z]+)")
_COLLECTED_RE = re.compile(r"^(\d+)(?:/\d+)? tests? collected")


class GateError(Exception):
    """A fail-closed gate violation."""


class ResourceSelectionError(GateError):
    """Not even one shard fits the measured resources."""


class CollectionError(GateError):
    """Inventory collection failed or produced an unusable inventory."""


# ---------------------------------------------------------------------------
# Resources
# ---------------------------------------------------------------------------


@dataclass
class Resources:
    affinity_cpus: int | None
    cgroup_cpu_quota: float | None
    cgroup_cpu_max_raw: str | None
    mem_available_bytes: int | None
    cgroup_memory_max_bytes: int | None
    cgroup_memory_current_bytes: int | None
    cgroup_path: str | None
    tmp_path: str
    tmp_free_bytes: int | None
    probe_errors: list[str] = field(default_factory=list)

    @property
    def effective_cpus(self) -> float | None:
        values: list[float] = []
        if self.affinity_cpus is not None:
            values.append(float(self.affinity_cpus))
        if self.cgroup_cpu_quota is not None:
            values.append(self.cgroup_cpu_quota)
        return min(values) if values else None

    @property
    def effective_memory_bytes(self) -> int | None:
        values: list[int] = []
        if self.mem_available_bytes is not None:
            values.append(self.mem_available_bytes)
        if self.cgroup_memory_max_bytes is not None:
            current = self.cgroup_memory_current_bytes or 0
            values.append(max(0, self.cgroup_memory_max_bytes - current))
        return min(values) if values else None

    def as_dict(self) -> dict[str, Any]:
        return {
            "affinity_cpus": self.affinity_cpus,
            "cgroup_cpu_max": self.cgroup_cpu_max_raw,
            "cgroup_cpu_quota": self.cgroup_cpu_quota,
            "effective_cpus": self.effective_cpus,
            "mem_available_bytes": self.mem_available_bytes,
            "cgroup_memory_max_bytes": self.cgroup_memory_max_bytes,
            "cgroup_memory_current_bytes": self.cgroup_memory_current_bytes,
            "effective_memory_bytes": self.effective_memory_bytes,
            "cgroup_path": self.cgroup_path,
            "tmp_path": self.tmp_path,
            "tmp_free_bytes": self.tmp_free_bytes,
            "probe_errors": list(self.probe_errors),
        }


def _read_text(path: Path) -> str | None:
    try:
        return path.read_text(encoding="utf-8").strip()
    except OSError:
        return None


def _cgroup_dirs(proc_root: Path, cgroup_root: Path) -> tuple[str | None, list[Path]]:
    """Leaf-to-root cgroup v2 directories of this process."""
    raw = _read_text(proc_root / "self" / "cgroup")
    if raw is None:
        return None, []
    rel: str | None = None
    for line in raw.splitlines():
        if line.startswith("0::"):
            rel = line[3:]
            break
    if rel is None:
        return None, []
    dirs: list[Path] = []
    current = Path(rel)
    while True:
        dirs.append(cgroup_root / str(current).lstrip("/"))
        if current == current.parent:
            break
        current = current.parent
    return rel, dirs


def probe_resources(
    *,
    proc_root: Path = Path("/proc"),
    cgroup_root: Path = Path("/sys/fs/cgroup"),
    tmp_path: str | None = None,
) -> Resources:
    errors: list[str] = []
    try:
        affinity: int | None = len(os.sched_getaffinity(0))
    except (AttributeError, OSError):
        affinity = os.cpu_count()
        if affinity is None:
            errors.append("cpu count unavailable")

    rel, dirs = _cgroup_dirs(proc_root, cgroup_root)
    quota: float | None = None
    quota_raw: str | None = None
    mem_max: int | None = None
    mem_current: int | None = None
    for d in dirs:
        cpu_max = _read_text(d / "cpu.max")
        if cpu_max is not None:
            parts = cpu_max.split()
            if len(parts) == 2 and parts[0] != "max":
                try:
                    value = int(parts[0]) / int(parts[1])
                except (ValueError, ZeroDivisionError):
                    errors.append(f"malformed cpu.max at {d}: {cpu_max!r}")
                else:
                    if quota is None or value < quota:
                        quota, quota_raw = value, f"{cpu_max} ({d})"
            elif quota_raw is None:
                quota_raw = f"{cpu_max} ({d})"
        memory_max = _read_text(d / "memory.max")
        if memory_max is not None and memory_max != "max":
            try:
                value_b = int(memory_max)
            except ValueError:
                errors.append(f"malformed memory.max at {d}: {memory_max!r}")
            else:
                if mem_max is None or value_b < mem_max:
                    mem_max = value_b
                    cur = _read_text(d / "memory.current")
                    mem_current = int(cur) if cur and cur.isdigit() else None

    mem_available: int | None = None
    meminfo = _read_text(proc_root / "meminfo")
    if meminfo is None:
        errors.append("/proc/meminfo unreadable")
    else:
        for line in meminfo.splitlines():
            if line.startswith("MemAvailable:"):
                fields = line.split()
                if len(fields) >= 2 and fields[1].isdigit():
                    mem_available = int(fields[1]) * 1024
                break
        if mem_available is None:
            errors.append("MemAvailable missing or malformed in /proc/meminfo")

    tmp = tmp_path or os.environ.get("RUNNER_TEMP") or tempfile.gettempdir()
    try:
        tmp_free: int | None = shutil.disk_usage(tmp).free
    except OSError as exc:
        tmp_free = None
        errors.append(f"temp filesystem {tmp} unreadable: {exc}")

    return Resources(
        affinity_cpus=affinity,
        cgroup_cpu_quota=quota,
        cgroup_cpu_max_raw=quota_raw,
        mem_available_bytes=mem_available,
        cgroup_memory_max_bytes=mem_max,
        cgroup_memory_current_bytes=mem_current,
        cgroup_path=rel,
        tmp_path=tmp,
        tmp_free_bytes=tmp_free,
        probe_errors=errors,
    )


def _shard_fit(n: int, res: Resources) -> list[str]:
    """Reasons why ``n`` concurrent shards do not fit (empty list = fits)."""
    problems: list[str] = []
    cpus = res.effective_cpus
    if n > 1:
        if cpus is None:
            problems.append("cpu capacity unverifiable")
        elif cpus < n + CPU_RESERVE:
            problems.append(
                f"cpu: {n} shards need {n + CPU_RESERVE} cpus "
                f"(1 reserved), have {cpus:g}"
            )
    mem = res.effective_memory_bytes
    need_mem = n * SHARD_MEMORY_BUDGET_BYTES
    if mem is None:
        if n > 1:
            problems.append("memory unverifiable")
    elif need_mem > MEMORY_HEADROOM_FRACTION * mem:
        problems.append(
            f"memory: {n} x {SHARD_MEMORY_BUDGET_BYTES >> 20} MiB > "
            f"{int(MEMORY_HEADROOM_FRACTION * 100)}% of {mem >> 20} MiB available"
        )
    disk = res.tmp_free_bytes
    need_disk = n * SHARD_DISK_BUDGET_BYTES
    if disk is None:
        if n > 1:
            problems.append("temp filesystem free space unverifiable")
    elif need_disk > disk:
        problems.append(
            f"disk: {n} x {SHARD_DISK_BUDGET_BYTES >> 20} MiB > "
            f"{disk >> 20} MiB free on {res.tmp_path}"
        )
    return problems


def select_concurrency(requested: int, res: Resources) -> tuple[int, str]:
    """Largest shard count <= requested that fits; deterministic fallback."""
    if requested < 1 or requested > MAX_SHARDS:
        raise ResourceSelectionError(
            f"requested shard count {requested} outside 1..{MAX_SHARDS}"
        )
    rejected: list[str] = []
    for n in range(requested, 0, -1):
        problems = _shard_fit(n, res)
        if not problems:
            if n == requested:
                reason = f"requested {requested}; verified safe"
            else:
                reason = f"requested {requested}; fell back to {n}: " + "; ".join(
                    rejected
                )
            if res.probe_errors:
                reason += " (probe warnings: " + "; ".join(res.probe_errors) + ")"
            return n, reason
        rejected.append(f"{n} rejected ({', '.join(problems)})")
    raise ResourceSelectionError(
        "no safe concurrency, not even 1 shard: " + "; ".join(rejected)
    )


# ---------------------------------------------------------------------------
# Inventory and partition
# ---------------------------------------------------------------------------


def parse_collect_output(output: str, returncode: int) -> list[str]:
    """Node IDs from ``pytest --collect-only -q``; fail closed on anything odd."""
    if returncode != 0:
        raise CollectionError(
            f"collect-only exited {returncode}:\n" + _tail(output, 60)
        )
    lines = output.splitlines()
    nodeids: list[str] = []
    end = None
    for i, line in enumerate(lines):
        if not line.strip():
            end = i
            break
        nodeids.append(line.rstrip("\n"))
    if end is None:
        raise CollectionError("collect-only output has no terminator line")
    collected = None
    for line in lines[end:]:
        m = _COLLECTED_RE.match(line.strip())
        if m:
            if "error" in line:
                raise CollectionError("collect-only reported: " + line.strip())
            collected = int(m.group(1))
            break
    if collected is None:
        raise CollectionError("collect-only output has no 'tests collected' line")
    for nodeid in nodeids:
        if "::" not in nodeid or nodeid != nodeid.strip():
            raise CollectionError(f"malformed node ID in collection: {nodeid!r}")
    if not nodeids:
        raise CollectionError("collect-only produced an empty inventory")
    if len(nodeids) != collected:
        raise CollectionError(
            f"collect-only listed {len(nodeids)} node IDs but reported "
            f"{collected} collected"
        )
    if len(set(nodeids)) != len(nodeids):
        dupes = sorted({n for n in nodeids if nodeids.count(n) > 1})
        raise CollectionError(f"duplicate node IDs in collection: {dupes[:5]}")
    return nodeids


def junit_key(nodeid: str) -> tuple[str, str]:
    """(classname, name) that pytest's junitxml writes for ``nodeid``.

    Mirrors ``_pytest.junitxml.mangle_test_address``: only the part before the
    first ``[`` is split on ``::``, so parametrize IDs containing ``::`` or
    ``.`` stay intact.
    """
    path, bracket, params = nodeid.partition("[")
    names = path.split("::")
    names[0] = re.sub(r"\.py$", "", names[0].replace("/", "."))
    names[-1] += bracket + params
    return ".".join(names[:-1]), names[-1]


def inventory_sha256(nodeids: Iterable[str]) -> str:
    return hashlib.sha256("\n".join(sorted(nodeids)).encode()).hexdigest()


def load_durations(path: Path) -> tuple[dict[str, float], str | None]:
    """Per-file seconds. Problems degrade to count weights with a warning."""
    if not path.exists():
        return {}, f"duration table {path} missing; using count weights"
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return {}, f"duration table {path} unreadable ({exc}); using count weights"
    if not isinstance(raw, dict):
        return {}, f"duration table {path} is not an object; using count weights"
    out: dict[str, float] = {}
    for key, value in raw.items():
        if key.startswith("_"):
            continue
        if isinstance(value, (int, float)) and value >= 0:
            out[key] = float(value)
    return out, None


def partition(
    nodeids: Sequence[str], shards: int, durations: dict[str, float]
) -> tuple[list[list[str]], list[float]]:
    """Deterministic file-grouped LPT partition, canonical order within shards."""
    by_file: dict[str, list[str]] = {}
    for nodeid in nodeids:
        by_file.setdefault(nodeid.split("::", 1)[0], []).append(nodeid)
    weights = {
        f: durations.get(f, len(ids) * FALLBACK_SECONDS_PER_TEST)
        for f, ids in by_file.items()
    }
    loads = [0.0] * shards
    owner: dict[str, int] = {}
    for f in sorted(by_file, key=lambda name: (-weights[name], name)):
        target = min(range(shards), key=lambda i: (loads[i], i))
        owner[f] = target
        loads[target] += weights[f]
    result: list[list[str]] = [[] for _ in range(shards)]
    for nodeid in nodeids:
        result[owner[nodeid.split("::", 1)[0]]].append(nodeid)
    validate_partition(nodeids, result)
    return result, loads


def validate_partition(expected: Sequence[str], parts: Sequence[Sequence[str]]) -> None:
    seen: dict[str, int] = {}
    for idx, part in enumerate(parts):
        for nodeid in part:
            if nodeid in seen:
                raise GateError(
                    f"duplicate assignment: {nodeid} in shards {seen[nodeid]} and {idx}"
                )
            seen[nodeid] = idx
    missing = set(expected) - set(seen)
    extra = set(seen) - set(expected)
    if missing:
        raise GateError(
            f"partition misses {len(missing)} node(s): {sorted(missing)[:5]}"
        )
    if extra:
        raise GateError(
            f"partition has {len(extra)} unexpected node(s): {sorted(extra)[:5]}"
        )


# ---------------------------------------------------------------------------
# Accounting
# ---------------------------------------------------------------------------


@dataclass
class ShardOutcome:
    index: int
    returncode: int | None
    junit_path: Path
    log_path: Path
    expected: list[str]


@dataclass
class Accounting:
    errors: list[str]
    outcomes: dict[str, str]
    testcases: dict[str, ET.Element]
    counts: dict[str, int]

    @property
    def passed(self) -> bool:
        return not self.errors


def _classify(testcase: ET.Element) -> str:
    kinds = [child.tag for child in testcase]
    if "failure" in kinds:
        return "failed"
    if "error" in kinds:
        return "error"
    for child in testcase:
        if child.tag == "skipped":
            if child.get("type") == "pytest.xfail":
                return "xfailed"
            if "xfail-marked test passes unexpectedly" in (child.get("message") or ""):
                return "xpassed"
            return "skipped"
    return "passed"


def parse_summary(log_text: str) -> dict[str, int] | None:
    """Final pytest summary line counts, or None if absent."""
    for line in reversed(log_text.splitlines()):
        m = _SUMMARY_RE.match(line.strip())
        if m:
            counts: dict[str, int] = {}
            for num, word in _SUMMARY_ITEM_RE.findall(m.group("body")):
                word = {"error": "errors", "warning": "warnings"}.get(word, word)
                counts[word] = counts.get(word, 0) + int(num)
            return counts
    return None


def account(
    expected: Sequence[str],
    shards: Sequence[ShardOutcome],
    *,
    skip_allowlist: frozenset[str] | None = None,
    xfail_allowlist: frozenset[str] | None = None,
) -> Accounting:
    if skip_allowlist is None:
        skip_allowlist = SKIP_ALLOWLIST
    if xfail_allowlist is None:
        xfail_allowlist = XFAIL_ALLOWLIST
    errors: list[str] = []
    key_to_node: dict[tuple[str, str], str] = {}
    for nodeid in expected:
        key = junit_key(nodeid)
        if key in key_to_node:
            errors.append(
                f"junit identity collision: {nodeid} and {key_to_node[key]} "
                f"both map to {key}"
            )
        key_to_node[key] = nodeid

    outcomes: dict[str, str] = {}
    testcases: dict[str, ET.Element] = {}
    seen_count: dict[str, int] = {}
    assigned: dict[str, int] = {}
    for shard in shards:
        for nodeid in shard.expected:
            if nodeid in assigned:
                errors.append(
                    f"duplicate assignment: {nodeid} in shards "
                    f"{assigned[nodeid]} and {shard.index}"
                )
            assigned[nodeid] = shard.index
    for nodeid in expected:
        if nodeid not in assigned:
            errors.append(f"node assigned to no shard: {nodeid}")
    expected_set = set(expected)
    for nodeid in assigned:
        if nodeid not in expected_set:
            errors.append(f"shard assigned a node outside the inventory: {nodeid}")

    for shard in shards:
        tag = f"shard {shard.index}"
        if shard.returncode is None:
            errors.append(f"{tag}: did not complete")
        elif shard.returncode != 0:
            errors.append(f"{tag}: pytest exited {shard.returncode}")
        if not shard.junit_path.is_file():
            errors.append(f"{tag}: junit report missing ({shard.junit_path})")
            continue
        try:
            root = ET.parse(shard.junit_path).getroot()
        except (ET.ParseError, OSError) as exc:
            errors.append(f"{tag}: junit report malformed ({exc})")
            continue
        if root.tag not in ("testsuites", "testsuite"):
            errors.append(f"{tag}: junit root element is <{root.tag}>")
            continue
        shard_expected = set(shard.expected)
        shard_counts: dict[str, int] = {}
        for tc in root.iter("testcase"):
            key = (tc.get("classname") or "", tc.get("name") or "")
            matched = key_to_node.get(key)
            if matched is None:
                detail = "; ".join(f"{c.tag}: {c.get('message', '')}"[:200] for c in tc)
                errors.append(f"{tag}: unexpected test ID {key} {detail}".rstrip())
                continue
            if matched not in shard_expected:
                errors.append(f"{tag}: ran {matched}, which belongs to another shard")
            seen_count[matched] = seen_count.get(matched, 0) + 1
            outcome = _classify(tc)
            shard_counts[outcome] = shard_counts.get(outcome, 0) + 1
            if seen_count[matched] > 1:
                errors.append(f"{tag}: duplicate result for {matched}")
                if outcome == "passed":
                    continue
            outcomes[matched] = outcome
            testcases[matched] = tc
        if shard.log_path.is_file():
            summary = parse_summary(
                shard.log_path.read_text(encoding="utf-8", errors="replace")
            )
        else:
            summary = None
            errors.append(f"{tag}: log missing ({shard.log_path})")
        if summary is None:
            if shard.log_path.is_file():
                errors.append(f"{tag}: no pytest summary line in log")
        else:
            for word in ("xfailed", "xpassed"):
                if summary.get(word, 0) and not xfail_allowlist:
                    errors.append(f"{tag}: pytest reported {summary[word]} {word}")
            if summary.get("passed", 0) != shard_counts.get("passed", 0):
                errors.append(
                    f"{tag}: summary passed={summary.get('passed', 0)} but junit "
                    f"passed={shard_counts.get('passed', 0)}"
                )

    executed = set(outcomes)
    missing = [n for n in expected if n not in executed]
    for nodeid in missing[:20]:
        errors.append(f"missing result: {nodeid}")
    if len(missing) > 20:
        errors.append(f"... {len(missing) - 20} more missing results")

    counts: dict[str, int] = {}
    for nodeid in expected:
        if nodeid in outcomes:
            counts[outcomes[nodeid]] = counts.get(outcomes[nodeid], 0) + 1
    for nodeid in expected:
        result = outcomes.get(nodeid)
        if result in ("failed", "error"):
            errors.append(f"{result}: {nodeid}")
        elif result in ("xfailed", "xpassed") and nodeid not in xfail_allowlist:
            errors.append(f"unauthorized {result}: {nodeid}")
    skipped = {n for n, o in outcomes.items() if o == "skipped"}
    for nodeid in sorted(skipped - skip_allowlist):
        errors.append(f"unexpected skip: {nodeid}")
    for nodeid in sorted(skip_allowlist - skipped):
        errors.append(
            f"allowlisted skip did not skip (outcome={outcomes.get(nodeid)}): {nodeid}"
        )
    return Accounting(
        errors=errors, outcomes=outcomes, testcases=testcases, counts=counts
    )


def write_merged_junit(
    path: Path,
    expected: Sequence[str],
    acct: Accounting | None,
    *,
    wall_seconds: float,
    started_iso: str,
    gate_errors: Sequence[str],
) -> dict[str, int]:
    suite = ET.Element(
        "testsuite",
        name="pytest",
        timestamp=started_iso,
        hostname=socket.gethostname(),
        time=f"{wall_seconds:.3f}",
    )
    stats = {"tests": 0, "failures": 0, "errors": 0, "skipped": 0}
    if acct is not None:
        for nodeid in expected:
            tc = acct.testcases.get(nodeid)
            if tc is None:
                continue
            suite.append(tc)
            outcome = acct.outcomes[nodeid]
            stats["tests"] += 1
            if outcome == "failed":
                stats["failures"] += 1
            elif outcome == "error":
                stats["errors"] += 1
            elif outcome in ("skipped", "xfailed", "xpassed"):
                stats["skipped"] += 1
    if gate_errors:
        tc = ET.SubElement(
            suite, "testcase", classname="fg_security_shards", name="coordinator_gate"
        )
        err = ET.SubElement(
            tc, "error", message="fg-security shard coordinator gate failed"
        )
        err.text = "\n".join(gate_errors)
        stats["tests"] += 1
        stats["errors"] += 1
    for key, value in stats.items():
        suite.set(key, str(value))
    root = ET.Element("testsuites", name="pytest tests")
    root.append(suite)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    ET.ElementTree(root).write(tmp, encoding="utf-8", xml_declaration=True)
    os.replace(tmp, path)
    return stats


# ---------------------------------------------------------------------------
# Process management
# ---------------------------------------------------------------------------


class _Cancel:
    signum: int | None = None


def _on_signal(signum: int, _frame: FrameType | None) -> None:
    _Cancel.signum = signum


def _set_pdeathsig() -> None:  # pragma: no cover - runs in the forked child
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        libc.prctl(1, signal.SIGTERM, 0, 0, 0)  # PR_SET_PDEATHSIG
    except (OSError, AttributeError):
        pass


@dataclass
class Shard:
    index: int
    nodeids: list[str]
    art_dir: Path
    tmp_dir: Path
    weight: float
    proc: subprocess.Popen[bytes] | None = None
    started: float = 0.0
    ended: float | None = None
    returncode: int | None = None
    maxrss_kib: int = 0
    cpu_seconds: float = 0.0
    peak_group_rss_bytes: int = 0
    leftover_processes: int = 0

    @property
    def log_path(self) -> Path:
        return self.art_dir / "pytest.log"

    @property
    def junit_path(self) -> Path:
        return self.art_dir / "junit.xml"

    @property
    def nodeids_path(self) -> Path:
        return self.art_dir / "nodeids.txt"


def _group_rss(pgids: set[int], proc_root: Path = Path("/proc")) -> dict[int, int]:
    """Current RSS bytes per process group (best effort, /proc polling)."""
    page = os.sysconf("SC_PAGE_SIZE") if hasattr(os, "sysconf") else 4096
    totals: dict[int, int] = {}
    try:
        entries = os.listdir(proc_root)
    except OSError:
        return totals
    for name in entries:
        if not name.isdigit():
            continue
        try:
            stat = (proc_root / name / "stat").read_text()
        except OSError:
            continue
        fields = stat[stat.rfind(")") + 2 :].split()
        try:
            pgid = int(fields[2])
            rss_pages = int(fields[21])
        except (IndexError, ValueError):
            continue
        if pgid in pgids:
            totals[pgid] = totals.get(pgid, 0) + rss_pages * page
    return totals


def _reap(shard: Shard, block: bool) -> bool:
    assert shard.proc is not None
    if shard.returncode is not None:
        return True
    try:
        pid, status, usage = os.wait4(shard.proc.pid, 0 if block else os.WNOHANG)
    except ChildProcessError:
        shard.returncode = (
            shard.proc.returncode if shard.proc.returncode is not None else -1
        )
        shard.ended = time.monotonic()
        return True
    if pid == 0:
        return False
    shard.returncode = os.waitstatus_to_exitcode(status)
    shard.proc.returncode = shard.returncode
    shard.ended = time.monotonic()
    shard.maxrss_kib = int(usage.ru_maxrss)
    shard.cpu_seconds = float(usage.ru_utime + usage.ru_stime)
    # Anything still in the shard's group outlived pytest: record and kill it.
    survivors = _group_rss({shard.proc.pid})
    if survivors:
        shard.leftover_processes = 1
        try:
            os.killpg(shard.proc.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass
    return True


def _kill_groups(shards: Sequence[Shard], sig: int) -> None:
    for shard in shards:
        if shard.proc is None:
            continue
        try:
            os.killpg(shard.proc.pid, sig)
        except (ProcessLookupError, PermissionError):
            pass


def terminate_all(
    shards: Sequence[Shard], grace: float = TERMINATE_GRACE_SECONDS
) -> None:
    live = [s for s in shards if s.proc is not None and s.returncode is None]
    _kill_groups(live, signal.SIGTERM)
    deadline = time.monotonic() + grace
    while time.monotonic() < deadline and any(not _reap(s, False) for s in live):
        time.sleep(0.1)
    _kill_groups(shards, signal.SIGKILL)
    for shard in live:
        _reap(shard, True)


def _shard_env(base: dict[str, str], shard: Shard) -> dict[str, str]:
    env = dict(base)
    tmp = shard.tmp_dir
    env.update(
        {
            "TMPDIR": str(tmp / "tmp"),
            "FG_STATE_DIR": str(tmp / "state"),
            "FG_SQLITE_PATH": str(tmp / "fg-conftest.db"),
            "COVERAGE_FILE": str(tmp / ".coverage"),
            "FG_SECURITY_SHARD_INDEX": str(shard.index),
        }
    )
    return env


def run_shards(
    shards: list[Shard],
    pytest_cmd: Sequence[str],
    marker: str,
    extra: Sequence[str],
    base_env: dict[str, str],
    cwd: Path,
    *,
    parent_pid: int,
    poll: float = POLL_SECONDS,
) -> tuple[bool, dict[str, Any]]:
    """Run all shards to completion. Returns (cancelled, telemetry)."""
    peak_total = 0
    samples = 0
    for shard in shards:
        for sub in ("tmp", "state"):
            (shard.tmp_dir / sub).mkdir(parents=True, exist_ok=True)
        shard.art_dir.mkdir(parents=True, exist_ok=True)
        shard.nodeids_path.write_text("\n".join(shard.nodeids) + "\n", encoding="utf-8")
        cmd = [
            *pytest_cmd,
            "-q",
            "-m",
            marker,
            *extra,
            "--basetemp",
            str(shard.tmp_dir / "basetemp"),
            "-o",
            f"cache_dir={shard.tmp_dir / 'pytest-cache'}",
            "--junitxml",
            str(shard.junit_path),
            f"@{shard.nodeids_path}",
        ]
        (shard.art_dir / "command.json").write_text(
            json.dumps(cmd, indent=1), encoding="utf-8"
        )
        log = open(shard.log_path, "wb")  # noqa: SIM115 - closed below
        try:
            shard.proc = subprocess.Popen(
                cmd,
                cwd=cwd,
                env=_shard_env(base_env, shard),
                stdin=subprocess.DEVNULL,
                stdout=log,
                stderr=subprocess.STDOUT,
                start_new_session=True,
                preexec_fn=_set_pdeathsig if sys.platform == "linux" else None,
            )
        finally:
            log.close()
        shard.started = time.monotonic()
        print(
            f"[fg-security-shards] shard {shard.index}: pid {shard.proc.pid}, "
            f"{len(shard.nodeids)} tests, weight {shard.weight:.1f}s",
            flush=True,
        )

    cancelled = False
    cancel_reason = ""
    last_beat = time.monotonic()
    while any(s.returncode is None for s in shards):
        if _Cancel.signum is not None or os.getppid() != parent_pid:
            why = (
                f"signal {_Cancel.signum}"
                if _Cancel.signum is not None
                else "parent process exited"
            )
            print(
                f"[fg-security-shards] CANCELLING ({why}): terminating all shards",
                flush=True,
            )
            terminate_all(shards)
            cancelled = True
            cancel_reason = why
            break
        for shard in shards:
            _reap(shard, False)
        live = {
            s.proc.pid for s in shards if s.proc is not None and s.returncode is None
        }
        if live:
            groups = _group_rss(live)
            samples += 1
            peak_total = max(peak_total, sum(groups.values()))
            for shard in shards:
                if shard.proc is not None and shard.proc.pid in groups:
                    shard.peak_group_rss_bytes = max(
                        shard.peak_group_rss_bytes, groups[shard.proc.pid]
                    )
        if time.monotonic() - last_beat >= 60:
            last_beat = time.monotonic()
            running = [str(s.index) for s in shards if s.returncode is None]
            print(
                f"[fg-security-shards] running shards: {', '.join(running)}", flush=True
            )
        if any(s.returncode is None for s in shards):
            time.sleep(poll)
    return cancelled, {
        "peak_aggregate_rss_bytes": peak_total,
        "rss_samples": samples,
        "cancel_reason": cancel_reason,
    }


# ---------------------------------------------------------------------------
# Orchestration
# ---------------------------------------------------------------------------


def _tail(text: str, lines: int) -> str:
    return "\n".join(text.splitlines()[-lines:])


def collect(
    pytest_cmd: Sequence[str],
    root: str,
    marker: str,
    extra: Sequence[str],
    env: dict[str, str],
    cwd: Path,
    cache_dir: Path,
) -> list[str]:
    cmd = [
        *pytest_cmd,
        "--collect-only",
        "-q",
        "-m",
        marker,
        *extra,
        "-o",
        f"cache_dir={cache_dir}",
        root,
    ]
    proc = subprocess.run(
        cmd, cwd=cwd, env=env, capture_output=True, text=True, check=False
    )
    return parse_collect_output(proc.stdout + proc.stderr, proc.returncode)


def _prepare_work_dir(work_dir: Path) -> None:
    if work_dir.exists():
        if not (work_dir / WORK_DIR_MARKER).is_file():
            raise GateError(
                f"refusing to reuse {work_dir}: it exists without {WORK_DIR_MARKER}"
            )
        shutil.rmtree(work_dir)
    work_dir.mkdir(parents=True)
    (work_dir / WORK_DIR_MARKER).write_text("owned by run_security_shards.py\n")


def _fmt_mib(value: int | None) -> str:
    return "unknown" if value is None else f"{value / 1048576:.0f} MiB"


def run(args: argparse.Namespace, extra: list[str]) -> int:
    cwd = Path(args.cwd).resolve()
    pytest_cmd = (
        list(args.pytest_cmd) if args.pytest_cmd else [sys.executable, "-m", "pytest"]
    )
    junit_out = (cwd / args.junit).resolve()
    work_dir = (cwd / args.work_dir).resolve()
    started_wall = time.monotonic()
    started_iso = datetime.now(timezone.utc).isoformat()

    # A stale merged report must never survive a run that fails early.
    junit_out.unlink(missing_ok=True)
    _prepare_work_dir(work_dir)
    manifest: dict[str, Any] = {
        "tool": "tools/ci/run_security_shards.py",
        "started_utc": started_iso,
        "root": args.root,
        "marker": args.marker,
        "extra_args": extra,
        "pytest_addopts": os.environ.get("PYTEST_ADDOPTS", ""),
        "requested_shards": args.shards,
        "file_order": "reversed" if args.reverse_file_order else "canonical",
        "skip_allowlist": sorted(SKIP_ALLOWLIST),
    }
    manifest_path = work_dir / "manifest.json"
    gate_errors: list[str] = []
    acct: Accounting | None = None
    expected: list[str] = []
    shards: list[Shard] = []
    tmp_root: Path | None = None
    exit_code = EXIT_GATE_FAIL

    def finish(code: int) -> int:
        wall = time.monotonic() - started_wall
        stats = write_merged_junit(
            junit_out,
            expected,
            acct,
            wall_seconds=wall,
            started_iso=started_iso,
            gate_errors=gate_errors,
        )
        manifest.update(
            {
                "exit_code": code,
                "result": "PASS" if code == EXIT_PASS else "FAIL",
                "gate_errors": gate_errors,
                "merged_junit": str(junit_out),
                "merged_junit_stats": stats,
                "aggregate_wall_seconds": round(wall, 3),
            }
        )
        if acct is not None:
            # Exact node/outcome mapping, independent of execution order. Retain
            # failures as well as successes; accounting remains the authority.
            outcomes = dict(sorted(acct.outcomes.items()))
            outcome_bytes = (json.dumps(outcomes, indent=2) + "\n").encode()
            (work_dir / "outcomes.json").write_bytes(outcome_bytes)
            manifest["outcomes_sha256"] = hashlib.sha256(outcome_bytes).hexdigest()
            (work_dir / "executed.txt").write_text("\n".join(outcomes) + "\n")
        manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
        # Hash only qualification receipts, never temporary databases/state or
        # arbitrary environment values. SHA256SUMS itself is excluded.
        receipts = [
            manifest_path,
            *sorted(work_dir.glob("*.txt")),
            *sorted(work_dir.glob("outcomes.json")),
        ]
        for shard in shards:
            receipts.extend(sorted(shard.art_dir.glob("*")))
        sums = []
        for receipt in receipts:
            if receipt.is_file():
                sums.append(
                    hashlib.sha256(receipt.read_bytes()).hexdigest()
                    + "  "
                    + str(receipt.relative_to(work_dir))
                )
        (work_dir / "SHA256SUMS").write_text("\n".join(sums) + "\n")
        verdict = "PASS" if code == EXIT_PASS else "FAIL"
        print(
            f"[fg-security-shards] {verdict}: tests={stats['tests']} "
            f"failures={stats['failures']} errors={stats['errors']} "
            f"skipped={stats['skipped']} wall={wall:.1f}s manifest={manifest_path}",
            flush=True,
        )
        for err in gate_errors[:100]:
            print(f"[fg-security-shards]   gate: {err}", flush=True)
        if len(gate_errors) > 100:
            print(
                f"[fg-security-shards]   ... {len(gate_errors) - 100} more", flush=True
            )
        return code

    try:
        # 1. Resources and concurrency.
        res = probe_resources(tmp_path=args.tmp_dir)
        manifest["resources"] = res.as_dict()
        print(
            "[fg-security-shards] resources: "
            f"cpus(affinity)={res.affinity_cpus} cgroup cpu.max={res.cgroup_cpu_max_raw} "
            f"effective_cpus={res.effective_cpus} "
            f"MemAvailable={_fmt_mib(res.mem_available_bytes)} "
            f"cgroup memory.max={_fmt_mib(res.cgroup_memory_max_bytes)} "
            f"tmp={res.tmp_path} free={_fmt_mib(res.tmp_free_bytes)}",
            flush=True,
        )
        try:
            n, reason = select_concurrency(args.shards, res)
        except ResourceSelectionError as exc:
            gate_errors.append(f"resource selection failed: {exc}")
            return finish(EXIT_RESOURCES)
        manifest["selected_shards"] = n
        manifest["selection_reason"] = reason
        print(f"[fg-security-shards] concurrency: {n} shard(s) - {reason}", flush=True)

        base_env = dict(os.environ)
        tmp_root = Path(
            tempfile.mkdtemp(prefix="fg-security-shards-", dir=res.tmp_path)
        )

        # 2. Canonical inventory.
        t0 = time.monotonic()
        try:
            expected = collect(
                pytest_cmd,
                args.root,
                args.marker,
                extra,
                base_env,
                cwd,
                tmp_root / "collect-cache",
            )
        except CollectionError as exc:
            gate_errors.append(f"collection failed: {exc}")
            return finish(EXIT_GATE_FAIL)
        manifest["collection_seconds"] = round(time.monotonic() - t0, 3)
        manifest["inventory_count"] = len(expected)
        manifest["inventory_sha256"] = inventory_sha256(expected)
        (work_dir / "inventory.txt").write_text("\n".join(expected) + "\n")
        print(
            f"[fg-security-shards] inventory: {len(expected)} tests, "
            f"sha256={manifest['inventory_sha256']} "
            f"({manifest['collection_seconds']:.1f}s)",
            flush=True,
        )

        # 3. Partition.
        durations, warn = load_durations(cwd / args.durations)
        if warn:
            print(f"[fg-security-shards] WARNING: {warn}", flush=True)
            manifest["durations_warning"] = warn
        parts, loads = partition(expected, n, durations)
        if args.reverse_file_order:
            # Reverse whole file groups, retaining intra-file node order and
            # ownership. This qualifies order sensitivity without repartitioning.
            for i, part in enumerate(parts):
                groups: dict[str, list[str]] = {}
                for nodeid in part:
                    groups.setdefault(nodeid.split("::", 1)[0], []).append(nodeid)
                parts[i] = [
                    node for group in reversed(list(groups.values())) for node in group
                ]
        for i, (part, weight) in enumerate(zip(parts, loads, strict=True)):
            shards.append(
                Shard(
                    index=i,
                    nodeids=part,
                    art_dir=work_dir / f"shard-{i}",
                    tmp_dir=tmp_root / f"shard-{i}",
                    weight=weight,
                )
            )
        manifest["shards"] = [
            {
                "index": s.index,
                "tests": len(s.nodeids),
                "files": len({p.split("::", 1)[0] for p in s.nodeids}),
                "weight_seconds": round(s.weight, 1),
                "nodeids_sha256": inventory_sha256(s.nodeids),
            }
            for s in shards
        ]

        # 4. Execute.
        t_exec = time.monotonic()
        cancelled, telemetry = run_shards(
            shards,
            pytest_cmd,
            args.marker,
            extra,
            base_env,
            cwd,
            parent_pid=args.parent_pid if args.parent_pid else os.getppid(),
        )
        exec_wall = time.monotonic() - t_exec
        cpu_total = sum(s.cpu_seconds for s in shards)
        eff_cpus = res.effective_cpus or 1
        telemetry.update(
            {
                "execution_wall_seconds": round(exec_wall, 3),
                "children_cpu_seconds": round(cpu_total, 1),
                "cpu_utilization_of_effective_cpus": round(
                    cpu_total / (exec_wall * eff_cpus), 3
                )
                if exec_wall > 0
                else None,
                "parallel_speedup_cpu_over_wall": round(cpu_total / exec_wall, 2)
                if exec_wall > 0
                else None,
            }
        )
        manifest["telemetry"] = telemetry
        for s, rec in zip(shards, manifest["shards"], strict=True):
            rec.update(
                {
                    "returncode": s.returncode,
                    "wall_seconds": round((s.ended or time.monotonic()) - s.started, 3),
                    "maxrss_kib": s.maxrss_kib,
                    "peak_group_rss_bytes": s.peak_group_rss_bytes,
                    "cpu_seconds": round(s.cpu_seconds, 1),
                    "leftover_processes_killed": s.leftover_processes,
                }
            )
            print(
                f"[fg-security-shards] shard {s.index}: rc={s.returncode} "
                f"wall={rec['wall_seconds']:.1f}s maxrss={s.maxrss_kib // 1024} MiB "
                f"cpu={s.cpu_seconds:.0f}s tests={len(s.nodeids)}",
                flush=True,
            )
        print(
            f"[fg-security-shards] execution wall={exec_wall:.1f}s "
            f"peak aggregate RSS={telemetry['peak_aggregate_rss_bytes'] >> 20} MiB "
            f"cpu utilization={telemetry['cpu_utilization_of_effective_cpus']}",
            flush=True,
        )

        if cancelled:
            gate_errors.append(
                f"run cancelled ({telemetry['cancel_reason']}); "
                "a partial run is never PASS"
            )
            _print_tails(shards, LOG_TAIL_LINES_ON_FAILURE // 3)
            return finish(EXIT_CANCELLED)

        # 5. Accounting.
        t_post = time.monotonic()
        acct = account(
            expected,
            [
                ShardOutcome(s.index, s.returncode, s.junit_path, s.log_path, s.nodeids)
                for s in shards
            ],
        )
        gate_errors.extend(acct.errors)
        if not args.skip_recollect:
            try:
                again = collect(
                    pytest_cmd,
                    args.root,
                    args.marker,
                    extra,
                    base_env,
                    cwd,
                    tmp_root / "collect-cache-post",
                )
            except CollectionError as exc:
                gate_errors.append(f"post-run collection failed: {exc}")
            else:
                if inventory_sha256(again) != manifest["inventory_sha256"]:
                    gate_errors.append(
                        "inventory drift: post-run collection differs from the "
                        f"pre-run inventory (+{len(set(again) - set(expected))} "
                        f"-{len(set(expected) - set(again))})"
                    )
        manifest["outcome_counts"] = acct.counts
        manifest["post_processing_seconds"] = round(time.monotonic() - t_post, 3)
        for s in shards:
            if s.returncode == 0:
                print(f"----- shard {s.index} summary -----")
                print(_tail(s.log_path.read_text(errors="replace"), 3), flush=True)
        if gate_errors:
            _print_tails(
                [s for s in shards if s.returncode != 0] or shards,
                LOG_TAIL_LINES_ON_FAILURE,
            )
            return finish(EXIT_GATE_FAIL)
        exit_code = EXIT_PASS
        return finish(exit_code)
    except GateError as exc:
        gate_errors.append(str(exc))
        return finish(EXIT_GATE_FAIL)
    finally:
        if any(s.proc is not None and s.returncode is None for s in shards):
            terminate_all(shards)
        if tmp_root is not None and not args.keep_tmp:
            shutil.rmtree(tmp_root, ignore_errors=True)


def _print_tails(shards: Iterable[Shard], lines: int) -> None:
    for s in shards:
        print(f"----- shard {s.index} log tail ({s.log_path}) -----", flush=True)
        if s.log_path.is_file():
            print(_tail(s.log_path.read_text(errors="replace"), lines), flush=True)
        else:
            print("(no log)", flush=True)


# ---------------------------------------------------------------------------
# Duration table regeneration
# ---------------------------------------------------------------------------


def durations_from_junit(junit: Path, cwd: Path) -> dict[str, float]:
    root = ET.parse(junit).getroot()
    totals: dict[str, float] = {}
    for tc in root.iter("testcase"):
        parts = (tc.get("classname") or "").split(".")
        path = None
        for i in range(len(parts), 0, -1):
            candidate = "/".join(parts[:i]) + ".py"
            if (cwd / candidate).is_file():
                path = candidate
                break
        if path is None:
            continue
        totals[path] = totals.get(path, 0.0) + float(tc.get("time") or 0.0)
    return {k: round(v, 1) for k, v in sorted(totals.items())}


def write_durations(junit: Path, out: Path, cwd: Path) -> int:
    data: dict[str, Any] = {
        "_comment": (
            "Per-file fg-security CI seconds, used ONLY to balance shards in "
            "tools/ci/run_security_shards.py (never membership). Regenerate with "
            "run_security_shards.py --write-durations-from-junit <fg-security.xml>."
        ),
        "_source_sha256": hashlib.sha256(junit.read_bytes()).hexdigest(),
    }
    data.update(durations_from_junit(junit, cwd))
    out.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {len(data) - 2} file weights to {out}")
    return 0


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    p.add_argument("--shards", type=int, default=3)
    p.add_argument("--root", default=DEFAULT_ROOT)
    p.add_argument("--marker", default=DEFAULT_MARKER)
    p.add_argument("--junit", default="artifacts/ci/junit/fg-security.xml")
    p.add_argument("--work-dir", default=DEFAULT_WORK_DIR)
    p.add_argument("--durations", default=DEFAULT_DURATIONS)
    p.add_argument("--tmp-dir", default=None, help="temp filesystem for shard dirs")
    p.add_argument("--cwd", default=str(REPO_ROOT))
    p.add_argument(
        "--pytest-cmd",
        nargs="+",
        default=None,
        help="pytest invocation (default: this interpreter -m pytest)",
    )
    p.add_argument(
        "--reverse-file-order",
        action="store_true",
        help="qualify reversed file-group order without changing membership",
    )
    p.add_argument("--keep-tmp", action="store_true")
    p.add_argument("--skip-recollect", action="store_true", help=argparse.SUPPRESS)
    p.add_argument("--parent-pid", type=int, default=0, help=argparse.SUPPRESS)
    p.add_argument("--write-durations-from-junit", default=None)
    return p


def main(argv: Sequence[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    extra: list[str] = []
    if "--" in argv:
        split = argv.index("--")
        argv, extra = argv[:split], argv[split + 1 :]
    args = build_parser().parse_args(argv)
    # The pytest-style ``--junitxml PATH`` in the passthrough names the merged
    # report; each shard gets its own junit file instead.
    junit_from_extra: list[str] = []
    kept: list[str] = []
    i = 0
    while i < len(extra):
        if extra[i] in ("--junitxml", "--junit-xml") and i + 1 < len(extra):
            junit_from_extra.append(extra[i + 1])
            i += 2
            continue
        if extra[i].startswith(("--junitxml=", "--junit-xml=")):
            junit_from_extra.append(extra[i].split("=", 1)[1])
        elif extra[i] in ("--junitxml", "--junit-xml"):
            print("run_security_shards: --junitxml needs a path", file=sys.stderr)
            return EXIT_USAGE
        else:
            kept.append(extra[i])
        i += 1
    extra = kept
    if len(junit_from_extra) > 1:
        print("run_security_shards: --junitxml given more than once", file=sys.stderr)
        return EXIT_USAGE
    if junit_from_extra:
        args.junit = junit_from_extra[0]
    if args.write_durations_from_junit:
        return write_durations(
            Path(args.write_durations_from_junit), Path(args.durations), Path(args.cwd)
        )
    previous: dict[int, Any] = {}
    for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        previous[sig] = signal.signal(sig, _on_signal)
    _Cancel.signum = None
    try:
        return run(args, extra)
    finally:
        for signum, handler in previous.items():
            signal.signal(signum, handler if handler is not None else signal.SIG_DFL)


if __name__ == "__main__":
    raise SystemExit(main())
