#!/usr/bin/env python3
"""Execution-based PostgreSQL proof membership (FG-RISK-ACCEPTANCE-RLS-001,
exact-case enforcement FG-PRODUCTION-RELEASE-AUTHORITY-001B.1).

tools/testing/security/check_invariant_coverage.py proves statically that every
migrations-replay enforcing module is a pytest argument of an enabled PG16 and
PG18 step. It cannot see a -k/-m filter, a conftest collection hook or a skip
that silently drops a test at run time. This check reads the JUnit XML those
steps actually produced and requires every migrations-replay enforcing test
case of the invariant registry to have executed and passed on every required
PostgreSQL major.

Exact membership (001B.1):

* Expected cases come from an authority independent of the run being checked:
  the registry, expanded by a SEPARATE, unfiltered ``pytest --collect-only``
  of the enforcing modules (no -k/-m, PYTEST_ADDOPTS cleared). A registry
  entry naming a function requires every parametrized case of it; an entry
  naming a case (``test[x]``) requires exactly that case. A registered test
  that is not collected at all fails (stale registry).
* JUnit identities are resolved exactly (module file, class, name and
  parameters); nothing is collapsed, so distinct cases or modules never
  satisfy each other.
* Every required major must be given exactly once (default 16 and 18); a
  missing, duplicated or unexpected major fails. A missing, malformed or
  empty report fails.
* skipped / xfail / failed / error never count; when a case appears more than
  once in a report the worst outcome wins.

Residual (documented): a conftest collection hook that drops an item affects
the independent collection too; such hooks are source-controlled and the
static coverage check (check_invariant_coverage.py) still requires the
module in both steps.

usage: check_pg_proof_junit.py [--invariants PATH] [--require-majors 16,18]
                               [--collection FILE] MAJOR=JUNIT.xml [...]
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
RANK = {"passed": 0, "skipped": 1, "failed": 2}


class ProofError(Exception):
    pass


def required_tests(invariants: Path) -> dict[str, set[str]]:
    """invariant id -> migrations-replay enforcing node ids (as registered)."""
    out: dict[str, set[str]] = {}
    for inv in yaml.safe_load(invariants.read_text(encoding="utf-8")) or []:
        for entry in inv.get("enforced_by") or []:
            if entry.get("lane") == "migrations-replay":
                out.setdefault(str(inv.get("id")), set()).add(str(entry["test_nodeid"]))
    return out


def collect(modules: list[str]) -> list[str]:
    """An unfiltered collection of the enforcing modules, in its own process."""
    env = {k: v for k, v in os.environ.items() if k != "PYTEST_ADDOPTS"}
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "pytest",
            "--collect-only",
            "-q",
            "-p",
            "no:cacheprovider",
            *modules,
        ],
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
        timeout=600,
    )
    ids = parse_collection(proc.stdout)
    if proc.returncode not in (0, 5) or not ids:
        raise ProofError(f"independent collection failed (exit {proc.returncode})")
    return ids


def parse_collection(text: str) -> list[str]:
    return [line.strip() for line in text.splitlines() if "::" in line]


def expand(
    required: dict[str, set[str]], collected: list[str]
) -> tuple[dict[str, set[str]], list[str]]:
    """Registered ids -> exact required cases; also registered ids that the
    independent collection does not contain."""
    out: dict[str, set[str]] = {}
    missing: list[str] = []
    for inv, nodeids in required.items():
        for nodeid in nodeids:
            if "[" in nodeid:
                cases = {nodeid} if nodeid in collected else set()
            else:
                cases = {
                    c for c in collected if c == nodeid or c.startswith(nodeid + "[")
                }
            if not cases:
                missing.append(f"{inv}: registered test {nodeid} is not collected")
            out.setdefault(inv, set()).update(cases)
    return out, missing


def _nodeid(classname: str, name: str) -> str:
    """Exact pytest node id of a JUnit testcase: the longest dotted prefix of
    the classname that is a test module file; the rest are class names."""
    parts = classname.split(".")
    for i in range(len(parts), 0, -1):
        rel = "/".join(parts[:i]) + ".py"
        if (REPO_ROOT / rel).is_file():
            return "::".join([rel, *parts[i:], name])
    return "::".join(["/".join(parts) + ".py", name])


def executed(junit: Path) -> dict[str, str]:
    """exact node id -> worst outcome seen."""
    try:
        root = ET.parse(junit).getroot()
    except ET.ParseError as exc:
        raise ProofError(f"malformed JUnit report {junit}: {exc}") from None
    seen: dict[str, str] = {}
    cases = list(root.iter("testcase"))
    if not cases:
        raise ProofError(f"empty JUnit report {junit}")
    for case in cases:
        nodeid = _nodeid(str(case.get("classname", "")), str(case.get("name", "")))
        tags = {child.tag for child in case}
        outcome = (
            "failed"
            if tags & {"failure", "error"}
            else "skipped"
            if "skipped" in tags
            else "passed"
        )
        if RANK[outcome] >= RANK[seen.get(nodeid, "passed")]:
            seen[nodeid] = outcome
    return seen


def failures(
    invariants: Path,
    junits: dict[str, Path],
    *,
    collected: list[str] | None = None,
    require_majors: tuple[str, ...] = ("16", "18"),
) -> list[str]:
    found: list[str] = []
    for major in require_majors:
        if major not in junits:
            found.append(f"PostgreSQL {major}: required major has no JUnit report")
    for major in junits:
        if major not in require_majors:
            found.append(f"PostgreSQL {major}: unexpected major")
    registered = required_tests(invariants)
    if collected is None:
        modules = sorted({n.split("::")[0] for ids in registered.values() for n in ids})
        collected = collect(modules)
    required, missing = expand(registered, collected)
    found += missing
    for major, junit in sorted(junits.items()):
        if not junit.is_file():
            found.append(f"PostgreSQL {major}: no JUnit report at {junit}")
            continue
        try:
            ran = executed(junit)
        except ProofError as exc:
            found.append(f"PostgreSQL {major}: {exc}")
            continue
        for inv, nodeids in sorted(required.items()):
            for nodeid in sorted(nodeids):
                outcome = ran.get(nodeid)
                if outcome != "passed":
                    found.append(
                        f"PostgreSQL {major}: {inv} enforcing test {nodeid}"
                        f" {'did not run' if outcome is None else outcome}"
                    )
    return found


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--invariants", default="tools/testing/policy/invariants.yaml")
    parser.add_argument("--require-majors", default="16,18")
    parser.add_argument(
        "--collection",
        help="a prior unfiltered `pytest --collect-only -q` output (else collected here)",
    )
    parser.add_argument("reports", nargs="+", metavar="MAJOR=JUNIT")
    args = parser.parse_args(argv)
    junits: dict[str, Path] = {}
    for item in args.reports:
        major, _, path = item.partition("=")
        if not major or not path:
            parser.error(f"expected MAJOR=JUNIT, got {item!r}")
        if major in junits:
            parser.error(f"PostgreSQL major {major} given more than once")
        junits[major] = Path(path)
    majors = tuple(m.strip() for m in args.require_majors.split(",") if m.strip())
    try:
        collected = (
            parse_collection(Path(args.collection).read_text(encoding="utf-8"))
            if args.collection
            else None
        )
        found = failures(
            Path(args.invariants), junits, collected=collected, require_majors=majors
        )
    except ProofError as exc:
        found = [str(exc)]
    for line in found:
        print(line)
    if found:
        print("PostgreSQL proof JUnit check: FAILED")
        return 1
    print(f"PostgreSQL proof JUnit check: OK ({', '.join(sorted(junits))})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
