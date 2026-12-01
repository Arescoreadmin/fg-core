#!/usr/bin/env python3
"""Execution-based PostgreSQL proof membership (FG-RISK-ACCEPTANCE-RLS-001).

tools/testing/security/check_invariant_coverage.py proves statically that every
migrations-replay enforcing module is a pytest argument of an enabled PG16 and
PG18 step. It cannot see a -k/-m filter, a conftest collection hook or a skip
that silently drops a test at run time. This check reads the JUnit XML those
steps actually produced and requires every migrations-replay enforcing test of
the invariant registry to have executed and passed on every PostgreSQL major.

usage: check_pg_proof_junit.py [--invariants PATH] MAJOR=JUNIT.xml [...]
"""

from __future__ import annotations

import argparse
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

import yaml


def required_tests(invariants: Path) -> dict[str, set[str]]:
    """invariant id -> migrations-replay enforcing node ids."""
    out: dict[str, set[str]] = {}
    for inv in yaml.safe_load(invariants.read_text(encoding="utf-8")) or []:
        for entry in inv.get("enforced_by") or []:
            if entry.get("lane") == "migrations-replay":
                out.setdefault(str(inv.get("id")), set()).add(str(entry["test_nodeid"]))
    return out


def executed(junit: Path) -> dict[str, str]:
    """'tests/x.py::test_name' (parameters stripped) -> worst outcome seen."""
    rank = {"passed": 0, "skipped": 1, "failed": 2}
    seen: dict[str, str] = {}
    for case in ET.parse(junit).getroot().iter("testcase"):
        module = str(case.get("classname", "")).split("::")[0]
        nodeid = (
            f"{module.replace('.', '/')}.py::{str(case.get('name', '')).split('[')[0]}"
        )
        tags = {child.tag for child in case}
        outcome = (
            "failed"
            if tags & {"failure", "error"}
            else "skipped"
            if "skipped" in tags
            else "passed"
        )
        if rank[outcome] >= rank.get(seen.get(nodeid, "passed"), 0):
            seen[nodeid] = outcome
    return seen


def failures(invariants: Path, junits: dict[str, Path]) -> list[str]:
    found: list[str] = []
    required = required_tests(invariants)
    for major, junit in sorted(junits.items()):
        if not junit.is_file():
            found.append(f"PostgreSQL {major}: no JUnit report at {junit}")
            continue
        ran = executed(junit)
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
    parser.add_argument("reports", nargs="+", metavar="MAJOR=JUNIT")
    args = parser.parse_args(argv)
    junits: dict[str, Path] = {}
    for item in args.reports:
        major, _, path = item.partition("=")
        if not major or not path:
            parser.error(f"expected MAJOR=JUNIT, got {item!r}")
        junits[major] = Path(path)
    found = failures(Path(args.invariants), junits)
    for line in found:
        print(line)
    if found:
        print("PostgreSQL proof JUnit check: FAILED")
        return 1
    print(f"PostgreSQL proof JUnit check: OK ({', '.join(sorted(junits))})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
