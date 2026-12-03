#!/usr/bin/env python3
"""Exact execution proof for a single-target PostgreSQL lane (FG-RELEASE-GATE-REPAIR-001).

The release gate's db-postgres-test lane runs `tests/postgres` against the
release verification database. Required membership is established
independently of the run: an unfiltered `pytest --collect-only` of the lane's
modules (tools/ci/check_pg_proof_junit.collect). The JUnit report must then
show every collected case exactly as passed. Zero executed cases, a missing
case, a skipped case, a failed or erroring case, or a malformed/empty report
all fail. Reuses the canonical PG16/PG18 proof checker's collection and JUnit
parsing; that checker and its dual-major membership are unchanged.

Usage: check_pg_lane_junit.py --junit REPORT MODULE [MODULE ...]
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from tools.ci.check_pg_proof_junit import ProofError, collect, executed  # noqa: E402


def lane_failures(collected: list[str], junit: Path) -> list[str]:
    if not collected:
        return ["no PostgreSQL lane case was collected"]
    found: list[str] = []
    try:
        seen = executed(junit)
    except ProofError as exc:
        return [str(exc)]
    passed = 0
    for nodeid in collected:
        outcome = seen.get(nodeid)
        if outcome is None:
            found.append(f"{nodeid}: required case did not execute")
        elif outcome != "passed":
            found.append(f"{nodeid}: {outcome}")
        else:
            passed += 1
    for nodeid in sorted(set(seen) - set(collected)):
        found.append(f"{nodeid}: executed but not in the independent collection")
    if passed == 0:
        found.append("zero PostgreSQL lane cases passed")
    return found


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--junit", type=Path, required=True)
    ap.add_argument("modules", nargs="+")
    args = ap.parse_args(argv)
    try:
        collected = collect(args.modules)
    except ProofError as exc:
        print(f"PostgreSQL lane proof: FAILED\n - {exc}")
        return 1
    problems = lane_failures(collected, args.junit)
    if problems:
        print("PostgreSQL lane proof: FAILED")
        for p in problems:
            print(f" - {p}")
        return 1
    print(f"PostgreSQL lane proof: OK ({len(collected)} required cases passed)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
