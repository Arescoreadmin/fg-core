#!/usr/bin/env python3
from __future__ import annotations

import argparse
import ast
from pathlib import Path

import yaml


PROTECTED_PATH_PREFIXES = (
    "auth/",
    "db/",
    "migrations/",
    "security/",
    "planes/",
    "contracts/",
)


def _load_yaml(path: Path):
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def validate_critical_coverage(invariants: list[dict[str, object]]) -> None:
    for inv in invariants:
        if inv.get("severity") == "critical" and not inv.get("enforced_by"):
            raise SystemExit(
                f"critical invariant missing enforcing tests: {inv.get('id')}"
            )


def validate_path_mapping(
    changed_paths: list[str], mapping: dict[str, list[str]]
) -> None:
    for path in changed_paths:
        if path.startswith(PROTECTED_PATH_PREFIXES) and not any(
            path.startswith(k) or path == k for k in mapping
        ):
            raise SystemExit(f"protected path lacks invariant mapping: {path}")


def validate_route_prefix_registrations(
    changed_paths: list[str], mapping: dict[str, list[str]]
) -> None:
    for path in changed_paths:
        if not path.startswith("api/") or not path.endswith(".py"):
            continue
        f = Path(path)
        if not f.exists():
            continue
        text = f.read_text(encoding="utf-8", errors="replace")
        if "APIRouter(" in text and "prefix=" in text:
            if not any(path == k or path.startswith(k) for k in mapping):
                raise SystemExit(f"api route module lacks invariant mapping: {path}")


def _test_exists(nodeid: str) -> bool:
    """``path::test`` or ``path::Class::test`` resolves to a defined test."""
    parts = nodeid.split("::")
    path = Path(parts[0])
    if len(parts) < 2 or not path.is_file():
        return False
    try:
        scope: list[ast.stmt] = ast.parse(path.read_text(encoding="utf-8")).body
    except SyntaxError:
        return False
    for name in parts[1:]:
        name = name.split("[", 1)[0]  # parametrized id
        match = next(
            (
                n
                for n in scope
                if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
                and n.name == name
            ),
            None,
        )
        if match is None:
            return False
        scope = match.body if isinstance(match, ast.ClassDef) else []
    return True


def _postgres_steps(workflow: Path) -> dict[str, str]:
    """``FG_EXPECT_PG_MAJOR`` -> the ``run`` text of the workflow steps that
    pin that PostgreSQL major (the mandatory PG16 and PG18 proof steps)."""
    doc = (
        yaml.safe_load(workflow.read_text(encoding="utf-8"))
        if workflow.is_file()
        else None
    )
    out: dict[str, str] = {}
    jobs = doc.get("jobs") if isinstance(doc, dict) else None
    for job in (jobs or {}).values():
        for step in (job or {}).get("steps") or []:
            major = ((step or {}).get("env") or {}).get("FG_EXPECT_PG_MAJOR")
            if major is not None:
                out[str(major)] = out.get(str(major), "") + str(step.get("run") or "")
    return out


def validate_enforcing_tests(
    invariants: list[dict[str, object]], workflow: Path
) -> None:
    """Every enforcing test exists, and every migrations-replay test module is
    a member of the CI workflow (FG-OFFER-A-RLS-001: deleting an enforcing
    test, or dropping a PostgreSQL proof module from the mandatory steps, must
    not pass silently).

    FG-RISK-ACCEPTANCE-PG-BIND-001: membership is checked per PostgreSQL
    major — the module must run in every step that pins FG_EXPECT_PG_MAJOR —
    so dropping it from only the PG16 or only the PG18 step also fails."""
    steps = _postgres_steps(workflow)
    for inv in invariants:
        for entry in inv.get("enforced_by") or []:  # type: ignore[union-attr]
            nodeid = str(entry.get("test_nodeid", ""))  # type: ignore[union-attr]
            if not _test_exists(nodeid):
                raise SystemExit(
                    f"invariant {inv.get('id')}: enforcing test not found: {nodeid}"
                )
            if entry.get("lane") == "migrations-replay":  # type: ignore[union-attr]
                module = nodeid.split("::", 1)[0]
                if not steps:
                    raise SystemExit(
                        f"invariant {inv.get('id')}: {module} (lane migrations-replay)"
                        f" is not a member of {workflow}: no PostgreSQL proof step"
                    )
                for major, run in sorted(steps.items()):
                    if module not in run:
                        raise SystemExit(
                            f"invariant {inv.get('id')}: {module} (lane"
                            f" migrations-replay) is not a member of {workflow}"
                            f" (PostgreSQL {major} step)"
                        )


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--invariants", default="tools/testing/policy/invariants.yaml")
    parser.add_argument(
        "--path-map", default="tools/testing/policy/path_to_invariants.yaml"
    )
    parser.add_argument("--changed", nargs="*", default=[])
    parser.add_argument("--workflow", default=".github/workflows/ci.yml")
    args = parser.parse_args()

    invariants = _load_yaml(Path(args.invariants)) or []
    path_map = _load_yaml(Path(args.path_map)) or {}
    validate_critical_coverage(invariants)
    validate_enforcing_tests(invariants, Path(args.workflow))
    validate_path_mapping(args.changed, path_map)
    validate_route_prefix_registrations(args.changed, path_map)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
