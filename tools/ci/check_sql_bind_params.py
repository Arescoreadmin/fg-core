#!/usr/bin/env python3
"""Application SQL bind-parameter guard (FG-FA-SCAN-AUTH-PG-BIND-001).

Detects the two parameter-binding defects confirmed on PostgreSQL in raw SQL
passed to SQLAlchemy ``text()`` in ``api/`` and ``services/``:

* ``:name::type``. SQLAlchemy's bind regex does not treat a name followed by
  ``::`` as a parameter, so the literal ``:name`` reaches PostgreSQL
  (``SyntaxError at or near ":"``); on SQLite it is a syntax error too.
  Use ``CAST(:name AS type)``, and only where the column needs that type.
* ``:name IS [NOT] NULL`` without a cast. PostgreSQL cannot infer the type of
  a parameter used only in IS NULL (psycopg ``AmbiguousParameter``).
  Use ``CAST(:name AS type) IS NULL``.

Scope is deliberately narrow: only string constants that are SQL text handed
to ``text()``, resolved through import aliases (``from sqlalchemy import text
as _text``, ``sa.text``, ``sqlalchemy.text``) and through module-level string
names passed to it (``text(_SQL)``). Docstrings, comments, migrations and
PostgreSQL casts on columns or literals (``col::text``, ``'[]'::jsonb``) are
not matched. A static scan does not prove SQL correct; the PostgreSQL runtime
tests remain the authority.

Exit 0 when clean, 1 on findings (``file:line function: match``).
"""

from __future__ import annotations

import ast
import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
SCANNED_DIRS = ("api", "services")

# A bind parameter is ':' + identifier, not preceded by ':' or a word character
# (so 'col::uuid' and 'x::text' casts are never matched).
PARAM_CAST = re.compile(r"(?<![:\w]):([A-Za-z_]\w*)::([A-Za-z_]\w*)")
PARAM_IS_NULL = re.compile(r"(?<![:\w]):([A-Za-z_]\w*)\s+IS\s+(?:NOT\s+)?NULL\b", re.I)

RULES = (
    (
        "PARAM_CAST",
        PARAM_CAST,
        "use CAST(:{p} AS <type>) (SQLAlchemy does not bind ':{p}::')",
    ),
    (
        "UNTYPED_NULL_PARAM",
        PARAM_IS_NULL,
        "use CAST(:{p} AS <type>) IS NULL (PostgreSQL cannot infer the type)",
    ),
)


def _text_names(tree: ast.Module) -> tuple[set[str], set[str]]:
    """Local names bound to sqlalchemy.text, and module aliases of sqlalchemy."""
    names: set[str] = set()
    modules: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module in (
            "sqlalchemy",
            "sqlalchemy.sql",
            "sqlalchemy.sql.expression",
        ):
            for alias in node.names:
                if alias.name == "text":
                    names.add(alias.asname or "text")
        elif isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == "sqlalchemy":
                    modules.add(alias.asname or "sqlalchemy")
    return names, modules


def _is_text_call(node: ast.Call, names: set[str], modules: set[str]) -> bool:
    f = node.func
    if isinstance(f, ast.Name):
        return f.id in names
    return (
        isinstance(f, ast.Attribute)
        and f.attr == "text"
        and isinstance(f.value, ast.Name)
        and f.value.id in modules
    )


def _module_strings(tree: ast.Module) -> dict[str, list[ast.Constant]]:
    out: dict[str, list[ast.Constant]] = {}
    for node in tree.body:
        if isinstance(node, (ast.Assign, ast.AnnAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            consts = [
                c
                for c in ast.walk(node.value)  # type: ignore[arg-type]
                if isinstance(c, ast.Constant) and isinstance(c.value, str)
            ]
            for t in targets:
                if isinstance(t, ast.Name) and consts:
                    out[t.id] = consts
    return out


def _enclosing_functions(tree: ast.Module) -> dict[int, str]:
    """Line -> innermost enclosing function (ast.walk visits outer scopes first)."""
    spans: dict[int, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for ln in range(node.lineno, (node.end_lineno or node.lineno) + 1):
                spans[ln] = node.name
    return spans


def scan_source(source: str, rel: str) -> list[str]:
    try:
        tree = ast.parse(source, filename=rel)
    except SyntaxError as exc:
        return [f"{rel}: syntax error: {exc}"]
    names, modules = _text_names(tree)
    if not names and not modules:
        return []
    module_strings = _module_strings(tree)
    functions = _enclosing_functions(tree)
    findings: list[str] = []
    seen: set[tuple[int, str]] = set()
    for node in ast.walk(tree):
        if not (isinstance(node, ast.Call) and _is_text_call(node, names, modules)):
            continue
        constants: list[ast.Constant] = []
        for arg in node.args[:1]:
            if isinstance(arg, ast.Name) and arg.id in module_strings:
                constants.extend(module_strings[arg.id])
            else:
                constants.extend(
                    c
                    for c in ast.walk(arg)
                    if isinstance(c, ast.Constant) and isinstance(c.value, str)
                )
        for const in constants:
            if not isinstance(const.value, str):  # collected as str constants only
                continue
            for code, pattern, hint in RULES:
                for m in pattern.finditer(const.value):
                    key = (const.lineno, m.group(0))
                    if key in seen:
                        continue
                    seen.add(key)
                    fn = functions.get(node.lineno, "<module>")
                    findings.append(
                        f"{rel}:{const.lineno} {fn}: {code} {m.group(0)!r} — "
                        + hint.format(p=m.group(1))
                    )
    return findings


def run(root: Path = REPO) -> list[str]:
    findings: list[str] = []
    for d in SCANNED_DIRS:
        for path in sorted((root / d).rglob("*.py")):
            if "__pycache__" in path.parts:
                continue
            rel = str(path.relative_to(root))
            findings.extend(scan_source(path.read_text(encoding="utf-8"), rel))
    return findings


def main() -> int:
    findings = run()
    if findings:
        print("sql-bind-params: FAILED", file=sys.stderr)
        for f in findings:
            print(f"  {f}", file=sys.stderr)
        return 1
    print("sql-bind-params: OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
