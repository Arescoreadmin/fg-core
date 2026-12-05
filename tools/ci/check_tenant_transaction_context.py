#!/usr/bin/env python3
"""FG-C1-PG-RUNTIME-INTEGRITY-001 (C1-GAP-0029): tenant context survives
transaction boundaries in Field Assessment request handling.

This subsystem is NOT standalone. It is a tenant-scoped component of the Field Assessment Engagement Substrate.

PostgreSQL's RLS tenant setting (``app.tenant_id``) is transaction-local:
``COMMIT`` and ``ROLLBACK`` clear it, so a later statement on the same
session (explicit refresh or query, or the lazy reload of an attribute the
commit expired) runs without a tenant and forced RLS hides the row. Fifteen
Field Assessment write routes committed and then answered HTTP 500 that way.

The repair binds the request session for its lifetime
(``_resolve_caller_tenant`` -> ``_bind_request_session_tenant`` ->
``api.db.bind_tenant_session``). This structural check keeps it that way. It
is a bounded AST analysis of the scoped modules, not a proof of arbitrary
transaction correctness; the PostgreSQL runtime tests
(tests/test_pg_runtime_integrity_postgres.py) are the behavioural proof.

Rules (per function, statements in source order):
  TTC001  ``<s>.commit()``/``<s>.rollback()`` followed by database access on
          ``<s>`` (refresh, query, execute, get, scalar(s), flush, add, merge,
          delete) with no tenant re-bind of ``<s>`` in between, unless ``<s>``
          is bound for its lifetime: ``bind_tenant_session(<s>, ...)`` earlier,
          or ``<s>`` is the request session (a parameter defaulting to
          ``Depends(auth_ctx_db_session)``) and ``_resolve_caller_tenant`` ran
          earlier.
  TTC002  a route handler commits its request session without having called
          ``_resolve_caller_tenant`` first (attributes expired by the commit
          would reload without a tenant).
  TTC003  a tenant binding (``set_tenant_context``, ``bind_tenant_session``,
          ``_bind_request_session_tenant``) whose tenant argument is derived
          from client input (request headers, query or path parameters,
          cookies, a request body, or a ``tenant_id`` attribute of a
          body/payload object).
  TTC004  the canonical resolver no longer binds the request session
          (``_resolve_caller_tenant`` must call ``_bind_request_session_tenant``
          and that must call ``bind_tenant_session``).

Client input (TTC003) is: request headers, query/path parameters and
cookies; ``.json()``; any expression over a body-like name (``body``,
``payload``, ``data``, ``req_body``, ``request_body``); and a route's own
parameters FastAPI fills from the request (no ``Depends``; ``Query``,
``Path``, ``Header``, ``Cookie``, ``Body``, ``Form``, ``File`` or a path/body
parameter), followed through up to three local assignments. Simple session
aliases (``s = db``, chained) are resolved before TTC001; a name re-assigned
to a new object (``db = SessionLocal()``) after a commit is a new session.

Known limits: calls are matched by name; aliases through containers or
attributes, sessions passed to helpers that commit, ``with db.begin():``
blocks, dynamic ``getattr`` access and commits inside other modules'
services are not tracked (the lifetime binding covers request sessions at
runtime, and the runtime tests cover the audited sites). It does not prove
arbitrary transaction correctness. No exclusion list: a finding is fixed,
not waived.

Exit 0 clean, 1 violations, 2 usage/parse error.
"""

from __future__ import annotations

import argparse
import ast
import sys
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_SCOPE = ("api/field_assessment.py", "api/engagement_portal.py")

TXN_END = {"commit", "rollback"}
DB_ACCESS = {
    "refresh",
    "query",
    "execute",
    "get",
    "scalar",
    "scalars",
    "flush",
    "add",
    "merge",
    "delete",
}
REBIND = {"set_tenant_context", "bind_tenant_session"}
LIFETIME_BIND = "bind_tenant_session"
RESOLVER = "_resolve_caller_tenant"
REQUEST_BINDER = "_bind_request_session_tenant"
REQUEST_SESSION_DEP = "auth_ctx_db_session"
ROUTE_DECORATORS = {"get", "post", "put", "patch", "delete", "api_route"}
CLIENT_INPUT_ATTRS = {"headers", "query_params", "path_params", "cookies"}
BODY_NAMES = {"body", "payload", "data", "req_body", "request_body"}
# FastAPI parameter sources that carry client input into a route.
CLIENT_PARAM_SOURCES = {"Query", "Path", "Header", "Cookie", "Body", "Form", "File"}
# Route parameters without a default that are framework objects, not input.
FRAMEWORK_ANNOTATIONS = {"Request", "BackgroundTasks", "Response", "WebSocket"}


@dataclass(frozen=True)
class Violation:
    path: str
    line: int
    rule: str
    function: str
    detail: str

    def render(self) -> str:
        return f"{self.path}:{self.line}: {self.rule} {self.function}: {self.detail}"


def _call_name(call: ast.Call) -> str | None:
    f = call.func
    if isinstance(f, ast.Name):
        return f.id
    if isinstance(f, ast.Attribute):
        return f.attr
    return None


def _receiver(call: ast.Call) -> str | None:
    f = call.func
    if isinstance(f, ast.Attribute) and isinstance(f.value, ast.Name):
        return f.value.id
    return None


def _first_arg_name(call: ast.Call) -> str | None:
    if call.args and isinstance(call.args[0], ast.Name):
        return call.args[0].id
    return None


def _ordered_calls(fn: ast.AST) -> list[ast.Call]:
    calls = []
    for node in ast.walk(fn):
        if node is fn:
            continue
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            continue
        if isinstance(node, ast.Call):
            calls.append(node)
    # Nested function bodies are analysed on their own.
    nested = {
        id(c)
        for n in ast.walk(fn)
        if n is not fn and isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
        for c in ast.walk(n)
    }
    calls = [c for c in calls if id(c) not in nested]
    calls.sort(key=lambda c: (c.lineno, c.col_offset))
    return calls


def _request_sessions(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> set[str]:
    out: set[str] = set()
    args = fn.args
    positional = args.posonlyargs + args.args
    defaults = [None] * (len(positional) - len(args.defaults)) + list(args.defaults)
    pairs = list(zip(positional, defaults)) + list(
        zip(args.kwonlyargs, args.kw_defaults)
    )
    for arg, default in pairs:
        if (
            isinstance(default, ast.Call)
            and _call_name(default) == "Depends"
            and default.args
            and isinstance(default.args[0], ast.Name)
            and default.args[0].id == REQUEST_SESSION_DEP
        ):
            out.add(arg.arg)
    return out


def _is_route(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    for dec in fn.decorator_list:
        if (
            isinstance(dec, ast.Call)
            and isinstance(dec.func, ast.Attribute)
            and dec.func.attr in ROUTE_DECORATORS
        ):
            return True
    return False


def _client_params(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> set[str]:
    """Route parameters FastAPI fills from the request (path, query, header,
    cookie, body): any parameter without ``Depends`` that is not a framework
    object. Non-route helpers receive their arguments from server code."""
    if not _is_route(fn):
        return set()
    out: set[str] = set()
    args = fn.args
    positional = args.posonlyargs + args.args
    defaults = [None] * (len(positional) - len(args.defaults)) + list(args.defaults)
    pairs = list(zip(positional, defaults)) + list(
        zip(args.kwonlyargs, args.kw_defaults)
    )
    for arg, default in pairs:
        if isinstance(default, ast.Call):
            if _call_name(default) in CLIENT_PARAM_SOURCES:
                out.add(arg.arg)
            continue
        annotation = ast.unparse(arg.annotation) if arg.annotation else ""
        if annotation.split(".")[-1] in FRAMEWORK_ANNOTATIONS or arg.arg == "self":
            continue
        out.add(arg.arg)
    return out


def _aliases(fn: ast.AST) -> dict[str, str]:
    """Simple name aliases (``s = db``), resolved to their root name."""
    direct: dict[str, str] = {}
    for node in ast.walk(fn):
        if (
            isinstance(node, ast.Assign)
            and len(node.targets) == 1
            and isinstance(node.targets[0], ast.Name)
            and isinstance(node.value, ast.Name)
        ):
            direct[node.targets[0].id] = node.value.id
    out: dict[str, str] = {}
    for name in direct:
        root, seen = name, set()
        while root in direct and root not in seen:
            seen.add(root)
            root = direct[root]
        out[name] = root
    return out


def _client_tainted(
    expr: ast.AST,
    assigns: dict[str, list[ast.AST]],
    depth: int = 0,
    client_names: frozenset[str] = frozenset(),
) -> bool:
    for node in ast.walk(expr):
        if isinstance(node, ast.Name) and (
            node.id in BODY_NAMES or node.id in client_names
        ):
            return True
        if isinstance(node, ast.Attribute):
            if node.attr in CLIENT_INPUT_ATTRS:
                return True
            if (
                node.attr == "tenant_id"
                and isinstance(node.value, ast.Name)
                and node.value.id in BODY_NAMES
            ):
                return True
        if isinstance(node, ast.Call) and _call_name(node) == "json":
            return True
        if isinstance(node, ast.Name) and depth < 3:
            for value in assigns.get(node.id, []):
                if _client_tainted(value, assigns, depth + 1, client_names):
                    return True
    return False


def _assignments(fn: ast.AST) -> dict[str, list[ast.AST]]:
    out: dict[str, list[ast.AST]] = {}
    for node in ast.walk(fn):
        if isinstance(node, ast.Assign):
            for tgt in node.targets:
                if isinstance(tgt, ast.Name):
                    out.setdefault(tgt.id, []).append(node.value)
        elif isinstance(node, (ast.AnnAssign, ast.AugAssign)) and isinstance(
            node.target, ast.Name
        ):
            if node.value is not None:
                out.setdefault(node.target.id, []).append(node.value)
    return out


def check_function(
    path: str,
    fn: ast.FunctionDef | ast.AsyncFunctionDef,
    *,
    resolver_binds: bool = True,
) -> list[Violation]:
    out: list[Violation] = []
    request_sessions = _request_sessions(fn)
    assigns = _assignments(fn)
    aliases = _aliases(fn)
    client_names = frozenset(_client_params(fn))
    # A name re-assigned to anything else (``db = SessionLocal()``) after a
    # commit names a different session from then on.
    rebound_at: dict[str, list[int]] = {}
    for node in ast.walk(fn):
        if isinstance(node, ast.Assign) and not isinstance(node.value, ast.Name):
            for tgt in node.targets:
                if isinstance(tgt, ast.Name):
                    rebound_at.setdefault(tgt.id, []).append(node.lineno)
    resolved = False
    lifetime: set[str] = set()
    ended: dict[str, tuple[str, int]] = {}
    committed_before_resolve: tuple[str, int] | None = None
    for call in _ordered_calls(fn):
        name = _call_name(call)
        recv = _receiver(call)
        recv = aliases.get(recv, recv) if recv is not None else None
        if name == RESOLVER:
            resolved = True
            if resolver_binds:  # only trusted while TTC004 holds
                lifetime |= request_sessions
                for s in request_sessions:
                    ended.pop(s, None)
        if name in REBIND or name == REQUEST_BINDER:
            tenant_arg = call.args[1] if len(call.args) > 1 else None
            if tenant_arg is None:
                for kw in call.keywords:
                    if kw.arg == "tenant_id":
                        tenant_arg = kw.value
            if tenant_arg is not None and _client_tainted(
                tenant_arg, assigns, client_names=client_names
            ):
                out.append(
                    Violation(
                        path,
                        call.lineno,
                        "TTC003",
                        fn.name,
                        f"{name} tenant argument is derived from client input",
                    )
                )
        if name in REBIND:
            target = _first_arg_name(call)
            target = aliases.get(target, target) if target is not None else None
            if target is not None:
                ended.pop(target, None)
                if name == LIFETIME_BIND:
                    lifetime.add(target)
            continue
        if recv is None:
            continue
        if name in TXN_END:
            if recv in request_sessions and not resolved and _is_route(fn):
                committed_before_resolve = committed_before_resolve or (
                    recv,
                    call.lineno,
                )
            if recv not in lifetime:
                ended[recv] = (name, call.lineno)
            continue
        if name in DB_ACCESS and recv in ended:
            what, line = ended.pop(recv)
            if any(line < a <= call.lineno for a in rebound_at.get(recv, [])):
                continue  # a new session object under the same name
            out.append(
                Violation(
                    path,
                    call.lineno,
                    "TTC001",
                    fn.name,
                    f"{recv}.{name}() after {recv}.{what}() at line {line}"
                    " without a tenant re-bind",
                )
            )
    if committed_before_resolve is not None:
        s, line = committed_before_resolve
        out.append(
            Violation(
                path,
                line,
                "TTC002",
                fn.name,
                f"route commits request session {s!r} before {RESOLVER}()",
            )
        )
    return out


def check_resolver(path: str, tree: ast.Module) -> list[Violation]:
    fns = {
        n.name: n
        for n in tree.body
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
    }
    if RESOLVER not in fns:
        return []
    out: list[Violation] = []

    def calls(fn: ast.AST) -> set[str | None]:
        return {_call_name(c) for c in ast.walk(fn) if isinstance(c, ast.Call)}

    if REQUEST_BINDER not in calls(fns[RESOLVER]):
        out.append(
            Violation(
                path,
                fns[RESOLVER].lineno,
                "TTC004",
                RESOLVER,
                f"does not call {REQUEST_BINDER}()",
            )
        )
    binder = fns.get(REQUEST_BINDER)
    if binder is None or LIFETIME_BIND not in calls(binder):
        out.append(
            Violation(
                path,
                (binder or fns[RESOLVER]).lineno,
                "TTC004",
                REQUEST_BINDER,
                f"missing or does not call {LIFETIME_BIND}()",
            )
        )
    return out


def check_source(path: str, source: str) -> list[Violation]:
    tree = ast.parse(source, filename=path)
    out = check_resolver(path, tree)
    resolver_binds = not out
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            out.extend(check_function(path, node, resolver_binds=resolver_binds))
    return sorted(out, key=lambda v: (v.path, v.line, v.rule))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("paths", nargs="*", default=list(DEFAULT_SCOPE))
    args = parser.parse_args(argv)
    violations: list[Violation] = []
    for rel in args.paths:
        p = Path(rel)
        p = p if p.is_absolute() else ROOT / p
        try:
            violations.extend(check_source(rel, p.read_text(encoding="utf-8")))
        except (OSError, SyntaxError) as exc:
            print(f"tenant-transaction-context: cannot analyse {rel}: {exc}")
            return 2
    for v in violations:
        print(v.render())
    if violations:
        print(f"tenant-transaction-context: {len(violations)} violation(s)")
        return 1
    print(f"tenant-transaction-context: OK ({len(args.paths)} module(s))")
    return 0


if __name__ == "__main__":
    sys.exit(main())
