#!/usr/bin/env python3
"""H13.5 Audit Coverage Validator — mandatory CI gate.

Exit codes:
  0 — all mutation routes are audited or have valid approved exceptions
  1 — coverage violation (unaudited route without valid exception)
  2 — configuration error (malformed exceptions registry or bad args)

Auto-discovers mutation routes via AST and checks each function body for a
direct call to one of the recognized audit functions. Routes without a direct
call must appear in the exceptions registry (tools/ci/audit_exceptions.yaml)
with a non-expired expiration_date and all required fields present.

Portal authority delegation
---------------------------
Routes in api/portal.py that delegate audit to portal_user_authority (pua)
are recognized as audited when they call pua.<delegate>() and the delegate
is verified — at parse time — to call the canonical _emit_audit() sink.
Verification fails closed: if any approved delegate loses its _emit_audit
call the gate exits 2 (configuration error), never silently passes the route.

FG-AUDIT-COVERAGE-REPAIR-001
----------------------------
* Reachability: an audit call counts only where it can run — not inside a
  nested function or lambda, not after an unconditional return/raise in the
  same block, not under a constant-false condition. ``audit_atomicity_svc``
  counts only through ``.emit``.
* Delegated service audit (DELEGATED_AUDIT_AUTHORITIES): a route calling
  ``<receiver>.<method>()`` counts as audited only when the receiver is
  imported from the authority module, the module binds it to an instance of
  the named class, and every hop of the declared audit path is a reachable
  call in that class. A broken path is a configuration error (exit 2); no
  name-based allowlist, no comment suppresses enforcement.
* Non-mutating POST/PUT/PATCH/DELETE routes are classified in the registry's
  ``non_mutating_routes`` with a named runtime test (which must exist) and are
  statically checked for write calls; a classified route that writes, an
  audited route, or a missing route fails the gate.
* Stale registry entries (route gone, or now audited) fail the gate (exit 1).
* Exceptions expiring within 30/14/7 days are reported and warned about;
  a warning never makes an expired exception pass.
"""

from __future__ import annotations

import ast
import json
import sys
from dataclasses import dataclass
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any, Iterator

import yaml  # PyYAML — already in dev deps

REPO = Path(__file__).resolve().parents[2]

AUDIT_FUNCTIONS = frozenset(
    {
        "emit_engagement_audit_event",
        "audit_atomicity_svc",
        "_c6_write_audit_event",
    }
)

MUTATION_METHODS = frozenset({"post", "put", "patch", "delete"})

SCANNED_FILES = [
    "api/field_assessment.py",
    "api/portal.py",
]

EXCEPTIONS_FILE = REPO / "tools" / "ci" / "audit_exceptions.yaml"
REPORT_FILE = REPO / "artifacts" / "audit_coverage_report.json"
EXCEPTION_REPORT_FILE = REPO / "artifacts" / "audit_exception_report.json"

# Optional debt-tracking fields — not required, but included in the exception report
# and flagged as missing so the debt picture stays visible every CI run.
EXCEPTION_DEBT_FIELDS = (
    "remediation_reference",
    "jira_ticket",
    "business_justification",
    "approval_date",
    "approved_by",
)

EXCEPTION_REQUIRED_FIELDS = frozenset(
    {
        "id",
        "function_name",
        "file",
        "reason",
        "owner",
        "expiration_date",
        "approval_reference",
    }
)

# ---------------------------------------------------------------------------
# Portal user authority — canonical delegated audit recognition
# ---------------------------------------------------------------------------

PORTAL_AUTHORITY_FILE = "api/portal_user_authority.py"
PORTAL_AUTHORITY_MODULE_ALIAS = "pua"
PORTAL_AUDIT_SINK = "_emit_audit"

# Explicitly approved delegates in portal_user_authority that are known to call
# _emit_audit(). Routes calling pua.<delegate>() count as audited ONLY when the
# delegate is in this set AND its implementation is verified at parse time.
# Adding a name here without the implementation having _emit_audit() → gate error 2.
PORTAL_AUTHORITY_APPROVED_DELEGATES: frozenset[str] = frozenset(
    {
        "find_or_create_portal_user",
        "create_invitation",
        "accept_invitation",
        "create_session",
        "revoke_session",
        "revoke_session_by_token",
        "validate_session",
    }
)


# ---------------------------------------------------------------------------
# Delegated service audit authorities (FG-AUDIT-COVERAGE-REPAIR-001)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class DelegatedAuditAuthority:
    """One canonical service method that audits inside the caller's transaction.

    ``path`` lists (method, callee) hops in ``cls``; each callee must be a
    reachable call in that method's body: ``self.<name>`` for a method of the
    same class, or a bare function/class name for the sink itself. The last
    hop is the sink. ``receiver`` is the module-level instance the route
    imports from ``module``.
    """

    receiver: str
    method: str
    module: str
    file: str
    cls: str
    path: tuple[tuple[str, str], ...]


DELEGATED_AUDIT_AUTHORITIES: tuple[DelegatedAuditAuthority, ...] = (
    # H14 governance decision ledger: record_decision() writes the
    # decision.<type> engagement audit event before the caller commits.
    DelegatedAuditAuthority(
        receiver="governance_decision_svc",
        method="record_decision_with_risk_acceptance",
        module="services.field_assessment.governance_decision_service",
        file="services/field_assessment/governance_decision_service.py",
        cls="GovernanceDecisionService",
        path=(
            ("record_decision_with_risk_acceptance", "self.record_decision"),
            ("record_decision", "emit_engagement_audit_event"),
        ),
    ),
    DelegatedAuditAuthority(
        receiver="governance_decision_svc",
        method="record_decision_with_exception",
        module="services.field_assessment.governance_decision_service",
        file="services/field_assessment/governance_decision_service.py",
        cls="GovernanceDecisionService",
        path=(
            ("record_decision_with_exception", "self.record_decision"),
            ("record_decision", "emit_engagement_audit_event"),
        ),
    ),
    # C7 portal grant authority: grant.used on session issuance and
    # session.revoked on revocation, into portal_grant_audit_events.
    DelegatedAuditAuthority(
        receiver="portal_grant_svc",
        method="authenticate",
        module="services.portal_grant_service",
        file="services/portal_grant_service.py",
        cls="PortalGrantService",
        path=(
            ("authenticate", "self._create_session"),
            ("_create_session", "self._audit"),
            ("_audit", "PortalGrantAuditEvent"),
        ),
    ),
    DelegatedAuditAuthority(
        receiver="portal_grant_svc",
        method="revoke_session",
        module="services.portal_grant_service",
        file="services/portal_grant_service.py",
        cls="PortalGrantService",
        path=(
            ("revoke_session", "self._audit"),
            ("_audit", "PortalGrantAuditEvent"),
        ),
    ),
)

# Calls a route classified as non-mutating must not make (statically).
NON_MUTATING_FORBIDDEN_ATTRS = frozenset(
    {
        "commit",
        "flush",
        "add",
        "add_all",
        "delete",
        "merge",
        "begin_nested",
        "bulk_save_objects",
        "bulk_insert_mappings",
        "bulk_update_mappings",
    }
)
NON_MUTATING_FORBIDDEN_NAMES = frozenset({"insert", "update", "delete"})
NON_MUTATING_REQUIRED_FIELDS = frozenset(
    {"id", "function_name", "file", "rationale", "owner", "verified_by"}
)
WARNING_HORIZONS_DAYS = (30, 14, 7)


# ---------------------------------------------------------------------------
# Canonical policy clock — host TZ cannot affect expiry decisions
# ---------------------------------------------------------------------------


def _policy_date() -> date:
    """Return the current UTC date. Host local timezone is never consulted."""
    return datetime.now(timezone.utc).date()


# ---------------------------------------------------------------------------
# AST helpers
# ---------------------------------------------------------------------------


def _iter_direct_scope(node: ast.AST) -> "Iterator[ast.AST]":
    """Yield AST nodes reachable from *node* without crossing nested scopes.

    Nested FunctionDef, AsyncFunctionDef, and Lambda are skipped entirely so
    that _emit_audit() calls inside a helper or dead nested function do not
    satisfy the sink-presence check for the outer delegate.
    """
    yield node
    for child in ast.iter_child_nodes(node):
        if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            continue
        yield from _iter_direct_scope(child)


def _is_constant_false(test: ast.expr) -> bool:
    return isinstance(test, ast.Constant) and not test.value


def _is_constant_true(test: ast.expr) -> bool:
    return isinstance(test, ast.Constant) and bool(test.value)


def _iter_reachable(node: ast.AST) -> "Iterator[ast.AST]":
    """Yield nodes of *node*'s own scope that can execute.

    Like _iter_direct_scope (nested functions, lambdas and classes are other
    scopes), and additionally: statements after an unconditional return /
    raise / continue / break in the same block, the body of a constant-false
    ``if``/``while`` and the ``else`` of a constant-true ``if`` are skipped.
    """
    yield node
    for field, value in ast.iter_fields(node):
        if isinstance(node, (ast.If, ast.While)) and field == "body":
            if _is_constant_false(node.test):
                continue
        if isinstance(node, ast.If) and field == "orelse":
            if _is_constant_true(node.test):
                continue
        children = value if isinstance(value, list) else [value]
        for child in children:
            if not isinstance(child, ast.AST):
                continue
            if (
                isinstance(
                    child,
                    (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef),
                )
                and child is not node
            ):
                continue
            yield from _iter_reachable(child)
            if isinstance(child, (ast.Return, ast.Raise, ast.Continue, ast.Break)):
                break


def _reachable_calls(func_node: ast.AST) -> "Iterator[ast.Call]":
    """Reachable calls in a function's body (decorators and defaults excluded)."""
    body_holder = ast.Module(body=list(getattr(func_node, "body", [])), type_ignores=[])
    for node in _iter_reachable(body_holder):
        if isinstance(node, ast.Call):
            yield node


def _has_audit_call(func_node: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    for node in _reachable_calls(func_node):
        func = node.func
        if isinstance(func, ast.Name) and func.id in AUDIT_FUNCTIONS:
            return True
        if isinstance(func, ast.Attribute):
            if func.attr in AUDIT_FUNCTIONS:
                return True
            if (
                isinstance(func.value, ast.Name)
                and func.value.id == "audit_atomicity_svc"
                and func.attr == "emit"
            ):
                return True
    return False


def _has_pua_delegate_call(
    func_node: ast.FunctionDef | ast.AsyncFunctionDef,
    verified_delegates: frozenset[str],
) -> bool:
    """Return True iff the function calls pua.<verified_delegate>().

    Both conditions must hold:
    - The method name is in verified_delegates (functions confirmed to call _emit_audit)
    - The receiver is the literal module alias 'pua' (import api.portal_user_authority as pua)

    Same-named methods on other objects are rejected.
    """
    for node in _reachable_calls(func_node):
        func = node.func
        if not isinstance(func, ast.Attribute):
            continue
        if func.attr not in verified_delegates:
            continue
        if (
            isinstance(func.value, ast.Name)
            and func.value.id == PORTAL_AUTHORITY_MODULE_ALIAS
        ):
            return True
    return False


def _verify_pua_delegates(
    authority_file: Path | None = None,
) -> list[str]:
    """Verify that every PORTAL_AUTHORITY_APPROVED_DELEGATE calls _emit_audit().

    Returns a list of error strings (empty list = all OK). Does NOT sys.exit —
    callers decide how to handle errors. Pass authority_file to override the
    default path (useful in tests).
    """
    path = authority_file or (REPO / PORTAL_AUTHORITY_FILE)
    if not path.exists():
        return [f"portal authority file not found: {path}"]

    src = path.read_text(encoding="utf-8")
    try:
        tree = ast.parse(src, filename=str(path))
    except SyntaxError as exc:
        return [f"syntax error in portal authority file: {exc}"]

    func_nodes: dict[str, ast.FunctionDef | ast.AsyncFunctionDef] = {}
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            func_nodes[node.name] = node

    errors: list[str] = []
    for delegate in sorted(PORTAL_AUTHORITY_APPROVED_DELEGATES):
        func_node = func_nodes.get(delegate)
        if func_node is None:
            errors.append(
                f"approved delegate '{delegate}' not found in {PORTAL_AUTHORITY_FILE}"
            )
            continue
        calls_sink = any(
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == PORTAL_AUDIT_SINK
            for node in _iter_direct_scope(func_node)
        )
        if not calls_sink:
            errors.append(
                f"approved delegate '{delegate}' does not call {PORTAL_AUDIT_SINK}() "
                f"— canonical audit sink bypassed; update PORTAL_AUTHORITY_APPROVED_DELEGATES "
                f"or restore the audit call"
            )
    return errors


def _build_verified_pua_delegates() -> frozenset[str]:
    """Return verified delegates or exit 2 if the canonical sink is broken."""
    errors = _verify_pua_delegates()
    if errors:
        for err in errors:
            print(f"[audit-coverage] CONFIG ERROR: {err}", file=sys.stderr)
        sys.exit(2)
    return PORTAL_AUTHORITY_APPROVED_DELEGATES


def _parse(rel_path: str) -> ast.Module:
    path = REPO / rel_path
    return ast.parse(path.read_text(encoding="utf-8"), filename=rel_path)


def _calls_callee(func_node: ast.AST, callee: str) -> bool:
    """Whether *func_node* reachably calls *callee* (``self.x`` or a bare name)."""
    for call in _reachable_calls(func_node):
        f = call.func
        if callee.startswith("self."):
            if (
                isinstance(f, ast.Attribute)
                and f.attr == callee[len("self.") :]
                and isinstance(f.value, ast.Name)
                and f.value.id == "self"
            ):
                return True
        elif isinstance(f, ast.Name) and f.id == callee:
            return True
    return False


def _verify_delegated_authority(authority: DelegatedAuditAuthority) -> list[str]:
    """Errors (empty = verified) for one declared delegated audit path."""
    label = f"{authority.receiver}.{authority.method}"
    try:
        tree = _parse(authority.file)
    except FileNotFoundError:
        return [f"delegated audit authority {label}: {authority.file} not found"]
    except SyntaxError as exc:
        return [f"delegated audit authority {label}: syntax error: {exc}"]

    cls = next(
        (
            n
            for n in tree.body
            if isinstance(n, ast.ClassDef) and n.name == authority.cls
        ),
        None,
    )
    if cls is None:
        return [f"delegated audit authority {label}: class {authority.cls} not found"]
    bound = any(
        isinstance(n, ast.Assign)
        and any(
            isinstance(t, ast.Name) and t.id == authority.receiver for t in n.targets
        )
        and isinstance(n.value, ast.Call)
        and isinstance(n.value.func, ast.Name)
        and n.value.func.id == authority.cls
        for n in tree.body
    )
    if not bound:
        return [
            f"delegated audit authority {label}: {authority.file} does not bind "
            f"{authority.receiver} = {authority.cls}()"
        ]
    methods = {
        n.name: n
        for n in cls.body
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
    }
    if not authority.path or authority.path[0][0] != authority.method:
        return [
            f"delegated audit authority {label}: path must start at {authority.method}"
        ]
    errors: list[str] = []
    for method, callee in authority.path:
        node = methods.get(method)
        if node is None:
            errors.append(
                f"delegated audit authority {label}: {authority.cls}.{method} not found"
            )
        elif not _calls_callee(node, callee):
            errors.append(
                f"delegated audit authority {label}: {authority.cls}.{method} no "
                f"longer reachably calls {callee} — audit path broken"
            )
    return errors


def _imports_receiver(tree: ast.Module, authority: DelegatedAuditAuthority) -> bool:
    for n in tree.body:
        if isinstance(n, ast.ImportFrom) and n.module == authority.module:
            for alias in n.names:
                if alias.name == authority.receiver and alias.asname in (
                    None,
                    authority.receiver,
                ):
                    return True
    return False


def _delegated_audit(
    func_node: ast.FunctionDef | ast.AsyncFunctionDef,
    tree: ast.Module,
    config_errors: list[str],
    verified: dict[DelegatedAuditAuthority, bool],
) -> DelegatedAuditAuthority | None:
    """The verified delegated authority this route reachably calls, if any."""
    for call in _reachable_calls(func_node):
        f = call.func
        if not (isinstance(f, ast.Attribute) and isinstance(f.value, ast.Name)):
            continue
        for authority in DELEGATED_AUDIT_AUTHORITIES:
            if (f.value.id, f.attr) != (authority.receiver, authority.method):
                continue
            if not _imports_receiver(tree, authority):
                continue
            if authority not in verified:
                errors = _verify_delegated_authority(authority)
                config_errors.extend(errors)
                verified[authority] = not errors
            if verified[authority]:
                return authority
    return None


def _scan_mutation_routes(
    rel_path: str,
    pua_delegates: frozenset[str],
    config_errors: list[str] | None = None,
) -> list[dict[str, Any]]:
    tree = _parse(rel_path)
    errors: list[str] = [] if config_errors is None else config_errors
    verified: dict[DelegatedAuditAuthority, bool] = {}

    routes: list[dict[str, Any]] = []
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        for deco in node.decorator_list:
            if not isinstance(deco, ast.Call):
                continue
            func = deco.func
            if not isinstance(func, ast.Attribute):
                continue
            if func.attr not in MUTATION_METHODS:
                continue
            audit_via: str | None = None
            if _has_audit_call(node):
                audit_via = "direct"
            elif _has_pua_delegate_call(node, pua_delegates):
                audit_via = "portal_user_authority"
            else:
                authority = _delegated_audit(node, tree, errors, verified)
                if authority is not None:
                    audit_via = f"delegated:{authority.receiver}.{authority.method}"
            routes.append(
                {
                    "file": rel_path,
                    "function_name": node.name,
                    "method": func.attr.upper(),
                    "line": node.lineno,
                    "audited": audit_via is not None,
                    "audit_via": audit_via,
                    "_node": node,
                }
            )
    return routes


def _mutation_calls(func_node: ast.AST) -> list[str]:
    """Write calls a non-mutating route makes in its own reachable body."""
    found: list[str] = []
    for call in _reachable_calls(func_node):
        f = call.func
        if isinstance(f, ast.Attribute) and f.attr in NON_MUTATING_FORBIDDEN_ATTRS:
            found.append(f".{f.attr}()")
        elif isinstance(f, ast.Name) and f.id in NON_MUTATING_FORBIDDEN_NAMES:
            found.append(f"{f.id}()")
    return found


def _test_exists(nodeid: str) -> bool:
    """``path/to/test_x.py::test_name`` (or ``::Class::test_name``) exists."""
    parts = nodeid.split("::")
    if len(parts) < 2:
        return False
    path = REPO / parts[0]
    if not path.is_file():
        return False
    try:
        tree = ast.parse(path.read_text(encoding="utf-8"))
    except SyntaxError:
        return False
    scope: list[ast.stmt] = tree.body
    for name in parts[1:]:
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


# ---------------------------------------------------------------------------
# Exceptions registry
# ---------------------------------------------------------------------------


def _read_registry(errors: list[str]) -> dict[str, Any] | None:
    if not EXCEPTIONS_FILE.exists():
        errors.append(f"exceptions registry not found: {EXCEPTIONS_FILE}")
        return None
    try:
        raw = yaml.safe_load(EXCEPTIONS_FILE.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        errors.append(f"YAML parse error in {EXCEPTIONS_FILE}: {exc}")
        return None
    if not isinstance(raw, dict) or "exceptions" not in raw:
        errors.append(f"{EXCEPTIONS_FILE} must have top-level 'exceptions' key")
        return None
    return raw


def _load_exceptions(
    today: date | None = None,
) -> tuple[dict[str, dict[str, Any]], list[str]]:
    errors: list[str] = []
    raw = _read_registry(errors)
    if raw is None:
        return {}, errors

    registry: dict[str, dict[str, Any]] = {}
    today = today or _policy_date()

    for entry in raw["exceptions"] or []:
        missing = EXCEPTION_REQUIRED_FIELDS - set(entry.keys())
        if missing:
            errors.append(
                f"exception '{entry.get('id', '?')}' missing required fields: {sorted(missing)}"
            )
            continue

        exp_raw = entry["expiration_date"]
        try:
            exp_date = (
                exp_raw
                if isinstance(exp_raw, date)
                else date.fromisoformat(str(exp_raw))
            )
        except ValueError:
            errors.append(
                f"exception '{entry['id']}' has invalid expiration_date: {exp_raw!r}"
            )
            continue

        key = f"{entry['file']}::{entry['function_name']}"
        if key in registry:
            errors.append(f"duplicate exception for {key}: '{entry['id']}'")
            continue
        registry[key] = {
            **entry,
            "expiration_date": exp_date,
            # Valid through its expiration date (UTC); expired from the next day.
            "expired": exp_date < today,
        }

    return registry, errors


def _load_non_mutating() -> tuple[dict[str, dict[str, Any]], list[str]]:
    """``non_mutating_routes``: mutation-verb routes proven not to write."""
    errors: list[str] = []
    raw = _read_registry(errors)
    if raw is None:
        return {}, errors
    entries: dict[str, dict[str, Any]] = {}
    for entry in raw.get("non_mutating_routes") or []:
        missing = NON_MUTATING_REQUIRED_FIELDS - set(entry.keys())
        if missing:
            errors.append(
                f"non-mutating route '{entry.get('id', '?')}' missing required "
                f"fields: {sorted(missing)}"
            )
            continue
        key = f"{entry['file']}::{entry['function_name']}"
        if key in entries:
            errors.append(f"duplicate non-mutating classification for {key}")
            continue
        if not _test_exists(str(entry["verified_by"])):
            errors.append(
                f"non-mutating route '{entry['id']}': verified_by test "
                f"{entry['verified_by']!r} not found"
            )
            continue
        entries[key] = dict(entry)
    return entries, errors


# ---------------------------------------------------------------------------
# Core validation
# ---------------------------------------------------------------------------


def run(*, write_report: bool = True) -> int:
    # Verify portal authority delegates before scanning — fail closed on broken sink.
    delegate_errors = _verify_pua_delegates()
    if delegate_errors:
        for err in delegate_errors:
            print(f"[audit-coverage] CONFIG ERROR: {err}", file=sys.stderr)
        return 2
    pua_delegates = PORTAL_AUTHORITY_APPROVED_DELEGATES

    all_routes: list[dict[str, Any]] = []
    scan_errors: list[str] = []
    for rel_path in SCANNED_FILES:
        try:
            all_routes.extend(
                _scan_mutation_routes(rel_path, pua_delegates, scan_errors)
            )
        except FileNotFoundError:
            print(f"[audit-coverage] SKIP (not found): {rel_path}", file=sys.stderr)
        except SyntaxError as exc:
            print(
                f"[audit-coverage] SYNTAX ERROR in {rel_path}: {exc}", file=sys.stderr
            )
            return 2

    exceptions, cfg_errors = _load_exceptions()
    non_mutating, nm_errors = _load_non_mutating()
    cfg_errors = scan_errors + cfg_errors + nm_errors
    overlap = sorted(set(exceptions) & set(non_mutating))
    cfg_errors += [f"{k} is both an exception and non-mutating" for k in overlap]
    if cfg_errors:
        for err in cfg_errors:
            print(f"[audit-coverage] CONFIG ERROR: {err}", file=sys.stderr)
        return 2

    violations: list[dict[str, Any]] = []
    expired_exceptions: list[dict[str, Any]] = []
    covered: list[dict[str, Any]] = []
    excepted: list[dict[str, Any]] = []
    classified: list[dict[str, Any]] = []
    stale: list[dict[str, Any]] = []

    route_keys = {f"{r['file']}::{r['function_name']}" for r in all_routes}
    for route in all_routes:
        node = route.pop("_node")
        key = f"{route['file']}::{route['function_name']}"
        if route["audited"]:
            covered.append(route)
            for registry, kind in (
                (exceptions, "exception"),
                (non_mutating, "non_mutating"),
            ):
                if key in registry:
                    stale.append(
                        {
                            "key": key,
                            "id": registry[key]["id"],
                            "kind": kind,
                            "reason": f"route is audited ({route['audit_via']})",
                        }
                    )
            continue

        if key in non_mutating:
            writes = _mutation_calls(node)
            if writes:
                violations.append(
                    {
                        **route,
                        "reason": (
                            f"classified non-mutating ({non_mutating[key]['id']}) "
                            f"but calls {', '.join(sorted(set(writes)))}"
                        ),
                    }
                )
            else:
                classified.append({**route, "classification": non_mutating[key]})
            continue

        exception_record = exceptions.get(key)
        if exception_record is None:
            violations.append(route)
        elif exception_record["expired"]:
            expired_exceptions.append({**route, "exception": exception_record})
        else:
            excepted.append({**route, "exception": exception_record})

    for registry, kind in ((exceptions, "exception"), (non_mutating, "non_mutating")):
        for key, entry in registry.items():
            if key not in route_keys:
                stale.append(
                    {
                        "key": key,
                        "id": entry["id"],
                        "kind": kind,
                        "reason": "no such mutation route in the scanned files",
                    }
                )

    # Non-mutating routes are not mutation routes: they are reported, and
    # excluded from the coverage denominator.
    total = len(all_routes) - len(classified)
    audited_count = len(covered) + len(excepted)
    coverage_pct = round(100 * audited_count / total, 1) if total else 0.0
    actual_pct = round(100 * len(covered) / total, 1) if total else 0.0

    today = _policy_date()
    report: dict[str, Any] = {
        "generated_at": today.isoformat(),
        "total_mutation_routes": total,
        "audited": len(covered),
        "excepted": len(excepted),
        "non_mutating": len(classified),
        "expired_exceptions": len(expired_exceptions),
        "violations": len(violations),
        "stale_entries": len(stale),
        "coverage_pct": coverage_pct,
        "actual_audit_pct": actual_pct,
        "violation_list": violations,
        "expired_exception_list": expired_exceptions,
        "excepted_list": excepted,
        "non_mutating_list": classified,
        "stale_list": stale,
        "covered_list": covered,
    }

    if write_report:
        REPORT_FILE.parent.mkdir(parents=True, exist_ok=True)
        REPORT_FILE.write_text(
            json.dumps(report, indent=2, default=str), encoding="utf-8"
        )

    exc_report = _generate_exception_report(exceptions, write_report=write_report)
    _print_summary(report)
    _print_expiry_warnings(exc_report)

    if violations or expired_exceptions or stale:
        return 1
    return 0


def _generate_exception_report(
    registry: dict[str, dict[str, Any]], *, write_report: bool = True
) -> dict[str, Any]:
    today = _policy_date()
    entries = []
    for exc in registry.values():
        exp_date = exc["expiration_date"]
        days_remaining = (exp_date - today).days
        entries.append(
            {
                "id": exc["id"],
                "function_name": exc["function_name"],
                "file": exc["file"],
                "owner": exc["owner"],
                "expiration_date": exp_date.isoformat(),
                "days_remaining": days_remaining,
                "expired": exc["expired"],
                "jira_ticket": exc.get("jira_ticket"),
                "business_justification": exc.get("business_justification"),
                "approval_date": exc.get("approval_date"),
                "approved_by": exc.get("approved_by"),
                "remediation_reference": exc.get("remediation_reference"),
                "reason": exc.get("reason"),
            }
        )

    entries.sort(key=lambda e: e["days_remaining"])

    missing_jira = sum(1 for e in entries if not e["jira_ticket"])
    missing_approved_by = sum(1 for e in entries if not e["approved_by"])

    report: dict[str, Any] = {
        "generated_at": today.isoformat(),
        "total_exceptions": len(entries),
        "expiring_in_30_days": sum(
            1 for e in entries if 0 <= e["days_remaining"] <= 30
        ),
        "expiring_in_60_days": sum(
            1 for e in entries if 0 <= e["days_remaining"] <= 60
        ),
        "expiring_in_90_days": sum(
            1 for e in entries if 0 <= e["days_remaining"] <= 90
        ),
        **{
            f"expiring_within_{h}_days": [
                e["id"]
                for e in entries
                if not e["expired"] and e["days_remaining"] <= h
            ]
            for h in WARNING_HORIZONS_DAYS
        },
        "expired": sum(1 for e in entries if e["expired"]),
        "expired_ids": [e["id"] for e in entries if e["expired"]],
        "missing_remediation_reference": sum(
            1 for e in entries if not e["remediation_reference"]
        ),
        "missing_jira_ticket": missing_jira,
        "missing_approved_by": missing_approved_by,
        "exceptions": entries,
    }

    if write_report:
        EXCEPTION_REPORT_FILE.parent.mkdir(parents=True, exist_ok=True)
        EXCEPTION_REPORT_FILE.write_text(
            json.dumps(report, indent=2, default=str), encoding="utf-8"
        )

    return report


def _print_summary(report: dict[str, Any]) -> None:
    total = report["total_mutation_routes"]
    pct = report["coverage_pct"]
    print(
        f"[audit-coverage] {total} mutation routes | "
        f"audited={report['audited']} excepted={report['excepted']} "
        f"expired={report['expired_exceptions']} violations={report['violations']} "
        f"stale={report.get('stale_entries', 0)} "
        f"non_mutating={report.get('non_mutating', 0)} | "
        f"coverage={pct}% actual_audit={report.get('actual_audit_pct', pct)}%"
    )

    for v in report["violation_list"]:
        print(
            f"  ❌ VIOLATION  {v['file']}:{v['line']}  {v['method']} {v['function_name']}  "
            f"— {v.get('reason') or 'no audit call and no approved exception'}",
            file=sys.stderr,
        )

    for v in report.get("stale_list", []):
        print(
            f"  ❌ STALE      {v['key']}  — {v['kind']} '{v['id']}': {v['reason']}; "
            f"remove the registry entry",
            file=sys.stderr,
        )

    for e in report["expired_exception_list"]:
        exc = e["exception"]
        print(
            f"  ⚠️  EXPIRED    {e['file']}:{e['line']}  {e['method']} {e['function_name']}  "
            f"— exception '{exc['id']}' expired {exc['expiration_date']}",
            file=sys.stderr,
        )


def _print_expiry_warnings(exc_report: dict[str, Any]) -> None:
    """Visibility only: an exception nearing expiry still passes until it
    expires, and an expired one still fails."""
    warned: set[str] = set()
    for horizon in sorted(WARNING_HORIZONS_DAYS):
        for exc_id in exc_report.get(f"expiring_within_{horizon}_days", []):
            if exc_id in warned:
                continue
            warned.add(exc_id)
            print(
                f"  ⏳ EXPIRING   exception '{exc_id}' expires within {horizon} days",
                file=sys.stderr,
            )


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--no-report", action="store_true", help="skip writing the JSON report"
    )
    args = parser.parse_args()
    sys.exit(run(write_report=not args.no_report))
