"""FG-FA-SCAN-AUTH-PG-BIND-001 — application-level scope predicates.

RLS 0211 independently confines fa_scan_authorizations to the bound tenant, so
removing the application's ``tenant_id`` predicate is invisible to behaviour
tests under the restricted role (mutation M03 was contained, not detected).
This source-level control keeps the application predicates required on their
own: every statement on fa_scan_authorizations in the scan-authorization
routes names the tenant and the engagement.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

import pytest

SOURCE = Path(__file__).resolve().parents[2] / "api" / "field_assessment.py"
ROUTES = (
    "create_scan_authorization",
    "activate_scan_authorization",
    "revoke_scan_authorization",
    "list_scan_authorizations",
    "get_effective_scan_authorization_status",
)
TENANT = re.compile(r"\btenant_id\s*=\s*:(tenant_id|tid)\b")
ENGAGEMENT = re.compile(r"\bengagement_id\s*=\s*:(engagement_id|eid)\b")


def _statements(fn: str) -> list[str]:
    tree = ast.parse(SOURCE.read_text(encoding="utf-8"))
    node = next(
        n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == fn
    )
    out = []
    for call in ast.walk(node):
        if isinstance(call, ast.Call) and getattr(call.func, "id", None) == "_text":
            sql = " ".join(
                c.value
                for c in ast.walk(call)
                if isinstance(c, ast.Constant) and isinstance(c.value, str)
            )
            if "fa_scan_authorizations" in sql:
                out.append(sql)
    return out


@pytest.mark.parametrize("fn", ROUTES)
def test_every_scope_statement_names_tenant_and_engagement(fn: str) -> None:
    statements = _statements(fn)
    assert statements, f"{fn}: no statement on fa_scan_authorizations found"
    for sql in statements:
        if sql.lstrip().upper().startswith("INSERT"):
            assert re.search(r"\(\s*tenant_id\s*,\s*engagement_id\b", sql), sql
            assert ":tenant_id, :engagement_id" in sql, sql
            continue
        assert TENANT.search(sql), f"{fn}: tenant predicate missing: {sql}"
        assert ENGAGEMENT.search(sql), f"{fn}: engagement predicate missing: {sql}"


def test_mutating_statements_are_state_guarded() -> None:
    """Activation and revocation are compare-and-set transitions."""
    (act_select, act_update) = _statements("activate_scan_authorization")
    assert "status IN ('draft', 'pending_approval', 'approved')" in act_update
    (revoke,) = _statements("revoke_scan_authorization")
    assert "status = 'active'" in revoke
