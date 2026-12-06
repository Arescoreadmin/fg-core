"""FG-OFFER-A-RLS-001 — application tenant predicates on the eleven tables.

Migration 0212's RLS confines every query on these tables to the bound tenant,
so a repository query that loses its ``tenant_id`` predicate still behaves
correctly under the restricted role (mutation M15 was contained by RLS, not
detected). This source-level control keeps the application predicate required
on its own: every repository function that reads, updates or deletes rows of
one of these models filters by that model's ``tenant_id``.

FG-RISK-ACCEPTANCE-PG-BIND-001 extends it to the risk-acceptance authority
(whose own tables carry no RLS, so the predicate is the only database-side
isolation) and to the parent ownership checks on fa_engagements /
fa_normalized_findings, and adds the router binding control: every route of
the governance routers opens its database session only through the canonical
``api.db.tenant_session(t)``, with ``t`` resolved by
``require_bound_tenant(request)`` (never a request header, body or path
value), and never constructs a ``Session`` itself. Runtime proof of the same
properties lives in tests/test_risk_acceptance_runtime_postgres.py.
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

# Required PR lane (fg-fast selects -m 'smoke or contract or security');
# FG-RISK-ACCEPTANCE-PG-BIND-001 — these static controls otherwise ran only
# in the fg-full shards.
pytestmark = pytest.mark.security

REPO = Path(__file__).resolve().parents[2]
MODELS = {
    "ControlRegistry",
    "ControlEvidenceLink",
    "ControlReview",
    "ControlAudit",
    "RiskAcceptanceControlLink",
    "GovernanceReport",
    "GovernanceAttestation",
    "GovernanceReportAudit",
    "PortalAcknowledgement",
    "GovernancePortalAudit",
    "GaAssetCandidate",
    # FG-RISK-ACCEPTANCE-PG-BIND-001
    "RiskAcceptance",
    "RiskAcceptanceAudit",
    "RiskAcceptanceApproval",
    "RiskAcceptanceApprovalAudit",
    "RiskApprovalPolicy",
    "RiskReview",
    "RiskGovernanceEscalation",
    "FaEngagement",
    "FaNormalizedFinding",
}
REPOSITORIES = (
    "services/control_registry/repository.py",
    "services/governance_reporting/repository.py",
    "services/governance_portal/repository.py",
    "services/governance_asset_registry/candidates.py",
    "services/risk_acceptance/repository.py",
    "services/risk_governance/repository.py",
)
ROUTERS = (
    "api/risk_acceptance.py",
    "api/risk_governance.py",
    "api/control_registry.py",
    "api/governance_reporting.py",
    "api/governance_portal.py",
)


def _queries(fn: ast.AST) -> set[str]:
    """Models this function queries (db.query(M) / select(M) / update(M) / delete(M))."""
    out: set[str] = set()
    for node in ast.walk(fn):
        if not isinstance(node, ast.Call):
            continue
        name = getattr(node.func, "attr", None) or getattr(node.func, "id", None)
        if name in ("query", "select", "update", "delete") and node.args:
            first = node.args[0]
            model = getattr(first, "id", None) or getattr(
                getattr(first, "value", None), "id", None
            )
            if model in MODELS:
                out.add(model)
    return out


def _cases() -> list[tuple[str, str, str]]:
    cases = []
    for rel in REPOSITORIES:
        tree = ast.parse((REPO / rel).read_text(encoding="utf-8"))
        for fn in tree.body:
            if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
                for model in sorted(_queries(fn)):
                    cases.append((rel, fn.name, model))
    return cases


CASES = _cases()


def test_the_control_finds_the_repository_queries() -> None:
    assert len(CASES) >= 20, CASES
    assert {m for _, _, m in CASES} >= {
        "ControlRegistry",
        "ControlEvidenceLink",
        "GovernanceReport",
        "PortalAcknowledgement",
        "GaAssetCandidate",
        "RiskAcceptance",
        "RiskAcceptanceApproval",
        "RiskReview",
        "FaEngagement",
        "FaNormalizedFinding",
    }


@pytest.mark.parametrize(("rel", "fn", "model"), CASES, ids=lambda v: str(v))
def test_query_filters_by_the_models_tenant(rel: str, fn: str, model: str) -> None:
    tree = ast.parse((REPO / rel).read_text(encoding="utf-8"))
    node = next(n for n in tree.body if getattr(n, "name", None) == fn)
    src = ast.unparse(node)
    assert (
        f"{model}.tenant_id == tenant_id" in src or f"{model}.tenant_id == self" in src
    ), f"{rel}:{fn} queries {model} without a tenant_id predicate"


# ─────────────────────────────────────────────────────────────────────────────
# Router binding (FG-RISK-ACCEPTANCE-PG-BIND-001)
# ─────────────────────────────────────────────────────────────────────────────


def _is_route(fn: ast.AST) -> bool:
    return any(
        isinstance(d, ast.Call)
        and isinstance(d.func, ast.Attribute)
        and isinstance(d.func.value, ast.Name)
        and d.func.value.id == "router"
        for d in getattr(fn, "decorator_list", [])
    )


def _call_name(node: ast.AST) -> str | None:
    if isinstance(node, ast.Call):
        return getattr(node.func, "id", None) or getattr(node.func, "attr", None)
    return None


def _routes() -> list[tuple[str, str]]:
    out = []
    for rel in ROUTERS:
        tree = ast.parse((REPO / rel).read_text(encoding="utf-8"))
        out += [
            (rel, fn.name)
            for fn in tree.body
            if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)) and _is_route(fn)
        ]
    return out


ROUTES = _routes()


def test_the_binding_control_finds_the_routes() -> None:
    by_file = {rel: sum(1 for r, _ in ROUTES if r == rel) for rel in ROUTERS}
    assert by_file["api/risk_acceptance.py"] == 7, by_file
    assert by_file["api/risk_governance.py"] == 17, by_file
    assert all(n > 0 for n in by_file.values()), by_file


@pytest.mark.parametrize("rel", ROUTERS)
def test_router_never_constructs_a_session(rel: str) -> None:
    tree = ast.parse((REPO / rel).read_text(encoding="utf-8"))
    built = sorted(
        n.lineno
        for n in ast.walk(tree)
        if isinstance(n, ast.Call)
        and _call_name(n) in {"Session", "sessionmaker", "set_tenant_context"}
    )
    assert built == [], f"{rel} constructs or rebinds a session at lines {built}"


@pytest.mark.parametrize(("rel", "fn"), ROUTES, ids=lambda v: str(v))
def test_route_sessions_are_bound_to_the_authenticated_tenant(
    rel: str, fn: str
) -> None:
    tree = ast.parse((REPO / rel).read_text(encoding="utf-8"))
    node = next(n for n in tree.body if getattr(n, "name", None) == fn)
    # names assigned from the authenticated tenant authority, and nothing else
    authoritative: set[str] = set()
    reassigned: set[str] = set()
    for stmt in ast.walk(node):
        if isinstance(stmt, ast.Assign):
            for target in stmt.targets:
                if not isinstance(target, ast.Name):
                    continue
                if _call_name(stmt.value) == "require_bound_tenant":
                    authoritative.add(target.id)
                else:
                    reassigned.add(target.id)
    sessions = [
        item.context_expr
        for w in ast.walk(node)
        if isinstance(w, ast.With)
        for item in w.items
        if isinstance(item.context_expr, ast.Call)
    ]
    for call in sessions:
        name = _call_name(call)
        assert name == "tenant_session", f"{rel}:{fn} opens {name}(...)"
        assert len(call.args) == 1 and isinstance(call.args[0], ast.Name), (
            f"{rel}:{fn} binds a computed tenant"
        )
        tenant = call.args[0].id
        assert tenant in authoritative and tenant not in reassigned, (
            f"{rel}:{fn} binds {tenant!r}, which is not the require_bound_tenant() value"
        )


E2E_PROOFS = (
    "tests/test_risk_acceptance_runtime_postgres.py",
    "tests/test_offer_a_rls_runtime_postgres.py",
)


@pytest.mark.parametrize("rel", E2E_PROOFS)
def test_end_to_end_proofs_never_seed_risk_acceptances(rel: str) -> None:
    """AC38: the canonical lifecycle proofs create risk acceptances only through
    POST /risk-acceptances — never an ORM RiskAcceptance(...) or a raw INSERT."""
    src = (REPO / rel).read_text(encoding="utf-8")
    tree = ast.parse(src)
    built = sorted(
        n.lineno
        for n in ast.walk(tree)
        if isinstance(n, ast.Call) and _call_name(n) == "RiskAcceptance"
    )
    assert built == [], f"{rel} constructs RiskAcceptance at lines {built}"
    assert "insert into risk_acceptances" not in src.lower(), rel
    assert '"/risk-acceptances"' in src, rel
