"""FG-OFFER-A-RLS-001 — application tenant predicates on the eleven tables.

Migration 0212's RLS confines every query on these tables to the bound tenant,
so a repository query that loses its ``tenant_id`` predicate still behaves
correctly under the restricted role (mutation M15 was contained by RLS, not
detected). This source-level control keeps the application predicate required
on its own: every repository function that reads, updates or deletes rows of
one of these models filters by that model's ``tenant_id``.
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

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
}
REPOSITORIES = (
    "services/control_registry/repository.py",
    "services/governance_reporting/repository.py",
    "services/governance_portal/repository.py",
    "services/governance_asset_registry/candidates.py",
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
    }


@pytest.mark.parametrize(("rel", "fn", "model"), CASES, ids=lambda v: str(v))
def test_query_filters_by_the_models_tenant(rel: str, fn: str, model: str) -> None:
    tree = ast.parse((REPO / rel).read_text(encoding="utf-8"))
    node = next(n for n in tree.body if getattr(n, "name", None) == fn)
    src = ast.unparse(node)
    assert (
        f"{model}.tenant_id == tenant_id" in src or f"{model}.tenant_id == self" in src
    ), f"{rel}:{fn} queries {model} without a tenant_id predicate"
