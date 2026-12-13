"""FG-C1-GOVERNANCE-ASSET-CUSTOMER-PROJECTION-001 (I-14, RF-001, C1-GAP-0002).

This subsystem is NOT standalone. It is a tenant-scoped component of the Field Assessment Engagement Substrate.

RF-001: governance asset responses served to the client portal carried
operator and owner identities (``created_by_email``, ``owner_email``).  A
signed report's ``normalized_findings[].asset_id`` is a direct cross-reference
to ``GET /governance/assets/{asset_id}``.

These tests prove, on a real FINAL signed report whose finding is linked to a
governance asset:

* every portal-reachable governance asset read returns the explicit customer
  projection, which never carries an operator or owner identity;
* operator reads are unchanged;
* the signed body (including ``asset_id``) is unmodified and verifiable;
* tenant isolation holds for the customer.
"""

from __future__ import annotations

from typing import Any

import pytest
from fastapi.testclient import TestClient
from pydantic import BaseModel

from api import governance_assets as GA
from tests.test_assessment_assurance.conftest import RELEASE_TENANT, export
from tests.test_assessment_assurance.test_customer_disclosure_boundary import (
    _isolated_portal_auth_rate_limit,  # noqa: F401  (autouse limiter reset)
    _keys,
    _release_customer,
    _release_final,
)
from tests.test_customer_zero_e2e.test_customer_zero_journey import PORTAL
from tests.test_report_proof import _synthetic as S

# RF-001 regression: runs in the required fg-fast gate ("smoke or contract or
# security"), not only in the scheduled full suite.
pytestmark = pytest.mark.security

BASE = "/field-assessment/engagements"
GOV = "/governance/assets"

OPERATOR_EMAIL = "operator.i14@frostgate-ops.example"
OWNER_EMAIL = "owner.i14@customer-staff.example"
OTHER_TENANT = "tenant-i14-other"
OTHER_EMAIL = "other.i14@other-tenant.example"

IDENTITIES = (OPERATOR_EMAIL, OWNER_EMAIL, OTHER_EMAIL)
WITHHELD = {"created_by_email", "owner_email", "assigned_by_email", "bound_by_email"}


# ── fixtures ─────────────────────────────────────────────────────────────────


def _seed_assets(tenant: str, actor: str, owner: str) -> dict[str, str]:
    """Create a governance asset with every identity-bearing child record."""
    from api.db import get_sessionmaker
    from services.governance_asset_registry import registry

    db = get_sessionmaker()()
    try:
        a = registry.create_asset(
            db,
            tenant_id=tenant,
            asset_type="ai_system",
            name="I-14 Customer Copilot",
            description="synthetic test asset",
            external_id=None,
            metadata={"vendor": "synthetic"},
            discovery_source="declared",
            actor_email=actor,
        )
        b = registry.create_asset(
            db,
            tenant_id=tenant,
            asset_type="data_flow",
            name="I-14 Downstream Flow",
            description=None,
            external_id=None,
            metadata={},
            discovery_source="declared",
            actor_email=actor,
        )
        registry.update_asset(
            db,
            tenant_id=tenant,
            asset_id=a.asset_id,
            actor_email=actor,
            description="updated synthetic test asset",
        )
        registry.assign_owner(
            db,
            tenant_id=tenant,
            asset_id=a.asset_id,
            owner_email=owner,
            owner_role="primary",
            assigned_by_email=actor,
        )
        registry.submit_attestation(
            db,
            tenant_id=tenant,
            asset_id=a.asset_id,
            owner_email=owner,
            attestation_type="ownership",
            statement="I own this system.",
            notes=None,
            actor_email=actor,
        )
        registry.create_relationship(
            db,
            tenant_id=tenant,
            source_asset_id=a.asset_id,
            target_asset_id=b.asset_id,
            relationship_type="data_flow",
            data_classification="internal",
            transfer_volume_tier="low",
            is_declared=True,
            metadata={},
            actor_email=actor,
        )
        registry.bind_policy(
            db,
            tenant_id=tenant,
            asset_id=a.asset_id,
            policy_type="acceptable_use",
            policy_ref="AUP-1",
            policy_version_hash="a" * 64,
            actor_email=actor,
        )
        db.commit()
        return {"asset_id": a.asset_id, "target_id": b.asset_id}
    finally:
        db.close()


def _link_finding(eid: str, asset_id: str) -> None:
    from sqlalchemy import select

    from api.db import get_sessionmaker
    from api.db_models_field_assessment import FaNormalizedFinding

    db = get_sessionmaker()()
    try:
        rows = (
            db.execute(
                select(FaNormalizedFinding).where(
                    FaNormalizedFinding.tenant_id == RELEASE_TENANT,
                    FaNormalizedFinding.engagement_id == eid,
                )
            )
            .scalars()
            .all()
        )
        assert rows, "expected seeded findings"
        for f in rows:
            f.asset_id = asset_id
        db.commit()
    finally:
        db.close()


@pytest.fixture()
def linked(release: dict[str, Any]) -> dict[str, Any]:
    """A FINAL signed report whose findings cross-reference a governance asset."""
    ids = _seed_assets(RELEASE_TENANT, OPERATOR_EMAIL, OWNER_EMAIL)
    other = _seed_assets(OTHER_TENANT, OTHER_EMAIL, OTHER_EMAIL)
    _link_finding(release["eid"], ids["asset_id"])
    release["rep"] = S.generate_report(release["author"], release["eid"])
    _release_final(release)
    cust = _release_customer(release)
    return {**release, **ids, "other_id": other["asset_id"], "cust": cust}


def _asset_ids_in_signed_body(report: dict[str, Any]) -> set[str]:
    return {
        str(f["asset_id"])
        for f in report.get("normalized_findings") or []
        if f.get("asset_id")
    }


def _read_urls(asset_id: str, version_hash: str) -> dict[str, str]:
    return {
        "list": GOV,
        "get": f"{GOV}/{asset_id}",
        "versions": f"{GOV}/{asset_id}/versions",
        "version": f"{GOV}/{asset_id}/versions/{version_hash}",
        "owners": f"{GOV}/{asset_id}/owners",
        "attestations": f"{GOV}/{asset_id}/attestations",
        "relationships": f"{GOV}/{asset_id}/relationships",
        "policies": f"{GOV}/{asset_id}/policies",
        "risk": f"{GOV}/{asset_id}/risk",
        "blast_radius": f"{GOV}/{asset_id}/blast-radius",
        "summary": f"{GOV}/summary",
        "shadow": f"{GOV}/shadow",
        "attestation_health": f"{GOV}/attestation-health",
        "continuity_gaps": f"{GOV}/continuity-gaps",
    }


def _assert_no_identity(r: Any, label: str) -> None:
    assert r.status_code == 200, (label, r.status_code, r.text)
    for ident in IDENTITIES:
        assert ident not in r.text, (label, ident)
    assert not (_keys(r.json()) & WITHHELD), (label, _keys(r.json()) & WITHHELD)


# ── cross-reference path (acceptance 1, 3) ───────────────────────────────────


def test_signed_asset_reference_reaches_no_operator_identity(linked):
    cust, eid, v = linked["cust"], linked["eid"], linked["rep"]["version"]
    report = export(cust, eid, v, "json").json()["report"]
    refs = _asset_ids_in_signed_body(report)
    assert refs == {linked["asset_id"]}, refs
    (asset_id,) = refs
    asset = cust.get(f"{GOV}/{asset_id}")
    _assert_no_identity(asset, "get")
    urls = _read_urls(asset_id, asset.json()["current_version_hash"])
    for label, url in urls.items():
        _assert_no_identity(cust.get(url), label)


def test_customer_projection_keeps_legitimate_fields(linked):
    cust, asset_id = linked["cust"], linked["asset_id"]
    listed = cust.get(GOV).json()
    assert [a["asset_id"] for a in listed if a["asset_id"] == asset_id] == [asset_id]
    row = next(a for a in listed if a["asset_id"] == asset_id)
    assert set(row) == set(GA.CustomerAssetResponse.model_fields)
    # Portal attestation state survives the projection.
    assert row["asset_name"] == "I-14 Customer Copilot"
    assert row["next_attestation_due"] is not None
    assert row["last_attested_at"] is not None

    one = cust.get(f"{GOV}/{asset_id}").json()
    assert set(one) == set(GA.CustomerAssetResponse.model_fields)
    versions = cust.get(f"{GOV}/{asset_id}/versions").json()
    assert len(versions) >= 2
    assert {
        set(x) == set(GA.CustomerAssetVersionResponse.model_fields) for x in versions
    } == {True}
    assert one["current_version_hash"] in {x["version_hash"] for x in versions}
    v = cust.get(f"{GOV}/{asset_id}/versions/{one['current_version_hash']}").json()
    assert set(v) == set(GA.CustomerAssetVersionResponse.model_fields)

    owners = cust.get(f"{GOV}/{asset_id}/owners").json()
    assert len(owners) == 1
    assert set(owners[0]) == set(GA.CustomerOwnerResponse.model_fields)
    assert owners[0]["owner_role"] == "primary"

    expected = {
        "attestations": GA.CustomerAttestationResponse,
        "relationships": GA.CustomerRelationshipResponse,
        "policies": GA.CustomerPolicyBindingResponse,
    }
    for suffix, model in expected.items():
        items = cust.get(f"{GOV}/{asset_id}/{suffix}").json()
        assert len(items) == 1, suffix
        assert set(items[0]) == set(model.model_fields), suffix


def test_production_style_bff_key_with_portal_origin_is_projected(linked):
    """The current production BFF key holds governance:read/write without
    ``portal:bff`` (customer_disclosure_authority.md §12): the portal origin
    header alone must still select the customer projection."""
    from api.auth_scopes import mint_key

    key = mint_key("governance:read", "governance:write", tenant_id=RELEASE_TENANT)
    session = linked["cust"].headers["X-FG-Portal-Session"]
    c = TestClient(
        linked["author"].app,
        headers={"X-API-Key": key, **PORTAL, "X-FG-Portal-Session": session},
    )
    for label, url in _read_urls(linked["asset_id"], "x").items():
        if label == "version":
            continue
        _assert_no_identity(c.get(url), label)


# ── operator view unchanged (acceptance 2) ───────────────────────────────────


def test_operator_view_is_unchanged(linked):
    op, asset_id = linked["author"], linked["asset_id"]
    row = next(a for a in op.get(GOV).json() if a["asset_id"] == asset_id)
    assert set(row) == set(GA.AssetResponse.model_fields)
    assert row["created_by_email"] == OPERATOR_EMAIL
    assert row["owner_email"] == OWNER_EMAIL
    one = op.get(f"{GOV}/{asset_id}").json()
    assert set(one) == set(GA.AssetResponse.model_fields)
    assert one["created_by_email"] == OPERATOR_EMAIL
    versions = op.get(f"{GOV}/{asset_id}/versions").json()
    assert {x["created_by_email"] for x in versions} == {OPERATOR_EMAIL}
    v = op.get(f"{GOV}/{asset_id}/versions/{one['current_version_hash']}").json()
    assert v["created_by_email"] == OPERATOR_EMAIL
    owners = op.get(f"{GOV}/{asset_id}/owners").json()
    assert owners[0]["owner_email"] == OWNER_EMAIL
    assert owners[0]["assigned_by_email"] == OPERATOR_EMAIL
    att = op.get(f"{GOV}/{asset_id}/attestations").json()
    assert att[0]["owner_email"] == OWNER_EMAIL
    rel = op.get(f"{GOV}/{asset_id}/relationships").json()
    assert rel[0]["created_by_email"] == OPERATOR_EMAIL
    pol = op.get(f"{GOV}/{asset_id}/policies").json()
    assert pol[0]["bound_by_email"] == OPERATOR_EMAIL


# ── signed content preserved ─────────────────────────────────────────────────


def test_signed_body_keeps_asset_reference_and_verifies(linked):
    from api.field_assessment import _derive_manifest_hash_from_report_json

    cust, eid, v = linked["cust"], linked["eid"], linked["rep"]["version"]
    op = export(linked["author"], eid, v, "json").json()
    body = export(cust, eid, v, "json").json()
    assert body["report"] == op["report"]
    assert _derive_manifest_hash_from_report_json(body["report"]) == op["manifest_hash"]
    assert _asset_ids_in_signed_body(body["report"]) == {linked["asset_id"]}
    verify = cust.post(f"{BASE}/{eid}/reports/{v}/verify")
    assert verify.status_code == 200 and verify.json()["valid"] is True


# ── tenant isolation (acceptance 5) ──────────────────────────────────────────


def test_customer_sees_only_own_tenant_assets(linked):
    cust, other = linked["cust"], linked["other_id"]
    listed = cust.get(GOV, params={"limit": 500}).json()
    assert other not in {a["asset_id"] for a in listed}
    assert {a["tenant_id"] for a in listed} == {RELEASE_TENANT}
    assert cust.get(f"{GOV}/{other}").status_code == 404
    for suffix in ("versions", "owners", "attestations", "relationships", "policies"):
        r = cust.get(f"{GOV}/{other}/{suffix}")
        assert r.status_code == 200 and r.json() == [], (suffix, r.text)
    assert OTHER_EMAIL not in cust.get(GOV, params={"limit": 500}).text


# ── projection contract (unit) ───────────────────────────────────────────────


def _identity_bearing_response_models() -> set[type[BaseModel]]:
    out = set()
    for obj in vars(GA).values():
        if (
            isinstance(obj, type)
            and issubclass(obj, BaseModel)
            and obj.__name__.endswith("Response")
            and not obj.__name__.startswith("Customer")
            and set(obj.model_fields) & WITHHELD
        ):
            out.add(obj)
    return out


def test_every_identity_bearing_response_has_a_customer_projection():
    assert _identity_bearing_response_models() == set(GA.CUSTOMER_PROJECTIONS)
    assert GA.CUSTOMER_WITHHELD_FIELDS == WITHHELD


@pytest.mark.parametrize("op_model", sorted(GA.CUSTOMER_PROJECTIONS, key=str))
def test_customer_model_is_operator_model_minus_identities(op_model):
    cust_model = GA.CUSTOMER_PROJECTIONS[op_model]
    assert cust_model.model_config.get("extra") == "forbid"
    assert set(cust_model.model_fields) == set(op_model.model_fields) - WITHHELD
    assert not any(n.endswith("_email") for n in cust_model.model_fields)


def test_customer_view_drops_identities_and_fails_closed_on_drift():
    from pydantic import ValidationError

    out = GA.OwnerResponse(
        ownership_id="o",
        asset_id="a",
        tenant_id="t",
        owner_email=OWNER_EMAIL,
        owner_role="primary",
        attestation_interval_days=90,
        last_attested_at=None,
        next_attestation_due_at=None,
        assigned_at="2026-12-13T00:00:00Z",
        assigned_by_email=OPERATOR_EMAIL,
    )
    view = GA._customer_view(out)
    assert isinstance(view, GA.CustomerOwnerResponse)
    assert OWNER_EMAIL not in view.model_dump_json()
    assert OPERATOR_EMAIL not in view.model_dump_json()
    with pytest.raises(ValidationError):
        GA.CustomerOwnerResponse.model_validate(
            {**view.model_dump(), "owner_email": OWNER_EMAIL}
        )


def test_customer_routes_publish_the_customer_contract():
    """Each projected read publishes the customer model as an alternative
    200 schema, as the engagement customer routes do (§14)."""
    from api.main import build_app

    spec = build_app(auth_enabled=True).openapi()
    expected = {
        GOV: "CustomerAssetResponse",
        GOV + "/{asset_id}": "CustomerAssetResponse",
        GOV + "/{asset_id}/versions": "CustomerAssetVersionResponse",
        GOV + "/{asset_id}/versions/{version_hash}": "CustomerAssetVersionResponse",
        GOV + "/{asset_id}/owners": "CustomerOwnerResponse",
        GOV + "/{asset_id}/attestations": "CustomerAttestationResponse",
        GOV + "/{asset_id}/relationships": "CustomerRelationshipResponse",
        GOV + "/{asset_id}/policies": "CustomerPolicyBindingResponse",
    }
    for path, model in expected.items():
        schema = spec["paths"][path]["get"]["responses"]["200"]["content"][
            "application/json"
        ]["schema"]
        assert f"#/components/schemas/{model}" in str(schema), path
