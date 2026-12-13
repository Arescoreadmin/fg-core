"""FG-C1-GOVERNANCE-ASSET-CUSTOMER-PROJECTION-001 (I-14, RF-001) on PostgreSQL.

This subsystem is NOT standalone. It is a tenant-scoped component of the Field Assessment Engagement Substrate.

The governance asset customer projection on a real PostgreSQL major, served
by the restricted runtime role (tests/pg_runtime_support.py: NOSUPERUSER,
NOBYPASSRLS, NOINHERIT). The customer uses the production pnu1 named-user
session. Seeding runs on the owner connection; every read runs over HTTP on
the restricted role.

Proves:
* portal-origin governance asset reads carry no operator or owner identity;
* the operator view is unchanged;
* tenant B's customer never sees tenant A's assets.

Skips without FG_DB_URL (PostgreSQL); fails when FG_EXPECT_PG_MAJOR is set.
All tenants, keys and rows are synthetic.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from types import SimpleNamespace
from typing import Any

import pytest

from tests.test_assessment_assurance.test_customer_disclosure_boundary import _keys
from tests.test_assessment_assurance.test_governance_asset_customer_projection import (
    OPERATOR_EMAIL,
    OWNER_EMAIL,
    WITHHELD,
    _read_urls,
    _seed_assets,
)

PORTAL = {"X-Portal-Source": "client-portal"}
GOV = "/governance/assets"


@pytest.fixture(scope="module")
def pg() -> Iterator[SimpleNamespace]:
    from tests.pg_runtime_support import restricted_runtime

    with restricted_runtime("gap") as ns:
        yield ns


def _customer(pg: SimpleNamespace, w: str) -> Any:
    """Production pnu1 named-user session for tenant ``w``."""
    from api import portal_user_authority as pua
    from api.db import get_sessionmaker
    from tests.test_report_proof import _synthetic as S

    author = pg.client(**{"X-API-Key": pg.author[w]})
    eid = S.create_engagement(author, f"Synthetic Asset Org {uuid.uuid4().hex[:6]}")
    tenant = pg.tenants[w]
    tag = uuid.uuid4().hex[:8]
    db = get_sessionmaker()()
    try:
        user = pua.find_or_create_portal_user(
            db,
            tenant_id=tenant,
            oidc_provider="auth0",
            oidc_issuer="https://synthetic-idp.example.test/",
            oidc_subject=f"auth0|gap-{tag}",
            email=f"gap-{tag}@example.test",
        )
        pua._set_tenant_rls(db, tenant)
        membership = pua._create_membership(
            db,
            portal_user_id=user.id,
            tenant_id=tenant,
            portal_role="viewer",
            engagement_id=eid,
        )
        session = pua.create_session(
            db,
            portal_user_id=user.id,
            tenant_id=tenant,
            auth_version_snapshot=membership.auth_version,
            portal_membership_id=membership.id,
        )
        db.commit()
    finally:
        db.close()
    return pg.client(
        **{
            "X-API-Key": pg.bff[w],
            **PORTAL,
            "X-FG-Portal-Session": session.raw_token,
        }
    )


@pytest.fixture(scope="module")
def seeded(pg: SimpleNamespace) -> dict[str, Any]:
    a = pg.as_owner(_seed_assets, pg.tenants["A"], OPERATOR_EMAIL, OWNER_EMAIL)
    b_email = "tenant-b.i14@other-tenant.example"
    b = pg.as_owner(_seed_assets, pg.tenants["B"], b_email, b_email)
    return {"a": a["asset_id"], "b": b["asset_id"], "b_email": b_email}


def test_runtime_role_is_restricted(pg: SimpleNamespace) -> None:
    (row,) = pg.owner_sql(
        "SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname = :r", r=pg.role
    )
    assert tuple(row) == (False, False)


def test_customer_reads_carry_no_identity_under_rls(
    pg: SimpleNamespace, seeded: dict[str, Any]
) -> None:
    cust = _customer(pg, "A")
    asset = cust.get(f"{GOV}/{seeded['a']}")
    assert asset.status_code == 200, asset.text
    for label, url in _read_urls(
        seeded["a"], asset.json()["current_version_hash"]
    ).items():
        r = cust.get(url)
        assert r.status_code == 200, (label, r.status_code, r.text)
        assert OPERATOR_EMAIL not in r.text and OWNER_EMAIL not in r.text, label
        assert not (_keys(r.json()) & WITHHELD), label
    row = next(x for x in cust.get(GOV).json() if x["asset_id"] == seeded["a"])
    assert row["next_attestation_due"] is not None
    assert len(cust.get(f"{GOV}/{seeded['a']}/owners").json()) == 1


def test_operator_view_unchanged_under_rls(
    pg: SimpleNamespace, seeded: dict[str, Any]
) -> None:
    op = pg.client(**{"X-API-Key": pg.author["A"]})
    one = op.get(f"{GOV}/{seeded['a']}").json()
    assert one["created_by_email"] == OPERATOR_EMAIL
    owners = op.get(f"{GOV}/{seeded['a']}/owners").json()
    assert owners[0]["owner_email"] == OWNER_EMAIL
    assert owners[0]["assigned_by_email"] == OPERATOR_EMAIL


def test_customer_tenant_isolation_under_rls(
    pg: SimpleNamespace, seeded: dict[str, Any]
) -> None:
    cust_b = _customer(pg, "B")
    listed = cust_b.get(GOV, params={"limit": 500})
    assert listed.status_code == 200, listed.text
    ids = {x["asset_id"] for x in listed.json()}
    assert seeded["b"] in ids and seeded["a"] not in ids
    assert cust_b.get(f"{GOV}/{seeded['a']}").status_code == 404
    for suffix in ("versions", "owners", "attestations", "relationships", "policies"):
        r = cust_b.get(f"{GOV}/{seeded['a']}/{suffix}")
        assert r.status_code == 200 and r.json() == [], (suffix, r.text)
    assert seeded["b_email"] not in listed.text
