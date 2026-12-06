"""FG-C1-PORTAL-RELEASE-BOUNDARY-001 — customer disclosure on PostgreSQL under RLS.

This subsystem is NOT standalone. It is a tenant-scoped component of the Field Assessment Engagement Substrate.

The production identity split (as in FG-AUDIT-COVERAGE-REPAIR-001): the app
runs on a fresh LOGIN role that is NOSUPERUSER, NOBYPASSRLS and NOINHERIT;
the owner applies DDL through api.db.init_db.  Synthetic evidence seeding and
the existing QUALIFIED-decision test helper (C1-GAP-0012: production
qualification needs production gates) run on the owner connection; every
customer, QA and disclosure request runs over HTTP on the restricted role.

Proves on a real PostgreSQL major (16 and 18 in CI):
* the snapshot query, canonical report-state evaluation, disclosure audit
  write, commit and tenant re-bind work under forced RLS (no 500, no
  ObjectDeletedError);
* pre-release, authorized draft review and FINAL release disclose exactly
  what the SQLite suite proves, and live mutation never reaches the
  customer;
* tenant B can neither see tenant A's engagement nor A's disclosure audit rows.

Skips without FG_DB_URL (PostgreSQL); fails when FG_EXPECT_PG_MAJOR is set.
Customers use the production pnu1 named-user session (portal users,
memberships and sessions issued through api.portal_user_authority on the
restricted role).  Every operator workflow step (engagement policy PATCH,
version creation, submit-for-review, QA approval, version approval) and every
customer request runs over HTTP on the restricted role.  The owner
connection is used only for schema construction (api.db.init_db), synthetic
seeding and the existing QUALIFIED-decision helper.

Schema and transaction defects found by hardening H-04 (C1-GAP-0028 json
report columns, C1-GAP-0029 post-commit tenant context) are repaired by
FG-C1-PG-RUNTIME-INTEGRITY-001: the harness (tests/pg_runtime_support.py)
builds the canonical schema and no longer alters it. Legacy grant sessions
still do not validate on PostgreSQL (C1-GAP-0030, pending a founder decision).
Fixed in this change: the post-commit refresh in engagement PATCH and in the
report-version create / submit-for-review / approve routes now re-binds the
tenant (previously 500 under forced RLS).

All tenants, keys and rows are synthetic.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from types import SimpleNamespace
from typing import Any

import pytest
from sqlalchemy import text

BASE = "/field-assessment/engagements"
PORTAL = {"X-Portal-Source": "client-portal"}


@pytest.fixture(scope="module")
def pg() -> Iterator[SimpleNamespace]:
    from tests.pg_runtime_support import restricted_runtime

    with restricted_runtime("cdb") as ns:
        # FG-C1-PG-RUNTIME-INTEGRITY-001 (C1-GAP-0028) is repaired: the
        # canonical construction path yields JSONB and the harness asserts it
        # instead of aligning the column.
        types = dict(
            ns.owner_sql(
                "SELECT column_name, data_type FROM information_schema.columns"
                " WHERE table_name = 'governance_reports'"
                " AND column_name IN ('report_json', 'section_hashes')"
            )
        )
        assert types == {"report_json": "jsonb", "section_hashes": "jsonb"}, types
        yield ns


def _engagement(pg: SimpleNamespace, w: str = "A") -> dict[str, Any]:
    from tests.test_report_proof import _synthetic as S

    author = pg.client(**{"X-API-Key": pg.author[w]})
    eid = S.create_engagement(
        author, f"Synthetic Disclosure Org {uuid.uuid4().hex[:6]}"
    )
    pg.as_owner(
        S.seed,
        eid,
        synthetic=False,
        tamper=False,
        failed_job=False,
        tenant=pg.tenants[w],
        proof_level="TEST_FIXTURE_ONLY",
    )
    rep = S.generate_report(author, eid)
    return {"eid": eid, "rep": rep, "author": author, "w": w}


def _customer(pg: SimpleNamespace, e: dict[str, Any]) -> Any:
    """Production pnu1 named-user session bound to exactly one engagement."""
    from api import portal_user_authority as pua
    from api.db import get_sessionmaker

    tenant = pg.tenants[e["w"]]
    tag = uuid.uuid4().hex[:8]
    db = get_sessionmaker()()
    try:
        user = pua.find_or_create_portal_user(
            db,
            tenant_id=tenant,
            oidc_provider="auth0",
            oidc_issuer="https://synthetic-idp.example.test/",
            oidc_subject=f"auth0|cdb-{tag}",
            email=f"cdb-{tag}@example.test",
        )
        pua._set_tenant_rls(db, tenant)
        membership = pua._create_membership(
            db,
            portal_user_id=user.id,
            tenant_id=tenant,
            portal_role="viewer",
            engagement_id=e["eid"],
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
            "X-API-Key": pg.bff[e["w"]],
            **PORTAL,
            "X-FG-Portal-Session": session.raw_token,
        }
    )


def _snapshot_count(pg: SimpleNamespace, rid: str) -> int:
    (n,) = pg.owner_sql(
        "SELECT json_array_length((report_json::json)->'normalized_findings')"
        " FROM governance_reports WHERE id = :r",
        r=rid,
    )[0]
    return int(n)


def test_runtime_role_is_restricted(pg: SimpleNamespace) -> None:
    su, bypass = pg.owner_sql(
        "SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname = :r", r=pg.role
    )[0]
    assert su is False and bypass is False


def test_pre_release_disclosure_and_audit_under_rls(pg: SimpleNamespace) -> None:
    e = _engagement(pg)
    cust = _customer(pg, e)
    live = e["author"].get(f"{BASE}/{e['eid']}/findings").json()
    assert live["total_count"] > 0
    r = cust.get(f"{BASE}/{e['eid']}/findings")
    assert r.status_code == 200, r.text
    assert r.json()["items"] == [] and r.json()["disclosure"]["state"] == (
        "NOT_RELEASED"
    )
    s = cust.get(f"{BASE}/{e['eid']}/summary")
    assert s.status_code == 200 and s.json()["total_findings"] is None
    road = cust.get(f"{BASE}/{e['eid']}/remediation-roadmap")
    assert road.status_code == 200 and road.json()["phases"] == []
    eng = cust.get(f"{BASE}/{e['eid']}").json()
    assert "assessor_id" not in eng
    for suffix in ("audit-events", "scan-results", "portal-grants", "scan-jobs"):
        d = cust.get(f"{BASE}/{e['eid']}/{suffix}")
        assert d.status_code == 403 and d.json()["code"] == "PORTAL_DISCLOSURE_DENIED"
    rows = pg.owner_sql(
        "SELECT reason_code, tenant_id FROM fa_engagement_audit_events"
        " WHERE engagement_id = :e AND event_type = 'portal.disclosure_decided'",
        e=e["eid"],
    )
    assert len(rows) >= 3
    assert {r[0] for r in rows} == {"DISCLOSURE_NOT_RELEASED"}
    assert {r[1] for r in rows} == {pg.tenants["A"]}


def test_draft_review_discloses_snapshot_under_rls(pg: SimpleNamespace) -> None:
    e = _engagement(pg)
    ok = e["author"].patch(
        f"{BASE}/{e['eid']}",
        json={
            "engagement_metadata": {
                "report_access_policy": {"customer_draft_review": True}
            }
        },
    )
    assert ok.status_code == 200, ok.text
    cust = _customer(pg, e)
    r = cust.get(f"{BASE}/{e['eid']}/findings", params={"limit": 100})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["disclosure"]["state"] == "DRAFT_REVIEW"
    assert body["total_count"] == _snapshot_count(pg, e["rep"]["report_id"])


def test_final_release_is_snapshot_bound_under_rls(pg: SimpleNamespace) -> None:
    from tests._assurance_actors import reviewer
    from tests.test_governed_delivery import _inject_qualification
    from tests.test_report_proof import _synthetic as S

    e = _engagement(pg)
    eid, rid = e["eid"], e["rep"]["report_id"]
    qa = pg.client(
        **{"X-API-Key": pg.author["A"], **reviewer("auth0|pg-independent-qa")}
    )
    created = e["author"].post(f"{BASE}/{eid}/reports/{rid}/versions")
    assert created.status_code in (200, 201), created.text
    vid = created.json()["id"]
    sub = e["author"].post(
        f"{BASE}/{eid}/reports/{rid}/versions/{vid}/submit-for-review"
    )
    assert sub.status_code == 200, sub.text
    qa_ok = qa.post(
        f"{BASE}/{eid}/reports/{rid}/qa-approve",
        json={"reviewer_name": "display only"},
    )
    assert qa_ok.status_code == 200, qa_ok.text
    ap = qa.post(
        f"{BASE}/{eid}/reports/{rid}/versions/{vid}/approve",
        json={"reviewer_name": "QA", "reviewer_role": "QA Lead"},
    )
    assert ap.status_code == 200, ap.text
    cust = _customer(pg, e)
    # QA approval alone is not release.
    assert cust.get(f"{BASE}/{eid}/findings").json()["disclosure"]["state"] == (
        "NOT_RELEASED"
    )
    pg.as_owner(_inject_qualification, pg.tenants["A"], eid, rid, vid)
    r = cust.get(f"{BASE}/{eid}/findings", params={"limit": 100})
    assert r.status_code == 200, r.text
    before = r.json()
    assert before["disclosure"]["state"] == "RELEASED"
    assert before["total_count"] == _snapshot_count(pg, rid)
    # Live mutation after release never reaches the customer.
    pg.as_owner(S.seed_bulk_findings, eid, 4, tenant=pg.tenants["A"])
    with pg.su.begin() as conn:
        conn.execute(
            text(
                "UPDATE fa_normalized_findings SET title = 'LIVE EDIT'"
                " WHERE engagement_id = :e"
            ),
            {"e": eid},
        )
    after = cust.get(f"{BASE}/{eid}/findings", params={"limit": 100}).json()
    assert after["total_count"] == before["total_count"]
    assert "LIVE EDIT" not in {i["title"] for i in after["items"]}
    ver = cust.post(f"{BASE}/{eid}/reports/{e['rep']['version']}/verify")
    assert ver.status_code == 200, ver.text


def test_cross_tenant_isolation_under_rls(pg: SimpleNamespace) -> None:
    a = _engagement(pg, "A")
    b = _engagement(pg, "B")
    cust_b = _customer(pg, b)
    for suffix in ("", "/findings", "/summary"):
        r = cust_b.get(f"{BASE}/{a['eid']}{suffix}")
        assert r.status_code in (403, 404), (suffix, r.status_code)
    # Interleave tenants on the shared pool; each sees only its own engagement.
    cust_a = _customer(pg, a)
    for _ in range(3):
        assert [x["id"] for x in cust_a.get(BASE).json()["items"]] == [a["eid"]]
        assert [x["id"] for x in cust_b.get(BASE).json()["items"]] == [b["eid"]]
    rows = pg.owner_sql(
        "SELECT DISTINCT tenant_id FROM fa_engagement_audit_events"
        " WHERE engagement_id = :e AND event_type = 'portal.disclosure_decided'",
        e=a["eid"],
    )
    assert {r[0] for r in rows} <= {pg.tenants["A"]}


def test_listing_and_credential_binding_under_rls(pg: SimpleNamespace) -> None:
    """Hardening H-01/H-02 on PostgreSQL: the pre-release customer listing
    discloses no version, and the portal-bound BFF credential never gets the
    operator view without the portal origin."""
    e = _engagement(pg)
    cust = _customer(pg, e)
    listing = cust.get(f"{BASE}/{e['eid']}/reports")
    assert listing.status_code == 200, listing.text
    assert listing.json()["items"] == [] and listing.json()["total"] == 0
    assert "release_blockers" not in listing.text
    operator = e["author"].get(f"{BASE}/{e['eid']}/reports")
    assert operator.status_code == 200 and operator.json()["total"] >= 1
    bare = pg.client(**{"X-API-Key": pg.bff[e["w"]]})
    for suffix in ("/findings", "/reports", "/audit-events"):
        r = bare.get(f"{BASE}/{e['eid']}{suffix}")
        assert r.status_code == 403 and r.json()["code"] == "PORTAL_ORIGIN_REQUIRED"


def test_assessment_result_is_tenant_and_engagement_scoped_under_rls(
    pg: SimpleNamespace,
) -> None:
    """FG-C1-FINDING-DOMAIN-MAPPING-AUTHORITY-001 on PostgreSQL: each report's
    assessment result is generated on the restricted role and contains exactly
    its own engagement's findings, never another tenant's."""
    engagements = [_engagement(pg, "A"), _engagement(pg, "B")]
    findings: dict[str, set[str]] = {}
    for e in engagements:
        findings[e["eid"]] = {
            r[0]
            for r in pg.owner_sql(
                "SELECT id FROM fa_normalized_findings"
                " WHERE engagement_id = :e AND tenant_id = :t",
                e=e["eid"],
                t=pg.tenants[e["w"]],
            )
        }
        assert findings[e["eid"]]
    for e in engagements:
        ((report_json,),) = pg.owner_sql(
            "SELECT report_json FROM governance_reports"
            " WHERE engagement_id = :e ORDER BY version DESC LIMIT 1",
            e=e["eid"],
        )
        intel = report_json["assessment_intelligence"]
        assert intel["scope"] == {
            "tenant_id": pg.tenants[e["w"]],
            "engagement_id": e["eid"],
            "assessment_type": "ai_governance",
        }
        ids = {x["finding_id"] for x in intel["finding_inventory"]}
        assert ids == findings[e["eid"]]
        others = set().union(*(v for k, v in findings.items() if k != e["eid"]))
        assert not ids & others
        assert "data_governance" not in {f["domain"] for f in report_json["findings"]}
