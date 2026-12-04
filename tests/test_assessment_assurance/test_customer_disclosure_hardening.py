"""FG-C1-PORTAL-RELEASE-BOUNDARY-001 — pre-merge hardening (H-01, H-02, H-03, H-05, H-06).

This subsystem is NOT standalone. It is a tenant-scoped component of the Field Assessment Engagement Substrate.

H-01  Origin metadata only restricts; a portal-bound credential (scope
      ``portal:bff``) never acts in operator mode; ambiguous origin fails closed.
H-02  Customer report listings (canonical and portal workspace) list only
      versions the customer may open, through an explicit projection.
H-03  Containment: grant revocation stops every customer route on the next
      request of an existing session.
H-05  Snapshot selection is not truncated: a release is never hidden behind
      newer drafts; the newest release wins.
H-06  Withheld aggregates are null, and customer bodies match the published
      customer contract.

FINAL-path note: QA and version approval run through the real routes; the
QUALIFIED decision uses the existing ``_inject_qualification`` helper
(C1-GAP-0012), exactly as in the boundary suite.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from services.field_assessment import customer_disclosure as CD
from tests.test_assessment_assurance.conftest import (
    RELEASE_TENANT,
    _version,
    export,
    qa_approve,
    qa_reject,
)
from tests.test_assessment_assurance.test_customer_disclosure_boundary import (
    _isolated_portal_auth_rate_limit,  # noqa: F401  (autouse limiter reset)
    _release_customer,
    _release_final,
    _snapshot_ids,
)
from tests.test_assessment_assurance.test_draft_access import (
    _enable_customer_draft_review,
    _portal_customer,
)
from tests.test_report_proof import _synthetic as S

BASE = "/field-assessment/engagements"
REPO = Path(__file__).resolve().parents[2]


def _code(r: Any) -> str:
    try:
        body = r.json()
    except Exception:  # noqa: BLE001
        return ""
    if isinstance(body.get("detail"), dict):
        return str(body["detail"].get("code", ""))
    return str(body.get("code", ""))


def _grant_session(platform: Any, eid: str) -> str:
    grant = (
        platform.client("assessor")
        .post(f"{BASE}/{eid}/portal-grants", json={"ttl_days": 14})
        .json()
    )
    return (
        platform.client("portal_bff")
        .post("/portal/authenticate", json={"secret": grant["raw_secret"]})
        .json()["session_id"]
    )


def _get(platform: Any, url: str, headers: list[tuple[str, str]]) -> Any:
    return TestClient(platform.app).get(url, headers=headers)


# ── H-01 credential / origin confusion matrix ────────────────────────────────

ORIGINS: dict[str, list[tuple[str, str]]] = {
    "absent": [],
    "exact": [("X-Portal-Source", "client-portal")],
    "other_value": [("X-Portal-Source", "operator-console")],
    "case_variant": [("X-Portal-Source", "Client-Portal")],
    "duplicate_exact": [
        ("X-Portal-Source", "client-portal"),
        ("X-Portal-Source", "client-portal"),
    ],
    "duplicate_mixed": [
        ("X-Portal-Source", "operator-console"),
        ("X-Portal-Source", "client-portal"),
    ],
    "duplicate_mixed_reversed": [
        ("X-Portal-Source", "client-portal"),
        ("X-Portal-Source", "operator-console"),
    ],
}
_AMBIGUOUS = {
    "other_value",
    "case_variant",
    "duplicate_exact",
    "duplicate_mixed",
    "duplicate_mixed_reversed",
}


@pytest.mark.parametrize("origin", sorted(ORIGINS))
@pytest.mark.parametrize("with_session", [False, True])
def test_portal_bound_credential_never_gets_operator_mode(
    platform: Any, northstar: dict[str, Any], origin: str, with_session: bool
) -> None:
    eid = northstar["eid"]
    session = _grant_session(platform, eid)
    headers = [("X-API-Key", platform.keys["portal_bff"]), *ORIGINS[origin]]
    if with_session:
        headers.append(("X-FG-Portal-Session", session))
    for suffix in ("/findings", "/audit-events", "/summary", ""):
        r = _get(platform, f"{BASE}/{eid}{suffix}", headers)
        if origin == "absent":
            assert r.status_code == 403 and _code(r) == "PORTAL_ORIGIN_REQUIRED", (
                suffix,
                r.text,
            )
        elif origin in _AMBIGUOUS:
            assert r.status_code == 403 and _code(r) == "PORTAL_ORIGIN_INVALID", (
                suffix,
                r.text,
            )
        elif not with_session:
            assert r.status_code == 403, (suffix, r.text)
        else:
            # Exact origin + valid session: customer mode only.
            if suffix == "/audit-events":
                assert r.status_code == 403, r.text
            else:
                assert r.status_code == 200, r.text
                assert "assessor_id" not in r.text
                if suffix in ("/findings", "/summary"):
                    assert r.json()["disclosure"]["state"] == "NOT_RELEASED"
        assert r.headers.get("cache-control") == "no-store" or r.status_code == 200


@pytest.mark.parametrize("origin", sorted(ORIGINS))
def test_operator_credential_is_restricted_never_elevated_by_origin(
    platform: Any, northstar: dict[str, Any], origin: str
) -> None:
    eid = northstar["eid"]
    headers = [("X-API-Key", platform.keys["assessor"]), *ORIGINS[origin]]
    r = _get(platform, f"{BASE}/{eid}/findings", headers)
    if origin == "absent":
        # Legitimate operator credential, no portal origin: operator view.
        assert r.status_code == 200 and r.json()["total_count"] > 0
        assert "disclosure" not in r.json()
    elif origin in _AMBIGUOUS:
        assert r.status_code == 403 and _code(r) == "PORTAL_ORIGIN_INVALID"
    else:
        # Portal origin without a customer session: denied, never operator.
        assert r.status_code == 403


def test_customer_session_without_credential_is_unauthenticated(
    platform: Any, northstar: dict[str, Any]
) -> None:
    eid = northstar["eid"]
    session = _grant_session(platform, eid)
    r = _get(
        platform,
        f"{BASE}/{eid}/findings",
        [*ORIGINS["exact"], ("X-FG-Portal-Session", session)],
    )
    assert r.status_code in (401, 403)
    assert "items" not in r.text


@pytest.mark.parametrize(
    "method,path",
    [
        ("POST", "/portal/authenticate"),
        ("POST", "/portal/named-users/enroll"),
    ],
)
def test_portal_bound_credential_reaches_bootstrap_routes(
    platform: Any, method: str, path: str
) -> None:
    r = TestClient(platform.app).request(
        method,
        path,
        headers={"X-API-Key": platform.keys["portal_bff"]},
        json={"secret": "not-a-real-secret"},
    )
    assert _code(r) not in ("PORTAL_ORIGIN_REQUIRED", "PORTAL_ORIGIN_INVALID")


def test_portal_bound_credential_cannot_reach_other_operator_surfaces(
    platform: Any,
) -> None:
    for method, path in (
        ("GET", "/portal/grants"),
        ("POST", "/portal/grants"),
        ("GET", "/governance/assets"),
        ("GET", "/admin/tenants"),
    ):
        r = TestClient(platform.app).request(
            method, path, headers={"X-API-Key": platform.keys["portal_bff"]}
        )
        assert r.status_code == 403 and _code(r) == "PORTAL_ORIGIN_REQUIRED", (
            method,
            path,
            r.text,
        )


def test_bff_credential_is_server_side_only() -> None:
    portal = REPO / "apps" / "portal"
    offenders = []
    for f in portal.rglob("*.ts*"):
        if "node_modules" in f.parts or ".next" in f.parts:
            continue
        text = f.read_text(encoding="utf-8", errors="ignore")
        if "NEXT_PUBLIC_CORE_API_KEY" in text or "NEXT_PUBLIC_CORE_TENANT" in text:
            offenders.append(str(f.relative_to(REPO)))
        if "CORE_API_KEY" in text and not (
            f.relative_to(portal).parts[:2] == ("app", "api")
        ):
            offenders.append(str(f.relative_to(REPO)))
    assert offenders == []


# ── H-02 report listings ─────────────────────────────────────────────────────


def _both_listings(cust: TestClient, eid: str) -> tuple[Any, Any]:
    canonical = cust.get(f"{BASE}/{eid}/reports")
    workspace = cust.get("/portal/engagement/reports", params={"engagement_id": eid})
    return canonical, workspace


def test_pre_release_listings_disclose_no_versions(platform, northstar):
    eid = northstar["eid"]
    cust, _ = _portal_customer(platform, eid)
    for r in _both_listings(cust, eid):
        assert r.status_code == 200, r.text
        body = r.json()
        assert body["items"] == [] and body["total"] == 0, body
        assert "release_blockers" not in r.text
        assert r.headers.get("cache-control") == "no-store"
    # The operator listing is unchanged.
    op = platform.client("assessor").get(f"{BASE}/{eid}/reports").json()
    assert op["total"] >= 1 and "release_blockers" in op["items"][0]["report_state"]


def test_draft_review_listing_is_projected(platform, northstar):
    eid, v = northstar["eid"], northstar["report"]["version"]
    _enable_customer_draft_review(platform, eid)
    cust, _ = _portal_customer(platform, eid)
    canonical, workspace = _both_listings(cust, eid)
    for k in ("items", "total"):
        assert canonical.json()[k] == workspace.json()[k], k
    items = canonical.json()["items"]
    assert [i["version"] for i in items] == [v]
    item = items[0]
    assert set(item) == {
        "report_id",
        "version",
        "status",
        "compiled_at",
        "compiled_by",
        "report_type",
        "qa_approved_by",
        "qa_approved_at",
        "report_state",
        "manifest_hash",
    }
    assert set(item["report_state"]) == {"state", "marking"}
    assert item["compiled_by"] is None and item["qa_approved_by"] is None
    assert item["manifest_hash"]  # verification reference for an openable draft


def test_listing_hides_later_unreleased_versions(release):
    _release_final(release)
    cust = _release_customer(release)
    eid = release["eid"]
    before = _both_listings(cust, eid)
    assert [i["version"] for i in before[0].json()["items"]] == [
        release["rep"]["version"]
    ]
    # Hidden internal activity: new drafts, one QA-rejected.
    for _ in range(3):
        S.generate_report(release["author"], eid)
    late = S.generate_report(release["author"], eid)
    qa_reject(release["qa"], eid, late["report_id"])
    after = _both_listings(cust, eid)
    for b, a in zip(before, after):
        assert a.status_code == 200 and a.json() == b.json()
    op_total = release["author"].get(f"{BASE}/{eid}/reports").json()["total"]
    assert op_total == release["rep"]["version"] + 4


def test_listing_pagination_counts_visible_versions_only(release):
    _release_final(release)
    cust = _release_customer(release)
    eid = release["eid"]
    for _ in range(3):
        S.generate_report(release["author"], eid)
    page = cust.get(f"{BASE}/{eid}/reports", params={"limit": 1, "offset": 1})
    assert page.json() == {"items": [], "limit": 1, "offset": 1, "total": 1}


# ── H-03 containment ─────────────────────────────────────────────────────────


def test_grant_revocation_contains_every_customer_route(release):
    _release_final(release)
    cust = _release_customer(release)
    eid, v = release["eid"], release["rep"]["version"]
    fid = cust.get(f"{BASE}/{eid}/findings").json()["items"][0]["finding_id"]
    routes = {
        "findings": lambda: cust.get(f"{BASE}/{eid}/findings"),
        "finding": lambda: cust.get(f"{BASE}/{eid}/findings/{fid}"),
        "summary": lambda: cust.get(f"{BASE}/{eid}/summary"),
        "roadmap": lambda: cust.get(f"{BASE}/{eid}/remediation-roadmap"),
        "reports": lambda: cust.get(f"{BASE}/{eid}/reports"),
        "workspace": lambda: cust.get(
            "/portal/engagement/reports", params={"engagement_id": eid}
        ),
        "report": lambda: cust.get(f"{BASE}/{eid}/reports/{v}"),
        "export": lambda: export(cust, eid, v, "json"),
        "verify": lambda: cust.post(f"{BASE}/{eid}/reports/{v}/verify"),
        "engagement": lambda: cust.get(f"{BASE}/{eid}"),
    }
    before = {k: f().status_code for k, f in routes.items()}
    assert all(s == 200 for s in before.values()), before
    revoked = release["author"].delete(
        f"{BASE}/{eid}/portal-grants/{release['grant_id']}"
    )
    assert revoked.status_code in (200, 204), revoked.text
    after = {k: f() for k, f in routes.items()}
    leaked = {k: r.status_code for k, r in after.items() if r.status_code < 400}
    assert leaked == {}, leaked
    for r in after.values():
        assert "normalized_findings" not in r.text and "finding_id" not in r.text


# ── H-05 snapshot selection ──────────────────────────────────────────────────


def _finalize(release: dict[str, Any], rep: dict[str, Any]) -> None:
    from tests.test_governed_delivery import _inject_qualification

    c, qa, eid = release["author"], release["qa"], release["eid"]
    rid = rep["report_id"]
    vid = _version(c, qa, eid, rid)
    assert qa_approve(qa, eid, rid).status_code == 200
    ok = qa.post(
        f"{BASE}/{eid}/reports/{rid}/versions/{vid}/approve",
        json={"reviewer_name": "QA", "reviewer_role": "QA Lead"},
    )
    assert ok.status_code == 200, ok.text
    _inject_qualification(RELEASE_TENANT, eid, rid, vid)
    assert export(c, eid, rep["version"]).json()["report_state"]["state"] == "FINAL"


def test_release_is_not_hidden_behind_more_than_25_newer_drafts(release):
    _release_final(release)
    cust = _release_customer(release)
    eid = release["eid"]
    before = cust.get(f"{BASE}/{eid}/findings", params={"limit": 100}).json()
    assert before["disclosure"]["state"] == "RELEASED"
    for _ in range(27):
        S.generate_report(release["author"], eid)
    after = cust.get(f"{BASE}/{eid}/findings", params={"limit": 100}).json()
    assert after == before
    summary = cust.get(f"{BASE}/{eid}/summary").json()
    assert summary["disclosure"]["report_version"] == release["rep"]["version"]


def test_newest_release_wins_among_multiple_releases(release):
    _release_final(release)
    eid = release["eid"]
    second = S.generate_report(release["author"], eid)
    _finalize(release, second)
    S.generate_report(release["author"], eid)  # newer unreleased draft
    cust = _release_customer(release)
    body = cust.get(f"{BASE}/{eid}/findings", params={"limit": 100}).json()
    assert body["disclosure"]["state"] == "RELEASED"
    assert body["disclosure"]["report_version"] == second["version"]
    assert {i["finding_id"] for i in body["items"]} <= _snapshot_ids(
        second["report_id"]
    )
    listed = cust.get(f"{BASE}/{eid}/reports").json()
    assert sorted(i["version"] for i in listed["items"]) == sorted(
        [release["rep"]["version"], second["version"]]
    )


def test_chooser_consumes_lazy_candidates_without_truncation():
    from types import SimpleNamespace

    final = SimpleNamespace(version=1, qa_approved_by="qa", id="f")
    drafts = [
        SimpleNamespace(version=v, qa_approved_by=None, id=f"d{v}")
        for v in range(60, 1, -1)
    ]
    seen: list[int] = []

    def lazy(items):
        for it in items:
            seen.append(it.version)
            yield it

    d = CD.choose_disclosure_snapshot(
        lazy([*drafts, final]),
        approved_records=lazy([final]),
        state_of=lambda r: "FINAL" if r is final else "DRAFT",
        draft_access=lambda st: (False, "DRAFT_ACCESS_NOT_PERMITTED"),
    )
    assert d.state == CD.STATE_RELEASED and d.record is final
    # Only the approved candidate was evaluated for release.
    assert d.evaluated_versions == (1,)


# ── H-06 contract ────────────────────────────────────────────────────────────


def test_withheld_values_are_null_and_bodies_match_contract(platform, northstar):
    eid = northstar["eid"]
    cust, _ = _portal_customer(platform, eid)
    checks = {
        "": CD.CustomerEngagement,
        "/findings": CD.CustomerFindingList,
        "/summary": CD.CustomerSummary,
        "/remediation-roadmap": CD.CustomerRoadmap,
    }
    for suffix, model in checks.items():
        body = cust.get(f"{BASE}/{eid}{suffix}").json()
        model.model_validate(body)
    assert cust.get(f"{BASE}/{eid}/findings").json()["total_count"] is None
    road = cust.get(f"{BASE}/{eid}/remediation-roadmap").json()
    assert road["total_open_findings"] is None
    CD.CustomerEngagementList.model_validate(cust.get(BASE).json())


def test_customer_contract_rejects_unreviewed_fields():
    from pydantic import ValidationError

    body = {
        "id": "e",
        "client_name": "c",
        "client_domain": None,
        "assessment_type": None,
        "status": "in_progress",
        "scheduled_date": None,
        "created_at": None,
        "updated_at": None,
        "engagement_metadata": {},
        "schema_version": "1.0",
    }
    CD.CustomerEngagement.model_validate(body)
    with pytest.raises(ValidationError):
        CD.CustomerEngagement.model_validate({**body, "assessor_id": "internal"})


def test_openapi_publishes_customer_alternatives(platform):
    spec = platform.app.openapi()
    paths = {
        f"{BASE}": "CustomerEngagementList",
        f"{BASE}/{{engagement_id}}": "CustomerEngagement",
        f"{BASE}/{{engagement_id}}/findings": "CustomerFindingList",
        f"{BASE}/{{engagement_id}}/findings/{{finding_id}}": "CustomerFinding",
        f"{BASE}/{{engagement_id}}/summary": "CustomerSummary",
        f"{BASE}/{{engagement_id}}/remediation-roadmap": "CustomerRoadmap",
    }
    for path, model in paths.items():
        schema = spec["paths"][path]["get"]["responses"]["200"]["content"][
            "application/json"
        ]["schema"]
        refs = {x.get("$ref", "").rsplit("/", 1)[-1] for x in schema["anyOf"]}
        assert model in refs, (path, refs)


def test_handlers_treat_portal_bound_credential_as_customer_access():
    """Defence in depth behind the middleware: a portal:bff credential is
    customer access in the handlers even without the origin header."""
    from types import SimpleNamespace

    from api.field_assessment import _is_portal_origin

    def req(scopes, headers=None):
        return SimpleNamespace(
            headers=headers or {},
            state=SimpleNamespace(auth=SimpleNamespace(scopes=set(scopes))),
        )

    assert _is_portal_origin(req({"governance:read", "portal:bff"})) is True
    assert _is_portal_origin(req({"governance:read"})) is False
    assert (
        _is_portal_origin(
            req({"governance:read"}, {"x-portal-source": "client-portal"})
        )
        is True
    )


def test_report_envelopes_carry_no_reviewer_identity_or_internal_blockers(release):
    """H-02 (report document channel): the unsigned report_state envelope and
    the PDF rendering for portal origin carry no reviewer subject identifier
    and no internal release blockers; the signed report body is unchanged."""
    import io

    from pypdf import PdfReader

    _release_final(release)
    cust = _release_customer(release)
    eid, v = release["eid"], release["rep"]["version"]
    subject = "auth0|northstar-independent-qa"
    doc = cust.get(f"{BASE}/{eid}/reports/{v}")
    ex = export(cust, eid, v, "json")
    for r in (doc, ex):
        assert r.status_code == 200, r.text
        st = r.json()["report_state"]
        assert "release_blockers" not in st and "qa_approved_by" not in st
        assert set(st) <= set(CD._CUSTOMER_REPORT_STATE_KEYS)
        assert st["state"] == "FINAL"
        assert subject not in r.text
    op = export(release["author"], eid, v, "json").json()
    assert op["report_state"]["qa_approved_by"] == subject  # operator unchanged
    assert ex.json()["report"] == op["report"]  # signed body untouched
    pdf = export(cust, eid, v, "pdf")
    assert pdf.status_code == 200
    text = "".join(
        p.extract_text() or "" for p in PdfReader(io.BytesIO(pdf.content)).pages
    )
    assert subject not in text and CD.CUSTOMER_QA_REVIEWER in text


def test_customer_pdf_state_never_renders_withheld_blockers_as_none():
    st = CD.customer_pdf_report_state(
        {"qa_approved_by": "auth0|x", "release_blockers": ["SYNTHETIC_DATA"]}
    )
    assert st["qa_approved_by"] == CD.CUSTOMER_QA_REVIEWER
    assert st["release_blockers"] == [CD.WITHHELD_BLOCKERS]
    assert (
        CD.customer_pdf_report_state({"release_blockers": []})["release_blockers"] == []
    )
