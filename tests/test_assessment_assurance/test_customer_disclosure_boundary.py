"""FG-C1-PORTAL-RELEASE-BOUNDARY-001 (C1-GAP-0002) — customer disclosure boundary.

This subsystem is NOT standalone. It is a tenant-scoped component of the Field Assessment Engagement Substrate.

Adversarial and positive-path proof that a client-portal customer sees only
customer-safe engagement metadata before release, authorized draft-review
content when the engagement permits it, and the released report snapshot
after release — never live operator records.

FINAL-path note: QA approval runs through the real independent-QA routes.
The QUALIFIED decision uses the repository's existing
``tests.test_governed_delivery._inject_qualification`` helper because
production qualification requires production gates that cannot run locally
(Customer One gap C1-GAP-0012).  No release, QA or signature state is
injected anywhere else.
"""

from __future__ import annotations

import uuid
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from services.field_assessment import customer_disclosure as CD
from tests.test_assessment_assurance.conftest import (
    RELEASE_TENANT,
    _version,
    export,
    qa_approve,
    qa_reject,
)
from tests.test_assessment_assurance.test_draft_access import (
    _enable_customer_draft_review,
    _portal_customer,
)
from tests.test_customer_zero_e2e.test_customer_zero_journey import PORTAL
from tests.test_customer_zero_e2e import _northstar as N
from tests.test_report_proof import _synthetic as S

BASE = "/field-assessment/engagements"
_OPERATOR_KEYS = {
    "assessor_id",
    "tenant_id_internal",
    "source_attribution",
    "findings_hash",
    "evidence_ref_ids",
    "evidence_envelope_id",
    "asset_id",
    "compiled_by",
    "actor",
    "raw_payload",
    "normalized_payload",
    "structured_evidence",
    "interview_role",
    "created_by",
    "assessor_notes",
}


@pytest.fixture(autouse=True)
def _isolated_portal_auth_rate_limit():
    """Test isolation only: the per-IP /portal/authenticate limiter is an
    in-process bucket shared by every TestClient (same 'testclient' IP)."""
    from services import portal_grant_service as pgs

    with pgs._rl_lock:
        pgs._rl_buckets.clear()
    yield


def _code(r: Any) -> str:
    try:
        body = r.json()
    except Exception:
        return ""
    if isinstance(body.get("detail"), dict):
        return body["detail"].get("code", "")
    return body.get("code", "")


def _keys(o: Any, acc: set[str] | None = None) -> set[str]:
    acc = set() if acc is None else acc
    if isinstance(o, dict):
        for k, v in o.items():
            acc.add(k)
            _keys(v, acc)
    elif isinstance(o, list):
        for v in o:
            _keys(v, acc)
    return acc


def _release_customer(release: dict[str, Any]) -> TestClient:
    from api.auth_scopes import mint_key

    author, eid = release["author"], release["eid"]
    grant = author.post(f"{BASE}/{eid}/portal-grants", json={"ttl_days": 14})
    assert grant.status_code in (200, 201), grant.text
    bff_key = mint_key("governance:read", "portal:bff", tenant_id=RELEASE_TENANT)
    bff = TestClient(author.app, headers={"X-API-Key": bff_key})
    session = bff.post(
        "/portal/authenticate", json={"secret": grant.json()["raw_secret"]}
    ).json()["session_id"]
    release["grant_id"] = grant.json()["grant"]["id"]
    return TestClient(
        author.app,
        headers={"X-API-Key": bff_key, **PORTAL, "X-FG-Portal-Session": session},
    )


def _release_final(release: dict[str, Any]) -> None:
    from tests.test_governed_delivery import _inject_qualification

    c, qa, eid, rep = release["author"], release["qa"], release["eid"], release["rep"]
    rid = rep["report_id"]
    vid = _version(c, qa, eid, rid)
    assert qa_approve(qa, eid, rid).status_code == 200
    ok = qa.post(
        f"{BASE}/{eid}/reports/{rid}/versions/{vid}/approve",
        json={"reviewer_name": "QA", "reviewer_role": "QA Lead"},
    )
    assert ok.status_code == 200, ok.text
    _inject_qualification(RELEASE_TENANT, eid, rid, vid)
    st = export(c, eid, rep["version"]).json()["report_state"]
    assert st["state"] == "FINAL", st


def _snapshot_ids(rid: str) -> set[str]:
    from api.db import get_sessionmaker
    from api.db_models_governance_report import GovernanceReportRecord

    db = get_sessionmaker()()
    try:
        rec = db.get(GovernanceReportRecord, rid)
        return {f["id"] for f in rec.report_json.get("normalized_findings") or []}
    finally:
        db.close()


def _audit(eid: str, event_type: str) -> list[Any]:
    from api.db import get_sessionmaker
    from api.db_models_field_assessment import FaEngagementAuditEvent

    db = get_sessionmaker()()
    try:
        return list(
            db.execute(
                select(FaEngagementAuditEvent).where(
                    FaEngagementAuditEvent.engagement_id == eid,
                    FaEngagementAuditEvent.event_type == event_type,
                )
            ).scalars()
        )
    finally:
        db.close()


# ── 1. Pre-release: no unreleased findings or aggregates ─────────────────────


def test_unreleased_findings_are_not_disclosed(platform, northstar):
    eid = northstar["eid"]
    live = platform.client("assessor").get(f"{BASE}/{eid}/findings").json()
    assert live["total_count"] == 14  # operator still sees the live register
    cust, _ = _portal_customer(platform, eid)
    r = cust.get(f"{BASE}/{eid}/findings")
    assert r.status_code == 200
    body = r.json()
    assert body["items"] == [] and body["total_count"] is None
    assert body["disclosure"]["state"] == "NOT_RELEASED"
    assert r.headers["cache-control"] == "no-store"
    assert r.headers["x-fg-disclosure-state"] == "NOT_RELEASED"


def test_unreleased_finding_detail_is_indistinguishable_from_missing(
    platform, northstar
):
    eid = northstar["eid"]
    fid = platform.client("assessor").get(f"{BASE}/{eid}/findings").json()["items"][0]
    cust, _ = _portal_customer(platform, eid)
    real = cust.get(f"{BASE}/{eid}/findings/{fid['id']}")
    fake = cust.get(f"{BASE}/{eid}/findings/{uuid.uuid4().hex[:16]}")
    assert real.status_code == fake.status_code == 404
    assert real.json() == fake.json()


def test_unreleased_aggregates_are_not_disclosed(platform, northstar):
    eid = northstar["eid"]
    cust, _ = _portal_customer(platform, eid)
    s = cust.get(f"{BASE}/{eid}/summary").json()
    for k in (
        "total_findings",
        "critical_findings_count",
        "high_findings_count",
        "open_findings_count",
        "total_scan_results",
        "total_observations",
    ):
        assert s[k] is None, k
    assert s["findings_by_severity"] == {}
    road = cust.get(f"{BASE}/{eid}/remediation-roadmap").json()
    assert road["phases"] == [] and road["total_open_findings"] is None
    assert road["disclosure"]["state"] == "NOT_RELEASED"


def test_engagement_dto_excludes_operator_fields(platform, northstar):
    eid = northstar["eid"]
    platform.client("assessor").patch(
        f"{BASE}/{eid}",
        json={"engagement_metadata": {"internal_note": "x", "portal_ai_enabled": True}},
    )
    cust, _ = _portal_customer(platform, eid)
    one = cust.get(f"{BASE}/{eid}").json()
    lst = cust.get(BASE).json()
    assert "assessor_id" not in one and "assessor_id" not in lst["items"][0]
    assert one["engagement_metadata"] == {"portal_ai_enabled": True}
    assert lst["total_count"] == 1 and lst["items"][0]["id"] == eid


# ── 2. Operator-only and unregistered routes are denied ─────────────────────


def _routes(app: Any) -> list[tuple[str, str]]:
    out = []
    for r in app.routes:
        p = getattr(r, "path", "")
        for m in getattr(r, "methods", None) or ():
            if p.startswith(BASE) and m != "HEAD":
                out.append((m, p))
    return sorted(set(out))


def test_every_non_customer_route_is_denied_for_portal_origin(platform, northstar):
    """Route-by-route: no operator-only route answers a portal customer."""
    eid = northstar["eid"]
    cust, _ = _portal_customer(platform, eid)
    checked = 0
    for method, path in _routes(platform.app):
        if CD.classify_route_template(method, path) in CD.CUSTOMER_VISIBLE_CLASSES:
            continue
        url = path.replace("{engagement_id}", eid).replace("{eid}", eid)
        url = url.replace("{version}", "1")
        import re

        url = re.sub(r"\{[^}]+\}", "x", url)
        r = cust.request(method, url, json={})
        assert r.status_code == 403, (method, path, r.status_code)
        assert _code(r) == CD.DENIAL_CODE, (method, path)
        assert r.headers.get("cache-control") == "no-store"
        checked += 1
    assert checked > 150


@pytest.mark.parametrize(
    "suffix",
    [
        "audit-events",
        "scan-jobs",
        "scan-results",
        "observations",
        "governance-decisions",
        "exceptions",
        "risk-acceptances",
        "portal-grants",
        "evidence-links",
        "document-analyses",
        "questionnaires",
        "verification-bundle",
        "verification-bundle/manifest",
        "ai-vendor-governance",
        "tim/timeline",
        "etcc/board",
        "execution-state",
        "next-actions",
    ],
)
def test_baseline_leak_routes_are_closed(platform, northstar, suffix):
    eid = northstar["eid"]
    cust, _ = _portal_customer(platform, eid)
    r = cust.get(f"{BASE}/{eid}/{suffix}")
    assert r.status_code == 403 and _code(r) == CD.DENIAL_CODE
    assert r.json()["reason_code"] == CD.REASON_ROUTE_NOT_REGISTERED


def test_future_routes_fail_closed():
    for path in (
        f"{BASE}/e1/brand-new-surface",
        f"{BASE}/e1/findings/f1/brand-new",
        f"{BASE}/e1/summary/extra",
        f"{BASE}/e1/reports/1/new-artifact",
    ):
        d = CD.classify_portal_route("GET", path)
        assert not d.allowed and d.reason_code == CD.REASON_ROUTE_NOT_REGISTERED


@pytest.mark.parametrize("method", ["POST", "PUT", "PATCH", "DELETE"])
def test_write_methods_on_customer_read_routes_are_denied(platform, northstar, method):
    eid = northstar["eid"]
    cust, _ = _portal_customer(platform, eid)
    for suffix in ("findings", "summary", "remediation-roadmap", "findings/x"):
        r = cust.request(method, f"{BASE}/{eid}/{suffix}", json={})
        assert r.status_code == 403 and _code(r) == CD.DENIAL_CODE, (method, suffix)
        assert r.json()["reason_code"] == CD.REASON_METHOD_DENIED


def test_finding_status_patch_is_explicitly_denied():
    d = CD.classify_portal_route("PATCH", f"{BASE}/e/findings/f")
    assert not d.allowed and d.classification == CD.DENIED


@pytest.mark.parametrize(
    "path",
    [
        "{b}/{e}/findings/../audit-events",
        "{b}/{e}//audit-events",
        "{b}/{e}/audit-events/",
        "{b}/{e}/reports/1/../../audit-events",
        "{b}/{e}/reports/01x",
        "{b}/{e}/reports/1/export/../../../scan-jobs",
    ],
)
def test_path_manipulation_cannot_reach_operator_routes(platform, northstar, path):
    eid = northstar["eid"]
    cust, _ = _portal_customer(platform, eid)
    r = cust.get(path.format(b=BASE, e=eid), follow_redirects=False)
    assert r.status_code in (403, 404, 307), r.status_code
    if r.status_code == 200:  # pragma: no cover - asserted above
        raise AssertionError
    if r.status_code == 307:
        loc = r.headers["location"]
        follow = cust.get(loc, follow_redirects=False)
        assert follow.status_code == 403


def test_query_and_header_injection_cannot_change_disclosure(platform, northstar):
    eid = northstar["eid"]
    cust, _ = _portal_customer(platform, eid)
    for params in (
        {"include_drafts": "true"},
        {"state": "FINAL"},
        {"tenant_id": "other"},
        {"status": "open", "severity": "critical"},
        {"limit": 100, "offset": 0},
    ):
        r = cust.get(
            f"{BASE}/{eid}/findings",
            params=params,
            headers={
                "X-Report-State": "FINAL",
                "X-FG-Disclosure-State": "RELEASED",
                "X-FG-Operator": "true",
            },
        )
        assert r.status_code == 200 and r.json()["total_count"] is None, params


def test_operator_key_with_portal_marker_but_no_session_is_denied(platform, northstar):
    eid = northstar["eid"]
    r = platform.client("assessor", **PORTAL).get(f"{BASE}/{eid}/findings")
    assert r.status_code == 403


def test_operator_access_without_portal_marker_is_unchanged(platform, northstar):
    eid = northstar["eid"]
    a = platform.client("assessor")
    assert a.get(f"{BASE}/{eid}/findings").json()["total_count"] == 14
    assert a.get(f"{BASE}/{eid}/audit-events").status_code == 200
    assert "assessor_id" in a.get(f"{BASE}/{eid}").json()


@pytest.mark.parametrize("client_name", [N.ORG_NAME, "Other Org (test fixture)"])
def test_cross_engagement_access_is_denied(platform, northstar, client_name):
    """Same tenant, distinct engagement — including one with the same client
    name (grants bind on client_id + engagement_id)."""
    r = platform.client("assessor").post(
        BASE,
        json={
            "client_name": client_name,
            "assessor_id": "synthetic-assessor",
            "assessment_type": "comprehensive",
        },
    )
    assert r.status_code == 201, r.text
    other = r.json()["id"]
    assert other != northstar["eid"]
    cust, _ = _portal_customer(platform, northstar["eid"])
    for suffix in ("", "/findings", "/summary", "/remediation-roadmap"):
        resp = cust.get(f"{BASE}/{other}{suffix}")
        assert resp.status_code == 403, (suffix, resp.status_code)
    listed = cust.get(BASE).json()
    assert [e["id"] for e in listed["items"]] == [northstar["eid"]]


def test_unreleased_report_cannot_be_verified_by_customer(platform, northstar):
    eid, v = northstar["eid"], northstar["report"]["version"]
    cust, _ = _portal_customer(platform, eid)
    r = cust.post(f"{BASE}/{eid}/reports/{v}/verify")
    assert r.status_code == 403 and _code(r) == "REPORT_DRAFT_ACCESS_DENIED"


# ── 3. Authorized draft review ───────────────────────────────────────────────


def test_draft_review_discloses_labelled_snapshot(platform, northstar):
    eid = northstar["eid"]
    _enable_customer_draft_review(platform, eid)
    cust, _ = _portal_customer(platform, eid)
    r = cust.get(f"{BASE}/{eid}/findings", params={"limit": 100}).json()
    assert r["disclosure"]["state"] == "DRAFT_REVIEW"
    assert r["disclosure"]["is_draft"] is True
    assert r["disclosure"]["report_version"] == northstar["report"]["version"]
    assert r["total_count"] == len(r["items"]) > 0
    assert not (_keys(r) & _OPERATOR_KEYS)
    s = cust.get(f"{BASE}/{eid}/summary").json()
    assert s["disclosure"]["state"] == "DRAFT_REVIEW"
    assert s["total_findings"] == r["total_count"]


def test_draft_review_snapshot_ignores_later_live_findings(platform, northstar):
    eid = northstar["eid"]
    _enable_customer_draft_review(platform, eid)
    cust, _ = _portal_customer(platform, eid)
    before = cust.get(f"{BASE}/{eid}/summary").json()["total_findings"]
    S.seed_bulk_findings(eid, 5, tenant=N.TENANT)
    after = cust.get(f"{BASE}/{eid}/summary").json()["total_findings"]
    assert before == after


def test_rejected_draft_is_not_disclosed_even_with_draft_review(platform, northstar):
    from tests.test_assessment_assurance.conftest import human

    eid, rid = northstar["eid"], northstar["report"]["report_id"]
    _enable_customer_draft_review(platform, eid)
    assert qa_reject(human(platform), eid, rid).status_code == 200
    cust, _ = _portal_customer(platform, eid)
    r = cust.get(f"{BASE}/{eid}/findings").json()
    assert r["disclosure"]["state"] == "NOT_RELEASED" and r["items"] == []


# ── 4. Released snapshot ─────────────────────────────────────────────────────


def test_qa_approval_alone_is_not_release(release):
    c, qa, eid, rid = (
        release["author"],
        release["qa"],
        release["eid"],
        release["rep"]["report_id"],
    )
    _version(c, qa, eid, rid)
    assert qa_approve(qa, eid, rid).status_code == 200
    cust = _release_customer(release)
    r = cust.get(f"{BASE}/{eid}/findings").json()
    assert r["disclosure"]["state"] == "NOT_RELEASED" and r["items"] == []


def test_final_release_discloses_exactly_the_snapshot(release):
    _release_final(release)
    eid, rid = release["eid"], release["rep"]["report_id"]
    cust = _release_customer(release)
    r = cust.get(f"{BASE}/{eid}/findings", params={"limit": 100})
    body = r.json()
    assert body["disclosure"]["state"] == "RELEASED"
    assert body["disclosure"]["is_draft"] is False
    assert {i["id"] for i in body["items"]} == _snapshot_ids(rid)
    assert not (_keys(body) & _OPERATOR_KEYS)
    assert r.headers["cache-control"] == "no-store"
    one = cust.get(f"{BASE}/{eid}/findings/{body['items'][0]['id']}")
    assert one.status_code == 200 and one.json()["report_version"] == 1
    road = cust.get(f"{BASE}/{eid}/remediation-roadmap").json()
    assert road["disclosure"]["state"] == "RELEASED"
    assert road["current_coverage_pct"] is None
    ver = cust.post(f"{BASE}/{eid}/reports/{release['rep']['version']}/verify")
    assert ver.status_code == 200, ver.text


def test_released_view_is_isolated_from_live_mutation(release):
    from api.db import get_sessionmaker
    from api.db_models_field_assessment import FaNormalizedFinding

    _release_final(release)
    eid = release["eid"]
    cust = _release_customer(release)
    before = cust.get(f"{BASE}/{eid}/summary").json()
    S.seed_bulk_findings(eid, 7, tenant=RELEASE_TENANT)
    db = get_sessionmaker()()
    try:
        for f in db.execute(
            select(FaNormalizedFinding).where(FaNormalizedFinding.engagement_id == eid)
        ).scalars():
            f.severity, f.title = "critical", "LIVE EDIT"
        db.commit()
    finally:
        db.close()
    after = cust.get(f"{BASE}/{eid}/summary").json()
    assert before["total_findings"] == after["total_findings"]
    assert before["findings_by_severity"] == after["findings_by_severity"]
    titles = {
        i["title"]
        for i in cust.get(f"{BASE}/{eid}/findings", params={"limit": 100}).json()[
            "items"
        ]
    }
    assert "LIVE EDIT" not in titles


def test_later_draft_never_replaces_final(release):
    _release_final(release)
    c, eid = release["author"], release["eid"]
    S.seed_bulk_findings(eid, 3, tenant=RELEASE_TENANT)
    newer = S.generate_report(c, eid)
    assert newer["version"] > release["rep"]["version"]
    _enable_draft = c.patch(
        f"{BASE}/{eid}",
        json={
            "engagement_metadata": {
                "report_access_policy": {"customer_draft_review": True}
            }
        },
    )
    assert _enable_draft.status_code == 200
    cust = _release_customer(release)
    r = cust.get(f"{BASE}/{eid}/findings").json()
    assert r["disclosure"]["state"] == "RELEASED"
    assert r["disclosure"]["report_version"] == release["rep"]["version"]


def test_post_release_qa_rejection_is_refused_and_release_stands(release):
    """No canonical withdrawal by QA rejection exists: once QA-approved, the
    reject route returns 409, so the released snapshot remains disclosed."""
    _release_final(release)
    eid, rid = release["eid"], release["rep"]["report_id"]
    cust = _release_customer(release)
    assert qa_reject(release["qa"], eid, rid).status_code == 409
    r = cust.get(f"{BASE}/{eid}/findings").json()
    assert r["disclosure"]["state"] == "RELEASED"


def test_release_lapses_when_evidence_changes(release):
    """FINAL requires unchanged evidence.  An out-of-band evidence change after
    release makes the version non-FINAL and disclosure stops (fail closed)."""
    _release_final(release)
    eid = release["eid"]
    cust = _release_customer(release)
    assert cust.get(f"{BASE}/{eid}/findings").json()["disclosure"]["state"] == (
        "RELEASED"
    )
    S.tamper_host(S.persisted_scan_id(eid, "network_scan", tenant=RELEASE_TENANT))
    r = cust.get(f"{BASE}/{eid}/findings").json()
    assert r["disclosure"]["state"] == "NOT_RELEASED" and r["items"] == []
    s = cust.get(f"{BASE}/{eid}/summary").json()
    assert s["total_findings"] is None


def test_revoked_grant_loses_access_immediately(release):
    _release_final(release)
    eid = release["eid"]
    cust = _release_customer(release)
    assert cust.get(f"{BASE}/{eid}/findings").status_code == 200
    d = release["author"].delete(f"{BASE}/{eid}/portal-grants/{release['grant_id']}")
    assert d.status_code == 204, d.text
    for suffix in ("/findings", "/summary", ""):
        assert cust.get(f"{BASE}/{eid}{suffix}").status_code == 403


# ── 5. Audit and telemetry ───────────────────────────────────────────────────


def test_disclosure_decisions_are_audited_without_content(platform, northstar):
    eid = northstar["eid"]
    cust, _ = _portal_customer(platform, eid)
    cust.get(f"{BASE}/{eid}/findings")
    cust.get(f"{BASE}/{eid}/summary")
    events = _audit(eid, "portal.disclosure_decided")
    assert len(events) >= 2
    for e in events:
        assert e.reason_code == CD.REASON_NOT_RELEASED
        assert e.payload["disclosure_state"] == "NOT_RELEASED"
        assert e.payload["portal_origin"] is True
        assert not {"items", "title", "description"} & set(e.payload)


def test_route_denials_emit_telemetry(platform, northstar, caplog):
    eid = northstar["eid"]
    cust, _ = _portal_customer(platform, eid)
    with caplog.at_level("WARNING", logger="frostgate.portal_disclosure"):
        cust.get(f"{BASE}/{eid}/audit-events")
    recs = [r for r in caplog.records if r.getMessage() == "portal_disclosure_denied"]
    assert recs and recs[-1].reason_code == CD.REASON_ROUTE_NOT_REGISTERED


# ── 6. Pure authority invariants ─────────────────────────────────────────────


class _Rec:
    def __init__(self, version: int, qa: bool, state: str):
        self.version, self.qa_approved_by, self.state = (
            version,
            ("qa" if qa else None),
            state,
        )


def _choose(recs, draft_allowed=False):
    return CD.choose_disclosure_snapshot(
        recs,
        state_of=lambda r: r.state,
        draft_access=lambda st: (
            (True, "FINAL_RELEASED")
            if st == "FINAL"
            else (draft_allowed and st != "REJECTED", "x")
        ),
    )


def test_choose_snapshot_prefers_newest_final_over_newer_draft():
    d = _choose(
        [_Rec(3, False, "DRAFT"), _Rec(2, True, "FINAL"), _Rec(1, True, "FINAL")],
        draft_allowed=True,
    )
    assert d.state == CD.STATE_RELEASED and d.record.version == 2


def test_choose_snapshot_never_treats_unapproved_as_final():
    d = _choose([_Rec(2, False, "FINAL")])
    assert d.state == CD.STATE_NOT_RELEASED


def test_choose_snapshot_skips_rejected_drafts():
    d = _choose([_Rec(2, False, "REJECTED"), _Rec(1, False, "DRAFT")], True)
    assert d.state == CD.STATE_DRAFT_REVIEW and d.record.version == 1


def test_choose_snapshot_without_permission_discloses_nothing():
    d = _choose([_Rec(2, True, "DRAFT"), _Rec(1, False, "DRAFT")])
    assert d.state == CD.STATE_NOT_RELEASED and d.record is None


def test_choose_snapshot_empty():
    assert _choose([], True).state == CD.STATE_NOT_RELEASED


def test_projection_drops_unknown_snapshot_fields():
    class R:
        version, generated_at = 1, "2026-12-01T00:00:00Z"
        report_json = {
            "normalized_findings": [
                {
                    "id": "f1",
                    "title": "t",
                    "severity": "high",
                    "status": "open",
                    "assessor_notes": "SECRET",
                    "source_attribution": "scan:abc",
                    "evidence_ref_ids": ["abc"],
                    "asset_id": "asset-1",
                }
            ]
        }

    out = CD.project_findings(R(), engagement_id="e")
    assert len(out) == 1
    assert not (set(out[0]) & _OPERATOR_KEYS)
    assert "SECRET" not in str(out)


def test_registry_entries_exist_in_application(platform):
    templates = {(m, p[len(BASE) :].rstrip("/")) for m, p in _routes(platform.app)} | {
        ("GET", "")
    }
    norm = {(m, CD._normalize_template(t)) for m, t in templates}
    for entry in CD.CUSTOMER_ROUTE_REGISTRY + CD.CUSTOMER_DENIED_ACTIONS:
        for m in entry.methods - {"HEAD"}:
            assert (m, CD._normalize_template(entry.template)) in norm, entry.template


# ── 7. Caching and resilience ────────────────────────────────────────────────


def test_every_customer_visible_response_is_no_store(platform, northstar):
    eid, v = northstar["eid"], northstar["report"]["version"]
    _enable_customer_draft_review(platform, eid)
    cust, _ = _portal_customer(platform, eid)
    fid = cust.get(f"{BASE}/{eid}/findings").json()["items"][0]["id"]
    for url in (
        BASE,
        f"{BASE}/{eid}",
        f"{BASE}/{eid}/summary",
        f"{BASE}/{eid}/findings",
        f"{BASE}/{eid}/findings/{fid}",
        f"{BASE}/{eid}/remediation-roadmap",
        f"{BASE}/{eid}/reports",
        f"{BASE}/{eid}/reports/{v}",
        f"{BASE}/{eid}/reports/{v}/export",
    ):
        r = cust.get(url)
        assert r.status_code == 200, (url, r.status_code)
        assert "no-store" in (r.headers.get("cache-control") or ""), url


def test_snapshot_evaluation_failure_discloses_nothing(
    platform, northstar, monkeypatch
):
    """A failure inside the canonical state evaluation never falls back to
    live operator data."""
    import api.field_assessment as fa

    eid = northstar["eid"]
    _enable_customer_draft_review(platform, eid)
    cust, _ = _portal_customer(platform, eid)

    def _boom(*_a, **_k):
        raise RuntimeError("synthetic state evaluation failure")

    monkeypatch.setattr(fa, "_authoritative_report_state", _boom)
    for suffix in ("findings", "summary", "remediation-roadmap"):
        try:
            r = cust.get(f"{BASE}/{eid}/{suffix}")
        except RuntimeError:
            continue  # TestClient re-raises server errors: nothing was served
        assert r.status_code >= 500, (suffix, r.status_code)
        assert "items" not in r.text and "findings_by_severity" not in r.text


def test_released_assessment_result_is_the_customer_safe_projection(release):
    """FG-C1-FINDING-DOMAIN-MAPPING-AUTHORITY-001 H-04: the customer's released
    JSON export and PDF carry only the signed customer-safe projection of the
    assessment result — no collector mapping diagnostics, no unresolved
    (possibly foreign) evidence identities, no operator fields."""
    import io

    import pypdf

    from services.field_assessment import assessment_intelligence as ai

    _release_final(release)
    eid, v = release["eid"], release["rep"]["version"]
    cust = _release_customer(release)
    r = cust.get(f"{BASE}/{eid}/reports/{v}/export", params={"format": "json"})
    assert r.status_code == 200, r.text
    intel = r.json()["report"]["assessment_intelligence"]
    assert intel["projection"] == ai.PROJECTION_VERSION
    keys = _keys(intel)
    assert "unresolved_evidence_ids" not in keys
    assert not (keys & _OPERATOR_KEYS)
    for entry in intel["finding_inventory"]:
        assert all(
            rel["origin"] == "AUTHORITY_RULE" for rel in entry["control_relationships"]
        )
        assert isinstance(entry["collector_suggestions_not_accepted"], int)
    # Founder-authorized content (2026-12-05): rule identifiers and their
    # evidence-supported explanations are disclosed.
    applied = intel["mapping_rules_applied"]
    assert applied
    assert all(rule["rationale"] for rule in applied.values())
    assert {e["rule_id"] for e in intel["finding_inventory"] if e["rule_id"]} <= set(
        applied
    )
    # Every permitted path serves the same signed body: operator export,
    # customer export and the customer report detail.
    operator = export(release["author"], eid, v).json()["report"]
    assert operator["assessment_intelligence"] == intel
    detail = cust.get(f"{BASE}/{eid}/reports/{v}")
    assert detail.status_code == 200, detail.text
    detail_keys = _keys(detail.json())
    assert "unresolved_evidence_ids" not in detail_keys
    # Open #961 AC-03 (signed-body attribution): the pre-existing signed
    # sections expose exactly these operator fields, identically on the
    # pre-I-2 baseline (b0d39bea8). The assessment result adds none; any new
    # operator field fails here.
    assert detail_keys & _OPERATOR_KEYS == {
        "asset_id",
        "compiled_by",
        "evidence_envelope_id",
        "evidence_ref_ids",
        "source_attribution",
    }
    # The stored body is exactly what was signed: the projection fingerprint
    # recomputes, and verification still succeeds for the customer.
    body = {k: x for k, x in intel.items() if k != "result_fingerprint"}
    assert ai._fingerprint(body) == intel["result_fingerprint"]
    ver = cust.post(f"{BASE}/{eid}/reports/{v}/verify")
    assert ver.status_code == 200, ver.text
    pdf = cust.get(f"{BASE}/{eid}/reports/{v}/export", params={"format": "pdf"})
    assert pdf.status_code == 200
    text = " ".join(
        (p.extract_text() or "") for p in pypdf.PdfReader(io.BytesIO(pdf.content)).pages
    )
    assert "COLLECTOR_PROPOSED" not in text and "REJECTED_" not in text
