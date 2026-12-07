"""FG-C1-PORTAL-GOVERNED-DELIVERY-001 (C1-GAP-0003) — SQLite-lane guarantees.

This subsystem is NOT standalone. It is a tenant-scoped component of the Field
Assessment Engagement Substrate.

The named portal-user authority (portal_users, memberships, sessions) exists
only on PostgreSQL, so the end-to-end named-membership journey is proven in
tests/test_portal_governed_delivery_postgres.py on PostgreSQL 16 and 18. This
suite proves, in the fast lanes, everything that does not need a named
session: the canonical release binding of the delivered artifact, the closed
customer route surface, refusal of operator and legacy-grant callers, the
customer contract and receipt append-only enforcement.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from typing import Any

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient
from pydantic import ValidationError

from services.field_assessment import customer_disclosure as CD
from tests.test_assessment_assurance.conftest import (
    RELEASE_TENANT,
    _version,
    export,
    qa_approve,
)
from tests.test_customer_zero_e2e.test_customer_zero_journey import PORTAL

BASE = "/field-assessment/engagements"


def _code(resp: Any) -> str:
    body = resp.json()
    d = body.get("detail")
    return str(d.get("code", "")) if isinstance(d, dict) else str(body.get("code", ""))


def _final(release: dict[str, Any]) -> str:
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
    assert export(c, eid, rep["version"]).json()["report_state"]["state"] == "FINAL"
    return vid


def _artifact(release: dict[str, Any], report_id: str) -> tuple[Any, bytes, str]:
    import api.field_assessment as fa
    from api.db import get_sessionmaker
    from services.field_assessment.store import get_engagement

    db = get_sessionmaker()()
    try:
        eng = get_engagement(db, engagement_id=release["eid"], tenant_id=RELEASE_TENANT)
        record, raw, sha = fa._released_delivery_artifact(
            db, tenant_id=RELEASE_TENANT, engagement=eng, report_id=report_id
        )
        return record.manifest_hash, raw, sha
    finally:
        db.close()


# ── canonical release binding of the artifact ───────────────────────────────


def test_artifact_requires_the_canonical_released_report(release):
    rid = release["rep"]["report_id"]
    with pytest.raises(HTTPException) as before:
        _artifact(release, rid)
    assert before.value.status_code == 409
    assert before.value.detail["code"] == "DELIVERY_NOT_CURRENTLY_AVAILABLE"

    _final(release)
    manifest, raw, sha = _artifact(release, rid)
    from api.db import get_sessionmaker
    from api.db_models_governance_report import GovernanceReportRecord

    db = get_sessionmaker()()
    try:
        rec = db.get(GovernanceReportRecord, rid)
        expected = json.dumps(
            rec.report_json, sort_keys=True, separators=(",", ":"), ensure_ascii=True
        ).encode()
        assert manifest == rec.manifest_hash
    finally:
        db.close()
    assert raw == expected and sha == hashlib.sha256(expected).hexdigest()
    # Deterministic: the same bytes every time (no regeneration drift).
    assert _artifact(release, rid)[1] == raw

    with pytest.raises(HTTPException) as other:
        _artifact(release, uuid.uuid4().hex)
    assert other.value.detail["code"] == "DELIVERY_NOT_CURRENTLY_AVAILABLE"


def test_artifact_lapses_with_the_release(release):
    from tests.test_report_proof import _synthetic as S

    _final(release)
    rid = release["rep"]["report_id"]
    assert _artifact(release, rid)[2]
    S.tamper_host(
        S.persisted_scan_id(release["eid"], "network_scan", tenant=RELEASE_TENANT)
    )
    with pytest.raises(HTTPException) as lapsed:
        _artifact(release, rid)
    assert lapsed.value.detail["code"] == "DELIVERY_NOT_CURRENTLY_AVAILABLE"


def test_manifest_drift_blocks_the_artifact(release, monkeypatch):
    import api.field_assessment as fa

    _final(release)
    monkeypatch.setattr(
        fa, "_derive_manifest_hash_from_report_json", lambda _j: "0" * 64
    )
    with pytest.raises(HTTPException) as drift:
        _artifact(release, release["rep"]["report_id"])
    assert drift.value.detail["code"] == "ARTIFACT_INTEGRITY_FAILED"


# ── closed customer surface ─────────────────────────────────────────────────


def test_delivery_routes_are_registered_exactly():
    rel = "/field-assessment/engagements/e1/deliveries"
    allowed = {
        ("GET", rel),
        ("HEAD", rel),
        ("GET", f"{rel}/d1/artifact"),
        ("HEAD", f"{rel}/d1/artifact"),
        ("POST", f"{rel}/d1/receipt"),
    }
    for method, path in allowed:
        assert CD.classify_portal_route(method, path).allowed, (method, path)
    for method, path in (
        ("POST", rel),
        ("DELETE", f"{rel}/d1/receipt"),
        ("PUT", f"{rel}/d1/receipt"),
        ("GET", f"{rel}/d1/receipt"),
        ("POST", f"{rel}/d1/artifact"),
        ("GET", f"{rel}/d1"),
        ("GET", f"{rel}/d1/authorization"),
        ("GET", f"{rel}/d1/artifact/extra"),
    ):
        assert not CD.classify_portal_route(method, path).allowed, (method, path)


def test_operator_credentials_are_not_customer_recipients(release):
    _final(release)
    author, eid = release["author"], release["eid"]
    did = uuid.uuid4().hex
    for resp in (
        author.get(f"{BASE}/{eid}/deliveries"),
        author.get(f"{BASE}/{eid}/deliveries/{did}/artifact"),
        author.post(
            f"{BASE}/{eid}/deliveries/{did}/receipt", json={"artifact_sha256": "0" * 64}
        ),
    ):
        assert resp.status_code == 403, resp.text
        assert _code(resp) == "PORTAL_NAMED_MEMBERSHIP_REQUIRED"


def test_portal_marker_without_session_is_denied(release):
    author, eid = release["author"], release["eid"]
    marked = TestClient(author.app, headers={**dict(author.headers), **PORTAL})
    r = marked.get(f"{BASE}/{eid}/deliveries")
    assert r.status_code == 403


def test_legacy_grant_session_is_not_a_named_membership(release):
    from api.auth_scopes import mint_key

    _final(release)
    author, eid = release["author"], release["eid"]
    grant = author.post(f"{BASE}/{eid}/portal-grants", json={"ttl_days": 14})
    assert grant.status_code in (200, 201), grant.text
    bff_key = mint_key("governance:read", "portal:bff", tenant_id=RELEASE_TENANT)
    bff = TestClient(author.app, headers={"X-API-Key": bff_key})
    session = bff.post(
        "/portal/authenticate", json={"secret": grant.json()["raw_secret"]}
    ).json()["session_id"]
    legacy = TestClient(
        author.app,
        headers={"X-API-Key": bff_key, **PORTAL, "X-FG-Portal-Session": session},
    )
    for path in ("deliveries", f"deliveries/{uuid.uuid4().hex}/artifact"):
        r = legacy.get(f"{BASE}/{eid}/{path}")
        assert r.status_code == 403 and _code(r) == "PORTAL_NAMED_MEMBERSHIP_REQUIRED"


# ── customer contract ───────────────────────────────────────────────────────


def test_customer_delivery_contract_forbids_unreviewed_fields():
    item = {
        "delivery_id": "d1",
        "artifact_type": "assessment_report",
        "artifact_format": "application/json",
        "report_version": 1,
        "made_available_at": "2026-12-07T00:00:00Z",
        "availability": "AVAILABLE",
        "artifact_sha256": "a" * 64,
        "artifact_bytes": 10,
        "manifest_hash": "b" * 64,
        "receipt": {"acknowledged": False, "acknowledged_at": None},
    }
    CD.CustomerDelivery.model_validate(item)
    for leak in ("recipient_id", "authorized_by", "tenant_id", "report_fingerprint"):
        with pytest.raises(ValidationError):
            CD.CustomerDelivery.model_validate({**item, leak: "x"})
    with pytest.raises(ValidationError):
        CD.CustomerDelivery.model_validate({**item, "availability": "MAYBE"})
    assert "not acceptance of findings" in CD.RECEIPT_MEANING
    assert "not" in CD.RECEIPT_MEANING and "certification" in CD.RECEIPT_MEANING


def test_receipt_rows_are_append_only():
    from api.db import get_sessionmaker
    from api.db_models_field_assessment import (
        FaGovernedDeliveryAttempt,
        FaGovernedDeliveryReceipt,
    )

    db = get_sessionmaker()()
    try:
        attempt = FaGovernedDeliveryAttempt(
            id=uuid.uuid4().hex,
            tenant_id="tenant-i3-append",
            engagement_id="e",
            authorization_id="a",
            report_id="r",
            report_version_id="v",
            report_fingerprint="f",
            recipient_type="portal_membership",
            recipient_id="m",
            channel="direct_download",
            transport_type="portal_membership",
            artifact_sha256="a" * 64,
            artifact_bytes_length=1,
            attempted_by="op",
            actor_type="human",
            attempted_at="2026-12-07T00:00:00Z",
            outcome="SUCCEEDED",
            schema_version="1.0",
        )
        receipt = FaGovernedDeliveryReceipt(
            id=uuid.uuid4().hex,
            tenant_id="tenant-i3-append",
            engagement_id="e",
            delivery_request_id="d",
            authorization_id="a",
            delivery_attempt_id=attempt.id,
            report_id="r",
            report_version_id="v",
            report_version=1,
            manifest_hash="b" * 64,
            artifact_sha256="a" * 64,
            recipient_membership_id="m",
            portal_user_id="u",
            acknowledged_at="2026-12-07T00:00:00Z",
            correlation_id="c",
            schema_version="1.0",
        )
        db.add(attempt)
        db.flush()
        db.add(receipt)
        db.commit()
        receipt.acknowledged_at = "1970-01-01T00:00:00Z"
        with pytest.raises(RuntimeError, match="append-only"):
            db.flush()
        db.rollback()
        db.delete(db.get(FaGovernedDeliveryReceipt, receipt.id))
        with pytest.raises(RuntimeError, match="append-only"):
            db.flush()
        db.rollback()
        duplicate = FaGovernedDeliveryReceipt(
            **{
                c.name: getattr(receipt, c.name)
                for c in FaGovernedDeliveryReceipt.__table__.columns
                if c.name != "id"
            },
            id=uuid.uuid4().hex,
        )
        db.add(duplicate)
        from sqlalchemy.exc import IntegrityError

        with pytest.raises(IntegrityError):
            db.flush()
        db.rollback()
    finally:
        db.close()


def test_member_delivery_lookup_is_tenant_engagement_and_member_bound():
    """Application predicates alone (SQLite has no RLS): a delivery resolves
    only for its own tenant, engagement and membership."""
    import api.field_assessment as fa
    from api.db import get_sessionmaker
    from api.db_models_field_assessment import (
        FaGovernedDeliveryAttempt,
        FaGovernedDeliveryAuthorization,
        FaGovernedDeliveryRequest,
    )

    t, e, mem = "tenant-i3-lookup", "eng-i3-lookup", "member-i3-lookup"
    rid, aid = uuid.uuid4().hex, uuid.uuid4().hex
    common = dict(
        tenant_id=t,
        engagement_id=e,
        report_id="r",
        report_version_id="v",
        report_fingerprint="f",
        recipient_type="portal_membership",
        recipient_id=mem,
        channel="direct_download",
        actor_type="human",
        schema_version="1.0",
    )
    db = get_sessionmaker()()
    try:
        db.add(
            FaGovernedDeliveryRequest(
                id=rid,
                qualification_decision_id="q",
                requested_by="op",
                idempotency_key=uuid.uuid4().hex,
                requested_at="2026-12-07T00:00:00Z",
                **common,
            )
        )
        db.add(
            FaGovernedDeliveryAuthorization(
                id=aid,
                delivery_request_id=rid,
                qualification_decision_id="q",
                authorized_by="op",
                outcome="AUTHORIZED",
                authorized_at="2026-12-07T00:00:00Z",
                **common,
            )
        )
        db.add(
            FaGovernedDeliveryAttempt(
                id=uuid.uuid4().hex,
                authorization_id=aid,
                transport_type="portal_membership",
                artifact_sha256="a" * 64,
                artifact_bytes_length=1,
                attempted_by="op",
                attempted_at="2026-12-07T00:00:00Z",
                outcome="SUCCEEDED",
                **common,
            )
        )
        db.commit()
        ok = fa._member_delivery(
            db, tenant_id=t, engagement_id=e, delivery_id=rid, membership_id=mem
        )
        assert ok[0].id == rid
        for kw in (
            {"tenant_id": "tenant-i3-other"},
            {"engagement_id": "eng-i3-other"},
            {"membership_id": "member-i3-other"},
            {"delivery_id": uuid.uuid4().hex},
            {"delivery_id": "../" + rid},
        ):
            args = dict(
                tenant_id=t, engagement_id=e, delivery_id=rid, membership_id=mem
            )
            args.update(kw)
            with pytest.raises(HTTPException) as nf:
                fa._member_delivery(db, **args)
            assert nf.value.status_code == 404, kw
            assert nf.value.detail["code"] == "DELIVERY_NOT_FOUND"
    finally:
        db.close()
