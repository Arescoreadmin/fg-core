"""FG-C1-PORTAL-GOVERNED-DELIVERY-001 (C1-GAP-0003) — named portal membership
governed delivery on PostgreSQL under forced RLS.

This subsystem is NOT standalone. It is a tenant-scoped component of the Field
Assessment Engagement Substrate.

Runs on the restricted-role harness (tests/pg_runtime_support.py): the app is
served on a fresh NOSUPERUSER / NOBYPASSRLS / NOINHERIT role that owns no
table; the owner connection only constructs the schema (api.db.init_db:
create_all, every migration incl. 0216, runtime grants), seeds synthetic
evidence, injects the existing QUALIFIED-decision helper (C1-GAP-0012) and
inspects rows. Every operator and customer step runs over HTTP on the
restricted role. Customers use the production pnu1 named-user session.

Every positive path runs the real release chain (independent QA approval,
version approval, QUALIFIED decision, canonical FINAL/RELEASED decision,
signed delivery authorization). Nothing in the release, qualification or
authority gates is patched, except where a test states it isolates one gate.

Skips without FG_DB_URL (PostgreSQL); fails when FG_EXPECT_PG_MAJOR is set.
All tenants, users and content are synthetic.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import uuid
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace
from typing import Any

import pytest
from sqlalchemy import event, text
from sqlalchemy.exc import DBAPIError

BASE = "/field-assessment/engagements"
PORTAL = {"X-Portal-Source": "client-portal"}
QA_SUBJECT = "auth0|pg-i3-independent-qa"


@pytest.fixture(scope="module")
def pg() -> Iterator[SimpleNamespace]:
    from tests.pg_runtime_support import restricted_runtime

    with restricted_runtime("i3d") as ns:
        yield ns


# ── helpers ─────────────────────────────────────────────────────────────────


def _code(resp: Any) -> str:
    try:
        body = resp.json()
    except Exception:
        return ""
    d = body.get("detail")
    if isinstance(d, dict):
        return str(d.get("code", ""))
    return str(body.get("code", ""))


def _engagement(pg: SimpleNamespace, w: str = "A") -> dict[str, Any]:
    from tests.pg_runtime_support import released_engagement

    return released_engagement(pg, w)


def _final(pg: SimpleNamespace, e: dict[str, Any]) -> dict[str, Any]:
    """Release the engagement report through the real chain."""
    from tests._assurance_actors import reviewer
    from tests.test_governed_delivery import _inject_qualification

    eid, rid = e["eid"], e["rep"]["report_id"]
    qa = pg.client(**{"X-API-Key": pg.author[e["w"]], **reviewer(QA_SUBJECT)})
    created = e["author"].post(f"{BASE}/{eid}/reports/{rid}/versions")
    assert created.status_code in (200, 201), created.text
    vid = created.json()["id"]
    sub = e["author"].post(
        f"{BASE}/{eid}/reports/{rid}/versions/{vid}/submit-for-review"
    )
    assert sub.status_code == 200, sub.text
    ok = qa.post(f"{BASE}/{eid}/reports/{rid}/qa-approve", json={"reviewer_name": "x"})
    assert ok.status_code == 200, ok.text
    ap = qa.post(
        f"{BASE}/{eid}/reports/{rid}/versions/{vid}/approve",
        json={"reviewer_name": "QA", "reviewer_role": "QA Lead"},
    )
    assert ap.status_code == 200, ap.text
    pg.as_owner(_inject_qualification, pg.tenants[e["w"]], eid, rid, vid)
    st = e["author"].get(
        f"{BASE}/{eid}/reports/{e['rep']['version']}/export", params={"format": "json"}
    )
    assert st.status_code == 200, st.text
    assert st.json()["report_state"]["state"] == "FINAL", st.json()["report_state"]
    e["vid"] = vid
    return e


def _released(pg: SimpleNamespace, w: str = "A") -> dict[str, Any]:
    return _final(pg, _engagement(pg, w))


def _member(
    pg: SimpleNamespace, e: dict[str, Any], *, w: str | None = None
) -> dict[str, Any]:
    """Production pnu1 named-user session bound to exactly one engagement."""
    from api import portal_user_authority as pua
    from api.db import get_sessionmaker

    w = w or e["w"]
    tenant = pg.tenants[w]
    tag = uuid.uuid4().hex[:8]
    db = get_sessionmaker()()
    try:
        user = pua.find_or_create_portal_user(
            db,
            tenant_id=tenant,
            oidc_provider="auth0",
            oidc_issuer="https://synthetic-idp.example.test/",
            oidc_subject=f"auth0|i3-{tag}",
            email=f"i3-{tag}@example.test",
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
    client = pg.client(
        **{
            "X-API-Key": pg.bff[w],
            **PORTAL,
            "X-FG-Portal-Session": session.raw_token or "",
        }
    )
    return {
        "membership_id": str(membership.id),
        "user_id": str(user.id),
        "client": client,
        "eid": e["eid"],
        "tenant": tenant,
    }


def _authorize(
    e: dict[str, Any],
    recipient_id: str,
    *,
    recipient_type: str = "portal_membership",
    channel: str = "direct_download",
    idempotency_key: str | None = None,
) -> str:
    body: dict[str, Any] = {
        "report_version_id": e["vid"],
        "recipient_type": recipient_type,
        "recipient_id": recipient_id,
        "channel": channel,
    }
    if idempotency_key:
        body["idempotency_key"] = idempotency_key
    r = e["author"].post(
        f"{BASE}/{e['eid']}/reports/{e['rep']['report_id']}/governed-delivery",
        json=body,
    )
    assert r.status_code == 200, r.text
    return str(r.json()["receipt"]["delivery_request_id"])


def _execute(e: dict[str, Any], request_id: str) -> Any:
    return e["author"].post(
        f"{BASE}/{e['eid']}/reports/{e['rep']['report_id']}"
        f"/governed-delivery/{request_id}/execute"
    )


def _deliver(e: dict[str, Any], m: dict[str, Any], **kw: Any) -> str:
    rid = _authorize(e, m["membership_id"], **kw)
    r = _execute(e, rid)
    assert r.status_code == 200, r.text
    return rid


def _record(pg: SimpleNamespace, rid: str) -> dict[str, Any]:
    (row,) = pg.owner_sql(
        "SELECT report_json, manifest_hash, version FROM governance_reports"
        " WHERE id = :r",
        r=rid,
    )
    doc = row[0] if isinstance(row[0], dict) else json.loads(row[0])
    return {"report_json": doc, "manifest_hash": row[1], "version": row[2]}


def _count(pg: SimpleNamespace, table: str, **where: Any) -> int:
    cond = " AND ".join(f"{k} = :{k}" for k in where) or "true"
    ((n,),) = pg.owner_sql(f"SELECT count(*) FROM {table} WHERE {cond}", **where)
    return int(n)


def _owner_exec(pg: SimpleNamespace, sql: str, **params: Any) -> None:
    with pg.su.begin() as conn:
        conn.execute(text(sql), params)


def _owner_tamper(pg: SimpleNamespace, table: str, sql: str, **params: Any) -> None:
    """Privileged out-of-band fault injection: bypass the table's own
    append-only / immutability triggers inside one owner transaction, to
    prove the delivery path detects the change by itself."""
    with pg.su.begin() as conn:
        conn.execute(text(f"ALTER TABLE {table} DISABLE TRIGGER USER"))
        conn.execute(text(sql), params)
        conn.execute(text(f"ALTER TABLE {table} ENABLE TRIGGER USER"))


def _list(m: dict[str, Any], **params: Any) -> Any:
    return m["client"].get(f"{BASE}/{m['eid']}/deliveries", params=params)


def _download(m: dict[str, Any], delivery_id: str) -> Any:
    return m["client"].get(f"{BASE}/{m['eid']}/deliveries/{delivery_id}/artifact")


def _ack(m: dict[str, Any], delivery_id: str, sha: str) -> Any:
    return m["client"].post(
        f"{BASE}/{m['eid']}/deliveries/{delivery_id}/receipt",
        json={"artifact_sha256": sha},
    )


def _assert_no_content_leak(pg: SimpleNamespace, resp: Any, e: dict[str, Any]) -> None:
    rec = _record(pg, e["rep"]["report_id"])
    body = resp.text
    assert rec["manifest_hash"] not in body
    for f in rec["report_json"].get("normalized_findings") or []:
        title = str(f.get("title") or "")
        if len(title) > 12:
            assert title not in body


def _canonical(pg: SimpleNamespace, e: dict[str, Any]) -> tuple[bytes, str]:
    rec = _record(pg, e["rep"]["report_id"])
    raw = json.dumps(
        rec["report_json"], sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode()
    return raw, hashlib.sha256(raw).hexdigest()


# ── schema and role ─────────────────────────────────────────────────────────


def test_runtime_role_is_restricted(pg: SimpleNamespace) -> None:
    su, bypass = pg.owner_sql(
        "SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname = :r", r=pg.role
    )[0]
    assert su is False and bypass is False
    (owner,) = pg.owner_sql(
        "SELECT pg_get_userbyid(relowner) FROM pg_class"
        " WHERE relname = 'fa_governed_delivery_receipts'"
    )[0]
    assert owner != pg.role


def test_receipt_table_is_forced_rls_append_only_and_unique(
    pg: SimpleNamespace,
) -> None:
    ((enabled, forced),) = pg.owner_sql(
        "SELECT relrowsecurity, relforcerowsecurity FROM pg_class"
        " WHERE relname = 'fa_governed_delivery_receipts'"
    )
    assert enabled is True and forced is True
    policies = dict(
        pg.owner_sql(
            "SELECT policyname, permissive FROM pg_policies"
            " WHERE tablename = 'fa_governed_delivery_receipts'"
        )
    )
    assert policies == {
        "fa_governed_delivery_receipts_tenant_isolation": "PERMISSIVE",
        "fa_governed_delivery_receipts_tenant_fail_closed": "RESTRICTIVE",
    }
    triggers = {
        r[0]
        for r in pg.owner_sql(
            "SELECT tgname FROM pg_trigger WHERE tgrelid ="
            " 'fa_governed_delivery_receipts'::regclass AND NOT tgisinternal"
        )
    }
    assert {
        "fa_governed_delivery_receipts_no_update",
        "fa_governed_delivery_receipts_no_delete",
    } <= triggers
    uniques = {
        r[0]
        for r in pg.owner_sql(
            "SELECT conname FROM pg_constraint WHERE conrelid ="
            " 'fa_governed_delivery_receipts'::regclass AND contype IN ('u', 'f')"
        )
    }
    assert "uq_fa_governed_delivery_receipts_attempt_member" in uniques
    public_writes = pg.owner_sql(
        "SELECT privilege_type FROM information_schema.role_table_grants"
        " WHERE table_name = 'fa_governed_delivery_receipts' AND grantee = 'PUBLIC'"
        " AND privilege_type IN ('INSERT', 'UPDATE', 'DELETE', 'TRUNCATE')"
    )
    assert public_writes == []


# ── functional ──────────────────────────────────────────────────────────────


def test_named_membership_delivery_end_to_end(pg: SimpleNamespace) -> None:
    e = _released(pg)
    m = _member(pg, e)
    request_id = _authorize(e, m["membership_id"])
    executed = _execute(e, request_id)
    assert executed.status_code == 200, executed.text
    meta = executed.json()
    assert meta["artifact_bytes_served_to_operator"] is False
    assert "normalized_findings" not in executed.text
    assert meta["transport_type"] == "portal_membership"
    raw, sha = _canonical(pg, e)
    rec = _record(pg, e["rep"]["report_id"])
    assert meta["artifact_sha256"] == sha
    assert meta["manifest_hash"] == rec["manifest_hash"]
    assert meta["report_version"] == rec["version"]
    ((attempt_id, outcome, transport, recipient, a_sha, attempted_at),) = pg.owner_sql(
        "SELECT id, outcome, transport_type, recipient_id, artifact_sha256,"
        " attempted_at FROM fa_governed_delivery_attempts"
        " WHERE authorization_id = :a",
        a=meta["delivery_authorization_id"],
    )
    assert (outcome, transport, recipient, a_sha) == (
        "SUCCEEDED",
        "portal_membership",
        m["membership_id"],
        sha,
    )
    ((rv_status,),) = pg.owner_sql(
        "SELECT status FROM fa_report_versions WHERE id = :v", v=e["vid"]
    )
    assert rv_status == "delivered"
    assert (
        _count(
            pg,
            "fa_engagement_audit_events",
            engagement_id=e["eid"],
            reason_code="GOVERNED_DELIVERY_PORTAL_AVAILABLE",
        )
        == 1
    )

    listing = _list(m)
    assert listing.status_code == 200, listing.text
    assert listing.headers["cache-control"] == "no-store"
    body = listing.json()
    assert body["total_count"] == 1
    assert body["items"] == [
        {
            "delivery_id": request_id,
            "artifact_type": "assessment_report",
            "artifact_format": "application/json",
            "report_version": rec["version"],
            "made_available_at": attempted_at,
            "availability": "AVAILABLE",
            "artifact_sha256": sha,
            "artifact_bytes": len(raw),
            "manifest_hash": rec["manifest_hash"],
            "receipt": {"acknowledged": False, "acknowledged_at": None},
        }
    ]

    dl = _download(m, request_id)
    assert dl.status_code == 200, dl.text
    assert dl.content == raw
    assert hashlib.sha256(dl.content).hexdigest() == sha
    assert dl.headers["x-fg-artifact-sha256"] == sha
    assert dl.headers["x-manifest-hash"] == rec["manifest_hash"]
    assert dl.headers["cache-control"] == "no-store"
    assert dl.headers["x-content-type-options"] == "nosniff"
    assert dl.headers["content-disposition"] == (
        f'attachment; filename="frostgate-assessment-report-v{rec["version"]}.json"'
    )
    assert (
        _count(
            pg,
            "fa_engagement_audit_events",
            engagement_id=e["eid"],
            event_type="portal.delivery_artifact_downloaded",
        )
        == 1
    )
    # A download is never a receipt.
    assert (
        _count(pg, "fa_governed_delivery_receipts", delivery_request_id=request_id) == 0
    )

    ack = _ack(m, request_id, sha)
    assert ack.status_code == 200, ack.text
    a = ack.json()
    assert a["created"] is True and a["acknowledged"] is True
    assert a["artifact_sha256"] == sha and a["report_version"] == rec["version"]
    assert "not acceptance of findings" in a["meaning"]
    (
        (
            r_member,
            r_user,
            r_attempt,
            r_auth,
            r_manifest,
            r_vid,
            r_tenant,
            r_eid,
            r_corr,
        ),
    ) = pg.owner_sql(
        "SELECT recipient_membership_id, portal_user_id, delivery_attempt_id,"
        " authorization_id, manifest_hash, report_version_id, tenant_id,"
        " engagement_id, correlation_id FROM fa_governed_delivery_receipts"
        " WHERE delivery_request_id = :d",
        d=request_id,
    )
    assert (r_member, r_user, r_attempt, r_auth) == (
        m["membership_id"],
        m["user_id"],
        attempt_id,
        meta["delivery_authorization_id"],
    )
    assert (r_manifest, r_vid, r_tenant, r_eid) == (
        rec["manifest_hash"],
        e["vid"],
        m["tenant"],
        e["eid"],
    )
    assert r_corr

    again = _ack(m, request_id, sha)
    assert again.status_code == 200
    assert again.json()["created"] is False
    assert again.json()["acknowledged_at"] == a["acknowledged_at"]
    assert (
        _count(pg, "fa_governed_delivery_receipts", delivery_request_id=request_id) == 1
    )
    assert (
        _count(
            pg,
            "fa_engagement_audit_events",
            engagement_id=e["eid"],
            event_type="portal.delivery_receipt_acknowledged",
        )
        == 1
    )
    assert _list(m).json()["items"][0]["receipt"] == {
        "acknowledged": True,
        "acknowledged_at": a["acknowledged_at"],
    }


def test_empty_listing_for_member_without_deliveries(pg: SimpleNamespace) -> None:
    e = _released(pg)
    r = _list(_member(pg, e))
    assert r.status_code == 200, r.text
    assert r.json() == {
        "items": [],
        "total_count": 0,
        "limit": 20,
        "offset": 0,
        "schema_version": "1.0",
    }


def test_multiple_deliveries_pagination_and_newer_release(pg: SimpleNamespace) -> None:
    """Two released report versions delivered to one member. The newest FINAL
    is the canonical release, so the older delivery stays listed as history
    but is no longer available. (One active authorization per version,
    recipient and channel is enforced by uq_fa_governed_delivery_authorizations_active.)"""
    from tests.test_report_proof import _synthetic as S

    e = _released(pg)
    m = _member(pg, e)
    first = _deliver(e, m)
    rep2 = S.generate_report(e["author"], e["eid"])
    e2 = _final(pg, {**e, "rep": rep2})
    second = _deliver(e2, m)
    assert first != second
    page1 = _list(m, limit=1, offset=0).json()
    page2 = _list(m, limit=1, offset=1).json()
    assert page1["total_count"] == page2["total_count"] == 2
    items = {i["delivery_id"]: i for i in page1["items"] + page2["items"]}
    assert set(items) == {first, second}
    assert items[second]["availability"] == "AVAILABLE"
    assert items[second]["report_version"] == rep2["version"]
    assert items[first]["availability"] == "NOT_CURRENTLY_AVAILABLE"
    assert items[first]["manifest_hash"] is None
    old = _download(m, first)
    assert old.status_code == 409 and _code(old) == "DELIVERY_NOT_CURRENTLY_AVAILABLE"
    assert _download(m, second).status_code == 200
    assert _list(m, limit=51).status_code == 422


def test_operator_direct_transport_is_unchanged(pg: SimpleNamespace) -> None:
    e = _released(pg)
    r = e["author"].post(
        f"{BASE}/{e['eid']}/reports/{e['rep']['report_id']}/governed-delivery",
        json={
            "report_version_id": e["vid"],
            "recipient_type": "operator_direct",
            "channel": "direct_download",
        },
    )
    assert r.status_code == 200, r.text
    x = _execute(e, r.json()["receipt"]["delivery_request_id"])
    assert x.status_code == 200, x.text
    assert x.headers["x-fg-transport-type"] == "operator_direct"
    assert hashlib.sha256(x.content).hexdigest() == x.headers["x-fg-artifact-sha256"]


def test_concurrent_execute_converges_on_one_attempt(pg: SimpleNamespace) -> None:
    e = _released(pg)
    m = _member(pg, e)
    rid = _authorize(e, m["membership_id"])
    with ThreadPoolExecutor(max_workers=6) as ex:
        results = list(ex.map(lambda _i: _execute(e, rid), range(6)))
    codes = sorted(r.status_code for r in results)
    assert codes.count(200) == 1, [(r.status_code, r.text[:120]) for r in results]
    assert all(
        _code(r) in ("DELIVERY_ALREADY_EXECUTED", "DELIVERY_ATTEMPT_CONFLICT")
        for r in results
        if r.status_code != 200
    )
    assert (
        _count(
            pg,
            "fa_governed_delivery_attempts",
            report_id=e["rep"]["report_id"],
            outcome="SUCCEEDED",
        )
        == 1
    )


def test_concurrent_receipts_converge_on_one_row(pg: SimpleNamespace) -> None:
    e = _released(pg)
    m = _member(pg, e)
    rid = _deliver(e, m)
    sha = _list(m).json()["items"][0]["artifact_sha256"]
    with ThreadPoolExecutor(max_workers=8) as ex:
        results = list(ex.map(lambda _i: _ack(m, rid, sha), range(8)))
    assert all(r.status_code == 200 for r in results), [r.text[:200] for r in results]
    assert sum(1 for r in results if r.json()["created"]) == 1
    assert len({r.json()["acknowledged_at"] for r in results}) == 1
    assert _count(pg, "fa_governed_delivery_receipts", delivery_request_id=rid) == 1


# ── unsupported transports stay fail-closed ─────────────────────────────────


def test_invitation_recipient_transport_stays_not_implemented(
    pg: SimpleNamespace,
) -> None:
    """An invitation never grants artifact access before an accepted membership."""
    from api import portal_user_authority as pua
    from api.db import get_sessionmaker

    e = _released(pg)
    db = get_sessionmaker()()
    try:
        pua._set_tenant_rls(db, pg.tenants["A"])
        inv = pua.create_invitation(
            db,
            tenant_id=pg.tenants["A"],
            email=f"invitee-{uuid.uuid4().hex[:6]}@example.test",
            portal_role="viewer",
            engagement_id=e["eid"],
            invited_by_actor_id="test-operator",
        )
        db.commit()
    finally:
        db.close()
    rid = _authorize(e, str(inv.id), recipient_type="portal_invitation")
    r = _execute(e, rid)
    assert r.status_code == 501 and _code(r) == "TRANSPORT_NOT_IMPLEMENTED"
    assert (
        _count(pg, "fa_governed_delivery_attempts", report_id=e["rep"]["report_id"])
        == 0
    )


def test_portal_membership_requires_direct_download_channel(
    pg: SimpleNamespace,
) -> None:
    e = _released(pg)
    m = _member(pg, e)
    rid = _authorize(e, m["membership_id"], channel="portal_grant")
    r = _execute(e, rid)
    assert r.status_code == 422 and _code(r) == "DELIVERY_CHANNEL_NOT_SUPPORTED"
    assert (
        _count(pg, "fa_governed_delivery_attempts", report_id=e["rep"]["report_id"])
        == 0
    )


# ── release, revocation and supersession ────────────────────────────────────


def test_execute_requires_canonical_release(
    pg: SimpleNamespace, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Isolates the release gate: every other gate passes for real."""
    import api.field_assessment as fa
    from services.field_assessment.customer_disclosure import (
        REASON_NOT_RELEASED,
        STATE_NOT_RELEASED,
        SnapshotDecision,
    )

    e = _released(pg)
    m = _member(pg, e)
    rid = _authorize(e, m["membership_id"])
    monkeypatch.setattr(
        fa,
        "_customer_disclosure_snapshot",
        lambda *a, **k: SnapshotDecision(STATE_NOT_RELEASED, REASON_NOT_RELEASED),
    )
    r = _execute(e, rid)
    assert r.status_code == 409 and _code(r) == "DELIVERY_NOT_CURRENTLY_AVAILABLE"
    assert (
        _count(pg, "fa_governed_delivery_attempts", report_id=e["rep"]["report_id"])
        == 0
    )


def test_release_lapse_blocks_access_and_preserves_history(pg: SimpleNamespace) -> None:
    from tests.test_report_proof import _synthetic as S

    e = _released(pg)
    m = _member(pg, e)
    rid = _deliver(e, m)
    sha = _list(m).json()["items"][0]["artifact_sha256"]
    assert _ack(m, rid, sha).status_code == 200
    # Out-of-band evidence change: the version is no longer FINAL.
    pg.as_owner(
        lambda: S.tamper_host(
            S.persisted_scan_id(e["eid"], "network_scan", tenant=pg.tenants["A"])
        )
    )
    dl = _download(m, rid)
    assert dl.status_code == 409 and _code(dl) == "DELIVERY_NOT_CURRENTLY_AVAILABLE"
    _assert_no_content_leak(pg, dl, e)
    item = _list(m).json()["items"][0]
    assert item["availability"] == "NOT_CURRENTLY_AVAILABLE"
    assert item["manifest_hash"] is None
    assert item["artifact_sha256"] == sha  # what was delivered stays recorded
    assert item["receipt"]["acknowledged"] is True  # history intact
    assert _count(pg, "fa_governed_delivery_receipts", delivery_request_id=rid) == 1
    late = _ack(m, rid, sha)
    assert late.status_code == 409 and _code(late) == "DELIVERY_NOT_CURRENTLY_AVAILABLE"


def test_superseded_version_is_not_available(pg: SimpleNamespace) -> None:
    e = _released(pg)
    m = _member(pg, e)
    rid = _deliver(e, m)
    _owner_exec(
        pg,
        "UPDATE fa_report_versions SET status = 'superseded' WHERE id = :v",
        v=e["vid"],
    )
    dl = _download(m, rid)
    assert dl.status_code == 409 and _code(dl) == "DELIVERY_NOT_CURRENTLY_AVAILABLE"


def test_lost_qualification_blocks_download(pg: SimpleNamespace) -> None:
    e = _released(pg)
    m = _member(pg, e)
    rid = _deliver(e, m)
    _owner_tamper(
        pg,
        "fa_qualification_decisions",
        "UPDATE fa_qualification_decisions SET decision = 'REJECTED' WHERE report_id = :r",
        r=e["rep"]["report_id"],
    )
    dl = _download(m, rid)
    assert dl.status_code == 409 and _code(dl) == "DELIVERY_NOT_CURRENTLY_AVAILABLE"


@pytest.mark.parametrize(
    "mutation",
    [
        "UPDATE portal_user_memberships SET active = false WHERE id = CAST(:m AS uuid)",
        "UPDATE portal_user_memberships SET auth_version = auth_version + 1"
        " WHERE id = CAST(:m AS uuid)",
        "UPDATE portal_users SET status = 'suspended' WHERE id = CAST(:u AS uuid)",
        "UPDATE portal_user_sessions SET status = 'revoked'"
        " WHERE portal_membership_id = CAST(:m AS uuid)",
    ],
    ids=[
        "membership-revoked",
        "auth-version-bump",
        "user-suspended",
        "session-revoked",
    ],
)
def test_revoked_or_suspended_identity_loses_access(
    pg: SimpleNamespace, mutation: str
) -> None:
    e = _released(pg)
    m = _member(pg, e)
    rid = _deliver(e, m)
    sha = _list(m).json()["items"][0]["artifact_sha256"]
    _owner_exec(pg, mutation, m=m["membership_id"], u=m["user_id"])
    for resp in (_list(m), _download(m, rid), _ack(m, rid, sha)):
        assert resp.status_code == 403, resp.text
        _assert_no_content_leak(pg, resp, e)
    assert _count(pg, "fa_governed_delivery_receipts", delivery_request_id=rid) == 0


def test_recipient_revoked_before_execute_blocks_transport(pg: SimpleNamespace) -> None:
    e = _released(pg)
    m = _member(pg, e)
    rid = _authorize(e, m["membership_id"])
    _owner_exec(
        pg,
        "UPDATE portal_user_memberships SET active = false WHERE id = CAST(:m AS uuid)",
        m=m["membership_id"],
    )
    r = _execute(e, rid)
    assert r.status_code == 403 and _code(r) == "RECIPIENT_NOT_AUTHORIZED"


# ── identity, isolation and non-enumeration ─────────────────────────────────


def test_other_member_of_same_engagement_cannot_access(pg: SimpleNamespace) -> None:
    e = _released(pg)
    owner = _member(pg, e)
    other = _member(pg, e)
    rid = _deliver(e, owner)
    sha = _list(owner).json()["items"][0]["artifact_sha256"]
    listing = _list(other).json()
    # Neither the items nor the scoped total reveal another member's delivery.
    assert listing["items"] == [] and listing["total_count"] == 0
    missing = _download(other, uuid.uuid4().hex)
    for resp in (_download(other, rid), _ack(other, rid, sha)):
        assert resp.status_code == 404 and _code(resp) == "DELIVERY_NOT_FOUND"
        assert resp.json() == missing.json()  # indistinguishable from missing
        _assert_no_content_leak(pg, resp, e)


def test_member_of_another_engagement_cannot_access(pg: SimpleNamespace) -> None:
    e = _released(pg)
    owner = _member(pg, e)
    rid = _deliver(e, owner)
    e2 = _engagement(pg)
    stranger = _member(pg, e2)
    cross = stranger["client"].get(f"{BASE}/{e['eid']}/deliveries/{rid}/artifact")
    assert cross.status_code == 403
    r = _download(stranger, rid)
    assert r.status_code == 404 and _code(r) == "DELIVERY_NOT_FOUND"


def test_other_tenant_cannot_access(pg: SimpleNamespace) -> None:
    e = _released(pg)
    owner = _member(pg, e)
    rid = _deliver(e, owner)
    eb = _engagement(pg, "B")
    foreign = _member(pg, eb)
    r = foreign["client"].get(f"{BASE}/{e['eid']}/deliveries/{rid}/artifact")
    assert r.status_code in (403, 404)
    _assert_no_content_leak(pg, r, e)
    r2 = _download(foreign, rid)
    assert r2.status_code == 404 and _code(r2) == "DELIVERY_NOT_FOUND"


def test_operator_credentials_have_no_customer_download_right(
    pg: SimpleNamespace,
) -> None:
    e = _released(pg)
    owner = _member(pg, e)
    rid = _deliver(e, owner)
    author = e["author"]
    for resp in (
        author.get(f"{BASE}/{e['eid']}/deliveries"),
        author.get(f"{BASE}/{e['eid']}/deliveries/{rid}/artifact"),
        author.post(
            f"{BASE}/{e['eid']}/deliveries/{rid}/receipt",
            json={"artifact_sha256": "0" * 64},
        ),
    ):
        assert (
            resp.status_code == 403
            and _code(resp) == "PORTAL_NAMED_MEMBERSHIP_REQUIRED"
        )
        _assert_no_content_leak(pg, resp, e)
    marked = pg.client(**{"X-API-Key": pg.author["A"], **PORTAL})
    assert marked.get(f"{BASE}/{e['eid']}/deliveries/{rid}/artifact").status_code == 403


def test_bff_asserted_membership_headers_do_not_qualify(pg: SimpleNamespace) -> None:
    """X-FG-Membership-* (tenant_users) is not portal membership authority."""
    e = _released(pg)
    owner = _member(pg, e)
    rid = _deliver(e, owner)
    c = pg.client(
        **{
            "X-API-Key": pg.bff["A"],
            **PORTAL,
            "X-FG-Membership-Id": owner["membership_id"],
            "X-FG-Membership-Version": "1",
        }
    )
    assert c.get(f"{BASE}/{e['eid']}/deliveries/{rid}/artifact").status_code == 403


@pytest.mark.parametrize(
    "delivery_id", ["..%2F..%2Fsecrets", "a" * 65, "abc$", "%00", "x;y"]
)
def test_unsafe_delivery_identifiers_are_not_found(
    pg: SimpleNamespace, delivery_id: str
) -> None:
    e = _released(pg)
    m = _member(pg, e)
    r = m["client"].get(f"{BASE}/{m['eid']}/deliveries/{delivery_id}/artifact")
    assert r.status_code in (403, 404)
    assert "Traceback" not in r.text


@pytest.mark.parametrize("method", ["PUT", "PATCH", "DELETE"])
def test_method_substitution_is_denied(pg: SimpleNamespace, method: str) -> None:
    e = _released(pg)
    m = _member(pg, e)
    rid = _deliver(e, m)
    r = m["client"].request(method, f"{BASE}/{m['eid']}/deliveries/{rid}/receipt")
    assert r.status_code == 403 and _code(r) == "PORTAL_DISCLOSURE_DENIED"
    r = m["client"].post(f"{BASE}/{m['eid']}/deliveries/{rid}/artifact")
    assert r.status_code == 403 and _code(r) == "PORTAL_DISCLOSURE_DENIED"


def test_customer_projection_excludes_operator_fields(pg: SimpleNamespace) -> None:
    e = _released(pg)
    m = _member(pg, e)
    _deliver(e, m)
    item = _list(m).json()["items"][0]
    forbidden = {
        "recipient_id",
        "recipient_type",
        "authorized_by",
        "attempted_by",
        "authorization_id",
        "qualification_decision_id",
        "report_fingerprint",
        "tenant_id",
        "channel",
        "trust_signature",
    }
    assert not (set(item) & forbidden)


# ── artifact integrity and receipts ─────────────────────────────────────────


def test_artifact_replacement_is_blocked(pg: SimpleNamespace) -> None:
    e = _released(pg)
    m = _member(pg, e)
    rid = _deliver(e, m)
    _owner_tamper(
        pg,
        "governance_reports",
        "UPDATE governance_reports SET report_json = report_json ||"
        ' \'{"injected_after_delivery": "replaced after delivery"}\'::jsonb'
        " WHERE id = :r",
        r=e["rep"]["report_id"],
    )
    dl = _download(m, rid)
    assert dl.status_code == 409 and _code(dl) == "DELIVERY_NOT_CURRENTLY_AVAILABLE"
    assert "replaced after delivery" not in dl.text


def test_receipt_requires_the_exact_artifact(pg: SimpleNamespace) -> None:
    e = _released(pg)
    m = _member(pg, e)
    rid = _deliver(e, m)
    wrong = _ack(m, rid, "f" * 64)
    assert wrong.status_code == 409 and _code(wrong) == "RECEIPT_ARTIFACT_MISMATCH"
    assert _ack(m, rid, "not-a-sha").status_code == 422
    extra = m["client"].post(
        f"{BASE}/{m['eid']}/deliveries/{rid}/receipt",
        json={"artifact_sha256": "f" * 64, "accepted_findings": True},
    )
    assert extra.status_code == 422
    assert _count(pg, "fa_governed_delivery_receipts", delivery_request_id=rid) == 0


def test_receipts_are_append_only_and_tenant_isolated_in_the_database(
    pg: SimpleNamespace,
) -> None:
    e = _released(pg)
    m = _member(pg, e)
    rid = _deliver(e, m)
    sha = _list(m).json()["items"][0]["artifact_sha256"]
    assert _ack(m, rid, sha).status_code == 200
    ta, tb = pg.tenants["A"], pg.tenants["B"]
    q = "SELECT count(*) FROM fa_governed_delivery_receipts WHERE delivery_request_id = :d"
    assert pg.runtime_sql(q, tenant=ta, d=rid)[0][0] == 1
    assert pg.runtime_sql(q, tenant=tb, d=rid)[0][0] == 0
    assert pg.runtime_sql(q, d=rid)[0][0] == 0  # no tenant context: no rows
    for stmt in (
        "UPDATE fa_governed_delivery_receipts SET acknowledged_at = 'x'"
        " WHERE delivery_request_id = :d",
        "DELETE FROM fa_governed_delivery_receipts WHERE delivery_request_id = :d",
    ):
        with pytest.raises(DBAPIError):
            pg.runtime_sql(stmt, tenant=ta, d=rid)
    assert _count(pg, "fa_governed_delivery_receipts", delivery_request_id=rid) == 1


def test_receipt_insert_requires_matching_parent_attempt(pg: SimpleNamespace) -> None:
    """The restrictive WITH CHECK refuses a receipt that names another
    member, another artifact or another tenant's attempt."""
    e = _released(pg)
    m = _member(pg, e)
    rid = _deliver(e, m)
    ((attempt_id, auth_id, sha),) = pg.owner_sql(
        "SELECT a.id, a.authorization_id, a.artifact_sha256"
        " FROM fa_governed_delivery_attempts a"
        " JOIN fa_governed_delivery_authorizations z ON z.id = a.authorization_id"
        " WHERE z.delivery_request_id = :d",
        d=rid,
    )
    insert = (
        "INSERT INTO fa_governed_delivery_receipts (id, tenant_id, engagement_id,"
        " delivery_request_id, authorization_id, delivery_attempt_id, report_id,"
        " report_version_id, report_version, manifest_hash, artifact_sha256,"
        " recipient_membership_id, portal_user_id, acknowledged_at,"
        " correlation_id, schema_version) VALUES (:id, :t, :e, :d, :a, :at, :r,"
        " :v, 1, :mh, :sha, :mem, 'u', 'now', 'c', '1.0')"
    )
    base = {
        "e": e["eid"],
        "d": rid,
        "a": auth_id,
        "at": attempt_id,
        "r": e["rep"]["report_id"],
        "v": e["vid"],
        "mh": "0" * 64,
        "sha": sha,
        "mem": m["membership_id"],
        "t": pg.tenants["A"],
    }
    for override, tenant in (
        ({"mem": str(uuid.uuid4())}, pg.tenants["A"]),  # another member
        ({"sha": "e" * 64}, pg.tenants["A"]),  # another artifact
        ({"t": pg.tenants["B"]}, pg.tenants["B"]),  # another tenant
    ):
        with pytest.raises(DBAPIError):
            pg.runtime_sql(
                insert, tenant=tenant, **{**base, **override, "id": uuid.uuid4().hex}
            )
    assert _count(pg, "fa_governed_delivery_receipts", delivery_request_id=rid) == 0


def test_attempt_hash_mismatch_blocks_download(pg: SimpleNamespace) -> None:
    """The served bytes must hash to the SUCCEEDED attempt's artifact_sha256,
    independently of the manifest check (record intact, attempt differs)."""
    e = _released(pg)
    m = _member(pg, e)
    rid = _deliver(e, m)
    _owner_tamper(
        pg,
        "fa_governed_delivery_attempts",
        "UPDATE fa_governed_delivery_attempts SET artifact_sha256 = :x"
        " WHERE recipient_id = :m",
        x="d" * 64,
        m=m["membership_id"],
    )
    dl = _download(m, rid)
    assert dl.status_code == 409 and _code(dl) == "DELIVERY_NOT_CURRENTLY_AVAILABLE"


def test_production_release_gate_is_enforced_on_download(
    pg: SimpleNamespace, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Isolates the production release gate: the report stays FINAL and every
    other gate passes; a failing production gate alone denies access."""
    import api.field_assessment as fa
    from fastapi import HTTPException

    e = _released(pg)
    m = _member(pg, e)
    rid = _deliver(e, m)
    assert _download(m, rid).status_code == 200

    def _blocked(*_a: Any, **_k: Any) -> None:
        raise HTTPException(
            status_code=422, detail={"code": "PRODUCTION_QUALIFICATION_BLOCKED"}
        )

    monkeypatch.setattr(fa, "_require_production_qualified", _blocked)
    dl = _download(m, rid)
    assert dl.status_code == 409 and _code(dl) == "DELIVERY_NOT_CURRENTLY_AVAILABLE"


def test_named_membership_is_rechecked_in_the_handler(pg: SimpleNamespace) -> None:
    """Independently of the portal session middleware, the handler re-checks
    the membership row on every request (active, same tenant, engagement and
    user, user active)."""
    import api.field_assessment as fa
    from api.db import get_sessionmaker
    from fastapi import HTTPException
    from starlette.requests import Request

    e = _released(pg)
    m = _member(pg, e)

    def _request(**state: Any) -> Request:
        req = Request(
            {
                "type": "http",
                "method": "GET",
                "path": "/",
                "headers": [(b"x-portal-source", b"client-portal")],
                "query_string": b"",
            }
        )
        for k, v in state.items():
            setattr(req.state, k, v)
        return req

    good = dict(
        portal_membership_id=m["membership_id"],
        portal_user_id=m["user_id"],
        portal_engagement_id=e["eid"],
    )

    def _check(state: dict[str, Any], tenant: str, engagement: str) -> Any:
        db = get_sessionmaker()()
        try:
            from api.db import set_tenant_context

            set_tenant_context(db, tenant)
            return fa._portal_named_membership(
                _request(**state), db, tenant_id=tenant, engagement_id=engagement
            )
        finally:
            db.close()

    ta = pg.tenants["A"]
    assert _check(good, ta, e["eid"]) == (m["membership_id"], m["user_id"])
    for state, tenant, engagement in (
        ({**good, "portal_user_id": str(uuid.uuid4())}, ta, e["eid"]),
        ({**good, "portal_membership_id": str(uuid.uuid4())}, ta, e["eid"]),
        (good, pg.tenants["B"], e["eid"]),
        ({**good, "portal_engagement_id": "other"}, ta, "other"),
    ):
        with pytest.raises(HTTPException) as denied:
            _check(state, tenant, engagement)
        detail: Any = denied.value.detail
        assert detail["code"] == "PORTAL_NAMED_MEMBERSHIP_REQUIRED"
    _owner_exec(
        pg,
        "UPDATE portal_user_memberships SET active = false WHERE id = CAST(:m AS uuid)",
        m=m["membership_id"],
    )
    with pytest.raises(HTTPException):
        _check(good, ta, e["eid"])
    _owner_exec(
        pg,
        "UPDATE portal_user_memberships SET active = true WHERE id = CAST(:m AS uuid)",
        m=m["membership_id"],
    )
    _owner_exec(
        pg,
        "UPDATE portal_users SET status = 'suspended' WHERE id = CAST(:u AS uuid)",
        u=m["user_id"],
    )
    with pytest.raises(HTTPException):
        _check(good, ta, e["eid"])


def test_migration_0216_alone_states_the_full_protection(pg: SimpleNamespace) -> None:
    """The migrations-only construction path (an incrementally upgraded
    database where no ORM create_all and no earlier fa_* loop touches the new
    table): applying 0216 by itself must produce FORCE RLS, both policies,
    the uniqueness constraint and the append-only triggers."""
    from pathlib import Path

    schema = f"i3_mig_{uuid.uuid4().hex[:8]}"
    sql = (
        Path(__file__).resolve().parents[1]
        / "migrations"
        / "postgres"
        / "0216_governed_delivery_receipts.sql"
    ).read_text()
    with pg.su.begin() as conn:
        conn.exec_driver_sql(f"CREATE SCHEMA {schema}")
        conn.exec_driver_sql(f"SET LOCAL search_path TO {schema}, public")
        conn.exec_driver_sql(
            "CREATE TABLE fa_governed_delivery_attempts (LIKE"
            " public.fa_governed_delivery_attempts INCLUDING ALL)"
        )
        conn.exec_driver_sql(sql)
    try:
        ((enabled, forced),) = pg.owner_sql(
            "SELECT c.relrowsecurity, c.relforcerowsecurity FROM pg_class c"
            " JOIN pg_namespace n ON n.oid = c.relnamespace"
            " WHERE n.nspname = :s AND c.relname = 'fa_governed_delivery_receipts'",
            s=schema,
        )
        assert enabled is True and forced is True
        policies = {
            r[0]
            for r in pg.owner_sql(
                "SELECT policyname FROM pg_policies WHERE schemaname = :s"
                " AND tablename = 'fa_governed_delivery_receipts'",
                s=schema,
            )
        }
        assert policies == {
            "fa_governed_delivery_receipts_tenant_isolation",
            "fa_governed_delivery_receipts_tenant_fail_closed",
        }
        names = {
            r[0]
            for r in pg.owner_sql(
                "SELECT tgname FROM pg_trigger WHERE tgrelid ="
                " CAST(:t AS regclass) AND NOT tgisinternal",
                t=f"{schema}.fa_governed_delivery_receipts",
            )
        } | {
            r[0]
            for r in pg.owner_sql(
                "SELECT conname FROM pg_constraint WHERE conrelid ="
                " CAST(:t AS regclass)",
                t=f"{schema}.fa_governed_delivery_receipts",
            )
        }
        assert {
            "fa_governed_delivery_receipts_no_update",
            "fa_governed_delivery_receipts_no_delete",
            "uq_fa_governed_delivery_receipts_attempt_member",
        } <= names
    finally:
        _owner_exec(pg, f"DROP SCHEMA {schema} CASCADE")


# ── AC-03 disclosure equivalence (I-3 delivery vs existing governed report routes) ──

AC03_ATTRIBUTION_KEYS = {
    "asset_id",
    "compiled_by",
    "evidence_envelope_id",
    "evidence_ref_ids",
    "source_attribution",
}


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


def _export(m: dict[str, Any], version: int) -> Any:
    return m["client"].get(
        f"{BASE}/{m['eid']}/reports/{version}/export", params={"format": "json"}
    )


def test_ac03_delivered_artifact_is_content_equivalent_to_customer_export(
    pg: SimpleNamespace,
) -> None:
    """Content equivalence: the delivered bytes are exactly the signed body the
    same customer already receives from the released export; the AC-03
    attribution fields are identical (inherited, not widened); signed bytes,
    manifest and signature are untouched."""
    e = _released(pg)
    m = _member(pg, e)
    rid = _deliver(e, m)
    before = pg.owner_sql(
        "SELECT manifest_hash, signature, trust_signature, md5(report_json::text)"
        " FROM governance_reports WHERE id = :r",
        r=e["rep"]["report_id"],
    )
    exported = _export(m, e["rep"]["version"])
    assert exported.status_code == 200, exported.text
    dl = _download(m, rid)
    assert dl.status_code == 200, dl.text
    delivered = json.loads(dl.content)
    signed_body = exported.json()["report"]
    assert delivered == signed_body
    assert dl.headers["x-manifest-hash"] == exported.json()["manifest_hash"]
    attribution = _keys(delivered) & AC03_ATTRIBUTION_KEYS
    assert attribution == _keys(signed_body) & AC03_ATTRIBUTION_KEYS
    assert attribution <= AC03_ATTRIBUTION_KEYS  # no new restricted key class
    after = pg.owner_sql(
        "SELECT manifest_hash, signature, trust_signature, md5(report_json::text)"
        " FROM governance_reports WHERE id = :r",
        r=e["rep"]["report_id"],
    )
    assert before == after
    # Both refuse browser and proxy caching.
    assert "no-store" in dl.headers["cache-control"]
    assert "no-store" in exported.headers["cache-control"]
    # The download records the same canonical content-access decision as export.
    rows = pg.owner_sql(
        "SELECT payload::text FROM fa_engagement_audit_events WHERE engagement_id = :e"
        " AND event_type = 'report.content_accessed'",
        e=e["eid"],
    )
    assert any('"delivery:artifact"' in r[0] for r in rows)


def test_ac03_delivery_is_never_broader_than_the_export_route(
    pg: SimpleNamespace, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Authorization equivalence (I-3 allowed implies export allowed) across
    recipient, engagement, tenant, release, trust policy, revocation, lapse and
    supersession. I-3 may be narrower; it must never be broader."""
    import api.field_assessment as fa
    from tests.test_report_proof import _synthetic as S

    matrix: list[tuple[str, int, int]] = []

    def record(case: str, export_resp: Any, delivery_resp: Any) -> None:
        matrix.append((case, export_resp.status_code, delivery_resp.status_code))
        if delivery_resp.status_code == 200:
            assert export_resp.status_code == 200, (case, export_resp.text)

    e = _released(pg)
    owner = _member(pg, e)
    rid = _deliver(e, owner)
    v = e["rep"]["version"]
    record("released, own membership", _export(owner, v), _download(owner, rid))

    other = _member(pg, e)
    record("other member, same engagement", _export(other, v), _download(other, rid))

    e2 = _engagement(pg)
    stranger = _member(pg, e2)
    record(
        "member of another engagement",
        stranger["client"].get(f"{BASE}/{e['eid']}/reports/{v}/export"),
        stranger["client"].get(f"{BASE}/{e['eid']}/deliveries/{rid}/artifact"),
    )
    foreign = _member(pg, _engagement(pg, "B"))
    record(
        "member of another tenant",
        foreign["client"].get(f"{BASE}/{e['eid']}/reports/{v}/export"),
        foreign["client"].get(f"{BASE}/{e['eid']}/deliveries/{rid}/artifact"),
    )

    from services.field_assessment import trust_enforcement_adapter as tea
    from services.field_assessment.trust_enforcement import ProvenanceMode

    real_gate = tea.enforce_report_export

    def _blocked(db: Any, **kw: Any) -> Any:
        # The real policy in STRICT mode with an invalid signature refuses.
        kw.pop("mode", None)
        return real_gate(
            db, **{**kw, "signature_valid": False}, mode=ProvenanceMode.STRICT
        )

    with monkeypatch.context() as mp:
        mp.setattr(
            "services.field_assessment.trust_enforcement_adapter.enforce_report_export",
            _blocked,
        )
        exp, dl = _export(owner, v), _download(owner, rid)
        record("trust policy refuses export", exp, dl)
        assert exp.status_code == 403 and dl.status_code == 409

    rep2 = S.generate_report(e["author"], e["eid"])
    _final(pg, {**e, "rep": rep2})
    record("superseded by a newer release", _export(owner, v), _download(owner, rid))

    pg.as_owner(
        lambda: S.tamper_host(
            S.persisted_scan_id(e["eid"], "network_scan", tenant=pg.tenants["A"])
        )
    )
    record(
        "release lapsed (evidence changed)", _export(owner, v), _download(owner, rid)
    )

    _owner_exec(
        pg,
        "UPDATE portal_user_memberships SET active = false WHERE id = CAST(:m AS uuid)",
        m=owner["membership_id"],
    )
    record("membership revoked", _export(owner, v), _download(owner, rid))

    statuses = {c: (x, d) for c, x, d in matrix}
    assert statuses["released, own membership"] == (200, 200)
    assert statuses["other member, same engagement"][1] == 404
    assert statuses["membership revoked"] == (403, 403)
    assert all(d != 200 for c, _x, d in matrix if c != "released, own membership")
    print("AC03_MATRIX", json.dumps(matrix))
    assert fa._report_export_trust_gate is not None


def test_ac03_evidence_references_in_the_artifact_retrieve_nothing(
    pg: SimpleNamespace,
) -> None:
    """Evidence reference accessibility: identifiers carried in the delivered
    artifact grant no retrieval; no new evidence permission exists."""
    e = _released(pg)
    m = _member(pg, e)
    rid = _deliver(e, m)
    delivered = json.loads(_download(m, rid).content)
    refs: set[str] = set()

    def walk(o: Any) -> None:
        if isinstance(o, dict):
            for k, val in o.items():
                if k in ("evidence_ref_ids", "evidence_envelope_id") and val:
                    refs.update(val if isinstance(val, list) else [val])
                walk(val)
        elif isinstance(o, list):
            for x in o:
                walk(x)

    walk(delivered)
    assert refs, "fixture artifact carries evidence references"
    for ref in sorted(refs)[:5]:
        for path in (
            f"scan-results/{ref}",
            f"evidence-links/{ref}",
            f"artifacts/{ref}",
            f"deliveries/{ref}/artifact",
        ):
            r = m["client"].get(f"{BASE}/{e['eid']}/{path}")
            assert r.status_code in (403, 404), (path, r.status_code)
            assert ref not in r.text or r.status_code == 404


def test_ac03_no_secondary_artifact_persistence_and_customer_safe_metadata(
    pg: SimpleNamespace,
) -> None:
    """Secondary persistence and metadata: delivery and receipt rows hold
    hashes and identifiers only (no report content); the customer listing
    exposes no operator identity; receipts attribute only the named member."""
    e = _released(pg)
    m = _member(pg, e)
    rid = _deliver(e, m)
    sha = _list(m).json()["items"][0]["artifact_sha256"]
    assert _ack(m, rid, sha).status_code == 200
    for table in ("fa_governed_delivery_attempts", "fa_governed_delivery_receipts"):
        cols = {
            r[0]: r[1]
            for r in pg.owner_sql(
                "SELECT column_name, data_type FROM information_schema.columns"
                " WHERE table_name = :t",
                t=table,
            )
        }
        assert not {"text", "jsonb", "json", "bytea"} & set(cols.values()), (
            table,
            cols,
        )
    item = _list(m).json()["items"][0]
    assert not (
        _keys(item) & (AC03_ATTRIBUTION_KEYS | {"attempted_by", "authorized_by"})
    )
    ((member, user),) = pg.owner_sql(
        "SELECT recipient_membership_id, portal_user_id FROM fa_governed_delivery_receipts"
        " WHERE delivery_request_id = :d",
        d=rid,
    )
    assert (member, user) == (m["membership_id"], m["user_id"])


def test_previous_artifact_accepts_the_0216_schema(
    pg: SimpleNamespace, monkeypatch: pytest.MonkeyPatch
) -> None:
    """0216 is additive and declares its compatibility (0214 contract): the
    restricted runtime of an artifact that predates 0216 accepts a database
    at 0216 (rolling deploy / rollback), instead of failing closed with
    SCHEMA_AHEAD_UNDECLARED."""
    import api.schema_authority as sa

    real = sa.artifact_versions()
    assert "0216" in real
    ((declared,),) = pg.owner_sql(
        "SELECT min_artifact_head FROM schema_compatibility WHERE version = '0216'"
    )
    assert declared == "0214"
    monkeypatch.setattr(
        sa, "artifact_versions", lambda: [v for v in real if v < "0216"]
    )
    with pg.su.connect() as conn:
        analysis = sa.check_schema_compatibility(conn)
    assert analysis.code == sa.SCHEMA_AHEAD, analysis
    # Every later additive migration also declares 0214 (I-3.1 adds 0217).
    assert set(analysis.unknown) == {v for v in real if v >= "0216"}


# ═══ FG-C1-PORTAL-GOVERNED-DELIVERY-INTEGRITY-001 (I-3.1) ═══════════════════
# R01/R02: one canonical eligibility decision for listing, download and receipt.
# R03: SQL-bounded pagination. R04: database-enforced receipt provenance.
# R05: controlled STRICT-mode refusal of report generation.


def _fresh_delivery(pg: SimpleNamespace) -> tuple[dict, dict, str, str]:
    """Setup always runs in the default provenance mode (generation under
    STRICT is covered separately by the R05 test)."""
    saved = os.environ.pop("FG_PROVENANCE_MODE", None)
    try:
        e = _released(pg)
        m = _member(pg, e)
        rid = _deliver(e, m)
        sha = _list(m).json()["items"][0]["artifact_sha256"]
        return e, m, rid, sha
    finally:
        if saved is not None:
            os.environ["FG_PROVENANCE_MODE"] = saved


def _receipt_state(pg: SimpleNamespace, e: dict, rid: str) -> tuple[int, int]:
    return (
        _count(pg, "fa_governed_delivery_receipts", delivery_request_id=rid),
        _count(
            pg,
            "fa_engagement_audit_events",
            engagement_id=e["eid"],
            event_type="portal.delivery_receipt_acknowledged",
        ),
    )


_FORGED_SIG = base64.b64encode(b"\x00" * 64).decode()

TRUST_FAULTS = {
    "forged_signature": ("trust_signature", _FORGED_SIG),
    "missing_signature": ("trust_signature", None),
    "invalid_signature_encoding": ("trust_signature", "not-base64-!!"),
    "unsupported_signing_algorithm": ("trust_signing_algorithm", "rsa-unknown"),
}


@pytest.mark.parametrize("fault", sorted(TRUST_FAULTS))
def test_i31_strict_trust_refusal_is_consistent_across_listing_download_and_receipt(
    pg: SimpleNamespace, monkeypatch: pytest.MonkeyPatch, fault: str
) -> None:
    e, m, rid, sha = _fresh_delivery(pg)
    monkeypatch.setenv("FG_PROVENANCE_MODE", "strict")
    column, value = TRUST_FAULTS[fault]
    _owner_tamper(
        pg,
        "governance_reports",
        f"UPDATE governance_reports SET {column} = :v WHERE id = :r",
        v=value,
        r=e["rep"]["report_id"],
    )
    exported = _export(m, e["rep"]["version"])
    assert exported.status_code == 403, exported.text
    dl = _download(m, rid)
    assert dl.status_code == 409 and _code(dl) == "DELIVERY_NOT_CURRENTLY_AVAILABLE"
    item = _list(m).json()["items"][0]
    assert item["availability"] == "NOT_CURRENTLY_AVAILABLE"
    assert item["manifest_hash"] is None
    before = _receipt_state(pg, e, rid)
    ack = _ack(m, rid, sha)
    assert ack.status_code == 409 and _code(ack) == "DELIVERY_NOT_CURRENTLY_AVAILABLE"
    assert ack.json().get("acknowledged") is None
    assert _receipt_state(pg, e, rid) == before == (0, 0)
    _assert_no_content_leak(pg, ack, e)


def test_i31_historical_receipt_survives_refusal_and_replay_is_refused(
    pg: SimpleNamespace, monkeypatch: pytest.MonkeyPatch
) -> None:
    e, m, rid, sha = _fresh_delivery(pg)
    first = _ack(m, rid, sha)
    assert first.status_code == 200 and first.json()["created"] is True
    rows_before = pg.owner_sql(
        "SELECT id, acknowledged_at, artifact_sha256 FROM fa_governed_delivery_receipts"
        " WHERE delivery_request_id = :d",
        d=rid,
    )
    monkeypatch.setenv("FG_PROVENANCE_MODE", "strict")
    _owner_tamper(
        pg,
        "governance_reports",
        "UPDATE governance_reports SET trust_signature = :v WHERE id = :r",
        v=_FORGED_SIG,
        r=e["rep"]["report_id"],
    )
    replay = _ack(m, rid, sha)
    assert (
        replay.status_code == 409
        and _code(replay) == "DELIVERY_NOT_CURRENTLY_AVAILABLE"
    )
    item = _list(m).json()["items"][0]
    assert item["availability"] == "NOT_CURRENTLY_AVAILABLE"
    # History is not current eligibility, and it is never rewritten.
    assert item["receipt"]["acknowledged"] is True
    assert (
        pg.owner_sql(
            "SELECT id, acknowledged_at, artifact_sha256 FROM fa_governed_delivery_receipts"
            " WHERE delivery_request_id = :d",
            d=rid,
        )
        == rows_before
    )


def test_i31_warn_mode_keeps_existing_behaviour(
    pg: SimpleNamespace, monkeypatch: pytest.MonkeyPatch
) -> None:
    """WARN policy is unchanged: a forged report signature is observed, not
    enforced, so export, listing, download and receipt agree (all allowed)."""
    e, m, rid, sha = _fresh_delivery(pg)
    monkeypatch.setenv("FG_PROVENANCE_MODE", "warn")
    _owner_tamper(
        pg,
        "governance_reports",
        "UPDATE governance_reports SET trust_signature = :v WHERE id = :r",
        v=_FORGED_SIG,
        r=e["rep"]["report_id"],
    )
    assert _export(m, e["rep"]["version"]).status_code == 200
    assert _list(m).json()["items"][0]["availability"] == "AVAILABLE"
    assert _download(m, rid).status_code == 200
    assert _ack(m, rid, sha).status_code == 200


def test_i31_content_access_decision_is_shared(
    pg: SimpleNamespace, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Layer isolation: the canonical content-access decision refuses; the
    listing, download and receipt all refuse with it."""
    import services.field_assessment.assessment_assurance as aa

    e, m, rid, sha = _fresh_delivery(pg)
    monkeypatch.setattr(
        aa, "draft_access_decision", lambda **_k: (False, "SYNTHETIC_ACCESS_REFUSAL")
    )
    assert _list(m).json()["items"][0]["availability"] == "NOT_CURRENTLY_AVAILABLE"
    assert _download(m, rid).status_code == 409
    ack = _ack(m, rid, sha)
    assert ack.status_code == 409
    assert _receipt_state(pg, e, rid) == (0, 0)


def test_i31_eligibility_evaluation_has_no_side_effects(
    pg: SimpleNamespace, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Listing evaluates eligibility for every item without writing anything:
    no audit, trust or delivery events, eligible or not."""
    e, m, rid, _sha = _fresh_delivery(pg)

    def events() -> int:
        return _count(pg, "fa_engagement_audit_events", engagement_id=e["eid"])

    before = events()
    assert _list(m).status_code == 200
    assert events() == before
    monkeypatch.setenv("FG_PROVENANCE_MODE", "strict")
    _owner_tamper(
        pg,
        "governance_reports",
        "UPDATE governance_reports SET trust_signature = :v WHERE id = :r",
        v=_FORGED_SIG,
        r=e["rep"]["report_id"],
    )
    assert _list(m).json()["items"][0]["availability"] == "NOT_CURRENTLY_AVAILABLE"
    assert events() == before


def test_i31_eligibility_writes_do_not_survive_a_committing_operation(
    pg: SimpleNamespace, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The evaluation savepoint is rolled back, not released: when the
    operation itself commits (receipt, download), nothing written while
    evaluating eligibility (WARN-mode trust audit) is committed with it.
    Only the handlers' own events appear."""
    e, m, rid, sha = _fresh_delivery(pg)
    monkeypatch.setenv("FG_PROVENANCE_MODE", "warn")
    _owner_tamper(
        pg,
        "governance_reports",
        "UPDATE governance_reports SET trust_signature = :v WHERE id = :r",
        v=_FORGED_SIG,
        r=e["rep"]["report_id"],
    )

    def trust_events() -> int:
        ((n,),) = pg.owner_sql(
            "SELECT count(*) FROM fa_engagement_audit_events WHERE engagement_id = :e"
            " AND event_type LIKE 'trust_%%'",
            e=e["eid"],
        )
        return int(n)

    before = trust_events()
    assert _ack(m, rid, sha).status_code == 200
    assert _download(m, rid).status_code == 200
    assert trust_events() == before
    assert _receipt_state(pg, e, rid) == (1, 1)


def test_i31_receipt_serializes_against_a_concurrent_revocation(
    pg: SimpleNamespace,
) -> None:
    """Linearization point: the receipt locks the membership row FOR SHARE, so
    a revocation in flight is waited for; once it commits, no receipt is
    recorded for the revoked membership."""
    import threading
    import time

    e, m, rid, sha = _fresh_delivery(pg)
    locked = threading.Event()

    def _revoke() -> None:
        with pg.su.begin() as conn:
            conn.exec_driver_sql(
                "UPDATE portal_user_memberships SET active = false WHERE id = %(m)s",
                {"m": m["membership_id"]},
            )
            locked.set()
            time.sleep(1.5)

    worker = threading.Thread(target=_revoke)
    worker.start()
    assert locked.wait(30)
    try:
        r = _ack(m, rid, sha)
    finally:
        worker.join(60)
    assert r.status_code == 403, (r.status_code, r.text)
    assert _receipt_state(pg, e, rid) == (0, 0)


def test_i31_delivery_observability_events(
    pg: SimpleNamespace, caplog: pytest.LogCaptureFixture
) -> None:
    """Structured events (existing logger): listing latency, ineligibility and
    idempotent receipt replay; no report content or manifest in any of them."""
    import logging

    e, m, rid, sha = _fresh_delivery(pg)
    caplog.set_level(logging.INFO, logger="frostgate.api.field_assessment")
    assert _list(m).status_code == 200
    assert _ack(m, rid, sha).status_code == 200
    assert _ack(m, rid, sha).json()["created"] is False
    events = {getattr(r, "event", None): r for r in caplog.records}
    listing = events["portal.delivery_listing"]
    assert getattr(listing, "total_count") == 1
    assert getattr(listing, "latency_ms") >= 0
    replayed = events["portal.delivery_receipt_replayed"]
    assert getattr(replayed, "delivery_request_id") == rid
    manifest = _record(pg, e["rep"]["report_id"])["manifest_hash"]
    for r in caplog.records:
        if str(getattr(r, "event", "")).startswith("portal.delivery"):
            assert manifest not in json.dumps(r.__dict__, default=str)


@pytest.mark.parametrize("failure", ["audit", "commit"])
def test_i31_receipt_persistence_failure_is_never_success(
    pg: SimpleNamespace, monkeypatch: pytest.MonkeyPatch, failure: str
) -> None:
    import api.field_assessment as fa

    e, m, rid, sha = _fresh_delivery(pg)
    if failure == "audit":
        real = fa.emit_engagement_audit_event

        def _emit(*a: Any, **k: Any) -> None:
            if k.get("event_type") == "portal.delivery_receipt_acknowledged":
                raise RuntimeError("synthetic audit persistence failure")
            real(*a, **k)

        monkeypatch.setattr(fa, "emit_engagement_audit_event", _emit)
    else:
        from sqlalchemy.orm import Session as _S

        real_commit = _S.commit

        def _commit(self: Any) -> None:
            if any(
                type(o).__name__ == "FaGovernedDeliveryReceipt"
                for o in list(self.identity_map.values()) + list(self.new)
            ):
                raise RuntimeError("synthetic commit failure")
            real_commit(self)

        monkeypatch.setattr(_S, "commit", _commit)
    r = _ack(m, rid, sha)
    assert r.status_code >= 500 and r.json().get("acknowledged") is None
    monkeypatch.undo()
    assert _receipt_state(pg, e, rid) == (0, 0)
    retry = _ack(m, rid, sha)
    assert retry.status_code == 200 and retry.json()["created"] is True


def test_i31_trust_authority_failure_is_not_success(
    pg: SimpleNamespace, monkeypatch: pytest.MonkeyPatch
) -> None:
    import api.field_assessment as fa

    e, m, rid, sha = _fresh_delivery(pg)
    authority = fa._get_trust_binding_authority()

    def _down(*_a: Any, **_k: Any) -> bool:
        raise RuntimeError("synthetic trust authority unavailable")

    monkeypatch.setattr(authority, "verify_delivery_authorization", _down)
    # Infrastructure semantics: an unavailable authority is 503, never 200 and
    # never a claim that the delivery itself is unavailable.
    for resp in (_download(m, rid), _ack(m, rid, sha)):
        assert resp.status_code == 503, resp.text
        assert _code(resp) == "DELIVERY_AUTHORITY_UNAVAILABLE"
    item = _list(m).json()["items"][0]
    assert item["availability"] == "NOT_CURRENTLY_AVAILABLE"
    assert _receipt_state(pg, e, rid) == (0, 0)


# ── R03: SQL-bounded pagination ──────────────────────────────────────────────


def _seed_history(
    pg: SimpleNamespace, e: dict, m: dict, n: int, *, ties: int = 4
) -> list[str]:
    from api.db import get_sessionmaker
    from api.db_models_field_assessment import (
        FaGovernedDeliveryAttempt,
        FaGovernedDeliveryAuthorization,
        FaGovernedDeliveryRequest,
    )

    ids: list[str] = []

    def _do() -> None:
        db = get_sessionmaker()()
        try:
            for i in range(n):
                req, auth = uuid.uuid4().hex, uuid.uuid4().hex
                ts = f"2026-01-01T00:00:{(i // ties) % 60:02d}.{i // ties:06d}Z"
                common = dict(
                    tenant_id=m["tenant"],
                    engagement_id=e["eid"],
                    report_id=e["rep"]["report_id"],
                    report_version_id=f"synthetic-{uuid.uuid4().hex[:12]}",
                    report_fingerprint="f",
                    recipient_type="portal_membership",
                    recipient_id=m["membership_id"],
                    channel="direct_download",
                    actor_type="human",
                    schema_version="1.0",
                )
                db.add(
                    FaGovernedDeliveryRequest(
                        id=req,
                        qualification_decision_id="q",
                        requested_by="synthetic",
                        idempotency_key=uuid.uuid4().hex,
                        requested_at=ts,
                        **common,
                    )
                )
                db.add(
                    FaGovernedDeliveryAuthorization(
                        id=auth,
                        delivery_request_id=req,
                        qualification_decision_id="q",
                        authorized_by="synthetic",
                        outcome="AUTHORIZED",
                        authorized_at=ts,
                        **common,
                    )
                )
                db.add(
                    FaGovernedDeliveryAttempt(
                        id=uuid.uuid4().hex,
                        authorization_id=auth,
                        transport_type="portal_membership",
                        artifact_sha256="a" * 64,
                        artifact_bytes_length=1,
                        attempted_by="synthetic",
                        attempted_at=ts,
                        outcome="SUCCEEDED",
                        **common,
                    )
                )
                ids.append(req)
            db.commit()
        finally:
            db.close()

    pg.as_owner(_do)
    return ids


def test_i31_listing_pagination_is_bounded_in_sql(pg: SimpleNamespace) -> None:
    from api.db import get_engine

    e = _released(pg)
    m = _member(pg, e)
    seeded = _seed_history(pg, e, m, 120)
    other = _engagement(pg, "B")
    _seed_history(pg, other, _member(pg, other), 30)
    engine = get_engine()
    seen: list[dict[str, Any]] = []

    def after(conn, cursor, statement, params, context, executemany):  # noqa: ANN001
        if "fa_governed_delivery_attempts" in statement:
            seen.append({"sql": statement, "rows": cursor.rowcount})

    event.listen(engine, "after_cursor_execute", after)
    statements: list[str] = []

    def before(conn, cursor, statement, params, context, executemany):  # noqa: ANN001
        statements.append(statement)

    event.listen(engine, "before_cursor_execute", before)
    try:
        r = _list(m, limit=20, offset=0)
    finally:
        event.remove(engine, "after_cursor_execute", after)
        event.remove(engine, "before_cursor_execute", before)
    body = r.json()
    assert (
        r.status_code == 200 and body["total_count"] == 120 and len(body["items"]) == 20
    )
    page_queries = [s for s in seen if "ORDER BY" in s["sql"]]
    assert page_queries and all("LIMIT" in s["sql"] for s in page_queries)
    assert max(s["rows"] for s in page_queries) <= 20
    assert len(statements) <= 90, len(statements)
    # Stable total order with tied timestamps (attempted_at DESC, id DESC) and
    # exact page membership.
    pages: list[str] = []
    for off in range(0, 120, 50):
        pages += [
            i["delivery_id"] for i in _list(m, limit=50, offset=off).json()["items"]
        ]
    assert sorted(pages) == sorted(seeded) and len(set(pages)) == 120
    again: list[str] = []
    for off in range(0, 120, 50):
        again += [
            i["delivery_id"] for i in _list(m, limit=50, offset=off).json()["items"]
        ]
    assert pages == again
    assert _list(m, limit=20, offset=120).json()["items"] == []
    for bad in ({"limit": 0}, {"limit": 51}, {"offset": -1}):
        assert _list(m, **bad).status_code == 422


def test_i31_delivery_requires_qualification_of_the_authorized_fingerprint(
    pg: SimpleNamespace,
) -> None:
    """The eligibility decision binds qualification to the fingerprint the
    delivery was authorized for. With the report still RELEASED and
    production-qualified, a delivery whose authorized fingerprint has no
    qualification decision is not available, downloadable or acknowledgeable."""
    e, m, rid, sha = _fresh_delivery(pg)
    _owner_tamper(
        pg,
        "fa_governed_delivery_requests",
        "UPDATE fa_governed_delivery_requests SET report_fingerprint = :f WHERE id = :d",
        f="0" * 64,
        d=rid,
    )
    assert _export(m, e["rep"]["version"]).status_code == 200  # release intact
    assert _list(m).json()["items"][0]["availability"] == "NOT_CURRENTLY_AVAILABLE"
    for resp in (_download(m, rid), _ack(m, rid, sha)):
        assert (
            resp.status_code == 409
            and _code(resp) == "DELIVERY_NOT_CURRENTLY_AVAILABLE"
        )
    assert _receipt_state(pg, e, rid) == (0, 0)


def test_i31_listing_scope_excludes_another_tenants_rows_with_the_same_identifiers(
    pg: SimpleNamespace,
) -> None:
    """Defense in depth: rows of another tenant that carry this engagement's
    and this member's identifiers are neither listed nor counted (tenant
    predicate in the scoped count and page, on top of FORCE RLS)."""
    e = _released(pg)
    m = _member(pg, e)
    own = _seed_history(pg, e, m, 3)
    _seed_history(pg, e, {**m, "tenant": pg.tenants["B"]}, 5)
    body = _list(m, limit=50).json()
    assert body["total_count"] == 3
    assert sorted(i["delivery_id"] for i in body["items"]) == sorted(own)


def test_i31_listing_query_uses_the_portal_member_index(pg: SimpleNamespace) -> None:
    e = _released(pg)
    m = _member(pg, e)
    _seed_history(pg, e, m, 300)
    _owner_exec(pg, "ANALYZE fa_governed_delivery_attempts")
    plan = pg.runtime_sql(
        "EXPLAIN (FORMAT JSON) SELECT id FROM fa_governed_delivery_attempts"
        " WHERE tenant_id = :t AND engagement_id = :e AND recipient_id = :m"
        " AND outcome = 'SUCCEEDED' AND transport_type = 'portal_membership'"
        " ORDER BY attempted_at DESC, id DESC LIMIT 20",
        tenant=m["tenant"],
        t=m["tenant"],
        e=e["eid"],
        m=m["membership_id"],
    )[0][0]
    assert "ix_fa_governed_delivery_attempts_portal_member" in json.dumps(plan)


# ── R04: database-enforced receipt provenance ────────────────────────────────


_RECEIPT_INSERT = (
    "INSERT INTO fa_governed_delivery_receipts (id, tenant_id, engagement_id,"
    " delivery_request_id, authorization_id, delivery_attempt_id, report_id,"
    " report_version_id, report_version, manifest_hash, artifact_sha256,"
    " recipient_membership_id, portal_user_id, acknowledged_at, correlation_id,"
    " schema_version) VALUES (:id, :t, :e, :d, :a, :at, :r, :v, :rv, :mh, :sha, :mem,"
    " :u, :ack, :c, '1.0')"
)


def _consistent_receipt(pg: SimpleNamespace) -> tuple[dict, dict]:
    from datetime import datetime, timezone

    e, m, rid, sha = _fresh_delivery(pg)
    ((att, auth, vid),) = pg.owner_sql(
        "SELECT a.id, a.authorization_id, a.report_version_id"
        " FROM fa_governed_delivery_attempts a JOIN fa_governed_delivery_authorizations z"
        " ON z.id = a.authorization_id WHERE z.delivery_request_id = :d",
        d=rid,
    )
    rec = _record(pg, e["rep"]["report_id"])
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    return m, {
        "id": uuid.uuid4().hex,
        "t": m["tenant"],
        "e": e["eid"],
        "d": rid,
        "a": auth,
        "at": att,
        "r": e["rep"]["report_id"],
        "v": vid,
        "rv": rec["version"],
        "mh": rec["manifest_hash"],
        "sha": sha,
        "mem": m["membership_id"],
        "u": m["user_id"],
        "ack": now,
        "c": "synthetic-correlation",
    }


def test_i31_consistent_receipt_is_accepted_by_the_database(
    pg: SimpleNamespace,
) -> None:
    m, params = _consistent_receipt(pg)
    pg.runtime_sql(_RECEIPT_INSERT, tenant=m["tenant"], **params)
    assert _count(pg, "fa_governed_delivery_receipts", id=params["id"]) == 1


FORGED_PROVENANCE: dict[str, dict[str, Any]] = {
    "delivery_request_id": {"d": "forged-request"},
    "report_id": {"r": "forged-report"},
    "report_version_id": {"v": "forged-version"},
    "report_version": {"rv": 999},
    "manifest_hash": {"mh": "0" * 64},
    "portal_user_id": {"u": "00000000-0000-0000-0000-000000000000"},
    "wrong_artifact_hash": {"sha": "e" * 64},
    "wrong_membership": {"mem": "00000000-0000-0000-0000-000000000000"},
    "backdated_acknowledgment": {"ack": "1970-01-01T00:00:00Z"},
    "future_acknowledgment": {"ack": "2999-01-01T00:00:00Z"},
    "malformed_acknowledgment": {"ack": "yesterday"},
    "invalid_correlation_id": {"c": "bad correlation; DROP"},
    "foreign_parent_attempt": {"at": "foreign-attempt"},
}


@pytest.mark.parametrize("field", sorted(FORGED_PROVENANCE))
def test_i31_forged_receipt_provenance_is_rejected_by_the_database(
    pg: SimpleNamespace, field: str
) -> None:
    m, params = _consistent_receipt(pg)
    with pytest.raises(DBAPIError):
        pg.runtime_sql(
            _RECEIPT_INSERT,
            tenant=m["tenant"],
            **{**params, **FORGED_PROVENANCE[field]},
        )
    assert (
        _count(pg, "fa_governed_delivery_receipts", delivery_request_id=params["d"])
        == 0
    )


def test_i31_receipt_acknowledgment_time_window_is_enforced_by_the_database(
    pg: SimpleNamespace,
) -> None:
    """The freshness window is its own condition, not a by-product of the
    "not before the attempt" rule: with the attempt aged two hours, an
    acknowledgment 30 minutes old (after the attempt) or 10 minutes in the
    future is refused; one at the database clock is accepted."""
    from datetime import datetime, timedelta, timezone

    m, params = _consistent_receipt(pg)
    now = datetime.now(timezone.utc)

    def iso(d: datetime) -> str:
        return d.strftime("%Y-%m-%dT%H:%M:%S.%fZ")

    _owner_tamper(
        pg,
        "fa_governed_delivery_attempts",
        "UPDATE fa_governed_delivery_attempts SET attempted_at = :ts WHERE id = :at",
        ts=iso(now - timedelta(hours=2)),
        at=params["at"],
    )
    for ack in (now - timedelta(minutes=30), now + timedelta(minutes=10)):
        with pytest.raises(DBAPIError):
            pg.runtime_sql(
                _RECEIPT_INSERT,
                tenant=m["tenant"],
                **{**params, "id": uuid.uuid4().hex, "ack": iso(ack)},
            )
    assert (
        _count(pg, "fa_governed_delivery_receipts", delivery_request_id=params["d"])
        == 0
    )
    pg.runtime_sql(_RECEIPT_INSERT, tenant=m["tenant"], **{**params, "ack": iso(now)})
    assert _count(pg, "fa_governed_delivery_receipts", id=params["id"]) == 1


def test_i31_receipt_requires_a_successful_portal_parent_attempt(
    pg: SimpleNamespace,
) -> None:
    """A FAILED attempt, or a SUCCEEDED operator_direct attempt, is never a
    receipt parent, even with otherwise consistent fields."""
    m, params = _consistent_receipt(pg)
    for change in (
        "UPDATE fa_governed_delivery_attempts SET outcome = 'FAILED' WHERE id = :at",
        "UPDATE fa_governed_delivery_attempts SET recipient_type = 'operator_direct' WHERE id = :at",
    ):
        _owner_tamper(pg, "fa_governed_delivery_attempts", change, at=params["at"])
        with pytest.raises(DBAPIError):
            pg.runtime_sql(
                _RECEIPT_INSERT,
                tenant=m["tenant"],
                **{**params, "id": uuid.uuid4().hex},
            )
        _owner_tamper(
            pg,
            "fa_governed_delivery_attempts",
            "UPDATE fa_governed_delivery_attempts SET outcome = 'SUCCEEDED',"
            " recipient_type = 'portal_membership' WHERE id = :at",
            at=params["at"],
        )


@pytest.mark.parametrize(
    "statement",
    [
        "TRUNCATE fa_governed_delivery_receipts",
        "ALTER TABLE fa_governed_delivery_receipts DISABLE TRIGGER USER",
        "ALTER TABLE fa_governed_delivery_receipts NO FORCE ROW LEVEL SECURITY",
        "ALTER TABLE fa_governed_delivery_receipts DISABLE ROW LEVEL SECURITY",
        "DROP POLICY fa_governed_delivery_receipts_tenant_fail_closed ON fa_governed_delivery_receipts",
        "CREATE OR REPLACE FUNCTION append_only_guard() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN RETURN NEW; END$$",
    ],
)
def test_i31_runtime_role_cannot_weaken_receipt_protection(
    pg: SimpleNamespace, statement: str
) -> None:
    with pytest.raises(DBAPIError):
        pg.runtime_sql(statement, tenant=pg.tenants["A"])
    ((owner,),) = pg.owner_sql(
        "SELECT pg_get_userbyid(relowner) FROM pg_class WHERE relname = 'fa_governed_delivery_receipts'"
    )
    with pytest.raises(DBAPIError):
        pg.runtime_sql(f'SET ROLE "{owner}"', tenant=pg.tenants["A"])


def test_i31_migration_0217_alone_states_the_provenance_and_index(
    pg: SimpleNamespace,
) -> None:
    """Migrations-only path: 0216 then 0217 applied by themselves in an
    isolated schema yield the provenance policy, the index and FORCE RLS."""
    from pathlib import Path

    schema = f"i31_mig_{uuid.uuid4().hex[:8]}"
    root = Path(__file__).resolve().parents[1] / "migrations" / "postgres"
    with pg.su.begin() as conn:
        conn.exec_driver_sql(f"CREATE SCHEMA {schema}")
        conn.exec_driver_sql(f"SET LOCAL search_path TO {schema}, public")
        for t in ("fa_governed_delivery_attempts",):
            conn.exec_driver_sql(f"CREATE TABLE {t} (LIKE public.{t} INCLUDING ALL)")
        conn.exec_driver_sql((root / "0216_governed_delivery_receipts.sql").read_text())
        conn.exec_driver_sql(
            (root / "0217_governed_delivery_integrity.sql").read_text()
        )
    try:
        ((forced,),) = pg.owner_sql(
            "SELECT c.relforcerowsecurity FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace"
            " WHERE n.nspname = :s AND c.relname = 'fa_governed_delivery_receipts'",
            s=schema,
        )
        assert forced is True
        ((check,),) = pg.owner_sql(
            "SELECT pg_get_expr(p.polwithcheck, p.polrelid) FROM pg_policy p"
            " JOIN pg_class c ON c.oid = p.polrelid JOIN pg_namespace n ON n.oid = c.relnamespace"
            " WHERE n.nspname = :s AND p.polname = 'fa_governed_delivery_receipts_tenant_fail_closed'",
            s=schema,
        )
        for needle in (
            "delivery_request_id",
            "manifest_hash",
            "portal_user_id",
            "report_version_id",
            "correlation_id",
            "acknowledged_at",
        ):
            assert needle in check, needle
        idx = pg.owner_sql(
            "SELECT indexname FROM pg_indexes WHERE schemaname = :s"
            " AND indexname = 'ix_fa_governed_delivery_attempts_portal_member'",
            s=schema,
        )
        assert idx
    finally:
        _owner_exec(pg, f"DROP SCHEMA {schema} CASCADE")


def test_i31_migration_0217_refuses_inconsistent_existing_receipts(
    pg: SimpleNamespace,
) -> None:
    """Existing-row validation: a receipt that violates the stronger rules
    aborts 0217 with a sanitized diagnostic; nothing is rewritten."""
    from pathlib import Path

    m, params = _consistent_receipt(pg)
    schema = f"i31_bad_{uuid.uuid4().hex[:8]}"
    root = Path(__file__).resolve().parents[1] / "migrations" / "postgres"
    with pg.su.begin() as conn:
        conn.exec_driver_sql(f"CREATE SCHEMA {schema}")
        conn.exec_driver_sql(f"SET LOCAL search_path TO {schema}, public")
        conn.exec_driver_sql(
            "CREATE TABLE fa_governed_delivery_attempts (LIKE public.fa_governed_delivery_attempts INCLUDING ALL)"
        )
        conn.exec_driver_sql(
            f"INSERT INTO {schema}.fa_governed_delivery_attempts SELECT * FROM public.fa_governed_delivery_attempts WHERE id = %(at)s",
            {"at": params["at"]},
        )
        conn.exec_driver_sql((root / "0216_governed_delivery_receipts.sql").read_text())
        conn.exec_driver_sql(
            f"ALTER TABLE {schema}.fa_governed_delivery_receipts DISABLE TRIGGER USER"
        )
        conn.exec_driver_sql(
            f"ALTER TABLE {schema}.fa_governed_delivery_receipts DISABLE ROW LEVEL SECURITY"
        )
        conn.exec_driver_sql(
            f"INSERT INTO {schema}.fa_governed_delivery_receipts (id, tenant_id, engagement_id,"
            " delivery_request_id, authorization_id, delivery_attempt_id, report_id, report_version_id,"
            " report_version, manifest_hash, artifact_sha256, recipient_membership_id, portal_user_id,"
            " acknowledged_at, correlation_id, schema_version) VALUES (%(id)s, %(t)s, %(e)s,"
            " 'forged-request', %(a)s, %(at)s, %(r)s, %(v)s, %(rv)s, %(mh)s, %(sha)s, %(mem)s, %(u)s,"
            " %(ack)s, %(c)s, '1.0')",
            params,
        )
        conn.exec_driver_sql(
            f"ALTER TABLE {schema}.fa_governed_delivery_receipts ENABLE ROW LEVEL SECURITY"
        )
        conn.exec_driver_sql(
            f"ALTER TABLE {schema}.fa_governed_delivery_receipts ENABLE TRIGGER USER"
        )
    try:
        with pytest.raises(DBAPIError) as refused:
            with pg.su.begin() as conn:
                conn.exec_driver_sql(f"SET LOCAL search_path TO {schema}, public")
                conn.exec_driver_sql(
                    (root / "0217_governed_delivery_integrity.sql").read_text()
                )
        message = str(refused.value)
        assert "inconsistent provenance" in message and "forged-request" not in message
        assert _count(pg, f"{schema}.fa_governed_delivery_receipts") == 1
    finally:
        _owner_exec(pg, f"DROP SCHEMA {schema} CASCADE")


def test_i31_previous_artifact_accepts_the_0217_schema(
    pg: SimpleNamespace, monkeypatch: pytest.MonkeyPatch
) -> None:
    import api.schema_authority as sa

    real = sa.artifact_versions()
    assert "0217" in real
    ((declared,),) = pg.owner_sql(
        "SELECT min_artifact_head FROM schema_compatibility WHERE version = '0217'"
    )
    assert declared == "0214"
    monkeypatch.setattr(
        sa, "artifact_versions", lambda: [v for v in real if v < "0217"]
    )
    with pg.su.connect() as conn:
        analysis = sa.check_schema_compatibility(conn)
    assert analysis.code == sa.SCHEMA_AHEAD, analysis
    assert set(analysis.unknown) == {v for v in real if v >= "0217"}


# ── R05: controlled STRICT-mode report generation refusal ────────────────────


def test_i31_strict_report_generation_refusal_is_controlled(
    pg: SimpleNamespace, monkeypatch: pytest.MonkeyPatch
) -> None:
    from tests.test_report_proof import _synthetic as S

    e = _engagement(pg)
    reports_before = _count(pg, "governance_reports", engagement_id=e["eid"])
    created_before = _count(
        pg,
        "fa_engagement_audit_events",
        engagement_id=e["eid"],
        event_type="engagement_report_created",
    )
    monkeypatch.setenv("FG_PROVENANCE_MODE", "strict")
    for _attempt in range(2):  # retry is safe and deterministic
        r = e["author"].post(
            f"{BASE}/{e['eid']}/reports", json={"report_type": "full_assessment"}
        )
        assert r.status_code == 403, r.text
        assert _code(r) == "TRUST_ENFORCEMENT_BLOCKED"
        assert "Traceback" not in r.text
    assert _count(pg, "governance_reports", engagement_id=e["eid"]) == reports_before
    assert (
        _count(
            pg,
            "fa_engagement_audit_events",
            engagement_id=e["eid"],
            event_type="engagement_report_created",
        )
        == created_before
    )
    monkeypatch.delenv("FG_PROVENANCE_MODE")
    assert S.generate_report(e["author"], e["eid"])["version"] >= 1
