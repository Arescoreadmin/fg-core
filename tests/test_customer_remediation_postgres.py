"""FG-C1-CUSTOMER-REMEDIATION-LOOP-001 (I-4, C1-GAP-0005) — governed customer
remediation, verification and closure on PostgreSQL under forced RLS.

This subsystem is NOT standalone. It is a tenant-scoped component of the Field
Assessment Engagement Substrate.

Runs on the restricted-role harness (tests/pg_runtime_support.py): the app is
served on a fresh NOSUPERUSER / NOBYPASSRLS / NOINHERIT role that owns no
table. Every customer step uses the production pnu1 named-user session through
the portal BFF credential; every operator step runs over HTTP with canonical
ActorContext identities (named humans via the test OIDC override, services via
API keys). The report is released through the real chain (independent QA
approval, version approval, QUALIFIED decision, canonical FINAL/RELEASED).
No release, verification or closure decision is mocked.

Skips without FG_DB_URL (PostgreSQL); fails when FG_EXPECT_PG_MAJOR is set.
All tenants, users and content are synthetic.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace
from typing import Any

import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

BASE = "/field-assessment/engagements"
PORTAL = {"X-Portal-Source": "client-portal"}
VERIFIER = "auth0|i4-independent-verifier"
CLOSER = "auth0|i4-closure-authority"


@pytest.fixture(scope="module")
def pg() -> Iterator[SimpleNamespace]:
    from tests.pg_runtime_support import restricted_runtime

    with restricted_runtime("i4r") as ns:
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


def _released(pg: SimpleNamespace, w: str = "A") -> dict[str, Any]:
    from tests.test_portal_governed_delivery_postgres import _final
    from tests.pg_runtime_support import released_engagement

    return _final(pg, released_engagement(pg, w))


def _member(
    pg: SimpleNamespace,
    e: dict[str, Any],
    *,
    role: str = "evidence_submitter",
    w: str | None = None,
    engagement_id: str | None = None,
) -> dict[str, Any]:
    """Production pnu1 named-user session bound to exactly one engagement."""
    from api import portal_user_authority as pua
    from api.db import get_sessionmaker

    w = w or e["w"]
    tenant = pg.tenants[w]
    eid = engagement_id or e["eid"]
    tag = uuid.uuid4().hex[:8]
    db = get_sessionmaker()()
    try:
        user = pua.find_or_create_portal_user(
            db,
            tenant_id=tenant,
            oidc_provider="auth0",
            oidc_issuer="https://synthetic-idp.example.test/",
            oidc_subject=f"auth0|i4-{tag}",
            email=f"i4-{tag}@example.test",
        )
        pua._set_tenant_rls(db, tenant)
        membership = pua._create_membership(
            db,
            portal_user_id=user.id,
            tenant_id=tenant,
            portal_role=role,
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
        "eid": eid,
        "tenant": tenant,
    }


def _operator(
    pg: SimpleNamespace, w: str, subject: str, role: str = "qa_reviewer"
) -> Any:
    from tests._assurance_actors import reviewer

    return pg.client(**{"X-API-Key": pg.author[w], **reviewer(subject, role)})


def _finding_ids(pg: SimpleNamespace, e: dict[str, Any]) -> list[str]:
    (row,) = pg.owner_sql(
        "SELECT report_json FROM governance_reports WHERE id = :r",
        r=e["rep"]["report_id"],
    )
    doc = row[0] if isinstance(row[0], dict) else json.loads(row[0])
    return [f["id"] for f in doc.get("normalized_findings") or []]


def _key() -> dict[str, str]:
    return {"Idempotency-Key": f"i4-{uuid.uuid4().hex}"}


def _post(
    m: dict[str, Any], fid: str, action: str, body: dict, key: dict | None = None
) -> Any:
    return m["client"].post(
        f"{BASE}/{m['eid']}/remediation/{fid}/{action}",
        json=body,
        headers=key if key is not None else _key(),
    )


def _evidence(summary: str = "Patched the gateway and rotated the key") -> dict:
    return {
        "summary": summary,
        "details": "Change ticket CHG-1001 applied on the synthetic gateway.",
        "evidence_type": "TICKET_REFERENCE",
        "references": [
            {"label": "CHG-1001", "sha256": hashlib.sha256(b"chg-1001").hexdigest()}
        ],
    }


def _queue_item(pg: SimpleNamespace, e: dict, fid: str) -> str:
    ((rid,),) = pg.owner_sql(
        "SELECT remediation_id FROM fa_remediation_events"
        " WHERE engagement_id = :e AND finding_id = :f"
        " AND event_type = 'REMEDIATION_OPENED'",
        e=e["eid"],
        f=fid,
    )
    return str(rid)


def _op(
    client: Any, e: dict, rid: str, action: str, body: dict | None = None, key=None
) -> Any:
    return client.post(
        f"{BASE}/{e['eid']}/remediation-queue/{rid}/{action}",
        json=body or {},
        headers=key if key is not None else _key(),
    )


def _ready_for_review(pg: SimpleNamespace) -> tuple[dict, dict, str, str]:
    e = _released(pg)
    m = _member(pg, e)
    fid = _finding_ids(pg, e)[0]
    assert _post(m, fid, "owner", {}).status_code == 200
    ev = _post(m, fid, "evidence", _evidence())
    assert ev.status_code == 200, ev.text
    rq = _post(m, fid, "verification-request", {"note": "Please verify"})
    assert rq.status_code == 200, rq.text
    return e, m, fid, _queue_item(pg, e, fid)


def _evidence_ids(pg: SimpleNamespace, rid: str) -> list[str]:
    return [
        str(r[0])
        for r in pg.owner_sql(
            "SELECT id FROM fa_remediation_events WHERE remediation_id = :r"
            " AND event_type = 'EVIDENCE_SUBMITTED' ORDER BY sequence",
            r=rid,
        )
    ]


# ── schema and role ─────────────────────────────────────────────────────────


def test_runtime_role_is_restricted(pg: SimpleNamespace) -> None:
    ((sup, byp, inh),) = pg.owner_sql(
        "SELECT rolsuper, rolbypassrls, rolinherit FROM pg_roles WHERE rolname = :r",
        r=pg.role,
    )
    assert (sup, byp, inh) == (False, False, False)
    ((owner,),) = pg.owner_sql(
        "SELECT tableowner FROM pg_tables WHERE tablename = 'fa_remediation_events'"
    )
    assert owner != pg.role


def test_ledger_table_is_forced_rls_append_only_and_constrained(
    pg: SimpleNamespace,
) -> None:
    ((rls, force),) = pg.owner_sql(
        "SELECT relrowsecurity, relforcerowsecurity FROM pg_class"
        " WHERE relname = 'fa_remediation_events'"
    )
    assert rls is True and force is True
    policies = {
        (r[0], r[1])
        for r in pg.owner_sql(
            "SELECT policyname, permissive FROM pg_policies"
            " WHERE tablename = 'fa_remediation_events'"
        )
    }
    assert ("fa_remediation_events_tenant_isolation", "PERMISSIVE") in policies
    assert ("fa_remediation_events_tenant_fail_closed", "RESTRICTIVE") in policies
    triggers = {
        r[0]
        for r in pg.owner_sql(
            "SELECT tgname FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid"
            " WHERE c.relname = 'fa_remediation_events' AND NOT t.tgisinternal"
        )
    }
    assert {
        "fa_remediation_events_no_update",
        "fa_remediation_events_no_delete",
    } <= triggers
    constraints = {
        r[0]
        for r in pg.owner_sql(
            "SELECT conname FROM pg_constraint c JOIN pg_class t ON t.oid = c.conrelid"
            " WHERE t.relname = 'fa_remediation_events'"
        )
    }
    assert {
        "fk_fa_remediation_events_task",
        "ck_fa_remediation_events_shape",
        "uq_fa_remediation_events_sequence",
        "uq_fa_remediation_events_idempotency",
    } <= constraints
    ((idx,),) = pg.owner_sql(
        "SELECT indexdef FROM pg_indexes WHERE indexname = 'uq_fa_remediation_events_opened'"
    )
    assert "UNIQUE" in idx and "REMEDIATION_OPENED" in idx
    ((compat,),) = pg.owner_sql(
        "SELECT min_artifact_head FROM public.schema_compatibility WHERE version = '0220'"
    )
    assert compat == "0214"


# ── the complete lifecycle ──────────────────────────────────────────────────


def test_complete_governed_remediation_lifecycle(pg: SimpleNamespace) -> None:
    """Released finding -> owner -> progress -> evidence -> request -> verifier
    returns it -> resubmission -> independent verification -> governed closure
    by a different human; the issued report is unchanged and every decision is
    retained, chained and audited."""
    e = _released(pg)
    m = _member(pg, e)
    fids = _finding_ids(pg, e)
    assert fids, "the synthetic release must carry findings"
    fid = fids[0]
    (before,) = pg.owner_sql(
        "SELECT report_json::text, manifest_hash FROM governance_reports WHERE id = :r",
        r=e["rep"]["report_id"],
    )
    ((sev_before, status_before),) = pg.owner_sql(
        "SELECT severity, status FROM fa_normalized_findings WHERE id = :f", f=fid
    )

    # 1-3. Released finding visible to the authorized customer.
    lst = m["client"].get(f"{BASE}/{e['eid']}/remediation")
    assert lst.status_code == 200, lst.text
    body = lst.json()
    assert body["disclosure"]["state"] == "RELEASED" and body["can_act"] is True
    assert {i["finding"]["finding_id"] for i in body["items"]} == set(fids)
    assert all(i["state"] == "NOT_STARTED" for i in body["items"])

    # 4. Ownership.
    own = _post(m, fid, "owner", {})
    assert own.status_code == 200, own.text
    rem = own.json()["remediation"]
    assert rem["state"] == "ASSIGNED" and rem["owner_is_you"] is True
    assert [h["event_type"] for h in rem["history"]] == [
        "REMEDIATION_OPENED",
        "OWNER_ASSIGNED",
    ]
    rid = _queue_item(pg, e, fid)

    # 5. Progress.
    pr = _post(
        m, fid, "progress", {"note": "Change scheduled", "target_date": "2027-01-15"}
    )
    assert pr.status_code == 200 and pr.json()["remediation"]["state"] == "IN_PROGRESS"

    # Verification cannot be requested before evidence.
    early = _post(m, fid, "verification-request", {})
    assert early.status_code == 409 and _code(early) == "REMEDIATION_EVIDENCE_REQUIRED"

    # 6. Evidence (an assertion with a recorded digest, never verification).
    ev1 = _post(m, fid, "evidence", _evidence("First attempt"))
    assert ev1.status_code == 200, ev1.text
    hist = ev1.json()["remediation"]["history"]
    assert hist[-1]["details"]["integrity"] == "RECORDED_DIGEST"
    assert ev1.json()["remediation"]["verification"]["independently_verified"] is False

    # 7. Verification request.
    rq = _post(m, fid, "verification-request", {"note": "Ready"})
    assert rq.status_code == 200
    assert rq.json()["remediation"]["status"]["code"] == "VERIFICATION_REQUESTED"
    # Evidence is frozen while verification is requested.
    frozen = _post(m, fid, "evidence", _evidence("late"))
    assert (
        frozen.status_code == 409 and _code(frozen) == "REMEDIATION_NOT_ACCEPTING_WORK"
    )

    # 8-9. The verifier reviews and returns it as insufficient.
    verifier = _operator(pg, "A", VERIFIER)
    q = verifier.get(
        f"{BASE}/{e['eid']}/remediation-queue", params={"state": "READY_FOR_REVIEW"}
    )
    assert q.status_code == 200 and [
        i["remediation_id"] for i in q.json()["items"]
    ] == [rid]
    st = _op(verifier, e, rid, "verification/start")
    assert st.status_code == 200 and st.json()["task_state"] == "VERIFYING", st.text
    first_ev = _evidence_ids(pg, rid)
    rej = _op(
        verifier,
        e,
        rid,
        "verification/decision",
        {
            "outcome": "INSUFFICIENT_EVIDENCE",
            "method": "EVIDENCE_REVIEW",
            "rationale": "The ticket does not show the key rotation.",
            "limitations": [],
            "evidence_event_ids": first_ev,
            "internal_notes": "Internal reviewer note — never customer-visible.",
        },
    )
    assert rej.status_code == 200 and rej.json()["task_state"] == "IN_PROGRESS", (
        rej.text
    )
    cust = m["client"].get(f"{BASE}/{e['eid']}/remediation/{fid}")
    assert cust.status_code == 200
    cv = cust.json()["remediation"]
    assert cv["status"]["code"] == "ACTION_REQUIRED"
    assert cv["verification"]["latest_outcome"] == "INSUFFICIENT_EVIDENCE"
    assert "never customer-visible" not in cust.text  # internal notes withheld
    assert VERIFIER not in cust.text  # operator identity withheld
    # Closure is impossible while not verified.
    closer = _operator(pg, "A", CLOSER)
    nope = _op(closer, e, rid, "close", {"decision_reason": "premature"})
    assert nope.status_code == 409 and _code(nope) == "REMEDIATION_NOT_VERIFIED"

    # Resubmission requires new evidence.
    again = _post(m, fid, "verification-request", {})
    assert again.status_code == 409 and _code(again) == "REMEDIATION_EVIDENCE_REQUIRED"
    ev2 = _post(
        m,
        fid,
        "evidence",
        {**_evidence("Key rotation proof"), "supersedes_event_id": first_ev[0]},
    )
    assert ev2.status_code == 200, ev2.text
    assert _post(m, fid, "verification-request", {}).status_code == 200

    # 10. Successful independent verification.
    assert _op(verifier, e, rid, "verification/start").status_code == 200
    ids = _evidence_ids(pg, rid)
    stale = _op(
        verifier,
        e,
        rid,
        "verification/decision",
        {
            "outcome": "VERIFIED",
            "method": "CONFIGURATION_INSPECTION",
            "rationale": "x",
            "evidence_event_ids": [ids[0]],  # superseded
        },
    )
    assert stale.status_code == 422 and _code(stale) == "VERIFICATION_EVIDENCE_INVALID"
    ok = _op(
        verifier,
        e,
        rid,
        "verification/decision",
        {
            "outcome": "VERIFIED",
            "method": "CONFIGURATION_INSPECTION",
            "rationale": "Rotation confirmed on the synthetic gateway configuration.",
            "limitations": ["Synthetic environment; configuration inspected remotely."],
            "evidence_event_ids": [ids[1]],
        },
    )
    assert ok.status_code == 200 and ok.json()["task_state"] == "APPROVED", ok.text
    decided = ok.json()["events"][-1]["payload"]
    assert decided["evidence_integrity"] == {ids[1]: "DIGEST_MATCH"}

    # 11. Governed closure by a different human; the verifier cannot close.
    sod = _op(_operator(pg, "A", VERIFIER), e, rid, "close", {"decision_reason": "x"})
    assert sod.status_code == 403 and _code(sod) == "CLOSURE_SEGREGATION_OF_DUTIES"
    done = _op(closer, e, rid, "close", {"decision_reason": "Verified remediation"})
    assert done.status_code == 200 and done.json()["task_state"] == "COMPLETED", (
        done.text
    )
    assert done.json()["ledger_integrity"] == "VERIFIED"

    # 12. The issued report and original assessment result are unchanged.
    (after,) = pg.owner_sql(
        "SELECT report_json::text, manifest_hash FROM governance_reports WHERE id = :r",
        r=e["rep"]["report_id"],
    )
    assert tuple(after) == tuple(before)
    ((sev_after, status_after),) = pg.owner_sql(
        "SELECT severity, status FROM fa_normalized_findings WHERE id = :f", f=fid
    )
    assert sev_after == sev_before and status_before != "remediated"
    assert status_after == "remediated"
    snap = m["client"].get(f"{BASE}/{e['eid']}/findings/{fid}")
    assert snap.status_code == 200 and snap.json()["status"] == status_before

    # 13. Complete decision history, chain, audit and the closure decision.
    final = (
        m["client"].get(f"{BASE}/{e['eid']}/remediation/{fid}").json()["remediation"]
    )
    assert final["closed"] is True and final["verification"]["independently_verified"]
    assert [h["event_type"] for h in final["history"]] == [
        "REMEDIATION_OPENED",
        "OWNER_ASSIGNED",
        "PROGRESS_RECORDED",
        "EVIDENCE_SUBMITTED",
        "VERIFICATION_REQUESTED",
        "VERIFICATION_STARTED",
        "VERIFICATION_DECIDED",
        "EVIDENCE_SUBMITTED",
        "VERIFICATION_REQUESTED",
        "VERIFICATION_STARTED",
        "VERIFICATION_DECIDED",
        "REMEDIATION_CLOSED",
    ]
    detail = verifier.get(f"{BASE}/{e['eid']}/remediation-queue/{rid}").json()
    assert detail["ledger_integrity"] == "VERIFIED"
    rec = detail["assurance_record"]
    assert rec["released_report"]["manifest_hash"] == before[1]
    assert rec["verification"]["outcome"] == "VERIFIED" and rec["closure"] is not None
    audit = {
        r[0]
        for r in pg.owner_sql(
            "SELECT event_type FROM fa_engagement_audit_events WHERE engagement_id = :e"
            " AND event_type LIKE 'remediation.%%'",
            e=e["eid"],
        )
    }
    assert {
        "remediation.remediation_opened",
        "remediation.owner_assigned",
        "remediation.evidence_submitted",
        "remediation.verification_decided",
        "remediation.remediation_closed",
    } <= audit
    ((n_dec,),) = pg.owner_sql(
        "SELECT count(*) FROM fa_governance_decisions WHERE entity_id = :f"
        " AND decision_type = 'finding_closed'",
        f=fid,
    )
    assert n_dec == 1
    verifications = [
        r[0]
        for r in pg.owner_sql(
            "SELECT verification_state FROM fa_rem_verification WHERE task_id = :t"
            " ORDER BY created_at",
            t=rid,
        )
    ]
    assert verifications == ["IN_REVIEW", "REJECTED", "IN_REVIEW", "APPROVED"]
    # Closed is terminal for every actor.
    late = _post(m, fid, "evidence", _evidence("after close"))
    assert late.status_code == 409


# ── authority separation ────────────────────────────────────────────────────


def test_viewer_reads_but_cannot_act(pg: SimpleNamespace) -> None:
    e = _released(pg)
    v = _member(pg, e, role="viewer")
    fid = _finding_ids(pg, e)[0]
    lst = v["client"].get(f"{BASE}/{e['eid']}/remediation")
    assert lst.status_code == 200 and lst.json()["can_act"] is False
    r = _post(v, fid, "owner", {})
    assert r.status_code == 403 and _code(r) == "REMEDIATION_ROLE_REQUIRED"
    assert (
        pg.owner_sql(
            "SELECT count(*) FROM fa_remediation_events WHERE engagement_id = :e",
            e=e["eid"],
        )[0][0]
        == 0
    )


def test_customer_cannot_reach_verification_or_closure(pg: SimpleNamespace) -> None:
    e, m, fid, rid = _ready_for_review(pg)
    for action, body in (
        ("verification/start", {}),
        (
            "verification/decision",
            {"outcome": "VERIFIED", "method": "RETEST", "rationale": "x"},
        ),
        ("close", {"decision_reason": "x"}),
    ):
        r = _op(m["client"], e, rid, action, body)
        assert r.status_code == 403, (action, r.text)
    q = m["client"].get(f"{BASE}/{e['eid']}/remediation-queue")
    assert q.status_code == 403
    # The legacy finding status write stays denied for customers.
    patch = m["client"].patch(
        f"{BASE}/{e['eid']}/findings/{fid}",
        json={"status": "remediated", "notes": "x", "owner_email": "x@example.test"},
    )
    assert patch.status_code == 403
    ((state,),) = pg.owner_sql(
        "SELECT task_state FROM fa_rem_task WHERE id = :t", t=rid
    )
    assert state == "READY_FOR_REVIEW"


def test_service_credentials_and_unpermitted_humans_cannot_decide(
    pg: SimpleNamespace,
) -> None:
    e, m, fid, rid = _ready_for_review(pg)
    # API-key service principal: not a named human.
    svc = e["author"].post(
        f"{BASE}/{e['eid']}/remediation-queue/{rid}/verification/start",
        headers=_key(),
    )
    assert svc.status_code == 403
    # A human without evidence.review (compliance reviewer).
    cr = _op(
        _operator(pg, "A", "auth0|i4-compliance", "compliance_reviewer"),
        e,
        rid,
        "verification/start",
    )
    assert cr.status_code == 403
    ((state,),) = pg.owner_sql(
        "SELECT task_state FROM fa_rem_task WHERE id = :t", t=rid
    )
    assert state == "READY_FOR_REVIEW"


def test_generic_remediation_authority_and_status_write_cannot_bypass(
    pg: SimpleNamespace,
) -> None:
    e, m, fid, rid = _ready_for_review(pg)
    gen = e["author"].post(
        f"/remediation-authority/tasks/{rid}/transition",
        json={"to_state": "VERIFYING", "reason": "bypass"},
    )
    assert gen.status_code in (403, 404, 409), gen.text
    ver = e["author"].post(
        "/remediation-authority/verifications",
        json={"task_id": rid, "verifier_id": "x", "verification_state": "APPROVED"},
    )
    assert ver.status_code in (403, 404, 409, 422), ver.text
    closer = _operator(pg, "A", CLOSER)
    patch = closer.patch(
        f"{BASE}/{e['eid']}/findings/{fid}",
        json={
            "status": "remediated",
            "notes": "bypass",
            "owner_email": "x@example.test",
        },
    )
    assert patch.status_code == 409 and _code(patch) == "GOVERNED_REMEDIATION_ACTIVE"
    ((state,),) = pg.owner_sql(
        "SELECT task_state FROM fa_rem_task WHERE id = :t", t=rid
    )
    ((fstatus,),) = pg.owner_sql(
        "SELECT status FROM fa_normalized_findings WHERE id = :f", f=fid
    )
    assert state == "READY_FOR_REVIEW" and fstatus != "remediated"


def test_only_the_owner_requests_verification(pg: SimpleNamespace) -> None:
    e = _released(pg)
    owner = _member(pg, e)
    other = _member(pg, e)
    fid = _finding_ids(pg, e)[0]
    assert _post(owner, fid, "owner", {}).status_code == 200
    assert _post(other, fid, "evidence", _evidence()).status_code == 200
    r = _post(other, fid, "verification-request", {})
    assert r.status_code == 403 and _code(r) == "REMEDIATION_OWNER_ONLY"
    steal = _post(other, fid, "owner", {})
    assert steal.status_code == 403 and _code(steal) == "REMEDIATION_OWNER_ONLY"
    hand = _post(owner, fid, "owner", {"owner_membership_id": other["membership_id"]})
    assert hand.status_code == 200
    assert _post(other, fid, "verification-request", {}).status_code == 200
    # A viewer cannot be named owner.
    viewer = _member(pg, e, role="viewer")
    e2 = _released(pg)
    o2 = _member(pg, e2)
    v2 = _member(pg, e2, role="viewer")
    f2 = _finding_ids(pg, e2)[0]
    bad = _post(o2, f2, "owner", {"owner_membership_id": v2["membership_id"]})
    assert bad.status_code == 422 and _code(bad) == "OWNER_NOT_ELIGIBLE"
    cross = _post(o2, f2, "owner", {"owner_membership_id": viewer["membership_id"]})
    assert cross.status_code == 422 and _code(cross) == "OWNER_NOT_ELIGIBLE"


# ── release and isolation boundaries ────────────────────────────────────────


def test_unreleased_findings_are_not_remediable(pg: SimpleNamespace) -> None:
    from tests.pg_runtime_support import released_engagement

    e = released_engagement(pg, "A")  # generated, never released
    m = _member(pg, e)
    lst = m["client"].get(f"{BASE}/{e['eid']}/remediation")
    assert lst.status_code == 200
    assert lst.json()["items"] == [] and lst.json()["total_count"] is None
    ((fid,),) = pg.owner_sql(
        "SELECT id FROM fa_normalized_findings WHERE engagement_id = :e LIMIT 1",
        e=e["eid"],
    )
    for action in ("owner", "progress", "evidence", "verification-request"):
        r = _post(
            m,
            str(fid),
            action,
            _evidence()
            if action == "evidence"
            else {"note": "x"}
            if action == "progress"
            else {},
        )
        assert r.status_code in (404, 422), (action, r.text)
    det = m["client"].get(f"{BASE}/{e['eid']}/remediation/{fid}")
    assert det.status_code == 404
    assert (
        pg.owner_sql(
            "SELECT count(*) FROM fa_remediation_events WHERE engagement_id = :e",
            e=e["eid"],
        )[0][0]
        == 0
    )


def test_release_lapse_blocks_customer_writes_and_preserves_history(
    pg: SimpleNamespace,
) -> None:
    from tests.test_report_proof import _synthetic as S

    e = _released(pg)
    m = _member(pg, e)
    fid = _finding_ids(pg, e)[0]
    assert _post(m, fid, "owner", {}).status_code == 200
    rid = _queue_item(pg, e, fid)
    pg.as_owner(
        lambda: S.tamper_host(
            S.persisted_scan_id(e["eid"], "network_scan", tenant=pg.tenants["A"])
        )
    )
    r = _post(m, fid, "progress", {"note": "after lapse"})
    assert r.status_code == 404
    hist = _operator(pg, "A", VERIFIER).get(
        f"{BASE}/{e['eid']}/remediation-queue/{rid}"
    )
    assert hist.status_code == 200
    assert [x["event_type"] for x in hist.json()["events"]] == [
        "REMEDIATION_OPENED",
        "OWNER_ASSIGNED",
    ]


def test_other_engagement_and_other_tenant_are_isolated(pg: SimpleNamespace) -> None:
    e = _released(pg)
    m = _member(pg, e)
    fid = _finding_ids(pg, e)[0]
    assert _post(m, fid, "owner", {}).status_code == 200
    rid = _queue_item(pg, e, fid)
    # A member of another engagement in the same tenant.
    other = _released(pg)
    om = _member(pg, other)
    r = om["client"].get(f"{BASE}/{e['eid']}/remediation/{fid}")
    assert r.status_code == 403
    r = om["client"].post(
        f"{BASE}/{other['eid']}/remediation/{fid}/owner", json={}, headers=_key()
    )
    assert r.status_code == 404
    # Another tenant's verifier sees nothing.
    b = _released(pg, "B")
    vb = _operator(pg, "B", VERIFIER)
    assert vb.get(f"{BASE}/{e['eid']}/remediation-queue/{rid}").status_code == 404
    assert vb.get(f"{BASE}/{b['eid']}/remediation-queue/{rid}").status_code == 404
    # Database isolation on the restricted role.
    rows = pg.runtime_sql(
        "SELECT count(*) FROM fa_remediation_events WHERE remediation_id = :r",
        tenant=pg.tenants["B"],
        r=rid,
    )
    assert rows[0][0] == 0
    rows = pg.runtime_sql(
        "SELECT count(*) FROM fa_remediation_events WHERE remediation_id = :r", r=rid
    )
    assert rows[0][0] == 0  # no tenant binding: nothing visible


def test_bff_asserted_identity_and_unsafe_ids_do_not_qualify(
    pg: SimpleNamespace,
) -> None:
    e = _released(pg)
    m = _member(pg, e)
    fid = _finding_ids(pg, e)[0]
    forged = pg.client(
        **{
            "X-API-Key": pg.bff["A"],
            **PORTAL,
            "X-Portal-Membership-Id": m["membership_id"],
            "X-Portal-User-Id": m["user_id"],
        }
    )
    r = forged.post(
        f"{BASE}/{e['eid']}/remediation/{fid}/owner", json={}, headers=_key()
    )
    assert r.status_code in (401, 403)
    for bad in ("..%2F..", "x" * 200, "' OR 1=1 --"):
        r = m["client"].get(f"{BASE}/{e['eid']}/remediation/{bad}")
        assert r.status_code in (403, 404), bad
    for method in ("put", "patch", "delete"):
        r = getattr(m["client"], method)(f"{BASE}/{e['eid']}/remediation/{fid}")
        assert r.status_code == 403, method


# ── idempotency, concurrency and integrity ─────────────────────────────────


def test_idempotency_keys(pg: SimpleNamespace) -> None:
    e = _released(pg)
    m = _member(pg, e)
    fid = _finding_ids(pg, e)[0]
    none = m["client"].post(f"{BASE}/{e['eid']}/remediation/{fid}/owner", json={})
    assert none.status_code == 400 and _code(none) == "IDEMPOTENCY_KEY_REQUIRED"
    k = _key()
    a = _post(m, fid, "owner", {}, k)
    b = _post(m, fid, "owner", {}, k)
    assert a.status_code == b.status_code == 200
    assert a.json()["event_id"] == b.json()["event_id"] and b.json()["created"] is False
    k2 = _key()
    assert _post(m, fid, "progress", {"note": "one"}, k2).status_code == 200
    reuse = _post(m, fid, "progress", {"note": "two"}, k2)
    assert reuse.status_code == 409 and _code(reuse) == "IDEMPOTENCY_KEY_REUSED"
    rid = _queue_item(pg, e, fid)
    ((n,),) = pg.owner_sql(
        "SELECT count(*) FROM fa_remediation_events WHERE remediation_id = :r", r=rid
    )
    assert n == 3  # opened, owner, one progress


def test_concurrent_first_actions_converge_on_one_remediation(
    pg: SimpleNamespace,
) -> None:
    e = _released(pg)
    members = [_member(pg, e) for _ in range(4)]
    fid = _finding_ids(pg, e)[0]
    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(lambda mm: _post(mm, fid, "owner", {}), members))
    codes = sorted(r.status_code for r in results)
    assert codes.count(200) >= 1 and set(codes) <= {200, 403}, codes
    ((n_open, n_tasks),) = pg.owner_sql(
        "SELECT count(*) FILTER (WHERE event_type = 'REMEDIATION_OPENED'),"
        " count(DISTINCT remediation_id) FROM fa_remediation_events"
        " WHERE engagement_id = :e AND finding_id = :f",
        e=e["eid"],
        f=fid,
    )
    assert (n_open, n_tasks) == (1, 1)
    ((orphans,),) = pg.owner_sql(
        "SELECT count(*) FROM fa_rem_task t WHERE t.finding_id = :f AND NOT EXISTS"
        " (SELECT 1 FROM fa_remediation_events r WHERE r.remediation_id = t.id)",
        f=fid,
    )
    assert orphans == 0


def test_concurrent_evidence_keeps_a_gapless_chain(pg: SimpleNamespace) -> None:
    e = _released(pg)
    m = _member(pg, e)
    fid = _finding_ids(pg, e)[0]
    assert _post(m, fid, "owner", {}).status_code == 200
    with ThreadPoolExecutor(max_workers=6) as pool:
        results = list(
            pool.map(
                lambda i: _post(m, fid, "evidence", _evidence(f"item {i}")), range(6)
            )
        )
    assert all(r.status_code == 200 for r in results), [r.text for r in results]
    rid = _queue_item(pg, e, fid)
    detail = _operator(pg, "A", VERIFIER).get(
        f"{BASE}/{e['eid']}/remediation-queue/{rid}"
    )
    assert detail.json()["ledger_integrity"] == "VERIFIED"
    assert [x["sequence"] for x in detail.json()["events"]] == list(range(1, 9))


def test_ledger_is_append_only_and_tamper_evident(pg: SimpleNamespace) -> None:
    e, m, fid, rid = _ready_for_review(pg)
    with pytest.raises(DBAPIError):
        pg.runtime_sql(
            "UPDATE fa_remediation_events SET payload = '{}' WHERE remediation_id = :r",
            tenant=pg.tenants["A"],
            r=rid,
        )
    with pytest.raises(DBAPIError):
        pg.runtime_sql(
            "DELETE FROM fa_remediation_events WHERE remediation_id = :r",
            tenant=pg.tenants["A"],
            r=rid,
        )
    # Privileged out-of-band tamper of submitted evidence is detected.
    with pg.su.begin() as conn:
        conn.execute(text("ALTER TABLE fa_remediation_events DISABLE TRIGGER USER"))
        conn.execute(
            text(
                "UPDATE fa_remediation_events SET payload = CAST(:p AS json)"
                " WHERE remediation_id = :r AND event_type = 'EVIDENCE_SUBMITTED'"
            ),
            {"p": json.dumps({"summary": "forged"}), "r": rid},
        )
        conn.execute(text("ALTER TABLE fa_remediation_events ENABLE TRIGGER USER"))
    verifier = _operator(pg, "A", VERIFIER)
    detail = verifier.get(f"{BASE}/{e['eid']}/remediation-queue/{rid}").json()
    assert detail["ledger_integrity"] == "FAILED" and detail["ledger_problems"]
    st = _op(verifier, e, rid, "verification/start")
    assert st.status_code == 409 and _code(st) == "REMEDIATION_LEDGER_INTEGRITY"
    # Customer writes verify the chain too (before any state rule).
    cw = _post(m, fid, "progress", {"note": "after tamper"})
    assert cw.status_code == 409 and _code(cw) == "REMEDIATION_LEDGER_INTEGRITY"


def test_database_refuses_structurally_inconsistent_customer_events(
    pg: SimpleNamespace,
) -> None:
    e, m, fid, rid = _ready_for_review(pg)
    (row,) = pg.owner_sql(
        "SELECT event_sha256, sequence FROM fa_remediation_events WHERE remediation_id = :r"
        " ORDER BY sequence DESC LIMIT 1",
        r=rid,
    )
    base = {
        "id": uuid.uuid4().hex,
        "t": pg.tenants["A"],
        "e": e["eid"],
        "f": fid,
        "r": rid,
        "s": int(row[1]) + 1,
        "prev": row[0],
        "rep": e["rep"]["report_id"],
        "ver": e["rep"]["version"],
    }
    sql = (
        "INSERT INTO fa_remediation_events (id, tenant_id, engagement_id, finding_id,"
        " remediation_id, sequence, event_type, actor_kind, actor_id, membership_id,"
        " from_state, to_state, report_id, report_version, manifest_hash, payload,"
        " content_sha256, prev_event_sha256, event_sha256, idempotency_key,"
        " correlation_id, recorded_at, schema_version) VALUES (:id, :t, :e, :f, :r, :s,"
        " 'PROGRESS_RECORDED', 'customer_member', :u, :m, 'IN_PROGRESS', 'IN_PROGRESS',"
        " :rep, :ver, :mh, CAST('{}' AS json), :h, :prev, :h, :k, 'c1',"
        " to_char(clock_timestamp() AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"'), '1.0')"
    )
    h = "a" * 64
    (mh,) = pg.owner_sql(
        "SELECT manifest_hash FROM governance_reports WHERE id = :r",
        r=e["rep"]["report_id"],
    )[0]
    # Forged membership: refused by the restrictive WITH CHECK.
    with pytest.raises(DBAPIError):
        pg.runtime_sql(
            sql,
            tenant=pg.tenants["A"],
            **base,
            u=m["user_id"],
            m=str(uuid.uuid4()),
            mh=mh,
            h=h,
            k="forged-membership-1",
        )
    # Wrong manifest: refused.
    with pytest.raises(DBAPIError):
        pg.runtime_sql(
            sql,
            tenant=pg.tenants["A"],
            **base,
            u=m["user_id"],
            m=m["membership_id"],
            mh="b" * 64,
            h=h,
            k="forged-manifest-1",
        )
    # A verifier cannot record a closure, nor a customer-kind event (shape CHECK).
    with pytest.raises(DBAPIError):
        pg.runtime_sql(
            sql.replace(
                "'PROGRESS_RECORDED', 'customer_member'",
                "'REMEDIATION_CLOSED', 'verifier'",
            ),
            tenant=pg.tenants["A"],
            **{**base, "rep": None, "ver": None},
            u=VERIFIER,
            m=None,
            mh=None,
            h=h,
            k="forged-closure-1",
        )
    with pytest.raises(DBAPIError):
        pg.runtime_sql(
            sql.replace("'customer_member'", "'verifier'"),
            tenant=pg.tenants["A"],
            **{**base, "rep": None, "ver": None},
            u=VERIFIER,
            m=None,
            mh=None,
            h=h,
            k="forged-verifier-progress-1",
        )
    # Customer kind cannot record a verification decision (shape CHECK).
    with pytest.raises(DBAPIError):
        pg.runtime_sql(
            sql.replace("'PROGRESS_RECORDED'", "'VERIFICATION_DECIDED'"),
            tenant=pg.tenants["A"],
            **base,
            u=m["user_id"],
            m=m["membership_id"],
            mh=mh,
            h=h,
            k="forged-decision-1",
        )


def test_customer_projection_excludes_operator_fields(pg: SimpleNamespace) -> None:
    e, m, fid, rid = _ready_for_review(pg)
    verifier = _operator(pg, "A", VERIFIER)
    assert _op(verifier, e, rid, "verification/start").status_code == 200
    r = m["client"].get(f"{BASE}/{e['eid']}/remediation/{fid}")
    assert r.status_code == 200
    text_body = r.text
    for forbidden in (
        VERIFIER,
        "internal_payload",
        "actor_id",
        "event_sha256",
        pg.tenants["A"],
    ):
        assert forbidden not in text_body, forbidden
    assert r.headers.get("cache-control") == "no-store"


# ── closure and decision preconditions (mutation-driven) ────────────────────


def test_verified_decision_must_cite_evidence(pg: SimpleNamespace) -> None:
    e, m, fid, rid = _ready_for_review(pg)
    verifier = _operator(pg, "A", VERIFIER)
    assert _op(verifier, e, rid, "verification/start").status_code == 200
    r = _op(
        verifier,
        e,
        rid,
        "verification/decision",
        {"outcome": "VERIFIED", "method": "RETEST", "rationale": "looks fine"},
    )
    assert r.status_code == 422 and _code(r) == "VERIFICATION_EVIDENCE_REQUIRED"
    ((state,),) = pg.owner_sql(
        "SELECT task_state FROM fa_rem_task WHERE id = :t", t=rid
    )
    assert state == "VERIFYING"


def test_closure_refuses_a_tampered_state_without_a_verified_decision(
    pg: SimpleNamespace,
) -> None:
    """Out-of-band state tamper: the task claims APPROVED (or the verifier's
    decision exists only as a rejection); closure still requires the ledger's
    VERIFIED decision and refuses with the governed reason."""
    e, m, fid, rid = _ready_for_review(pg)
    closer = _operator(pg, "A", CLOSER)
    with pg.su.begin() as conn:
        conn.execute(
            text("UPDATE fa_rem_task SET task_state = 'APPROVED' WHERE id = :t"),
            {"t": rid},
        )
    r = _op(closer, e, rid, "close", {"decision_reason": "forged approval"})
    assert r.status_code == 409 and _code(r) == "REMEDIATION_NOT_VERIFIED"
    ((fstatus,),) = pg.owner_sql(
        "SELECT status FROM fa_normalized_findings WHERE id = :f", f=fid
    )
    assert fstatus != "remediated"


def test_closure_requires_the_approved_state(pg: SimpleNamespace) -> None:
    """A VERIFIED decision in the ledger is not enough when the task is not
    APPROVED (for example after an out-of-band state change)."""
    e, m, fid, rid = _ready_for_review(pg)
    verifier = _operator(pg, "A", VERIFIER)
    assert _op(verifier, e, rid, "verification/start").status_code == 200
    ok = _op(
        verifier,
        e,
        rid,
        "verification/decision",
        {
            "outcome": "VERIFIED",
            "method": "RETEST",
            "rationale": "Retest passed.",
            "evidence_event_ids": _evidence_ids(pg, rid),
        },
    )
    assert ok.status_code == 200
    with pg.su.begin() as conn:
        conn.execute(
            text("UPDATE fa_rem_task SET task_state = 'VERIFYING' WHERE id = :t"),
            {"t": rid},
        )
    r = _op(_operator(pg, "A", CLOSER), e, rid, "close", {"decision_reason": "x"})
    assert r.status_code == 409 and _code(r) == "REMEDIATION_NOT_VERIFIED"


def test_terminal_findings_are_neither_opened_nor_closed(pg: SimpleNamespace) -> None:
    # A finding the assessor already accepted as a risk cannot be opened.
    e = _released(pg)
    m = _member(pg, e)
    f0, f1 = _finding_ids(pg, e)[:2]
    closer = _operator(pg, "A", CLOSER)
    acc = closer.patch(
        f"{BASE}/{e['eid']}/findings/{f0}",
        json={
            "status": "accepted",
            "notes": "risk accepted",
            "owner_email": "o@example.test",
        },
    )
    assert acc.status_code == 200, acc.text
    r = _post(m, f0, "owner", {})
    assert r.status_code == 409 and _code(r) == "FINDING_NOT_REMEDIABLE"
    # A verified remediation whose finding became terminal meanwhile is not closed.
    assert _post(m, f1, "owner", {}).status_code == 200
    assert _post(m, f1, "evidence", _evidence()).status_code == 200
    assert _post(m, f1, "verification-request", {}).status_code == 200
    rid = _queue_item(pg, e, f1)
    verifier = _operator(pg, "A", VERIFIER)
    assert _op(verifier, e, rid, "verification/start").status_code == 200
    assert (
        _op(
            verifier,
            e,
            rid,
            "verification/decision",
            {
                "outcome": "VERIFIED",
                "method": "RETEST",
                "rationale": "ok",
                "evidence_event_ids": _evidence_ids(pg, rid),
            },
        ).status_code
        == 200
    )
    fp = closer.patch(
        f"{BASE}/{e['eid']}/findings/{f1}",
        json={
            "status": "false_positive",
            "notes": "fp",
            "owner_email": "o@example.test",
        },
    )
    assert fp.status_code == 200, fp.text
    r = _op(closer, e, rid, "close", {"decision_reason": "x"})
    assert r.status_code == 409 and _code(r) == "FINDING_ALREADY_RESOLVED"


def test_customer_draft_review_never_qualifies_for_remediation(
    pg: SimpleNamespace,
) -> None:
    """An engagement that opts customers into draft review shows draft findings,
    but remediation acts on the canonical RELEASED snapshot only."""
    from tests.pg_runtime_support import released_engagement

    e = released_engagement(pg, "A")
    with pg.su.begin() as conn:
        conn.execute(
            text(
                "UPDATE fa_engagements SET engagement_metadata = CAST(:m AS json)"
                " WHERE id = :e"
            ),
            {
                "m": json.dumps(
                    {"report_access_policy": {"customer_draft_review": True}}
                ),
                "e": e["eid"],
            },
        )
    m = _member(pg, e)
    findings = m["client"].get(f"{BASE}/{e['eid']}/findings")
    assert findings.status_code == 200, findings.text
    assert findings.json()["disclosure"]["state"] == "DRAFT_REVIEW"
    fid = findings.json()["items"][0]["finding_id"]
    lst = m["client"].get(f"{BASE}/{e['eid']}/remediation")
    assert lst.status_code == 200 and lst.json()["items"] == []
    assert lst.json()["disclosure"]["state"] != "RELEASED"
    r = _post(m, fid, "owner", {})
    assert r.status_code == 404
    assert m["client"].get(f"{BASE}/{e['eid']}/remediation/{fid}").status_code == 404


def test_remediation_ids_are_bound_to_their_engagement(pg: SimpleNamespace) -> None:
    e, m, fid, rid = _ready_for_review(pg)
    other = _released(pg)
    verifier = _operator(pg, "A", VERIFIER)
    assert (
        verifier.get(f"{BASE}/{other['eid']}/remediation-queue/{rid}").status_code
        == 404
    )
    r = _op(verifier, other, rid, "verification/start")
    assert r.status_code == 404
    ((state,),) = pg.owner_sql(
        "SELECT task_state FROM fa_rem_task WHERE id = :t", t=rid
    )
    assert state == "READY_FOR_REVIEW"


def test_migration_0220_alone_states_the_full_protection(pg: SimpleNamespace) -> None:
    """Migrations-only construction path: applying 0220 by itself (no ORM
    create_all, no earlier fa_* loop) yields FORCE RLS, both policies, the
    table-scoped foreign key and shape CHECK, the identities and the
    append-only triggers."""
    from pathlib import Path

    schema = f"i4_mig_{uuid.uuid4().hex[:8]}"
    sql = (
        Path(__file__).resolve().parents[1]
        / "migrations"
        / "postgres"
        / "0220_fa_remediation_events.sql"
    ).read_text()
    with pg.su.begin() as conn:
        conn.exec_driver_sql(f"CREATE SCHEMA {schema}")
        conn.exec_driver_sql(f"SET LOCAL search_path TO {schema}, public")
        # The existing-table drift check reads public; give the new schema its
        # own empty copy so only the 0220 DDL defines its protection.
        conn.exec_driver_sql(
            sql.replace(
                "public.fa_remediation_events", f"{schema}.fa_remediation_events"
            )
        )
    try:
        table = f"{schema}.fa_remediation_events"
        ((enabled, forced),) = pg.owner_sql(
            "SELECT relrowsecurity, relforcerowsecurity FROM pg_class WHERE oid = CAST(:t AS regclass)",
            t=table,
        )
        assert enabled is True and forced is True
        policies = {
            r[0]
            for r in pg.owner_sql(
                "SELECT policyname FROM pg_policies WHERE schemaname = :s"
                " AND tablename = 'fa_remediation_events'",
                s=schema,
            )
        }
        assert policies == {
            "fa_remediation_events_tenant_isolation",
            "fa_remediation_events_tenant_fail_closed",
        }
        names = (
            {
                r[0]
                for r in pg.owner_sql(
                    "SELECT tgname FROM pg_trigger WHERE tgrelid = CAST(:t AS regclass) AND NOT tgisinternal",
                    t=table,
                )
            }
            | {
                r[0]
                for r in pg.owner_sql(
                    "SELECT conname FROM pg_constraint WHERE conrelid = CAST(:t AS regclass)",
                    t=table,
                )
            }
            | {
                r[0]
                for r in pg.owner_sql(
                    "SELECT indexname FROM pg_indexes WHERE schemaname = :s AND tablename = 'fa_remediation_events'",
                    s=schema,
                )
            }
        )
        assert {
            "fa_remediation_events_no_update",
            "fa_remediation_events_no_delete",
            "fk_fa_remediation_events_task",
            "ck_fa_remediation_events_shape",
            "uq_fa_remediation_events_sequence",
            "uq_fa_remediation_events_idempotency",
            "uq_fa_remediation_events_opened",
        } <= names
    finally:
        _owner_exec(pg, f"DROP SCHEMA {schema} CASCADE")


def _owner_exec(pg: SimpleNamespace, sql: str, **params: Any) -> None:
    with pg.su.begin() as conn:
        conn.execute(text(sql), params)
