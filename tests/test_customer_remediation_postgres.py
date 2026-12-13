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
Remediation verification and closure decisions are not mocked. Release setup uses
existing synthetic report and qualification fixtures; it does not prove production
qualification or V-1/V-2 acceptance.

Skips without FG_DB_URL (PostgreSQL); fails when FG_EXPECT_PG_MAJOR is set.
All tenants, users and content are synthetic.
"""

from __future__ import annotations

import hashlib
import json
import re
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
def pg(tmp_path_factory: pytest.TempPathFactory) -> Iterator[SimpleNamespace]:
    from tests.pg_runtime_support import restricted_runtime

    # I-4.1: attachment bytes go to an isolated, disposable artifact store.
    artifacts = tmp_path_factory.mktemp("i41_artifacts")
    with restricted_runtime(
        "i4r", extra_env={"FG_ARTIFACTS_DIR": str(artifacts)}
    ) as ns:
        ns.artifacts_dir = artifacts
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


# ── I-4.1 customer evidence attachments (FG-C1-CUSTOMER-REMEDIATION-CLOSEOUT-001) ──
#
# This subsystem is NOT standalone. It is a tenant-scoped component of the
# Field Assessment Engagement Substrate. Files are stored through the canonical
# artifact authority (fa_artifacts, type remediation_evidence, migration 0221)
# and bound into the remediation ledger by their server-computed SHA-256.

PDF = b"%PDF-1.4\n% synthetic remediation evidence (I-4.1)\n%%EOF\n"
PNG = b"\x89PNG\r\n\x1a\n" + b"\x00\x00\x00\rIHDR synthetic screenshot bytes"
VERIFIER_2 = "auth0|i41-second-verifier"


def _attach_evidence(summary: str = "Firewall rule export attached") -> dict:
    return {
        "summary": summary,
        "details": "Synthetic configuration export after the change window.",
        "evidence_type": "CONFIGURATION_EXPORT",
        "references": [],
    }


def _upload(
    m: dict[str, Any],
    fid: str,
    files: list[tuple[str, bytes, str]],
    *,
    evidence: dict | None = None,
    expected: list[str] | None = None,
    key: dict | None = None,
) -> Any:
    data: dict[str, Any] = {"evidence": json.dumps(evidence or _attach_evidence())}
    if expected is not None:
        data["expected_sha256"] = expected
    return m["client"].post(
        f"{BASE}/{m['eid']}/remediation/{fid}/evidence-attachments",
        data=data,
        files=[("files", f) for f in files],
        headers=key if key is not None else _key(),
    )


def _store_files(pg: SimpleNamespace) -> set[str]:
    d = pg.artifacts_dir / "evidence_files"
    return {p.name for p in d.iterdir()} if d.exists() else set()


def _artifact_rows(pg: SimpleNamespace, eid: str) -> list[Any]:
    return pg.owner_sql(
        "SELECT id, artifact_type, sha256, size_bytes, content_type, created_by,"
        " storage_key, retention_class, legal_hold FROM fa_artifacts"
        " WHERE engagement_id = :e ORDER BY id",
        e=eid,
    )


def _owned(pg: SimpleNamespace) -> tuple[dict, dict, str]:
    e = _released(pg)
    m = _member(pg, e)
    fid = _finding_ids(pg, e)[0]
    assert _post(m, fid, "owner", {}).status_code == 200
    return e, m, fid


def test_fa_artifacts_forced_rls_and_remediation_classification(
    pg: SimpleNamespace,
) -> None:
    """0221: FORCE RLS on fa_artifacts, the named table-scoped classification
    CHECK (the 0078 inline CHECK replaced), the policy kept, compatibility
    declared; the runtime role still owns no table."""
    ((rls, force, owner),) = pg.owner_sql(
        "SELECT c.relrowsecurity, c.relforcerowsecurity, pg_get_userbyid(c.relowner)"
        " FROM pg_class c WHERE c.oid = 'fa_artifacts'::regclass"
    )
    assert (rls, force) == (True, True) and owner != pg.role
    checks = {
        r[0]: r[1]
        for r in pg.owner_sql(
            "SELECT conname, pg_get_constraintdef(oid) FROM pg_constraint"
            " WHERE conrelid = 'fa_artifacts'::regclass AND contype = 'c'"
        )
    }
    typed = {n: d for n, d in checks.items() if "artifact_type" in d}
    assert set(typed) == {"ck_fa_artifacts_artifact_type"}
    for value in ("audio", "document", "export", "remediation_evidence"):
        assert f"'{value}'" in typed["ck_fa_artifacts_artifact_type"]
    policies = {
        r[0]
        for r in pg.owner_sql(
            "SELECT policyname FROM pg_policies WHERE tablename = 'fa_artifacts'"
        )
    }
    assert policies == {"fa_artifacts_tenant_isolation"}
    ((compat,),) = pg.owner_sql(
        "SELECT min_artifact_head FROM public.schema_compatibility WHERE version = '0221'"
    )
    assert compat == "0214"
    bad = text(
        "INSERT INTO fa_artifacts (id, tenant_id, engagement_id, artifact_type,"
        " storage_key, created_by, created_at) VALUES ('x', 't', 'e', 'evidence',"
        " 'k', 'c', '2026-12-13T00:00:00Z')"
    )
    with pytest.raises(DBAPIError):
        with pg.su.begin() as conn:
            conn.execute(bad)


def test_fa_artifacts_force_rls_binds_owner_and_restricted_role(
    pg: SimpleNamespace,
) -> None:
    """Under FORCE RLS even a (non-superuser) table owner sees only the bound
    tenant's rows; the restricted runtime role sees and writes only its own
    tenant's rows. The ownership probe runs in a rolled-back transaction."""
    e, m, fid = _owned(pg)
    up = _upload(m, fid, [("export.pdf", PDF, "application/pdf")])
    assert up.status_code == 200, up.text
    tenant, other = pg.tenants["A"], pg.tenants["B"]
    ((total,),) = pg.owner_sql(
        "SELECT count(*) FROM fa_artifacts WHERE tenant_id = :t", t=tenant
    )
    assert total >= 1
    with pg.su.connect() as conn:
        tx = conn.begin()
        try:
            probe = f"i41_owner_probe_{uuid.uuid4().hex[:8]}"
            conn.exec_driver_sql(f"CREATE ROLE {probe} NOLOGIN")
            conn.exec_driver_sql(f"ALTER TABLE fa_artifacts OWNER TO {probe}")
            conn.exec_driver_sql(f"SET LOCAL ROLE {probe}")
            unbound = conn.exec_driver_sql("SELECT count(*) FROM fa_artifacts").scalar()
            conn.execute(
                text("SELECT set_config('app.tenant_id', :t, true)"), {"t": other}
            )
            foreign = conn.execute(
                text("SELECT count(*) FROM fa_artifacts WHERE tenant_id = :t"),
                {"t": tenant},
            ).scalar()
            conn.execute(
                text("SELECT set_config('app.tenant_id', :t, true)"), {"t": tenant}
            )
            own = conn.execute(
                text("SELECT count(*) FROM fa_artifacts WHERE tenant_id = :t"),
                {"t": tenant},
            ).scalar()
        finally:
            tx.rollback()
    assert (unbound, foreign, own) == (0, 0, total)
    # Restricted runtime role: invisible without a tenant, foreign-tenant
    # writes refused by WITH CHECK.
    assert pg.runtime_sql("SELECT count(*) FROM fa_artifacts")[0][0] == 0
    assert (
        pg.runtime_sql(
            "SELECT count(*) FROM fa_artifacts WHERE tenant_id = :t",
            tenant=other,
            t=tenant,
        )[0][0]
        == 0
    )
    with pytest.raises(DBAPIError):
        pg.runtime_sql(
            "INSERT INTO fa_artifacts (id, tenant_id, engagement_id, artifact_type,"
            " storage_key, created_by, created_at) VALUES (:i, :t, :e,"
            " 'remediation_evidence', 'k', 'c', '2026-12-13T00:00:00Z')",
            tenant=other,
            i=uuid.uuid4().hex,
            t=tenant,
            e=e["eid"],
        )


def test_operator_artifact_operations_unchanged_under_forced_rls(
    pg: SimpleNamespace,
) -> None:
    """Existing artifact behaviour on the restricted role after 0221: operator
    register, upload (server SHA-256, provenance) and metadata retrieval."""
    e = _released(pg)
    author = e["author"]
    reg = author.post(
        f"{BASE}/{e['eid']}/artifacts",
        json={"artifact_type": "document", "storage_key": "blob://synthetic/doc"},
    )
    # A released (delivered) engagement may refuse new evidence; both are the
    # pre-0221 behaviour of _assert_engagement_accepts_evidence.
    assert reg.status_code in (201, 409), reg.text
    fresh = released_engagement_unfinal(pg)
    up = fresh["author"].post(
        f"{BASE}/{fresh['eid']}/artifacts/upload",
        data={"artifact_type": "document"},
        files={"file": ("evidence.pdf", PDF, "application/pdf")},
    )
    assert up.status_code == 201, up.text
    art = up.json()
    assert art["sha256"] == hashlib.sha256(PDF).hexdigest()
    got = fresh["author"].get(f"{BASE}/{fresh['eid']}/artifacts/{art['id']}")
    assert got.status_code == 200 and got.json()["sha256"] == art["sha256"]
    ((prov,),) = pg.owner_sql(
        "SELECT count(*) FROM fa_evidence_provenance WHERE evidence_id = :a",
        a=art["id"],
    )
    assert prov == 1


def released_engagement_unfinal(pg: SimpleNamespace) -> dict[str, Any]:
    from tests.pg_runtime_support import released_engagement

    return released_engagement(pg, "A")


def test_customer_attachment_lifecycle_end_to_end(pg: SimpleNamespace) -> None:
    """A named evidence-submitting member attaches files; the server SHA-256
    is authoritative and bound to the ledger; the verifier (and only the
    verifier) reads them, re-verified; VERIFIED cites them; a different human
    closes; nothing becomes assessment evidence and the report is unchanged."""
    e, m, fid = _owned(pg)
    eid = e["eid"]
    (before,) = pg.owner_sql(
        "SELECT report_json::text, manifest_hash, version FROM governance_reports"
        " WHERE id = :r",
        r=e["rep"]["report_id"],
    )
    ((n_reports_before,),) = pg.owner_sql(
        "SELECT count(*) FROM governance_reports WHERE engagement_id = :e", e=eid
    )
    files = [
        ("rule-export.pdf", PDF, "application/pdf"),
        ("../../etc/screenshot.png", PNG, "image/png"),
    ]
    shas = [hashlib.sha256(PDF).hexdigest(), hashlib.sha256(PNG).hexdigest()]
    submission_key = _key()
    up = _upload(m, fid, files, expected=shas, key=submission_key)
    assert up.status_code == 200, up.text
    ev = up.json()["remediation"]["history"][-1]
    assert ev["event_type"] == "EVIDENCE_SUBMITTED"
    atts = ev["details"]["attachments"]
    assert [a["sha256"] for a in atts] == shas
    assert [a["filename"] for a in atts] == ["rule-export.pdf", "screenshot.png"]
    assert [a["size_bytes"] for a in atts] == [len(PDF), len(PNG)]
    rows = {r[0]: r for r in _artifact_rows(pg, eid)}
    for a in atts:
        r = rows[a["artifact_id"]]
        assert r[1] == "remediation_evidence" and r[2] == a["sha256"]
        assert r[3] == a["size_bytes"] and r[4] == a["content_type"]
        assert r[5] == f"portal_user:{m['user_id']}"
        assert (r[7], r[8]) == ("standard_3y", False)
    # Existing artifact legal holds/retention metadata survive replay and the
    # full lifecycle. No new deletion or hold-management authority is added.
    _owner_exec(
        pg, "UPDATE fa_artifacts SET legal_hold = true WHERE engagement_id = :e", e=eid
    )
    held = [(r[0], r[6], r[7], r[8]) for r in _artifact_rows(pg, eid)]
    replay = _upload(m, fid, files, expected=shas, key=submission_key)
    assert replay.status_code == 200 and replay.json()["created"] is False
    assert [(r[0], r[6], r[7], r[8]) for r in _artifact_rows(pg, eid)] == held
    # The ledger payload binds every attachment by its server digest.
    ((payload,),) = pg.owner_sql(
        "SELECT payload FROM fa_remediation_events WHERE id = :i", i=ev["event_id"]
    )
    payload = payload if isinstance(payload, dict) else json.loads(payload)
    assert [a["sha256"] for a in payload["attachments"]] == shas
    # Never assessment evidence.
    ((prov,),) = pg.owner_sql(
        "SELECT count(*) FROM fa_evidence_provenance WHERE evidence_id = ANY(:ids)",
        ids=[a["artifact_id"] for a in atts],
    )
    assert prov == 0
    # The engagement's member reads exact bytes back, never inline.
    dl = m["client"].get(
        f"{BASE}/{eid}/remediation/{fid}/attachments/{atts[0]['artifact_id']}"
    )
    assert dl.status_code == 200 and dl.content == PDF
    assert dl.headers["x-fg-artifact-sha256"] == shas[0]
    assert dl.headers["content-disposition"].startswith("attachment;")
    assert dl.headers["x-content-type-options"] == "nosniff"
    # The generic operator artifact route never serves a remediation attachment.
    generic = e["author"].get(f"{BASE}/{eid}/artifacts/{atts[0]['artifact_id']}")
    assert generic.status_code == 404

    assert (
        _post(m, fid, "verification-request", {"note": "Files attached"}).status_code
        == 200
    )
    rid = _queue_item(pg, e, fid)
    verifier = _operator(pg, "A", VERIFIER)
    detail = verifier.get(f"{BASE}/{eid}/remediation-queue/{rid}")
    assert detail.status_code == 200
    listed = detail.json()["attachments"]
    assert {a["integrity"] for a in listed} == {"BYTES_MATCH"}
    assert {a["artifact_id"] for a in listed} == {a["artifact_id"] for a in atts}
    op_dl = f"{BASE}/{eid}/remediation-queue/{rid}/attachments/{atts[1]['artifact_id']}"
    early = verifier.get(op_dl)
    assert early.status_code == 403 and _code(early) == "ATTACHMENT_VERIFIER_ONLY"
    assert _op(verifier, e, rid, "verification/start").status_code == 200
    got = verifier.get(op_dl)
    assert got.status_code == 200 and got.content == PNG
    other = _operator(pg, "A", VERIFIER_2).get(op_dl)
    assert other.status_code == 403 and _code(other) == "ATTACHMENT_VERIFIER_ONLY"
    service = pg.client(**{"X-API-Key": pg.author["A"]}).get(op_dl)
    assert service.status_code == 403
    portal = pg.client(**{"X-API-Key": pg.bff["A"], **PORTAL}).get(op_dl)
    assert portal.status_code == 403

    ok = _op(
        verifier,
        e,
        rid,
        "verification/decision",
        {
            "outcome": "VERIFIED",
            "method": "EVIDENCE_REVIEW",
            "rationale": "The attached export shows the rule removed.",
            "evidence_event_ids": [ev["event_id"]],
        },
    )
    assert ok.status_code == 200 and ok.json()["task_state"] == "APPROVED", ok.text
    decided = ok.json()["events"][-1]["payload"]
    assert decided["attachment_integrity"] == {
        a["artifact_id"]: "BYTES_MATCH" for a in atts
    }
    done = _op(_operator(pg, "A", CLOSER), e, rid, "close", {"decision_reason": "ok"})
    assert done.status_code == 200 and done.json()["task_state"] == "COMPLETED"
    # Issued report content is immutable; no report version was created.
    (after,) = pg.owner_sql(
        "SELECT report_json::text, manifest_hash, version FROM governance_reports"
        " WHERE id = :r",
        r=e["rep"]["report_id"],
    )
    assert tuple(after) == tuple(before)
    ((n_reports_after,),) = pg.owner_sql(
        "SELECT count(*) FROM governance_reports WHERE engagement_id = :e", e=eid
    )
    assert n_reports_after == n_reports_before
    assert [(r[0], r[6], r[7], r[8]) for r in _artifact_rows(pg, eid)] == held
    from pathlib import Path

    assert all(Path(storage_key).is_file() for _, storage_key, _, _ in held)
    audit = [
        (r[0], r[1])
        for r in pg.owner_sql(
            "SELECT event_type, reason_code FROM fa_engagement_audit_events"
            " WHERE engagement_id = :e AND event_type LIKE 'artifact.%%'",
            e=eid,
        )
    ]
    assert audit.count(("artifact.uploaded", "REMEDIATION_ATTACHMENT_STORED")) == 2
    assert ("artifact.accessed", "REMEDIATION_ATTACHMENT_SERVED") in audit
    assert ("artifact.access_denied", "ATTACHMENT_VERIFIER_ONLY") in audit


@pytest.mark.parametrize(
    "case",
    [
        "empty",
        "unsupported_type",
        "content_mismatch",
        "digest_mismatch",
        "oversized",
        "too_many",
        "bad_evidence_json",
    ],
)
def test_attachment_rejections_store_nothing_and_are_audited(
    pg: SimpleNamespace, case: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    from services.field_assessment import remediation_attachments as RA

    e, m, fid = _owned(pg)
    before_files = _store_files(pg)
    files = [("a.pdf", PDF, "application/pdf")]
    kwargs: dict[str, Any] = {}
    expected = {
        "empty": (422, "ATTACHMENT_EMPTY"),
        "unsupported_type": (415, "ATTACHMENT_UNSUPPORTED_TYPE"),
        "content_mismatch": (415, "ATTACHMENT_CONTENT_MISMATCH"),
        "digest_mismatch": (422, "ATTACHMENT_DIGEST_MISMATCH"),
        "oversized": (413, "ATTACHMENT_OVERSIZED"),
        "too_many": (413, "ATTACHMENT_TOO_MANY"),
        "bad_evidence_json": (422, "EVIDENCE_INVALID"),
    }[case]
    if case == "empty":
        files = [("a.pdf", b"", "application/pdf")]
    elif case == "unsupported_type":
        files = [("a.html", b"<script>x</script>", "text/html")]
    elif case == "content_mismatch":
        files = [("a.pdf", b"MZ\x90\x00 not a pdf", "application/pdf")]
    elif case == "digest_mismatch":
        kwargs["expected"] = ["0" * 64]
    elif case == "oversized":
        monkeypatch.setattr(RA, "MAX_TOTAL_BYTES", len(PDF) - 1)
    elif case == "too_many":
        files = files * (RA.MAX_FILES + 1)
    elif case == "bad_evidence_json":
        kwargs["evidence"] = {"summary": "", "evidence_type": "NOPE"}
    r = _upload(m, fid, files, **kwargs)
    assert (r.status_code, _code(r)) == expected, r.text
    assert _artifact_rows(pg, e["eid"]) == []
    assert _store_files(pg) == before_files
    rid = _queue_item(pg, e, fid)
    ((n_ev,),) = pg.owner_sql(
        "SELECT count(*) FROM fa_remediation_events WHERE remediation_id = :r"
        " AND event_type = 'EVIDENCE_SUBMITTED'",
        r=rid,
    )
    assert n_ev == 0
    if case != "bad_evidence_json":
        codes = {
            r[0]
            for r in pg.owner_sql(
                "SELECT reason_code FROM fa_engagement_audit_events"
                " WHERE engagement_id = :e AND event_type = 'artifact.upload_rejected'",
                e=e["eid"],
            )
        }
        assert expected[1] in codes


def test_attachment_authority_is_customer_writer_in_active_work(
    pg: SimpleNamespace,
) -> None:
    e = _released(pg)
    fid = _finding_ids(pg, e)[0]
    viewer = _member(pg, e, role="viewer")
    r = _upload(viewer, fid, [("a.pdf", PDF, "application/pdf")])
    assert r.status_code == 403 and _code(r) == "REMEDIATION_ROLE_REQUIRED"
    writer = _member(pg, e)
    # No owner yet: the remediation is not accepting evidence.
    r = _upload(writer, fid, [("a.pdf", PDF, "application/pdf")])
    assert r.status_code == 409 and _code(r) == "REMEDIATION_OWNER_REQUIRED"
    assert _artifact_rows(pg, e["eid"]) == []
    no_key = _upload(writer, fid, [("a.pdf", PDF, "application/pdf")], key={})
    assert no_key.status_code in (400, 409)
    # Operator credentials are not customer actors.
    op = e["author"].post(
        f"{BASE}/{e['eid']}/remediation/{fid}/evidence-attachments",
        data={"evidence": json.dumps(_attach_evidence())},
        files=[("files", ("a.pdf", PDF, "application/pdf"))],
        headers=_key(),
    )
    assert op.status_code == 403
    assert _artifact_rows(pg, e["eid"]) == []


def test_cross_tenant_engagement_and_finding_attachments_are_refused(
    pg: SimpleNamespace,
) -> None:
    """Writes and reads across tenant, engagement or finding are refused
    without enumeration; an attachment is reachable only via its own
    remediation."""
    e, m, fid = _owned(pg)
    fids = _finding_ids(pg, e)
    up = _upload(m, fid, [("a.pdf", PDF, "application/pdf")])
    assert up.status_code == 200
    aid = up.json()["remediation"]["history"][-1]["details"]["attachments"][0][
        "artifact_id"
    ]
    eid = e["eid"]
    # Cross-finding: another released finding of the same engagement.
    other_fid = next(f for f in fids if f != fid)
    cf = m["client"].get(f"{BASE}/{eid}/remediation/{other_fid}/attachments/{aid}")
    assert cf.status_code == 404 and _code(cf) == "ATTACHMENT_NOT_FOUND"
    unknown = m["client"].get(
        f"{BASE}/{eid}/remediation/{fid}/attachments/{uuid.uuid4()}"
    )
    assert unknown.status_code == 404 and _code(unknown) == "ATTACHMENT_NOT_FOUND"
    nofinding = m["client"].get(f"{BASE}/{eid}/remediation/nope/attachments/{aid}")
    assert nofinding.status_code == 404
    # Cross-engagement: a member bound to another engagement of the tenant.
    e2 = _released(pg)
    m2 = _member(pg, e2)
    ce = m2["client"].get(f"{BASE}/{eid}/remediation/{fid}/attachments/{aid}")
    assert ce.status_code in (403, 404)
    ce_own = m2["client"].get(f"{BASE}/{e2['eid']}/remediation/{fid}/attachments/{aid}")
    assert ce_own.status_code == 404
    ce_w = _upload({**m2, "eid": eid}, fid, [("a.pdf", PDF, "application/pdf")])
    assert ce_w.status_code in (403, 404)
    # Cross-tenant: tenant B's member and verifier.
    eb = _released(pg, "B")
    mb = _member(pg, eb)
    ct = mb["client"].get(f"{BASE}/{eid}/remediation/{fid}/attachments/{aid}")
    assert ct.status_code in (403, 404)
    ct_w = _upload({**mb, "eid": eid}, fid, [("a.pdf", PDF, "application/pdf")])
    assert ct_w.status_code in (403, 404)
    rid = _queue_item(pg, e, fid)
    vb = _operator(pg, "B", VERIFIER)
    assert (
        vb.get(f"{BASE}/{eid}/remediation-queue/{rid}/attachments/{aid}").status_code
        == 404
    )
    # Only the original single attachment exists anywhere.
    ((n,),) = pg.owner_sql(
        "SELECT count(*) FROM fa_artifacts WHERE artifact_type = 'remediation_evidence'"
        " AND engagement_id = ANY(:e)",
        e=[eid, e2["eid"], eb["eid"]],
    )
    assert n == 1
    # The B member's bytes never include A's file.
    assert PDF not in (ct.content or b"")


def test_idempotent_attachment_submission(pg: SimpleNamespace) -> None:
    e, m, fid = _owned(pg)
    key = _key()
    files = [("a.pdf", PDF, "application/pdf")]
    first = _upload(m, fid, files, key=key)
    assert first.status_code == 200 and first.json()["created"] is True
    stored = _store_files(pg)
    again = _upload(m, fid, files, key=key)
    assert again.status_code == 200 and again.json()["created"] is False
    assert again.json()["event_id"] == first.json()["event_id"]
    assert len(_artifact_rows(pg, e["eid"])) == 1
    assert _store_files(pg) == stored
    other = _upload(m, fid, [("b.png", PNG, "image/png")], key=key)
    assert other.status_code == 409 and _code(other) == "IDEMPOTENCY_KEY_REUSED"
    assert len(_artifact_rows(pg, e["eid"])) == 1
    assert _store_files(pg) == stored


@pytest.mark.parametrize("tamper", ["bytes", "row_digest", "missing"])
def test_stored_attachment_tamper_is_detected_and_refused(
    pg: SimpleNamespace, tamper: str
) -> None:
    from pathlib import Path

    e, m, fid = _owned(pg)
    up = _upload(m, fid, [("a.pdf", PDF, "application/pdf")])
    assert up.status_code == 200
    ev = up.json()["remediation"]["history"][-1]
    aid = ev["details"]["attachments"][0]["artifact_id"]
    assert _post(m, fid, "verification-request", {}).status_code == 200
    rid = _queue_item(pg, e, fid)
    verifier = _operator(pg, "A", VERIFIER)
    assert _op(verifier, e, rid, "verification/start").status_code == 200
    ((key,),) = pg.owner_sql(
        "SELECT storage_key FROM fa_artifacts WHERE id = :a", a=aid
    )
    path = Path(key)
    expected = {
        "bytes": "BYTES_MISMATCH",
        "row_digest": "RECORD_MISMATCH",
        "missing": "BYTES_UNAVAILABLE",
    }[tamper]
    if tamper == "bytes":
        path.write_bytes(PDF.replace(b"synthetic", b"tampered!"))
    elif tamper == "row_digest":
        _owner_exec(
            pg, "UPDATE fa_artifacts SET sha256 = :s WHERE id = :a", s="f" * 64, a=aid
        )
    else:
        path.unlink()
    detail = verifier.get(f"{BASE}/{e['eid']}/remediation-queue/{rid}").json()
    assert [a["integrity"] for a in detail["attachments"]] == [expected]
    dl = verifier.get(f"{BASE}/{e['eid']}/remediation-queue/{rid}/attachments/{aid}")
    assert dl.status_code == 409 and _code(dl) == "ATTACHMENT_INTEGRITY_FAILURE"
    cust = m["client"].get(f"{BASE}/{e['eid']}/remediation/{fid}/attachments/{aid}")
    assert cust.status_code == 409
    dec = _op(
        verifier,
        e,
        rid,
        "verification/decision",
        {
            "outcome": "VERIFIED",
            "method": "EVIDENCE_REVIEW",
            "rationale": "x",
            "evidence_event_ids": [ev["event_id"]],
        },
    )
    assert (
        dec.status_code == 409 and _code(dec) == "EVIDENCE_ATTACHMENT_INTEGRITY_FAILURE"
    )
    ((state,),) = pg.owner_sql(
        "SELECT task_state FROM fa_rem_task WHERE id = :t", t=rid
    )
    assert state == "VERIFYING"
    failures = [
        (r[0], r[1])
        for r in pg.owner_sql(
            "SELECT reason_code, payload::text FROM fa_engagement_audit_events"
            " WHERE engagement_id = :e"
            " AND event_type = 'remediation.attachment_integrity_failure'",
            e=e["eid"],
        )
    ]
    stages = {json.loads(p)["stage"] for _, p in failures}
    assert {c for c, _ in failures} == {expected}
    assert stages == {"verifier_read", "customer_read", "verification_decision"}
    # A rejecting decision that cites no evidence is still possible.
    rej = _op(
        verifier,
        e,
        rid,
        "verification/decision",
        {
            "outcome": "INSUFFICIENT_EVIDENCE",
            "method": "EVIDENCE_REVIEW",
            "rationale": "The attachment failed its integrity check.",
            "evidence_event_ids": [],
        },
    )
    assert rej.status_code == 200 and rej.json()["task_state"] == "IN_PROGRESS"


def _migration_sql(name: str) -> str:
    from pathlib import Path

    return (
        Path(__file__).resolve().parents[1] / "migrations" / "postgres" / name
    ).read_text()


@pytest.mark.parametrize("built_by", ["0078", "orm_create_all"])
def test_migration_0221_alone_applies_and_is_idempotent(
    pg: SimpleNamespace, built_by: str
) -> None:
    """Applying 0221 by itself after a 0078-built table (inline CHECK) or an
    ORM-built table (no CHECK) yields the named classification, FORCE RLS
    and an intact policy, keeps existing rows, and re-applies cleanly."""
    schema = f"i41_mig_{uuid.uuid4().hex[:8]}"
    base = _migration_sql("0078_fa_artifacts.sql")
    if built_by == "orm_create_all":
        base = re.sub(r"\s+CHECK \(artifact_type IN \([^)]*\)\)", "", base)
    mig = _migration_sql("0221_fa_artifacts_remediation_evidence.sql")
    try:
        with pg.su.begin() as conn:
            conn.exec_driver_sql(f"CREATE SCHEMA {schema}")
            conn.exec_driver_sql(f"SET LOCAL search_path TO {schema}, public")
            conn.exec_driver_sql(base)
            conn.exec_driver_sql(
                "INSERT INTO fa_artifacts (id, tenant_id, engagement_id, artifact_type,"
                " storage_key, created_by, created_at) VALUES ('a1', 't', 'e',"
                " 'audio', 'k', 'c', '2026-12-13T00:00:00Z')"
            )
            for _ in range(2):  # idempotent
                conn.exec_driver_sql(mig)
            table = f"{schema}.fa_artifacts"
            ((enabled, forced),) = conn.execute(
                text(
                    "SELECT relrowsecurity, relforcerowsecurity FROM pg_class"
                    " WHERE oid = CAST(:t AS regclass)"
                ),
                {"t": table},
            ).all()
            checks = dict(
                conn.execute(
                    text(
                        "SELECT conname, pg_get_constraintdef(oid) FROM pg_constraint"
                        " WHERE conrelid = CAST(:t AS regclass) AND contype = 'c'"
                    ),
                    {"t": table},
                ).all()
            )
            rows = conn.exec_driver_sql("SELECT count(*) FROM fa_artifacts").scalar()
        assert (enabled, forced) == (True, True)
        assert list(checks) == ["ck_fa_artifacts_artifact_type"]
        assert "remediation_evidence" in checks["ck_fa_artifacts_artifact_type"]
        assert rows == 1
    finally:
        _owner_exec(pg, f"DROP SCHEMA IF EXISTS {schema} CASCADE")


def test_migration_0221_refuses_force_without_the_policy(pg: SimpleNamespace) -> None:
    schema = f"i41_nopol_{uuid.uuid4().hex[:8]}"
    base = _migration_sql("0078_fa_artifacts.sql")
    base = base[: base.index("CREATE POLICY")]
    mig = _migration_sql("0221_fa_artifacts_remediation_evidence.sql")
    try:
        with pytest.raises(
            DBAPIError, match="fa_artifacts_tenant_isolation is missing"
        ):
            with pg.su.begin() as conn:
                conn.exec_driver_sql(f"CREATE SCHEMA {schema}")
                conn.exec_driver_sql(f"SET LOCAL search_path TO {schema}, public")
                conn.exec_driver_sql(base)
                conn.exec_driver_sql(mig)
    finally:
        _owner_exec(pg, f"DROP SCHEMA IF EXISTS {schema} CASCADE")


def test_attachment_downloads_refuse_tampered_ledger_binding(
    pg: SimpleNamespace,
) -> None:
    """Matching stored bytes do not authorize reads through a broken ledger."""
    e, m, fid = _owned(pg)
    up = _upload(m, fid, [("a.pdf", PDF, "application/pdf")])
    assert up.status_code == 200
    ev = up.json()["remediation"]["history"][-1]
    aid = ev["details"]["attachments"][0]["artifact_id"]
    assert _post(m, fid, "verification-request", {}).status_code == 200
    rid = _queue_item(pg, e, fid)
    verifier = _operator(pg, "A", VERIFIER)
    assert _op(verifier, e, rid, "verification/start").status_code == 200
    with pg.su.begin() as conn:
        conn.execute(text("ALTER TABLE fa_remediation_events DISABLE TRIGGER USER"))
        conn.execute(
            text(
                "UPDATE fa_remediation_events SET payload = "
                "jsonb_set(payload::jsonb, '{attachments,0,filename}', '\"forged.pdf\"'::jsonb)::json "
                "WHERE id = :i"
            ),
            {"i": ev["event_id"]},
        )
        conn.execute(text("ALTER TABLE fa_remediation_events ENABLE TRIGGER USER"))
    for client, url in [
        (m["client"], f"{BASE}/{e['eid']}/remediation/{fid}/attachments/{aid}"),
        (verifier, f"{BASE}/{e['eid']}/remediation-queue/{rid}/attachments/{aid}"),
    ]:
        response = client.get(url)
        assert (
            response.status_code == 409
            and _code(response) == "REMEDIATION_LEDGER_INTEGRITY"
        )
        assert PDF not in response.content
    failures = pg.owner_sql(
        "SELECT payload::text FROM fa_engagement_audit_events WHERE engagement_id = :e "
        "AND reason_code = 'REMEDIATION_LEDGER_INTEGRITY'",
        e=e["eid"],
    )
    assert {json.loads(row[0])["stage"] for row in failures} == {
        "customer_read",
        "verifier_read",
    }


def test_real_gateway_delegation_is_verified_before_remediation_actor_resolution(
    pg: SimpleNamespace, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The real BFF proof yields a named reviewer; unsigned actor headers never do."""
    import hmac
    import time

    from fastapi.testclient import TestClient

    from api.main import build_app
    from tools.browser_harness.stack import _operator_human, _platform_gateway_key

    e, member, fid = _owned(pg)
    upload = _upload(member, fid, [("gateway-proof.pdf", PDF, "application/pdf")])
    assert upload.status_code == 200, upload.text
    assert _post(member, fid, "verification-request", {}).status_code == 200
    rid = _queue_item(pg, e, fid)
    tenant = pg.tenants["A"]
    subject = "auth0|gateway-verifier-" + uuid.uuid4().hex[:8]
    _operator_human(pg, tenant, subject, "qa_reviewer")
    key = _platform_gateway_key(pg, tenant)
    secret = uuid.uuid4().hex * 2
    monkeypatch.setenv("FG_GATEWAY_DELEGATION_SECRET_CURRENT", secret)
    monkeypatch.setenv("FG_INTERNAL_GATEWAY_SECRET", uuid.uuid4().hex * 2)
    url = f"{BASE}/{e['eid']}/remediation-queue/{rid}/verification/start"

    def headers(actor: str) -> dict[str, str]:
        now = int(time.time())
        request_id = uuid.uuid4().hex
        canonical = (
            f"v3\n{request_id}\n{tenant}\nPOST\n{url}\n{now}\n{now + 60}"
            f"\n{actor}\ninternal_console"
        )
        return {
            "X-API-Key": key,
            "X-Tenant-ID": tenant,
            "X-Request-ID": request_id,
            "X-FG-Named-User-Sub": actor,
            "X-FG-Actor-Authority": "internal_console",
            "X-FG-Delegation-Version": "v3",
            "X-FG-Delegation-Issued-At": str(now),
            "X-FG-Delegation-Expires-At": str(now + 60),
            "X-FG-Delegation-Proof": hmac.new(
                secret.encode(), canonical.encode(), hashlib.sha256
            ).hexdigest(),
            "Idempotency-Key": uuid.uuid4().hex,
        }

    # No test actor dependency override: this is the real canonical gateway path.
    with TestClient(
        build_app(auth_enabled=True), raise_server_exceptions=False
    ) as client:
        unsigned = headers(subject)
        unsigned.pop("X-FG-Delegation-Proof")
        assert client.post(url, headers=unsigned).status_code == 403
        altered = headers(subject)
        altered["X-FG-Named-User-Sub"] = subject + "-forged"
        assert client.post(url, headers=altered).status_code == 403
        unbound = client.post(url, headers=headers("auth0|unbound-synthetic"))
        assert unbound.status_code == 403
        assert _code(unbound) == "PERMISSION_DENIED"
        accepted = client.post(url, headers=headers(subject))
        assert accepted.status_code == 200, accepted.text
        assert accepted.json()["task_state"] == "VERIFYING"
        assert accepted.json()["reviewer_id"] == subject
