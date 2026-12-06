"""FG-C1-PG-RUNTIME-INTEGRITY-001 — schema and tenant transaction integrity on PostgreSQL.

This subsystem is NOT standalone. It is a tenant-scoped component of the Field Assessment Engagement Substrate.

Executed on a real PostgreSQL major (16 and 18 in CI) built by the canonical
``construct_schema`` path with no harness schema alteration, under FORCE RLS,
with every workflow request over HTTP on a restricted runtime role
(tests/pg_runtime_support.py). Proves:

* C1-GAP-0028: governance_reports.report_json and section_hashes are JSONB on
  a freshly constructed database; report QA approval and version approval
  succeed; a finalized report's content stays immutable for the runtime role.
* C1-GAP-0029: every audited Field Assessment write route that touches the
  database after a commit or rollback answers with the committed state
  (previously HTTP 500 after the commit had already landed), for two tenants,
  with cross-tenant denial, a client-supplied tenant that cannot re-bind the
  session, concurrent and interleaved tenants, and pooled connections that
  never carry a tenant to their next user.

Skips without FG_DB_URL (PostgreSQL); fails when FG_EXPECT_PG_MAJOR is set.
All tenants, keys and rows are synthetic.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace
from typing import Any

import pytest
from sqlalchemy import text
from sqlalchemy.pool import QueuePool

from tests.pg_runtime_support import released_engagement, restricted_runtime

BASE = "/field-assessment/engagements"
APPROVE = {"reviewer_name": "QA", "reviewer_role": "QA Lead"}
_OBSERVATION = {
    "domain": "ai_governance",
    "observation_type": "gap",
    "severity": "high",
    "title": "Missing AI policy",
    "description": "No approved AI usage policy was produced.",
}
_SCAN = {
    "source_type": "microsoft_graph",
    "schema_version": "1.0",
    "collected_at": "2026-05-25T00:00:00Z",
    "raw_payload": {"users": []},
    "object_count": 0,
}


@pytest.fixture(scope="module")
def pg(tmp_path_factory: pytest.TempPathFactory) -> Iterator[SimpleNamespace]:
    artifacts = tmp_path_factory.mktemp("fa_artifacts")
    with restricted_runtime(
        "pgri",
        extra_env={
            "FG_ARTIFACTS_DIR": str(artifacts),
            "FG_ALLOWED_CONTENT_TYPES": "application/json,multipart/form-data",
        },
    ) as ns:
        yield ns


def _qa(pg: SimpleNamespace, w: str = "A") -> Any:
    from tests._assurance_actors import reviewer

    return pg.client(
        **{"X-API-Key": pg.author[w], **reviewer("auth0|pgri-independent-qa")}
    )


def _approved_version(pg: SimpleNamespace, e: dict[str, Any]) -> str:
    """Create, submit, QA-approve and approve one version over HTTP."""
    eid, rid = e["eid"], e["rep"]["report_id"]
    created = e["author"].post(f"{BASE}/{eid}/reports/{rid}/versions")
    assert created.status_code in (200, 201), created.text
    vid = created.json()["id"]
    sub = e["author"].post(
        f"{BASE}/{eid}/reports/{rid}/versions/{vid}/submit-for-review"
    )
    assert sub.status_code == 200, sub.text
    qa = _qa(pg, e["w"])
    ok = qa.post(f"{BASE}/{eid}/reports/{rid}/qa-approve", json={"reviewer_name": "QA"})
    # QA approval is once per report; a later version reuses it.
    assert ok.status_code == 200 or (
        ok.status_code == 409 and "REPORT_ALREADY_APPROVED" in ok.text
    ), ok.text
    ap = qa.post(f"{BASE}/{eid}/reports/{rid}/versions/{vid}/approve", json=APPROVE)
    assert ap.status_code == 200, ap.text
    return vid


def _audit_tenants(pg: SimpleNamespace, eid: str, event_type: str) -> list[str]:
    return [
        r[0]
        for r in pg.owner_sql(
            "SELECT tenant_id FROM fa_engagement_audit_events"
            " WHERE engagement_id = :e AND event_type = :t",
            e=eid,
            t=event_type,
        )
    ]


def _first_finding(e: dict[str, Any]) -> str:
    r = e["author"].get(f"{BASE}/{e['eid']}/findings", params={"limit": 1})
    assert r.status_code == 200, r.text
    return r.json()["items"][0]["id"]


# --------------------------------------------------------------------------
# C1-GAP-0028 — schema
# --------------------------------------------------------------------------


def test_report_json_columns_are_jsonb_on_canonical_construction(pg) -> None:
    rows = dict(
        pg.owner_sql(
            "SELECT column_name, data_type FROM information_schema.columns"
            " WHERE table_schema = 'public' AND table_name = 'governance_reports'"
            " AND column_name IN ('report_json', 'section_hashes')"
        )
    )
    assert rows == {"report_json": "jsonb", "section_hashes": "jsonb"}
    (applied,) = pg.owner_sql(
        "SELECT count(*) FROM schema_migrations WHERE version = '0215'"
    )[0]
    assert applied == 1


def test_runtime_role_is_restricted_and_owns_nothing(pg) -> None:
    attrs = pg.owner_sql(
        "SELECT rolsuper, rolbypassrls, rolcreatedb, rolcreaterole, rolinherit,"
        " rolcanlogin FROM pg_roles WHERE rolname = :r",
        r=pg.role,
    )[0]
    assert tuple(attrs) == (False, False, False, False, False, True)
    owned = pg.owner_sql(
        "SELECT count(*) FROM pg_class c JOIN pg_roles r ON r.oid = c.relowner"
        " WHERE r.rolname = :r",
        r=pg.role,
    )[0][0]
    assert owned == 0
    flags = pg.owner_sql(
        "SELECT relrowsecurity, relforcerowsecurity FROM pg_class"
        " WHERE oid = 'public.governance_reports'::regclass"
    )[0]
    assert tuple(flags) == (True, True)


def test_qa_and_version_approval_on_restricted_role(pg) -> None:
    e = released_engagement(pg)
    _approved_version(pg, e)
    rid = e["rep"]["report_id"]
    (finalized, qa_by) = pg.owner_sql(
        "SELECT is_finalized, qa_approved_by FROM governance_reports WHERE id = :r",
        r=rid,
    )[0]
    assert finalized is True and qa_by
    ver = e["author"].post(f"{BASE}/{e['eid']}/reports/{e['rep']['version']}/verify")
    assert ver.status_code == 200 and ver.json()["valid"] is True, ver.text


def test_finalized_report_content_is_immutable_for_runtime_role(pg) -> None:
    from sqlalchemy.exc import DBAPIError

    e = released_engagement(pg)
    _approved_version(pg, e)
    rid, tenant = e["rep"]["report_id"], pg.tenants["A"]
    for stmt in (
        "UPDATE governance_reports SET report_json = '{}'::jsonb WHERE id = :r",
        "UPDATE governance_reports SET manifest_hash = 'x' WHERE id = :r",
    ):
        with pytest.raises(DBAPIError, match="REPORT_IMMUTABLE"):
            pg.runtime_sql(stmt, tenant=tenant, r=rid)
    # A non-content column of the finalized row stays updatable (QA metadata).
    pg.runtime_sql(
        "UPDATE governance_reports SET qa_approved_at = qa_approved_at WHERE id = :r",
        tenant=tenant,
        r=rid,
    )


# --------------------------------------------------------------------------
# C1-GAP-0029 — post-commit tenant context, the fifteen audited sites
# --------------------------------------------------------------------------


def test_operator_write_sites_answer_with_committed_state(pg) -> None:
    """Sites 2-11 of the C1-GAP-0029 inventory, each over HTTP on the
    restricted role; each previously committed and then returned 500."""
    from tests.test_report_proof import _synthetic as S

    e = released_engagement(pg)
    eid, c, t = e["eid"], e["author"], pg.tenants["A"]

    scan = c.post(f"{BASE}/{eid}/scan-results", json=_SCAN)  # site 2
    assert scan.status_code in (200, 201), scan.text
    assert scan.json()["tenant_id"] == t

    doc = c.post(  # site 3
        f"{BASE}/{eid}/document-analyses",
        json={"document_name": "AI Policy.pdf", "document_classification": "ai_policy"},
    )
    assert doc.status_code in (200, 201), doc.text

    obs = c.post(f"{BASE}/{eid}/observations", json=_OBSERVATION)
    assert obs.status_code in (200, 201), obs.text
    oid = obs.json()["id"]
    upd = c.patch(f"{BASE}/{eid}/observations/{oid}", json={"title": "Edited"})  # 4
    assert upd.status_code == 200 and upd.json()["title"] == "Edited", upd.text

    fid = _first_finding(e)
    st = c.patch(  # site 5
        f"{BASE}/{eid}/findings/{fid}",
        json={
            "status": "accepted",
            "notes": "Synthetic",
            "owner_email": "o@example.test",
        },
    )
    assert st.status_code == 200, st.text
    assert st.json()["finding"]["id"] == fid
    rem = c.patch(  # site 6
        f"{BASE}/{eid}/findings/{fid}/remediation",
        json={"remediation_hint": "Rotate keys", "decision_reason": "synthetic"},
    )
    assert rem.status_code == 200, rem.text

    link = c.post(  # site 7
        f"{BASE}/{eid}/evidence-links",
        json={
            "source_entity_type": "finding",
            "source_entity_id": fid,
            "evidence_entity_type": "scan_result",
            "evidence_entity_id": scan.json()["id"],
        },
    )
    assert link.status_code in (200, 201), link.text

    art = c.post(  # site 8
        f"{BASE}/{eid}/artifacts",
        json={"artifact_type": "document", "storage_key": f"syn/{uuid.uuid4().hex}"},
    )
    assert art.status_code in (200, 201), art.text
    assert art.json()["engagement_id"] == eid

    up = c.post(  # site 9
        f"{BASE}/{eid}/artifacts/upload",
        data={"artifact_type": "document"},
        files={"file": ("evidence.pdf", b"%PDF-1.4\n% synthetic\n", "application/pdf")},
    )
    assert up.status_code in (200, 201), up.text

    bundle = c.post(f"{BASE}/{eid}/verification-bundle/generate")  # site 10
    assert bundle.status_code in (200, 201), bundle.text

    rid = _seed_ai_risk(pg, t, eid)
    from tests._assurance_actors import reviewer

    compliance = pg.client(
        **{
            "X-API-Key": pg.author["A"],
            **reviewer("auth0|pgri-compliance", "compliance_reviewer"),
        }
    )
    risk = compliance.patch(  # site 11
        f"{BASE}/{eid}/external-ai-risk-register/{rid}",
        json={"business_owner": "Synthetic Owner"},
    )
    assert risk.status_code == 200, risk.text
    assert risk.json()["business_owner"] == "Synthetic Owner"

    # Committed state and audit attribution match the responses.
    (title,) = pg.owner_sql(
        "SELECT title FROM fa_field_observations WHERE id = :o", o=oid
    )[0]
    assert title == "Edited"
    tenants = {
        r[0]
        for r in pg.owner_sql(
            "SELECT DISTINCT tenant_id FROM fa_engagement_audit_events"
            " WHERE engagement_id = :e",
            e=eid,
        )
    }
    assert tenants == {t}
    del S


def test_engagement_status_transition_site(pg) -> None:
    """Site 1: PATCH /status commits and then refreshes the engagement."""
    c = pg.client(**{"X-API-Key": pg.author["A"]})
    from tests.test_report_proof import _synthetic as S

    eid = S.create_engagement(c, f"Synthetic Transition {uuid.uuid4().hex[:6]}")
    status = c.get(f"{BASE}/{eid}").json()["status"]
    target = {"in_progress": "cancelled"}.get(status)
    assert target, f"unexpected initial status {status}"
    r = c.patch(f"{BASE}/{eid}/status", json={"new_status": target, "reason": "syn"})
    assert r.status_code == 200, r.text
    assert r.json()["status"] == target
    (persisted,) = pg.owner_sql(
        "SELECT status FROM fa_engagements WHERE id = :e", e=eid
    )[0]
    assert persisted == target


def test_release_path_sites_answer_with_committed_state(pg) -> None:
    """Sites 12-15: governed delivery creation and execution, version
    delivery and supersession (qualification injected: C1-GAP-0012)."""
    from tests.test_governed_delivery import _inject_qualification

    e = released_engagement(pg)
    eid, rid, c, t = e["eid"], e["rep"]["report_id"], e["author"], pg.tenants["A"]
    v1 = _approved_version(pg, e)
    pg.as_owner(_inject_qualification, t, eid, rid, v1)
    key = uuid.uuid4().hex
    body = {
        "report_version_id": v1,
        "recipient_type": "operator_direct",
        "channel": "direct_download",
        "idempotency_key": key,
    }
    auth = c.post(f"{BASE}/{eid}/reports/{rid}/governed-delivery", json=body)  # 13
    assert auth.status_code == 200, auth.text
    dr = auth.json()["receipt"]["delivery_request_id"]
    again = c.post(f"{BASE}/{eid}/reports/{rid}/governed-delivery", json=body)
    assert again.status_code == 200, again.text
    assert again.json()["receipt"]["delivery_request_id"] == dr  # idempotent retry
    (n_auth,) = pg.owner_sql(
        "SELECT count(*) FROM fa_governed_delivery_authorizations WHERE report_id = :r",
        r=rid,
    )[0]
    assert n_auth == 1

    ex = c.post(f"{BASE}/{eid}/reports/{rid}/governed-delivery/{dr}/execute")  # 14
    assert ex.status_code == 200, (ex.status_code, ex.text[:300])

    (v1_status,) = pg.owner_sql(
        "SELECT status FROM fa_report_versions WHERE id = :v", v=v1
    )[0]
    assert v1_status == "delivered"

    # Site 12 on its own report (one QUALIFIED decision per report).
    d = released_engagement(pg)
    d_rid = d["rep"]["report_id"]
    dv_id = _approved_version(pg, d)
    pg.as_owner(_inject_qualification, t, d["eid"], d_rid, dv_id)
    dv = c.post(f"{BASE}/{d['eid']}/reports/{d_rid}/versions/{dv_id}/deliver")  # 12
    assert dv.status_code == 200, dv.text
    assert dv.json()["status"] == "delivered"

    v2 = _approved_version(pg, e)

    sup = c.post(  # site 15
        f"{BASE}/{eid}/reports/{rid}/versions/{v1}/supersede",
        json={"new_version_id": v2},
    )
    assert sup.status_code == 200, sup.text
    (v1_after,) = pg.owner_sql(
        "SELECT status FROM fa_report_versions WHERE id = :v", v=v1
    )[0]
    assert v1_after == "superseded" == sup.json()["status"]


def test_each_successful_write_is_recorded_once(pg) -> None:
    """The repair adds no commit and no write: one successful request leaves
    exactly one row and one audit event (no duplicate effect), where the
    baseline answered 500 after the same commit and invited a retry."""
    e = released_engagement(pg)
    eid, c = e["eid"], e["author"]

    def count(sql: str) -> int:
        return int(pg.owner_sql(sql, e=eid)[0][0])

    scans = "SELECT count(*) FROM fa_scan_results WHERE engagement_id = :e"
    audits = "SELECT count(*) FROM fa_engagement_audit_events WHERE engagement_id = :e"
    scans0, audits0 = count(scans), count(audits)
    r = c.post(f"{BASE}/{eid}/scan-results", json=_SCAN)
    assert r.status_code in (200, 201), r.text
    assert count(scans) == scans0 + 1
    obs = c.post(f"{BASE}/{eid}/observations", json=_OBSERVATION)
    assert obs.status_code in (200, 201), obs.text
    mid = count(audits)
    upd = c.patch(
        f"{BASE}/{eid}/observations/{obs.json()['id']}", json={"title": "Once"}
    )
    assert upd.status_code == 200, upd.text
    assert count(audits) == mid + 1
    assert mid > audits0


# --------------------------------------------------------------------------
# Tenant integrity
# --------------------------------------------------------------------------


def test_cross_tenant_write_is_denied_without_effect(pg) -> None:
    a = released_engagement(pg, "A")
    obs = a["author"].post(f"{BASE}/{a['eid']}/observations", json=_OBSERVATION)
    oid = obs.json()["id"]
    b = pg.client(**{"X-API-Key": pg.author["B"]})
    r = b.patch(f"{BASE}/{a['eid']}/observations/{oid}", json={"title": "B WAS HERE"})
    assert r.status_code in (403, 404), r.text
    (title,) = pg.owner_sql(
        "SELECT title FROM fa_field_observations WHERE id = :o", o=oid
    )[0]
    assert title == _OBSERVATION["title"]


def test_client_supplied_tenant_never_rebinds_the_session(pg) -> None:
    """A tenant named by the client must neither move the write to that tenant
    nor change the post-commit binding. A mismatched X-Tenant-Id is refused by
    the gateway before the handler; a query parameter or any other header
    reaches the handler and must be ignored by the binder."""
    a = released_engagement(pg, "A")
    obs = a["author"].post(f"{BASE}/{a['eid']}/observations", json=_OBSERVATION)
    oid = obs.json()["id"]
    url = f"{BASE}/{a['eid']}/observations/{oid}"
    other = pg.tenants["B"]
    gated = pg.client(**{"X-API-Key": pg.author["A"], "X-Tenant-Id": other})
    r = gated.patch(url, json={"title": "Spoof header"})
    assert r.status_code == 403, r.text  # gateway: tenant mismatch
    for label, headers, params in (
        ("query", {}, {"tenant_id": other}),
        ("other-header", {"X-FG-Tenant": other, "X-Tenant": other}, None),
    ):
        c = pg.client(**{"X-API-Key": pg.author["A"], **headers})
        r = c.patch(url, params=params, json={"title": f"Spoof {label}"})
        assert r.status_code == 200, (label, r.status_code, r.text)
        assert r.json()["tenant_id"] == pg.tenants["A"], label
        rows = pg.owner_sql(
            "SELECT tenant_id, title FROM fa_field_observations WHERE id = :o", o=oid
        )
        assert [tuple(x) for x in rows] == [(pg.tenants["A"], f"Spoof {label}")]


def test_concurrent_interleaved_tenants_stay_isolated(pg) -> None:
    engs = {w: released_engagement(pg, w) for w in "AB"}
    obs = {
        w: e["author"]
        .post(f"{BASE}/{e['eid']}/observations", json=_OBSERVATION)
        .json()["id"]
        for w, e in engs.items()
    }

    def patch(i: int) -> tuple[str, int, str]:
        w = "AB"[i % 2]
        e = engs[w]
        r = e["author"].patch(
            f"{BASE}/{e['eid']}/observations/{obs[w]}", json={"title": f"{w}-{i}"}
        )
        return (
            w,
            r.status_code,
            r.json().get("tenant_id", "") if r.status_code == 200 else r.text,
        )

    with ThreadPoolExecutor(max_workers=6) as pool:
        results = list(pool.map(patch, range(24)))
    for w, code, tenant in results:
        assert code == 200, (w, code, tenant)
        assert tenant == pg.tenants[w]
    for w, oid in obs.items():
        (tid, title) = pg.owner_sql(
            "SELECT tenant_id, title FROM fa_field_observations WHERE id = :o", o=oid
        )[0]
        assert tid == pg.tenants[w] and title.startswith(f"{w}-")


def test_concurrent_version_creation_recovers_after_rollback(pg) -> None:
    """Racing version creation exercises the IntegrityError rollback and
    retry path; no request may fail with 500 and versions stay unique."""
    e = released_engagement(pg)
    eid, rid = e["eid"], e["rep"]["report_id"]

    def create(_: int) -> int:
        return e["author"].post(f"{BASE}/{eid}/reports/{rid}/versions").status_code

    with ThreadPoolExecutor(max_workers=4) as pool:
        codes = list(pool.map(create, range(8)))
    assert 500 not in codes, codes
    nums = [
        r[0]
        for r in pg.owner_sql(
            "SELECT version FROM fa_report_versions WHERE report_id = :r", r=rid
        )
    ]
    assert len(nums) == len(set(nums)) == sum(1 for x in codes if x in (200, 201))


def test_request_session_binding_survives_every_transaction(pg) -> None:
    """The canonical binder re-applies the tenant at the start of every later
    transaction of the request session (after each commit and rollback), not
    only the next one, and never another tenant's."""
    from types import SimpleNamespace as NS

    from api.db import get_sessionmaker
    from api.field_assessment import _resolve_caller_tenant

    released_engagement(pg, "A")
    released_engagement(pg, "B")
    db = get_sessionmaker()()
    try:
        tenant = pg.tenants["A"]
        req = NS(state=NS(tenant_id=tenant, auth=NS(tenant_id=tenant), db_session=db))
        assert _resolve_caller_tenant(req) == tenant  # type: ignore[arg-type]
        q = text("SELECT DISTINCT tenant_id FROM governance_reports")
        for end in ("commit", "commit", "rollback", "commit", "rollback"):
            assert [r[0] for r in db.execute(q)] == [tenant], end
            getattr(db, end)()
        assert [r[0] for r in db.execute(q)] == [tenant]
    finally:
        db.close()


def test_pooled_connections_never_carry_a_tenant(pg) -> None:
    from api.db import get_engine

    released_engagement(pg)
    engine = get_engine()
    pool = engine.pool
    assert isinstance(pool, QueuePool)
    conns = [engine.connect() for _ in range(pool.size())]
    try:
        for conn in conns:
            tenant = conn.execute(
                text("SELECT current_setting('app.tenant_id', true)")
            ).scalar()
            assert tenant in (None, ""), tenant
            visible = conn.execute(
                text("SELECT count(*) FROM governance_reports")
            ).scalar()
            assert visible == 0
            conn.rollback()
    finally:
        for conn in conns:
            conn.close()


def test_missing_tenant_context_sees_nothing(pg) -> None:
    released_engagement(pg)
    for table in ("governance_reports", "fa_engagements", "fa_field_observations"):
        (n,) = pg.runtime_sql(f"SELECT count(*) FROM {table}")[0]
        assert n == 0, table
    (own,) = pg.runtime_sql(
        "SELECT count(*) FROM governance_reports", tenant=pg.tenants["A"]
    )[0]
    assert own > 0


# --------------------------------------------------------------------------
# H-03: request-lifetime tenant authority, helper level, restricted role
# --------------------------------------------------------------------------


def _bound_session(pg: SimpleNamespace, w: str = "A") -> tuple[Any, Any]:
    """A restricted-role Session bound through the canonical resolver."""
    from types import SimpleNamespace as NS

    from api.db import get_sessionmaker
    from api.field_assessment import _resolve_caller_tenant

    db = get_sessionmaker()()
    tenant = pg.tenants[w]
    req = NS(state=NS(tenant_id=tenant, auth=NS(tenant_id=tenant), db_session=db))
    assert _resolve_caller_tenant(req) == tenant  # type: ignore[arg-type]
    return db, req


def _visible_tenants(db: Any) -> list[str]:
    q = text("SELECT DISTINCT tenant_id FROM governance_reports ORDER BY 1")
    return [r[0] for r in db.execute(q)]


def test_rebinding_a_session_to_another_tenant_is_refused(pg) -> None:
    """Changing the binding within one session fails closed (directly, via
    the resolver, and inside a savepoint) and leaves the authority as it was."""
    from types import SimpleNamespace as NS

    from api.db import bind_tenant_session
    from api.field_assessment import _resolve_caller_tenant

    released_engagement(pg, "A")
    released_engagement(pg, "B")
    a, b = pg.tenants["A"], pg.tenants["B"]
    db, _ = _bound_session(pg, "A")
    try:
        with pytest.raises(RuntimeError, match="another tenant"):
            bind_tenant_session(db, b)
        other = NS(state=NS(tenant_id=b, auth=NS(tenant_id=b), db_session=db))
        with pytest.raises(RuntimeError, match="another tenant"):
            _resolve_caller_tenant(other)  # type: ignore[arg-type]
        assert _visible_tenants(db) == [a]
        nested = db.begin_nested()
        with pytest.raises(RuntimeError, match="another tenant"):
            bind_tenant_session(db, b)
        assert _visible_tenants(db) == [a]
        nested.rollback()
        db.commit()
        assert _visible_tenants(db) == [a] and db.info["fg_tenant_id"] == a
    finally:
        db.close()


def test_nested_and_rolled_back_work_cannot_keep_other_authority(pg) -> None:
    """Even a raw setting inside a savepoint (outside the binder) is undone
    by the savepoint rollback, and never survives into the next transaction:
    every new transaction starts with the bound tenant again."""
    released_engagement(pg, "A")
    released_engagement(pg, "B")
    a, b = pg.tenants["A"], pg.tenants["B"]
    set_b = text("SELECT set_config('app.tenant_id', :t, true)")
    db, _ = _bound_session(pg, "A")
    try:
        nested = db.begin_nested()
        db.execute(set_b, {"t": b})
        assert _visible_tenants(db) == [b]  # raw SQL can switch inside the txn
        nested.rollback()
        assert _visible_tenants(db) == [a]  # savepoint rollback restores A
        db.execute(set_b, {"t": b})
        db.rollback()
        assert _visible_tenants(db) == [a]  # a new transaction rebinds A
        db.execute(set_b, {"t": b})
        db.commit()
        assert _visible_tenants(db) == [a]
    finally:
        db.close()


def test_release_removes_every_binding_state(pg) -> None:
    """The request dependency releases the binding when it closes the session:
    no listener, no recorded tenant, no context in a later transaction."""
    from types import SimpleNamespace as NS

    from sqlalchemy import event

    from api.db import bind_tenant_session
    from api.deps import auth_ctx_db_session
    from api.field_assessment import _resolve_caller_tenant

    released_engagement(pg, "A")
    released_engagement(pg, "B")
    a, b = pg.tenants["A"], pg.tenants["B"]
    req = NS(state=NS(tenant_id=a, auth=NS(tenant_id=a)))
    gen = auth_ctx_db_session(req)  # type: ignore[arg-type]
    db = next(gen)
    assert req.state.db_session is db
    assert _resolve_caller_tenant(req) == a  # type: ignore[arg-type]
    listener = db.info["fg_tenant_listener"]
    db.commit()
    assert _visible_tenants(db) == [a]
    with pytest.raises(StopIteration):
        next(gen)  # the dependency's cleanup: release, then close
    assert "fg_tenant_id" not in db.info and "fg_tenant_listener" not in db.info
    assert not event.contains(db, "after_begin", listener)
    try:
        assert _visible_tenants(db) == []  # the reused object has no authority
        assert (
            db.execute(text("SELECT current_setting('app.tenant_id', true)")).scalar()
            or ""
        ) == ""
        db.rollback()
        bind_tenant_session(db, b)  # a new owner may bind it afresh
        assert _visible_tenants(db) == [b]
    finally:
        db.close()


def test_privileged_connections_are_separate_from_request_binding(pg) -> None:
    released_engagement(pg, "A")
    db, _ = _bound_session(pg, "A")
    try:
        db.commit()
        assert _visible_tenants(db) == [pg.tenants["A"]]
        with pg.su.connect() as owner:
            assert (
                owner.execute(
                    text("SELECT current_setting('app.tenant_id', true)")
                ).scalar()
                or ""
            ) == ""
            assert owner.execute(text("SELECT current_user")).scalar() != pg.role
        assert db.execute(text("SELECT current_user")).scalar() == pg.role
    finally:
        db.close()


def test_orm_refresh_and_lazy_reload_after_commit_stay_in_tenant(pg) -> None:
    from api.db_models_governance_report import GovernanceReportRecord

    mine = released_engagement(pg, "A")["rep"]["report_id"]
    theirs = released_engagement(pg, "B")["rep"]["report_id"]
    db, _ = _bound_session(pg, "A")
    try:
        rec = db.get(GovernanceReportRecord, mine)
        assert rec is not None
        db.commit()  # expires rec
        assert rec.tenant_id == pg.tenants["A"]  # lazy reload in a new txn
        db.rollback()
        db.refresh(rec)
        assert rec.manifest_hash
        assert db.get(GovernanceReportRecord, theirs) is None
    finally:
        db.close()


def test_ambiguous_tenant_authority_fails_closed_without_binding(pg) -> None:
    from types import SimpleNamespace as NS

    from fastapi import HTTPException

    from api.db import get_sessionmaker
    from api.field_assessment import _resolve_caller_tenant

    a, b = pg.tenants["A"], pg.tenants["B"]
    db = get_sessionmaker()()
    try:
        req = NS(state=NS(tenant_id=a, auth=NS(tenant_id=a), db_session=db))
        actor = NS(tenant_id=b)
        with pytest.raises(HTTPException) as exc:
            _resolve_caller_tenant(req, actor)  # type: ignore[arg-type]
        assert exc.value.status_code == 403
        missing = NS(state=NS(tenant_id=None, auth=NS(tenant_id=None), db_session=db))
        with pytest.raises(HTTPException) as exc:
            _resolve_caller_tenant(missing)  # type: ignore[arg-type]
        assert exc.value.status_code == 401
        assert "fg_tenant_id" not in db.info
        assert _visible_tenants(db) == []
    finally:
        db.close()


def test_resolver_binds_server_authority_not_client_tenant_input(pg) -> None:
    """H-04: the trust boundary below the gateway. A real Starlette request
    whose X-Tenant-Id, other tenant headers and tenant_id query name tenant B
    reaches the canonical resolver with server-side authority for tenant A
    (as on the gateway's deferred platform-admin path, where the header is
    not refused before the handler). The session must be bound to A, and
    after a commit it must see A's rows only."""
    from types import SimpleNamespace as NS

    from starlette.requests import Request

    from api.db import get_sessionmaker
    from api.field_assessment import _resolve_caller_tenant

    released_engagement(pg, "A")
    released_engagement(pg, "B")
    a, b = pg.tenants["A"], pg.tenants["B"]
    db = get_sessionmaker()()
    try:
        req = Request(
            {
                "type": "http",
                "method": "PATCH",
                "path": "/field-assessment/engagements/x",
                "query_string": f"tenant_id={b}".encode(),
                "headers": [
                    (b"x-tenant-id", b.encode()),
                    (b"x-fg-tenant", b.encode()),
                    (b"x-tenant", b.encode()),
                ],
            }
        )
        req.state.tenant_id = a
        req.state.auth = NS(tenant_id=a)
        req.state.db_session = db
        assert req.headers["x-tenant-id"] == b and req.query_params["tenant_id"] == b
        assert _resolve_caller_tenant(req, NS(tenant_id=a)) == a  # type: ignore[arg-type]
        assert db.info["fg_tenant_id"] == a
        db.commit()
        assert _visible_tenants(db) == [a]
        db.rollback()
        assert _visible_tenants(db) == [a]
    finally:
        db.close()


# --------------------------------------------------------------------------
# Synthetic seeding (owner connection; explicitly identified setup)
# --------------------------------------------------------------------------


def _seed_ai_risk(pg: SimpleNamespace, tenant: str, eid: str) -> str:
    """One synthetic AI risk record through the ORM (its defaults fill the
    review/governance columns), on the owner connection."""
    from sqlalchemy.orm import Session

    from api.db_models_external_ai_risk import FaExternalAiRiskRecord

    rid = uuid.uuid4().hex
    now = "2026-12-05T00:00:00Z"
    with Session(pg.su) as db:
        db.add(
            FaExternalAiRiskRecord(
                id=rid,
                tenant_id=tenant,
                engagement_id=eid,
                tool_name="Synthetic AI",
                vendor="Synthetic Vendor",
                risk_score="medium",
                risk_reason="synthetic",
                risk_category="data_access",
                recommended_action="review",
                created_at=now,
                updated_at=now,
            )
        )
        db.commit()
    return rid
