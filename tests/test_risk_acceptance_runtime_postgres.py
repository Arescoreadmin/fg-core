"""FG-RISK-ACCEPTANCE-PG-BIND-001 — risk-acceptance authority on PostgreSQL.

Same production identity split as FG-OFFER-A-RLS-001: FG_DB_URL is a fresh
LOGIN role that is NOSUPERUSER, NOBYPASSRLS, NOINHERIT and owns nothing;
FG_DB_MIGRATION_URL owns the schema and api.db.init_db applies every
migration (through 0213) there. The full FastAPI app runs on the runtime role
with canonical API keys; committed rows are read back through the owner.

On the #949 main the risk-acceptance router (api/risk_acceptance.py) and the
risk-governance router (api/risk_governance.py) opened tenant-unbound
sessions. Their own tables then carried no RLS (0213 adds it:
FG-RISK-ACCEPTANCE-RLS-001), but each operation also touches force-RLS
authorities that fail closed without app.tenant_id:

  POST /risk-acceptances            reads fa_engagements / fa_normalized_findings
                                    (ownership checks) -> 422 for a legitimate
                                    same-tenant engagement
  transitions with a notify target  write notifications                -> 500
  approvals / reviews / escalations write governance_timeline_events   -> 500

Every legitimate operation here has a positive control (rows exist, are
returned and are audited); every foreign or unknown reference is a
non-disclosing 404/422 with no durable effect.

Engagement and finding rows are controlled prerequisites (seeded through the
canonical api.db.tenant_session); every risk acceptance is created and moved
through its lifecycle over real HTTP.

Skips without FG_DB_URL (PostgreSQL); fails when FG_EXPECT_PG_MAJOR is set.
All tenants, keys and rows are synthetic.
"""

from __future__ import annotations

import contextlib
import threading
import uuid
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any
from unittest.mock import patch

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.engine import Engine, make_url

FUTURE = "2099-01-01T00:00:00+00:00"


def _pg_url() -> str:
    from tests.test_rls_fail_closed_postgres import _db_url

    return _db_url()


@dataclass
class R:
    owner: Engine
    client: Any
    tenants: dict[str, str]
    keys: dict[str, str]
    role: str
    revocable: str

    def call(self, method: str, path: str, who: str | None, **kw):
        headers = dict(kw.pop("headers", {}))
        if who is not None:
            headers["X-API-Key"] = self.keys[who]
        return self.client.request(method, path, headers=headers, **kw)

    def rows(self, sql: str, **params: Any) -> list[Any]:
        with self.owner.connect() as conn:
            return list(conn.execute(text(sql), params).fetchall())

    def count(self, table: str, who: str, **where: Any) -> int:
        q = f"SELECT count(*) FROM {table} WHERE tenant_id = :t"
        for k in where:
            q += f" AND {k} = :{k}"
        return int(self.rows(q, t=self.tenants[who], **where)[0][0])

    def events(self, ra_id: str) -> list[str]:
        return [
            e
            for (e,) in self.rows(
                "SELECT event_type FROM risk_acceptance_audits"
                " WHERE risk_acceptance_id = :i ORDER BY event_at, id",
                i=ra_id,
            )
        ]


@pytest.fixture(scope="module")
def r() -> Iterator[R]:
    su = create_engine(_pg_url(), future=True)
    from tests.test_rls_fail_closed_postgres import assert_expected_pg_major

    assert_expected_pg_major(su)
    role, password = f"fg_app_ra_{uuid.uuid4().hex[:8]}", uuid.uuid4().hex
    with su.begin() as conn:
        conn.execute(
            text(
                f"CREATE ROLE {role} LOGIN PASSWORD '{password}' NOSUPERUSER"
                " NOBYPASSRLS NOCREATEDB NOCREATEROLE NOINHERIT"
            )
        )
    runtime_url = (
        make_url(su.url.render_as_string(hide_password=False))
        .set(username=role, password=password)
        .render_as_string(hide_password=False)
    )
    mp = pytest.MonkeyPatch()
    mp.setenv("FG_ENV", "test")
    mp.setenv("FG_DB_BACKEND", "postgres")
    mp.setenv("FG_AUTH_ENABLED", "1")
    mp.setenv("FG_API_KEY", "")
    mp.setenv("FG_DB_URL", runtime_url)
    mp.setenv("FG_DB_MIGRATION_URL", su.url.render_as_string(hide_password=False))
    mp.setenv("FG_KEY_PEPPER", f"synthetic-test-pepper-{uuid.uuid4().hex}")
    mp.setenv("FG_AUTH0_DOMAIN", "test.auth0.com")
    from api.db import init_db, reset_engine_cache

    reset_engine_cache()
    try:
        init_db()
        tenants = {w: f"syn-ra-{w.lower()}-{uuid.uuid4().hex[:8]}" for w in "AB"}
        with su.begin() as conn:
            for t in tenants.values():
                conn.execute(
                    text(
                        "INSERT INTO tenants (tenant_id, display_name, lifecycle_state)"
                        " VALUES (:t, :dn, 'active') ON CONFLICT DO NOTHING"
                    ),
                    {"t": t, "dn": f"Synthetic {t}"},
                )
        from fastapi.testclient import TestClient

        from api.auth_scopes import mint_key
        from api.main import build_app

        from api.credential_authority import issue_credential
        from api.db import get_engine

        keys: dict[str, str] = {}
        for w, t in tenants.items():
            keys[w] = mint_key("governance:read", "governance:write", tenant_id=t)
            keys[f"{w}-read"] = mint_key("governance:read", tenant_id=t)
        revocable = issue_credential(
            get_engine(),
            tenant_id=tenants["A"],
            credential_type="tenant_api_key",
            credential_slot=f"test-key:revocable:{uuid.uuid4()}",
            scopes=["governance:read", "governance:write"],
        )
        assert revocable.plaintext_secret is not None
        keys["A-revoked"] = revocable.plaintext_secret
        client = TestClient(build_app(auth_enabled=True), raise_server_exceptions=False)
        yield R(su, client, tenants, keys, role, revocable.record.credential_id)
    finally:
        reset_engine_cache()
        mp.undo()
        reset_engine_cache()
        with su.begin() as conn:
            conn.execute(text(f"DROP OWNED BY {role}"))
            conn.execute(text(f"DROP ROLE {role}"))
        su.dispose()


# ─────────────────────────────────────────────────────────────────────────────
# Prerequisites and helpers
# ─────────────────────────────────────────────────────────────────────────────


def _finding(r: R, who: str, engagement_id: str | None = None) -> tuple[str, str]:
    """Controlled prerequisite: an engagement (or an existing one) and a finding
    for tenant *who*, written through the canonical tenant_session."""
    from api.db import tenant_session
    from api.db_models_field_assessment import FaEngagement, FaNormalizedFinding

    now = "2026-11-30T00:00:00+00:00"
    eid, fid = engagement_id or uuid.uuid4().hex, uuid.uuid4().hex
    with tenant_session(r.tenants[who]) as db:
        if engagement_id is None:
            db.add(
                FaEngagement(
                    id=eid,
                    tenant_id=r.tenants[who],
                    client_name="Syn Co",
                    assessor_id="syn",
                    assessment_type="security",
                    status="in_progress",
                    engagement_metadata={},
                    created_at=now,
                    updated_at=now,
                )
            )
            db.flush()
        db.add(
            FaNormalizedFinding(
                id=fid,
                tenant_id=r.tenants[who],
                engagement_id=eid,
                finding_type="vulnerability",
                findings_hash=uuid.uuid4().hex,
                severity="high",
                status="open",
                title="Syn finding",
                description="Synthetic.",
                source_attribution="scanner",
                created_at=now,
                updated_at=now,
            )
        )
        db.commit()
    return eid, fid


def _body(eid: str, fid: str, **over: Any) -> dict[str, Any]:
    body: dict[str, Any] = {
        "finding_id": fid,
        "assessment_id": eid,
        "title": "Syn accepted risk",
        "business_justification": "Synthetic justification.",
        "risk_rationale": "Synthetic rationale.",
        "accepted_by": "ciso@example.com",
        "approval_authority": "ciso",
        "inherent_risk": "high",
        "residual_risk": "medium",
        "compensating_controls": [
            {"type": "network", "description": "Synthetic segmentation."}
        ],
    }
    body.update(over)
    return body


def create_risk(r: R, who: str, **over: Any) -> dict[str, Any]:
    """Create a risk acceptance for *who* through POST /risk-acceptances."""
    eid, fid = _finding(r, who)
    resp = r.call("POST", "/risk-acceptances", who, json=_body(eid, fid, **over))
    assert resp.status_code == 201, resp.text
    return resp.json()


def move(r: R, who: str, ra_id: str, target: str, **kw: Any):
    body = {"target_status": target, "reason": f"Synthetic {target}."}
    body.update(kw.pop("body", {}))
    return r.call(
        "POST", f"/risk-acceptances/{ra_id}/transitions", who, json=body, **kw
    )


# ─────────────────────────────────────────────────────────────────────────────
# Environment
# ─────────────────────────────────────────────────────────────────────────────


def test_runtime_role_is_the_production_shape(r: R) -> None:
    (su, bypass, inherit, owns, members) = r.rows(
        "SELECT rolsuper, rolbypassrls, rolinherit,"
        " (SELECT count(*) FROM pg_class WHERE relowner = x.oid),"
        " (SELECT count(*) FROM pg_auth_members WHERE member = x.oid)"
        " FROM pg_roles x WHERE rolname = :r",
        r=r.role,
    )[0]
    assert (su, bypass, inherit, owns, members) == (False, False, False, 0, 0)
    from api.db import get_engine

    assert get_engine().url.username == r.role


def test_parent_authorities_are_forced_rls_and_unbound_reads_see_nothing(
    r: R,
) -> None:
    """Root cause, stated as a property: the ownership checks run against
    force-RLS tables, so a session without app.tenant_id cannot see an
    engagement that exists, and the bound session can."""
    eid, fid = _finding(r, "A")
    forced = dict(
        r.rows(
            "SELECT relname, relforcerowsecurity FROM pg_class WHERE relname = ANY(:t)"
            " AND relkind = 'r'",
            t=[
                "fa_engagements",
                "fa_normalized_findings",
                "notifications",
                "governance_timeline_events",
            ],
        )
    )
    assert forced == {
        "fa_engagements": True,
        "fa_normalized_findings": True,
        "notifications": True,
        "governance_timeline_events": True,
    }
    from sqlalchemy.orm import Session

    from api.db import get_engine, tenant_session

    q = text("SELECT count(*) FROM fa_engagements WHERE id = :i")
    with Session(get_engine()) as db:
        assert db.execute(q, {"i": eid}).scalar() == 0
    with tenant_session(r.tenants["A"]) as db:
        assert db.execute(q, {"i": eid}).scalar() == 1
    with tenant_session(r.tenants["B"]) as db:
        assert db.execute(q, {"i": eid}).scalar() == 0


def test_lifecycle_runs_on_the_0213_protected_schema(r: R) -> None:
    """FG-RISK-ACCEPTANCE-RLS-001: every HTTP proof in this module runs with
    the seven risk-governance tables under ENABLE + FORCE RLS and the
    fail-closed policy pair (migration 0213), and an unbound session of the
    runtime role sees none of their rows once they exist."""
    from tools.ci.check_core_rls import RISK_ACCEPTANCE_REPAIRED_TABLES

    tables = sorted(RISK_ACCEPTANCE_REPAIRED_TABLES)
    rows = r.rows(
        "SELECT c.relname, c.relrowsecurity, c.relforcerowsecurity,"
        " (SELECT count(*) FROM pg_policy p WHERE p.polrelid = c.oid)"
        " FROM pg_class c WHERE c.relname = ANY(:t) AND c.relkind = 'r'",
        t=tables,
    )
    assert sorted(tuple(x) for x in rows) == [(t, True, True, 2) for t in tables]
    assert (
        r.rows("SELECT count(*) FROM schema_migrations WHERE version = '0213'")[0][0]
        == 1
    )
    rid = create_risk(r, "A")["id"]
    from sqlalchemy.orm import Session

    from api.db import get_engine

    with Session(get_engine()) as db:  # the runtime role, never bound
        for t in tables:
            assert db.execute(text(f"SELECT count(*) FROM {t}")).scalar() == 0, t
    assert r.count("risk_acceptances", "A", id=rid) == 1  # positive control


def test_binding_refuses_missing_blank_and_second_tenants(r: R) -> None:
    """The canonical binding fails closed: no session runs for an empty or
    blank tenant, a session never changes tenant, and the binding survives
    commit and rollback within the session (transaction-local, re-applied)."""
    from api.db import bind_tenant_session, tenant_session

    for bad in ("", "   "):
        with pytest.raises(RuntimeError, match="tenant_id required"):
            with tenant_session(bad):
                pass
    q = text("SELECT current_setting('app.tenant_id', true)")
    with tenant_session(r.tenants["A"]) as db:
        assert db.execute(q).scalar() == r.tenants["A"]
        db.commit()
        assert db.execute(q).scalar() == r.tenants["A"]
        db.rollback()
        assert db.execute(q).scalar() == r.tenants["A"]
        with pytest.raises(RuntimeError, match="another tenant"):
            bind_tenant_session(db, r.tenants["B"])
        assert db.execute(q).scalar() == r.tenants["A"]


# ─────────────────────────────────────────────────────────────────────────────
# Creation, retrieval, listing (both tenants)
# ─────────────────────────────────────────────────────────────────────────────


def test_create_retrieve_and_list_over_http_for_both_tenants(r: R) -> None:
    made = {w: create_risk(r, w, title=f"Syn risk {w}") for w in "AB"}
    for w, ra in made.items():
        assert ra["tenant_id"] == r.tenants[w]
        assert ra["status"] == "draft"
        assert ra["accepted_at"] is None
        got = r.call("GET", f"/risk-acceptances/{ra['id']}", w)
        assert got.status_code == 200 and got.json() == ra
        listed = r.call("GET", "/risk-acceptances", w).json()
        ids = {x["id"] for x in listed["items"]}
        assert ra["id"] in ids
        assert {x["tenant_id"] for x in listed["items"]} == {r.tenants[w]}
        # durable row in the right tenant, exactly one RISK_CREATED audit
        assert r.count("risk_acceptances", w, id=ra["id"]) == 1
        assert r.events(ra["id"]) == ["risk_created"]
        (actor, tenant) = r.rows(
            "SELECT actor, tenant_id FROM risk_acceptance_audits"
            " WHERE risk_acceptance_id = :i",
            i=ra["id"],
        )[0]
        assert tenant == r.tenants[w]
        # attributed to the canonical ActorContext subject, never "unknown",
        # never the secret (service keys: the public key prefix)
        assert actor and actor != "unknown"
        assert r.keys[w].rsplit(".", 1)[-1] not in actor
        audit = r.call("GET", f"/risk-acceptances/{ra['id']}/audit", w).json()
        assert [a["event_type"] for a in audit["items"]] == ["risk_created"]
    # cross-tenant listing never leaks, positive controls on both sides
    for w, other in (("A", "B"), ("B", "A")):
        ids = {x["id"] for x in r.call("GET", "/risk-acceptances", w).json()["items"]}
        assert made[other]["id"] not in ids and made[w]["id"] in ids


def test_list_filters_and_pagination_are_tenant_scoped(r: R) -> None:
    ra = create_risk(r, "A")
    for params in (
        {"assessment_id": ra["assessment_id"]},
        {"finding_id": ra["finding_id"]},
        {"status": "draft", "finding_id": ra["finding_id"]},
    ):
        own = r.call("GET", "/risk-acceptances", "A", params=params).json()
        assert [x["id"] for x in own["items"]] == [ra["id"]], params
        # tenant B filtering by tenant A identifiers sees nothing
        foreign = r.call("GET", "/risk-acceptances", "B", params=params).json()
        assert foreign["items"] == [] and foreign["total"] == 0, params
    page = r.call("GET", "/risk-acceptances", "A", params={"limit": 1}).json()
    assert len(page["items"]) == 1 and page["total"] >= 2
    assert (
        r.call("GET", "/risk-acceptances", "A", params={"limit": 501}).status_code
        == 422
    )


# ─────────────────────────────────────────────────────────────────────────────
# Lifecycle
# ─────────────────────────────────────────────────────────────────────────────


def test_full_lifecycle_over_http_with_exact_audit_trail(r: R) -> None:
    ra = create_risk(r, "A")
    rid = ra["id"]
    allowed = r.call("GET", f"/risk-acceptances/{rid}/transitions", "A").json()
    assert allowed["current_status"] == "draft"
    assert sorted(allowed["allowed"]) == ["pending_approval", "revoked"]

    # ACTIVE is unreachable from DRAFT, and needs expires_at once APPROVED
    bad = move(r, "A", rid, "active")
    assert bad.status_code == 422
    assert move(r, "A", rid, "pending_approval").status_code == 200
    assert move(r, "A", rid, "approved").status_code == 200
    no_expiry = move(r, "A", rid, "active")
    assert no_expiry.status_code == 422, no_expiry.text
    upd = r.call(
        "PATCH",
        f"/risk-acceptances/{rid}",
        "A",
        json={"expires_at": FUTURE, "title": "Syn risk (renamed)"},
    )
    assert upd.status_code == 200, upd.text
    act = move(r, "A", rid, "active")
    assert act.status_code == 200, act.text
    assert act.json()["status"] == "active" and act.json()["accepted_at"]
    rev = move(r, "A", rid, "revoked", params={"notify_recipient": "ciso@example.com"})
    assert rev.status_code == 200, rev.text
    assert rev.json()["status"] == "revoked"
    # terminal: nothing further, and the denial leaves no trace
    before = r.events(rid)
    for target in ("active", "approved", "expired"):
        assert move(r, "A", rid, target).status_code == 422
    assert (
        r.events(rid)
        == before
        == [
            "risk_created",
            "risk_submitted",
            "risk_approved",
            "risk_updated",
            "risk_activated",
            "risk_revoked",
        ]
    )
    assert r.rows("SELECT status FROM risk_acceptances WHERE id = :i", i=rid) == [
        ("revoked",)
    ]
    # the revocation notification landed in tenant A (force-RLS notifications)
    assert r.count("notifications", "A", task_id=rid) == 1
    assert r.count("notifications", "B", task_id=rid) == 0
    assert (
        r.call("GET", f"/risk-acceptances/{rid}/transitions", "A").json()["allowed"]
        == []
    )


def test_rejection_expiry_and_notifications_over_http(r: R) -> None:
    rej = create_risk(r, "A")["id"]
    for t in ("pending_approval", "rejected"):
        resp = move(r, "A", rej, t, params={"notify_recipient": "risk@example.com"})
        assert resp.status_code == 200, resp.text
    assert r.events(rej) == ["risk_created", "risk_submitted", "risk_rejected"]
    assert r.count("notifications", "A", task_id=rej) == 2

    exp = create_risk(r, "B", expires_at=FUTURE)["id"]
    for t in ("pending_approval", "approved", "active", "expired"):
        resp = move(r, "B", exp, t, params={"notify_recipient": "risk@example.com"})
        assert resp.status_code == 200, (t, resp.text)
    assert r.events(exp)[-1] == "risk_expired"
    assert r.count("notifications", "B", task_id=exp) == 3
    assert r.count("notifications", "A", task_id=exp) == 0


def test_unauthorized_and_invalid_transitions_fail_closed(r: R) -> None:
    rid = create_risk(r, "A")["id"]
    # schema rejects unknown states and extra fields
    assert move(r, "A", rid, "bogus").status_code == 422
    assert (
        r.call(
            "POST",
            f"/risk-acceptances/{rid}/transitions",
            "A",
            json={"target_status": "pending_approval", "status": "active"},
        ).status_code
        == 422
    )
    # read-only key, foreign tenant, no key: no transition
    assert move(r, "A-read", rid, "pending_approval").status_code == 403
    assert move(r, "B", rid, "pending_approval").status_code == 404
    assert (
        r.client.post(
            f"/risk-acceptances/{rid}/transitions",
            json={"target_status": "pending_approval"},
        ).status_code
        == 401
    )
    assert r.rows("SELECT status FROM risk_acceptances WHERE id = :i", i=rid) == [
        ("draft",)
    ]
    assert r.events(rid) == ["risk_created"]


# ─────────────────────────────────────────────────────────────────────────────
# Parent ownership and non-disclosure
# ─────────────────────────────────────────────────────────────────────────────


def test_parent_ownership_is_enforced_without_disclosure(r: R) -> None:
    a_eid, a_fid = _finding(r, "A")
    b_eid, b_fid = _finding(r, "B")
    a_other_eid, a_other_fid = _finding(r, "A")
    before = r.count("risk_acceptances", "A")
    audits_before = r.rows("SELECT count(*) FROM risk_acceptance_audits")[0][0]
    cases = {
        "foreign engagement + foreign finding": (b_eid, b_fid),
        "own engagement + foreign finding": (a_eid, b_fid),
        "foreign engagement + own finding": (b_eid, a_fid),
        "own engagement + finding of another own engagement": (a_eid, a_other_fid),
        "unknown engagement": (uuid.uuid4().hex, a_fid),
        "unknown finding": (a_eid, uuid.uuid4().hex),
    }
    details = {}
    for label, (eid, fid) in cases.items():
        resp = r.call("POST", "/risk-acceptances", "A", json=_body(eid, fid))
        assert resp.status_code == 422, (label, resp.status_code, resp.text)
        # nothing about the foreign object (no tenant id, no engagement id)
        assert r.tenants["B"] not in resp.text, label
        details[label] = resp.json()["detail"].replace(eid, "<e>").replace(fid, "<f>")
    # the canonical error contract names the failing reference: an engagement
    # that is not the caller's is refused by the engagement check itself
    assert details["unknown engagement"].startswith("assessment_id=")
    assert details["foreign engagement + own finding"].startswith("assessment_id=")
    assert details["unknown finding"].startswith("finding_id=")
    # a foreign engagement is indistinguishable from an unknown one
    assert (
        details["foreign engagement + foreign finding"] == details["unknown engagement"]
    )
    assert details["own engagement + foreign finding"] == details["unknown finding"]
    # malformed identifiers are rejected by the contract
    too_long = "x" * 65
    for eid, fid in ((too_long, a_fid), (a_eid, too_long), ("", a_fid)):
        assert (
            r.call("POST", "/risk-acceptances", "A", json=_body(eid, fid)).status_code
            == 422
        )
    assert r.count("risk_acceptances", "A") == before
    assert r.rows("SELECT count(*) FROM risk_acceptance_audits")[0][0] == audits_before
    # the legitimate pair still works (positive control in the same test)
    assert (
        r.call(
            "POST", "/risk-acceptances", "A", json=_body(a_other_eid, a_other_fid)
        ).status_code
        == 201
    )


def test_foreign_tenant_cannot_read_or_mutate(r: R) -> None:
    ra = create_risk(r, "A", expires_at=FUTURE)
    rid = ra["id"]
    snapshot = r.rows("SELECT * FROM risk_acceptances WHERE id = :i", i=rid)
    for method, path, body in (
        ("GET", f"/risk-acceptances/{rid}", None),
        ("GET", f"/risk-acceptances/{rid}/audit", None),
        ("GET", f"/risk-acceptances/{rid}/transitions", None),
        ("PATCH", f"/risk-acceptances/{rid}", {"title": "hijack"}),
        ("POST", f"/risk-acceptances/{rid}/transitions", {"target_status": "revoked"}),
        ("GET", f"/risk-acceptances/{rid}/approvals", None),
        ("POST", f"/risk-acceptances/{rid}/approvals", {"approver_name": "x"}),
        ("GET", f"/risk-acceptances/{rid}/reviews", None),
        ("POST", f"/risk-acceptances/{rid}/reviews", {"review_due_at": FUTURE}),
    ):
        kw = {"json": body} if body is not None else {}
        resp = r.call(method, path, "B", **kw)
        assert resp.status_code == 404, (method, path, resp.status_code, resp.text)
        ghost = uuid.uuid4().hex
        unknown = r.call(method, path.replace(rid, ghost), "B", **kw)
        assert unknown.status_code == 404, (method, path, unknown.text)
        # a foreign record is indistinguishable from one that does not exist
        assert resp.json()["detail"].replace(rid, "<id>") == unknown.json()[
            "detail"
        ].replace(ghost, "<id>"), (method, path)
    assert r.rows("SELECT * FROM risk_acceptances WHERE id = :i", i=rid) == snapshot
    assert r.events(rid) == ["risk_created"]
    assert r.count("risk_acceptance_approvals", "B") == 0
    assert r.count("risk_reviews", "B") == 0


def test_forged_tenant_header_and_body_are_ignored(r: R) -> None:
    eid, fid = _finding(r, "A")
    forged = r.call(
        "POST",
        "/risk-acceptances",
        "A",
        json=_body(eid, fid),
        headers={"X-Tenant-Id": r.tenants["B"]},
    )
    # the request either succeeds for the authenticated tenant or is refused;
    # it never lands in tenant B
    assert forged.status_code in (201, 400, 403), forged.text
    if forged.status_code == 201:
        assert forged.json()["tenant_id"] == r.tenants["A"]
    assert r.count("risk_acceptances", "B", finding_id=fid) == 0
    body = _body(eid, fid, tenant_id=r.tenants["B"])
    assert r.call("POST", "/risk-acceptances", "A", json=body).status_code == 422
    # tenant B naming tenant A in a header still cannot see A's records
    rid = create_risk(r, "A")["id"]
    peek = r.call(
        "GET",
        f"/risk-acceptances/{rid}",
        "B",
        headers={"X-Tenant-Id": r.tenants["A"]},
    )
    assert peek.status_code in (400, 403, 404)


def test_authentication_and_scope_are_required(r: R) -> None:
    eid, fid = _finding(r, "A")
    body = _body(eid, fid)
    before = r.count("risk_acceptances", "A")
    assert r.client.post("/risk-acceptances", json=body).status_code == 401
    assert (
        r.client.post(
            "/risk-acceptances", json=body, headers={"X-API-Key": "fgk.bogus.key"}
        ).status_code
        == 401
    )
    assert r.call("POST", "/risk-acceptances", "A-read", json=body).status_code == 403
    assert r.call("GET", "/risk-acceptances", "A-read").status_code == 200
    from api.credential_authority import revoke_credential
    from api.db import get_engine

    assert r.call("GET", "/risk-acceptances", "A-revoked").status_code == 200
    revoke_credential(
        get_engine(),
        credential_id=r.revocable,
        tenant_id=r.tenants["A"],
        actor_id="syn-test",
        reason="synthetic revocation",
    )
    assert (
        r.call("POST", "/risk-acceptances", "A-revoked", json=body).status_code == 401
    )
    assert r.call("GET", "/risk-acceptances", "A-revoked").status_code == 401
    assert r.count("risk_acceptances", "A") == before


# ─────────────────────────────────────────────────────────────────────────────
# Audit atomicity and transaction safety
# ─────────────────────────────────────────────────────────────────────────────


def test_mandatory_audit_failure_prevents_the_business_commit(
    r: R, monkeypatch: pytest.MonkeyPatch
) -> None:
    import services.risk_acceptance.engine as ra_engine

    eid, fid = _finding(r, "A")
    rid = create_risk(r, "A")["id"]

    def _boom(*_a: Any, **_k: Any) -> None:
        raise RuntimeError("synthetic audit persistence failure")

    monkeypatch.setattr(ra_engine, "insert_audit_event", _boom)
    before = r.count("risk_acceptances", "A")
    assert (
        r.call("POST", "/risk-acceptances", "A", json=_body(eid, fid)).status_code
        == 500
    )
    assert move(r, "A", rid, "pending_approval").status_code == 500
    assert (
        r.call(
            "PATCH", f"/risk-acceptances/{rid}", "A", json={"title": "x"}
        ).status_code
        == 500
    )
    monkeypatch.undo()
    assert r.count("risk_acceptances", "A") == before
    assert r.rows(
        "SELECT status, title FROM risk_acceptances WHERE id = :i", i=rid
    ) == [("draft", "Syn accepted risk")]
    assert r.events(rid) == ["risk_created"]
    # the next request on the pool is healthy and bound correctly
    assert move(r, "A", rid, "pending_approval").status_code == 200


def test_pool_reuse_alternating_tenants_never_leaks_context(r: R) -> None:
    from api.db import get_engine

    made: dict[str, list[str]] = {"A": [], "B": []}
    for i in range(6):
        w = "AB"[i % 2]
        made[w].append(create_risk(r, w)["id"])
        other = "BA"[i % 2]
        for rid in made[other]:
            assert r.call("GET", f"/risk-acceptances/{rid}", w).status_code == 404
        assert {
            x["tenant_id"]
            for x in r.call("GET", "/risk-acceptances", w).json()["items"]
        } == {r.tenants[w]}
    # a connection checked back into the pool carries no tenant
    with get_engine().connect() as conn:
        leftover = conn.execute(
            text("SELECT current_setting('app.tenant_id', true)")
        ).scalar()
    assert leftover in (None, "")


def test_concurrent_tenants_stay_isolated(r: R) -> None:
    prereq = {w: [_finding(r, w) for _ in range(4)] for w in "AB"}
    barrier = threading.Barrier(8, timeout=30)
    out: list[tuple[str, int, str]] = []
    lock = threading.Lock()

    def worker(w: str, eid: str, fid: str) -> None:
        barrier.wait()
        resp = r.call("POST", "/risk-acceptances", w, json=_body(eid, fid))
        with lock:
            out.append((w, resp.status_code, resp.json().get("tenant_id", "")))

    threads = [
        threading.Thread(target=worker, args=(w, e, f))
        for w in "AB"
        for e, f in prereq[w]
    ]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=60)
    assert sorted(out) == sorted((w, 201, r.tenants[w]) for w in "AB" for _ in range(4))
    for w in "AB":
        fids = [f for _, f in prereq[w]]
        assert (
            r.rows(
                "SELECT count(*) FROM risk_acceptances WHERE finding_id = ANY(:f)"
                " AND tenant_id = :t",
                f=fids,
                t=r.tenants[w],
            )[0][0]
            == 4
        )


def test_concurrent_identical_transitions_follow_existing_semantics(r: R) -> None:
    """The state machine reads then writes without a row lock (existing
    contract). Concurrent identical submissions must never corrupt state:
    the row ends PENDING_APPROVAL and every success is audited."""
    rid = create_risk(r, "A")["id"]
    barrier = threading.Barrier(4, timeout=30)
    codes: list[int] = []
    lock = threading.Lock()

    def worker() -> None:
        barrier.wait()
        code = move(r, "A", rid, "pending_approval").status_code
        with lock:
            codes.append(code)

    threads = [threading.Thread(target=worker) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=60)
    assert set(codes) <= {200, 422} and 200 in codes, codes
    assert r.rows("SELECT status FROM risk_acceptances WHERE id = :i", i=rid) == [
        ("pending_approval",)
    ]
    assert r.events(rid).count("risk_submitted") == codes.count(200)


# ─────────────────────────────────────────────────────────────────────────────
# Risk governance (approvals, reviews, escalations, policies, dashboard)
# ─────────────────────────────────────────────────────────────────────────────


def test_governance_approvals_and_reviews_over_http(r: R) -> None:
    rid = create_risk(r, "A", expires_at=FUTURE)["id"]
    ap = r.call(
        "POST",
        f"/risk-acceptances/{rid}/approvals",
        "A",
        json={"approver_name": "Syn CISO", "approver_role": "CISO"},
        params={"notify_recipient": "ciso@example.com"},
    )
    assert ap.status_code == 201, ap.text
    aid = ap.json()["id"]
    assert [
        x["id"]
        for x in r.call("GET", f"/risk-acceptances/{rid}/approvals", "A").json()[
            "items"
        ]
    ] == [aid]
    assert (
        r.call("GET", f"/risk-acceptances/{rid}/approvals/{aid}", "A").status_code
        == 200
    )
    dec = r.call(
        "POST",
        f"/risk-acceptances/{rid}/approvals/{aid}/decision",
        "A",
        json={"decision": "approved", "comments": "Synthetic approval."},
    )
    assert dec.status_code == 200, dec.text
    assert dec.json()["status"] == "approved"
    trail = r.call("GET", f"/risk-acceptances/{rid}/approvals/{aid}/audit", "A").json()[
        "items"
    ]
    assert [a["event_type"] for a in trail] == [
        "approval_requested",
        "approval_granted",
    ]
    rv = r.call(
        "POST",
        f"/risk-acceptances/{rid}/reviews",
        "A",
        json={"review_due_at": FUTURE, "reviewer": "auditor@example.com"},
    )
    assert rv.status_code == 201, rv.text
    vid = rv.json()["id"]
    done = r.call(
        "POST",
        f"/risk-acceptances/{rid}/reviews/{vid}/complete",
        "A",
        json={"status": "completed", "outcome": "continue"},
    )
    assert done.status_code == 200, done.text
    assert r.call("GET", f"/risk-acceptances/{rid}/reviews/{vid}", "A").json()[
        "status"
    ] == ("completed")
    esc = r.call(
        "POST",
        f"/risk-acceptances/{rid}/escalations",
        "A",
        params={"trigger": "missed_review", "level": "warning"},
    )
    assert esc.status_code == 201, esc.text
    assert [
        x["id"]
        for x in r.call("GET", f"/risk-acceptances/{rid}/escalations", "A").json()[
            "items"
        ]
    ] == [esc.json()["id"]]
    for path in ("/risk-governance/policies", "/risk-governance/dashboard"):
        assert r.call("GET", path, "A").status_code == 200, path
    for path in (
        "/risk-governance/maintenance/expire-approvals",
        "/risk-governance/maintenance/mark-overdue-reviews",
    ):
        assert r.call("POST", path, "A").status_code == 200, path
    # durable, attributed, tenant A only (timeline + notifications are force-RLS)
    for table in (
        "risk_acceptance_approvals",
        "risk_acceptance_approval_audits",
        "risk_reviews",
        "risk_governance_escalations",
    ):
        assert r.count(table, "A", risk_acceptance_id=rid) >= 1, table
        assert r.count(table, "B", risk_acceptance_id=rid) == 0, table
    assert r.count("governance_timeline_events", "A", source_id=rid) >= 3
    assert r.count("governance_timeline_events", "B", source_id=rid) == 0
    assert r.count("notifications", "A", task_id=rid) >= 1
    # tenant B cannot decide or complete A's governance records
    for method, path, body in (
        (
            "POST",
            f"/risk-acceptances/{rid}/approvals/{aid}/decision",
            {"decision": "rejected"},
        ),
        ("GET", f"/risk-acceptances/{rid}/approvals/{aid}/audit", None),
        ("GET", f"/risk-acceptances/{rid}/escalations", None),
        (
            "POST",
            f"/risk-acceptances/{rid}/reviews/{vid}/complete",
            {"status": "waived"},
        ),
    ):
        resp = r.call(method, path, "B", **({"json": body} if body is not None else {}))
        assert resp.status_code == 404, (method, path, resp.status_code, resp.text)
    assert r.call("GET", f"/risk-acceptances/{rid}/approvals/{aid}", "A").json()[
        "status"
    ] == ("approved")


def test_governance_policies_are_tenant_scoped(r: R) -> None:
    pol = r.call(
        "POST",
        "/risk-governance/policies",
        "A",
        json={"policy_name": f"Syn policy {uuid.uuid4().hex[:6]}"},
    )
    assert pol.status_code == 201, pol.text
    pid = pol.json()["id"]
    assert r.call("GET", f"/risk-governance/policies/{pid}", "A").status_code == 200
    assert r.call("GET", f"/risk-governance/policies/{pid}", "B").status_code == 404
    assert pid not in {
        p["id"] for p in r.call("GET", "/risk-governance/policies", "B").json()["items"]
    }
    rid = create_risk(r, "A")["id"]
    foreign = r.call(
        "POST",
        f"/risk-acceptances/{rid}/escalations",
        "B",
        params={"trigger": "missed_review", "level": "warning"},
    )
    assert foreign.status_code == 404, foreign.text
    assert r.count("risk_governance_escalations", "B") == 0


def test_dashboard_applies_risk_state_semantics(r: R) -> None:
    """Expired acceptances count as expired; only ACTIVE ones with an expiry
    inside 30 days count as upcoming; revoked/draft are neither."""
    from datetime import datetime, timedelta, timezone

    def dash() -> dict[str, Any]:
        resp = r.call("GET", "/risk-governance/dashboard", "B")
        assert resp.status_code == 200, resp.text
        assert resp.json()["tenant_id"] == r.tenants["B"]
        return resp.json()

    base = dash()
    soon = (datetime.now(timezone.utc) + timedelta(days=10)).isoformat()
    upcoming = create_risk(r, "B", expires_at=soon)["id"]
    for t in ("pending_approval", "approved", "active"):
        assert move(r, "B", upcoming, t).status_code == 200
    gone = create_risk(r, "B", expires_at=soon)["id"]
    for t in ("pending_approval", "approved", "active", "expired"):
        assert move(r, "B", gone, t).status_code == 200
    revoked = create_risk(r, "B", expires_at=soon)["id"]
    for t in ("pending_approval", "revoked"):
        assert move(r, "B", revoked, t).status_code == 200
    now = dash()
    assert now["expired_risks"] == base["expired_risks"] + 1
    assert now["upcoming_expirations_30d"] == base["upcoming_expirations_30d"] + 1


# ─────────────────────────────────────────────────────────────────────────────
# Control linkage and the governed reporting chain (Phase G)
# ─────────────────────────────────────────────────────────────────────────────


def _control(r: R, who: str) -> str:
    resp = r.call(
        "POST",
        "/controls",
        who,
        json={
            "title": "Syn compensating control",
            "description": "Synthetic control.",
            "control_type": "technical",
            "criticality": "high",
            "owner": "owner@example.com",
            "owner_email": "owner@example.com",
            "business_unit": "Infrastructure",
            "effectiveness_rating": "effective",
            "review_frequency_days": 90,
        },
    )
    assert resp.status_code == 201, resp.text
    return resp.json()["id"]


def _link(r: R, who: str, ctl: str, rid: str):
    return r.call(
        "POST",
        f"/controls/{ctl}/risk-links",
        who,
        json={"risk_acceptance_id": rid, "rationale": "Synthetic mitigation."},
    )


def test_control_links_require_an_owned_risk_acceptance(r: R) -> None:
    a_rid = create_risk(r, "A")["id"]
    b_rid = create_risk(r, "B")["id"]
    a_ctl, b_ctl = _control(r, "A"), _control(r, "B")
    assert _link(r, "A", a_ctl, a_rid).status_code == 201
    before = {w: r.count("risk_acceptance_control_links", w) for w in "AB"}
    audits = {w: r.count("control_audits", w) for w in "AB"}
    foreign = _link(r, "A", a_ctl, b_rid)  # own control, foreign acceptance
    ghost_id = uuid.uuid4().hex
    unknown = _link(r, "A", a_ctl, ghost_id)
    assert foreign.status_code == unknown.status_code == 404, foreign.text
    assert foreign.json()["detail"] == unknown.json()["detail"]
    assert r.tenants["B"] not in foreign.text and b_rid not in foreign.text
    # tenant B cannot attach tenant A's acceptance to its own control either
    assert _link(r, "B", b_ctl, a_rid).status_code == 404
    # nor reach tenant A's control
    assert _link(r, "B", a_ctl, b_rid).status_code == 404
    assert {w: r.count("risk_acceptance_control_links", w) for w in "AB"} == before
    assert {w: r.count("control_audits", w) for w in "AB"} == audits
    assert (
        r.rows(
            "SELECT count(*) FROM risk_acceptance_control_links"
            " WHERE risk_acceptance_id = ANY(:i)",
            i=[b_rid, ghost_id],
        )[0][0]
        == 0
    )


def test_governed_reporting_chain_consumes_http_lifecycle_records(r: R) -> None:
    """Engagement + finding (prerequisite) -> risk acceptance over HTTP ->
    approval -> active -> control link -> review -> governance report ->
    attestation -> verify; tenant B sees and changes nothing of it."""
    rid = create_risk(r, "A", expires_at=FUTURE)["id"]
    for t in ("pending_approval", "approved"):
        assert move(r, "A", rid, t).status_code == 200
    ap = r.call(
        "POST",
        f"/risk-acceptances/{rid}/approvals",
        "A",
        json={"approver_name": "Syn CISO", "approval_authority": "ciso"},
    )
    assert ap.status_code == 201, ap.text
    assert (
        r.call(
            "POST",
            f"/risk-acceptances/{rid}/approvals/{ap.json()['id']}/decision",
            "A",
            json={"decision": "approved"},
        ).status_code
        == 200
    )
    assert move(r, "A", rid, "active").status_code == 200
    ctl = _control(r, "A")
    assert _link(r, "A", ctl, rid).status_code == 201
    rv = r.call(
        "POST",
        f"/risk-acceptances/{rid}/reviews",
        "A",
        json={"review_due_at": FUTURE, "reviewer": "auditor@example.com"},
    )
    assert rv.status_code == 201, rv.text

    rep = r.call(
        "POST",
        "/governance-reports",
        "A",
        json={"risk_acceptance_id": rid, "generated_by": "syn@example.com"},
    )
    assert rep.status_code == 201, rep.text
    report = rep.json()
    assert report["tenant_id"] == r.tenants["A"]
    assert report["risk_acceptance_id"] == rid
    risk = report["risk_section"]
    assert (risk["id"], risk["status"], risk["expires_at"]) == (rid, "active", FUTURE)
    assert risk["accepted_at"]
    assert [a["status"] for a in report["approval_chain"]] == ["approved"]
    assert [c["id"] for c in report["compensating_controls"]] == [ctl]
    assert report["compensating_controls"][0]["rationale"] == "Synthetic mitigation."
    assert [v["id"] for v in report["review_history"]] == [rv.json()["id"]]
    assert (report["approval_count"], report["control_count"]) == (1, 1)
    assert report["review_count"] == 1
    # the timeline carries the HTTP lifecycle, attributed
    kinds = {e["event_type"] for e in report["governance_timeline"]}
    assert {"risk_created", "risk_submitted", "risk_approved", "risk_activated"} <= (
        kinds
    ), kinds
    # retrieval, manifest and verification over the same authority
    got = r.call("GET", f"/governance-reports/{report['id']}", "A")
    assert got.status_code == 200 and got.json()["report_hash"] == report["report_hash"]
    ver = r.call("POST", f"/governance-reports/{report['id']}/verify", "A", json={})
    assert ver.status_code == 200, ver.text
    assert r.count("risk_governance_report_audits", "A", report_id=report["id"]) >= 1

    # determinism: regenerating from unchanged records yields the same content hash
    again = r.call(
        "POST",
        "/governance-reports",
        "A",
        json={"risk_acceptance_id": rid, "generated_by": "syn@example.com"},
    ).json()
    assert again["report_version"] == report["report_version"] + 1
    assert again["manifest_hash"] == report["manifest_hash"]

    # tenant B: positive control exists, yet A's report and acceptance are invisible
    b_rid = create_risk(r, "B")["id"]
    b_rep = r.call(
        "POST",
        "/governance-reports",
        "B",
        json={"risk_acceptance_id": b_rid, "generated_by": "b@example.com"},
    )
    assert b_rep.status_code == 201, b_rep.text
    b_list = {
        x["id"] for x in r.call("GET", "/governance-reports", "B").json()["items"]
    }
    assert b_rep.json()["id"] in b_list and report["id"] not in b_list
    assert r.call("GET", f"/governance-reports/{report['id']}", "B").status_code == 404
    assert r.call(
        "POST",
        "/governance-reports",
        "B",
        json={"risk_acceptance_id": rid, "generated_by": "x@example.com"},
    ).status_code in (404, 422)
    assert r.count("risk_governance_reports", "B", risk_acceptance_id=rid) == 0
    # a read-only key cannot generate reports
    assert (
        r.call(
            "POST",
            "/governance-reports",
            "A-read",
            json={"risk_acceptance_id": rid, "generated_by": "x@example.com"},
        ).status_code
        == 403
    )


def test_report_reflects_revoked_and_expired_state(r: R) -> None:
    """Reporting interprets the canonical state; a revoked acceptance is
    never represented as active and carries its revocation in the timeline."""
    out = {}
    for final in ("revoked", "expired", "rejected"):
        rid = create_risk(r, "B", expires_at=FUTURE)["id"]
        path = {
            "revoked": ("pending_approval", "approved", "active", "revoked"),
            "expired": ("pending_approval", "approved", "active", "expired"),
            "rejected": ("pending_approval", "rejected"),
        }[final]
        for t in path:
            assert move(r, "B", rid, t).status_code == 200, (final, t)
        rep = r.call(
            "POST",
            "/governance-reports",
            "B",
            json={"risk_acceptance_id": rid, "generated_by": "b@example.com"},
        )
        assert rep.status_code == 201, rep.text
        out[final] = rep.json()
        assert out[final]["risk_section"]["status"] == final
        assert f"risk_{final}" in {
            e["event_type"] for e in out[final]["governance_timeline"]
        }
    assert len({o["report_hash"] for o in out.values()}) == 3


# ─────────────────────────────────────────────────────────────────────────────
# Human authority: who accepted the risk
# ─────────────────────────────────────────────────────────────────────────────


@contextlib.contextmanager
def _human(r: R, who: str, role: str) -> Iterator[tuple[str, dict[str, str]]]:
    """An Auth0 human bound to tenant *who* with *role* (canonical membership);
    yields (subject, request headers)."""
    from api.actor_context import ActorContext
    from api.db import tenant_session
    from tests.security.test_membership_versioning import _user

    sub = f"auth0|syn-{uuid.uuid4().hex[:10]}"
    with tenant_session(r.tenants[who]) as db:
        _user(
            db,
            tenant_id=r.tenants[who],
            email=f"{uuid.uuid4().hex[:8]}@example.com",
            subject=sub,
            issuer="https://test.auth0.com/",
            role=role,
            active=True,
        )
    actor = ActorContext(
        subject=sub,
        email="human@example.com",
        name="Syn Human",
        permissions=frozenset(),
        roles=[],
        auth_source="oidc_auth0",
        tenant_id=r.tenants[who],
        email_verified=True,
    )
    with patch("api.identity_providers.auth0.validate_auth0_token", return_value=actor):
        yield sub, {"Authorization": "Bearer syn-jwt", "X-API-Key": r.keys[who]}


def test_human_decisions_are_attributed_and_role_gated(r: R) -> None:
    eid, fid = _finding(r, "A")
    with _human(r, "A", "viewer") as (_, viewer):
        denied = r.client.post(
            "/risk-acceptances", json=_body(eid, fid), headers=viewer
        )
        assert denied.status_code == 403, denied.text
    assert r.count("risk_acceptances", "A", finding_id=fid) == 0
    with _human(r, "A", "compliance_reviewer") as (_, reviewer):
        # the scope layer holds on its own: a permitted human whose transport
        # key lacks governance:write is still refused
        reviewer = {**reviewer, "X-API-Key": r.keys["A-read"]}
        scoped = r.client.post(
            "/risk-acceptances", json=_body(eid, fid), headers=reviewer
        )
        assert scoped.status_code == 403, scoped.text
    assert r.count("risk_acceptances", "A", finding_id=fid) == 0
    with _human(r, "A", "compliance_reviewer") as (sub, reviewer):
        made = r.client.post(
            "/risk-acceptances", json=_body(eid, fid), headers=reviewer
        )
        assert made.status_code == 201, made.text
        rid = made.json()["id"]
        sub_resp = r.client.post(
            f"/risk-acceptances/{rid}/transitions",
            json={"target_status": "pending_approval", "reason": "Submit."},
            headers=reviewer,
        )
        assert sub_resp.status_code == 200, sub_resp.text
        ap = r.client.post(
            f"/risk-acceptances/{rid}/approvals",
            json={"approver_name": "Syn CISO"},
            headers=reviewer,
        )
        assert ap.status_code == 201, ap.text
    assert r.rows(
        "SELECT event_type, actor FROM risk_acceptance_audits"
        " WHERE risk_acceptance_id = :i ORDER BY event_at, id",
        i=rid,
    ) == [("risk_created", sub), ("risk_submitted", sub)]
    assert r.rows(
        "SELECT event_type, actor FROM risk_acceptance_approval_audits"
        " WHERE risk_acceptance_id = :i",
        i=rid,
    ) == [("approval_requested", sub)]
