"""FG-OFFER-A-RLS-001 — Offer A runtime paths on PostgreSQL, before and under 0212.

The production identity split (as in FG-FA-RLS-DRIFT-001 and later): FG_DB_URL
is a fresh LOGIN role that is NOSUPERUSER, NOBYPASSRLS, NOINHERIT and owns
nothing; FG_DB_MIGRATION_URL owns the schema and the real api.db.init_db
applies DDL (through 0212) there. The full FastAPI app runs on the runtime role
with canonical API keys; committed rows are read back through the owner
connection.

Proves, over real HTTP, that every consumer of the eleven tables 0212
protects keeps working under the fail-closed policies and isolates tenants:

  control registry (/controls...)            control_registry, control_evidence_links,
                                             control_reviews, control_audits,
                                             risk_acceptance_control_links
  governance reporting (/governance-reports) risk_governance_reports,
                                             risk_governance_attestations,
                                             risk_governance_report_audits
  governance portal (/portal/governance/...) portal_acknowledgements,
                                             governance_portal_audits
  asset candidates (/governance/candidates)  ga_asset_candidates
  orchestration dashboard / evidence coverage (raw COUNTs on control_registry)

On unchanged main the three routers opened tenant-unbound sessions; under
0212 they answered 500 on writes and silently empty reads (measured). Each
legitimate read here has a positive control (rows exist and are returned), and
every foreign-tenant attempt is a 404 or an empty list with no durable effect.

Rollout is two-staged (founder decision): Stage 1 binds the routers and must
pass on 0211 (application first, safe to deploy alone); Stage 2 adds 0212 and
the same module must pass under it.

Skips without FG_DB_URL (PostgreSQL); fails when FG_EXPECT_PG_MAJOR is set.
All tenants, keys and rows are synthetic.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.engine import Engine, make_url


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

    def call(self, method: str, path: str, who: str | None, **kw):
        headers = dict(kw.pop("headers", {}))
        if who is not None:
            headers["X-API-Key"] = self.keys[who]
        return self.client.request(method, path, headers=headers, **kw)

    def count(self, table: str, who: str, **where: Any) -> int:
        q = f"SELECT count(*) FROM {table} WHERE tenant_id = :t"
        for k in where:
            q += f" AND {k} = :{k}"
        with self.owner.connect() as conn:
            return int(
                conn.execute(text(q), {"t": self.tenants[who], **where}).scalar()
            )


@pytest.fixture(scope="module")
def r() -> Iterator[R]:
    su = create_engine(_pg_url(), future=True)
    from tests.test_rls_fail_closed_postgres import assert_expected_pg_major

    assert_expected_pg_major(su)
    role, password = f"fg_app_oa_{uuid.uuid4().hex[:8]}", uuid.uuid4().hex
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
    from api.db import init_db, reset_engine_cache

    reset_engine_cache()
    try:
        init_db()
        tenants = {w: f"syn-oart-{w.lower()}-{uuid.uuid4().hex[:8]}" for w in "AB"}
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

        keys = {
            w: mint_key("governance:read", "governance:write", tenant_id=t)
            for w, t in tenants.items()
        }
        client = TestClient(build_app(auth_enabled=True), raise_server_exceptions=False)
        yield R(su, client, tenants, keys, role)
    finally:
        reset_engine_cache()
        mp.undo()
        reset_engine_cache()
        with su.begin() as conn:
            conn.execute(text(f"DROP OWNED BY {role}"))
            conn.execute(text(f"DROP ROLE {role}"))
        su.dispose()


def test_runtime_role_is_the_production_shape(r: R) -> None:
    with r.owner.connect() as conn:
        su, bypass, owns = conn.execute(
            text(
                "SELECT rolsuper, rolbypassrls, (SELECT count(*) FROM pg_class"
                " WHERE relowner = x.oid) FROM pg_roles x WHERE rolname = :r"
            ),
            {"r": r.role},
        ).one()
    assert (su, bypass, owns) == (False, False, 0)
    from api.db import get_engine

    assert get_engine().url.username == r.role


def test_0212_is_in_force_for_the_runtime(r: R) -> None:
    """Stage 2: every one of the eleven tables is RLS-enabled, forced and
    carries exactly the fail-closed pair, and 0212 is recorded."""
    from tools.ci.check_core_rls import OFFER_A_REPAIRED_TABLES

    tables = sorted(OFFER_A_REPAIRED_TABLES)
    with r.owner.connect() as conn:
        rows = conn.execute(
            text(
                "SELECT c.relname, c.relrowsecurity, c.relforcerowsecurity,"
                " (SELECT count(*) FROM pg_policy p WHERE p.polrelid = c.oid)"
                " FROM pg_class c WHERE c.relname = ANY(:t) AND c.relkind = 'r'"
            ),
            {"t": tables},
        ).fetchall()
        applied = conn.execute(
            text("SELECT count(*) FROM schema_migrations WHERE version = '0212'")
        ).scalar()
    assert sorted(rows) == [(t, True, True, 2) for t in tables]
    assert applied == 1


# ─────────────────────────────────────────────────────────────────────────────
# Control registry
# ─────────────────────────────────────────────────────────────────────────────


def _control(r: R, who: str, title: str = "Syn firewall patching") -> dict:
    resp = r.call(
        "POST",
        "/controls",
        who,
        json={
            "title": title,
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
    return resp.json()


def test_control_registry_lifecycle_over_http(r: R) -> None:
    from api.db import reset_engine_cache

    reset_engine_cache()  # the first request on a brand-new pool
    ctl = _control(r, "A")
    cid = ctl["id"]
    assert r.count("control_registry", "A", id=cid) == 1

    listed = r.call("GET", "/controls", "A")
    assert listed.status_code == 200
    assert cid in {c["id"] for c in listed.json()["items"]}  # positive control
    assert r.call("GET", f"/controls/{cid}", "A").json()["id"] == cid
    upd = r.call("PATCH", f"/controls/{cid}", "A", json={"title": "Syn renamed"})
    assert upd.status_code == 200 and upd.json()["title"] == "Syn renamed"

    ev = r.call(
        "POST",
        f"/controls/{cid}/evidence",
        "A",
        json={
            "evidence_id": f"ev-{uuid.uuid4().hex[:8]}",
            "evidence_type": "scan_report",
            "linked_by": "ops@example.com",
        },
    )
    assert ev.status_code == 201, ev.text
    # a second control with its own evidence: each control lists only its own
    other = _control(r, "A", title="Syn second control")["id"]
    assert (
        r.call(
            "POST",
            f"/controls/{other}/evidence",
            "A",
            json={
                "evidence_id": f"ev-{uuid.uuid4().hex[:8]}",
                "evidence_type": "scan_report",
                "linked_by": "ops@example.com",
            },
        ).status_code
        == 201
    )
    own = r.call("GET", f"/controls/{cid}/evidence", "A").json()["items"]
    assert len(own) == 1 and own[0]["evidence_id"] == ev.json()["evidence_id"]
    rl = r.call(
        "POST",
        f"/controls/{cid}/risk-links",
        "A",
        json={
            "risk_acceptance_id": f"ra-{uuid.uuid4().hex[:8]}",
            "rationale": "Synthetic mitigation.",
        },
    )
    assert rl.status_code == 201, rl.text
    assert len(r.call("GET", f"/controls/{cid}/risk-links", "A").json()["items"]) == 1
    rv = r.call(
        "POST",
        f"/controls/{cid}/reviews",
        "A",
        json={
            "reviewer": "auditor@example.com",
            "review_date": "2099-06-01T00:00:00+00:00",
            "notes": "Synthetic review.",
        },
    )
    assert rv.status_code == 201, rv.text
    review_id = rv.json()["id"]
    assert len(r.call("GET", f"/controls/{cid}/reviews", "A").json()["items"]) == 1
    done = r.call(
        "POST",
        f"/controls/{cid}/reviews/{review_id}/complete",
        "A",
        json={"outcome": "passed", "notes": "ok"},
    )
    assert done.status_code in (200, 201, 422), done.text
    ver = r.call("POST", f"/controls/{cid}/verify", "A", json={})
    assert ver.status_code == 200, ver.text
    audit = r.call("GET", f"/controls/{cid}/audit", "A")
    assert audit.status_code == 200
    events = [a["event_type"] for a in audit.json()["items"]]
    # each governed change is attributed in control_audits (tenant A only)
    for expected in (
        "control_created",
        "control_updated",
        "control_evidence_linked",
        "control_verified",
    ):
        assert events.count(expected) == 1, (expected, events)
    assert {a["tenant_id"] for a in audit.json()["items"]} == {r.tenants["A"]}
    assert r.call("GET", "/controls/dashboard", "A").status_code == 200
    for sweep in ("freshness", "review-sweep"):
        assert r.call("POST", f"/controls/maintenance/{sweep}", "A").status_code == 200

    # durable rows, all in tenant A
    for table in (
        "control_registry",
        "control_evidence_links",
        "control_reviews",
        "control_audits",
        "risk_acceptance_control_links",
    ):
        assert r.count(table, "A") >= 1, table
        assert r.count(table, "B") == 0, table

    # tenant B: nothing visible, nothing writable, nothing created
    before = {t: r.count(t, "B") for t in ("control_audits", "control_evidence_links")}
    assert cid not in {c["id"] for c in r.call("GET", "/controls", "B").json()["items"]}
    for method, path, body in (
        ("GET", f"/controls/{cid}", None),
        ("PATCH", f"/controls/{cid}", {"title": "hijack"}),
        ("POST", f"/controls/{cid}/verify", {}),
        (
            "POST",
            f"/controls/{cid}/evidence",
            {
                "evidence_id": "ev-x",
                "evidence_type": "scan_report",
                "linked_by": "x@example.com",
            },
        ),
        (
            "POST",
            f"/controls/{cid}/risk-links",
            {"risk_acceptance_id": "ra-x", "rationale": "hijack"},
        ),
        ("GET", f"/controls/{cid}/evidence", None),
        ("GET", f"/controls/{cid}/audit", None),
    ):
        resp = r.call(method, path, "B", **({"json": body} if body is not None else {}))
        assert resp.status_code == 404, (method, path, resp.status_code, resp.text)
    assert {t: r.count(t, "B") for t in before} == before
    with r.owner.connect() as conn:
        title = conn.execute(
            text("SELECT title FROM control_registry WHERE id = :i"), {"i": cid}
        ).scalar()
    assert title == "Syn renamed"


# ─────────────────────────────────────────────────────────────────────────────
# Governance reporting (risk acceptance -> report -> attestation)
# ─────────────────────────────────────────────────────────────────────────────


def _finding(r: R, who: str) -> tuple[str, str]:
    from api.db import tenant_session
    from api.db_models_field_assessment import FaEngagement, FaNormalizedFinding

    now = "2026-11-30T00:00:00+00:00"
    eid, fid = uuid.uuid4().hex, uuid.uuid4().hex
    with tenant_session(r.tenants[who]) as db:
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


def _risk(r: R, who: str) -> dict:
    """A risk acceptance for tenant *who*, seeded directly.

    Not through POST /risk-acceptances: on PostgreSQL that router
    (api/risk_acceptance.py) opens tenant-unbound sessions, so its engagement
    lookup under the forced RLS of fa_engagements finds nothing and it answers
    422 (pre-existing, outside FG-OFFER-A-RLS-001; recorded as
    FG-RISK-ACCEPTANCE-PG-BIND-001). risk_acceptances itself has no RLS."""
    from api.db import tenant_session
    from api.db_models_risk_acceptance import RiskAcceptance

    eid, fid = _finding(r, who)
    rid = f"syn-ra-{uuid.uuid4().hex[:16]}"
    now = "2026-11-30T00:00:00+00:00"
    values: dict[str, Any] = dict(
        id=rid,
        tenant_id=r.tenants[who],
        finding_id=fid,
        assessment_id=eid,
        title="Syn accepted risk",
        business_justification="Synthetic justification.",
        risk_rationale="Synthetic rationale.",
        accepted_by="ciso@example.com",
    )
    for c in RiskAcceptance.__table__.columns:
        if c.name in values or c.nullable or c.default is not None:
            continue
        values[c.name] = now if c.name.endswith("_at") else "syn"
    with tenant_session(r.tenants[who]) as db:
        db.add(RiskAcceptance(**values))
        db.commit()
    return {"id": rid}


def test_governance_reporting_flow_over_http(r: R) -> None:
    risk = _risk(r, "A")
    rep = r.call(
        "POST",
        "/governance-reports",
        "A",
        json={"risk_acceptance_id": risk["id"], "generated_by": "syn@example.com"},
    )
    assert rep.status_code == 201, rep.text
    rid = rep.json()["id"]
    assert r.count("risk_governance_reports", "A", id=rid) == 1
    listed = r.call("GET", "/governance-reports", "A").json()
    assert rid in {x["id"] for x in listed["items"]}
    assert r.call("GET", f"/governance-reports/{rid}", "A").json()["id"] == rid
    for sub in ("manifest", "timeline"):
        assert (
            r.call("GET", f"/governance-reports/{rid}/{sub}", "A").status_code == 200
        ), sub
    att = r.call(
        "POST",
        f"/governance-reports/{rid}/attest",
        "A",
        json={
            "attestor": "auditor@example.com",
            "attestor_role": "External Auditor",
            "attestation_type": "AUDITOR",
            "attestation_statement": "Synthetic attestation of accuracy and completeness.",
        },
    )
    assert att.status_code == 201, att.text
    assert (
        len(
            r.call("GET", f"/governance-reports/{rid}/attestations", "A").json()[
                "items"
            ]
        )
        == 1
    )
    ver = r.call("POST", f"/governance-reports/{rid}/verify", "A", json={})
    assert ver.status_code == 200, ver.text
    assert (
        r.call(
            "POST", f"/governance-reports/{rid}/export/html", "A", json={}
        ).status_code
        == 200
    )
    for table in (
        "risk_governance_reports",
        "risk_governance_attestations",
        "risk_governance_report_audits",
    ):
        assert r.count(table, "A") >= 1 and r.count(table, "B") == 0, table

    before = r.count("risk_governance_attestations", "B")
    assert rid not in {
        x["id"] for x in r.call("GET", "/governance-reports", "B").json()["items"]
    }
    for method, path, body in (
        ("GET", f"/governance-reports/{rid}", None),
        ("GET", f"/governance-reports/{rid}/manifest", None),
        ("GET", f"/governance-reports/{rid}/attestations", None),
        (
            "POST",
            f"/governance-reports/{rid}/attest",
            {
                "attestor": "x@example.com",
                "attestor_role": "x",
                "attestation_type": "AUDITOR",
                "attestation_statement": "Hijack attempt by another tenant.",
            },
        ),
        ("POST", f"/governance-reports/{rid}/verify", {}),
    ):
        resp = r.call(method, path, "B", **({"json": body} if body is not None else {}))
        assert resp.status_code == 404, (method, path, resp.status_code, resp.text)
    # another tenant's risk acceptance cannot be reported on
    foreign = r.call(
        "POST",
        "/governance-reports",
        "B",
        json={"risk_acceptance_id": risk["id"], "generated_by": "x@example.com"},
    )
    assert foreign.status_code in (404, 422), foreign.text
    assert r.count("risk_governance_attestations", "B") == before
    assert r.count("risk_governance_reports", "B") == 0


# ─────────────────────────────────────────────────────────────────────────────
# Governance portal
# ─────────────────────────────────────────────────────────────────────────────


def test_governance_portal_flow_over_http(r: R) -> None:
    ctl = _control(r, "A", title="Syn portal control")
    ack = r.call(
        "POST",
        "/portal/governance/acknowledgements",
        "A",
        json={
            "entity_type": "accepted_risk",
            "entity_id": f"risk-{uuid.uuid4().hex[:8]}",
            "acknowledged_by": "auditor@example.com",
            "comments": "Synthetic acknowledgement.",
        },
    )
    assert ack.status_code == 201, ack.text
    ack_id = ack.json()["id"]
    assert r.count("portal_acknowledgements", "A", id=ack_id) == 1
    acks = r.call("GET", "/portal/governance/acknowledgements", "A").json()
    assert ack_id in {a["id"] for a in acks["items"]}
    assert (
        r.call("GET", f"/portal/governance/acknowledgements/{ack_id}", "A").json()["id"]
        == ack_id
    )
    controls = r.call("GET", "/portal/governance/controls", "A").json()
    assert ctl["id"] in {c["id"] for c in controls["items"]}  # not silently empty
    assert (
        r.call("GET", f"/portal/governance/controls/{ctl['id']}", "A").status_code
        == 200
    )
    for path in ("dashboard", "risks", "evidence", "audit"):
        assert r.call("GET", f"/portal/governance/{path}", "A").status_code == 200, path
    assert r.count("governance_portal_audits", "A") >= 1
    assert r.count("governance_portal_audits", "B") == 0

    assert ack_id not in {
        a["id"]
        for a in r.call("GET", "/portal/governance/acknowledgements", "B").json()[
            "items"
        ]
    }
    assert (
        r.call("GET", f"/portal/governance/acknowledgements/{ack_id}", "B").status_code
        == 404
    )
    assert (
        r.call("GET", f"/portal/governance/controls/{ctl['id']}", "B").status_code
        == 404
    )
    assert ctl["id"] not in {
        c["id"]
        for c in r.call("GET", "/portal/governance/controls", "B").json()["items"]
    }


# ─────────────────────────────────────────────────────────────────────────────
# Asset candidates
# ─────────────────────────────────────────────────────────────────────────────


def _candidate(r: R, who: str) -> str:
    from api.db import tenant_session
    from services.governance_asset_registry.candidates import upsert_candidate

    with tenant_session(r.tenants[who]) as db:
        c, _ = upsert_candidate(
            db,
            tenant_id=r.tenants[who],
            source_type="web_headers",
            candidate_type="web_application",
            risk_signal=f"syn-{uuid.uuid4().hex[:10]}",
            suggested_name="Syn app",
            suggested_asset_type="application",
            confidence=40,
            manifest_hash="0" * 64,
            evidence_ref_ids=[],
        )
        db.commit()
        return c.candidate_id


def test_asset_candidates_flow_over_http(r: R) -> None:
    c1, c2, c3 = _candidate(r, "A"), _candidate(r, "A"), _candidate(r, "A")
    inbox = r.call("GET", "/governance/candidates/inbox", "A")
    assert inbox.status_code == 200, inbox.text
    items = inbox.json()
    items = items["items"] if isinstance(items, dict) else items
    assert {c1, c2, c3} <= {c["candidate_id"] for c in items}
    assert (
        r.call("GET", f"/governance/candidates/{c1}", "A").json()["candidate_id"] == c1
    )
    assert (
        r.call(
            "POST",
            f"/governance/candidates/{c1}/review",
            "A",
            json={"reviewed_by": "a@example.com"},
        ).status_code
        == 200
    )
    promoted = r.call("POST", f"/governance/candidates/{c2}/promote", "A", json={})
    assert promoted.status_code == 200, promoted.text
    assert promoted.json()["status"] == "promoted"
    rejected = r.call(
        "POST",
        f"/governance/candidates/{c3}/reject",
        "A",
        json={"reason": "synthetic", "reviewed_by": "a@example.com"},
    )
    assert rejected.status_code == 200 and rejected.json()["status"] == "rejected"

    for method, path, body in (
        ("GET", f"/governance/candidates/{c1}", None),
        (
            "POST",
            f"/governance/candidates/{c1}/review",
            {"reviewed_by": "x@example.com"},
        ),
        ("POST", f"/governance/candidates/{c1}/promote", {}),
        (
            "POST",
            f"/governance/candidates/{c1}/reject",
            {"reason": "x", "reviewed_by": "x"},
        ),
    ):
        resp = r.call(method, path, "B", **({"json": body} if body is not None else {}))
        assert resp.status_code == 404, (method, path, resp.status_code, resp.text)
    b_inbox = r.call("GET", "/governance/candidates/inbox", "B").json()
    b_inbox = b_inbox["items"] if isinstance(b_inbox, dict) else b_inbox
    assert not {c1, c2, c3} & {c["candidate_id"] for c in b_inbox}
    with r.owner.connect() as conn:
        status = conn.execute(
            text("SELECT status FROM ga_asset_candidates WHERE candidate_id = :c"),
            {"c": c1},
        ).scalar()
    assert status != "promoted"


# ─────────────────────────────────────────────────────────────────────────────
# Raw COUNT consumers: no silent zero
# ─────────────────────────────────────────────────────────────────────────────


def test_control_counts_are_tenant_scoped_and_not_silently_empty(r: R) -> None:
    """evaluate_control_health() catches every error and returns 0, so an
    unbound session would report zero controls without failing. A has
    controls (created above); B has none."""
    _control(r, "A", title="Syn counted control")
    a = r.call("GET", "/governance-orchestration/dashboard", "A")
    assert a.status_code == 200, a.text
    total_a = r.count("control_registry", "A")
    assert total_a >= 1
    with r.owner.connect() as conn:
        verified_a = conn.execute(
            text(
                "SELECT count(*) FROM control_registry WHERE tenant_id = :t"
                " AND verification_status = 'verified'"
            ),
            {"t": r.tenants["A"]},
        ).scalar()
    expected = round(100.0 * verified_a / total_a, 1) if total_a else 0.0
    assert a.json()["control_health_pct"] == pytest.approx(expected, abs=0.2)
    assert expected > 0, "positive control: tenant A has a verified control"
    b = r.call("GET", "/governance-orchestration/dashboard", "B")
    assert b.status_code == 200 and b.json()["control_health_pct"] == 0

    from api.db import tenant_session
    from services.evidence_authority.repository import EvidenceRepository

    for who, want in (("A", total_a), ("B", 0)):
        with tenant_session(r.tenants[who]) as db:
            repo = EvidenceRepository(db, tenant_id=r.tenants[who])
            assert repo.count_total_known_controls() == want, who
