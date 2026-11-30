"""FG-AUDIT-COVERAGE-REPAIR-001 — audit scenarios shared by SQLite and PostgreSQL.

Every scenario drives the real FastAPI app over HTTP with canonical API keys
and then reads the durable rows back through an owner connection (``sql``),
so an assertion is about what was committed, not what a mock saw. The same
functions run on SQLite (tests/security/test_audit_coverage_repair.py) and on
PostgreSQL 16/18 under a restricted, non-owner, NOBYPASSRLS runtime role
(tests/test_audit_coverage_repair_postgres.py).

Not a test module (no ``test_`` prefix); all tenants and rows are synthetic.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import uuid
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from typing import Any
from unittest.mock import MagicMock, patch

from fastapi import Request
from sqlalchemy import event, text
from sqlalchemy.engine import Engine

FA_AUDIT = "fa_engagement_audit_events"
PORTAL_AUDIT = "portal_grant_audit_events"


@dataclass
class Harness:
    """A running app plus an owner engine for reading committed state."""

    owner: Engine
    client: Any
    tenants: dict[str, str]
    keys: dict[str, str]

    def call(self, method: str, path: str, who: str | None, **kw):
        headers = dict(kw.pop("headers", {}))
        if who is not None:
            headers["X-API-Key"] = self.keys[who]
        return self.client.request(method, path, headers=headers, **kw)

    def fa(self, method: str, path: str, who: str | None, **kw):
        return self.call(method, "/field-assessment" + path, who, **kw)

    def sql(self, query: str, **params: Any) -> list[Any]:
        with self.owner.connect() as conn:
            return list(conn.execute(text(query), params).fetchall())

    def run(self, query: str, **params: Any) -> None:
        with self.owner.begin() as conn:
            conn.execute(text(query), params)

    def events(self, table: str, who: str, event_type: str) -> list[Any]:
        return self.sql(
            f"SELECT * FROM {table} WHERE tenant_id = :t AND event_type = :e"
            " ORDER BY created_at",
            t=self.tenants[who],
            e=event_type,
        )

    def all_events(self, table: str, who: str) -> int:
        return len(
            self.sql(
                f"SELECT id FROM {table} WHERE tenant_id = :t", t=self.tenants[who]
            )
        )


def payload(row: Any) -> dict[str, Any]:
    value = row._mapping["payload"]
    return value if isinstance(value, dict) else json.loads(value)


def engagement(h: Harness, who: str) -> str:
    r = h.fa(
        "POST",
        "/engagements",
        who,
        json={
            "client_name": "Syn Audit Co",
            "assessor_id": "syn-assessor",
            "assessment_type": "ai_governance",
        },
    )
    assert r.status_code == 201, r.text
    return r.json()["id"]


# ─────────────────────────────────────────────────────────────────────────────
# Write recorder: proves a route's own DB session made no writes
# ─────────────────────────────────────────────────────────────────────────────


@contextlib.contextmanager
def record_route_writes(app: Any) -> Iterator[list[str]]:
    """Override the route DB dependency with a recording wrapper.

    Records every flush with pending changes, every INSERT/UPDATE/DELETE
    issued through the session (ORM or text) and every commit that carried
    changes. Only the route's own session is observed, so request
    infrastructure (key usage, entitlement decisions) does not count.
    """
    from api.deps import auth_ctx_db_session

    writes: list[str] = []

    def _recording(request: Request):
        gen = auth_ctx_db_session(request)
        db = next(gen)

        def _before_flush(session, _ctx, _instances) -> None:
            if session.new or session.dirty or session.deleted:
                writes.append(
                    f"flush new={len(session.new)} dirty={len(session.dirty)}"
                    f" deleted={len(session.deleted)}"
                )

        def _orm_execute(state) -> None:
            stmt = str(state.statement).lstrip().upper()
            if (
                state.is_insert
                or state.is_update
                or state.is_delete
                or stmt.startswith(("INSERT", "UPDATE", "DELETE"))
            ):
                writes.append(f"execute {stmt[:60]}")

        event.listen(db, "before_flush", _before_flush)
        event.listen(db, "do_orm_execute", _orm_execute)
        try:
            yield db
        finally:
            event.remove(db, "before_flush", _before_flush)
            event.remove(db, "do_orm_execute", _orm_execute)
            with contextlib.suppress(StopIteration):
                next(gen)

    app.dependency_overrides[auth_ctx_db_session] = _recording
    try:
        yield writes
    finally:
        app.dependency_overrides.pop(auth_ctx_db_session, None)


def _app(h: Harness) -> Any:
    return h.client.app


# ─────────────────────────────────────────────────────────────────────────────
# Non-mutating classifications (registry: non_mutating_routes)
# ─────────────────────────────────────────────────────────────────────────────


def scenario_report_verify_is_non_mutating(h: Harness) -> None:
    eng = engagement(h, "A")
    rep = h.fa(
        "POST",
        f"/engagements/{eng}/reports",
        "A",
        json={"report_type": "full_assessment"},
    )
    assert rep.status_code == 201, rep.text
    version = rep.json()["version"]
    before = h.all_events(FA_AUDIT, "A")
    with record_route_writes(_app(h)) as writes:
        r = h.fa("POST", f"/engagements/{eng}/reports/{version}/verify", "A")
        assert r.status_code == 200, r.text
        assert r.json()["valid"] is True
        # unknown and cross-tenant reports: 404, still no writes
        assert (
            h.fa("POST", f"/engagements/{eng}/reports/999/verify", "A").status_code
            == 404
        )
        assert (
            h.fa(
                "POST", f"/engagements/{eng}/reports/{version}/verify", "B"
            ).status_code
            == 404
        )
    assert writes == []
    assert h.all_events(FA_AUDIT, "A") == before


def seed_identity(h: Harness, who: str, subject: str) -> None:
    from api.db import tenant_session
    from tests.security.test_membership_versioning import _user

    with tenant_session(h.tenants[who]) as db:
        _user(
            db,
            tenant_id=h.tenants[who],
            email=f"{uuid.uuid4().hex[:8]}@example.com",
            subject=subject,
            issuer="https://test.auth0.com/",
        )


def scenario_identity_login_is_non_mutating(h: Harness) -> None:
    subject = f"auth0|syn-{uuid.uuid4().hex[:8]}"
    seed_identity(h, "A", subject)
    actor = MagicMock()
    actor.subject = subject
    actor.tenant_id = h.tenants["A"]
    before = (h.all_events(FA_AUDIT, "A"), h.all_events(PORTAL_AUDIT, "A"))
    with (
        record_route_writes(_app(h)) as writes,
        patch("api.portal.validate_auth0_token", return_value=actor),
    ):
        r = h.call(
            "POST", "/portal/identity/login", "A", json={"access_token": "syn-jwt"}
        )
        assert r.status_code == 200, r.text
        assert r.json()["tenant_id"] == h.tenants["A"]
        # the same identity is not a member of tenant B
        assert (
            h.call(
                "POST", "/portal/identity/login", "B", json={"access_token": "syn-jwt"}
            ).status_code
            == 404
        )
    with record_route_writes(_app(h)) as writes_rejected:
        r = h.call("POST", "/portal/identity/login", "A", json={"access_token": "bad"})
        assert r.status_code == 401
    assert writes == [] and writes_rejected == []
    assert (h.all_events(FA_AUDIT, "A"), h.all_events(PORTAL_AUDIT, "A")) == before


def scenario_write_recorder_detects_writes(h: Harness) -> None:
    """Positive control: the recorder is not vacuous."""
    eng = engagement(h, "A")
    with record_route_writes(_app(h)) as writes:
        r = h.fa(
            "POST",
            f"/engagements/{eng}/connector-schedules",
            "A",
            json={"source_type": "web_headers", "cron_expression": "0 3 * * 1"},
        )
        assert r.status_code == 201, r.text
    assert writes, "the recorder saw no writes for a route that writes"


# ─────────────────────────────────────────────────────────────────────────────
# Connector schedules (EXC-FA-009; the post-commit reload defect)
# ─────────────────────────────────────────────────────────────────────────────


def _schedule(h: Harness, who: str, eng: str, cron: str = "0 3 * * 1", **kw):
    return h.fa(
        "POST",
        f"/engagements/{eng}/connector-schedules",
        who,
        json={"source_type": "web_headers", "cron_expression": cron, **kw},
        headers={"X-Request-ID": f"syn-req-{uuid.uuid4().hex[:8]}"},
    )


def scenario_connector_schedule(h: Harness) -> None:
    eng = engagement(h, "A")
    r = _schedule(h, "A", eng)
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["engagement_id"] == eng and body["cron_expression"] == "0 3 * * 1"
    rows = h.sql(
        "SELECT tenant_id FROM fa_connector_schedules WHERE engagement_id = :e", e=eng
    )
    assert [x[0] for x in rows] == [h.tenants["A"]]

    created = h.events(FA_AUDIT, "A", "connector_schedule.created")
    created = [e for e in created if e._mapping["engagement_id"] == eng]
    assert len(created) == 1
    ev = created[0]._mapping
    assert ev["tenant_id"] == h.tenants["A"]
    assert ev["entity_id"] == body["id"] and ev["entity_type"] == "connector_schedule"
    assert ev["actor"] and ev["actor"] not in ("anonymous", "unknown", "console")
    assert ev["after_hash"] and ev["before_hash"] is None
    assert ev["transaction_id"] and ev["schema_version"] == "2.0"
    assert payload(created[0])["after"]["cron_expression"] == "0 3 * * 1"

    # identical retry: one schedule, no second event
    again = _schedule(h, "A", eng)
    assert again.status_code == 201 and again.json()["id"] == body["id"]
    assert (
        len(
            h.sql(
                "SELECT id FROM fa_connector_schedules WHERE engagement_id = :e", e=eng
            )
        )
        == 1
    )
    assert [
        e
        for e in h.events(FA_AUDIT, "A", "connector_schedule.created")
        if e._mapping["engagement_id"] == eng
    ] == created
    assert not [
        e
        for e in h.events(FA_AUDIT, "A", "connector_schedule.updated")
        if e._mapping["engagement_id"] == eng
    ]

    # a real change is one 'updated' event with before/after
    changed = _schedule(h, "A", eng, cron="0 4 * * 2")
    assert changed.status_code == 201
    updated = [
        e
        for e in h.events(FA_AUDIT, "A", "connector_schedule.updated")
        if e._mapping["engagement_id"] == eng
    ]
    assert len(updated) == 1
    p = payload(updated[0])
    assert p["before"]["cron_expression"] == "0 3 * * 1"
    assert p["after"]["cron_expression"] == "0 4 * * 2"
    assert updated[0]._mapping["before_hash"] != updated[0]._mapping["after_hash"]

    # cross tenant: B cannot schedule A's engagement; nothing written for anyone
    b_before = h.all_events(FA_AUDIT, "B")
    a_before = h.all_events(FA_AUDIT, "A")
    assert _schedule(h, "B", eng, cron="0 5 * * 3").status_code == 404
    assert (h.all_events(FA_AUDIT, "A"), h.all_events(FA_AUDIT, "B")) == (
        a_before,
        b_before,
    )
    assert (
        h.sql(
            "SELECT cron_expression FROM fa_connector_schedules WHERE engagement_id = :e",
            e=eng,
        )[0][0]
        == "0 4 * * 2"
    )

    # missing credential / invalid input: no write, no event
    assert _schedule(h, None, eng).status_code in (401, 403)
    assert _schedule(h, "A", eng, cron="not a cron").status_code == 422
    assert h.all_events(FA_AUDIT, "A") == a_before


def scenario_audit_failure_rolls_back_the_mutation(h: Harness) -> None:
    """Audit write failure: 500, and the schedule is not committed."""
    eng = engagement(h, "A")
    import api.field_assessment as fa

    original = fa.audit_atomicity_svc.emit

    def _failing_emit(*a, **kw):
        raise RuntimeError("synthetic audit store failure")

    with patch.object(fa.audit_atomicity_svc, "emit", side_effect=_failing_emit):
        r = _schedule(h, "A", eng)
    assert r.status_code == 500
    assert (
        h.sql("SELECT id FROM fa_connector_schedules WHERE engagement_id = :e", e=eng)
        == []
    )
    assert original is fa.audit_atomicity_svc.emit
    # and the next attempt succeeds with exactly one event
    assert _schedule(h, "A", eng).status_code == 201
    assert (
        len(
            [
                e
                for e in h.events(FA_AUDIT, "A", "connector_schedule.created")
                if e._mapping["engagement_id"] == eng
            ]
        )
        == 1
    )


def scenario_business_failure_leaves_no_audit(h: Harness) -> None:
    """The mutation fails after the audit event was flushed: neither commits."""
    eng = engagement(h, "A")
    import api.field_assessment as fa

    real_upsert = fa.upsert_schedule

    def _upsert_then_fail(db, **kw):
        real_upsert(db, **kw)
        raise RuntimeError("synthetic business failure")

    with patch.object(fa, "upsert_schedule", side_effect=_upsert_then_fail):
        assert _schedule(h, "A", eng).status_code == 500
    assert (
        h.sql("SELECT id FROM fa_connector_schedules WHERE engagement_id = :e", e=eng)
        == []
    )
    assert not [
        e
        for e in h.events(FA_AUDIT, "A", "connector_schedule.created")
        if e._mapping["engagement_id"] == eng
    ]

    # failure after the audit event is flushed and before commit (response
    # serialization runs there): the flushed audit row rolls back with the write
    with patch.object(
        fa,
        "ConnectorScheduleResponse",
        side_effect=RuntimeError("synthetic late failure"),
    ):
        assert _schedule(h, "A", eng).status_code == 500
    assert (
        h.sql("SELECT id FROM fa_connector_schedules WHERE engagement_id = :e", e=eng)
        == []
    )
    assert not [
        e
        for e in h.events(FA_AUDIT, "A", "connector_schedule.created")
        if e._mapping["engagement_id"] == eng
    ]


# ─────────────────────────────────────────────────────────────────────────────
# Questionnaire responses (EXC-FA-012)
# ─────────────────────────────────────────────────────────────────────────────

SECRET_EVIDENCE = "SYN-CONFIDENTIAL-ANSWER-7f3a: vendor contract clause 9.2"


def scenario_questionnaire_response(h: Harness) -> None:
    eng = engagement(h, "A")
    q = h.fa(
        "POST",
        f"/engagements/{eng}/questionnaires",
        "A",
        json={"framework": "nist_ai_rmf"},
    )
    assert q.status_code in (200, 201), q.text
    qj = q.json()
    ctrl = qj["responses"][0]["control_id"]
    path = f"/engagements/{eng}/questionnaires/{qj['id']}/responses/{ctrl}"
    body = {
        "response_status": "implemented",
        "evidence_text": SECRET_EVIDENCE,
        "confidence_score": 0.8,
    }

    r = h.fa("PATCH", path, "A", json=body)
    assert r.status_code == 200, r.text
    assert r.json()["response_status"] == "implemented"
    evs = [
        e
        for e in h.events(FA_AUDIT, "A", "questionnaire.response_updated")
        if e._mapping["engagement_id"] == eng
    ]
    assert len(evs) == 1
    ev = evs[0]._mapping
    p = payload(evs[0])
    assert (
        ev["entity_id"] == r.json()["id"]
        and ev["entity_type"] == "questionnaire_response"
    )
    assert (
        p["after"]["evidence_text_sha256"]
        == hashlib.sha256(SECRET_EVIDENCE.encode()).hexdigest()
    )
    assert p["after"]["evidence_text_length"] == len(SECRET_EVIDENCE)
    assert p["before"]["response_status"] != "implemented"
    # never the raw answer, anywhere in the event
    assert SECRET_EVIDENCE not in json.dumps({k: str(v) for k, v in ev.items()})

    # repeated identical save: persisted already, no second event
    assert h.fa("PATCH", path, "A", json=body).status_code == 200
    assert (
        len(
            [
                e
                for e in h.events(FA_AUDIT, "A", "questionnaire.response_updated")
                if e._mapping["engagement_id"] == eng
            ]
        )
        == 1
    )

    # a meaningful change: second event
    assert (
        h.fa(
            "PATCH", path, "A", json={**body, "response_status": "partial"}
        ).status_code
        == 200
    )
    evs = [
        e
        for e in h.events(FA_AUDIT, "A", "questionnaire.response_updated")
        if e._mapping["engagement_id"] == eng
    ]
    assert len(evs) == 2
    assert payload(evs[1])["before"]["response_status"] == "implemented"
    assert payload(evs[1])["after"]["response_status"] == "partial"

    # only the evidence text changes: still a meaningful, audited change
    revised = "SYN-CONFIDENTIAL-ANSWER-7f3a: clause 9.3 (revised)"
    assert (
        h.fa(
            "PATCH",
            path,
            "A",
            json={**body, "response_status": "partial", "evidence_text": revised},
        ).status_code
        == 200
    )
    evs = [
        e
        for e in h.events(FA_AUDIT, "A", "questionnaire.response_updated")
        if e._mapping["engagement_id"] == eng
    ]
    assert len(evs) == 3
    p3 = payload(evs[2])
    assert p3["before"]["response_status"] == p3["after"]["response_status"]
    assert (
        p3["after"]["evidence_text_sha256"]
        == hashlib.sha256(revised.encode()).hexdigest()
    )
    assert revised not in json.dumps(p3)

    # cross tenant: 404, no change, no event
    before_b = h.all_events(FA_AUDIT, "B")
    assert (
        h.fa(
            "PATCH", path, "B", json={**body, "response_status": "not_implemented"}
        ).status_code
        == 404
    )
    assert h.all_events(FA_AUDIT, "B") == before_b
    status = h.sql(
        "SELECT response_status FROM fa_questionnaire_responses WHERE questionnaire_id = :q AND control_id = :c",
        q=qj["id"],
        c=ctrl,
    )[0][0]
    assert status == "partial"


def _document(h: Harness, who: str, eng: str) -> str:
    from api.db import tenant_session
    from api.db_models_field_assessment import FaDocumentAnalysis

    doc_id = uuid.uuid4().hex[:32]
    with tenant_session(h.tenants[who]) as db:
        db.add(
            FaDocumentAnalysis(
                id=doc_id,
                tenant_id=h.tenants[who],
                engagement_id=eng,
                document_name="syn-policy.pdf",
                document_classification="policy",
                analysis_findings=[],
                gaps_identified=[],
                created_at="2026-11-30T00:00:00Z",
                updated_at="2026-11-30T00:00:00Z",
            )
        )
        db.commit()
    return doc_id


def scenario_questionnaire_evidence_document_link(h: Harness) -> None:
    """Linking, re-saving and replacing the evidence document (production
    sessions do not autoflush: the snapshot must see the pending link)."""
    eng = engagement(h, "A")
    q = h.fa(
        "POST",
        f"/engagements/{eng}/questionnaires",
        "A",
        json={"framework": "nist_ai_rmf"},
    )
    assert q.status_code in (200, 201), q.text
    qj = q.json()
    ctrl = qj["responses"][1]["control_id"]
    path = f"/engagements/{eng}/questionnaires/{qj['id']}/responses/{ctrl}"
    body = {"response_status": "implemented", "evidence_text": "syn"}
    doc1, doc2 = _document(h, "A", eng), _document(h, "A", eng)

    def _evs() -> list[Any]:
        return [
            e
            for e in h.events(FA_AUDIT, "A", "questionnaire.response_updated")
            if e._mapping["engagement_id"] == eng
        ]

    assert h.fa("PATCH", path, "A", json=body).status_code == 200
    assert len(_evs()) == 1

    # document-only change: one event, before None -> after doc1
    r = h.fa("PATCH", path, "A", json={**body, "evidence_doc_id": doc1})
    assert r.status_code == 200, r.text
    assert r.json()["evidence_doc_id"] == doc1
    evs = _evs()
    assert len(evs) == 2
    assert payload(evs[1])["before"]["evidence_doc_id"] is None
    assert payload(evs[1])["after"]["evidence_doc_id"] == doc1

    # identical retry with the same document: no event (no false removal)
    assert (
        h.fa("PATCH", path, "A", json={**body, "evidence_doc_id": doc1}).status_code
        == 200
    )
    assert len(_evs()) == 2

    # replacing the document: one event doc1 -> doc2
    assert (
        h.fa("PATCH", path, "A", json={**body, "evidence_doc_id": doc2}).status_code
        == 200
    )
    evs = _evs()
    assert len(evs) == 3
    assert payload(evs[2])["before"]["evidence_doc_id"] == doc1
    assert payload(evs[2])["after"]["evidence_doc_id"] == doc2
    linked = h.sql(
        "SELECT evidence_entity_id FROM fa_evidence_links WHERE source_entity_type ="
        " 'questionnaire_response' AND source_entity_id = :r",
        r=r.json()["id"],
    )
    assert [x[0] for x in linked] == [doc2]

    # status no longer warrants a link: link removed, one event doc2 -> None
    assert (
        h.fa(
            "PATCH",
            path,
            "A",
            json={"response_status": "not_implemented", "evidence_text": "syn"},
        ).status_code
        == 200
    )
    evs = _evs()
    assert len(evs) == 4
    assert payload(evs[3])["before"]["evidence_doc_id"] == doc2
    assert payload(evs[3])["after"]["evidence_doc_id"] is None


# ─────────────────────────────────────────────────────────────────────────────
# Connector-run asset promotion (EXC-FA-008)
# ─────────────────────────────────────────────────────────────────────────────


def _seed_candidates(h: Harness, who: str, eng: str, run_id: str, n: int) -> list[str]:
    from api.db import tenant_session
    from services.governance_asset_registry.candidates import upsert_candidate

    ids: list[str] = []
    with tenant_session(h.tenants[who]) as db:
        for i in range(n):
            c, _ = upsert_candidate(
                db,
                tenant_id=h.tenants[who],
                source_type="web_headers",
                candidate_type="web_application",
                risk_signal=f"syn-signal-{run_id}-{i}",
                suggested_name=f"Syn app {i}",
                suggested_asset_type="application",
                confidence=40,
                manifest_hash="0" * 64,
                evidence_ref_ids=[],
                engagement_id=eng,
                scan_result_id=run_id,
            )
            ids.append(c.candidate_id)
        db.commit()
    return ids


def scenario_promote_connector_run_assets(h: Harness) -> None:
    eng = engagement(h, "A")
    run_id = f"run-{uuid.uuid4().hex[:8]}"
    cand_ids = _seed_candidates(h, "A", eng, run_id, 2)
    path = f"/engagements/{eng}/connector-runs/{run_id}/promote-assets"

    # dry run: projection only, no write, no event
    dry = h.fa("POST", path, "A", json={"dry_run": True})
    assert dry.status_code == 200 and dry.json()["promoted"] == 2
    assert not h.events(FA_AUDIT, "A", "connector_run.assets_promoted")

    r = h.fa("POST", path, "A", json={})
    assert r.status_code == 200, r.text
    assert r.json()["promoted"] + r.json()["updated"] == 2
    assert all(set(a) == {"id", "type", "action"} for a in r.json()["assets"])
    evs = [
        e
        for e in h.events(FA_AUDIT, "A", "connector_run.assets_promoted")
        if e._mapping["engagement_id"] == eng
    ]
    assert len(evs) == 1
    p = payload(evs[0])
    assert evs[0]._mapping["entity_id"] == run_id
    assert sorted(p["candidate_ids"]) == sorted(cand_ids)
    assert sorted(p["asset_ids"]) == sorted(a["id"] for a in r.json()["assets"])
    assert p["candidate_ids_count"] == 2 and len(p["candidate_ids_sha256"]) == 64

    # retry: nothing left to promote, no second event
    again = h.fa("POST", path, "A", json={})
    assert again.status_code == 200 and again.json()["promoted"] == 0
    assert (
        len(
            [
                e
                for e in h.events(FA_AUDIT, "A", "connector_run.assets_promoted")
                if e._mapping["engagement_id"] == eng
            ]
        )
        == 1
    )

    # cross tenant
    before_b = h.all_events(FA_AUDIT, "B")
    assert h.fa("POST", path, "B", json={}).status_code == 404
    assert h.all_events(FA_AUDIT, "B") == before_b


# ─────────────────────────────────────────────────────────────────────────────
# Engagement governance promotion (EXC-FA-010)
# ─────────────────────────────────────────────────────────────────────────────


def scenario_promote_engagement(h: Harness) -> None:
    eng = engagement(h, "A")
    assert h.fa("POST", f"/engagements/{eng}/promote", "A").status_code == 409
    assert not [
        e
        for e in h.events(FA_AUDIT, "A", "engagement.governance_promotion_attempted")
        if e._mapping["engagement_id"] == eng
    ]
    h.run("UPDATE fa_engagements SET status = 'delivered' WHERE id = :e", e=eng)

    r = h.fa("POST", f"/engagements/{eng}/promote", "A")
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "completed"
    evs = [
        e
        for e in h.events(FA_AUDIT, "A", "engagement.governance_promotion_attempted")
        if e._mapping["engagement_id"] == eng
    ]
    assert len(evs) == 1
    p = payload(evs[0])
    assert p["outcome"] == "completed" and p["prior_status"] is None
    assert evs[0]._mapping["entity_id"] == r.json()["id"]
    assert evs[0]._mapping["reason_code"] == "GOVERNANCE_PROMOTION_COMPLETED"

    # completed: the status call is idempotent and emits nothing more
    again = h.fa("POST", f"/engagements/{eng}/promote", "A")
    assert again.status_code == 200 and again.json()["id"] == r.json()["id"]
    assert (
        len(
            [
                e
                for e in h.events(
                    FA_AUDIT, "A", "engagement.governance_promotion_attempted"
                )
                if e._mapping["engagement_id"] == eng
            ]
        )
        == 1
    )

    before_b = h.all_events(FA_AUDIT, "B")
    assert h.fa("POST", f"/engagements/{eng}/promote", "B").status_code == 404
    assert h.all_events(FA_AUDIT, "B") == before_b


def scenario_promote_engagement_failure_is_recorded_as_failure(h: Harness) -> None:
    eng = engagement(h, "A")
    h.run("UPDATE fa_engagements SET status = 'delivered' WHERE id = :e", e=eng)
    import services.field_assessment.promotion as promo

    with patch.object(
        promo, "_promote_findings_to_workflows", side_effect=RuntimeError("synthetic")
    ):
        r = h.fa("POST", f"/engagements/{eng}/promote", "A")
    assert r.status_code == 200 and r.json()["status"] == "failed"
    evs = [
        e
        for e in h.events(FA_AUDIT, "A", "engagement.governance_promotion_attempted")
        if e._mapping["engagement_id"] == eng
    ]
    assert [payload(e)["outcome"] for e in evs] == ["failed"]
    assert evs[0]._mapping["reason_code"] == "GOVERNANCE_PROMOTION_FAILED"
    assert "synthetic" not in json.dumps(payload(evs[0]))
    # operator retry re-runs and records the completed outcome
    r2 = h.fa("POST", f"/engagements/{eng}/promote", "A")
    assert r2.status_code == 200 and r2.json()["status"] == "completed"
    evs = [
        e
        for e in h.events(FA_AUDIT, "A", "engagement.governance_promotion_attempted")
        if e._mapping["engagement_id"] == eng
    ]
    assert [payload(e)["outcome"] for e in evs] == ["failed", "completed"]
    assert payload(evs[1])["prior_status"] == "failed"


# ─────────────────────────────────────────────────────────────────────────────
# Portal grant authentication and session revocation (EXC-PORTAL-001/002)
# ─────────────────────────────────────────────────────────────────────────────


def _grant(h: Harness, who: str) -> dict[str, Any]:
    eng = engagement(h, who)
    g = h.call("POST", "/portal/grants", who, json={"engagement_id": eng})
    assert g.status_code == 201, g.text
    return g.json()


def scenario_portal_authenticate_and_revoke(h: Harness) -> None:
    grant = _grant(h, "A")
    secret = grant["raw_secret"]
    # grant creation is attributed to the calling key, not the literal "console"
    created = h.sql(
        f"SELECT actor FROM {FA_AUDIT} WHERE tenant_id = :t AND event_type = 'portal_grant.created'"
        " AND entity_id = :g",
        t=h.tenants["A"],
        g=grant["credential_id"],
    )
    assert created and created[0][0] not in ("console", "", None)

    used_before = len(h.events(PORTAL_AUDIT, "A", "grant.used"))
    r = h.call("POST", "/portal/authenticate", "A", json={"secret": secret})
    assert r.status_code == 200, r.text
    session_id = r.json()["session_id"]
    used = h.events(PORTAL_AUDIT, "A", "grant.used")
    assert len(used) == used_before + 1
    assert used[-1]._mapping["grant_id"] == grant["credential_id"]

    denied_before = len(h.events(PORTAL_AUDIT, "A", "grant.denied"))
    bad = h.call(
        "POST",
        "/portal/authenticate",
        "A",
        json={"secret": "syn-wrong-" + uuid.uuid4().hex},
    )
    assert bad.status_code == 401
    assert bad.json()["detail"]["message"] == "invalid_secret"
    assert len(h.events(PORTAL_AUDIT, "A", "grant.denied")) == denied_before + 1
    # another tenant cannot use A's secret
    cross = h.call("POST", "/portal/authenticate", "B", json={"secret": secret})
    assert cross.status_code == 401
    assert len(h.events(PORTAL_AUDIT, "B", "grant.used")) == 0

    revoked_before = len(h.events(PORTAL_AUDIT, "A", "session.revoked"))
    rv = h.call("DELETE", f"/portal/sessions/{session_id}", "A")
    assert rv.status_code == 200 and rv.json() == {"ok": True}
    revoked = h.events(PORTAL_AUDIT, "A", "session.revoked")
    assert len(revoked) == revoked_before + 1
    ev = revoked[-1]._mapping
    assert ev["grant_id"] == grant["credential_id"]
    assert ev["actor_id"] not in (None, "", "console")
    first_revoked_at = h.sql(
        "SELECT revoked_at FROM portal_grant_sessions WHERE id = :s", s=session_id
    )[0][0]
    assert first_revoked_at

    # repeat: still ok, revoked_at unchanged, no second event
    assert h.call("DELETE", f"/portal/sessions/{session_id}", "A").json() == {
        "ok": True
    }
    assert (
        h.sql(
            "SELECT revoked_at FROM portal_grant_sessions WHERE id = :s", s=session_id
        )[0][0]
        == first_revoked_at
    )
    assert len(h.events(PORTAL_AUDIT, "A", "session.revoked")) == revoked_before + 1
    # unknown id: same answer (no enumeration), no event
    assert h.call("DELETE", f"/portal/sessions/{uuid.uuid4().hex}", "A").json() == {
        "ok": True
    }
    assert len(h.events(PORTAL_AUDIT, "A", "session.revoked")) == revoked_before + 1
    # the revoked session no longer authenticates
    me = h.call("GET", "/portal/me", "A", headers={"X-FG-Portal-Session": session_id})
    assert me.status_code == 403

    # no bearer material in any portal audit row
    for row in h.sql(
        f"SELECT * FROM {PORTAL_AUDIT} WHERE tenant_id = :t", t=h.tenants["A"]
    ):
        flat = json.dumps({k: str(v) for k, v in row._mapping.items()})
        assert session_id not in flat and secret not in flat
        assert h.keys["A"] not in flat


def scenario_cross_tenant_revoke_is_denied(h: Harness) -> None:
    grant = _grant(h, "A")
    r = h.call(
        "POST", "/portal/authenticate", "A", json={"secret": grant["raw_secret"]}
    )
    session_id = r.json()["session_id"]
    before = len(h.events(PORTAL_AUDIT, "B", "session.revoked"))
    rv = h.call("DELETE", f"/portal/sessions/{session_id}", "B")
    assert rv.status_code in (200, 403)
    assert (
        h.sql(
            "SELECT revoked_at FROM portal_grant_sessions WHERE id = :s", s=session_id
        )[0][0]
        is None
    )
    assert len(h.events(PORTAL_AUDIT, "B", "session.revoked")) == before
    assert len(h.events(PORTAL_AUDIT, "A", "session.revoked")) == 0 or all(
        e._mapping["grant_id"] != grant["credential_id"]
        for e in h.events(PORTAL_AUDIT, "A", "session.revoked")
    )


# ─────────────────────────────────────────────────────────────────────────────
# Governance decision delegation (EXC-FA-013/014)
# ─────────────────────────────────────────────────────────────────────────────


def _finding(h: Harness, who: str, eng: str) -> str:
    from api.db import tenant_session
    from api.db_models_field_assessment import FaNormalizedFinding

    fid = uuid.uuid4().hex[:32]
    with tenant_session(h.tenants[who]) as db:
        columns = {c.name for c in FaNormalizedFinding.__table__.columns}
        values: dict[str, Any] = {
            "id": fid,
            "tenant_id": h.tenants[who],
            "engagement_id": eng,
        }
        defaults = {
            "title": "Syn finding",
            "severity": "medium",
            "category": "governance",
            "status": "open",
            "description": "synthetic",
            "source": "manual",
            "created_at": "2026-11-29T00:00:00Z",
            "updated_at": "2026-11-29T00:00:00Z",
        }
        values.update({k: v for k, v in defaults.items() if k in columns})
        for col in FaNormalizedFinding.__table__.columns:
            if (
                col.name in values
                or col.nullable
                or col.default is not None
                or col.server_default is not None
            ):
                continue
            values[col.name] = "syn"
        db.add(FaNormalizedFinding(**values))
        db.commit()
    return fid


def scenario_governance_decisions_audit_through_the_service(h: Harness) -> None:
    eng = engagement(h, "A")
    fid = _finding(h, "A", eng)
    ra = h.fa(
        "POST",
        f"/engagements/{eng}/risk-acceptances",
        "A",
        json={
            "finding_id": fid,
            "risk_owner": "Syn Owner",
            "business_justification": "synthetic justification",
            "accepted_risk_level": "medium",
            "expires_at": "2027-06-01T00:00:00Z",
            "review_date": "2027-03-01T00:00:00Z",
        },
    )
    assert ra.status_code == 201, ra.text
    evs = [
        e
        for e in h.events(FA_AUDIT, "A", "decision.risk_accepted")
        if e._mapping["engagement_id"] == eng
    ]
    assert len(evs) == 1
    assert payload(evs[0])["decision_id"] == ra.json()["decision"]["decision_id"]
    assert evs[0]._mapping["transaction_id"] == ra.json()["decision"]["transaction_id"]

    ex = h.fa(
        "POST",
        f"/engagements/{eng}/exceptions",
        "A",
        json={
            "exception_type": "control_gap",
            "owner": "Syn Owner",
            "business_justification": "synthetic justification",
            "expires_at": "2027-06-01T00:00:00Z",
        },
    )
    assert ex.status_code == 201, ex.text
    evs = [
        e
        for e in h.events(FA_AUDIT, "A", "decision.exception_granted")
        if e._mapping["engagement_id"] == eng
    ]
    assert len(evs) == 1
    assert payload(evs[0])["decision_id"] == ex.json()["decision"]["decision_id"]

    before_b = h.all_events(FA_AUDIT, "B")
    assert (
        h.fa(
            "POST",
            f"/engagements/{eng}/exceptions",
            "B",
            json={
                "exception_type": "control_gap",
                "owner": "Syn Owner",
                "business_justification": "synthetic cross-tenant attempt",
                "expires_at": "2027-06-01T00:00:00Z",
            },
        ).status_code
        == 404
    )
    assert h.all_events(FA_AUDIT, "B") == before_b


ALL_SCENARIOS: tuple[Callable[[Harness], None], ...] = (
    scenario_report_verify_is_non_mutating,
    scenario_write_recorder_detects_writes,
    scenario_connector_schedule,
    scenario_audit_failure_rolls_back_the_mutation,
    scenario_business_failure_leaves_no_audit,
    scenario_questionnaire_response,
    scenario_questionnaire_evidence_document_link,
    scenario_promote_connector_run_assets,
    scenario_promote_engagement,
    scenario_promote_engagement_failure_is_recorded_as_failure,
    scenario_portal_authenticate_and_revoke,
    scenario_cross_tenant_revoke_is_denied,
    scenario_governance_decisions_audit_through_the_service,
)

# scenario_identity_login_is_non_mutating runs on SQLite only: on PostgreSQL
# IdentityResolver's untyped ``:tenant_id IS NULL`` parameter fails before any
# write (FG-IDENTITY-RESOLVER-PG-BIND-001, pre-existing); the PostgreSQL module
# pins that behaviour and proves the route still writes nothing.
