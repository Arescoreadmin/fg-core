"""FG-C1-CUSTOMER-REMEDIATION-LOOP-001 (I-4, C1-GAP-0005) — fast-lane guarantees.

This subsystem is NOT standalone. It is a tenant-scoped component of the Field
Assessment Engagement Substrate.

Named portal-user sessions exist only on PostgreSQL, so the complete customer
-> verifier -> closure journey is proven in
tests/test_customer_remediation_postgres.py on PostgreSQL 16 and 18. This
suite proves, in the fast lanes, everything that needs no named session: the
closed customer route surface, refusal of operator and legacy callers on the
customer routes, the customer contract, the ledger chain and digest rules,
idempotency, separation-of-duties rules, release-bound state rules, the
generic remediation-authority guard and append-only enforcement.
"""

from __future__ import annotations

import uuid
from types import SimpleNamespace
from typing import Any

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from services.field_assessment import customer_disclosure as CD
from services.field_assessment import customer_remediation as CR
from tests.test_customer_zero_e2e.test_customer_zero_journey import PORTAL

BASE = "/field-assessment/engagements"


@pytest.fixture(autouse=True)
def _isolated_portal_auth_rate_limit():
    """Test isolation only: the per-IP /portal/authenticate limiter is an
    in-process bucket shared by every TestClient (same 'testclient' IP).
    Cleared before AND after so this module never spends the budget of
    later modules in the same lane (ci-assessment-security)."""
    from services import portal_grant_service as pgs

    with pgs._rl_lock:
        pgs._rl_buckets.clear()
    yield
    with pgs._rl_lock:
        pgs._rl_buckets.clear()


def _code(resp: Any) -> str:
    body = resp.json()
    d = body.get("detail")
    return str(d.get("code", "")) if isinstance(d, dict) else str(body.get("code", ""))


def _ev(seq: int, prev: Any, **kw: Any) -> SimpleNamespace:
    ev = SimpleNamespace(
        id=uuid.uuid4().hex,
        tenant_id="t",
        engagement_id="e",
        finding_id="f",
        remediation_id="r",
        sequence=seq,
        event_type=kw.get("event_type", CR.EV_PROGRESS if seq > 1 else CR.EV_OPENED),
        actor_kind=kw.get("actor_kind", CR.ACTOR_CUSTOMER),
        actor_id="u",
        membership_id="m",
        from_state=None,
        to_state=None,
        report_id="rep",
        report_version=1,
        manifest_hash="a" * 64,
        payload=kw.get("payload", {"note": f"n{seq}"}),
        internal_payload=kw.get("internal_payload"),
        content_sha256="",
        prev_event_sha256=prev.event_sha256 if prev else None,
        event_sha256="",
        idempotency_key=kw.get("idempotency_key", f"key-{seq:08d}"),
        correlation_id="c",
        recorded_at=f"2026-12-12T00:00:{seq:02d}Z",
        schema_version="1.0",
    )
    ev.content_sha256 = CR.digest(ev.payload)
    ev.event_sha256 = CR.event_hash(ev)
    return ev


def _chain(n: int) -> list[SimpleNamespace]:
    out: list[SimpleNamespace] = []
    for i in range(1, n + 1):
        out.append(_ev(i, out[-1] if out else None))
    return out


# ── route surface ───────────────────────────────────────────────────────────


def test_customer_remediation_routes_are_registered_exactly():
    rel = f"{BASE}/e1/remediation"
    allowed = {
        ("GET", rel),
        ("HEAD", rel),
        ("GET", f"{rel}/f1"),
        ("POST", f"{rel}/f1/owner"),
        ("POST", f"{rel}/f1/progress"),
        ("POST", f"{rel}/f1/evidence"),
        ("POST", f"{rel}/f1/verification-request"),
    }
    for method, path in allowed:
        assert CD.classify_portal_route(method, path).allowed, (method, path)
    denied = (
        ("POST", rel),
        ("PATCH", f"{rel}/f1"),
        ("DELETE", f"{rel}/f1"),
        ("POST", f"{rel}/f1"),
        ("GET", f"{rel}/f1/evidence"),
        ("POST", f"{rel}/f1/close"),
        ("POST", f"{rel}/f1/verification"),
        ("GET", f"{BASE}/e1/remediation-queue"),
        ("GET", f"{BASE}/e1/remediation-queue/r1"),
        ("POST", f"{BASE}/e1/remediation-queue/r1/verification/start"),
        ("POST", f"{BASE}/e1/remediation-queue/r1/verification/decision"),
        ("POST", f"{BASE}/e1/remediation-queue/r1/close"),
        ("PATCH", f"{BASE}/e1/findings/f1"),
    )
    for method, path in denied:
        assert not CD.classify_portal_route(method, path).allowed, (method, path)


def test_operator_queue_routes_are_operator_only_in_the_inventory():
    for method, tmpl in (
        ("GET", f"{BASE}/{{engagement_id}}/remediation-queue"),
        (
            "POST",
            f"{BASE}/{{engagement_id}}/remediation-queue/{{remediation_id}}/close",
        ),
        (
            "POST",
            f"{BASE}/{{engagement_id}}/remediation-queue/{{remediation_id}}/verification/decision",
        ),
    ):
        assert CD.classify_route_template(method, tmpl) == CD.OPERATOR_ONLY


def test_operator_credentials_are_not_customer_remediation_actors(release):
    author, eid = release["author"], release["eid"]
    fid = uuid.uuid4().hex[:16]
    for resp in (
        author.get(f"{BASE}/{eid}/remediation"),
        author.get(f"{BASE}/{eid}/remediation/{fid}"),
        author.post(
            f"{BASE}/{eid}/remediation/{fid}/owner",
            json={},
            headers={"Idempotency-Key": "key-00000001"},
        ),
    ):
        assert resp.status_code == 403, resp.text
        assert _code(resp) == "PORTAL_NAMED_MEMBERSHIP_REQUIRED"


def test_portal_marker_without_session_is_denied(release):
    author, eid = release["author"], release["eid"]
    marked = TestClient(author.app, headers={**dict(author.headers), **PORTAL})
    assert marked.get(f"{BASE}/{eid}/remediation").status_code == 403


def test_portal_origin_cannot_reach_operator_queue(release):
    author, eid = release["author"], release["eid"]
    marked = TestClient(author.app, headers={**dict(author.headers), **PORTAL})
    for path in ("remediation-queue", "remediation-queue/r1/verification/start"):
        r = (marked.get if path == "remediation-queue" else marked.post)(
            f"{BASE}/{eid}/{path}"
        )
        assert r.status_code == 403


def test_legacy_grant_session_is_not_a_named_membership(release):
    from api.auth_scopes import mint_key
    from tests.test_assessment_assurance.conftest import RELEASE_TENANT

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
    r = legacy.get(f"{BASE}/{eid}/remediation")
    assert r.status_code == 403 and _code(r) == "PORTAL_NAMED_MEMBERSHIP_REQUIRED"


# ── customer contract ───────────────────────────────────────────────────────


def _view(events: list[Any], state: str = "IN_PROGRESS") -> dict[str, Any]:
    task = SimpleNamespace(
        id="r", task_state=state, owner_id="portal_membership:m", finding_id="f"
    )
    return CR.customer_remediation_view(task, events, caller_membership_id="m")


def test_customer_remediation_contract_forbids_operator_fields():
    events = _chain(2) + [
        _ev(
            3,
            None,
            event_type=CR.EV_DECIDED,
            actor_kind=CR.ACTOR_VERIFIER,
            payload={
                "outcome": "INSUFFICIENT_EVIDENCE",
                "rationale": "r",
                "method": "RETEST",
            },
            internal_payload={"internal_notes": "secret reviewer note"},
        )
    ]
    view = _view(events)
    CD.CustomerRemediation.model_validate(view)
    flat = repr(view)
    for leak in (
        "secret reviewer note",
        "internal_payload",
        "event_sha256",
        "actor_id",
    ):
        assert leak not in flat, leak
    for extra in ("actor_id", "internal_payload", "tenant_id", "verifier_id"):
        with pytest.raises(ValidationError):
            CD.CustomerRemediation.model_validate({**view, extra: "x"})
    assert view["status"]["code"] == "ACTION_REQUIRED"
    assert "not verification" in CR.EVIDENCE_MEANING
    assert "not changed" in CR.VERIFIED_MEANING


def test_customer_status_never_claims_verification_without_approval():
    for state in ("OPEN", "ASSIGNED", "IN_PROGRESS", "READY_FOR_REVIEW", "VERIFYING"):
        view = _view(_chain(1), state)
        assert view["verification"]["independently_verified"] is False
    verified = _ev(
        2,
        None,
        event_type=CR.EV_DECIDED,
        actor_kind=CR.ACTOR_VERIFIER,
        payload={"outcome": "VERIFIED", "rationale": "ok", "method": "RETEST"},
    )
    assert _view(_chain(1) + [verified], "APPROVED")["verification"][
        "independently_verified"
    ]
    # A VERIFIED decision recorded while the task is not APPROVED/COMPLETED
    # (for example after a later reopening) is not presented as verified.
    assert not _view(_chain(1) + [verified], "IN_PROGRESS")["verification"][
        "independently_verified"
    ]


# ── ledger chain and digests ────────────────────────────────────────────────


def test_intact_chain_verifies():
    assert CR.verify_chain(_chain(5)) == []


@pytest.mark.parametrize(
    "mutate,problem",
    [
        (
            lambda evs: evs[2].payload.update({"note": "forged"}),
            "content_digest_mismatch_at_3",
        ),
        (
            lambda evs: setattr(evs[2], "actor_id", "someone-else"),
            "event_digest_mismatch_at_3",
        ),
        (
            lambda evs: setattr(evs[3], "prev_event_sha256", "0" * 64),
            "chain_link_mismatch_at_4",
        ),
        (lambda evs: evs.pop(1), "sequence_gap_at_2"),
        (
            lambda evs: setattr(evs[1], "internal_payload", {"internal_notes": "x"}),
            "event_digest_mismatch_at_2",
        ),
    ],
)
def test_chain_detects_every_tamper(mutate: Any, problem: str):
    evs = _chain(5)
    mutate(evs)
    assert problem in CR.verify_chain(evs)


def test_replay_requires_the_same_actor_type_and_content():
    evs = _chain(2)
    ev = evs[1]
    same = CR._replay(
        evs,
        idempotency_key=ev.idempotency_key,
        actor_id=ev.actor_id,
        event_type=ev.event_type,
        content_sha256=ev.content_sha256,
    )
    assert same is ev
    for kw in (
        {"actor_id": "other"},
        {"event_type": CR.EV_EVIDENCE},
        {"content_sha256": "f" * 64},
    ):
        args = {
            "idempotency_key": ev.idempotency_key,
            "actor_id": ev.actor_id,
            "event_type": ev.event_type,
            "content_sha256": ev.content_sha256,
            **kw,
        }
        with pytest.raises(CR.RemediationError) as exc:
            CR._replay(evs, **args)
        assert exc.value.code == "IDEMPOTENCY_KEY_REUSED"
    assert (
        CR._replay(
            evs,
            idempotency_key="new-key-0001",
            actor_id="u",
            event_type=CR.EV_PROGRESS,
            content_sha256="a" * 64,
        )
        is None
    )


@pytest.mark.parametrize(
    "key", [None, "", "short", "x" * 129, "bad key!", "a/b/c/d/e/f"]
)
def test_idempotency_key_is_required_and_well_formed(key: Any):
    with pytest.raises(CR.RemediationError) as exc:
        CR._check_idempotency_key(key)
    assert exc.value.code == "IDEMPOTENCY_KEY_REQUIRED"


# ── authority rules ─────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "actor,code",
    [
        (
            CR.OperatorActor(
                "svc", "service", frozenset({"evidence.review", "finding.close"})
            ),
            "NAMED_HUMAN_REQUIRED",
        ),
        (
            CR.OperatorActor("h", "human", frozenset({"finding.read"})),
            "VERIFIER_PERMISSION_REQUIRED",
        ),
        (
            CR.OperatorActor("h", "unknown", frozenset({"evidence.review"})),
            "NAMED_HUMAN_REQUIRED",
        ),
    ],
)
def test_verification_requires_a_permitted_named_human(actor: Any, code: str):
    with pytest.raises(CR.RemediationError) as exc:
        CR._require_human(actor, CR.VERIFY_PERMISSION, "VERIFIER_PERMISSION_REQUIRED")
    assert exc.value.code == code


def test_closure_permission_is_distinct_from_verification():
    verifier_only = CR.OperatorActor("h", "human", frozenset({"evidence.review"}))
    with pytest.raises(CR.RemediationError) as exc:
        CR._require_human(
            verifier_only, CR.CLOSE_PERMISSION, "CLOSURE_PERMISSION_REQUIRED"
        )
    assert exc.value.code == "CLOSURE_PERMISSION_REQUIRED"


def test_customer_roles_and_events_are_closed_sets():
    assert CR.CUSTOMER_WRITE_ROLES == frozenset({"evidence_submitter"})
    assert CR.CUSTOMER_EVENTS.isdisjoint({CR.EV_STARTED, CR.EV_DECIDED, CR.EV_CLOSED})
    with pytest.raises(CR.RemediationError) as exc:
        CR._require_customer_writer(CR.CustomerActor("u", "m", "viewer"))
    assert exc.value.code == "REMEDIATION_ROLE_REQUIRED"
    # The canonical portal "assessor" role is a customer role: it never verifies.
    with pytest.raises(CR.RemediationError):
        CR._require_customer_writer(CR.CustomerActor("u", "m", "assessor"))


def test_evidence_since_last_rejection_requires_new_evidence():
    opened = _ev(1, None)
    ev1 = _ev(2, opened, event_type=CR.EV_EVIDENCE, payload={"summary": "a"})
    rej = _ev(
        3,
        ev1,
        event_type=CR.EV_DECIDED,
        actor_kind=CR.ACTOR_VERIFIER,
        payload={"outcome": "NOT_REMEDIATED"},
    )
    assert CR._evidence_since_last_rejection([opened, ev1]) == [ev1]
    assert CR._evidence_since_last_rejection([opened, ev1, rej]) == []
    ev2 = _ev(4, rej, event_type=CR.EV_EVIDENCE, payload={"summary": "b"})
    assert CR._evidence_since_last_rejection([opened, ev1, rej, ev2]) == [ev2]


def test_request_bodies_reject_actor_and_state_fields():
    from api.field_assessment_remediation import (
        RemediationCloseBody,
        RemediationDecisionBody,
        RemediationEvidenceBody,
        RemediationOwnerBody,
    )

    for model, base in (
        (RemediationOwnerBody, {}),
        (RemediationEvidenceBody, {"summary": "s", "evidence_type": "OTHER"}),
        (
            RemediationDecisionBody,
            {"outcome": "VERIFIED", "method": "RETEST", "rationale": "r"},
        ),
        (RemediationCloseBody, {"decision_reason": "r"}),
    ):
        model.model_validate(base)
        for forged in (
            "actor_id",
            "verifier_id",
            "task_state",
            "tenant_id",
            "portal_role",
        ):
            with pytest.raises(ValidationError):
                model.model_validate({**base, forged: "x"})
    with pytest.raises(ValidationError):
        RemediationDecisionBody.model_validate(
            {"outcome": "CLOSED", "method": "RETEST", "rationale": "r"}
        )
    with pytest.raises(ValidationError):
        RemediationEvidenceBody.model_validate(
            {
                "summary": "s",
                "evidence_type": "OTHER",
                "references": [{"label": "x", "sha256": "nothex"}],
            }
        )


# ── persistence guards ──────────────────────────────────────────────────────


def _seed_governed_task(db: Any, tenant: str) -> str:
    from api.db_models_field_assessment import FaRemediationEvent
    from api.db_models_remediation_authority import RemAuthTask

    tid = uuid.uuid4().hex
    db.add(
        RemAuthTask(
            id=tid,
            tenant_id=tenant,
            title="t",
            task_state="READY_FOR_REVIEW",
            priority="HIGH",
            finding_id="f",
            sla_status="UNSCHEDULED",
            created_at="2026-12-12T00:00:00Z",
            updated_at="2026-12-12T00:00:00Z",
        )
    )
    ev = _ev(1, None)
    db.add(
        FaRemediationEvent(
            id=ev.id,
            tenant_id=tenant,
            engagement_id="e",
            finding_id="f",
            remediation_id=tid,
            sequence=1,
            event_type=CR.EV_OPENED,
            actor_kind=CR.ACTOR_CUSTOMER,
            actor_id="u",
            membership_id="m",
            report_id="rep",
            report_version=1,
            manifest_hash="a" * 64,
            payload={},
            content_sha256=CR.digest({}),
            event_sha256="b" * 64,
            idempotency_key="open-key-0001",
            correlation_id="c",
            recorded_at="2026-12-12T00:00:00Z",
            schema_version="1.0",
        )
    )
    db.commit()
    return tid


def test_generic_remediation_authority_cannot_mutate_governed_tasks(release):
    from api.db import get_sessionmaker
    from services.remediation_authority.engine import RemediationAuthorityEngine
    from services.remediation_authority.schemas import (
        CreateVerificationRequest,
        RemediationImmutableState,
        TransitionTaskRequest,
    )
    from services.remediation_authority.models import (
        RemediationTaskState,
        RemediationVerificationState,
    )

    tenant = f"tenant-i4-guard-{uuid.uuid4().hex[:6]}"
    db = get_sessionmaker()()
    try:
        tid = _seed_governed_task(db, tenant)
        engine = RemediationAuthorityEngine(db, tenant_id=tenant)
        with pytest.raises(RemediationImmutableState):
            engine.transition_task(
                tid,
                TransitionTaskRequest(
                    to_state=RemediationTaskState.VERIFYING, reason="bypass"
                ),
                actor_id="op",
            )
        with pytest.raises(RemediationImmutableState):
            engine.create_verification(
                CreateVerificationRequest(
                    task_id=tid,
                    verifier_id="op",
                    verification_state=RemediationVerificationState.APPROVED,
                ),
                actor_id="op",
            )
        db.rollback()
        from api.db_models_remediation_authority import RemAuthTask

        assert db.get(RemAuthTask, tid).task_state == "READY_FOR_REVIEW"
    finally:
        db.close()


def test_remediation_events_are_append_only(release):
    from api.db import get_sessionmaker
    from api.db_models_field_assessment import FaRemediationEvent

    tenant = f"tenant-i4-append-{uuid.uuid4().hex[:6]}"
    db = get_sessionmaker()()
    try:
        tid = _seed_governed_task(db, tenant)
        row = db.query(FaRemediationEvent).filter_by(remediation_id=tid).one()
        row.payload = {"forged": True}
        with pytest.raises(RuntimeError, match="append-only"):
            db.flush()
        db.rollback()
        row = db.query(FaRemediationEvent).filter_by(remediation_id=tid).one()
        db.delete(row)
        with pytest.raises(RuntimeError, match="append-only"):
            db.flush()
        db.rollback()
    finally:
        db.close()


def test_one_remediation_per_finding_is_a_database_identity(release):
    from sqlalchemy.exc import IntegrityError

    from api.db import get_sessionmaker
    from api.db_models_field_assessment import FaRemediationEvent

    tenant = f"tenant-i4-unique-{uuid.uuid4().hex[:6]}"
    db = get_sessionmaker()()
    try:
        _seed_governed_task(db, tenant)
        db.add(
            FaRemediationEvent(
                id=uuid.uuid4().hex,
                tenant_id=tenant,
                engagement_id="e",
                finding_id="f",
                remediation_id="another-task",
                sequence=1,
                event_type=CR.EV_OPENED,
                actor_kind=CR.ACTOR_CUSTOMER,
                actor_id="u2",
                membership_id="m2",
                payload={},
                content_sha256=CR.digest({}),
                event_sha256="c" * 64,
                idempotency_key="open-key-0002",
                correlation_id="c",
                recorded_at="2026-12-12T00:00:01Z",
                schema_version="1.0",
            )
        )
        with pytest.raises(IntegrityError):
            db.commit()
        db.rollback()
    finally:
        db.close()


def test_operator_routes_refuse_portal_origin_in_the_handler():
    """Defense in depth below the disclosure gate: an operator remediation
    handler refuses a portal-origin request itself."""
    from fastapi import HTTPException
    from starlette.requests import Request

    from api.field_assessment_remediation import _refuse_portal_origin

    req = Request(
        {
            "type": "http",
            "method": "GET",
            "path": "/x",
            "headers": [(b"x-portal-source", b"client-portal")],
            "query_string": b"",
        }
    )
    with pytest.raises(HTTPException) as exc:
        _refuse_portal_origin(req)
    assert exc.value.status_code == 403
    assert exc.value.detail["code"] == "OPERATOR_ROUTE"


def test_every_route_binds_its_tenant_in_the_handler():
    """Each route resolves the caller tenant through the canonical resolver in
    its own body (plane-registry tenant binding); every operator route refuses
    a portal origin BEFORE resolving the tenant."""
    import ast
    import inspect

    import api.field_assessment_remediation as mod

    tree = ast.parse(inspect.getsource(mod))
    routes = [
        n
        for n in tree.body
        if isinstance(n, ast.FunctionDef)
        and any(
            isinstance(d, ast.Call)
            and isinstance(d.func, ast.Attribute)
            and d.func.attr in {"get", "post"}
            for d in n.decorator_list
        )
    ]
    assert len(routes) == 14  # 11 (I-4) + 3 attachment routes (I-4.1)

    def calls(fn: ast.FunctionDef) -> list[tuple[int, str]]:
        out = []
        for c in ast.walk(fn):
            if isinstance(c, ast.Call):
                f = c.func
                name = f.attr if isinstance(f, ast.Attribute) else getattr(f, "id", "")
                out.append((c.lineno, name))
        return sorted(out)

    operator_permissions = {"finding.read", "evidence.review", "finding.close"}
    for fn in routes:
        names = calls(fn)
        resolve = [ln for ln, n in names if n == "_resolve_caller_tenant"]
        assert len(resolve) == 1, fn.name
        src = ast.unparse(fn)
        if any(p in src for p in operator_permissions):
            refuse = [ln for ln, n in names if n == "_refuse_portal_origin"]
            assert refuse and refuse[0] < resolve[0], fn.name
