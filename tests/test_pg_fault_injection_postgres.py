"""FG-C1-PG-RUNTIME-INTEGRITY-001 (H-06) — executed failure and retry semantics.

This subsystem is NOT standalone. It is a tenant-scoped component of the Field Assessment Engagement Substrate.

Bounded fault injection on a real PostgreSQL major (16 and 18 in CI) against
the restricted runtime role, over HTTP, with two synthetic tenants. Faults are
injected only into this test's own role and sessions (role LOGIN/attributes,
SQLAlchemy session events, a row lock held by the owner); nothing in the
application changes. Representative repaired operations: an operator write
(PATCH observation), a report lifecycle step (QA approval) and an evidence
mutation (scan-result ingest).

Classes: A database unavailable before the mutation; B connection lost before
COMMIT; C a statement failure inside the transaction; D a statement timeout;
E a failure after COMMIT (post-commit read); F retry after a rolled-back
attempt; G retry after a committed attempt; H connection reuse after failed
transactions; I concurrent equivalent requests; J audit across failure and
retry. Each asserts: no success response for an uncommitted effect, nothing
committed when the transaction failed, the committed state when it did not,
one audit event per committed write, the right tenant, no automatic retry.

Skips without FG_DB_URL (PostgreSQL); fails when FG_EXPECT_PG_MAJOR is set.
"""

from __future__ import annotations

import threading
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from types import SimpleNamespace
from typing import Any

import pytest
from sqlalchemy import event, text
from sqlalchemy.pool import QueuePool
from sqlalchemy.orm import Session

from tests.pg_runtime_support import released_engagement, restricted_runtime

BASE = "/field-assessment/engagements"
_OBSERVATION = {
    "domain": "ai_governance",
    "observation_type": "gap",
    "severity": "high",
    "title": "Fault injection baseline",
    "description": "Synthetic observation.",
}
_SCAN = {
    "source_type": "microsoft_graph",
    "schema_version": "1.0",
    "collected_at": "2026-05-25T00:00:00Z",
    "raw_payload": {"users": []},
    "object_count": 0,
}


@pytest.fixture(scope="module")
def pg() -> Iterator[SimpleNamespace]:
    with restricted_runtime("fault") as ns:
        yield ns


def _observation(pg: SimpleNamespace, w: str = "A") -> dict[str, Any]:
    e = released_engagement(pg, w)
    r = e["author"].post(f"{BASE}/{e['eid']}/observations", json=_OBSERVATION)
    assert r.status_code in (200, 201), r.text
    e["oid"] = r.json()["id"]
    e["url"] = f"{BASE}/{e['eid']}/observations/{e['oid']}"
    return e


def _title(pg: SimpleNamespace, oid: str) -> str:
    return pg.owner_sql("SELECT title FROM fa_field_observations WHERE id = :o", o=oid)[
        0
    ][0]


def _audits(pg: SimpleNamespace, eid: str, event_type: str) -> int:
    return pg.owner_sql(
        "SELECT count(*) FROM fa_engagement_audit_events"
        " WHERE engagement_id = :e AND event_type = :t",
        e=eid,
        t=event_type,
    )[0][0]


def _no_tenant_data(r: Any) -> None:
    """A failure response discloses no record content."""
    assert r.status_code >= 400, (r.status_code, r.text)
    body = r.text
    for field in ("Fault injection", "Synthetic observation", "raw_payload"):
        assert field not in body, body


_WRITERS: dict[int, set[str]] = {}


def _record_writes(session: Session, *_: Any) -> None:
    """before_flush: remember which models each tenant-bound session writes."""
    if session.info.get("fg_tenant_id"):
        _WRITERS.setdefault(id(session), set()).update(
            type(o).__name__ for o in list(session.dirty) + list(session.new)
        )


def _is_fa_write(session: Session, model: str) -> bool:
    return model in _WRITERS.get(id(session), set()) or (
        bool(session.info.get("fg_tenant_id"))
        and any(
            type(o).__name__ == model for o in list(session.dirty) + list(session.new)
        )
    )


@pytest.fixture(autouse=True)
def _track_writes() -> Iterator[None]:
    _WRITERS.clear()
    event.listen(Session, "before_flush", _record_writes)
    try:
        yield
    finally:
        event.remove(Session, "before_flush", _record_writes)
        _WRITERS.clear()


@contextmanager
def _session_hook(name: str, fn: Any) -> Iterator[None]:
    event.listen(Session, name, fn)
    try:
        yield
    finally:
        event.remove(Session, name, fn)


def _kill_own_connection(pg: SimpleNamespace, session: Session) -> None:
    dbapi = session.connection().connection.dbapi_connection
    assert dbapi is not None
    pid = dbapi.info.backend_pid
    pg.owner_sql("SELECT pg_terminate_backend(:p, 5000)", p=pid)


# --------------------------------------------------------------------------
# A. database unavailable before the mutation
# --------------------------------------------------------------------------


def test_database_unavailable_before_mutation_fails_closed_then_retry(pg) -> None:
    e = _observation(pg)
    before = _audits(pg, e["eid"], "observation.updated")
    with pg.su.begin() as conn:
        conn.execute(text(f"ALTER ROLE {pg.role} NOLOGIN"))
        conn.execute(
            text(
                "SELECT pg_terminate_backend(pid, 5000) FROM pg_stat_activity"
                " WHERE usename = :r"
            ),
            {"r": pg.role},
        )
    try:
        r = e["author"].patch(e["url"], json={"title": "During outage"})
        _no_tenant_data(r)
        assert r.status_code in (401, 403, 500, 503), (r.status_code, r.text)
    finally:
        with pg.su.begin() as conn:
            conn.execute(text(f"ALTER ROLE {pg.role} LOGIN"))
    assert _title(pg, e["oid"]) == _OBSERVATION["title"]
    assert _audits(pg, e["eid"], "observation.updated") == before
    r = e["author"].patch(e["url"], json={"title": "After outage"})  # F
    assert r.status_code == 200 and r.json()["tenant_id"] == pg.tenants["A"], r.text
    assert _title(pg, e["oid"]) == "After outage"
    assert _audits(pg, e["eid"], "observation.updated") == before + 1


# --------------------------------------------------------------------------
# B. connection lost before COMMIT (+ F, J, no automatic retry)
# --------------------------------------------------------------------------


@pytest.mark.parametrize("operation", ["observation_patch", "qa_approve"])
def test_connection_lost_before_commit_rolls_back_then_retry_applies_once(
    pg, operation: str
) -> None:
    from tests._assurance_actors import reviewer

    if operation == "observation_patch":
        e = _observation(pg)
        model, call = (
            "FaFieldObservation",
            lambda: e["author"].patch(e["url"], json={"title": "Committed once"}),
        )
    else:
        e = released_engagement(pg)
        rid = e["rep"]["report_id"]
        qa = pg.client(
            **{"X-API-Key": pg.author["A"], **reviewer("auth0|fault-independent-qa")}
        )
        model, call = (
            "FaReportQaDecision",
            lambda: qa.post(
                f"{BASE}/{e['eid']}/reports/{rid}/qa-approve",
                json={"reviewer_name": "QA"},
            ),
        )
    attempts: list[int] = []

    def kill_before_commit(session: Session) -> None:
        if _is_fa_write(session, model):
            attempts.append(1)
            _kill_own_connection(pg, session)

    with _session_hook("before_commit", kill_before_commit):
        r = call()
    assert attempts == [1]  # one attempt: the application does not retry
    _no_tenant_data(r)
    assert r.status_code >= 500, (r.status_code, r.text)
    if operation == "observation_patch":
        assert _title(pg, e["oid"]) == _OBSERVATION["title"]
        assert _audits(pg, e["eid"], "observation.updated") == 0
    else:
        assert (
            pg.owner_sql(
                "SELECT qa_approved_by FROM governance_reports WHERE id = :r", r=rid
            )[0][0]
            is None
        )
        assert (
            pg.owner_sql(
                "SELECT count(*) FROM fa_report_qa_decisions WHERE report_id = :r",
                r=rid,
            )[0][0]
            == 0
        )
    r = call()  # F: retry after a rolled-back attempt
    assert r.status_code == 200, r.text
    if operation == "observation_patch":
        assert _title(pg, e["oid"]) == "Committed once"
        assert _audits(pg, e["eid"], "observation.updated") == 1
    else:
        assert (
            pg.owner_sql(
                "SELECT count(*) FROM fa_report_qa_decisions WHERE report_id = :r"
                " AND decision = 'approved'",
                r=rid,
            )[0][0]
            == 1
        )
        again = call()  # one-time operation: a further retry is refused
        assert again.status_code == 409, again.text


# --------------------------------------------------------------------------
# C. statement failure inside the transaction (+ F, J)
# --------------------------------------------------------------------------


def test_statement_failure_rolls_back_without_partial_effects(pg, monkeypatch) -> None:
    import api.field_assessment as fa

    e = _observation(pg)
    real = fa.emit_engagement_audit_event
    failed: list[int] = []

    def failing_audit(db: Session, **kw: Any) -> Any:
        if not failed and kw.get("event_type") == "observation.updated":
            failed.append(1)
            db.execute(text("SELECT 1 / 0"))  # a real statement failure
        return real(db, **kw)

    monkeypatch.setattr(fa, "emit_engagement_audit_event", failing_audit)
    r = e["author"].patch(e["url"], json={"title": "Partial"})
    _no_tenant_data(r)
    assert r.status_code >= 500 and failed == [1]
    assert _title(pg, e["oid"]) == _OBSERVATION["title"]
    assert _audits(pg, e["eid"], "observation.updated") == 0
    r = e["author"].patch(e["url"], json={"title": "Whole"})
    assert r.status_code == 200 and r.json()["title"] == "Whole", r.text
    assert _audits(pg, e["eid"], "observation.updated") == 1


# --------------------------------------------------------------------------
# D. statement timeout (+ F)
# --------------------------------------------------------------------------


def test_statement_timeout_cancels_without_effect_then_retry(pg) -> None:
    from api.db import reset_engine_cache

    e = _observation(pg)
    holding, release = threading.Event(), threading.Event()

    def hold_row() -> None:
        with pg.su.begin() as conn:
            conn.execute(
                text("SELECT 1 FROM fa_field_observations WHERE id = :o FOR UPDATE"),
                {"o": e["oid"]},
            )
            holding.set()
            release.wait(timeout=60)

    with pg.su.begin() as conn:
        conn.execute(text(f"ALTER ROLE {pg.role} SET statement_timeout = '400ms'"))
    reset_engine_cache()  # new connections pick up the role setting
    th = threading.Thread(target=hold_row)
    th.start()
    try:
        assert holding.wait(timeout=30)
        r = e["author"].patch(e["url"], json={"title": "Timed out"})
        _no_tenant_data(r)
        assert r.status_code >= 500, (r.status_code, r.text)
    finally:
        release.set()
        th.join(timeout=60)
        with pg.su.begin() as conn:
            conn.execute(text(f"ALTER ROLE {pg.role} RESET statement_timeout"))
        reset_engine_cache()
    assert _title(pg, e["oid"]) == _OBSERVATION["title"]
    assert _audits(pg, e["eid"], "observation.updated") == 0
    r = e["author"].patch(e["url"], json={"title": "After timeout"})
    assert r.status_code == 200, r.text
    assert _audits(pg, e["eid"], "observation.updated") == 1


# --------------------------------------------------------------------------
# E. failure after COMMIT (+ G: retry after a committed attempt)
# --------------------------------------------------------------------------


@pytest.mark.parametrize("operation", ["observation_patch", "scan_ingest"])
def test_post_commit_failure_never_hides_the_committed_mutation(
    pg, operation: str
) -> None:
    """The write committed; the read after COMMIT fails. The response is an
    error (never a success for an unconfirmed read), the mutation and its
    audit event are durable, and the retry semantics are the route's own:
    PATCH converges (same state, one more audited request); scan-result
    ingest is idempotent for an identical payload (the retry returns the
    committed scan result, no second row)."""
    e = (
        _observation(pg)
        if operation == "observation_patch"
        else released_engagement(pg)
    )
    model = "FaScanResult" if operation == "scan_ingest" else "FaFieldObservation"
    state = {"committed": False, "failed": 0}

    def mark(session: Session) -> None:
        if _is_fa_write(session, model):
            state["committed"] = True

    def fail_next_begin(session: Session, *_: Any) -> None:
        if state["committed"] and not state["failed"]:
            state["failed"] = 1
            raise RuntimeError("injected post-commit read failure")

    def call() -> Any:
        if operation == "observation_patch":
            return e["author"].patch(e["url"], json={"title": "Durable"})
        return e["author"].post(f"{BASE}/{e['eid']}/scan-results", json=_SCAN)

    def scans() -> int:
        return pg.owner_sql(
            "SELECT count(*) FROM fa_scan_results WHERE engagement_id = :e",
            e=e["eid"],
        )[0][0]

    scans_before = scans()
    with (
        _session_hook("before_commit", mark),
        _session_hook("after_begin", fail_next_begin),
    ):
        r = call()
    assert state == {"committed": True, "failed": 1}
    _no_tenant_data(r)
    assert r.status_code >= 500, (r.status_code, r.text)
    if operation == "observation_patch":
        assert _title(pg, e["oid"]) == "Durable"  # committed, not rolled back
        assert _audits(pg, e["eid"], "observation.updated") == 1
        r = call()  # G
        assert r.status_code == 200 and r.json()["title"] == "Durable", r.text
        assert _audits(pg, e["eid"], "observation.updated") == 2
        assert (
            pg.owner_sql(
                "SELECT count(*) FROM fa_field_observations WHERE id = :o", o=e["oid"]
            )[0][0]
            == 1
        )
    else:
        assert scans() == scans_before + 1  # committed despite the error
        (committed_id,) = pg.owner_sql(
            "SELECT id FROM fa_scan_results WHERE engagement_id = :e"
            " ORDER BY created_at DESC, id DESC LIMIT 1",
            e=e["eid"],
        )[0]
        r = call()  # G: identical payload -> the committed scan result
        assert r.status_code in (200, 201), r.text
        assert scans() == scans_before + 1
        assert r.json()["id"] == committed_id
        assert r.json()["tenant_id"] == pg.tenants["A"]


def test_observation_create_is_intentionally_not_idempotent(pg) -> None:
    """Observation creation has no idempotency key and no post-commit read:
    a client that repeats the request (for example after its own timeout)
    creates a second observation, each audited once. Existing contract,
    executed and recorded; not changed by this repair."""
    e = released_engagement(pg)
    body = dict(_OBSERVATION, title="Created twice")
    codes = [
        e["author"].post(f"{BASE}/{e['eid']}/observations", json=body).status_code
        for _ in range(2)
    ]
    assert codes == [201, 201] or codes == [200, 200], codes
    assert (
        pg.owner_sql(
            "SELECT count(*) FROM fa_field_observations WHERE engagement_id = :e"
            " AND title = 'Created twice'",
            e=e["eid"],
        )[0][0]
        == 2
    )
    assert _audits(pg, e["eid"], "observation.captured") == 2


# --------------------------------------------------------------------------
# I. concurrent equivalent requests
# --------------------------------------------------------------------------


def test_concurrent_equivalent_requests_are_each_recorded_once(pg) -> None:
    from tests._assurance_actors import reviewer

    e = _observation(pg)
    with ThreadPoolExecutor(max_workers=6) as pool:
        codes = list(
            pool.map(
                lambda _: (
                    e["author"]
                    .patch(e["url"], json={"title": "Same value"})
                    .status_code
                ),
                range(8),
            )
        )
    assert codes == [200] * 8
    assert _title(pg, e["oid"]) == "Same value"
    assert _audits(pg, e["eid"], "observation.updated") == 8

    rel = released_engagement(pg)
    rid = rel["rep"]["report_id"]
    qa = pg.client(
        **{"X-API-Key": pg.author["A"], **reviewer("auth0|fault-concurrent-qa")}
    )
    with ThreadPoolExecutor(max_workers=6) as pool:
        qa_codes = list(
            pool.map(
                lambda _: (
                    qa.post(
                        f"{BASE}/{rel['eid']}/reports/{rid}/qa-approve",
                        json={"reviewer_name": "QA"},
                    ).status_code
                ),
                range(6),
            )
        )
    assert qa_codes.count(200) == 1 and 500 not in qa_codes, qa_codes
    assert set(qa_codes) <= {200, 409}, qa_codes
    assert (
        pg.owner_sql(
            "SELECT count(*) FROM fa_report_qa_decisions WHERE report_id = :r"
            " AND decision = 'approved'",
            r=rid,
        )[0][0]
        == 1
    )


# --------------------------------------------------------------------------
# H. connection reuse after the failed transactions above
# --------------------------------------------------------------------------


def test_connections_reused_after_failures_carry_no_tenant(pg) -> None:
    from api.db import get_engine

    b = _observation(pg, "B")
    r = b["author"].patch(b["url"], json={"title": "Tenant B after faults"})
    assert r.status_code == 200 and r.json()["tenant_id"] == pg.tenants["B"]
    engine = get_engine()
    pool = engine.pool
    assert isinstance(pool, QueuePool)
    conns = [engine.connect() for _ in range(pool.size())]
    try:
        for conn in conns:
            assert (
                conn.execute(
                    text("SELECT current_setting('app.tenant_id', true)")
                ).scalar()
                or ""
            ) == ""
            assert (
                conn.execute(
                    text("SELECT count(*) FROM fa_field_observations")
                ).scalar()
                == 0
            )
            conn.rollback()
    finally:
        for conn in conns:
            conn.close()
    visible = pg.runtime_sql(
        "SELECT DISTINCT tenant_id FROM fa_field_observations", tenant=pg.tenants["B"]
    )
    assert [x[0] for x in visible] == [pg.tenants["B"]]
