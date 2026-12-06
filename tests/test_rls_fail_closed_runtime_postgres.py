"""FG-RLS-FAIL-CLOSED-001 — runtime flows on PostgreSQL under fail-closed RLS.

The production identity split, not a superuser shortcut:
  * FG_DB_URL is a fresh LOGIN role that is NOSUPERUSER, NOBYPASSRLS and
    NOINHERIT and owns nothing (like production fg_app);
  * FG_DB_MIGRATION_URL is the owner (the test DSN), and the real
    api.db.init_db applies DDL there and grants the runtime role access.

Proves, with real canonical credentials through the full FastAPI app:
  * the governance learning, adaptive-intelligence and optimization routes
    (now on api.db.tenant_session) write, commit, re-read and stay
    tenant-isolated, including the very first request on a fresh pool, the
    case that failed when those routes had no tenant binding;
and, at the service layer with the binding the route dependency applies
(auth_ctx_db_session -> set_tenant_context), the four control-plane tables:
commands, receipts (tenant via the parent command), heartbeats and the
hash-chained ledger. The control-plane v2 write routes themselves currently
return 500 on PostgreSQL for two reasons that predate migration 0210 and
reproduce on unchanged ``main``: ``with db.begin()`` on a Session the tenant
binding already began, and a ledger sequence that overflows its ::INTEGER
bind. Both are tracked separately and are not asserted here.

Skips without FG_DB_URL (PostgreSQL), like the other Postgres modules.
All tenants, keys and rows are synthetic.
"""

from __future__ import annotations

import threading
import uuid
from collections.abc import Iterator
from dataclasses import dataclass
from typing import TYPE_CHECKING

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.engine import Engine, make_url
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session, sessionmaker

if TYPE_CHECKING:
    from fastapi.testclient import TestClient


def _pg_url() -> str:
    from tests.test_rls_fail_closed_postgres import _db_url

    return _db_url()


@dataclass
class Runtime:
    su: Engine
    runtime_url: str
    tenants: dict[str, str]
    keys: dict[tuple[str, str], str]
    client: TestClient

    def call(self, method: str, path: str, who: str, **kw):
        area = "cp" if path.startswith("/control-plane") else "gov"
        key = self.keys[(self.tenants[who], area)]
        return self.client.request(method, path, headers={"X-API-Key": key}, **kw)

    def su_rows(self, table: str, column: str = "tenant_id") -> dict[str, int]:
        with self.su.connect() as conn:
            rows = conn.execute(
                text(
                    f"SELECT {column}, count(*) FROM {table}"
                    f" WHERE {column} = ANY(:t) GROUP BY 1"
                ),
                {"t": list(self.tenants.values())},
            ).fetchall()
        return {r[0]: int(r[1]) for r in rows}


@pytest.fixture(scope="module")
def rt() -> Iterator[Runtime]:
    su_url = _pg_url()
    su = create_engine(su_url, future=True)
    from tests.test_rls_fail_closed_postgres import assert_expected_pg_major

    assert_expected_pg_major(su)
    role, password = f"fg_app_rt_{uuid.uuid4().hex[:8]}", uuid.uuid4().hex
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
        init_db()  # production split: DDL on the owner, grants to the runtime role
        tenants = {
            "A": f"syn-rt-a-{uuid.uuid4().hex[:8]}",
            "B": f"syn-rt-b-{uuid.uuid4().hex[:8]}",
        }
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

        scopes = {
            "cp": (
                "control-plane:read",
                "control-plane:admin",
                "control-plane:audit:read",
            ),
            "gov": ("governance:read", "governance:write"),
        }
        keys = {
            (t, area): mint_key(*sc, tenant_id=t)
            for t in tenants.values()
            for area, sc in scopes.items()
        }
        client = TestClient(build_app(auth_enabled=True), raise_server_exceptions=False)
        yield Runtime(
            su=su, runtime_url=runtime_url, tenants=tenants, keys=keys, client=client
        )
    finally:
        reset_engine_cache()
        mp.undo()
        reset_engine_cache()
        with su.begin() as conn:
            conn.execute(text(f"DROP OWNED BY {role}"))
            conn.execute(text(f"DROP ROLE {role}"))
        su.dispose()


def test_runtime_role_is_the_restricted_production_shape(rt: Runtime) -> None:
    role = make_url(rt.runtime_url).username
    with rt.su.connect() as conn:
        su, bypass = conn.execute(
            text("SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname = :r"),
            {"r": role},
        ).one()
        owns = conn.execute(
            text(
                "SELECT count(*) FROM pg_class WHERE relowner = (SELECT oid FROM pg_roles WHERE rolname = :r)"
            ),
            {"r": role},
        ).scalar()
    assert (su, bypass, owns) == (False, False, 0)
    from api.db import get_engine

    assert get_engine().url.username == role  # the app really runs as it


# ─────────────────────────────────────────────────────────────────────────────
# Governance routes over HTTP (api.db.tenant_session)
# ─────────────────────────────────────────────────────────────────────────────


def _ingest(rt: Runtime, who: str, category: str):
    return rt.call(
        "POST",
        "/governance-learning/ingest-outcome",
        who,
        json={
            "source_outcome_id": f"syn-outcome-{uuid.uuid4().hex[:10]}",
            "control_id": "syn-control",
            "outcome_classification": "IMPROVED",
            "score_delta": 5.0,
            "remediation_category": category,
        },
    )


def test_first_request_on_a_fresh_pool_is_bound(rt: Runtime) -> None:
    """A brand-new backend has no app.tenant_id at all: the unbound routes
    were denied here; reused connections only worked through the '' wildcard."""
    from api.db import reset_engine_cache

    reset_engine_cache()
    r = _ingest(rt, "A", f"syn-fresh-{uuid.uuid4().hex[:6]}")
    assert r.status_code == 201, r.text
    assert r.json()["tenant_id"] == rt.tenants["A"]


def test_governance_learning_write_commit_reread_and_isolation(rt: Runtime) -> None:
    category = f"syn-cat-{uuid.uuid4().hex[:6]}"
    before = rt.su_rows("fa_governance_learning_records")
    r = _ingest(rt, "A", category)
    assert r.status_code == 201, r.text  # ingest commits, then re-reads the row
    rec = r.json()
    after = rt.su_rows("fa_governance_learning_records")
    assert after.get(rt.tenants["A"], 0) == before.get(rt.tenants["A"], 0) + 1
    assert after.get(rt.tenants["B"], 0) == before.get(rt.tenants["B"], 0)

    q = {"remediation_category": category}
    mine = rt.call("GET", "/governance-learning/learning-records", "A", params=q)
    assert mine.status_code == 200 and [x["id"] for x in mine.json()["records"]] == [
        rec["id"]
    ]
    theirs = rt.call("GET", "/governance-learning/learning-records", "B", params=q)
    assert theirs.status_code == 200 and theirs.json()["records"] == []
    agg = rt.call("GET", "/governance-learning/aggregates", "A")
    assert agg.status_code == 200
    assert category in {a["remediation_category"] for a in agg.json()["aggregates"]}
    assert category not in {
        a["remediation_category"]
        for a in rt.call("GET", "/governance-learning/aggregates", "B").json()[
            "aggregates"
        ]
    }


def test_adaptive_intelligence_track_and_isolation(rt: Runtime) -> None:
    rec_id = f"syn-rec-{uuid.uuid4().hex[:8]}"
    r = rt.call(
        "POST",
        "/governance-adaptive-intelligence/track",
        "A",
        json={
            "recommendation_id": rec_id,
            "recommendation_type": "remediation",
            "recommendation_reason": "synthetic",
            "recommendation_confidence": "HIGH",
        },
    )
    assert r.status_code == 201, r.text
    assert r.json()["tenant_id"] == rt.tenants["A"]
    mine = rt.call("GET", "/governance-adaptive-intelligence/recommendations", "A")
    assert rec_id in {x["recommendation_id"] for x in mine.json()}
    theirs = rt.call("GET", "/governance-adaptive-intelligence/recommendations", "B")
    assert theirs.status_code == 200
    assert rec_id not in {x["recommendation_id"] for x in theirs.json()}
    assert (
        rt.su_rows("fa_governance_recommendation_history").get(rt.tenants["A"], 0) >= 1
    )


def test_optimization_recalculate_and_reads_stay_scoped(rt: Runtime) -> None:
    r = rt.call("POST", "/governance-optimization/recalculate", "A", json={})
    assert r.status_code == 200, r.text
    assert r.json()["tenant_id"] == rt.tenants["A"]
    for path in (
        "/governance-optimization/decisions",
        "/governance-optimization/aggregates",
    ):
        for who in ("A", "B"):
            res = rt.call("GET", path, who)
            assert res.status_code == 200, (path, who, res.text)
            rows = (
                res.json()
                if isinstance(res.json(), list)
                else res.json().get("items", [])
            )
            assert all(x.get("tenant_id") == rt.tenants[who] for x in rows), (path, who)


# ─────────────────────────────────────────────────────────────────────────────
# Control plane: commands, receipts, heartbeats, ledger (service layer)
# ─────────────────────────────────────────────────────────────────────────────


def _cp_session(rt: Runtime, who: str) -> Session:
    """What auth_ctx_db_session hands the control-plane routes."""
    from api.db import get_sessionmaker, set_tenant_context

    db = get_sessionmaker()()
    set_tenant_context(db, rt.tenants[who])
    return db


def test_control_plane_command_receipt_ledger_heartbeat_flow(
    rt: Runtime, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Pre-existing, separate defect: services.cp_ledger._next_seq returns a
    # microsecond timestamp (~1.8e15) bound as ::INTEGER (ORM Integer), so every
    # ledger append fails on PostgreSQL with "integer out of range", on
    # unchanged main too and with no RLS involved. Replace only the sequence
    # source with a small counter so the real service flow can run.
    import itertools

    import services.cp_ledger as cp_ledger

    counter = itertools.count(1)
    monkeypatch.setattr(cp_ledger, "_next_seq", lambda: next(counter))
    from services.cp_commands import ERR_UNKNOWN_COMMAND_ID, get_command_service
    from services.cp_heartbeats import get_heartbeat_service
    from services.cp_ledger import get_ledger

    a, b = rt.tenants["A"], rt.tenants["B"]
    svc, hb, ledger = get_command_service(), get_heartbeat_service(), get_ledger()
    agent = f"syn-agent-{uuid.uuid4().hex[:6]}"

    db = _cp_session(rt, "A")
    try:
        cmd = svc.create_command(
            db_session=db,
            ledger=ledger,
            tenant_id=a,
            actor_id="syn-actor",
            actor_role="tenant_admin",
            target_type="module",
            target_id=agent,
            command="restart",
            reason="synthetic runtime proof",
            idempotency_key=uuid.uuid4().hex,
            trace_id="syn-trace",
            client_ip=None,
        )
        hb.upsert(db_session=db, entity_type="agent", entity_id=agent, tenant_id=a)
        db.commit()
    finally:
        db.close()
    assert rt.su_rows("control_plane_commands").get(a, 0) >= 1  # persisted
    assert rt.su_rows("control_plane_heartbeats").get(a, 0) >= 1

    # Tenant B: cannot see, receipt or chain onto tenant A's command.
    db = _cp_session(rt, "B")
    try:
        assert all(
            c["command_id"] != cmd.command_id for c in svc.get_commands(db, b, False)
        )
        with pytest.raises(ValueError, match=ERR_UNKNOWN_COMMAND_ID):
            svc.submit_receipt(
                db_session=db,
                ledger=ledger,
                command_id=cmd.command_id,
                executor_id="syn-executor-b",
                executor_type="agent",
                ok=True,
            )
        assert hb.get_heartbeats(db, b, False) == []
        assert all(e["tenant_id"] == b for e in ledger.get_events(db, b, False))
    finally:
        db.rollback()
        db.close()

    db = _cp_session(rt, "A")
    try:
        rec = svc.submit_receipt(
            db_session=db,
            ledger=ledger,
            command_id=cmd.command_id,
            executor_id="syn-executor-a",
            executor_type="agent",
            ok=True,
            duration_ms=5,
        )
        db.commit()
    finally:
        db.close()

    db = _cp_session(rt, "A")
    try:
        receipts = svc.get_receipts(db, cmd.command_id, a, False)
        assert [r["receipt_id"] for r in receipts] == [rec.receipt_id]
        assert [
            c["status"]
            for c in svc.get_commands(db, a, False)
            if c["command_id"] == cmd.command_id
        ] == ["completed"]
        assert {h["entity_id"] for h in hb.get_heartbeats(db, a, False)} >= {agent}
        events = ledger.get_events(db, a, False)
        assert {"cp_command_created", "cp_receipt_submitted"} <= {
            e["event_type"] for e in events
        }
        assert all(e["tenant_id"] == a for e in events)
        assert ledger.verify_chain(db, tenant_id=a).ok
        db.commit()
        # Transaction-local binding is gone after the commit: nothing visible.
        assert svc.get_commands(db, a, False) == []
    finally:
        db.close()

    db = _cp_session(rt, "B")
    try:
        assert svc.get_receipts(db, cmd.command_id, b, False) == []
        visible_to_b = db.execute(
            text(
                "SELECT count(*) FROM control_plane_command_receipts"
                " WHERE command_id::text = :c"
            ),
            {"c": cmd.command_id},
        ).scalar()
        assert visible_to_b == 0  # receipts inherit the parent command's tenant
    finally:
        db.close()


# ─────────────────────────────────────────────────────────────────────────────
# api.db.bind_tenant_session edge cases on the runtime role
# ─────────────────────────────────────────────────────────────────────────────


def _visible_learning(db: Session) -> set[str]:
    return {
        r[0]
        for r in db.execute(
            text("SELECT DISTINCT tenant_id FROM fa_governance_learning_aggregates")
        )
    }


def _runtime_sm(rt: Runtime) -> sessionmaker:
    from api.db import get_engine

    return sessionmaker(bind=get_engine(), autoflush=False, future=True)


def _ensure_aggregates(rt: Runtime) -> None:
    for who in ("A", "B"):
        assert _ingest(rt, who, f"syn-edge-{uuid.uuid4().hex[:6]}").status_code == 201


def test_savepoint_rollback_keeps_the_tenant_binding(rt: Runtime) -> None:
    from api.db import bind_tenant_session

    _ensure_aggregates(rt)
    with _runtime_sm(rt)() as db:
        bind_tenant_session(db, rt.tenants["A"])
        sp = db.begin_nested()
        assert _visible_learning(db) == {rt.tenants["A"]}
        sp.rollback()
        assert _visible_learning(db) == {rt.tenants["A"]}
        db.commit()
        assert _visible_learning(db) == {rt.tenants["A"]}


def test_two_bound_sessions_at_once_stay_isolated(rt: Runtime) -> None:
    from api.db import bind_tenant_session

    _ensure_aggregates(rt)
    barrier = threading.Barrier(2, timeout=30)
    seen: dict[str, set[str]] = {}
    errors: list[BaseException] = []
    sm = _runtime_sm(rt)

    def work(who: str) -> None:
        try:
            with sm() as db:
                bind_tenant_session(db, rt.tenants[who])
                barrier.wait()
                db.commit()  # each re-binds its own tenant for the next transaction
                seen[who] = _visible_learning(db)
                barrier.wait()
        except BaseException as exc:
            errors.append(exc)

    threads = [threading.Thread(target=work, args=(w,)) for w in ("A", "B")]
    for t in threads:
        t.start()
    for t in threads:
        t.join(60)
    assert not errors, errors
    assert seen == {"A": {rt.tenants["A"]}, "B": {rt.tenants["B"]}}


def test_failed_rebind_raises_instead_of_running_unbound(
    rt: Runtime, monkeypatch
) -> None:
    import api.db as dbmod

    _ensure_aggregates(rt)
    with _runtime_sm(rt)() as db:
        dbmod.bind_tenant_session(db, rt.tenants["A"])
        assert _visible_learning(db) == {rt.tenants["A"]}
        db.commit()
        monkeypatch.setattr(
            dbmod,
            "_TENANT_CONTEXT_SQL",
            text(
                "SELECT set_config('app.tenant_id', :tenant_id, true) FROM no_such_table"
            ),
        )
        with pytest.raises(DBAPIError):
            _visible_learning(db)  # the new transaction's bind fails: no query runs
        db.rollback()
    monkeypatch.undo()
    with _runtime_sm(rt)() as db:  # the pooled connection is clean afterwards
        assert db.execute(
            text("SELECT current_setting('app.tenant_id', true)")
        ).scalar() in (None, "")
        assert _visible_learning(db) == set()
