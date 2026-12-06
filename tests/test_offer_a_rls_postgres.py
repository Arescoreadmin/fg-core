"""FG-OFFER-A-RLS-001 — Offer A report/control tenant RLS on real PostgreSQL.

Eleven tenant-bearing tables on the Offer A path had no RLS in production
(FG-PRODUCTION-RLS-PROOF-001, Phase B: relrowsecurity = false, no policy,
fg_app full DML) and no migration created them: only ORM create_all did.
Migration 0212 adopts them (CREATE TABLE/INDEX IF NOT EXISTS, compiled from
the models) and states their protection (ENABLE + FORCE + the 0210/0211
fail-closed permissive + restrictive pair).

Three independently constructed databases:

  A  fresh install, init_db order: create_all of every model, then every
     migration. Checked before 0212 (unprotected) and after.
  B  production history: migrations 0001-0211 one deploy at a time with no ORM
     table pre-created, then the startup create_all (which is how production
     got these tables, without RLS), then 0212 through the runner.
  C  migrations-only runner on an empty database (CI DB Postgres Verify, the
     compose frostgate-migrate service): 0212 itself creates the tables; a
     later application startup (create_all) changes nothing.

All three must end in the same catalog: columns, types, nullability, keys,
indexes, RLS flags and policies. Every isolation check runs on every path as a
LOGIN role that is NOSUPERUSER, NOBYPASSRLS, NOINHERIT and owns nothing (the
production fg_app shape), on a really pooled connection.

Skips without FG_DB_URL (superuser DSN of a disposable database); fails when
FG_EXPECT_PG_MAJOR is set. All tenants and rows are synthetic.
"""

from __future__ import annotations

import time
import uuid
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import Any

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy import types as sa_types
from sqlalchemy.engine import Engine, make_url
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import NullPool

from api.db import _ensure_models_imported, set_tenant_context
from api.db_migrations import apply_migrations
from api.db_models import Base
from tests.test_fa_rls_drift_postgres import (
    _apply_one_by_one,
    _drop_database,
    _new_database,
)
from tests.test_rls_fail_closed_postgres import (
    BAD_CONTEXTS,
    _db_url,
    _drop_role,
    _make_role,
    _policies,
    _rls_state,
    _url,
    assert_expected_pg_major,
)
from tools.ci.check_core_rls import OFFER_A_REPAIR_MIGRATION, OFFER_A_REPAIRED_TABLES

VERSION = OFFER_A_REPAIR_MIGRATION[:4]  # "0212"
TABLES = sorted(OFFER_A_REPAIRED_TABLES)
PATHS = ("A", "B", "C")
ROWS = 2


def _state(engine: Engine) -> dict[str, Any]:
    out: dict[str, Any] = {}
    with engine.connect() as conn:
        present = {
            r[0]
            for r in conn.execute(
                text("SELECT tablename FROM pg_tables WHERE schemaname = 'public'")
            )
        }
    for t in TABLES:
        out[t] = (
            (_rls_state(engine, t), len(_policies(engine, t))) if t in present else None
        )
    return out


def _applied(engine: Engine) -> set[str]:
    with engine.connect() as conn:
        return {
            r[0] for r in conn.execute(text("SELECT version FROM schema_migrations"))
        }


@dataclass
class Built:
    path: str
    engine: Engine
    name: str
    before: dict[str, Any]
    applied: list[str]


@pytest.fixture(scope="module")
def su_engine() -> Iterator[Engine]:
    engine = create_engine(_db_url(), future=True)
    print(f"PostgreSQL major version: {assert_expected_pg_major(engine)}")
    _ensure_models_imported()
    yield engine
    engine.dispose()


@pytest.fixture(scope="module")
def built(su_engine: Engine) -> Iterator[dict[str, Built]]:
    out: dict[str, Built] = {}
    try:
        a, a_name = _new_database(su_engine, "fg_oa_patha")
        Base.metadata.create_all(a)
        _apply_one_by_one(a, VERSION)
        out["A"] = Built("A", a, a_name, _state(a), [])
        out["A"].applied = apply_migrations(a)

        b, b_name = _new_database(su_engine, "fg_oa_pathb")
        _apply_one_by_one(b, VERSION)
        Base.metadata.create_all(b, checkfirst=True)  # production's startup
        before_b = _state(b)
        out["B"] = Built("B", b, b_name, before_b, apply_migrations(b))

        c, c_name = _new_database(su_engine, "fg_oa_pathc")
        applied_c = apply_migrations(c)  # migrations only: no ORM at all
        before_c = _state(c)
        Base.metadata.create_all(c, checkfirst=True)  # a later app startup
        out["C"] = Built("C", c, c_name, before_c, applied_c)
        yield out
    finally:
        for x in out.values():
            _drop_database(su_engine, x.engine, x.name)


# ─────────────────────────────────────────────────────────────────────────────
# Reproduction and construction parity
# ─────────────────────────────────────────────────────────────────────────────


def test_server_is_the_expected_postgresql_major(su_engine: Engine) -> None:
    assert assert_expected_pg_major(su_engine) in (16, 18)


def test_before_0212_every_table_is_unprotected_as_in_production(
    built: dict[str, Built],
) -> None:
    """Paths A and B reproduce the Phase B production state: the tables exist
    (create_all) with RLS off and no policy."""
    for path in ("A", "B"):
        assert built[path].before == dict.fromkeys(TABLES, ((False, False), 0)), path


def test_0212_is_applied_on_every_path(built: dict[str, Built]) -> None:
    # 0212 first; later migrations (0213+) may follow it in the same run
    for path in ("A", "B"):
        applied = built[path].applied
        assert applied[0] == VERSION and all(v > VERSION for v in applied[1:]), path
    assert VERSION in built["C"].applied
    for b in built.values():
        assert _state(b.engine) == dict.fromkeys(TABLES, ((True, True), 2)), b.path


def test_migrations_only_runner_creates_and_protects_the_tables(
    built: dict[str, Built],
) -> None:
    """Without 0212's adoption the migrations-only path had none of them."""
    assert built["C"].before == dict.fromkeys(TABLES, ((True, True), 2))


def _signature(engine: Engine) -> dict[str, Any]:
    with engine.connect() as conn:
        cols = conn.execute(
            text(
                "SELECT table_name, column_name, data_type, character_maximum_length,"
                " is_nullable, column_default FROM information_schema.columns"
                " WHERE table_schema = 'public' AND table_name = ANY(:t)"
                " ORDER BY table_name, ordinal_position"
            ),
            {"t": TABLES},
        ).fetchall()
        idx = conn.execute(
            text(
                "SELECT tablename, indexname, indexdef FROM pg_indexes"
                " WHERE schemaname = 'public' AND tablename = ANY(:t)"
                " ORDER BY tablename, indexname"
            ),
            {"t": TABLES},
        ).fetchall()
        cons = conn.execute(
            text(
                "SELECT c.relname, x.conname, x.contype, pg_get_constraintdef(x.oid)"
                " FROM pg_constraint x JOIN pg_class c ON c.oid = x.conrelid"
                " WHERE c.relname = ANY(:t) ORDER BY 1, 2"
            ),
            {"t": TABLES},
        ).fetchall()
        owner_runtime = conn.execute(
            text(
                "SELECT c.relname, c.relrowsecurity, c.relforcerowsecurity"
                " FROM pg_class c WHERE c.relname = ANY(:t) AND c.relkind = 'r'"
                " ORDER BY 1"
            ),
            {"t": TABLES},
        ).fetchall()
    policies = {
        t: sorted(
            (
                p["polname"],
                p["cmd"],
                p["polpermissive"],
                p["to_public"],
                p["qual"],
                p.get("chk") or p.get("with_check"),
            )
            for p in _policies(engine, t)
        )
        for t in TABLES
    }
    return {
        "columns": [tuple(r) for r in cols],
        "indexes": [tuple(r) for r in idx],
        "constraints": [tuple(r) for r in cons],
        "rls": [tuple(r) for r in owner_runtime],
        "policies": policies,
    }


def test_three_construction_paths_converge_on_one_catalog(
    built: dict[str, Built],
) -> None:
    sig = {p: _signature(b.engine) for p, b in built.items()}
    for part in ("columns", "indexes", "constraints", "rls", "policies"):
        assert sig["A"][part] == sig["B"][part], f"A/B {part}"
        assert sig["A"][part] == sig["C"][part], f"A/C {part}"
    # the adopted DDL kept 0066's index on the migrations-only path too
    assert any(
        i[1] == "ix_ga_candidates_tenant_engagement_scan_status"
        for i in sig["C"]["indexes"]
    )
    assert len({t for t, *_ in sig["A"]["columns"]}) == 11


def test_tenant_id_is_not_null_and_there_are_no_foreign_keys(
    built: dict[str, Built],
) -> None:
    sig = _signature(built["C"].engine)
    tenant = {r[0]: r[4] for r in sig["columns"] if r[1] == "tenant_id"}
    assert tenant == dict.fromkeys(TABLES, "NO")
    assert not [c for c in sig["constraints"] if c[2] == "f"]


# ─────────────────────────────────────────────────────────────────────────────
# Restricted-role runtime matrix (every path, every table)
# ─────────────────────────────────────────────────────────────────────────────


@dataclass
class Rt:
    path: str
    su: Engine
    role: str
    password: str
    pooled: Engine
    tenants: dict[str, str]
    ids: dict[tuple[str, str], list[str]] = field(default_factory=dict)
    extra: list[Engine] = field(default_factory=list)

    def sm(self, engine: Engine | None = None) -> sessionmaker:
        return sessionmaker(bind=engine or self.pooled, autoflush=False, future=True)

    def fresh(self) -> Engine:
        url = make_url(_url(self.su)).set(username=self.role, password=self.password)
        e = create_engine(url, future=True, poolclass=NullPool)
        self.extra.append(e)
        return e


def _pk(table: str) -> str:
    (pk,) = Base.metadata.tables[table].primary_key.columns
    return pk.name


def _values(table: str, tenant: str, **override: Any) -> dict[str, Any]:
    tbl = Base.metadata.tables[table]
    vals: dict[str, Any] = {}
    for c in tbl.columns:
        if c.name == "tenant_id":
            vals[c.name] = tenant
        elif c.primary_key:
            vals[c.name] = f"syn-{uuid.uuid4().hex[:24]}"
        elif not c.nullable and isinstance(c.type, sa_types.JSON):
            vals[c.name] = "[]"
        elif not c.nullable:
            try:
                pt = c.type.python_type
            except NotImplementedError:
                pt = str
            if pt is bool:
                vals[c.name] = False
            elif pt is int:
                vals[c.name] = 1
            elif pt is float:
                vals[c.name] = 0.5
            elif pt in (dict, list):
                vals[c.name] = "{}" if pt is dict else "[]"
            else:
                vals[c.name] = f"syn-{uuid.uuid4().hex[:10]}"
    vals.update(override)
    return vals


def _insert(conn, table: str, values: dict[str, Any], returning: bool = False):
    cols = ", ".join(values)
    params = ", ".join(f":{c}" for c in values)
    sql = f"INSERT INTO {table} ({cols}) VALUES ({params})"
    if returning:
        sql += f" RETURNING {_pk(table)}, tenant_id"
    return conn.execute(text(sql), values)


@pytest.fixture(scope="module", params=PATHS)
def rt(request, built: dict[str, Built]) -> Iterator[Rt]:
    path = request.param
    su = built[path].engine
    tenants = {
        w: f"syn-oa-{path.lower()}{w.lower()}-{uuid.uuid4().hex[:6]}" for w in "AB"
    }
    role, password = _make_role(su)
    url = make_url(_url(su)).set(username=role, password=password)
    pooled = create_engine(url, future=True, pool_size=1, max_overflow=0)
    h = Rt(path, su, role, password, pooled, tenants)
    try:
        with su.begin() as conn:
            for w, tenant in tenants.items():
                for table in TABLES:
                    for _ in range(ROWS):
                        v = _values(table, tenant)
                        _insert(conn, table, v)
                        h.ids.setdefault((w, table), []).append(v[_pk(table)])
        yield h
    finally:
        pooled.dispose()
        for e in h.extra:
            e.dispose()
        _drop_role(su, role)


def _seen(db: Session, h: Rt, table: str) -> dict[str, int]:
    rows = db.execute(text(f"SELECT tenant_id, count(*) FROM {table} GROUP BY 1"))
    known = {v: k for k, v in h.tenants.items()}
    out: dict[str, int] = {}
    for tid, n in rows:
        key = known.get(tid, "other")
        out[key] = out.get(key, 0) + int(n)
    return out


def _su_count(h: Rt, table: str, who: str) -> int:
    with h.su.connect() as conn:
        return int(
            conn.execute(
                text(f"SELECT count(*) FROM {table} WHERE tenant_id = :t"),
                {"t": h.tenants[who]},
            ).scalar_one()
        )


def test_runtime_role_is_the_production_shape(rt: Rt) -> None:
    with rt.su.connect() as conn:
        su, bypass, inherit, owns = conn.execute(
            text(
                "SELECT rolsuper, rolbypassrls, rolinherit, (SELECT count(*) FROM"
                " pg_class WHERE relowner = r.oid) FROM pg_roles r WHERE rolname = :r"
            ),
            {"r": rt.role},
        ).one()
    assert (su, bypass, inherit, owns) == (False, False, False, 0)
    for table in TABLES:  # positive control: both tenants have persisted rows
        assert _su_count(rt, table, "A") == ROWS and _su_count(rt, table, "B") == ROWS


@pytest.mark.parametrize("table", TABLES)
def test_ab_each_tenant_reads_only_its_own_rows(rt: Rt, table: str) -> None:
    for who in "AB":
        with rt.sm()() as db:
            set_tenant_context(db, rt.tenants[who])
            assert _seen(db, rt, table) == {who: ROWS}


@pytest.mark.parametrize("table", TABLES)
def test_ij_missing_empty_and_malformed_context_see_nothing(rt: Rt, table: str) -> None:
    with rt.fresh().connect() as conn:  # never bound
        assert conn.execute(text(f"SELECT count(*) FROM {table}")).scalar() == 0
    for ctx in ["", "syn-unknown-tenant", *BAD_CONTEXTS]:
        with rt.sm()() as db:
            db.execute(text("SELECT set_config('app.tenant_id', :c, true)"), {"c": ctx})
            assert db.execute(text(f"SELECT count(*) FROM {table}")).scalar() == 0, ctx


@pytest.mark.parametrize("table", TABLES)
def test_g_cross_tenant_and_contextless_insert_denied(rt: Rt, table: str) -> None:
    with rt.sm()() as db:
        set_tenant_context(db, rt.tenants["A"])
        with pytest.raises(DBAPIError, match="row-level security"):
            _insert(db, table, _values(table, rt.tenants["B"]))
    with rt.fresh().connect() as conn:
        with pytest.raises(DBAPIError, match="row-level security"):
            _insert(conn, table, _values(table, rt.tenants["A"]))
    assert _su_count(rt, table, "B") == ROWS


@pytest.mark.parametrize("table", TABLES)
def test_fh_cross_tenant_update_and_delete_touch_nothing(rt: Rt, table: str) -> None:
    pk = _pk(table)
    b_ids = rt.ids[("B", table)]
    with rt.sm()() as db:
        set_tenant_context(db, rt.tenants["A"])
        upd = db.execute(
            text(f"UPDATE {table} SET tenant_id = tenant_id WHERE {pk} = ANY(:i)"),
            {"i": b_ids},
        )
        assert upd.rowcount == 0
        dele = db.execute(
            text(f"DELETE FROM {table} WHERE {pk} = ANY(:i)"), {"i": b_ids}
        )
        assert dele.rowcount == 0
        db.commit()
    assert _su_count(rt, table, "B") == ROWS


@pytest.mark.parametrize("table", TABLES)
def test_l_moving_a_row_to_another_tenant_is_denied(rt: Rt, table: str) -> None:
    pk = _pk(table)
    with rt.sm()() as db:
        set_tenant_context(db, rt.tenants["A"])
        with pytest.raises(DBAPIError, match="row-level security"):
            db.execute(
                text(f"UPDATE {table} SET tenant_id = :b WHERE {pk} = :i"),
                {"b": rt.tenants["B"], "i": rt.ids[("A", table)][0]},
            )
    assert _su_count(rt, table, "A") == ROWS


@pytest.mark.parametrize("table", TABLES)
def test_n_returning_never_exposes_a_foreign_row(rt: Rt, table: str) -> None:
    pk = _pk(table)
    with rt.sm()() as db:
        set_tenant_context(db, rt.tenants["A"])
        rows = db.execute(
            text(f"UPDATE {table} SET tenant_id = tenant_id RETURNING {pk}, tenant_id")
        ).fetchall()
        assert {r[1] for r in rows} == {rt.tenants["A"]}
        db.rollback()


@pytest.mark.parametrize("table", TABLES)
def test_o_bulk_write_with_one_foreign_row_is_rejected_whole(
    rt: Rt, table: str
) -> None:
    before = (_su_count(rt, table, "A"), _su_count(rt, table, "B"))
    with rt.sm()() as db:
        set_tenant_context(db, rt.tenants["A"])
        rows = [_values(table, rt.tenants["A"]), _values(table, rt.tenants["B"])]
        cols = list(rows[0])
        with pytest.raises(DBAPIError, match="row-level security"):
            db.execute(
                text(
                    f"INSERT INTO {table} ({', '.join(cols)}) VALUES "
                    + ", ".join(
                        "(" + ", ".join(f":{c}_{i}" for c in cols) + ")"
                        for i in range(len(rows))
                    )
                ),
                {f"{c}_{i}": r[c] for i, r in enumerate(rows) for c in cols},
            )
    assert (_su_count(rt, table, "A"), _su_count(rt, table, "B")) == before


@pytest.mark.parametrize("table", TABLES)
def test_p_upsert_cannot_take_over_a_foreign_row(rt: Rt, table: str) -> None:
    pk = _pk(table)
    victim = rt.ids[("B", table)][0]
    with rt.sm()() as db:
        set_tenant_context(db, rt.tenants["A"])
        v = _values(table, rt.tenants["A"], **{pk: victim})
        cols = ", ".join(v)
        with pytest.raises(DBAPIError, match="row-level security"):
            db.execute(
                text(
                    f"INSERT INTO {table} ({cols}) VALUES"
                    f" ({', '.join(':' + c for c in v)})"
                    f" ON CONFLICT ({pk}) DO UPDATE SET tenant_id = EXCLUDED.tenant_id"
                ),
                v,
            )
    with rt.su.connect() as conn:
        owner = conn.execute(
            text(f"SELECT tenant_id FROM {table} WHERE {pk} = :i"), {"i": victim}
        ).scalar()
    assert owner == rt.tenants["B"]


@pytest.mark.parametrize("table", TABLES)
def test_bcd_tenant_creates_updates_and_deletes_its_own_rows(
    rt: Rt, table: str
) -> None:
    pk = _pk(table)
    v = _values(table, rt.tenants["A"])
    with rt.sm()() as db:
        set_tenant_context(db, rt.tenants["A"])
        got = _insert(db, table, v, returning=True).one()
        assert tuple(got) == (v[pk], rt.tenants["A"])
        assert (
            db.execute(
                text(f"UPDATE {table} SET tenant_id = tenant_id WHERE {pk} = :i"),
                {"i": v[pk]},
            ).rowcount
            == 1
        )
        assert (
            db.execute(
                text(f"DELETE FROM {table} WHERE {pk} = :i"), {"i": v[pk]}
            ).rowcount
            == 1
        )
        db.commit()
    assert _su_count(rt, table, "A") == ROWS


def test_qr_commit_rollback_and_pool_reuse_clear_the_context(rt: Rt) -> None:
    table = TABLES[0]
    with rt.sm()() as db:
        set_tenant_context(db, rt.tenants["A"])
        assert _seen(db, rt, table) == {"A": ROWS}
        db.commit()
        # transaction-local: after COMMIT the same session sees nothing
        assert db.execute(text(f"SELECT count(*) FROM {table}")).scalar() == 0
        set_tenant_context(db, rt.tenants["B"])
        assert _seen(db, rt, table) == {"B": ROWS}
        db.rollback()
        assert db.execute(text(f"SELECT count(*) FROM {table}")).scalar() == 0
    with rt.sm()() as db:  # the single pooled connection, reused
        ctx = db.execute(text("SELECT current_setting('app.tenant_id', true)")).scalar()
        assert (ctx or "") == ""
        assert db.execute(text(f"SELECT count(*) FROM {table}")).scalar() == 0


def test_s_restrictive_guard_blocks_an_added_permissive_policy(rt: Rt) -> None:
    table = "control_registry"
    with rt.su.begin() as conn:
        conn.execute(
            text(
                f"CREATE POLICY syn_wide_open ON {table} AS PERMISSIVE FOR ALL USING (true)"
            )
        )
    try:
        with rt.sm()() as db:
            set_tenant_context(db, rt.tenants["A"])
            assert _seen(db, rt, table) == {"A": ROWS}
        with rt.fresh().connect() as conn:
            assert conn.execute(text(f"SELECT count(*) FROM {table}")).scalar() == 0
    finally:
        with rt.su.begin() as conn:
            conn.execute(text(f"DROP POLICY syn_wide_open ON {table}"))


def test_t_concurrent_tenants_stay_isolated(rt: Rt) -> None:
    import threading

    errors: list[str] = []

    def work(who: str) -> None:
        for _ in range(10):
            with rt.sm(rt.fresh())() as db:
                set_tenant_context(db, rt.tenants[who])
                for table in TABLES:
                    seen = _seen(db, rt, table)
                    if seen != {who: ROWS}:
                        errors.append(f"{who} {table} {seen}")

    threads = [threading.Thread(target=work, args=(w,)) for w in "AB"]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=120)
    assert errors == []


# ─────────────────────────────────────────────────────────────────────────────
# Lock behaviour, failure atomicity, data preservation
# ─────────────────────────────────────────────────────────────────────────────


@pytest.fixture()
def db_at_0211(su_engine: Engine) -> Iterator[Engine]:
    e, name = _new_database(su_engine, "fg_oa_lock")
    try:
        Base.metadata.create_all(e)
        _apply_one_by_one(e, VERSION)
        with e.begin() as conn:
            for t in TABLES:
                for tenant in ("syn-lock-a", "syn-lock-b"):
                    _insert(conn, t, _values(t, tenant))
        yield e
    finally:
        _drop_database(su_engine, e, name)


def _fingerprint(e: Engine) -> dict[str, Any]:
    with e.connect() as conn:
        rows = {
            t: sorted(
                tuple(str(x) for x in r)
                for r in conn.execute(text(f"SELECT * FROM {t}")).fetchall()
            )
            for t in TABLES
        }
    sig = _signature(e)
    return {"rows": rows, "indexes": sig["indexes"], "constraints": sig["constraints"]}


def test_0212_under_lock_fails_bounded_atomic_and_retries_cleanly(
    db_at_0211: Engine,
) -> None:
    before_state, before_data = _state(db_at_0211), _fingerprint(db_at_0211)
    assert before_state == dict.fromkeys(TABLES, ((False, False), 0))
    # late in 0212's order, so earlier tables were already altered inside the
    # migration transaction when the wait expires
    locked = "risk_governance_report_audits"
    holder = db_at_0211.connect()
    tx = holder.begin()
    holder.execute(text(f"LOCK TABLE {locked} IN ACCESS SHARE MODE"))
    try:
        start = time.monotonic()
        with pytest.raises(DBAPIError) as exc:
            apply_migrations(db_at_0211)
        elapsed = time.monotonic() - start
        assert "lock timeout" in str(exc.value).lower(), str(exc.value)
        assert elapsed < 30, elapsed
        print(f"0212 lock wait failed after {elapsed:.2f}s (lock_timeout 5s)")
    finally:
        tx.rollback()
        holder.close()
    assert _state(db_at_0211) == before_state  # nothing partial
    assert VERSION not in _applied(db_at_0211)  # no ledger entry
    start = time.monotonic()
    assert apply_migrations(db_at_0211)[0] == VERSION  # 0213+ may follow
    print(f"0212 applied in {time.monotonic() - start:.2f}s on {len(TABLES)} tables")
    assert _state(db_at_0211) == dict.fromkeys(TABLES, ((True, True), 2))
    assert _fingerprint(db_at_0211) == before_data  # rows, indexes, constraints kept
    with db_at_0211.connect() as conn:
        assert conn.execute(text("SHOW lock_timeout")).scalar() in ("0", "0ms")


def test_0212_failure_midway_rolls_back_everything(db_at_0211: Engine) -> None:
    """0212 fails on its last table after ten tables were already altered in
    its transaction (the migration identity is not that table's owner): no
    partial security state, no ledger entry; once fixed it applies."""
    blocker = f"syn_oa_blk_{uuid.uuid4().hex[:6]}"
    mig, password = f"syn_oa_mig_{uuid.uuid4().hex[:6]}", uuid.uuid4().hex
    with db_at_0211.begin() as conn:
        conn.execute(text(f"CREATE ROLE {blocker} NOLOGIN"))
        conn.execute(text(f"CREATE ROLE {mig} LOGIN PASSWORD '{password}'"))
        conn.execute(text(f"GRANT ALL ON SCHEMA public TO {mig}"))
        conn.execute(text(f"GRANT ALL ON ALL TABLES IN SCHEMA public TO {mig}"))
        for t in TABLES:
            owner = blocker if t == "risk_governance_reports" else mig
            conn.execute(text(f"ALTER TABLE {t} OWNER TO {owner}"))
    before = _state(db_at_0211)
    url = make_url(_url(db_at_0211)).set(username=mig, password=password)
    mig_engine = create_engine(url, future=True, poolclass=NullPool)
    try:
        with pytest.raises(DBAPIError, match="must be owner"):
            apply_migrations(mig_engine)
        assert (
            _state(db_at_0211) == before == dict.fromkeys(TABLES, ((False, False), 0))
        )
        assert VERSION not in _applied(db_at_0211)
    finally:
        mig_engine.dispose()
        with db_at_0211.begin() as conn:
            for role in (blocker, mig):
                conn.execute(text(f"REASSIGN OWNED BY {role} TO CURRENT_USER"))
                conn.execute(text(f"DROP OWNED BY {role}"))
                conn.execute(text(f"DROP ROLE {role}"))
    assert apply_migrations(db_at_0211)[0] == VERSION  # 0213+ may follow
    assert _state(db_at_0211) == dict.fromkeys(TABLES, ((True, True), 2))


# ─────────────────────────────────────────────────────────────────────────────
# Performance under RLS (measured, synthetic)
# ─────────────────────────────────────────────────────────────────────────────


def test_tenant_read_under_rls_uses_a_tenant_index(built: dict[str, Built]) -> None:
    e = built["B"].engine
    with e.begin() as conn:
        cols = _values("control_registry", "x")
        names = [c for c in cols if c not in ("id", "tenant_id")]
        conn.execute(
            text(
                f"INSERT INTO control_registry (id, tenant_id, {', '.join(names)})"
                f" SELECT 'syn-perf-' || g, 'syn-perf-' || (g % 20),"
                f" {', '.join(':' + n for n in names)}"
                " FROM generate_series(1, 20000) g"
            ),
            {n: cols[n] for n in names},
        )
        conn.execute(text("ANALYZE control_registry"))
    role, password = _make_role(e)
    try:
        url = make_url(_url(e)).set(username=role, password=password)
        rt_eng = create_engine(url, future=True, poolclass=NullPool)
        with rt_eng.connect() as conn:
            conn.execute(text("SELECT set_config('app.tenant_id', 'syn-perf-7', true)"))
            start = time.monotonic()
            plan = "\n".join(
                r[0]
                for r in conn.execute(
                    text(
                        "EXPLAIN (ANALYZE, BUFFERS) SELECT * FROM control_registry"
                        " WHERE tenant_id = 'syn-perf-7' ORDER BY id LIMIT 50"
                    )
                )
            )
            elapsed = (time.monotonic() - start) * 1000
            n = conn.execute(text("SELECT count(*) FROM control_registry")).scalar()
        rt_eng.dispose()
        print(f"control_registry tenant read under RLS: {elapsed:.1f} ms\n{plan}")
        assert n == 1000  # 20 000 rows over 20 tenants, one visible
        assert "Index" in plan, plan
    finally:
        _drop_role(e, role)
        with e.begin() as conn:
            conn.execute(
                text("DELETE FROM control_registry WHERE id LIKE 'syn-perf-%'")
            )
