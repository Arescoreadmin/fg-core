"""FG-RISK-ACCEPTANCE-RLS-001 — risk-governance tenant RLS on real PostgreSQL.

Seven tenant-bearing risk-acceptance / risk-governance tables had no RLS (the
#939 census gaps #950 left) and no migration created them: only ORM
create_all did. Migration 0213 adopts them (CREATE TABLE/INDEX IF NOT EXISTS,
compiled from the models, plus a drift check that refuses an existing table
that differs from the models), states their protection (ENABLE + FORCE + the
0210/0211/0212 fail-closed permissive + restrictive pair) and checks parent
integrity in the restrictive WITH CHECK (0211's direct+fk form).

Three independently constructed databases:

  A  fresh install, init_db order: create_all of every model, then every
     migration. Checked before 0213 (unprotected) and after.
  B  production history: migrations 0001-0212 one deploy at a time, then the
     startup create_all (how production got these tables, without RLS), then
     0213 through the runner.
  C  migrations-only runner on an empty database: 0213 itself creates the
     tables; a later application startup (create_all) changes nothing.

All three must end in the same catalog. Every isolation check runs on every
path as a LOGIN role that is NOSUPERUSER, NOBYPASSRLS, NOINHERIT, owns nothing
and has DML only (the production fg_app shape), on a really pooled connection.

Skips without FG_DB_URL (superuser DSN of a disposable database); fails when
FG_EXPECT_PG_MAJOR is set. All tenants and rows are synthetic.
"""

from __future__ import annotations

import threading
import time
import uuid
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, cast

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.engine import CursorResult, Engine, make_url
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import NullPool

import api.db_migrations as db_migrations
from api.db import _ensure_models_imported, set_tenant_context
from api.db_migrations import apply_migrations
from api.db_models import Base
from tests.test_fa_rls_drift_postgres import (
    _apply_one_by_one,
    _drop_database,
    _new_database,
)
from tests.test_offer_a_rls_postgres import _insert, _pk, _values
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
from tools.ci.check_core_rls import (
    RISK_ACCEPTANCE_REPAIR_MIGRATION,
    RISK_ACCEPTANCE_REPAIRED_TABLES,
)

VERSION = RISK_ACCEPTANCE_REPAIR_MIGRATION[:4]  # "0213"
TABLES = list(RISK_ACCEPTANCE_REPAIRED_TABLES)  # dependency order: parents first
PATHS = ("A", "B", "C")
ROWS = 2
RA_CHILDREN = [
    "risk_acceptance_audits",
    "risk_acceptance_approvals",
    "risk_acceptance_approval_audits",
    "risk_reviews",
    "risk_governance_escalations",
]
PROTECTED = dict.fromkeys(TABLES, ((True, True), 2))
UNPROTECTED = dict.fromkeys(TABLES, ((False, False), 0))


# ─────────────────────────────────────────────────────────────────────────────
# Synthetic data: parents first, every row parent-consistent
# ─────────────────────────────────────────────────────────────────────────────


def _parent_fields(table: str, p: dict[str, str]) -> dict[str, str]:
    if table == "risk_acceptances":
        return {"assessment_id": p["eng"], "finding_id": p["finding"]}
    if table == "risk_acceptance_approval_audits":
        return {"risk_acceptance_id": p["ra"], "approval_id": p["approval"]}
    if table in RA_CHILDREN:
        return {"risk_acceptance_id": p["ra"]}
    return {}


_SYNTHETIC_BY_TYPE = {
    "boolean": False,
    "integer": 1,
    "bigint": 1,
    "smallint": 1,
    "numeric": 1,
    "double precision": 0.5,
    "real": 0.5,
    "json": "{}",
    "jsonb": "{}",
    "ARRAY": "{}",
    "timestamp with time zone": "2026-01-01T00:00:00+00:00",
    "timestamp without time zone": "2026-01-01T00:00:00",
    "date": "2026-01-01",
    "uuid": None,  # filled per row
}


def _catalog_values(conn, table: str, tenant: str, **override: Any) -> dict[str, Any]:
    """Synthetic row for a parent table from its *live* catalog: fa_engagements
    and fa_normalized_findings differ between the ORM and their migration
    (FG-SCHEMA-AUTHORITY-001), so the ORM cannot describe them on every path.
    Fills every NOT NULL column without a default; CHECK constraints are
    satisfied by the overrides the caller passes."""
    cols = conn.execute(
        text(
            "SELECT column_name, data_type, character_maximum_length FROM"
            " information_schema.columns WHERE table_schema = 'public'"
            " AND table_name = :t AND is_nullable = 'NO' AND column_default IS NULL"
        ),
        {"t": table},
    ).fetchall()
    vals: dict[str, Any] = {}
    for name, dtype, maxlen in cols:
        if name == "tenant_id":
            vals[name] = tenant
        elif dtype == "uuid":
            vals[name] = str(uuid.uuid4())
        elif dtype in _SYNTHETIC_BY_TYPE:
            vals[name] = _SYNTHETIC_BY_TYPE[dtype]
        else:
            vals[name] = f"syn-{uuid.uuid4().hex[:20]}"[: maxlen or 64]
    vals.update(override)
    return vals


def _seed(conn, tenant: str, ids: dict[str, list[str]]) -> dict[str, str]:
    """Insert (as the owner) two engagements with one finding each, then ROWS
    rows per table referencing engagement 1; returns that tenant's parents."""
    p: dict[str, str] = {}
    for n in ("", "2"):
        eng = _catalog_values(
            conn, "fa_engagements", tenant, id=f"syn-eng-{uuid.uuid4().hex[:16]}"
        )
        _insert(conn, "fa_engagements", eng)
        fin = _catalog_values(
            conn,
            "fa_normalized_findings",
            tenant,
            id=f"syn-fin-{uuid.uuid4().hex[:16]}",
            engagement_id=eng["id"],
        )
        _insert(conn, "fa_normalized_findings", fin)
        p["eng" + n], p["finding" + n] = eng["id"], fin["id"]
    for table in TABLES:
        for _ in range(ROWS):
            v = _values(table, tenant, **_parent_fields(table, p))
            _insert(conn, table, v)
            ids.setdefault(table, []).append(v[_pk(table)])
        if table == "risk_acceptances":
            p["ra"], p["ra2"] = ids[table][0], ids[table][1]
        if table == "risk_acceptance_approvals":
            p["approval"] = ids[table][0]
    return p


def _state(engine: Engine) -> dict[str, Any]:
    with engine.connect() as conn:
        present = {
            r[0]
            for r in conn.execute(
                text("SELECT tablename FROM pg_tables WHERE schemaname = 'public'")
            )
        }
    return {
        t: (_rls_state(engine, t), len(_policies(engine, t))) if t in present else None
        for t in TABLES
    }


def _applied(engine: Engine) -> set[str]:
    with engine.connect() as conn:
        return {
            r[0] for r in conn.execute(text("SELECT version FROM schema_migrations"))
        }


def _signature(engine: Engine) -> dict[str, Any]:
    q = {
        "columns": "SELECT table_name, column_name, data_type, character_maximum_length,"
        " is_nullable, column_default FROM information_schema.columns"
        " WHERE table_schema = 'public' AND table_name = ANY(:t)"
        " ORDER BY table_name, ordinal_position",
        "indexes": "SELECT tablename, indexname, indexdef FROM pg_indexes"
        " WHERE schemaname = 'public' AND tablename = ANY(:t) ORDER BY 1, 2",
        "constraints": "SELECT c.relname, x.conname, x.contype,"
        " pg_get_constraintdef(x.oid) FROM pg_constraint x"
        " JOIN pg_class c ON c.oid = x.conrelid WHERE c.relname = ANY(:t)"
        " ORDER BY 1, 2",
        "rls": "SELECT relname, relrowsecurity, relforcerowsecurity FROM pg_class"
        " WHERE relname = ANY(:t) AND relkind = 'r' ORDER BY 1",
        "grants": "SELECT table_name, grantee, privilege_type"
        " FROM information_schema.role_table_grants"
        " WHERE table_schema = 'public' AND table_name = ANY(:t)"
        " AND grantee <> current_user ORDER BY 1, 2, 3",
    }
    with engine.connect() as conn:
        out: dict[str, Any] = {
            k: [tuple(r) for r in conn.execute(text(sql), {"t": TABLES})]
            for k, sql in q.items()
        }
    out["policies"] = {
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
    return out


# ─────────────────────────────────────────────────────────────────────────────
# Construction paths
# ─────────────────────────────────────────────────────────────────────────────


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


@dataclass
class Templates:
    orm: str  # production history at 0212: migrations, then startup create_all
    bare: str  # migrations-only at 0212: the seven tables do not exist


@pytest.fixture(scope="module")
def templates(su_engine: Engine) -> Iterator[Templates]:
    made: list[tuple[Engine, str]] = []
    try:
        orm, orm_name = _new_database(su_engine, "fg_ra_tpl_orm")
        made.append((orm, orm_name))
        _apply_one_by_one(orm, VERSION)
        Base.metadata.create_all(orm, checkfirst=True)
        orm.dispose()
        bare, bare_name = _new_database(su_engine, "fg_ra_tpl_bare")
        made.append((bare, bare_name))
        _apply_one_by_one(bare, VERSION)
        bare.dispose()
        yield Templates(orm_name, bare_name)
    finally:
        for e, n in made:
            _drop_database(su_engine, e, n)


def _clone(su: Engine, template: str, prefix: str) -> tuple[Engine, str]:
    name = f"{prefix}_{uuid.uuid4().hex[:8]}"
    admin = create_engine(_url(su), future=True, isolation_level="AUTOCOMMIT")
    with admin.connect() as conn:
        conn.execute(text(f"CREATE DATABASE {name} TEMPLATE {template}"))
    admin.dispose()
    return create_engine(make_url(_url(su)).set(database=name), future=True), name


@pytest.fixture(scope="module")
def built(su_engine: Engine, templates: Templates) -> Iterator[dict[str, Built]]:
    out: dict[str, Built] = {}
    try:
        a, a_name = _new_database(su_engine, "fg_ra_patha")
        Base.metadata.create_all(a)
        _apply_one_by_one(a, VERSION)
        out["A"] = Built("A", a, a_name, _state(a), [])
        out["A"].applied = apply_migrations(a)

        b, b_name = _clone(su_engine, templates.orm, "fg_ra_pathb")
        before_b = _state(b)
        out["B"] = Built("B", b, b_name, before_b, apply_migrations(b))

        c, c_name = _new_database(su_engine, "fg_ra_pathc")
        applied_c = apply_migrations(c)  # migrations only: no ORM at all
        before_c = _state(c)
        Base.metadata.create_all(c, checkfirst=True)  # a later app startup
        out["C"] = Built("C", c, c_name, before_c, applied_c)
        yield out
    finally:
        for x in out.values():
            _drop_database(su_engine, x.engine, x.name)


def test_server_is_the_expected_postgresql_major(su_engine: Engine) -> None:
    assert assert_expected_pg_major(su_engine) in (16, 18)


def test_before_0213_every_table_is_unprotected(built: dict[str, Built]) -> None:
    """Reproduction: the tables exist (create_all) with RLS off, no policy."""
    for path in ("A", "B"):
        assert built[path].before == UNPROTECTED, path


def test_0213_is_applied_on_every_path(built: dict[str, Built]) -> None:
    # 0214+ may follow (FG-PRODUCTION-RELEASE-AUTHORITY-001B), as 0213 did for 0212
    assert built["A"].applied[0] == VERSION
    assert built["B"].applied[0] == VERSION
    assert VERSION in built["C"].applied
    for b in built.values():
        assert _state(b.engine) == PROTECTED, b.path


def test_migrations_only_runner_creates_and_protects_the_tables(
    built: dict[str, Built],
) -> None:
    """Without 0213's adoption the migrations-only path had none of them."""
    assert built["C"].before == PROTECTED


def test_three_construction_paths_converge_on_one_catalog(
    built: dict[str, Built],
) -> None:
    sig = {p: _signature(b.engine) for p, b in built.items()}
    for part in ("columns", "indexes", "constraints", "rls", "policies", "grants"):
        assert sig["A"][part] == sig["B"][part], f"A/B {part}"
        assert sig["A"][part] == sig["C"][part], f"A/C {part}"
    assert len({t for t, *_ in sig["A"]["columns"]}) == 7
    # the adopted DDL is the ORM's: the ORM-only path B equals migrations-only C
    assert {i[1] for i in sig["C"]["indexes"]} == {
        ix.name
        for t in TABLES
        for ix in Base.metadata.tables[t].indexes
        if ix.name is not None
    } | {f"{t}_pkey" for t in TABLES}


def test_tenant_id_is_not_null_without_default_and_there_are_no_foreign_keys(
    built: dict[str, Built],
) -> None:
    sig = _signature(built["C"].engine)
    tenant = {r[0]: (r[4], r[5]) for r in sig["columns"] if r[1] == "tenant_id"}
    assert tenant == dict.fromkeys(TABLES, ("NO", None))  # no null/global rows
    assert not [c for c in sig["constraints"] if c[2] == "f"]
    assert {c[0] for c in sig["constraints"] if c[2] == "p"} == set(TABLES)


@pytest.mark.parametrize(
    "ddl, expected",
    [
        (
            "ALTER TABLE risk_reviews ALTER COLUMN reviewer TYPE varchar(100)",
            "missing or changed risk_reviews.reviewer",
        ),
        (
            "ALTER TABLE risk_acceptances ALTER COLUMN tenant_id DROP NOT NULL",
            "missing or changed risk_acceptances.tenant_id",
        ),
        (
            "ALTER TABLE risk_acceptance_audits ALTER COLUMN tenant_id"
            " SET DEFAULT 'syn-default'",
            "unexpected default on risk_acceptance_audits.tenant_id",
        ),
        (
            "ALTER TABLE risk_approval_policies ADD COLUMN syn_extra int NOT NULL",
            "unexpected NOT NULL column without default"
            " risk_approval_policies.syn_extra",
        ),
        (
            "ALTER TABLE risk_governance_escalations DROP COLUMN level",
            "missing or changed risk_governance_escalations.level",
        ),
        (
            "ALTER TABLE risk_acceptance_approvals DROP CONSTRAINT"
            " risk_acceptance_approvals_pkey",
            "risk_acceptance_approvals: primary key is missing",
        ),
    ],
    ids=[
        "type",
        "tenant-nullable",
        "tenant-default",
        "extra-not-null",
        "dropped",
        "pk",
    ],
)
def test_existing_table_drift_is_refused_with_diagnostics(
    su_engine: Engine, templates: Templates, ddl: str, expected: str
) -> None:
    """CREATE TABLE IF NOT EXISTS would accept a drifted table silently; 0213
    refuses it, names the difference and applies nothing."""
    e, name = _clone(su_engine, templates.orm, "fg_ra_drift")
    try:
        with e.begin() as conn:
            conn.execute(text(ddl))
        with pytest.raises(DBAPIError, match="differ from the canonical schema") as exc:
            apply_migrations(e)
        assert expected in str(exc.value), str(exc.value)
        assert _state(e) == UNPROTECTED and VERSION not in _applied(e)
    finally:
        _drop_database(su_engine, e, name)


def test_tolerated_extra_nullable_column_applies(
    su_engine: Engine, templates: Templates
) -> None:
    e, name = _clone(su_engine, templates.orm, "fg_ra_extra")
    try:
        with e.begin() as conn:
            conn.execute(text("ALTER TABLE risk_reviews ADD COLUMN syn_note text"))
        assert apply_migrations(e)[0] == VERSION  # 0214+ may follow
        assert _state(e) == PROTECTED
    finally:
        _drop_database(su_engine, e, name)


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
    parents: dict[str, dict[str, str]] = field(default_factory=dict)
    ids: dict[tuple[str, str], list[str]] = field(default_factory=dict)
    extra: list[Engine] = field(default_factory=list)

    def sm(self, engine: Engine | None = None) -> sessionmaker:
        return sessionmaker(bind=engine or self.pooled, autoflush=False, future=True)

    def fresh(self) -> Engine:
        url = make_url(_url(self.su)).set(username=self.role, password=self.password)
        e = create_engine(url, future=True, poolclass=NullPool)
        self.extra.append(e)
        return e

    def row(self, table: str, who: str, **override: Any) -> dict[str, Any]:
        fields = _parent_fields(table, self.parents[who])
        fields.update(override)
        return _values(table, self.tenants[who], **fields)


@pytest.fixture(scope="module", params=PATHS)
def rt(request, built: dict[str, Built]) -> Iterator[Rt]:
    path = request.param
    su = built[path].engine
    tenants = {
        w: f"syn-ra-{path.lower()}{w.lower()}-{uuid.uuid4().hex[:6]}" for w in "AB"
    }
    role, password = _make_role(su)
    url = make_url(_url(su)).set(username=role, password=password)
    pooled = create_engine(url, future=True, pool_size=1, max_overflow=0)
    h = Rt(path, su, role, password, pooled, tenants)
    try:
        with su.begin() as conn:
            for w, tenant in tenants.items():
                ids: dict[str, list[str]] = {}
                h.parents[w] = _seed(conn, tenant, ids)
                for t, v in ids.items():
                    h.ids[(w, t)] = v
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
        su, bypass, inherit, owns, createrole, createdb = conn.execute(
            text(
                "SELECT rolsuper, rolbypassrls, rolinherit, (SELECT count(*) FROM"
                " pg_class WHERE relowner = r.oid), rolcreaterole, rolcreatedb"
                " FROM pg_roles r WHERE rolname = :r"
            ),
            {"r": rt.role},
        ).one()
        member_of = conn.execute(
            text(
                "SELECT count(*) FROM pg_auth_members m JOIN pg_roles r"
                " ON r.oid = m.member WHERE r.rolname = :r"
            ),
            {"r": rt.role},
        ).scalar()
    assert (su, bypass, inherit, owns, createrole, createdb, member_of) == (
        False,
        False,
        False,
        0,
        False,
        False,
        0,
    )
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
            _insert(db, table, rt.row(table, "B"))
    for ctx in (None, "", "   "):
        with rt.fresh().connect() as conn:
            if ctx is not None:
                conn.execute(
                    text("SELECT set_config('app.tenant_id', :c, true)"), {"c": ctx}
                )
            with pytest.raises(DBAPIError, match="row-level security"):
                _insert(conn, table, rt.row(table, "A"))
    assert _su_count(rt, table, "A") == ROWS and _su_count(rt, table, "B") == ROWS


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
        assert {r[1] for r in rows} == {rt.tenants["A"]} and len(rows) == ROWS
        db.rollback()


@pytest.mark.parametrize("table", TABLES)
def test_o_bulk_write_with_one_foreign_row_is_rejected_whole(
    rt: Rt, table: str
) -> None:
    before = (_su_count(rt, table, "A"), _su_count(rt, table, "B"))
    with rt.sm()() as db:
        set_tenant_context(db, rt.tenants["A"])
        rows = [rt.row(table, "A"), rt.row(table, "B")]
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
        v = rt.row(table, "A", **{pk: victim})
        with pytest.raises(DBAPIError, match="row-level security"):
            db.execute(
                text(
                    f"INSERT INTO {table} ({', '.join(v)}) VALUES"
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
    v = rt.row(table, "A")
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


@pytest.mark.parametrize("table", TABLES)
def test_s_restrictive_guard_blocks_an_added_permissive_policy(
    rt: Rt, table: str
) -> None:
    with rt.su.begin() as conn:
        conn.execute(
            text(
                f"CREATE POLICY syn_wide_open ON {table} AS PERMISSIVE FOR ALL"
                " USING (true) WITH CHECK (true)"
            )
        )
    try:
        with rt.sm()() as db:
            set_tenant_context(db, rt.tenants["A"])
            assert _seen(db, rt, table) == {"A": ROWS}
            with pytest.raises(DBAPIError, match="row-level security"):
                _insert(db, table, rt.row(table, "B"))
        with rt.fresh().connect() as conn:
            assert conn.execute(text(f"SELECT count(*) FROM {table}")).scalar() == 0
    finally:
        with rt.su.begin() as conn:
            conn.execute(text(f"DROP POLICY syn_wide_open ON {table}"))


# ─────────────────────────────────────────────────────────────────────────────
# Parent integrity (restrictive WITH CHECK)
# ─────────────────────────────────────────────────────────────────────────────

_PARENT_CASES = [
    ("risk_acceptances", "assessment_id", "eng"),
    ("risk_acceptances", "finding_id", "finding"),
    *[(t, "risk_acceptance_id", "ra") for t in RA_CHILDREN],
    ("risk_acceptance_approval_audits", "approval_id", "approval"),
]


@pytest.mark.parametrize(
    "table, column, parent",
    _PARENT_CASES,
    ids=[f"{t}.{c}" for t, c, _ in _PARENT_CASES],
)
def test_foreign_and_missing_parents_are_denied(
    rt: Rt, table: str, column: str, parent: str
) -> None:
    """A tenant cannot attach its row to another tenant's (or a nonexistent)
    engagement, finding, risk acceptance or approval — on insert or by
    re-pointing an existing row."""
    before = _su_count(rt, table, "A")
    for target in (rt.parents["B"][parent], f"syn-missing-{uuid.uuid4().hex[:8]}"):
        with rt.sm()() as db:
            set_tenant_context(db, rt.tenants["A"])
            with pytest.raises(DBAPIError, match="row-level security"):
                _insert(db, table, rt.row(table, "A", **{column: target}))
        with rt.sm()() as db:
            set_tenant_context(db, rt.tenants["A"])
            with pytest.raises(DBAPIError, match="row-level security"):
                db.execute(
                    text(f"UPDATE {table} SET {column} = :p WHERE {_pk(table)} = :i"),
                    {"p": target, "i": rt.ids[("A", table)][0]},
                )
    assert _su_count(rt, table, "A") == before


def test_finding_from_another_engagement_of_the_same_tenant_is_denied(rt: Rt) -> None:
    p = rt.parents["A"]
    with rt.sm()() as db:
        set_tenant_context(db, rt.tenants["A"])
        with pytest.raises(DBAPIError, match="row-level security"):
            _insert(
                db,
                "risk_acceptances",
                rt.row("risk_acceptances", "A", finding_id=p["finding2"]),
            )
    with rt.sm()() as db:  # positive control: a consistent pair is accepted
        set_tenant_context(db, rt.tenants["A"])
        _insert(
            db,
            "risk_acceptances",
            rt.row(
                "risk_acceptances",
                "A",
                assessment_id=p["eng2"],
                finding_id=p["finding2"],
            ),
        )
        db.rollback()


def test_approval_audit_must_name_the_approval_of_its_risk_acceptance(rt: Rt) -> None:
    """The approval belongs to RA 1; an audit claiming RA 2 is refused."""
    p = rt.parents["A"]
    with rt.sm()() as db:
        set_tenant_context(db, rt.tenants["A"])
        with pytest.raises(DBAPIError, match="row-level security"):
            _insert(
                db,
                "risk_acceptance_approval_audits",
                rt.row(
                    "risk_acceptance_approval_audits", "A", risk_acceptance_id=p["ra2"]
                ),
            )


# ─────────────────────────────────────────────────────────────────────────────
# Transaction context, savepoints, pool reuse, concurrency, role limits
# ─────────────────────────────────────────────────────────────────────────────


def test_qr_commit_rollback_and_pool_reuse_clear_the_context(rt: Rt) -> None:
    table = "risk_acceptances"
    with rt.sm()() as db:
        set_tenant_context(db, rt.tenants["A"])
        assert _seen(db, rt, table) == {"A": ROWS}
        db.commit()
        assert db.execute(text(f"SELECT count(*) FROM {table}")).scalar() == 0
        set_tenant_context(db, rt.tenants["B"])
        assert _seen(db, rt, table) == {"B": ROWS}
        db.rollback()
        assert db.execute(text(f"SELECT count(*) FROM {table}")).scalar() == 0
    with rt.sm()() as db:  # the single pooled connection, reused
        ctx = db.execute(text("SELECT current_setting('app.tenant_id', true)")).scalar()
        assert (ctx or "") == ""
        assert db.execute(text(f"SELECT count(*) FROM {table}")).scalar() == 0


def test_savepoint_failure_recovers_inside_the_bound_transaction(rt: Rt) -> None:
    table = "risk_reviews"
    with rt.sm()() as db:
        set_tenant_context(db, rt.tenants["A"])
        sp = db.begin_nested()
        with pytest.raises(DBAPIError, match="row-level security"):
            _insert(db, table, rt.row(table, "B"))
        sp.rollback()
        assert _seen(db, rt, table) == {"A": ROWS}  # context survives the savepoint
        _insert(db, table, rt.row(table, "A"))
        assert _seen(db, rt, table) == {"A": ROWS + 1}
        db.rollback()
    assert _su_count(rt, table, "A") == ROWS


def test_t_concurrent_tenants_stay_isolated(rt: Rt) -> None:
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


@pytest.mark.parametrize(
    "statement, error",
    [
        ("SET ROLE {owner}", "permission denied"),
        ("ALTER TABLE {table} DISABLE ROW LEVEL SECURITY", "must be owner"),
        ("ALTER TABLE {table} NO FORCE ROW LEVEL SECURITY", "must be owner"),
        ("DROP POLICY {table}_tenant_fail_closed ON {table}", "must be owner"),
        (
            "CREATE POLICY syn_open ON {table} AS PERMISSIVE FOR ALL USING (true)",
            "must be owner",
        ),
        ("ALTER TABLE {table} OWNER TO {role}", "must be owner"),
        ("TRUNCATE {table}", "permission denied"),
        ("CREATE ROLE syn_escalate SUPERUSER", "permission denied"),
    ],
    ids=[
        "set-role",
        "disable",
        "no-force",
        "drop-policy",
        "add-policy",
        "owner",
        "truncate",
        "create-role",
    ],
)
def test_runtime_role_cannot_bypass_or_change_enforcement(
    rt: Rt, statement: str, error: str
) -> None:
    with rt.su.connect() as conn:
        owner = conn.execute(text("SELECT current_user")).scalar()
    for table in TABLES:
        with rt.fresh().connect() as conn:
            sql = statement.format(owner=owner, table=table, role=rt.role)
            with pytest.raises(DBAPIError, match=error):
                conn.execute(text(sql))
    assert _state(rt.su) == PROTECTED
    for table in TABLES:
        assert _su_count(rt, table, "A") == ROWS


# ─────────────────────────────────────────────────────────────────────────────
# Existing data, bounded lock, atomic failure and retry
# ─────────────────────────────────────────────────────────────────────────────


@pytest.fixture()
def db_at_0212(su_engine: Engine, templates: Templates) -> Iterator[Engine]:
    """Production history at 0212 with synthetic records of two tenants."""
    e, name = _clone(su_engine, templates.orm, "fg_ra_hist")
    try:
        with e.begin() as conn:
            for tenant in ("syn-hist-a", "syn-hist-b"):
                _seed(conn, tenant, {})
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


def test_0213_under_lock_fails_bounded_atomic_and_retries_cleanly(
    db_at_0212: Engine,
) -> None:
    before_state, before_data = _state(db_at_0212), _fingerprint(db_at_0212)
    assert before_state == UNPROTECTED
    # last in 0213's order: six tables were already altered in the migration
    # transaction when the wait expires
    locked = TABLES[-1]
    holder = db_at_0212.connect()
    tx = holder.begin()
    holder.execute(text(f"LOCK TABLE {locked} IN ACCESS SHARE MODE"))
    outcome: dict[str, Any] = {}

    def migrate() -> None:  # in a thread, so an unbounded wait cannot hang CI
        try:
            outcome["applied"] = apply_migrations(db_at_0212)
        except DBAPIError as exc:
            outcome["error"] = exc

    worker = threading.Thread(target=migrate)
    try:
        start = time.monotonic()
        worker.start()
        worker.join(timeout=30)
        elapsed = time.monotonic() - start
        assert not worker.is_alive(), "0213's lock wait is not bounded"
        assert "error" in outcome, f"0213 applied under a conflicting lock: {outcome}"
        assert "lock timeout" in str(outcome["error"]).lower(), str(outcome["error"])
        print(f"0213 lock wait failed after {elapsed:.2f}s (lock_timeout 5s)")
    finally:
        tx.rollback()  # releases the lock; a still-waiting migration finishes
        holder.close()
        worker.join(timeout=60)
    assert _state(db_at_0212) == before_state  # nothing partial
    assert VERSION not in _applied(db_at_0212)  # no ledger entry
    start = time.monotonic()
    assert apply_migrations(db_at_0212)[0] == VERSION  # 0214+ may follow
    print(f"0213 applied in {time.monotonic() - start:.2f}s on {len(TABLES)} tables")
    assert _state(db_at_0212) == PROTECTED
    assert _fingerprint(db_at_0212) == before_data  # rows, indexes, constraints kept
    with db_at_0212.connect() as conn:
        assert conn.execute(text("SHOW lock_timeout")).scalar() in ("0", "0ms")


def test_existing_records_stay_readable_and_writable_by_their_tenant(
    db_at_0212: Engine,
) -> None:
    assert apply_migrations(db_at_0212)[0] == VERSION  # 0214+ may follow
    role, password = _make_role(db_at_0212)
    url = make_url(_url(db_at_0212)).set(username=role, password=password)
    e = create_engine(url, future=True, poolclass=NullPool)
    try:
        with sessionmaker(bind=e, future=True)() as db:
            set_tenant_context(db, "syn-hist-a")
            for table in TABLES:
                rows = db.execute(text(f"SELECT tenant_id FROM {table}")).fetchall()
                assert {r[0] for r in rows} == {"syn-hist-a"} and len(rows) == ROWS
                assert (
                    cast(
                        "CursorResult[Any]",
                        db.execute(text(f"UPDATE {table} SET tenant_id = tenant_id")),
                    ).rowcount
                    == ROWS
                )
            db.commit()
    finally:
        e.dispose()
        _drop_role(db_at_0212, role)


def test_historical_orphan_rows_stay_readable_but_cannot_be_rewritten(
    db_at_0212: Engine,
) -> None:
    """Canonical behaviour for a pre-existing child whose parent is missing
    (no application path creates one): it is kept and readable by its tenant,
    never reassigned or deleted by the migration, and any write to it fails
    closed until an authorized reconciliation."""
    orphan = _values(
        "risk_reviews", "syn-hist-a", risk_acceptance_id="syn-orphan-parent"
    )
    with db_at_0212.begin() as conn:
        _insert(conn, "risk_reviews", orphan)
    assert apply_migrations(db_at_0212)[0] == VERSION  # 0214+ may follow
    role, password = _make_role(db_at_0212)
    url = make_url(_url(db_at_0212)).set(username=role, password=password)
    e = create_engine(url, future=True, poolclass=NullPool)
    try:
        with sessionmaker(bind=e, future=True)() as db:
            set_tenant_context(db, "syn-hist-a")
            assert (
                db.execute(
                    text("SELECT count(*) FROM risk_reviews WHERE id = :i"),
                    {"i": orphan["id"]},
                ).scalar()
                == 1
            )
            with pytest.raises(DBAPIError, match="row-level security"):
                db.execute(
                    text("UPDATE risk_reviews SET status = 'completed' WHERE id = :i"),
                    {"i": orphan["id"]},
                )
    finally:
        e.dispose()
        _drop_role(db_at_0212, role)
    with db_at_0212.connect() as conn:
        assert conn.execute(
            text(
                "SELECT tenant_id, risk_acceptance_id FROM risk_reviews WHERE id = :i"
            ),
            {"i": orphan["id"]},
        ).one() == ("syn-hist-a", "syn-orphan-parent")


def test_0213_failure_midway_rolls_back_everything(db_at_0212: Engine) -> None:
    """0213 fails on its last table after six were altered in its transaction
    (the migration identity is not that table's owner): no partial security
    state, no ledger entry; once fixed it applies."""
    blocker = f"syn_ra_blk_{uuid.uuid4().hex[:6]}"
    mig, password = f"syn_ra_mig_{uuid.uuid4().hex[:6]}", uuid.uuid4().hex
    with db_at_0212.begin() as conn:
        conn.execute(text(f"CREATE ROLE {blocker} NOLOGIN"))
        conn.execute(text(f"CREATE ROLE {mig} LOGIN PASSWORD '{password}'"))
        conn.execute(text(f"GRANT ALL ON SCHEMA public TO {mig}"))
        conn.execute(text(f"GRANT ALL ON ALL TABLES IN SCHEMA public TO {mig}"))
        for t in TABLES:
            conn.execute(
                text(f"ALTER TABLE {t} OWNER TO {blocker if t == TABLES[-1] else mig}")
            )
    before = _state(db_at_0212)
    url = make_url(_url(db_at_0212)).set(username=mig, password=password)
    mig_engine = create_engine(url, future=True, poolclass=NullPool)
    try:
        with pytest.raises(DBAPIError, match="must be owner"):
            apply_migrations(mig_engine)
        assert _state(db_at_0212) == before == UNPROTECTED
        assert VERSION not in _applied(db_at_0212)
    finally:
        mig_engine.dispose()
        with db_at_0212.begin() as conn:
            for role in (blocker, mig):
                conn.execute(text(f"REASSIGN OWNED BY {role} TO CURRENT_USER"))
                conn.execute(text(f"DROP OWNED BY {role}"))
                conn.execute(text(f"DROP ROLE {role}"))
    assert apply_migrations(db_at_0212)[0] == VERSION  # 0214+ may follow
    assert _state(db_at_0212) == PROTECTED


_INJECT_AFTER = {
    "after-table-adoption": "PRIMARY KEY (id)\n);\n",
    "after-index-creation": "CREATE INDEX IF NOT EXISTS ix_risk_acceptances_tenant_id"
    " ON risk_acceptances (tenant_id);\n",
    "after-first-policy-change": "ALTER TABLE risk_acceptances ENABLE ROW LEVEL"
    " SECURITY;\n",
    "mid-sequence": "-- risk_approval_policies (ORM-only",
    "before-ledger": "SET LOCAL lock_timeout TO DEFAULT;\n",
}


@pytest.mark.parametrize("base", ["orm", "bare"])
@pytest.mark.parametrize("point", list(_INJECT_AFTER))
def test_injected_failure_leaves_no_partial_state(
    su_engine: Engine,
    templates: Templates,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    base: str,
    point: str,
) -> None:
    """A failure at any point of 0213 (on a database where create_all built
    the tables, and on a migrations-only one where 0213 creates them) leaves
    no adopted table, no RLS change, no policy and no ledger entry."""
    src = Path(db_migrations._migrations_dir())
    mig_dir = tmp_path / "migrations" / "postgres"
    mig_dir.mkdir(parents=True)
    for p in src.glob("*.sql"):
        sql = p.read_text(encoding="utf-8")
        if p.name == RISK_ACCEPTANCE_REPAIR_MIGRATION:
            anchor = _INJECT_AFTER[point]
            assert anchor in sql, point
            i = sql.index(anchor) + (0 if point == "mid-sequence" else len(anchor))
            fail = "DO $$ BEGIN RAISE EXCEPTION 'syn-injected-failure'; END $$;\n"
            sql = sql[:i] + fail + sql[i:]
        (mig_dir / p.name).write_text(sql, encoding="utf-8")
    e, name = _clone(su_engine, getattr(templates, base), f"fg_ra_inj_{base}")
    try:
        before = _state(e)
        assert before == (UNPROTECTED if base == "orm" else dict.fromkeys(TABLES))
        monkeypatch.setattr(db_migrations, "_migrations_dir", lambda: mig_dir)
        with pytest.raises(DBAPIError, match="syn-injected-failure"):
            apply_migrations(e)
        assert _state(e) == before  # no partial adoption, RLS or policy
        assert VERSION not in _applied(e)
        monkeypatch.undo()
        assert apply_migrations(e)[0] == VERSION  # 0214+ may follow
        assert _state(e) == PROTECTED
    finally:
        _drop_database(su_engine, e, name)


# ─────────────────────────────────────────────────────────────────────────────
# Performance under RLS (measured, synthetic)
# ─────────────────────────────────────────────────────────────────────────────


def test_tenant_reads_use_tenant_indexes_and_parent_checks_are_cheap(
    built: dict[str, Built],
) -> None:
    e = built["C"].engine
    with e.begin() as conn:
        p = _seed(conn, "syn-perf-7", {})
        ra = _values("risk_acceptances", "x", assessment_id="a", finding_id="f")
        names = [c for c in ra if c not in ("id", "tenant_id")]
        conn.execute(
            text(
                f"INSERT INTO risk_acceptances (id, tenant_id, {', '.join(names)})"
                f" SELECT 'syn-perf-' || g, 'syn-perf-' || (g % 20),"
                f" {', '.join(':' + n for n in names)}"
                " FROM generate_series(1, 20000) g"
            ),
            {n: ra[n] for n in names},
        )
        conn.execute(text("ANALYZE risk_acceptances"))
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
                        "EXPLAIN (ANALYZE, BUFFERS) SELECT * FROM risk_acceptances"
                        " WHERE tenant_id = 'syn-perf-7'"
                        " ORDER BY id LIMIT 50"
                    )
                )
            )
            read_ms = (time.monotonic() - start) * 1000
            n = conn.execute(text("SELECT count(*) FROM risk_acceptances")).scalar()
            start = time.monotonic()
            for _ in range(200):  # each insert evaluates the parent EXISTS check
                _insert(
                    conn,
                    "risk_reviews",
                    _values("risk_reviews", "syn-perf-7", risk_acceptance_id=p["ra"]),
                )
            write_ms = (time.monotonic() - start) * 1000 / 200
            conn.rollback()
        rt_eng.dispose()
        print(
            f"risk_acceptances tenant read under RLS: {read_ms:.1f} ms\n{plan}\n"
            f"risk_reviews insert with parent check: {write_ms:.2f} ms/row"
        )
        assert n == 1000 + ROWS  # 20 000 rows over 20 tenants, plus the seed
        assert "Index" in plan, plan
    finally:
        _drop_role(e, role)
        with e.begin() as conn:
            conn.execute(
                text("DELETE FROM risk_acceptances WHERE id LIKE 'syn-perf-%'")
            )
