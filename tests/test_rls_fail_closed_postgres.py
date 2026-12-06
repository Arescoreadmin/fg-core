"""FG-RLS-FAIL-CLOSED-001 — fail-closed tenant RLS on real PostgreSQL.

Proves migration 0210 on the thirteen repaired tables (the twelve policies that
granted access on a missing or empty ``app.tenant_id`` plus the unconditional
``control_plane_command_receipts`` policy), with the production runtime-role
model: a LOGIN role that is not superuser, has no BYPASSRLS, owns no table and
cannot assume the owner. Connections are really pooled (pool_size=1) and
really committed, because ``app.tenant_id`` is transaction-local: after a
COMMIT or ROLLBACK a reused connection reports ``''``, which is exactly the
state the old policies treated as "every tenant".

Also here:
  * a catalog-wide semantic guard: every RLS policy in the schema is
    evaluated, as PostgreSQL combines them, against a synthetic row under
    missing, empty, blank and wrong tenant context; only the explicitly
    classified exceptions may grant access;
  * migration-history parity: the fresh path (ORM create_all, then
    migrations; what CI and init_db do) and an incremental path (migrations
    0001-0209 one by one with no ORM pre-creation, then the startup
    create_all, then the 0210 upgrade) must give the repaired tables the same
    RLS state, policies and runtime behaviour.

Skips without FG_DB_URL (superuser DSN of a disposable database), like
tests/test_migrations_postgres_replay.py. All data is synthetic.
"""

from __future__ import annotations

import json
import re
import threading
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
import os
from typing import Any

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.engine import Engine, make_url
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import NullPool

from api.db import bind_tenant_session, set_tenant_context
from api.db_migrations import _apply_sql, _ensure_schema_migrations, _load_migrations
from api.db_migrations import apply_migrations
from api.db_models import Base
import api.db_models_field_assessment  # noqa: F401 — registers FA ORM tables

REPAIR_VERSION = "0210"

# table -> (corrected permissive policy, RLS forced before and after 0210)
REPAIRED: dict[str, tuple[str, bool]] = {
    "control_plane_commands": ("cp_commands_tenant_isolation", False),
    "control_plane_event_ledger": ("cp_event_ledger_tenant_isolation", False),
    "control_plane_heartbeats": ("cp_heartbeats_tenant_isolation", False),
    "control_plane_command_receipts": ("cp_receipts_via_commands_isolation", False),
    "fa_governance_learning_records": ("fa_glr_tenant_isolation", True),
    "fa_governance_learning_aggregates": ("fa_gla_tenant_isolation", True),
    "fa_governance_recommendation_history": ("fa_grh_tenant_isolation", True),
    "fa_governance_recommendation_outcomes": ("fa_gro_tenant_isolation", True),
    "fa_governance_accuracy_aggregates": ("fa_gaa_tenant_isolation", True),
    "fa_governance_playbooks": ("fa_gpb_tenant_isolation", True),
    "fa_governance_optimization_decisions": ("fa_god_tenant_isolation", True),
    "fa_governance_optimization_aggregates": ("fa_goa_tenant_isolation", True),
    "fa_governance_optimization_snapshots": ("fa_gos_tenant_isolation", True),
}
TABLES = sorted(REPAIRED)
RECEIPTS = "control_plane_command_receipts"
DIRECT = [t for t in TABLES if t != RECEIPTS]
# Append-only triggers raise on any UPDATE/DELETE of a visible row.
APPEND_ONLY = {
    "control_plane_event_ledger",
    "control_plane_command_receipts",
    "fa_governance_learning_records",
    "fa_governance_recommendation_history",
    "fa_governance_optimization_decisions",
    "fa_governance_optimization_snapshots",
}
MUTABLE = [t for t in DIRECT if t not in APPEND_ONLY]
ROWS_PER_TENANT = 2

# Values that must never match a tenant row as context.
BAD_CONTEXTS = [" ", "   ", "\t", "\n", "%", "*", "' OR '1'='1", "NULL", "true"]

# Catalog guard: (table, finding) pairs that are known and owned by a
# follow-on item. These are OPEN findings awaiting repair, NOT accepted risk:
# listing one here only stops this PR's guard from failing on a defect it does
# not repair. Anything else that grants access without a matching tenant
# context fails the guard. Keep this list visible and shrinking.
_NULL_TENANT_FOLLOW_ON = "FG-RLS-INDIRECT-AND-NULL-TENANT-001"
_ACTIVATION_FOLLOW_ON = "FG-ASSESSMENT-ACTIVATION-RLS-001"


def _null_tenant(table: str, *labels: str) -> dict[tuple[str, str], str]:
    return {(table, f"null_tenant_{lbl}"): _NULL_TENANT_FOLLOW_ON for lbl in labels}


CLASSIFIED_EXCEPTIONS: dict[tuple[str, str], str] = {
    # "tenant_id IS NULL OR ..." in USING: tenant-less rows are visible to, and
    # can be updated or deleted by, every tenant. WITH CHECK is strict here.
    **_null_tenant("deployment_environments", "read", "update", "delete"),
    **_null_tenant("deployment_events", "read", "update", "delete"),
    **_null_tenant("deployment_health_records", "read", "update", "delete"),
    **_null_tenant("deployment_records", "read", "update", "delete"),
    # Same, and WITH CHECK also accepts a tenant-less row from any tenant.
    **_null_tenant(
        "tenant_identity_binding_events",
        "read",
        "write",
        "update",
        "update_new_row",
        "delete",
    ),
    # Found by this guard (the production probe's regex only matched a column
    # literally named tenant_id): the same pattern on provisioned_tenant_id /
    # authority_tenant_id, read and write. All three exist in production.
    **_null_tenant(
        "assessment_activations",
        "read",
        "write",
        "update",
        "update_new_row",
        "delete",
    ),
    **_null_tenant(
        "internal_platform_authority_events",
        "read",
        "write",
        "update",
        "update_new_row",
        "delete",
    ),
    **_null_tenant(
        "platform_service_principal_events",
        "read",
        "write",
        "update",
        "update_new_row",
        "delete",
    ),
    # 0199 assessments_activation_migration (PERMISSIVE FOR UPDATE, in
    # production): WITH CHECK accepts any non-"lead:" tenant, so an UPDATE of a
    # lead row may move it into an arbitrary tenant; only the application
    # constrains the destination. Found by this guard's UPDATE modelling.
    ("assessments", "fail_open_update_new_row"): _ACTIVATION_FOLLOW_ON,
    ("assessments", "cross_tenant_update_new_row"): _ACTIVATION_FOLLOW_ON,
}


# ─────────────────────────────────────────────────────────────────────────────
# Database fixtures
# ─────────────────────────────────────────────────────────────────────────────


def _url(engine: Engine) -> str:
    return engine.url.render_as_string(hide_password=False)


def _db_url() -> str:
    """The test DSN. A CI step that declares FG_EXPECT_PG_MAJOR must not skip:
    a missing or non-PostgreSQL URL fails there instead of passing silently."""
    url = os.getenv("FG_DB_URL", "")
    if not url.startswith("postgresql"):
        if os.getenv("FG_EXPECT_PG_MAJOR"):
            pytest.fail("FG_EXPECT_PG_MAJOR is set but FG_DB_URL is not PostgreSQL")
        pytest.skip("FG_DB_URL (PostgreSQL) not configured")
    return url


def assert_expected_pg_major(engine: Engine) -> int:
    """The server's real major version (not the image tag) matches the step."""
    with engine.connect() as conn:
        num = int(conn.execute(text("SHOW server_version_num")).scalar_one())
    major = num // 10000
    expected = os.getenv("FG_EXPECT_PG_MAJOR")
    if expected:
        assert major == int(expected), f"server major {major} != expected {expected}"
    return major


@pytest.fixture(scope="module")
def su_engine() -> Iterator[Engine]:
    """Path A: ORM create_all, then migrations (CI replay and init_db order)."""
    engine = create_engine(_db_url(), future=True)
    print(f"PostgreSQL major version: {assert_expected_pg_major(engine)}")
    Base.metadata.create_all(engine)
    apply_migrations(engine)
    yield engine
    engine.dispose()


def test_server_is_the_expected_postgresql_major(su_engine: Engine) -> None:
    assert assert_expected_pg_major(su_engine) in (16, 18)


@dataclass
class Rls:
    su: Engine
    role: str
    password: str
    pooled: Engine  # pool_size=1: every checkout reuses one physical connection
    tenants: dict[str, str]
    commands: dict[str, list[str]] = field(default_factory=dict)
    extra_engines: list[Engine] = field(default_factory=list)

    def sessionmaker(self, engine: Engine | None = None) -> sessionmaker:
        return sessionmaker(bind=engine or self.pooled, autoflush=False, future=True)

    def fresh_engine(self) -> Engine:
        """A brand-new backend on every connect: context never set."""
        url = make_url(_url(self.su)).set(username=self.role, password=self.password)
        e = create_engine(url, future=True, poolclass=NullPool)
        self.extra_engines.append(e)
        return e


def _required_columns(conn, table: str) -> list[tuple[str, str]]:
    rows = conn.execute(
        text(
            "SELECT column_name, data_type FROM information_schema.columns"
            " WHERE table_schema = 'public' AND table_name = :t"
            " AND is_nullable = 'NO' AND column_default IS NULL"
            " ORDER BY ordinal_position"
        ),
        {"t": table},
    ).fetchall()
    return [(r[0], r[1]) for r in rows]


def _synthetic_value(data_type: str) -> Any:
    if data_type in ("text", "character varying"):
        return f"syn-{uuid.uuid4().hex[:12]}"
    if data_type in ("double precision", "numeric", "real"):
        return 0.5
    if data_type in ("integer", "bigint", "smallint"):
        return 1
    if data_type == "boolean":
        return True
    if data_type == "uuid":
        return str(uuid.uuid4())
    if data_type in ("jsonb", "json"):
        return "{}"
    if data_type.startswith("timestamp"):
        return "2026-11-28T00:00:00Z"
    raise AssertionError(f"no synthetic value for type {data_type}")


def _row(conn, table: str, tenant: str | None, **override: Any) -> dict[str, Any]:
    values: dict[str, Any] = {
        c: _synthetic_value(t) for c, t in _required_columns(conn, table)
    }
    if table != RECEIPTS:
        values["tenant_id"] = tenant
    values.update(override)
    return values


def _insert(conn, table: str, values: dict[str, Any]) -> dict[str, Any]:
    cols = ", ".join(values)
    params = ", ".join(f":{c}" for c in values)
    row = (
        conn.execute(
            text(f"INSERT INTO {table} ({cols}) VALUES ({params}) RETURNING *"), values
        )
        .mappings()
        .one()
    )
    return dict(row)


def _insert_plain(conn, table: str, values: dict[str, Any]) -> None:
    """INSERT without RETURNING: only WITH CHECK decides (RETURNING would also
    apply the SELECT policy to the new row and mask a weak WITH CHECK)."""
    cols = ", ".join(values)
    params = ", ".join(f":{c}" for c in values)
    conn.execute(text(f"INSERT INTO {table} ({cols}) VALUES ({params})"), values)


def _seed(su: Engine, tenants: dict[str, str]) -> dict[str, list[str]]:
    """ROWS_PER_TENANT rows per tenant in every repaired table, as superuser."""
    commands: dict[str, list[str]] = {}
    with su.begin() as conn:
        for tenant in tenants.values():
            for table in DIRECT:
                for _ in range(ROWS_PER_TENANT):
                    row = _insert(conn, table, _row(conn, table, tenant))
                    if table == "control_plane_commands":
                        commands.setdefault(tenant, []).append(str(row["command_id"]))
            for cmd in commands[tenant]:
                _insert(conn, RECEIPTS, _row(conn, RECEIPTS, None, command_id=cmd))
        # One tenant-less (global) ledger event: no tenant may see it.
        _insert(
            conn,
            "control_plane_event_ledger",
            _row(conn, "control_plane_event_ledger", None),
        )
    return commands


def _make_role(su: Engine, database_grants: bool = True) -> tuple[str, str]:
    role = f"fg_rls_fc_{uuid.uuid4().hex[:10]}"
    password = uuid.uuid4().hex
    with su.begin() as conn:
        conn.execute(
            text(
                f"CREATE ROLE {role} LOGIN PASSWORD '{password}' NOSUPERUSER"
                " NOBYPASSRLS NOCREATEDB NOCREATEROLE NOINHERIT"
            )
        )
        if database_grants:
            _grant(conn, role)
    return role, password


def _grant(conn, role: str) -> None:
    # Same shape as production fg_app: DML on every table, no TRUNCATE.
    conn.execute(text(f"GRANT USAGE ON SCHEMA public TO {role}"))
    conn.execute(
        text(
            "GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public"
            f" TO {role}"
        )
    )
    conn.execute(
        text(f"GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO {role}")
    )


def _drop_role(su: Engine, role: str) -> None:
    with su.begin() as conn:
        conn.execute(text(f"DROP OWNED BY {role}"))
        conn.execute(text(f"DROP ROLE {role}"))


@pytest.fixture(scope="module")
def rls(su_engine: Engine) -> Iterator[Rls]:
    tenants = {
        "A": f"syn-rls-a-{uuid.uuid4().hex[:8]}",
        "B": f"syn-rls-b-{uuid.uuid4().hex[:8]}",
    }
    role, password = _make_role(su_engine)
    url = make_url(_url(su_engine)).set(username=role, password=password)
    pooled = create_engine(url, future=True, pool_size=1, max_overflow=0)
    h = Rls(su=su_engine, role=role, password=password, pooled=pooled, tenants=tenants)
    h.commands = _seed(su_engine, tenants)
    try:
        yield h
    finally:
        pooled.dispose()
        for e in h.extra_engines:
            e.dispose()
        _drop_role(su_engine, role)


# ─────────────────────────────────────────────────────────────────────────────
# Observation helpers (run as the restricted role)
# ─────────────────────────────────────────────────────────────────────────────


def _visible(db: Session, h: Rls, table: str) -> dict[str, int]:
    """Visible rows of *table* per tenant ('other' = not one of ours)."""
    if table == RECEIPTS:
        owner = {c: t for t, cs in h.commands.items() for c in cs}
        out: dict[str, int] = {}
        for (cid,) in db.execute(text(f"SELECT command_id::text FROM {table}")):
            key = owner.get(cid, "other")
            out[key] = out.get(key, 0) + 1
        return out
    rows = db.execute(
        text(
            f"SELECT coalesce(tenant_id::text, '<null>'), count(*) FROM {table} GROUP BY 1"
        )
    ).fetchall()
    known = set(h.tenants.values()) | {"<null>"}
    out = {}
    for tid, n in rows:
        key = tid if tid in known else "other"
        out[key] = out.get(key, 0) + int(n)
    return out


def _context(db: Session) -> str | None:
    return db.execute(text("SELECT current_setting('app.tenant_id', true)")).scalar()


def _pid(db: Session) -> int:
    return int(db.execute(text("SELECT pg_backend_pid()")).scalar_one())


def _su_counts(h: Rls, table: str) -> dict[str, int]:
    with Session(h.su) as db:
        return _visible(db, h, table)


@contextmanager
def _rls_error() -> Iterator[None]:
    with pytest.raises(DBAPIError) as exc:
        yield
    assert "row-level security" in str(exc.value).lower(), str(exc.value)


def _own_rows_only(seen: dict[str, int], tenant: str) -> None:
    assert seen == {tenant: ROWS_PER_TENANT}, seen


# ─────────────────────────────────────────────────────────────────────────────
# Role model and catalog shape
# ─────────────────────────────────────────────────────────────────────────────


def test_repaired_set_matches_the_static_guard() -> None:
    from tools.ci.check_core_rls import FAIL_CLOSED_POLICY_TABLES

    assert {t: p for t, (p, _) in REPAIRED.items()} == FAIL_CLOSED_POLICY_TABLES


def test_probe_role_matches_production_runtime_model(rls: Rls) -> None:
    with Session(rls.su) as db:
        su, bypass = db.execute(
            text("SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname = :r"),
            {"r": rls.role},
        ).one()
        assert (su, bypass) == (False, False)
        owners = {
            r[0]
            for r in db.execute(
                text(
                    "SELECT DISTINCT pg_get_userbyid(relowner) FROM pg_class"
                    " WHERE oid = ANY(CAST(:tables AS regclass[]))"
                ),
                {"tables": TABLES},
            )
        }
        assert rls.role not in owners
        for owner in owners:
            assert not db.execute(
                text("SELECT pg_has_role(:r, :o, 'MEMBER')"),
                {"r": rls.role, "o": owner},
            ).scalar(), f"probe role can assume owner {owner}"
    with rls.sessionmaker()() as db:
        for table in TABLES:
            assert db.execute(
                text("SELECT row_security_active(CAST(:t AS regclass))"), {"t": table}
            ).scalar(), f"RLS not active for the runtime role on {table}"


def _policies(engine: Engine, table: str) -> list[dict[str, Any]]:
    with Session(engine) as db:
        rows = db.execute(
            text(
                "SELECT p.polname, p.polcmd::text AS cmd, p.polpermissive,"
                " p.polroles = '{0}'::oid[] AS to_public,"
                " pg_get_expr(p.polqual, p.polrelid) AS qual,"
                " pg_get_expr(p.polwithcheck, p.polrelid) AS chk"
                " FROM pg_policy p WHERE p.polrelid = CAST(:t AS regclass)"
                " ORDER BY p.polname"
            ),
            {"t": table},
        ).mappings()
        return [dict(r) for r in rows]


def _rls_state(engine: Engine, table: str) -> tuple[bool, bool]:
    with Session(engine) as db:
        return tuple(
            db.execute(
                text(
                    "SELECT relrowsecurity, relforcerowsecurity FROM pg_class"
                    " WHERE oid = CAST(:t AS regclass)"
                ),
                {"t": table},
            ).one()
        )


@pytest.mark.parametrize("table", TABLES)
def test_catalog_has_repaired_policy_pair(su_engine: Engine, table: str) -> None:
    permissive, forced = REPAIRED[table]
    assert _rls_state(su_engine, table) == (True, forced)
    pols = _policies(su_engine, table)
    assert [p["polname"] for p in pols] == sorted(
        [permissive, f"{table}_tenant_fail_closed"]
    )
    for p in pols:
        assert p["cmd"] == "*" and p["to_public"], p
        assert p["polpermissive"] is (p["polname"] == permissive), p
        for expr in (p["qual"], p["chk"]):
            assert expr and "btrim(current_setting('app.tenant_id'" in expr, p
            assert "= ''::text)" not in expr.replace("NULLIF(btrim", ""), p
            assert "IS NULL" not in expr, p


# ─────────────────────────────────────────────────────────────────────────────
# A–F: visibility
# ─────────────────────────────────────────────────────────────────────────────


@pytest.mark.parametrize("which", ["A", "B"])
@pytest.mark.parametrize("table", TABLES)
def test_ab_tenant_sees_only_its_own_rows(rls: Rls, table: str, which: str) -> None:
    tenant = rls.tenants[which]
    with rls.sessionmaker()() as db:
        set_tenant_context(db, tenant)
        _own_rows_only(_visible(db, rls, table), tenant)


@pytest.mark.parametrize("table", TABLES)
def test_c_never_set_context_exposes_nothing(rls: Rls, table: str) -> None:
    with rls.sessionmaker(rls.fresh_engine())() as db:
        assert _context(db) is None  # a backend that never bound a tenant
        assert _visible(db, rls, table) == {}


@pytest.mark.parametrize("table", TABLES)
def test_d_k_context_emptied_by_commit_exposes_nothing(rls: Rls, table: str) -> None:
    tenant = rls.tenants["A"]
    with rls.sessionmaker()() as db:
        set_tenant_context(db, tenant)
        pid = _pid(db)
        _own_rows_only(_visible(db, rls, table), tenant)
        db.commit()
        assert _pid(db) == pid  # same physical connection, new transaction
        assert _context(db) == ""  # the state the old policies opened up
        assert _visible(db, rls, table) == {}


@pytest.mark.parametrize("table", TABLES)
def test_l_context_cleared_by_rollback_exposes_nothing(rls: Rls, table: str) -> None:
    tenant = rls.tenants["B"]
    with rls.sessionmaker()() as db:
        set_tenant_context(db, tenant)
        _own_rows_only(_visible(db, rls, table), tenant)
        db.rollback()
        assert _context(db) == ""
        assert _visible(db, rls, table) == {}


@pytest.mark.parametrize("table", TABLES)
def test_e_malformed_or_blank_context_exposes_nothing(rls: Rls, table: str) -> None:
    a = rls.tenants["A"]
    with rls.sessionmaker()() as db:
        for value in [*BAD_CONTEXTS, f" {a}", f"{a} ", f"{a},{rls.tenants['B']}"]:
            db.execute(
                text("SELECT set_config('app.tenant_id', :v, true)"), {"v": value}
            )
            assert _visible(db, rls, table) == {}, repr(value)
            db.rollback()


@pytest.mark.parametrize("table", TABLES)
def test_f_unknown_tenant_exposes_nothing(rls: Rls, table: str) -> None:
    with rls.sessionmaker()() as db:
        set_tenant_context(db, f"syn-unknown-{uuid.uuid4().hex[:8]}")
        assert _visible(db, rls, table) == {}


def test_tenantless_global_ledger_event_is_invisible_to_every_context(rls: Rls) -> None:
    assert _su_counts(rls, "control_plane_event_ledger").get("<null>", 0) >= 1
    with rls.sessionmaker()() as db:
        for which in ("A", "B"):
            set_tenant_context(db, rls.tenants[which])
            seen = _visible(db, rls, "control_plane_event_ledger")
            assert "<null>" not in seen and "other" not in seen, seen
            db.rollback()


# ─────────────────────────────────────────────────────────────────────────────
# G–J: writes
# ─────────────────────────────────────────────────────────────────────────────


def _receipt_values(h: Rls, conn_db: Session, owner: str) -> dict[str, Any]:
    cmd = h.commands[h.tenants[owner]][0]
    return _row(conn_db.connection(), RECEIPTS, None, command_id=cmd)


@pytest.mark.parametrize("table", TABLES)
def test_g_cross_tenant_and_contextless_insert_denied(rls: Rls, table: str) -> None:
    a, b = rls.tenants["A"], rls.tenants["B"]
    before = _su_counts(rls, table)

    def values(db: Session, owner: str) -> dict[str, Any]:
        if table == RECEIPTS:
            return _receipt_values(rls, db, owner)
        return _row(db.connection(), table, rls.tenants[owner])

    with rls.sessionmaker()() as db:
        set_tenant_context(db, a)
        with _rls_error():
            _insert_plain(db.connection(), table, values(db, "B"))
        db.rollback()
        # Context emptied by the rollback: not even tenant A's row is accepted.
        with _rls_error():
            _insert_plain(db.connection(), table, values(db, "A"))
        db.rollback()
    with rls.sessionmaker(rls.fresh_engine())() as db:
        assert _context(db) is None
        with _rls_error():
            _insert_plain(db.connection(), table, values(db, "A"))
    if table == "control_plane_event_ledger":
        with rls.sessionmaker()() as db:
            set_tenant_context(db, a)
            with _rls_error():  # no tenant may write into the global chain
                _insert_plain(
                    db.connection(), table, _row(db.connection(), table, None)
                )
    assert _su_counts(rls, table) == before  # nothing persisted
    assert b in before


@pytest.mark.parametrize("table", TABLES)
def test_h_cross_tenant_update_touches_nothing(rls: Rls, table: str) -> None:
    before = _su_counts(rls, table)
    with rls.sessionmaker()() as db:
        set_tenant_context(db, rls.tenants["A"])
        if table == RECEIPTS:
            sql = f"UPDATE {table} SET ok = ok WHERE command_id::text = :k"
            key = rls.commands[rls.tenants["B"]][0]
        else:
            sql = f"UPDATE {table} SET tenant_id = tenant_id WHERE tenant_id = :k"
            key = rls.tenants["B"]
        # Zero rows, and no append-only trigger fires: the rows are invisible.
        assert db.execute(text(sql), {"k": key}).rowcount == 0
        db.commit()
    assert _su_counts(rls, table) == before


@pytest.mark.parametrize("table", DIRECT)
def test_i_moving_a_row_to_another_tenant_is_denied(rls: Rls, table: str) -> None:
    a, b = rls.tenants["A"], rls.tenants["B"]
    before = _su_counts(rls, table)
    with rls.sessionmaker()() as db:
        set_tenant_context(db, a)
        sql = text(f"UPDATE {table} SET tenant_id = :b WHERE tenant_id = :a")
        if table in APPEND_ONLY:
            with pytest.raises(DBAPIError):  # trigger or WITH CHECK, never applied
                db.execute(sql, {"a": a, "b": b})
        else:
            with _rls_error():  # WITH CHECK on the new row
                db.execute(sql, {"a": a, "b": b})
        db.rollback()
    assert _su_counts(rls, table) == before


@pytest.mark.parametrize("table", TABLES)
def test_j_cross_tenant_delete_touches_nothing(rls: Rls, table: str) -> None:
    before = _su_counts(rls, table)
    with rls.sessionmaker()() as db:
        set_tenant_context(db, rls.tenants["A"])
        if table == RECEIPTS:
            sql = f"DELETE FROM {table} WHERE command_id::text = :k"
            key = rls.commands[rls.tenants["B"]][0]
        else:
            sql = f"DELETE FROM {table} WHERE tenant_id = :k"
            key = rls.tenants["B"]
        assert db.execute(text(sql), {"k": key}).rowcount == 0
        db.commit()
    assert _su_counts(rls, table) == before


# ─────────────────────────────────────────────────────────────────────────────
# M–P: pooling, concurrency, legitimate use, extra permissive policies
# ─────────────────────────────────────────────────────────────────────────────


@pytest.mark.parametrize("table", TABLES)
def test_m_reused_pooled_connection_stays_isolated(rls: Rls, table: str) -> None:
    a, b = rls.tenants["A"], rls.tenants["B"]
    sm = rls.sessionmaker()
    with sm() as db:
        set_tenant_context(db, a)
        pid = _pid(db)
        _own_rows_only(_visible(db, rls, table), a)
        db.commit()
    with sm() as db:  # next request on the same pooled connection, tenant B
        set_tenant_context(db, b)
        assert _pid(db) == pid
        _own_rows_only(_visible(db, rls, table), b)
        db.commit()
    with sm() as db:  # next user forgets to bind a tenant
        assert _pid(db) == pid
        assert _context(db) == ""
        assert _visible(db, rls, table) == {}


def test_n_concurrent_tenants_stay_isolated(rls: Rls) -> None:
    barrier = threading.Barrier(2, timeout=30)
    results: dict[str, dict[str, dict[str, int]]] = {}
    errors: list[BaseException] = []

    def worker(which: str) -> None:
        try:
            tenant = rls.tenants[which]
            with rls.sessionmaker(rls.fresh_engine())() as db:
                set_tenant_context(db, tenant)
                barrier.wait()  # both transactions open with different tenants
                results[which] = {t: _visible(db, rls, t) for t in TABLES}
                barrier.wait()
        except BaseException as exc:  # surfaced below
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(w,)) for w in ("A", "B")]
    for t in threads:
        t.start()
    for t in threads:
        t.join(60)
    assert not errors, errors
    for which in ("A", "B"):
        for table in TABLES:
            _own_rows_only(results[which][table], rls.tenants[which])


@pytest.mark.parametrize("table", TABLES)
def test_o_tenant_can_still_write_and_read_its_own_rows(rls: Rls, table: str) -> None:
    a = rls.tenants["A"]
    with rls.sessionmaker()() as db:
        set_tenant_context(db, a)
        if table == RECEIPTS:
            _insert(db.connection(), table, _receipt_values(rls, db, "A"))
        else:
            _insert(db.connection(), table, _row(db.connection(), table, a))
        assert _visible(db, rls, table) == {a: ROWS_PER_TENANT + 1}
        if table in MUTABLE:
            n = db.execute(
                text(f"UPDATE {table} SET tenant_id = tenant_id WHERE tenant_id = :a"),
                {"a": a},
            ).rowcount
            assert n == ROWS_PER_TENANT + 1
        db.rollback()  # keep the shared fixture at ROWS_PER_TENANT


@pytest.mark.parametrize("table", TABLES)
def test_p_added_permissive_policy_cannot_widen_access(rls: Rls, table: str) -> None:
    a, b = rls.tenants["A"], rls.tenants["B"]
    evil = f"zz_fg_rls_fc_permissive_{uuid.uuid4().hex[:6]}"
    with rls.su.begin() as conn:
        conn.execute(
            text(
                f"CREATE POLICY {evil} ON {table} AS PERMISSIVE FOR ALL TO PUBLIC"
                " USING (true) WITH CHECK (true)"
            )
        )
    try:
        with rls.sessionmaker()() as db:
            db.execute(text("SELECT set_config('app.tenant_id', '', true)"))
            assert _visible(db, rls, table) == {}
            db.rollback()
            set_tenant_context(db, a)
            _own_rows_only(_visible(db, rls, table), a)
            values = (
                _receipt_values(rls, db, "B")
                if table == RECEIPTS
                else _row(db.connection(), table, b)
            )
            with _rls_error():
                _insert_plain(db.connection(), table, values)
            db.rollback()
    finally:
        with rls.su.begin() as conn:
            conn.execute(text(f"DROP POLICY {evil} ON {table}"))


# ─────────────────────────────────────────────────────────────────────────────
# Application binding: api.db.bind_tenant_session / tenant_session
# ─────────────────────────────────────────────────────────────────────────────


def test_bound_session_keeps_its_tenant_across_commit_and_rollback(rls: Rls) -> None:
    a = rls.tenants["A"]
    table = "fa_governance_learning_aggregates"
    sm = rls.sessionmaker()
    with sm() as db:
        bind_tenant_session(db, a)
        pid = _pid(db)
        _own_rows_only(_visible(db, rls, table), a)
        db.commit()
        _own_rows_only(_visible(db, rls, table), a)  # re-bound for the new txn
        db.rollback()
        _own_rows_only(_visible(db, rls, table), a)
        with pytest.raises(RuntimeError):
            bind_tenant_session(db, rls.tenants["B"])
    with sm() as db:  # the binding did not leak onto the pooled connection
        assert _pid(db) == pid
        assert _context(db) == ""
        assert _visible(db, rls, table) == {}


def test_bind_tenant_session_rejects_blank_tenant(rls: Rls) -> None:
    with rls.sessionmaker()() as db:
        for blank in ("", "   "):
            with pytest.raises(RuntimeError):
                bind_tenant_session(db, blank)


def test_governance_engine_round_trip_under_fail_closed_rls(rls: Rls) -> None:
    """The governance routes' unit of work (ingest commits, then re-reads)."""
    from services.governance_learning.engine import GovernanceLearningEngine
    from services.governance_learning.schemas import IngestOutcomeRequest

    a = rls.tenants["A"]
    req = IngestOutcomeRequest(
        source_outcome_id=f"syn-outcome-{uuid.uuid4().hex[:8]}",
        control_id="syn-control",
        outcome_classification="IMPROVED",
        score_delta=5.0,
        remediation_category=f"syn-cat-{uuid.uuid4().hex[:6]}",
    )
    with rls.sessionmaker()() as db:
        bind_tenant_session(db, a)
        rec = GovernanceLearningEngine(db, a).ingest_outcome(req)
        assert rec.tenant_id == a
        listed = GovernanceLearningEngine(db, a).list_records(
            remediation_category=req.remediation_category
        )
        assert [r.id for r in listed.records] == [rec.id]
    with rls.sessionmaker()() as db:
        bind_tenant_session(db, rls.tenants["B"])
        other = GovernanceLearningEngine(db, rls.tenants["B"]).list_records(
            remediation_category=req.remediation_category
        )
        assert other.records == []


# ─────────────────────────────────────────────────────────────────────────────
# Catalog-wide semantic guard
# ─────────────────────────────────────────────────────────────────────────────

_GUARD_TENANT = "syn-guard-row-tenant"
_GUARD_UUID = "00000000-0000-4000-8000-00000000000a"


def _effective(
    policies: list[dict[str, Any]], cmd: str, *, check: bool = False
) -> str | None:
    """PostgreSQL's combination for *cmd*: OR(permissive) AND AND(restrictive).

    *check* selects the new-row expression (WITH CHECK, falling back to USING
    when a policy has none, as PostgreSQL does); otherwise the existing-row
    expression (USING). Conservative on roles: every permissive policy counts
    whatever its TO list (over-approximates grants), and only PUBLIC
    restrictive policies count (under-approximates denials).
    """
    applicable = [p for p in policies if p["cmd"] in (cmd, "*")]

    def expr(p: dict[str, Any]) -> str:
        e = (p["chk"] or p["qual"]) if check else p["qual"]
        return f"coalesce(({e}), false)" if e else "true"

    perm = [expr(p) for p in applicable if p["polpermissive"]]
    if not perm:
        return None  # default deny
    restr = [expr(p) for p in applicable if not p["polpermissive"] and p["to_public"]]
    return " AND ".join([f"({' OR '.join(perm)})", *restr])


# (label, command, new-row check?) — every row-level command PostgreSQL checks.
_GUARD_CHECKS = (
    ("read", "r", False),
    ("write", "a", True),
    ("update", "w", False),
    ("update_new_row", "w", True),
    ("delete", "d", False),
)


def _grants(conn, sql, row: dict[str, Any]) -> bool:
    """True only if the combined policy predicate is TRUE for *row*.

    An error (e.g. current_setting() without missing_ok on a backend that
    never set the value) denies the statement in production too.
    """
    sp = conn.begin_nested()
    try:
        granted = bool(conn.execute(sql, {"r": json.dumps(row)}).scalar())
    except DBAPIError:
        sp.rollback()
        return False
    sp.commit()
    return granted


def _guard_findings(su: Engine) -> set[tuple[str, str]]:
    """(table, finding) for every RLS table whose combined PUBLIC policies grant
    access without a matching tenant context. Findings:

    fail_open_*      own-tenant row visible/writable with missing or blank context
    cross_tenant_*   own-tenant row visible/writable under another tenant's context
    null_tenant_*    tenant-less row visible/writable under some context
    unconditional_*  table without a tenant column, granted with no context
    """
    with Session(su) as db:
        tables = db.execute(
            text(
                "SELECT c.relname, coalesce(json_object_agg(a.attname,"
                "   a.atttypid::regtype::text) FILTER (WHERE a.attname IS NOT NULL),"
                "   '{}'::json)"
                " FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace"
                " LEFT JOIN pg_attribute a ON a.attrelid = c.oid AND a.attnum > 0"
                "   AND NOT a.attisdropped AND a.attname ~ 'tenant_id$'"
                " WHERE n.nspname = 'public' AND c.relkind IN ('r','p')"
                " AND c.relrowsecurity GROUP BY c.relname ORDER BY 1"
            )
        ).fetchall()
    findings: set[tuple[str, str]] = set()
    eng = create_engine(_url(su), future=True, poolclass=NullPool)
    try:
        for table, tenant_cols in tables:
            pols = _policies(su, table)
            own = {
                c: _GUARD_UUID if t == "uuid" else _GUARD_TENANT
                for c, t in tenant_cols.items()
            }
            rows: dict[str, dict[str, Any]] = {
                "own": own,
                "null": dict.fromkeys(tenant_cols),
            }
            checks = [
                (lbl, _effective(pols, k, check=c)) for lbl, k, c in _GUARD_CHECKS
            ]
            # A new backend per table, so the first context is really "never set".
            with eng.connect() as conn:
                for ctx in (None, "", "   ", "syn-guard-other"):
                    if ctx is not None:
                        conn.execute(
                            text("SELECT set_config('app.tenant_id', :v, false)"),
                            {"v": ctx},
                        )
                    for label, pred in checks:
                        if pred is None:
                            continue  # no permissive policy: default deny
                        sql = text(
                            f"SELECT bool_or({pred}) FROM (SELECT (jsonb_populate_record("
                            f"NULL::public.{table}, CAST(:r AS jsonb))).*) AS {table}"
                        )
                        for rkind, row in rows.items():
                            if not _grants(conn, sql, row):
                                continue
                            if not tenant_cols:
                                kind = "unconditional"
                            elif rkind == "null":
                                kind = "null_tenant"
                            elif ctx == "syn-guard-other":
                                kind = "cross_tenant"
                            else:
                                kind = "fail_open"
                            findings.add((table, f"{kind}_{label}"))
                conn.rollback()
    finally:
        eng.dispose()
    return findings


def test_catalog_has_no_unclassified_fail_open_policy(su_engine: Engine) -> None:
    findings = _guard_findings(su_engine)
    unclassified = sorted(findings - set(CLASSIFIED_EXCEPTIONS))
    assert not unclassified, (
        "RLS policies that grant access without a matching tenant context:"
        f" {unclassified}. Repair them or classify them in"
        " CLASSIFIED_EXCEPTIONS with an owning follow-on item."
    )
    stale = sorted(set(CLASSIFIED_EXCEPTIONS) - findings)
    assert not stale, f"classified exceptions no longer present, remove: {stale}"
    for table in TABLES:
        assert not any(f[0] == table for f in findings), table


# ─────────────────────────────────────────────────────────────────────────────
# Migration-history parity: fresh (Path A) vs incremental upgrade (Path B)
# ─────────────────────────────────────────────────────────────────────────────


@pytest.fixture(scope="module")
def path_b_engine(su_engine: Engine) -> Iterator[Engine]:
    """Incremental history: 0001-0209 one migration (deploy) at a time, with
    no ORM table pre-created, then the startup create_all of the current
    code, then the 0210 upgrade through the production runner.

    A bounded fixture, not a production replica: intermediate deploys' ORM
    snapshots are not replayed. The thirteen repaired tables are all created
    by SQL migrations, so their history is exact on this path.
    """
    name = f"fg_rls_pathb_{uuid.uuid4().hex[:8]}"
    admin = create_engine(_url(su_engine), future=True, isolation_level="AUTOCOMMIT")
    with admin.connect() as conn:
        conn.execute(text(f"CREATE DATABASE {name}"))
    engine = create_engine(make_url(_url(su_engine)).set(database=name), future=True)
    try:
        for m in _load_migrations():
            if m.version >= REPAIR_VERSION:
                break
            with engine.begin() as conn:
                _ensure_schema_migrations(conn)
                _apply_sql(conn, m.path.read_text(encoding="utf-8"))
                conn.execute(
                    text("INSERT INTO schema_migrations (version) VALUES (:v)"),
                    {"v": m.version},
                )
        for table in TABLES:  # the defect exists on this path before the upgrade
            assert all(p["polpermissive"] for p in _policies(engine, table)), table
        Base.metadata.create_all(engine, checkfirst=True)
        assert REPAIR_VERSION in apply_migrations(engine)
        yield engine
    finally:
        engine.dispose()
        with admin.connect() as conn:
            conn.execute(text(f"DROP DATABASE IF EXISTS {name} WITH (FORCE)"))
        admin.dispose()


# The ORM declares some columns VARCHAR where the SQL migrations say TEXT, so
# the deparsed expression of the same policy carries "(tenant_id)::text" on one
# path only. Strip casts of plain column references before comparing.
_COLUMN_CAST = re.compile(r"\((\w+(?:\.\w+)?)\)::(?:text|character varying)")


def _signature(engine: Engine) -> dict[str, Any]:
    def norm(p: dict[str, Any]) -> dict[str, Any]:
        return {
            k: _COLUMN_CAST.sub(r"\1", v) if k in ("qual", "chk") and v else v
            for k, v in p.items()
        }

    return {
        t: (_rls_state(engine, t), [norm(p) for p in _policies(engine, t)])
        for t in TABLES
    }


def test_fresh_and_incremental_paths_give_identical_repaired_policies(
    su_engine: Engine, path_b_engine: Engine
) -> None:
    assert _signature(path_b_engine) == _signature(su_engine)


def test_incremental_path_enforces_fail_closed_at_runtime(
    path_b_engine: Engine,
) -> None:
    tenants = {
        "A": f"syn-pb-a-{uuid.uuid4().hex[:8]}",
        "B": f"syn-pb-b-{uuid.uuid4().hex[:8]}",
    }
    role, password = _make_role(path_b_engine)
    url = make_url(_url(path_b_engine)).set(username=role, password=password)
    pooled = create_engine(url, future=True, pool_size=1, max_overflow=0)
    h = Rls(
        su=path_b_engine, role=role, password=password, pooled=pooled, tenants=tenants
    )
    try:
        h.commands = _seed(path_b_engine, tenants)
        sm = h.sessionmaker()
        for table in TABLES:
            with sm() as db:
                set_tenant_context(db, tenants["A"])
                _own_rows_only(_visible(db, h, table), tenants["A"])
                db.commit()
                assert _context(db) == ""
                assert _visible(db, h, table) == {}
            with h.sessionmaker(h.fresh_engine())() as db:
                assert _visible(db, h, table) == {}
    finally:
        pooled.dispose()
        for e in h.extra_engines:
            e.dispose()
        _drop_role(path_b_engine, role)


# ─────────────────────────────────────────────────────────────────────────────
# Deployment safety: 0210 under a conflicting lock (bounded, atomic, retryable)
# ─────────────────────────────────────────────────────────────────────────────


@pytest.fixture
def db_at_0209(su_engine: Engine) -> Iterator[Engine]:
    """A separate database migrated exactly to 0209, the production revision."""
    name = f"fg_rls_lock_{uuid.uuid4().hex[:8]}"
    admin = create_engine(_url(su_engine), future=True, isolation_level="AUTOCOMMIT")
    with admin.connect() as conn:
        conn.execute(text(f"CREATE DATABASE {name}"))
    engine = create_engine(make_url(_url(su_engine)).set(database=name), future=True)
    try:
        Base.metadata.create_all(engine)
        with engine.begin() as conn:
            _ensure_schema_migrations(conn)
            for m in _load_migrations():
                if m.version >= REPAIR_VERSION:
                    break
                _apply_sql(conn, m.path.read_text(encoding="utf-8"))
                conn.execute(
                    text("INSERT INTO schema_migrations (version) VALUES (:v)"),
                    {"v": m.version},
                )
        yield engine
    finally:
        engine.dispose()
        with admin.connect() as conn:
            conn.execute(text(f"DROP DATABASE IF EXISTS {name} WITH (FORCE)"))
        admin.dispose()


def _applied(engine: Engine) -> set[str]:
    with engine.connect() as conn:
        return {
            r[0] for r in conn.execute(text("SELECT version FROM schema_migrations"))
        }


def test_0210_under_lock_fails_bounded_atomic_and_retries_cleanly(
    db_at_0209: Engine,
) -> None:
    import time

    before = {t: _policies(db_at_0209, t) for t in TABLES}
    assert REPAIR_VERSION not in _applied(db_at_0209)
    # A busy table near the end of the migration, so earlier tables have
    # already been changed inside the transaction when the lock wait expires.
    locked = "fa_governance_optimization_snapshots"
    holder = db_at_0209.connect()
    tx = holder.begin()
    holder.execute(text(f"LOCK TABLE {locked} IN ACCESS SHARE MODE"))
    try:
        start = time.monotonic()
        with pytest.raises(DBAPIError) as exc:
            apply_migrations(db_at_0209)
        elapsed = time.monotonic() - start
        assert "lock timeout" in str(exc.value).lower(), str(exc.value)
        assert elapsed < 30, elapsed  # bounded by lock_timeout, not queued forever
        print(f"0210 lock wait failed after {elapsed:.2f}s (lock_timeout 5s)")
    finally:
        tx.rollback()
        holder.close()
    # Nothing partial: every table keeps its old policy and 0210 is unrecorded.
    assert {t: _policies(db_at_0209, t) for t in TABLES} == before
    assert REPAIR_VERSION not in _applied(db_at_0209)
    # Lock released: the retry applies the whole repair.
    # (Later migrations, e.g. 0211, are pending too and apply in the same run.)
    assert apply_migrations(db_at_0209)[0] == REPAIR_VERSION
    for table in TABLES:
        names = [p["polname"] for p in _policies(db_at_0209, table)]
        assert f"{table}_tenant_fail_closed" in names, (table, names)
    with db_at_0209.connect() as conn:  # SET LOCAL did not leak into the session
        assert conn.execute(text("SHOW lock_timeout")).scalar() == "0"
