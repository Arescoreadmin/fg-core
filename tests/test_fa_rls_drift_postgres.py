"""FG-FA-RLS-DRIFT-001 — field-assessment tenant RLS on real PostgreSQL.

Thirty-one fa_* tables (created by migrations 0123-0203) had no RLS in
production (FG-PRODUCTION-RLS-PROOF-001): the 0094/0095/0111 catalog loops
only protect fa_* tables that already exist when they run, and on an
incrementally upgraded database these tables were created long after. A fresh
install (init_db: ORM create_all of every model, then migrations) protected
the 29 ORM-modelled ones and not the two SQL-only ones. Migration 0211 states
the protection explicitly.

Two independently constructed databases, both with their own catalog:

  Path A (fresh, init_db order): every model imported, create_all, then the
    migrations. Checked before 0211 (29 protected, 2 not) and after.
  Path B (historical incremental upgrade): migrations 0001-0210 one deploy at
    a time with NO ORM table pre-created, then the startup create_all of the
    current code, then the 0211 upgrade through the production runner.
    Checked before 0211 (all 31 unprotected, as in production) and after.

Every check runs on both paths, as a LOGIN role that is NOSUPERUSER,
NOBYPASSRLS, NOINHERIT and owns nothing (the production fg_app shape), on a
really pooled (pool_size=1) and really committed connection: app.tenant_id is
transaction-local, so a reused connection reports '' after COMMIT/ROLLBACK.

Also here: the two-path catalog census (every tenant table without RLS must be
a known, classified gap), fresh/incremental parity of the repaired security
state, the indirect-ownership (foreign key) checks, and the 0211 lock/atomicity
and data-preservation proof.

Skips without FG_DB_URL (superuser DSN of a disposable database), like the
other PostgreSQL modules; fails instead when FG_EXPECT_PG_MAJOR is set. All
tenants and rows are synthetic.
"""

from __future__ import annotations

import hashlib
import threading
import time
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Any

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.engine import Engine, make_url
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import NullPool

from api.db import _ensure_models_imported, set_tenant_context
from api.db_migrations import _apply_sql, _ensure_schema_migrations, _load_migrations
from api.db_migrations import apply_migrations
from api.db_models import Base
from tests.test_rls_fail_closed_postgres import (
    BAD_CONTEXTS,
    _COLUMN_CAST,
    _db_url,
    _drop_role,
    _make_role,
    _policies,
    _rls_error,
    _rls_state,
    _url,
    assert_expected_pg_major,
)
from tools.ci.check_core_rls import FA_DRIFT_REPAIR_MIGRATION, FA_DRIFT_REPAIRED_TABLES

REPAIR_VERSION = FA_DRIFT_REPAIR_MIGRATION[:4]  # "0211"
TABLES = sorted(FA_DRIFT_REPAIRED_TABLES)
FK_TABLES = sorted(
    t for t, (_, kind, _) in FA_DRIFT_REPAIRED_TABLES.items() if kind == "direct+fk"
)
# SQL-only tables (no ORM model): unprotected even on a fresh install pre-0211.
SQL_ONLY = {"fa_scan_authorizations", "fa_customer_authorization_receipts"}
ROWS_PER_TENANT = 2
PATHS = ("A", "B")

# Tenant tables without RLS after 0211, by construction path. A ratchet: a new
# unprotected tenant table fails the census, and a table that gains RLS must
# be removed here. These are OPEN gaps owned by follow-on items, NOT accepted.
#   * 43 = production's 86 unprotected tables minus the 31 repaired here minus
#     products (protected on both paths here; unprotected in production:
#     production-only drift, see docs/security/FG_FA_RLS_DRIFT_001.md) minus
#     the 11 Offer A tables 0212 adopts and protects (FG-OFFER-A-RLS-001).
#   * 6 more on Path B only: fa_* tables the ORM created before the 0094/0095
#     loops in every real history (protected in production and on a fresh
#     install), unprotected only when migrations run before any ORM create_all.
REMAINING_GAP = frozenset(
    """
    ai_query_log billing_accounts billing_event_ledger
    billing_subscription_links governance_asset_attestations
    governance_asset_audit_events governance_asset_owners
    governance_asset_policy_bindings governance_asset_relationships
    governance_asset_risk_scores governance_asset_versions
    governance_graph_anomalies governance_graph_edges governance_graph_nodes
    governance_graph_snapshots readiness_alert_escalations
    readiness_alert_instances readiness_alert_runs readiness_alert_suppressions
    readiness_alert_transitions readiness_assessment_results
    readiness_assessments readiness_audit_events readiness_controls
    readiness_domains readiness_evidence_references readiness_frameworks
    readiness_maturity_tiers readiness_monitoring_runs
    readiness_scoring_contracts risk_acceptance_approval_audits
    risk_acceptance_approvals risk_acceptance_audits risk_acceptances
    risk_approval_policies risk_governance_escalations risk_reviews
    subscription_contracts subscription_event_ledger subscription_items
    tenant_identity_governance_actions tenant_lifecycle_transitions tenants
    """.split()
)
CONSTRUCTION_ORDER_GAP = frozenset(
    {
        "fa_connector_schedules",
        "fa_drift_alerts",
        "fa_drift_baselines",
        "fa_evidence_lifecycle_events",
        "fa_evidence_provenance",
        "fa_legal_holds",
    }
)
# tenant_id is VARCHAR(255) in the ORM and TEXT in the SQL migration for these
# (ORM/migration schema divergence, FG-SCHEMA-AUTHORITY-001). Equality against
# the text GUC behaves identically; the runtime matrix proves it on both paths.
TENANT_TYPE_DIVERGENCE = frozenset(
    {
        "fa_evidence",
        "fa_evidence_audit_events",
        "fa_evidence_control_links",
        "fa_evidence_custody_events",
        "fa_evidence_ownership",
        "fa_evidence_relationships",
        "fa_evidence_risk_links",
        "fa_evidence_trust_events",
        "fa_scan_evidence_envelopes",
        "fa_verifications",
    }
)
# Values that satisfy CHECK constraints on required columns.
_OVERRIDES = {
    "provenance_status": "UNVERIFIED",
    "data_sensitivity": "internal",
    "collection_status": "COMPLETE",
    "event_type": "COLLECTED",
    "window_start": "2026-11-01T00:00:00Z",
    "window_end": "2026-12-31T00:00:00Z",
    "expires_at": "2026-12-31T00:00:00Z",
}


# ─────────────────────────────────────────────────────────────────────────────
# Construction paths
# ─────────────────────────────────────────────────────────────────────────────


def _new_database(su: Engine, prefix: str) -> tuple[Engine, str]:
    name = f"{prefix}_{uuid.uuid4().hex[:8]}"
    admin = create_engine(_url(su), future=True, isolation_level="AUTOCOMMIT")
    with admin.connect() as conn:
        conn.execute(text(f"CREATE DATABASE {name}"))
    admin.dispose()
    return create_engine(make_url(_url(su)).set(database=name), future=True), name


def _drop_database(su: Engine, engine: Engine, name: str) -> None:
    engine.dispose()
    admin = create_engine(_url(su), future=True, isolation_level="AUTOCOMMIT")
    with admin.connect() as conn:
        conn.execute(text(f"DROP DATABASE IF EXISTS {name} WITH (FORCE)"))
    admin.dispose()


def _apply_one_by_one(engine: Engine, below: str) -> None:
    """Each migration < *below* in its own transaction (one deploy each)."""
    for m in _load_migrations():
        if m.version >= below:
            break
        with engine.begin() as conn:
            _ensure_schema_migrations(conn)
            _apply_sql(conn, m.path.read_text(encoding="utf-8"))
            conn.execute(
                text("INSERT INTO schema_migrations (version) VALUES (:v)"),
                {"v": m.version},
            )


def _state(engine: Engine) -> dict[str, tuple[tuple[bool, bool], int]]:
    return {t: (_rls_state(engine, t), len(_policies(engine, t))) for t in TABLES}


@dataclass
class Built:
    path: str
    engine: Engine
    name: str
    before_repair: dict[str, tuple[tuple[bool, bool], int]]
    applied_by_runner: list[str]


@pytest.fixture(scope="module")
def su_engine() -> Iterator[Engine]:
    engine = create_engine(_db_url(), future=True)
    print(f"PostgreSQL major version: {assert_expected_pg_major(engine)}")
    _ensure_models_imported()  # the init_db model set, not a subset
    yield engine
    engine.dispose()


@pytest.fixture(scope="module")
def built(su_engine: Engine) -> Iterator[dict[str, Built]]:
    out: dict[str, Built] = {}
    try:
        # Path A: fresh install, init_db order.
        a, a_name = _new_database(su_engine, "fg_fa_patha")
        Base.metadata.create_all(a)
        _apply_one_by_one(a, REPAIR_VERSION)
        out["A"] = Built("A", a, a_name, _state(a), [])
        out["A"].applied_by_runner = apply_migrations(a)
        # Path B: historical incremental upgrade, no ORM pre-creation.
        b, b_name = _new_database(su_engine, "fg_fa_pathb")
        _apply_one_by_one(b, REPAIR_VERSION)
        before = _state(b)
        Base.metadata.create_all(b, checkfirst=True)  # startup of the new code
        out["B"] = Built("B", b, b_name, before, apply_migrations(b))
        yield out
    finally:
        for x in out.values():
            _drop_database(su_engine, x.engine, x.name)


# ─────────────────────────────────────────────────────────────────────────────
# Unchanged-history reproduction and fixture integrity
# ─────────────────────────────────────────────────────────────────────────────


def test_server_is_the_expected_postgresql_major(su_engine: Engine) -> None:
    assert assert_expected_pg_major(su_engine) in (16, 18)


def test_registry_covers_exactly_the_tables_0211_names() -> None:
    from tools.ci.check_core_rls import MIGRATIONS_DIR

    sql = (MIGRATIONS_DIR / FA_DRIFT_REPAIR_MIGRATION).read_text(encoding="utf-8")
    import re

    named = set(re.findall(r"ALTER TABLE (\w+) FORCE ROW LEVEL SECURITY", sql))
    assert named == set(TABLES) and len(TABLES) == 31


def test_incremental_history_reproduces_the_production_drift(
    built: dict[str, Built],
) -> None:
    """Before 0211, Path B has no RLS and no policy on all 31 tables, exactly as
    the production probe found. This also guards the fixture: if Path B were
    built by pre-creating ORM tables (the fresh shortcut), 0094/0095 would
    enable RLS on the 29 ORM tables and this would fail."""
    assert built["B"].before_repair == dict.fromkeys(TABLES, ((False, False), 0))
    # 0211 first; later migrations (0212+) may follow it in the same run
    applied = built["B"].applied_by_runner
    assert applied[0] == REPAIR_VERSION and all(v > REPAIR_VERSION for v in applied[1:])


def test_migrations_only_runner_on_an_empty_database(su_engine: Engine) -> None:
    """`python -m api.db_migrations` (CI DB verify, compose `frostgate-migrate`)
    runs every migration with no ORM create_all first. 0211 must apply there
    and protect all 31 tables, which SQL migrations create. The six ORM-only
    construction-order tables do not exist yet on this path; that is why they
    are deferred (FG-FA-RLS-CONSTRUCTION-ORDER-001), not repaired in 0211."""
    engine, name = _new_database(su_engine, "fg_fa_migonly")
    try:
        assert REPAIR_VERSION in apply_migrations(engine)
        assert _state(engine) == dict.fromkeys(TABLES, ((True, True), 2))
        with engine.connect() as conn:
            present = {
                r[0]
                for r in conn.execute(
                    text("SELECT relname FROM pg_class WHERE relname = ANY(:t)"),
                    {"t": sorted(CONSTRUCTION_ORDER_GAP)},
                )
            }
        assert present == set()
    finally:
        _drop_database(su_engine, engine, name)


def test_fresh_install_left_only_the_sql_only_tables_unprotected(
    built: dict[str, Built],
) -> None:
    before = built["A"].before_repair
    assert {t for t, (rls, _) in before.items() if rls == (False, False)} == SQL_ONLY
    assert all(before[t] == ((True, True), 1) for t in TABLES if t not in SQL_ONLY)
    # 0211 first; later migrations (0212+) may follow it in the same run
    applied = built["A"].applied_by_runner
    assert applied[0] == REPAIR_VERSION and all(v > REPAIR_VERSION for v in applied[1:])


# ─────────────────────────────────────────────────────────────────────────────
# Catalog: required structure, census, parity
# ─────────────────────────────────────────────────────────────────────────────


@pytest.mark.parametrize("path", PATHS)
@pytest.mark.parametrize("table", TABLES)
def test_catalog_has_the_fail_closed_pair(
    built: dict[str, Built], path: str, table: str
) -> None:
    e = built[path].engine
    assert _rls_state(e, table) == (True, True)
    pols = _policies(e, table)
    names = [p["polname"] for p in pols]
    assert names == [f"{table}_tenant_fail_closed", f"{table}_tenant_isolation"]
    for p in pols:
        assert p["cmd"] == "*" and p["to_public"], p
        assert p["polpermissive"] is p["polname"].endswith("_tenant_isolation"), p
        for expr in (p["qual"], p["chk"]):
            assert expr and "btrim(current_setting('app.tenant_id'" in expr, p
            assert "tenant_id IS NOT NULL" in expr, p
            assert "= ''::text)" not in expr.replace("NULLIF(btrim", ""), p
    guard_chk = next(p["chk"] for p in pols if not p["polpermissive"])
    for rel in FA_DRIFT_REPAIRED_TABLES[table][2]:
        assert f"FROM {rel}" in guard_chk, (table, rel)


@pytest.mark.parametrize("path", PATHS)
def test_tenant_column_is_not_null_on_every_repaired_table(
    built: dict[str, Built], path: str
) -> None:
    """No null-tenant semantics to approve: a tenant-less row cannot exist."""
    with built[path].engine.connect() as conn:
        rows = conn.execute(
            text(
                "SELECT c.relname, a.attnotnull FROM pg_attribute a"
                " JOIN pg_class c ON c.oid = a.attrelid"
                " WHERE c.relname = ANY(:t) AND a.attname = 'tenant_id'"
                " AND NOT a.attisdropped"
            ),
            {"t": TABLES},
        ).fetchall()
    assert dict(rows) == dict.fromkeys(TABLES, True)


def _unprotected_tenant_tables(engine: Engine) -> set[str]:
    with engine.connect() as conn:
        return {
            r[0]
            for r in conn.execute(
                text(
                    "SELECT c.relname FROM pg_class c"
                    " JOIN pg_namespace n ON n.oid = c.relnamespace"
                    " WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p')"
                    " AND NOT c.relrowsecurity AND EXISTS (SELECT 1 FROM pg_attribute a"
                    "   WHERE a.attrelid = c.oid AND a.attnum > 0"
                    "   AND NOT a.attisdropped AND a.attname ~ 'tenant_id$')"
                )
            )
        }


@pytest.mark.parametrize("path", PATHS)
def test_census_every_unprotected_tenant_table_is_a_classified_gap(
    built: dict[str, Built], path: str
) -> None:
    expected = REMAINING_GAP | (CONSTRUCTION_ORDER_GAP if path == "B" else frozenset())
    found = _unprotected_tenant_tables(built[path].engine)
    assert not (found & set(TABLES))
    assert not sorted(found - expected), (
        "tenant tables without RLS that no follow-on item owns; protect them"
        f" or classify them: {sorted(found - expected)}"
    )
    assert not sorted(expected - found), (
        f"classified gaps now protected, remove them: {sorted(expected - found)}"
    )


def _security_signature(engine: Engine) -> dict[str, Any]:
    def norm(p: dict[str, Any]) -> dict[str, Any]:
        return {
            k: _COLUMN_CAST.sub(r"\1", v) if k in ("qual", "chk") and v else v
            for k, v in p.items()
        }

    return {
        t: (_rls_state(engine, t), [norm(p) for p in _policies(engine, t)])
        for t in TABLES
    }


def test_fresh_and_incremental_paths_converge_on_the_same_policies(
    built: dict[str, Built],
) -> None:
    """Only the deparsed '(tenant_id)::text' of a VARCHAR column is normalised;
    the column-type divergence itself is asserted separately below, and the
    runtime matrix proves identical behaviour on both paths."""
    assert _security_signature(built["A"].engine) == _security_signature(
        built["B"].engine
    )


def test_orm_versus_migration_tenant_type_divergence_is_the_known_set(
    built: dict[str, Built],
) -> None:
    def types(engine: Engine) -> dict[str, str]:
        with engine.connect() as conn:
            return dict(
                conn.execute(
                    text(
                        "SELECT c.relname, format_type(a.atttypid, a.atttypmod)"
                        " FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid"
                        " WHERE c.relname = ANY(:t) AND a.attname = 'tenant_id'"
                    ),
                    {"t": TABLES},
                ).fetchall()
            )

    a, b = types(built["A"].engine), types(built["B"].engine)
    assert {t for t in TABLES if a[t] != b[t]} == TENANT_TYPE_DIVERGENCE
    assert {b[t] for t in TENANT_TYPE_DIVERGENCE} == {"text"}


# ─────────────────────────────────────────────────────────────────────────────
# Runtime harness (restricted role, per path)
# ─────────────────────────────────────────────────────────────────────────────


@dataclass
class Rt:
    path: str
    su: Engine
    role: str
    password: str
    pooled: Engine
    tenants: dict[str, str]
    engagements: dict[str, str]
    # one seeded row id per tenant key, for tables other rows reference
    refs: dict[tuple[str, str], str] = field(default_factory=dict)
    blocks_update: set[str] = field(default_factory=set)
    blocks_delete: set[str] = field(default_factory=set)
    extra: list[Engine] = field(default_factory=list)

    def sm(self, engine: Engine | None = None) -> sessionmaker:
        return sessionmaker(bind=engine or self.pooled, autoflush=False, future=True)

    def fresh(self) -> Engine:
        url = make_url(_url(self.su)).set(username=self.role, password=self.password)
        e = create_engine(url, future=True, poolclass=NullPool)
        self.extra.append(e)
        return e


def _required(conn, table: str) -> list[tuple[str, str]]:
    return [
        (r[0], r[1])
        for r in conn.execute(
            text(
                "SELECT column_name, data_type FROM information_schema.columns"
                " WHERE table_schema = 'public' AND table_name = :t"
                " AND is_nullable = 'NO' AND column_default IS NULL"
                " ORDER BY ordinal_position"
            ),
            {"t": table},
        )
    ]


def _synthetic(column: str, data_type: str) -> Any:
    if column in _OVERRIDES:
        return _OVERRIDES[column]
    if data_type in ("text", "character varying", "character"):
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
    if data_type == "date":
        return "2026-11-29"
    if data_type.startswith("timestamp"):
        return "2026-11-29T00:00:00Z"
    if data_type == "ARRAY":
        return "{}"
    raise AssertionError(f"no synthetic value for {column} {data_type}")


# Referenced tables first, so referencing rows can point at same-tenant rows.
SEED_ORDER = sorted(TABLES, key=lambda t: (t == "fa_evidence_custody_events", t))
_ENGAGEMENT_REF = {
    "fa_customer_authorization_receipts",
    "fa_scan_authorizations",
    "fa_scan_evidence_envelopes",
    "fa_evidence_custody_events",
}


def _row(h: Rt, conn, table: str, tenant: str, **override: Any) -> dict[str, Any]:
    values = {c: _synthetic(c, t) for c, t in _required(conn, table)}
    values["tenant_id"] = tenant
    owner = next(k for k, v in h.tenants.items() if v == tenant)
    if table in _ENGAGEMENT_REF:
        values["engagement_id"] = h.engagements[owner]
    if table == "fa_evidence_custody_events":
        values["evidence_id"] = h.refs[(owner, "fa_scan_evidence_envelopes")]
    if table in ("fa_scan_evidence_envelopes", "fa_scan_authorizations"):
        values.setdefault("id", str(uuid.uuid4()))
    if table == "fa_customer_authorization_receipts":
        values["id"] = str(uuid.uuid4())
    values.update(override)
    return values


def _seed(h: Rt, conn, n: int) -> None:
    for w, tenant in h.tenants.items():
        for table in SEED_ORDER:
            for _ in range(n):
                values = _row(h, conn, table, tenant)
                _insert_plain(conn, table, values)
                if "id" in values:
                    h.refs.setdefault((w, table), str(values["id"]))


def _insert_plain(conn, table: str, values: dict[str, Any]) -> None:
    """INSERT without RETURNING: only WITH CHECK decides."""
    cols = ", ".join(values)
    params = ", ".join(f":{c}" for c in values)
    conn.execute(text(f"INSERT INTO {table} ({cols}) VALUES ({params})"), values)


def _probe_blocking(su: Engine, table: str, sql: str) -> bool:
    """Whether a trigger rejects *sql* on an existing row (superuser, rolled back)."""
    with su.connect() as conn:
        tx = conn.begin()
        try:
            conn.execute(text(sql.format(t=table)))
            return False
        except DBAPIError:
            return True
        finally:
            tx.rollback()


@contextmanager
def _policy_only(rt: Rt, table: str, change: str) -> Iterator[None]:
    """Disable user triggers on *table* (as the owner) while a check runs, when
    one of them would reject *change* before the policy is evaluated, so the
    check proves the policy alone. Re-enabled afterwards."""
    triggered = _probe_blocking(rt.su, table, change)
    if triggered:
        with rt.su.begin() as conn:
            conn.execute(text(f"ALTER TABLE {table} DISABLE TRIGGER USER"))
    try:
        yield
    finally:
        if triggered:
            with rt.su.begin() as conn:
                conn.execute(text(f"ALTER TABLE {table} ENABLE TRIGGER USER"))


def _su_cleanup(rt: Rt, *statements: tuple[str, dict[str, Any]]) -> None:
    """Owner cleanup that bypasses append-only triggers (synthetic rows only)."""
    with rt.su.begin() as conn:
        conn.execute(text("SET LOCAL session_replication_role = replica"))
        for sql, params in statements:
            conn.execute(text(sql), params)


@pytest.fixture(scope="module", params=PATHS)
def rt(request, built: dict[str, Built]) -> Iterator[Rt]:
    path = request.param
    su = built[path].engine
    tenants = {
        w: f"syn-fadrift-{path.lower()}{w.lower()}-{uuid.uuid4().hex[:6]}"
        for w in ("A", "B")
    }
    role, password = _make_role(su)
    url = make_url(_url(su)).set(username=role, password=password)
    pooled = create_engine(url, future=True, pool_size=1, max_overflow=0)
    h = Rt(path, su, role, password, pooled, tenants, {})
    try:
        with su.begin() as conn:
            for w, tenant in tenants.items():
                eng = {
                    c: _synthetic(c, t) for c, t in _required(conn, "fa_engagements")
                }
                eng.update(tenant_id=tenant, id=f"syn-eng-{uuid.uuid4().hex[:16]}")
                _insert_plain(conn, "fa_engagements", eng)
                h.engagements[w] = eng["id"]
            _seed(h, conn, ROWS_PER_TENANT)
        for table in TABLES:
            if _probe_blocking(su, table, "UPDATE {t} SET tenant_id = tenant_id"):
                h.blocks_update.add(table)
            if _probe_blocking(su, table, "DELETE FROM {t}"):
                h.blocks_delete.add(table)
        yield h
    finally:
        pooled.dispose()
        for e in h.extra:
            e.dispose()
        _drop_role(su, role)


def _seen(db: Session, h: Rt, table: str) -> dict[str, int]:
    rows = db.execute(text(f"SELECT tenant_id, count(*) FROM {table} GROUP BY 1"))
    known = set(h.tenants.values())
    out: dict[str, int] = {}
    for tid, n in rows:
        key = tid if tid in known else "other"
        out[key] = out.get(key, 0) + int(n)
    return out


def _su_seen(h: Rt, table: str) -> dict[str, int]:
    with Session(h.su) as db:
        return _seen(db, h, table)


def _ctx(db: Session) -> str | None:
    return db.execute(text("SELECT current_setting('app.tenant_id', true)")).scalar()


def _pid(db: Session) -> int:
    return int(db.execute(text("SELECT pg_backend_pid()")).scalar())


def _own_only(seen: dict[str, int], tenant: str, n: int = ROWS_PER_TENANT) -> None:
    assert seen == {tenant: n}, seen


def test_runtime_role_is_the_production_shape(rt: Rt) -> None:
    with Session(rt.su) as db:
        su, bypass, owned = db.execute(
            text(
                "SELECT rolsuper, rolbypassrls, (SELECT count(*) FROM pg_class"
                " WHERE relowner = r.oid) FROM pg_roles r WHERE rolname = :r"
            ),
            {"r": rt.role},
        ).one()
        assert (su, bypass, owned) == (False, False, 0)
        owners = {
            r[0]
            for r in db.execute(
                text(
                    "SELECT DISTINCT pg_get_userbyid(relowner) FROM pg_class"
                    " WHERE relname = ANY(:t)"
                ),
                {"t": TABLES},
            )
        }
        for owner in owners:
            assert not db.execute(
                text("SELECT pg_has_role(:r, :o, 'MEMBER')"),
                {"r": rt.role, "o": owner},
            ).scalar()
    with rt.sm()() as db:
        for table in TABLES:
            assert db.execute(
                text("SELECT row_security_active(CAST(:t AS regclass))"), {"t": table}
            ).scalar(), table


# ─────────────────────────────────────────────────────────────────────────────
# A–H: visibility
# ─────────────────────────────────────────────────────────────────────────────


@pytest.mark.parametrize("table", TABLES)
def test_ab_each_tenant_sees_only_its_own_rows(rt: Rt, table: str) -> None:
    with rt.sm()() as db:
        for w in ("A", "B"):
            set_tenant_context(db, rt.tenants[w])
            _own_only(_seen(db, rt, table), rt.tenants[w])
            db.rollback()


@pytest.mark.parametrize("table", TABLES)
def test_e_never_bound_connection_sees_nothing(rt: Rt, table: str) -> None:
    with rt.sm(rt.fresh())() as db:
        assert _ctx(db) is None
        assert _seen(db, rt, table) == {}


@pytest.mark.parametrize("table", TABLES)
def test_fgh_empty_malformed_and_unknown_context_see_nothing(
    rt: Rt, table: str
) -> None:
    a, b = rt.tenants["A"], rt.tenants["B"]
    values = ["", *BAD_CONTEXTS, f" {a}", f"{a} ", f"{a},{b}", f"syn-unknown-{a}"]
    with rt.sm()() as db:
        for value in values:
            db.execute(
                text("SELECT set_config('app.tenant_id', :v, true)"), {"v": value}
            )
            assert _seen(db, rt, table) == {}, repr(value)
            db.rollback()


# ─────────────────────────────────────────────────────────────────────────────
# I–L: writes
# ─────────────────────────────────────────────────────────────────────────────


@pytest.mark.parametrize("table", TABLES)
def test_i_cross_tenant_and_contextless_insert_denied(rt: Rt, table: str) -> None:
    before = _su_seen(rt, table)
    with rt.sm()() as db:
        set_tenant_context(db, rt.tenants["A"])
        with _rls_error():
            _insert_plain(
                db.connection(),
                table,
                _row(rt, db.connection(), table, rt.tenants["B"]),
            )
        db.rollback()
        with _rls_error():  # context emptied by the rollback
            _insert_plain(
                db.connection(),
                table,
                _row(rt, db.connection(), table, rt.tenants["A"]),
            )
        db.rollback()
    with rt.sm(rt.fresh())() as db:
        with _rls_error():
            _insert_plain(
                db.connection(),
                table,
                _row(rt, db.connection(), table, rt.tenants["A"]),
            )
    assert _su_seen(rt, table) == before


@pytest.mark.parametrize("table", TABLES)
def test_jk_cross_tenant_update_and_delete_touch_nothing(rt: Rt, table: str) -> None:
    before = _su_seen(rt, table)
    with rt.sm()() as db:
        set_tenant_context(db, rt.tenants["A"])
        b = {"b": rt.tenants["B"]}
        # Zero rows, and no row trigger fires: the rows are invisible.
        assert (
            db.execute(
                text(f"UPDATE {table} SET tenant_id = tenant_id WHERE tenant_id = :b"),
                b,
            ).rowcount
            == 0
        )
        assert (
            db.execute(text(f"DELETE FROM {table} WHERE tenant_id = :b"), b).rowcount
            == 0
        )
        db.commit()
    assert _su_seen(rt, table) == before


@pytest.mark.parametrize("table", TABLES)
def test_l_moving_a_row_to_another_tenant_is_denied(rt: Rt, table: str) -> None:
    """WITH CHECK alone denies it: immutability triggers that would reject the
    change first are disabled for the duration of the check."""
    a, b = rt.tenants["A"], rt.tenants["B"]
    before = _su_seen(rt, table)
    with _policy_only(rt, table, "UPDATE {t} SET tenant_id = tenant_id || 'x'"):
        with rt.sm()() as db:
            set_tenant_context(db, a)
            with _rls_error():
                db.execute(
                    text(f"UPDATE {table} SET tenant_id = :b WHERE tenant_id = :a"),
                    {"a": a, "b": b},
                )
            db.rollback()
    assert _su_seen(rt, table) == before


# ─────────────────────────────────────────────────────────────────────────────
# M–Q: transaction boundaries, pooling, concurrency, legitimate use
# ─────────────────────────────────────────────────────────────────────────────


@pytest.mark.parametrize("table", TABLES)
def test_mno_commit_rollback_and_pool_reuse_clear_the_context(
    rt: Rt, table: str
) -> None:
    a, b = rt.tenants["A"], rt.tenants["B"]
    sm = rt.sm()
    with sm() as db:
        set_tenant_context(db, a)
        pid = _pid(db)
        _own_only(_seen(db, rt, table), a)
        db.commit()  # M
        assert _pid(db) == pid and _ctx(db) == ""
        assert _seen(db, rt, table) == {}
        set_tenant_context(db, b)
        _own_only(_seen(db, rt, table), b)
        db.rollback()  # N
        assert _ctx(db) == ""
        assert _seen(db, rt, table) == {}
    with sm() as db:  # O: next checkout of the same physical connection
        assert _pid(db) == pid and _ctx(db) == ""
        assert _seen(db, rt, table) == {}


def test_p_concurrent_tenants_stay_isolated(rt: Rt) -> None:
    barrier = threading.Barrier(2, timeout=30)
    results: dict[str, dict[str, dict[str, int]]] = {}
    errors: list[BaseException] = []

    def worker(w: str) -> None:
        try:
            with rt.sm(rt.fresh())() as db:
                set_tenant_context(db, rt.tenants[w])
                barrier.wait()
                results[w] = {t: _seen(db, rt, t) for t in TABLES}
                barrier.wait()
        except BaseException as exc:  # surfaced below
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(w,)) for w in ("A", "B")]
    for t in threads:
        t.start()
    for t in threads:
        t.join(60)
    assert not errors, errors
    for w in ("A", "B"):
        for table in TABLES:
            _own_only(results[w][table], rt.tenants[w])


@pytest.mark.parametrize("table", TABLES)
def test_q_tenant_can_write_read_update_and_delete_its_own_rows(
    rt: Rt, table: str
) -> None:
    a = rt.tenants["A"]
    with rt.sm()() as db:
        set_tenant_context(db, a)
        _insert_plain(db.connection(), table, _row(rt, db.connection(), table, a))
        _own_only(_seen(db, rt, table), a, ROWS_PER_TENANT + 1)
        if table not in rt.blocks_update:
            n = db.execute(
                text(f"UPDATE {table} SET tenant_id = tenant_id WHERE tenant_id = :a"),
                {"a": a},
            ).rowcount
            assert n == ROWS_PER_TENANT + 1
        if table not in rt.blocks_delete:
            n = db.execute(
                text(f"DELETE FROM {table} WHERE tenant_id = :a"), {"a": a}
            ).rowcount
            assert n == ROWS_PER_TENANT + 1
        db.rollback()  # keep the shared fixture at ROWS_PER_TENANT


@pytest.mark.parametrize("table", TABLES)
def test_r_added_permissive_policy_cannot_widen_access(rt: Rt, table: str) -> None:
    evil = f"zz_fadrift_open_{uuid.uuid4().hex[:6]}"
    with rt.su.begin() as conn:
        conn.execute(
            text(
                f"CREATE POLICY {evil} ON {table} AS PERMISSIVE FOR ALL TO PUBLIC"
                " USING (true) WITH CHECK (true)"
            )
        )
    try:
        with rt.sm()() as db:
            db.execute(text("SELECT set_config('app.tenant_id', '', true)"))
            assert _seen(db, rt, table) == {}
            db.rollback()
            set_tenant_context(db, rt.tenants["A"])
            _own_only(_seen(db, rt, table), rt.tenants["A"])
            with _rls_error():
                _insert_plain(
                    db.connection(),
                    table,
                    _row(rt, db.connection(), table, rt.tenants["B"]),
                )
            db.rollback()
    finally:
        with rt.su.begin() as conn:
            conn.execute(text(f"DROP POLICY {evil} ON {table}"))


# ─────────────────────────────────────────────────────────────────────────────
# S: indirect ownership (foreign keys are checked without RLS)
# ─────────────────────────────────────────────────────────────────────────────


# (table, referencing column, referenced table): tenant A's own row pointing at
# tenant B's object. A foreign key alone would accept it (B's row exists;
# foreign keys are checked without RLS); the restrictive guard does not.
INDIRECT_REFS = [
    ("fa_customer_authorization_receipts", "engagement_id", "fa_engagements"),
    ("fa_scan_authorizations", "engagement_id", "fa_engagements"),
    (
        "fa_scan_authorizations",
        "customer_receipt_id",
        "fa_customer_authorization_receipts",
    ),
    ("fa_scan_evidence_envelopes", "engagement_id", "fa_engagements"),
    ("fa_scan_evidence_envelopes", "authorization_ref", "fa_scan_authorizations"),
    (
        "fa_scan_evidence_envelopes",
        "customer_receipt_id",
        "fa_customer_authorization_receipts",
    ),
    ("fa_evidence_custody_events", "evidence_id", "fa_scan_evidence_envelopes"),
]


def _foreign(rt: Rt, referenced: str, w: str) -> str:
    return (
        rt.engagements[w]
        if referenced == "fa_engagements"
        else rt.refs[(w, referenced)]
    )


def test_s_every_reference_bearing_table_is_covered() -> None:
    assert {t for t, _, _ in INDIRECT_REFS} == set(FK_TABLES)


@pytest.mark.parametrize("table, column, referenced", INDIRECT_REFS)
def test_s_rows_cannot_reference_another_tenants_objects(
    rt: Rt, table: str, column: str, referenced: str
) -> None:
    a = rt.tenants["A"]
    before = _su_seen(rt, table)
    with rt.sm()() as db:
        set_tenant_context(db, a)
        forged = _row(
            rt, db.connection(), table, a, **{column: _foreign(rt, referenced, "B")}
        )
        with _rls_error():
            _insert_plain(db.connection(), table, forged)
        db.rollback()
        set_tenant_context(db, a)  # the same row with tenant A's own object is fine
        own = _row(
            rt, db.connection(), table, a, **{column: _foreign(rt, referenced, "A")}
        )
        cols = ", ".join(own)
        own_id = str(
            db.execute(
                text(
                    f"INSERT INTO {table} ({cols}) VALUES"
                    f" ({', '.join(':' + c for c in own)}) RETURNING id"
                ),
                own,
            ).scalar()
        )
        db.commit()
    # Re-pointing an own row at tenant B's object is denied too (policy alone).
    with _policy_only(rt, table, f"UPDATE {{t}} SET {column} = NULL"):
        with rt.sm()() as db:
            set_tenant_context(db, a)
            with _rls_error():
                db.execute(
                    text(f"UPDATE {table} SET {column} = :x WHERE id::text = :i"),
                    {"x": _foreign(rt, referenced, "B"), "i": own_id},
                )
            db.rollback()
    _su_cleanup(rt, (f"DELETE FROM {table} WHERE id::text = :i", {"i": own_id}))
    assert _su_seen(rt, table) == before


def test_s_scan_authorization_receipt_must_be_for_the_same_engagement(rt: Rt) -> None:
    """Same tenant, different engagement: still denied."""
    a = rt.tenants["A"]
    with Session(rt.su) as su:  # a second engagement of tenant A, with a receipt
        eng = {
            c: _synthetic(c, t) for c, t in _required(su.connection(), "fa_engagements")
        }
        eng.update(tenant_id=a, id=f"syn-eng2-{uuid.uuid4().hex[:12]}")
        _insert_plain(su.connection(), "fa_engagements", eng)
        other = _row(rt, su.connection(), "fa_customer_authorization_receipts", a)
        other["engagement_id"] = eng["id"]
        _insert_plain(su.connection(), "fa_customer_authorization_receipts", other)
        su.commit()
    try:
        with rt.sm()() as db:
            set_tenant_context(db, a)
            with _rls_error():
                _insert_plain(
                    db.connection(),
                    "fa_scan_authorizations",
                    _row(
                        rt,
                        db.connection(),
                        "fa_scan_authorizations",
                        a,
                        customer_receipt_id=other["id"],
                    ),
                )
            db.rollback()
    finally:
        _su_cleanup(
            rt,
            (
                "DELETE FROM fa_customer_authorization_receipts WHERE id = :i",
                {"i": other["id"]},
            ),
            ("DELETE FROM fa_engagements WHERE id = :i", {"i": eng["id"]}),
        )


# ─────────────────────────────────────────────────────────────────────────────
# Migration safety: 0211 under a conflicting lock, data preservation
# ─────────────────────────────────────────────────────────────────────────────


def _fingerprint(engine: Engine) -> dict[str, Any]:
    """Per table: row count + digest of every row, indexes and constraints."""
    out: dict[str, Any] = {}
    with engine.connect() as conn:
        for t in TABLES:
            rows = conn.execute(
                text(f"SELECT md5(CAST({t} AS text)) AS h FROM {t} ORDER BY 1")
            ).fetchall()
            idx = conn.execute(
                text("SELECT indexdef FROM pg_indexes WHERE tablename = :t ORDER BY 1"),
                {"t": t},
            ).fetchall()
            con = conn.execute(
                text(
                    "SELECT conname, pg_get_constraintdef(oid) FROM pg_constraint"
                    " WHERE conrelid = CAST(:t AS regclass) ORDER BY 1"
                ),
                {"t": t},
            ).fetchall()
            out[t] = (
                len(rows),
                hashlib.sha256("".join(r[0] for r in rows).encode()).hexdigest(),
                [tuple(r) for r in idx],
                [tuple(r) for r in con],
            )
    return out


def _applied(engine: Engine) -> set[str]:
    with engine.connect() as conn:
        return {
            r[0] for r in conn.execute(text("SELECT version FROM schema_migrations"))
        }


@pytest.fixture
def db_at_0210(su_engine: Engine) -> Iterator[Engine]:
    """Incrementally upgraded to 0210 (the production shape), with data."""
    engine, name = _new_database(su_engine, "fg_fa_lock")
    try:
        _apply_one_by_one(engine, REPAIR_VERSION)
        Base.metadata.create_all(engine, checkfirst=True)
        with engine.begin() as conn:
            eng = {c: _synthetic(c, t) for c, t in _required(conn, "fa_engagements")}
            eng.update(tenant_id="syn-lock-t", id="syn-lock-eng")
            _insert_plain(conn, "fa_engagements", eng)
            h = Rt("L", engine, "", "", engine, {"T": "syn-lock-t"}, {"T": eng["id"]})
            _seed(h, conn, 3)
        yield engine
    finally:
        _drop_database(su_engine, engine, name)


def test_0211_under_lock_fails_bounded_atomic_and_retries_cleanly(
    db_at_0210: Engine,
) -> None:
    before_state = _state(db_at_0210)
    before_data = _fingerprint(db_at_0210)
    assert before_state == dict.fromkeys(TABLES, ((False, False), 0))
    # A busy table near the end, so earlier tables were already altered inside
    # the migration transaction when the lock wait expires.
    locked = "fa_verifications"
    holder = db_at_0210.connect()
    tx = holder.begin()
    holder.execute(text(f"LOCK TABLE {locked} IN ACCESS SHARE MODE"))
    try:
        start = time.monotonic()
        with pytest.raises(DBAPIError) as exc:
            apply_migrations(db_at_0210)
        elapsed = time.monotonic() - start
        assert "lock timeout" in str(exc.value).lower(), str(exc.value)
        assert elapsed < 30, elapsed
        print(f"0211 lock wait failed after {elapsed:.2f}s (lock_timeout 5s)")
    finally:
        tx.rollback()
        holder.close()
    assert _state(db_at_0210) == before_state  # nothing partial
    assert REPAIR_VERSION not in _applied(db_at_0210)
    start = time.monotonic()
    retried = apply_migrations(db_at_0210)  # 0211, then any later migration
    assert retried[0] == REPAIR_VERSION and all(v > REPAIR_VERSION for v in retried[1:])
    print(
        f"0211 applied in {time.monotonic() - start:.2f}s on {len(TABLES)} tables x 3 rows"
    )
    assert all(s == ((True, True), 2) for s in _state(db_at_0210).values())
    assert _fingerprint(db_at_0210) == before_data  # rows, indexes, constraints
    with db_at_0210.connect() as conn:  # SET LOCAL did not leak into the session
        assert conn.execute(text("SHOW lock_timeout")).scalar() in ("0", "0ms")


def test_tenant_filtered_reads_use_the_tenant_index_under_rls(
    built: dict[str, Built],
) -> None:
    """Measured, not assumed: 20 000 synthetic fa_evidence rows over 20 tenants;
    a tenant's read under RLS plans an index on tenant_id."""
    e = built["B"].engine
    role, password = _make_role(e)
    try:
        with e.begin() as conn:
            conn.execute(
                text(
                    "INSERT INTO fa_evidence (id, tenant_id, evidence_ref, title,"
                    " source_type, collection_method, collected_at, creator_id,"
                    " created_at, updated_at)"
                    " SELECT gen_random_uuid()::text, 'syn-perf-' || (g % 20),"
                    " 'syn-ref-' || g, 'syn', 'DOCUMENT', 'MANUAL_UPLOAD', now(),"
                    " 'syn-creator', now(), now()"
                    " FROM generate_series(1, 20000) g"
                )
            )
            conn.execute(text("ANALYZE fa_evidence"))
        url = make_url(_url(e)).set(username=role, password=password)
        rt_eng = create_engine(url, future=True, poolclass=NullPool)
        with rt_eng.connect() as conn:
            conn.execute(text("SELECT set_config('app.tenant_id', 'syn-perf-7', true)"))
            plan = "\n".join(
                r[0]
                for r in conn.execute(
                    text(
                        "EXPLAIN (ANALYZE, BUFFERS) SELECT count(*) FROM fa_evidence"
                        " WHERE tenant_id = 'syn-perf-7'"
                    )
                )
            )
            n = conn.execute(text("SELECT count(*) FROM fa_evidence")).scalar()
        rt_eng.dispose()
        print(plan)
        assert n == 1000
        assert "Index" in plan and "tenant" in plan, plan
    finally:
        with e.begin() as conn:
            conn.execute(
                text("DELETE FROM fa_evidence WHERE tenant_id LIKE 'syn-perf-%'")
            )
        _drop_role(e, role)
