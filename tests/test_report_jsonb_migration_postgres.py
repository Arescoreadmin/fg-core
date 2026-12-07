"""FG-C1-PG-RUNTIME-INTEGRITY-001 — migration 0215 lifecycle and report identity.

This subsystem is NOT standalone. It is a tenant-scoped component of the Field Assessment Engagement Substrate.

Proves on a real PostgreSQL major (16 and 18 in CI), against the canonical
``construct_schema`` database and the real migration runner
(``api.db_migrations.apply_migrations``):

* upgrade: a database whose report columns are ``json`` (the state every
  construct_schema database had before this change; produced here on the
  owner connection as explicitly identified legacy-state setup) is converted
  to JSONB, and every report keeps its verification identity: the re-derived
  manifest hash, the legacy Ed25519 signature and the HTTP ``/verify``
  verdict are identical before and after, for application-generated signed
  reports and for synthetic historical bodies (nested objects, arrays,
  unicode, numeric boundaries, nulls, unsorted keys);
* already JSONB: 0215 is a no-op that does not rewrite the table;
* fail closed: rows whose conversion would change their verified identity
  (exponent floats, negative zero), duplicate object keys, values JSONB
  cannot hold, an unsupported column type, a dependent view and lock
  contention each abort with nothing applied, and the migration succeeds
  when retried after the cause is removed;
* after conversion the report immutability trigger, RLS and FORCE RLS hold.

Skips without FG_DB_URL (PostgreSQL); fails when FG_EXPECT_PG_MAJOR is set.
All tenants, keys and rows are synthetic.
"""

from __future__ import annotations

import hashlib
import json
import random
import threading
import time
import uuid
from collections.abc import Iterator
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from tests.pg_runtime_support import released_engagement, restricted_runtime

BASE = "/field-assessment/engagements"
_COLS = ("report_json", "section_hashes")


@pytest.fixture(scope="module")
def pg() -> Iterator[SimpleNamespace]:
    with restricted_runtime("jsonbmig") as ns:
        yield ns


def _types(pg: SimpleNamespace) -> dict[str, str]:
    return dict(
        pg.owner_sql(
            "SELECT column_name, data_type FROM information_schema.columns"
            " WHERE table_schema = 'public' AND table_name = 'governance_reports'"
            " AND column_name IN ('report_json', 'section_hashes')"
        )
    )


def _applied(pg: SimpleNamespace) -> bool:
    return bool(
        pg.owner_sql("SELECT count(*) FROM schema_migrations WHERE version = '0215'")[
            0
        ][0]
    )


def _legacy_state(pg: SimpleNamespace) -> None:
    """Explicitly identified setup: return the database to the pre-0215
    construct_schema state (json columns, 0215 not recorded)."""
    with pg.su.begin() as conn:
        for col in _COLS:
            conn.execute(
                text(
                    f"ALTER TABLE governance_reports ALTER COLUMN {col}"
                    f" TYPE json USING {col}::json"
                )
            )
        conn.execute(text("DELETE FROM schema_migrations WHERE version = '0215'"))
        conn.execute(text("DELETE FROM schema_compatibility WHERE version = '0215'"))


def _migrate(pg: SimpleNamespace) -> list[str]:
    from api.db_migrations import apply_migrations

    return apply_migrations(pg.su)


def _manifest(body: dict[str, Any]) -> str:
    canonical = json.dumps(
        body, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _insert_raw(
    pg: SimpleNamespace,
    tenant: str,
    raw_json: str,
    *,
    sign: bool,
    conn: Any = None,
    section_hashes: str | None = None,
) -> str:
    """A historical report row whose stored json text is exactly *raw_json*
    (owner connection, or *conn* inside its open transaction; synthetic
    historical data)."""
    from services.governance.report.signing import sign_report

    rid = uuid.uuid4().hex
    body = json.loads(raw_json)
    canonical = json.dumps(
        body, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    )
    statement = text(
        "INSERT INTO governance_reports (id, assessment_id, tenant_id, version,"
        " schema_version, manifest_hash, report_json, section_hashes,"
        " signature, generated_at, is_finalized)"
        " VALUES (:i, :a, :t, 1, '1.0', :m, CAST(:j AS json),"
        " CAST(:s AS json), :sig, '2026-01-01T00:00:00Z', true)"
    )
    params = {
        "i": rid,
        "a": f"syn-assessment-{rid[:8]}",
        "t": tenant,
        "m": _manifest(body),
        "j": raw_json,
        "s": section_hashes or json.dumps({"summary": _manifest(body)}),
        "sig": sign_report(canonical) if sign else None,
    }
    if conn is not None:
        conn.execute(statement, params)
        return rid
    with pg.su.begin() as owner:
        owner.execute(statement, params)
    return rid


def _identity(pg: SimpleNamespace, rid: str) -> tuple[str, str, bool, bool | None]:
    """(stored manifest, re-derived manifest, content ok, legacy signature ok)
    computed exactly as api.field_assessment.report_integrity does."""
    from services.governance.report.signing import verify_report

    from api.db_models_governance_report import GovernanceReportRecord
    from sqlalchemy.orm import Session

    with Session(pg.su) as db:
        rec = db.get(GovernanceReportRecord, rid)
        assert rec is not None
        derived = _manifest(rec.report_json)
        canonical = json.dumps(
            rec.report_json, sort_keys=True, separators=(",", ":"), ensure_ascii=True
        )
        sig_ok = verify_report(canonical, rec.signature) if rec.signature else None
        return rec.manifest_hash, derived, derived == rec.manifest_hash, sig_ok


_HISTORICAL_BODIES = [
    # Unsorted keys, nesting, arrays, unicode (BMP and astral), nulls, booleans.
    '{"z": 1, "a": {"nested": [1, 2, {"k": null}], "flag": true},'
    ' "text": "caf\\u00e9 \\ud83d\\ude00 \\u4e2d\\u6587", "empty": {}, "list": []}',
    # Numeric boundaries Python itself writes (json.dumps / repr).
    '{"big_int": 9007199254740993, "huge_int": 1000000000000000000000000000000,'
    ' "f1": 0.30000000000000004, "f2": 1e-07, "f3": 123456789.12345679,'
    ' "neg": -1.5, "zero": 0, "fzero": 0.0, "tiny": 1e-300}',
    # A deeper structure similar to a real report body.
    '{"report_proof": {"findings": [{"id": "f1", "severity": "high",'
    ' "evidence_ref_ids": ["e1", "e2"], "score": 7.5}], "release_blockers": []},'
    ' "normalized_findings": [{"title": "T\\u00fcrkiye", "confidence": 0.85}]}',
]


def test_upgrade_converts_json_and_preserves_report_identity(pg) -> None:
    t = pg.tenants["A"]
    _legacy_state(pg)
    assert _types(pg) == {"report_json": "json", "section_hashes": "json"}
    # Application-generated signed reports written through the json column.
    apps = [released_engagement(pg) for _ in range(2)]
    hist = [_insert_raw(pg, t, body, sign=True) for body in _HISTORICAL_BODIES]
    rids = [a["rep"]["report_id"] for a in apps] + hist
    before = {r: _identity(pg, r) for r in rids}
    for r, (stored, derived, ok, sig) in before.items():
        assert ok and sig is not False, r
    verify_before = [
        a["author"]
        .post(f"{BASE}/{a['eid']}/reports/{a['rep']['version']}/verify")
        .json()
        for a in apps
    ]
    assert all(v["valid"] is True for v in verify_before), verify_before

    assert _migrate(pg) == ["0215"]

    assert _types(pg) == {"report_json": "jsonb", "section_hashes": "jsonb"}
    after = {r: _identity(pg, r) for r in rids}
    assert after == before
    verify_after = [
        a["author"]
        .post(f"{BASE}/{a['eid']}/reports/{a['rep']['version']}/verify")
        .json()
        for a in apps
    ]
    assert [(v["valid"], v["manifest_hash"], v["signature"]) for v in verify_after] == [
        (v["valid"], v["manifest_hash"], v["signature"]) for v in verify_before
    ]


def test_already_jsonb_is_a_no_op_without_rewrite(pg) -> None:
    assert _types(pg) == {"report_json": "jsonb", "section_hashes": "jsonb"}
    (node_before,) = pg.owner_sql(
        "SELECT relfilenode FROM pg_class WHERE oid = 'governance_reports'::regclass"
    )[0]
    with pg.su.begin() as conn:
        conn.execute(text("DELETE FROM schema_migrations WHERE version = '0215'"))
    assert _migrate(pg) == ["0215"]
    (node_after,) = pg.owner_sql(
        "SELECT relfilenode FROM pg_class WHERE oid = 'governance_reports'::regclass"
    )[0]
    assert node_after == node_before  # no table rewrite


@pytest.mark.parametrize(
    "raw, reason",
    [
        ('{"amount": 1e+16}', "number"),
        ('{"ratio": 1.5e1}', "number"),
        ('{"max": 1.7976931348623157e+308}', "number"),
        ('{"delta": -0.0}', "number"),
        ('{"owner": "a", "owner": "b"}', "duplicate"),
        ('{"nested": {"k": 1, "k": 2}}', "duplicate"),
        ('{"text": "nul \\u0000 byte"}', "unsupported"),
    ],
)
def test_identity_changing_rows_abort_with_nothing_applied(pg, raw, reason) -> None:
    t = pg.tenants["A"]
    _legacy_state(pg)
    rid = _insert_raw(pg, t, raw, sign=False)
    (stored_before,) = pg.owner_sql(
        "SELECT report_json::text FROM governance_reports WHERE id = :r", r=rid
    )[0]
    with pytest.raises(DBAPIError) as exc:
        _migrate(pg)
    msg = str(exc.value.orig)
    if reason == "number":
        assert "verified representation" in msg and rid in msg
    elif reason == "duplicate":
        assert "duplicate JSON object keys" in msg and rid in msg
    else:
        assert "unsupported Unicode escape sequence" in msg or "\\u0000" in msg
    # Nothing applied: still json, not recorded, the row byte-identical.
    assert _types(pg) == {"report_json": "json", "section_hashes": "json"}
    assert not _applied(pg)
    (stored_after,) = pg.owner_sql(
        "SELECT report_json::text FROM governance_reports WHERE id = :r", r=rid
    )[0]
    assert stored_after == stored_before
    # Retry after the cause is resolved (here: the synthetic row removed).
    with pg.su.begin() as conn:
        conn.execute(text("DELETE FROM governance_reports WHERE id = :r"), {"r": rid})
    assert _migrate(pg) == ["0215"]
    assert _types(pg) == {"report_json": "jsonb", "section_hashes": "jsonb"}


def test_identity_changing_section_hashes_abort_with_nothing_applied(pg) -> None:
    """The preflight covers section_hashes too, not only report_json."""
    _legacy_state(pg)
    rid = _insert_raw(
        pg, pg.tenants["A"], '{"ok": 1}', sign=False, section_hashes='{"s": 1e+16}'
    )
    with pytest.raises(DBAPIError) as exc:
        _migrate(pg)
    assert "verified representation" in str(exc.value.orig) and rid in str(
        exc.value.orig
    )
    assert not _applied(pg) and _types(pg)["section_hashes"] == "json"
    with pg.su.begin() as conn:
        conn.execute(text("DELETE FROM governance_reports WHERE id = :r"), {"r": rid})
    assert _migrate(pg) == ["0215"]


def test_unsupported_column_type_aborts(pg) -> None:
    _legacy_state(pg)
    with pg.su.begin() as conn:
        conn.execute(
            text(
                "ALTER TABLE governance_reports ALTER COLUMN section_hashes"
                " TYPE text USING section_hashes::text"
            )
        )
    with pytest.raises(DBAPIError, match="unsupported type text"):
        _migrate(pg)
    assert not _applied(pg)
    with pg.su.begin() as conn:
        conn.execute(
            text(
                "ALTER TABLE governance_reports ALTER COLUMN section_hashes"
                " TYPE json USING section_hashes::json"
            )
        )
    assert _migrate(pg) == ["0215"]


def test_dependent_view_aborts(pg) -> None:
    _legacy_state(pg)
    with pg.su.begin() as conn:
        conn.execute(
            text(
                "CREATE VIEW syn_report_view AS"
                " SELECT id, report_json FROM governance_reports"
            )
        )
    try:
        with pytest.raises(DBAPIError, match="syn_report_view"):
            _migrate(pg)
        assert not _applied(pg)
        assert _types(pg)["report_json"] == "json"
    finally:
        with pg.su.begin() as conn:
            conn.execute(text("DROP VIEW IF EXISTS syn_report_view"))
    assert _migrate(pg) == ["0215"]


def test_lock_contention_times_out_with_nothing_applied_then_retries(pg) -> None:
    _legacy_state(pg)
    holding, release = threading.Event(), threading.Event()

    def hold() -> None:
        with pg.su.begin() as conn:
            conn.execute(text("LOCK TABLE governance_reports IN ACCESS SHARE MODE"))
            holding.set()
            release.wait(timeout=60)

    th = threading.Thread(target=hold)
    th.start()
    try:
        assert holding.wait(timeout=30)
        with pytest.raises(DBAPIError, match="lock timeout"):
            _migrate(pg)
    finally:
        release.set()
        th.join(timeout=60)
    assert not _applied(pg) and _types(pg)["report_json"] == "json"
    assert _migrate(pg) == ["0215"]


def _raw(pg: SimpleNamespace, rid: str) -> str:
    return pg.owner_sql(
        "SELECT report_json::text FROM governance_reports WHERE id = :r", r=rid
    )[0][0]


def _waiting_pid(pg: SimpleNamespace, mode: str) -> int:
    """The backend waiting for *mode* on governance_reports (polls up to 30s)."""
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        rows = pg.owner_sql(
            "SELECT pid FROM pg_locks WHERE relation = 'governance_reports'::regclass"
            " AND mode = :m AND NOT granted",
            m=mode,
        )
        if rows:
            return int(rows[0][0])
        time.sleep(0.02)
    raise AssertionError(f"no backend waited for {mode} on governance_reports")


def _migrate_in_thread(pg: SimpleNamespace) -> tuple[threading.Thread, dict[str, Any]]:
    out: dict[str, Any] = {}

    def run() -> None:
        try:
            out["applied"] = _migrate(pg)
        except Exception as exc:  # captured for the assertion below
            out["error"] = exc

    th = threading.Thread(target=run)
    th.start()
    return th, out


def test_no_row_can_be_committed_between_preflight_and_conversion(pg) -> None:
    """H-02 race: a writer whose transaction is in flight when 0215 starts is
    waited for before the preflight (SHARE lock), so the preflight sees its
    row. Without the lock the preflight would miss it and the conversion
    would rewrite an identity-changing row unchecked."""
    _legacy_state(pg)
    with pg.su.connect() as writer:
        tx = writer.begin()
        rid = _insert_raw(
            pg, pg.tenants["A"], '{"amount": 1e+16}', sign=False, conn=writer
        )
        th, out = _migrate_in_thread(pg)
        try:
            _waiting_pid(pg, "ShareLock")  # the migration waits before its preflight
        finally:
            tx.commit()
        th.join(timeout=60)
    err = out.get("error")
    assert isinstance(err, DBAPIError), out
    assert "verified representation" in str(err.orig) and rid in str(err.orig)
    assert not _applied(pg) and _types(pg)["report_json"] == "json"
    assert _raw(pg, rid) == '{"amount": 1e+16}'
    with pg.su.begin() as conn:
        conn.execute(text("DELETE FROM governance_reports WHERE id = :r"), {"r": rid})
    assert _migrate(pg) == ["0215"]


def test_incompatible_row_late_in_a_large_inventory_aborts_everything(pg) -> None:
    t = pg.tenants["A"]
    _legacy_state(pg)
    good = [
        _insert_raw(
            pg, t, json.dumps({"i": i, "ratio": i / 7, "tags": ["x", i]}), sign=True
        )
        for i in range(60)
    ]
    bad = _insert_raw(pg, t, '{"tail": {"deep": [1, {"x": 2e+20}]}}', sign=False)
    raw_before = {r: _raw(pg, r) for r in good + [bad]}
    identity_before = {r: _identity(pg, r) for r in good}
    with pytest.raises(DBAPIError) as exc:
        _migrate(pg)
    msg = str(exc.value.orig)
    assert bad in msg and not any(r in msg for r in good)
    assert not _applied(pg) and _types(pg)["report_json"] == "json"
    assert {r: _raw(pg, r) for r in raw_before} == raw_before
    with pg.su.begin() as conn:
        conn.execute(text("DELETE FROM governance_reports WHERE id = :r"), {"r": bad})
    assert _migrate(pg) == ["0215"]
    assert {r: _identity(pg, r) for r in good} == identity_before


def test_interrupted_conversion_rolls_back_and_retry_succeeds(pg) -> None:
    """The migration backend is terminated after its preflight, while its
    ALTER waits for ACCESS EXCLUSIVE: nothing is applied (types, ledger,
    compatibility, content), and a retry converts with identity preserved."""
    t = pg.tenants["A"]
    _legacy_state(pg)
    rids = [_insert_raw(pg, t, body, sign=True) for body in _HISTORICAL_BODIES]
    raw_before = {r: _raw(pg, r) for r in rids}
    identity_before = {r: _identity(pg, r) for r in rids}
    holding, release = threading.Event(), threading.Event()

    def hold() -> None:
        with pg.su.begin() as conn:
            conn.execute(text("LOCK TABLE governance_reports IN ACCESS SHARE MODE"))
            holding.set()
            release.wait(timeout=60)

    reader = threading.Thread(target=hold)
    reader.start()
    try:
        assert holding.wait(timeout=30)
        th, out = _migrate_in_thread(pg)
        pid = _waiting_pid(pg, "AccessExclusiveLock")
        # The preflight already ran: the same backend holds SHARE.
        assert (
            pg.owner_sql(
                "SELECT count(*) FROM pg_locks WHERE pid = :p AND mode = 'ShareLock'"
                " AND granted AND relation = 'governance_reports'::regclass",
                p=pid,
            )[0][0]
            == 1
        )
        pg.owner_sql("SELECT pg_terminate_backend(:p)", p=pid)
        th.join(timeout=60)
    finally:
        release.set()
        reader.join(timeout=60)
    assert isinstance(out.get("error"), DBAPIError), out
    assert not _applied(pg) and _types(pg) == {
        "report_json": "json",
        "section_hashes": "json",
    }
    assert not pg.owner_sql("SELECT 1 FROM schema_compatibility WHERE version = '0215'")
    assert {r: _raw(pg, r) for r in rids} == raw_before
    pg.su.dispose()  # drop the terminated connection from the pool
    assert _migrate(pg) == ["0215"]
    assert {r: _identity(pg, r) for r in rids} == identity_before


_CATALOG_SQL = {
    "table": "SELECT pg_get_userbyid(relowner), relacl::text, relrowsecurity,"
    " relforcerowsecurity FROM pg_class WHERE oid = 'governance_reports'::regclass",
    "columns": "SELECT attname, attnotnull, attacl::text,"
    " pg_get_expr(d.adbin, d.adrelid) FROM pg_attribute a"
    " LEFT JOIN pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum"
    " WHERE a.attrelid = 'governance_reports'::regclass AND a.attnum > 0"
    " AND NOT a.attisdropped ORDER BY attname",
    "indexes": "SELECT indexname, indexdef FROM pg_indexes"
    " WHERE tablename = 'governance_reports' ORDER BY 1",
    "constraints": "SELECT conname, pg_get_constraintdef(oid) FROM pg_constraint"
    " WHERE conrelid = 'governance_reports'::regclass ORDER BY 1",
    "triggers": "SELECT tgname, tgenabled, pg_get_triggerdef(oid) FROM pg_trigger"
    " WHERE tgrelid = 'governance_reports'::regclass AND NOT tgisinternal ORDER BY 1",
    "policies": "SELECT policyname, permissive, roles::text, cmd, qual, with_check"
    " FROM pg_policies WHERE tablename = 'governance_reports' ORDER BY 1",
}


def test_conversion_preserves_catalog_except_the_column_types(pg) -> None:
    """Ownership, grants, nullability, defaults, indexes, constraints,
    triggers (immutability), policies, RLS and FORCE RLS are unchanged."""
    _legacy_state(pg)

    def catalog() -> dict[str, list[tuple[Any, ...]]]:
        return {k: [tuple(r) for r in pg.owner_sql(q)] for k, q in _CATALOG_SQL.items()}

    before = catalog()
    assert (
        before["triggers"]
        and before["policies"]
        and before["table"][0][2:] == (True, True)
    )
    assert _migrate(pg) == ["0215"]
    assert catalog() == before
    assert _types(pg) == {"report_json": "jsonb", "section_hashes": "jsonb"}


def test_orm_refusal_rule_matches_the_jsonb_round_trip(pg) -> None:
    """New content: the ORM refuses exactly the numbers JSONB would return
    changed (api.db_models_governance_report.unrepresentable_number_path), so
    no report written after 0215 can become unverifiable."""
    from api.db_models_governance_report import unrepresentable_number_path

    rng = random.Random(215)
    values = [
        1e16,
        1.5e16,
        -1e16,
        1e300,
        1.7976931348623157e308,
        -0.0,
        0.0,
        1e15,
        9999999999999998.0,
        1e-7,
        1e-300,
        5e-324,
        -1.5,
        0.1,
        0.30000000000000004,
        123456789.12345679,
        2.0**53,
        -(2.0**60),
    ]
    values += [rng.uniform(-1e20, 1e20) for _ in range(200)]
    values += [rng.uniform(-1, 1) * 10 ** rng.randint(-320, 300) for _ in range(200)]
    mismatches = []
    for v in values:
        dumped = json.dumps({"v": v})
        (back,) = pg.owner_sql("SELECT CAST(:j AS jsonb)::text", j=dumped)[0]
        preserved = json.dumps(json.loads(back)) == dumped
        refused = unrepresentable_number_path({"v": v}) is not None
        if preserved == refused:
            mismatches.append((v, back, refused))
    assert not mismatches, mismatches[:5]


_PREFLIGHT_SQL = (
    Path(__file__).resolve().parents[1]
    / "docs/runbooks/sql/fg_c1_0215_preflight_readonly.sql"
)


def _preflight(pg: SimpleNamespace) -> dict[str, Any]:
    """Run the runbook's read-only preflight exactly as written, read-only."""
    with pg.su.connect() as conn:
        conn.execute(text("SET TRANSACTION READ ONLY"))
        conn.execute(text("SET LOCAL statement_timeout = '120s'"))
        (result,) = conn.execute(text(_PREFLIGHT_SQL.read_text())).one()
        conn.rollback()
    return result


def test_readonly_production_preflight_agrees_with_the_migration(pg) -> None:
    t = pg.tenants["A"]
    _legacy_state(pg)
    _insert_raw(pg, t, _HISTORICAL_BODIES[0], sign=True)
    clean = _preflight(pg)
    assert clean["transaction_read_only"] == "on"
    assert clean["column_types"] == {"report_json": "json", "section_hashes": "json"}
    assert clean["verdict"] == "CONVERTIBLE", clean
    assert clean["row_count"] > 0 and clean["total_bytes"] > 0
    assert clean["rls_enabled_forced"] == [True, True]
    assert clean["immutability_trigger"] == "O"
    number = _insert_raw(pg, t, '{"amount": 1e+16}', sign=False)
    dup = _insert_raw(pg, t, '{"owner": "a", "owner": "b"}', sign=False)
    nul = _insert_raw(pg, t, '{"text": "nul \\u0000 byte"}', sign=False)
    blocked = _preflight(pg)
    assert blocked["verdict"] == "BLOCKED_IDENTITY_FINDINGS"
    assert blocked["identity_changing_number_rows"] == [number]
    assert blocked["duplicate_key_rows"] == [dup]
    assert blocked["unsupported_escape_candidate_rows"] == [nul]
    with pytest.raises(DBAPIError):
        _migrate(pg)  # the migration agrees: it refuses
    with pg.su.begin() as conn:
        conn.execute(
            text("DELETE FROM governance_reports WHERE id = ANY(:r)"),
            {"r": [number, dup, nul]},
        )
    # Each finding blocks on its own.
    for raw, field in (
        ('{"amount": 1e+16}', "identity_changing_number_rows"),
        ('{"owner": "a", "owner": "b"}', "duplicate_key_rows"),
        ('{"text": "nul \\u0000 byte"}', "unsupported_escape_candidate_rows"),
    ):
        rid = _insert_raw(pg, t, raw, sign=False)
        alone = _preflight(pg)
        assert alone["verdict"] == "BLOCKED_IDENTITY_FINDINGS", field
        assert alone[field] == [rid], field
        with pg.su.begin() as conn:
            conn.execute(
                text("DELETE FROM governance_reports WHERE id = :r"), {"r": rid}
            )
    assert _preflight(pg)["verdict"] == "CONVERTIBLE"
    assert _migrate(pg) == ["0215"]
    after = _preflight(pg)
    assert (
        after["verdict"] == "ALREADY_JSONB_NO_OP" and after["migration_0215_recorded"]
    )


def test_converted_table_keeps_immutability_and_forced_rls(pg) -> None:
    assert _types(pg) == {"report_json": "jsonb", "section_hashes": "jsonb"}
    flags = pg.owner_sql(
        "SELECT relrowsecurity, relforcerowsecurity FROM pg_class"
        " WHERE oid = 'governance_reports'::regclass"
    )[0]
    assert tuple(flags) == (True, True)
    (enabled,) = pg.owner_sql(
        "SELECT tgenabled FROM pg_trigger WHERE tgname ="
        " 'governance_reports_immutability_guard'"
    )[0]
    assert enabled == "O"
    rid = _insert_raw(pg, pg.tenants["A"], '{"k": 1}', sign=False)
    with pytest.raises(DBAPIError, match="REPORT_IMMUTABLE"):
        pg.runtime_sql(
            "UPDATE governance_reports SET report_json = '{\"k\": 2}'::jsonb"
            " WHERE id = :r",
            tenant=pg.tenants["A"],
            r=rid,
        )
    # Cross-tenant: tenant B neither sees nor updates tenant A's report.
    assert (
        pg.runtime_sql(
            "SELECT count(*) FROM governance_reports WHERE id = :r",
            tenant=pg.tenants["B"],
            r=rid,
        )[0][0]
        == 0
    )


def test_previous_artifact_accepts_the_converted_schema(pg, monkeypatch) -> None:
    """0215 declares 0214 as its oldest compatible head: the restricted
    runtime of an artifact that predates 0215 accepts the converted schema
    (it binds JSON and PostgreSQL casts json to jsonb on assignment)."""
    import api.schema_authority as sa

    assert _applied(pg)
    real = sa.artifact_versions()
    # An artifact that predates 0215 knows only the versions before it (later
    # migrations, e.g. 0216, are unknown to it as well and declare their own
    # compatibility).
    monkeypatch.setattr(
        sa, "artifact_versions", lambda: [v for v in real if v < "0215"]
    )
    with pg.su.connect() as conn:
        analysis = sa.check_schema_compatibility(conn)
    assert analysis.code == sa.SCHEMA_AHEAD, analysis
    assert "0215" in analysis.unknown
    assert set(analysis.unknown) == {v for v in real if v >= "0215"}
