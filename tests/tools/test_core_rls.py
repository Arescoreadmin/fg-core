from __future__ import annotations

import re

import pytest

from tools.ci import check_core_rls

# Required lane (fg-fast): the static RLS authority guards, incl. the 0213
# registry, run on every PR (FG-RISK-ACCEPTANCE-RLS-001).
pytestmark = pytest.mark.security


# ---------------------------------------------------------------------------
# _is_excluded
# ---------------------------------------------------------------------------


def test_fa_tables_are_excluded():
    assert check_core_rls._is_excluded("fa_engagements")
    assert check_core_rls._is_excluded("fa_scan_results")
    assert check_core_rls._is_excluded("fa_field_observations")


def test_agent_phase2_tables_are_excluded():
    for t in check_core_rls._AGENT_PHASE2_TABLES:
        assert check_core_rls._is_excluded(t), f"expected {t} to be excluded"


def test_connector_tables_are_excluded():
    for t in check_core_rls._CONNECTOR_TABLES:
        assert check_core_rls._is_excluded(t), f"expected {t} to be excluded"


def test_nonstandard_policy_tables_are_excluded():
    for t in check_core_rls._NONSTANDARD_POLICY_TABLES:
        assert check_core_rls._is_excluded(t), f"expected {t} to be excluded"


def test_regular_table_not_excluded():
    assert not check_core_rls._is_excluded("billing_devices")
    assert not check_core_rls._is_excluded("reports")
    assert not check_core_rls._is_excluded("rag_corpora")


# ---------------------------------------------------------------------------
# main() integration — passes on actual migrations
# ---------------------------------------------------------------------------


def test_main_passes_on_actual_migrations():
    result = check_core_rls.main()
    assert result == 0, "check_core_rls.main() must pass after migration 0110"


# ---------------------------------------------------------------------------
# main() hard-fails when a table lacks RLS enable
# ---------------------------------------------------------------------------


def test_main_fails_on_missing_rls_enable(tmp_path, monkeypatch):
    sql_dir = tmp_path / "postgres"
    sql_dir.mkdir()
    (sql_dir / "0001_table.sql").write_text(
        "CREATE TABLE IF NOT EXISTS foo (id SERIAL PRIMARY KEY, tenant_id TEXT NOT NULL);"
    )
    monkeypatch.setattr(check_core_rls, "MIGRATIONS_DIR", sql_dir)
    assert check_core_rls.main() == 1


def test_main_fails_on_missing_policy(tmp_path, monkeypatch):
    sql_dir = tmp_path / "postgres"
    sql_dir.mkdir()
    (sql_dir / "0001_table.sql").write_text(
        "CREATE TABLE IF NOT EXISTS bar (id SERIAL PRIMARY KEY, tenant_id TEXT NOT NULL);\n"
        "ALTER TABLE bar ENABLE ROW LEVEL SECURITY;\n"
    )
    monkeypatch.setattr(check_core_rls, "MIGRATIONS_DIR", sql_dir)
    assert check_core_rls.main() == 1


def test_main_passes_with_full_rls_coverage(tmp_path, monkeypatch):
    sql_dir = tmp_path / "postgres"
    sql_dir.mkdir()
    (sql_dir / "0001_table.sql").write_text(
        "CREATE TABLE IF NOT EXISTS baz (id SERIAL PRIMARY KEY, tenant_id TEXT NOT NULL);\n"
        "ALTER TABLE baz ENABLE ROW LEVEL SECURITY;\n"
        "CREATE POLICY baz_tenant_isolation ON baz USING (tenant_id = current_setting('app.tenant_id', true));\n"
    )
    monkeypatch.setattr(check_core_rls, "MIGRATIONS_DIR", sql_dir)
    assert check_core_rls.main() == 0


def test_main_passes_when_table_has_no_tenant_id(tmp_path, monkeypatch):
    sql_dir = tmp_path / "postgres"
    sql_dir.mkdir()
    (sql_dir / "0001_table.sql").write_text(
        "CREATE TABLE IF NOT EXISTS global_config (key TEXT PRIMARY KEY, value TEXT);\n"
    )
    monkeypatch.setattr(check_core_rls, "MIGRATIONS_DIR", sql_dir)
    assert check_core_rls.main() == 0


def test_main_excludes_fa_tables(tmp_path, monkeypatch):
    sql_dir = tmp_path / "postgres"
    sql_dir.mkdir()
    # fa_ table with no RLS — should be excluded (covered by 0094/0095 dynamic migration)
    (sql_dir / "0001_table.sql").write_text(
        "CREATE TABLE IF NOT EXISTS fa_engagements (id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL);\n"
    )
    monkeypatch.setattr(check_core_rls, "MIGRATIONS_DIR", sql_dir)
    assert check_core_rls.main() == 0


def test_main_reports_both_enable_and_policy_missing(tmp_path, monkeypatch, capsys):
    sql_dir = tmp_path / "postgres"
    sql_dir.mkdir()
    (sql_dir / "0001_table.sql").write_text(
        "CREATE TABLE IF NOT EXISTS no_rls_table (id SERIAL PRIMARY KEY, tenant_id TEXT NOT NULL);\n"
    )
    monkeypatch.setattr(check_core_rls, "MIGRATIONS_DIR", sql_dir)
    result = check_core_rls.main()
    captured = capsys.readouterr()
    assert result == 1
    assert "RLS_ENABLE_MISSING" in captured.out
    assert "RLS_POLICY_MISSING" in captured.out


# ---------------------------------------------------------------------------
# P2: DISABLE / DROP regression detection
# ---------------------------------------------------------------------------


def test_later_disable_rls_is_caught(tmp_path, monkeypatch):
    sql_dir = tmp_path / "postgres"
    sql_dir.mkdir()
    (sql_dir / "0001_setup.sql").write_text(
        "CREATE TABLE IF NOT EXISTS tbl (id SERIAL PRIMARY KEY, tenant_id TEXT NOT NULL);\n"
        "ALTER TABLE tbl ENABLE ROW LEVEL SECURITY;\n"
        "CREATE POLICY tbl_tenant_isolation ON tbl USING (tenant_id = current_setting('app.tenant_id', true));\n"
    )
    (sql_dir / "0002_regression.sql").write_text(
        "ALTER TABLE tbl DISABLE ROW LEVEL SECURITY;\n"
    )
    monkeypatch.setattr(check_core_rls, "MIGRATIONS_DIR", sql_dir)
    assert check_core_rls.main() == 1


def test_drop_policy_without_recreate_is_caught(tmp_path, monkeypatch):
    sql_dir = tmp_path / "postgres"
    sql_dir.mkdir()
    (sql_dir / "0001_setup.sql").write_text(
        "CREATE TABLE IF NOT EXISTS tbl (id SERIAL PRIMARY KEY, tenant_id TEXT NOT NULL);\n"
        "ALTER TABLE tbl ENABLE ROW LEVEL SECURITY;\n"
        "CREATE POLICY tbl_tenant_isolation ON tbl USING (tenant_id = current_setting('app.tenant_id', true));\n"
    )
    (sql_dir / "0002_regression.sql").write_text(
        "DROP POLICY IF EXISTS tbl_tenant_isolation ON tbl;\n"
    )
    monkeypatch.setattr(check_core_rls, "MIGRATIONS_DIR", sql_dir)
    assert check_core_rls.main() == 1


def test_drop_then_recreate_in_same_file_is_ok(tmp_path, monkeypatch):
    sql_dir = tmp_path / "postgres"
    sql_dir.mkdir()
    (sql_dir / "0001_setup.sql").write_text(
        "CREATE TABLE IF NOT EXISTS tbl (id SERIAL PRIMARY KEY, tenant_id TEXT NOT NULL);\n"
        "ALTER TABLE tbl ENABLE ROW LEVEL SECURITY;\n"
        "DROP POLICY IF EXISTS tbl_tenant_isolation ON tbl;\n"
        "CREATE POLICY tbl_tenant_isolation ON tbl USING (tenant_id = current_setting('app.tenant_id', true));\n"
    )
    monkeypatch.setattr(check_core_rls, "MIGRATIONS_DIR", sql_dir)
    assert check_core_rls.main() == 0


def test_disable_then_reenable_in_same_file_is_ok(tmp_path, monkeypatch):
    sql_dir = tmp_path / "postgres"
    sql_dir.mkdir()
    (sql_dir / "0001_setup.sql").write_text(
        "CREATE TABLE IF NOT EXISTS tbl (id SERIAL PRIMARY KEY, tenant_id TEXT NOT NULL);\n"
        "ALTER TABLE tbl DISABLE ROW LEVEL SECURITY;\n"
        "ALTER TABLE tbl ENABLE ROW LEVEL SECURITY;\n"
        "CREATE POLICY tbl_tenant_isolation ON tbl USING (tenant_id = current_setting('app.tenant_id', true));\n"
    )
    monkeypatch.setattr(check_core_rls, "MIGRATIONS_DIR", sql_dir)
    assert check_core_rls.main() == 0


# ---------------------------------------------------------------------------
# Migration 0110 coverage assertion
# ---------------------------------------------------------------------------


def test_migration_0110_covers_billing_tables():
    sql = (
        check_core_rls.MIGRATIONS_DIR / "0110_core_tenant_rls_hardening.sql"
    ).read_text()
    critical = [
        "billing_devices",
        "billing_invoices",
        "billing_runs",
        "billing_credit_notes",
    ]
    for table in critical:
        assert f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY" in sql, (
            f"{table} missing from migration 0110"
        )
        assert f"CREATE POLICY {table}_tenant_isolation" in sql, (
            f"{table} missing tenant_isolation policy in migration 0110"
        )


def test_migration_0110_covers_agent_tables():
    sql = (
        check_core_rls.MIGRATIONS_DIR / "0110_core_tenant_rls_hardening.sql"
    ).read_text()
    tables = ["agent_enrollment_tokens", "agent_device_keys", "agent_device_registry"]
    for table in tables:
        assert f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY" in sql, (
            f"{table} missing from migration 0110"
        )


def test_migration_0110_covers_rag_tables():
    sql = (
        check_core_rls.MIGRATIONS_DIR / "0110_core_tenant_rls_hardening.sql"
    ).read_text()
    for table in ("rag_corpora", "rag_chunks", "rag_documents", "embedding_vectors"):
        assert f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY" in sql, (
            f"{table} missing from migration 0110"
        )


def test_migration_0110_covers_evaluation_and_timeline_policy_gaps():
    sql = (
        check_core_rls.MIGRATIONS_DIR / "0110_core_tenant_rls_hardening.sql"
    ).read_text()
    for table in (
        "evaluation_query_items",
        "evaluation_query_sets",
        "governance_timeline_events",
    ):
        assert f"CREATE POLICY {table}_tenant_isolation" in sql, (
            f"{table} missing tenant_isolation policy in migration 0110"
        )


# ---------------------------------------------------------------------------
# P3: Wrong GUC name detection (app.current_tenant_id must not appear)
# ---------------------------------------------------------------------------


def test_wrong_guc_in_new_migration_is_caught(tmp_path, monkeypatch):
    sql_dir = tmp_path / "postgres"
    sql_dir.mkdir()
    (sql_dir / "0001_setup.sql").write_text(
        "CREATE TABLE IF NOT EXISTS tbl (id SERIAL PRIMARY KEY, tenant_id TEXT NOT NULL);\n"
        "ALTER TABLE tbl ENABLE ROW LEVEL SECURITY;\n"
        "CREATE POLICY tbl_tenant_isolation ON tbl USING (tenant_id = current_setting('app.current_tenant_id', true));\n"
    )
    monkeypatch.setattr(check_core_rls, "MIGRATIONS_DIR", sql_dir)
    assert check_core_rls.main() == 1


def test_wrong_guc_in_plpgsql_execute_string_is_caught(tmp_path, monkeypatch):
    sql_dir = tmp_path / "postgres"
    sql_dir.mkdir()
    (sql_dir / "0001_setup.sql").write_text(
        "CREATE TABLE IF NOT EXISTS tbl (id SERIAL PRIMARY KEY, tenant_id TEXT NOT NULL);\n"
        "ALTER TABLE tbl ENABLE ROW LEVEL SECURITY;\n"
        "CREATE POLICY tbl_tenant_isolation ON tbl USING (tenant_id = current_setting('app.tenant_id', true));\n"
    )
    # New migration with the wrong GUC inside a PL/pgSQL EXECUTE string.
    (sql_dir / "0002_regression.sql").write_text(
        "DO $$ BEGIN\n"
        "  EXECUTE 'CREATE POLICY bad_policy ON tbl USING (tenant_id = current_setting(''app.current_tenant_id'', true))';\n"
        "END $$;\n"
    )
    monkeypatch.setattr(check_core_rls, "MIGRATIONS_DIR", sql_dir)
    assert check_core_rls.main() == 1


def test_wrong_guc_in_comment_is_not_flagged(tmp_path, monkeypatch):
    sql_dir = tmp_path / "postgres"
    sql_dir.mkdir()
    (sql_dir / "0001_setup.sql").write_text(
        "-- Fixes policies that used app.current_tenant_id (wrong GUC).\n"
        "CREATE TABLE IF NOT EXISTS tbl (id SERIAL PRIMARY KEY, tenant_id TEXT NOT NULL);\n"
        "ALTER TABLE tbl ENABLE ROW LEVEL SECURITY;\n"
        "CREATE POLICY tbl_tenant_isolation ON tbl USING (tenant_id = current_setting('app.tenant_id', true));\n"
    )
    monkeypatch.setattr(check_core_rls, "MIGRATIONS_DIR", sql_dir)
    assert check_core_rls.main() == 0


def test_legacy_guc_patched_migrations_are_exempt(tmp_path, monkeypatch):
    sql_dir = tmp_path / "postgres"
    sql_dir.mkdir()
    for fname in check_core_rls._LEGACY_GUC_PATCHED_MIGRATIONS:
        (sql_dir / fname).write_text(
            "CREATE TABLE IF NOT EXISTS fa_tbl (id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL);\n"
            "CREATE POLICY fa_tbl_tenant_isolation ON fa_tbl USING (tenant_id = current_setting('app.current_tenant_id', true));\n"
        )
    monkeypatch.setattr(check_core_rls, "MIGRATIONS_DIR", sql_dir)
    assert check_core_rls.main() == 0


# ---------------------------------------------------------------------------
# Migration 0111 coverage assertion
# ---------------------------------------------------------------------------


def test_migration_0111_drops_abbreviated_policy_names():
    sql = (
        check_core_rls.MIGRATIONS_DIR / "0111_fa_rls_guc_authority_alignment.sql"
    ).read_text()
    for policy in (
        "fa_tis_tenant_isolation",
        "fa_til_tenant_isolation",
        "fa_tdm_tenant_isolation",
        "fa_app_tenant_isolation",
        "fa_tc_tenant_isolation",
        "fa_drr_tenant_isolation",
        "fa_cocr_tenant_isolation",
    ):
        assert f"DROP POLICY IF EXISTS {policy}" in sql, (
            f"0111 missing DROP for {policy}"
        )


def test_migration_0111_uses_correct_guc():
    sql = (
        check_core_rls.MIGRATIONS_DIR / "0111_fa_rls_guc_authority_alignment.sql"
    ).read_text()
    import re

    sql_code = re.sub(r"--[^\n]*", "", sql)
    assert "app.current_tenant_id" not in sql_code, (
        "0111 must not reference app.current_tenant_id in executable SQL"
    )
    assert "app.tenant_id" in sql_code, "0111 must reference app.tenant_id"


# ---------------------------------------------------------------------------
# FG-RLS-FAIL-CLOSED-001 — fail-open tenant policy guard
# ---------------------------------------------------------------------------

import shutil  # noqa: E402

import pytest  # noqa: E402

_REPAIR = "0210_rls_fail_closed_tenant_policies.sql"


def _history(tmp_path, *, without=(), extra: str | None = None):
    """Copy of the real migration history, optionally edited."""
    d = tmp_path / "postgres"
    d.mkdir()
    for p in sorted(check_core_rls.MIGRATIONS_DIR.glob("*.sql")):
        if p.name not in without:
            shutil.copy(p, d / p.name)
    if extra is not None:
        (d / "9999_test_regression.sql").write_text(extra)
    return d


def _codes(failures: list[str]) -> set[str]:
    return {f.split()[0] for f in failures}


def test_fail_open_guard_passes_on_actual_migrations():
    assert check_core_rls.fail_open_policy_failures(check_core_rls.MIGRATIONS_DIR) == []


def test_fail_open_guard_detects_omitted_repair_migration(tmp_path):
    failures = check_core_rls.fail_open_policy_failures(
        _history(tmp_path, without={_REPAIR})
    )
    flagged = {f.split()[1].split(" ")[0] for f in failures if "WILDCARD" in f}
    assert "fa_governance_learning_records.fa_glr_tenant_isolation" in flagged
    assert "control_plane_commands.cp_commands_tenant_isolation" in flagged
    assert any(
        f.startswith("UNCONDITIONAL_POLICY") and "control_plane_command_receipts" in f
        for f in failures
    )
    wildcard_tables = {
        f.split()[1].split(".")[0]
        for f in failures
        if f.startswith(("EMPTY_CONTEXT", "MISSING_CONTEXT", "UNCONDITIONAL"))
    }
    assert wildcard_tables == set(check_core_rls.FAIL_CLOSED_POLICY_TABLES)


@pytest.mark.parametrize(
    "using, code",
    [
        (
            "tenant_id = current_setting('app.tenant_id', true)"
            " OR current_setting('app.tenant_id', true) = ''",
            "EMPTY_CONTEXT_WILDCARD",
        ),
        (
            "current_setting('app.tenant_id', true) IS NULL"
            " OR tenant_id = current_setting('app.tenant_id', true)",
            "MISSING_CONTEXT_WILDCARD",
        ),
        (
            "tenant_id = COALESCE(current_setting('app.tenant_id', true), tenant_id)",
            "COALESCE_CONTEXT_DEFAULT",
        ),
        ("true", "UNCONDITIONAL_POLICY"),
    ],
)
def test_fail_open_guard_detects_each_pattern_on_any_table(tmp_path, using, code):
    extra = f"CREATE POLICY t_any_isolation ON some_new_table\n    USING ({using});\n"
    failures = check_core_rls.fail_open_policy_failures(_history(tmp_path, extra=extra))
    assert [f for f in failures if f.startswith(code)] == [
        f"{code:<26}some_new_table.t_any_isolation (9999_test_regression.sql)"
    ]


def test_fail_open_guard_detects_reintroduced_policy_after_repair(tmp_path):
    extra = (
        "DROP POLICY IF EXISTS fa_glr_tenant_isolation"
        " ON fa_governance_learning_records;\n"
        "CREATE POLICY fa_glr_tenant_isolation ON fa_governance_learning_records\n"
        "    AS PERMISSIVE FOR ALL TO PUBLIC\n"
        "    USING (tenant_id = current_setting('app.tenant_id', true)"
        " OR current_setting('app.tenant_id', true) = '')\n"
        "    WITH CHECK (tenant_id = current_setting('app.tenant_id', true));\n"
    )
    failures = check_core_rls.fail_open_policy_failures(_history(tmp_path, extra=extra))
    assert _codes(failures) == {"EMPTY_CONTEXT_WILDCARD"}


def test_fail_open_guard_requires_the_restrictive_guard(tmp_path):
    extra = (
        "DROP POLICY IF EXISTS control_plane_heartbeats_tenant_fail_closed"
        " ON control_plane_heartbeats;\n"
    )
    failures = check_core_rls.fail_open_policy_failures(_history(tmp_path, extra=extra))
    assert _codes(failures) == {"FAIL_CLOSED_POLICY_SET"}


def test_fail_open_guard_requires_with_check(tmp_path):
    extra = (
        "DROP POLICY IF EXISTS fa_gpb_tenant_isolation ON fa_governance_playbooks;\n"
        "CREATE POLICY fa_gpb_tenant_isolation ON fa_governance_playbooks\n"
        "    AS PERMISSIVE FOR ALL TO PUBLIC\n"
        "    USING (tenant_id = current_setting('app.tenant_id', true));\n"
    )
    failures = check_core_rls.fail_open_policy_failures(_history(tmp_path, extra=extra))
    assert failures == [
        "FAIL_CLOSED_NO_WITH_CHECK  fa_governance_playbooks.fa_gpb_tenant_isolation"
    ]


def test_main_fails_when_fail_open_policy_is_added(tmp_path, monkeypatch):
    extra = "CREATE POLICY t_open ON control_plane_heartbeats USING (true);\n"
    monkeypatch.setattr(
        check_core_rls, "MIGRATIONS_DIR", _history(tmp_path, extra=extra)
    )
    assert check_core_rls.main() == 1


# ---------------------------------------------------------------------------
# FG-FA-RLS-DRIFT-001 — the 31 fa_* tables production showed without RLS
# ---------------------------------------------------------------------------

_FA_DRIFT = check_core_rls.FA_DRIFT_REPAIR_MIGRATION


def test_fa_drift_registry_is_the_production_set():
    assert len(check_core_rls.FA_DRIFT_REPAIRED_TABLES) == 31
    assert all(t.startswith("fa_") for t in check_core_rls.FA_DRIFT_REPAIRED_TABLES)
    assert not set(check_core_rls.FA_DRIFT_REPAIRED_TABLES) & set(
        check_core_rls.FAIL_CLOSED_POLICY_TABLES
    )
    fk = {
        t: rels
        for t, (_, kind, rels) in check_core_rls.FA_DRIFT_REPAIRED_TABLES.items()
        if kind == "direct+fk"
    }
    assert fk == {
        "fa_scan_authorizations": (
            "fa_engagements",
            "fa_customer_authorization_receipts",
        ),
        "fa_customer_authorization_receipts": ("fa_engagements",),
        "fa_scan_evidence_envelopes": (
            "fa_engagements",
            "fa_scan_results",
            "fa_scan_authorizations",
            "fa_customer_authorization_receipts",
        ),
        "fa_evidence_custody_events": ("fa_scan_evidence_envelopes",),
    }


def test_fa_drift_omitted_repair_migration_is_caught(tmp_path):
    failures = check_core_rls.fail_open_policy_failures(
        _history(tmp_path, without={_FA_DRIFT})
    )
    unforced = {f.split()[1] for f in failures if f.startswith("FA_DRIFT_NOT_FORCED")}
    disabled = {f.split()[1] for f in failures if f.startswith("FA_DRIFT_NOT_ENABLED")}
    unpaired = {f.split()[1].rstrip(":") for f in failures if "POLICY_SET" in f}
    assert unforced == unpaired == set(check_core_rls.FA_DRIFT_REPAIRED_TABLES)
    assert disabled <= unforced


def test_fa_drift_table_omitted_from_the_migration_is_caught(tmp_path):
    d = _history(tmp_path)
    p = d / _FA_DRIFT
    sql = p.read_text(encoding="utf-8")
    start = sql.index("-- fa_verifications (created by")
    end = sql.index("\n-- fa_", start + 1) if "\n-- fa_" in sql[start + 1 :] else None
    p.write_text(
        sql[:start] + (sql[end:] if end else "\nSET LOCAL lock_timeout TO DEFAULT;\n")
    )
    failures = check_core_rls.fail_open_policy_failures(d)
    assert {f.split()[1].rstrip(":") for f in failures} == {"fa_verifications"}
    assert _codes(failures) == {
        "FA_DRIFT_NOT_ENABLED",
        "FA_DRIFT_NOT_FORCED",
        "FAIL_CLOSED_POLICY_SET",
    }


def test_fa_drift_later_disable_rls_is_caught(tmp_path):
    extra = "ALTER TABLE fa_evidence DISABLE ROW LEVEL SECURITY;\n"
    failures = check_core_rls.fail_open_policy_failures(_history(tmp_path, extra=extra))
    assert failures == ["FA_DRIFT_NOT_ENABLED      fa_evidence"]


def test_fa_drift_later_no_force_is_caught(tmp_path):
    extra = "ALTER TABLE fa_evidence NO FORCE ROW LEVEL SECURITY;\n"
    failures = check_core_rls.fail_open_policy_failures(_history(tmp_path, extra=extra))
    assert failures == ["FA_DRIFT_NOT_FORCED       fa_evidence"]


def test_fa_drift_dropped_restrictive_guard_is_caught(tmp_path):
    extra = "DROP POLICY fa_remediation_outcome_tenant_fail_closed ON fa_remediation_outcome;\n"
    failures = check_core_rls.fail_open_policy_failures(_history(tmp_path, extra=extra))
    assert _codes(failures) == {"FAIL_CLOSED_POLICY_SET"}


def test_fa_drift_empty_context_wildcard_is_caught(tmp_path):
    extra = (
        "DROP POLICY IF EXISTS fa_evidence_tenant_isolation ON fa_evidence;\n"
        "CREATE POLICY fa_evidence_tenant_isolation ON fa_evidence\n"
        "    AS PERMISSIVE FOR ALL TO PUBLIC\n"
        "    USING (tenant_id = current_setting('app.tenant_id', true)"
        " OR current_setting('app.tenant_id', true) = '')\n"
        "    WITH CHECK (tenant_id = current_setting('app.tenant_id', true));\n"
    )
    failures = check_core_rls.fail_open_policy_failures(_history(tmp_path, extra=extra))
    assert _codes(failures) == {"EMPTY_CONTEXT_WILDCARD", "FA_DRIFT_EXPRESSION"}


@pytest.mark.parametrize(
    "table, rel",
    [
        ("fa_customer_authorization_receipts", "fa_engagements"),
        ("fa_scan_authorizations", "fa_engagements"),
        ("fa_scan_authorizations", "fa_customer_authorization_receipts"),
        ("fa_scan_evidence_envelopes", "fa_engagements"),
        ("fa_scan_evidence_envelopes", "fa_scan_results"),
        ("fa_scan_evidence_envelopes", "fa_scan_authorizations"),
        ("fa_scan_evidence_envelopes", "fa_customer_authorization_receipts"),
        ("fa_evidence_custody_events", "fa_scan_evidence_envelopes"),
    ],
)
def test_fa_drift_weakened_indirect_ownership_check_is_caught(tmp_path, table, rel):
    """A guard whose WITH CHECK no longer consults the referenced relation lets
    a tenant attach its rows to another tenant's engagement or receipt
    (foreign keys are checked without RLS)."""
    d = _history(tmp_path)
    p = d / _FA_DRIFT
    sql = p.read_text(encoding="utf-8")
    block_start = sql.index(f"CREATE POLICY {table}_tenant_fail_closed")
    block_end = sql.index(");\n", block_start) + 3
    block = sql[block_start:block_end].replace(f"FROM {rel} ", "FROM pg_class ")
    p.write_text(sql[:block_start] + block + sql[block_end:])
    failures = check_core_rls.fail_open_policy_failures(d)
    assert failures == [
        f"FA_DRIFT_FK_UNCHECKED     {table}: WITH CHECK does not verify"
        f" the {rel} row belongs to the tenant"
    ]


def test_new_fa_table_without_explicit_rls_is_caught(tmp_path, monkeypatch):
    """The 0094/0095 loops never see an fa_* table created after them on an
    incrementally upgraded database: a new one must state its RLS."""
    extra = (
        "CREATE TABLE fa_new_thing (id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL);\n"
    )
    monkeypatch.setattr(
        check_core_rls, "MIGRATIONS_DIR", _history(tmp_path, extra=extra)
    )
    assert check_core_rls.main() == 1


def test_new_fa_table_with_explicit_rls_passes(tmp_path, monkeypatch):
    extra = (
        "CREATE TABLE fa_new_thing (id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL);\n"
        "ALTER TABLE fa_new_thing ENABLE ROW LEVEL SECURITY;\n"
        "CREATE POLICY fa_new_thing_tenant_isolation ON fa_new_thing\n"
        "    USING (tenant_id = current_setting('app.tenant_id', true))\n"
        "    WITH CHECK (tenant_id = current_setting('app.tenant_id', true));\n"
    )
    monkeypatch.setattr(
        check_core_rls, "MIGRATIONS_DIR", _history(tmp_path, extra=extra)
    )
    assert check_core_rls.main() == 0


def test_fa_tables_created_before_the_repair_stay_classified_by_the_census():
    first = check_core_rls.first_created_in(check_core_rls.MIGRATIONS_DIR)
    assert check_core_rls._is_excluded("fa_engagements", first)
    assert not check_core_rls._is_excluded("fa_new_thing", {"fa_new_thing": "0212"})


def test_fa_drift_removed_tenant_comparison_is_caught(tmp_path):
    d = _history(tmp_path)
    p = d / _FA_DRIFT
    sql = p.read_text(encoding="utf-8")
    start = sql.index("-- fa_remediation_outcome (created by")
    end = sql.index("\n-- fa_", start + 1)
    block = sql[start:end].replace(
        "\n        AND tenant_id = current_setting('app.tenant_id', true)", ""
    )
    p.write_text(sql[:start] + block + sql[end:])
    failures = check_core_rls.fail_open_policy_failures(d)
    assert failures == [
        "FA_DRIFT_EXPRESSION       fa_remediation_outcome.fa_remediation_outcome_tenant_isolation",
        "FA_DRIFT_EXPRESSION       fa_remediation_outcome.fa_remediation_outcome_tenant_fail_closed",
    ]


# ---------------------------------------------------------------------------
# FG-OFFER-A-RLS-001 — Offer A tables adopted and protected by 0212
# ---------------------------------------------------------------------------

import re as _re  # noqa: E402

_OFFER_A = check_core_rls.OFFER_A_REPAIR_MIGRATION


def test_offer_a_registry_is_exactly_the_eleven_tables_0212_adopts():
    sql = (check_core_rls.MIGRATIONS_DIR / _OFFER_A).read_text(encoding="utf-8")
    created = set(_re.findall(r"CREATE TABLE IF NOT EXISTS (\w+)", sql))
    assert created == set(check_core_rls.OFFER_A_REPAIRED_TABLES)
    assert len(created) == 11
    first = check_core_rls.first_created_in(check_core_rls.MIGRATIONS_DIR)
    assert {first[t] for t in created} == {"0212"}  # no earlier migration made them


def test_offer_a_omitted_migration_is_caught(tmp_path):
    failures = check_core_rls.fail_open_policy_failures(
        _history(tmp_path, without={_OFFER_A})
    )
    by_code: dict[str, set[str]] = {}
    for f in failures:
        by_code.setdefault(f.split()[0], set()).add(f.split()[1].rstrip(":"))
    expected = set(check_core_rls.OFFER_A_REPAIRED_TABLES)
    assert by_code["OFFER_A_NOT_ADOPTED"] == expected
    assert by_code["OFFER_A_NOT_ENABLED"] == expected
    assert by_code["OFFER_A_NOT_FORCED"] == expected
    assert by_code["FAIL_CLOSED_POLICY_SET"] == expected


def test_offer_a_table_omitted_from_the_migration_is_caught(tmp_path):
    d = _history(tmp_path)
    p = d / _OFFER_A
    sql = p.read_text(encoding="utf-8")
    start = sql.index("-- portal_acknowledgements (ORM-only")
    end = sql.index("\n-- risk_acceptance_control_links (ORM-only", start)
    p.write_text(sql[:start] + sql[end:])
    failures = check_core_rls.fail_open_policy_failures(d)
    assert {f.split()[1].rstrip(":") for f in failures} == {"portal_acknowledgements"}
    assert _codes(failures) == {
        "OFFER_A_NOT_ADOPTED",
        "OFFER_A_NOT_ENABLED",
        "OFFER_A_NOT_FORCED",
        "FAIL_CLOSED_POLICY_SET",
    }


@pytest.mark.parametrize(
    "extra, expected",
    [
        (
            "ALTER TABLE control_registry DISABLE ROW LEVEL SECURITY;\n",
            ["OFFER_A_NOT_ENABLED       control_registry"],
        ),
        (
            "ALTER TABLE control_registry NO FORCE ROW LEVEL SECURITY;\n",
            ["OFFER_A_NOT_FORCED        control_registry"],
        ),
    ],
)
def test_offer_a_later_disable_or_no_force_is_caught(tmp_path, extra, expected):
    failures = check_core_rls.fail_open_policy_failures(_history(tmp_path, extra=extra))
    assert failures == expected


def test_offer_a_dropped_restrictive_guard_is_caught(tmp_path):
    extra = (
        "DROP POLICY risk_governance_reports_tenant_fail_closed"
        " ON risk_governance_reports;\n"
    )
    failures = check_core_rls.fail_open_policy_failures(_history(tmp_path, extra=extra))
    assert _codes(failures) == {"FAIL_CLOSED_POLICY_SET"}


@pytest.mark.parametrize(
    "using, codes",
    [
        # empty-context wildcard
        (
            "tenant_id = current_setting('app.tenant_id', true)"
            " OR current_setting('app.tenant_id', true) = ''",
            {"EMPTY_CONTEXT_WILDCARD", "OFFER_A_EXPRESSION"},
        ),
        # unconditional
        ("true", {"OFFER_A_EXPRESSION"}),
        # wrong tenant setting
        (
            "NULLIF(btrim(current_setting('app.current_tenant_id', true)), '') IS NOT NULL"
            " AND tenant_id = current_setting('app.current_tenant_id', true)",
            {"OFFER_A_EXPRESSION"},
        ),
    ],
)
def test_offer_a_weakened_permissive_policy_is_caught(tmp_path, using, codes):
    extra = (
        "DROP POLICY IF EXISTS ga_asset_candidates_tenant_isolation ON ga_asset_candidates;\n"
        "CREATE POLICY ga_asset_candidates_tenant_isolation ON ga_asset_candidates\n"
        "    AS PERMISSIVE FOR ALL TO PUBLIC\n"
        f"    USING ({using})\n"
        f"    WITH CHECK ({using});\n"
    )
    failures = check_core_rls.fail_open_policy_failures(_history(tmp_path, extra=extra))
    assert codes <= _codes(failures), failures
    assert {f.split()[1].split(".")[0] for f in failures} == {"ga_asset_candidates"}


def test_offer_a_removed_tenant_comparison_is_caught(tmp_path):
    d = _history(tmp_path)
    p = d / _OFFER_A
    sql = p.read_text(encoding="utf-8")
    start = sql.index("-- control_reviews (ORM-only")
    end = sql.index("\n-- ga_asset_candidates (ORM-only", start)
    block = sql[start:end].replace(
        "\n        AND tenant_id = current_setting('app.tenant_id', true)", ""
    )
    p.write_text(sql[:start] + block + sql[end:])
    failures = check_core_rls.fail_open_policy_failures(d)
    assert failures == [
        "OFFER_A_EXPRESSION        control_reviews.control_reviews_tenant_isolation",
        "OFFER_A_EXPRESSION        control_reviews.control_reviews_tenant_fail_closed",
    ]


def test_offer_a_missing_with_check_is_caught(tmp_path):
    extra = (
        "DROP POLICY IF EXISTS control_audits_tenant_fail_closed ON control_audits;\n"
        "CREATE POLICY control_audits_tenant_fail_closed ON control_audits\n"
        "    AS RESTRICTIVE FOR ALL TO PUBLIC\n"
        "    USING (tenant_id IS NOT NULL"
        " AND NULLIF(btrim(current_setting('app.tenant_id', true)), '') IS NOT NULL"
        " AND tenant_id = current_setting('app.tenant_id', true));\n"
    )
    failures = check_core_rls.fail_open_policy_failures(_history(tmp_path, extra=extra))
    assert (
        "FAIL_CLOSED_NO_WITH_CHECK  control_audits.control_audits_tenant_fail_closed"
        in failures
    )


# ─────────────────────────────────────────────────────────────────────────────
# FG-RISK-ACCEPTANCE-RLS-001 (migration 0213)
# ─────────────────────────────────────────────────────────────────────────────

_RA_MIG = check_core_rls.RISK_ACCEPTANCE_REPAIR_MIGRATION
_RA_TABLES = set(check_core_rls.RISK_ACCEPTANCE_REPAIRED_TABLES)


def _ra_block(sql: str, table: str) -> tuple[int, int]:
    start = sql.index(f"-- {table} (ORM-only")
    nxt = sql.find("\n-- ", start + 1)
    return start, (
        nxt if nxt != -1 else sql.index("\nSET LOCAL lock_timeout TO DEFAULT")
    )


def _ra_edit(tmp_path, table: str, old: str, new: str, *, policy: str | None = None):
    d = _history(tmp_path)
    p = d / _RA_MIG
    sql = p.read_text(encoding="utf-8")
    start, end = _ra_block(sql, table)
    if policy is not None:  # confine the edit to one policy statement
        start = sql.index(f"CREATE POLICY {table}_{policy}", start)
        end = sql.index(");\n", sql.index("WITH CHECK", start)) + 3
    block = sql[start:end]
    assert old in block, (table, old)
    p.write_text(sql[:start] + block.replace(old, new) + sql[end:])
    return check_core_rls.fail_open_policy_failures(d)


def test_risk_acceptance_registry_is_exactly_the_seven_tables_0213_adopts():
    sql = (check_core_rls.MIGRATIONS_DIR / _RA_MIG).read_text(encoding="utf-8")
    created = set(_re.findall(r"CREATE TABLE IF NOT EXISTS (\w+)", sql))
    assert created == _RA_TABLES and len(created) == 7
    first = check_core_rls.first_created_in(check_core_rls.MIGRATIONS_DIR)
    assert {first[t] for t in created} == {"0213"}  # no earlier migration made them
    # parents are created before the policies that consult them
    order = [m.group(1) for m in _re.finditer(r"CREATE TABLE IF NOT EXISTS (\w+)", sql)]
    for table, (
        _,
        _,
        parents,
    ) in check_core_rls.RISK_ACCEPTANCE_REPAIRED_TABLES.items():
        for rel in parents:
            if rel in order:
                assert order.index(rel) < order.index(table), (table, rel)


def test_risk_acceptance_omitted_migration_is_caught(tmp_path):
    failures = check_core_rls.fail_open_policy_failures(
        _history(tmp_path, without={_RA_MIG})
    )
    by_code: dict[str, set[str]] = {}
    for f in failures:
        by_code.setdefault(f.split()[0], set()).add(f.split()[1].rstrip(":"))
    assert by_code["RISK_ACCEPTANCE_NOT_ADOPTED"] == _RA_TABLES
    assert by_code["RISK_ACCEPTANCE_NOT_ENABLED"] == _RA_TABLES
    assert by_code["RISK_ACCEPTANCE_NOT_FORCED"] == _RA_TABLES
    assert by_code["FAIL_CLOSED_POLICY_SET"] == _RA_TABLES


@pytest.mark.parametrize("table", sorted(_RA_TABLES))
def test_risk_acceptance_table_omitted_from_the_migration_is_caught(tmp_path, table):
    d = _history(tmp_path)
    p = d / _RA_MIG
    sql = p.read_text(encoding="utf-8")
    start, end = _ra_block(sql, table)
    p.write_text(sql[:start] + sql[end:])
    failures = check_core_rls.fail_open_policy_failures(d)
    assert {f.split()[1].rstrip(":").split(".")[0] for f in failures} >= {table}
    assert "RISK_ACCEPTANCE_NOT_ADOPTED" in _codes(failures)


@pytest.mark.parametrize("table", sorted(_RA_TABLES))
@pytest.mark.parametrize(
    "statement, code",
    [
        ("DISABLE ROW LEVEL SECURITY", "RISK_ACCEPTANCE_NOT_ENABLED"),
        ("NO FORCE ROW LEVEL SECURITY", "RISK_ACCEPTANCE_NOT_FORCED"),
    ],
)
def test_risk_acceptance_later_disable_or_no_force_is_caught(
    tmp_path, table, statement, code
):
    extra = f"ALTER TABLE {table} {statement};\n"
    failures = check_core_rls.fail_open_policy_failures(_history(tmp_path, extra=extra))
    assert failures == [f"{code:<25} {table}"]


@pytest.mark.parametrize("table", sorted(_RA_TABLES))
@pytest.mark.parametrize("policy", ["tenant_isolation", "tenant_fail_closed"])
def test_risk_acceptance_dropped_policy_is_caught(tmp_path, table, policy):
    extra = f"DROP POLICY {table}_{policy} ON {table};\n"
    failures = check_core_rls.fail_open_policy_failures(_history(tmp_path, extra=extra))
    # dropping the guard of a parent-checked table also loses its parent check
    assert "FAIL_CLOSED_POLICY_SET" in _codes(failures)
    assert _codes(failures) <= {
        "FAIL_CLOSED_POLICY_SET",
        "RISK_ACCEPTANCE_FK_UNCHECKED",
    }
    assert {f.split()[1].rstrip(":") for f in failures} == {table}


@pytest.mark.parametrize("table", sorted(_RA_TABLES))
@pytest.mark.parametrize(
    "old, new",
    [
        # tenant equality replaced by unconditional access
        ("AND tenant_id = current_setting('app.tenant_id', true)", "AND true"),
        # non-blank context guard removed
        (
            "AND NULLIF(btrim(current_setting('app.tenant_id', true)), '') IS NOT NULL",
            "",
        ),
        # wrong tenant setting
        ("current_setting('app.tenant_id', true)", "current_setting('app.tid', true)"),
    ],
    ids=["unconditional", "no-nonblank-guard", "wrong-setting"],
)
def test_risk_acceptance_weakened_expression_is_caught(tmp_path, table, old, new):
    failures = _ra_edit(tmp_path, table, old, new)
    assert failures, (table, old)
    assert {f.split()[1].split(".")[0] for f in failures} == {table}


@pytest.mark.parametrize("table", sorted(_RA_TABLES))
def test_risk_acceptance_missing_with_check_is_caught(tmp_path, table):
    d = _history(tmp_path)
    p = d / _RA_MIG
    sql = p.read_text(encoding="utf-8")
    start = sql.index(f"CREATE POLICY {table}_tenant_fail_closed")
    wc = sql.index("    WITH CHECK (", start)
    end = sql.index(");\n", wc) + 3
    p.write_text(sql[:wc].rstrip("\n") + ";\n" + sql[end:])
    failures = check_core_rls.fail_open_policy_failures(d)
    assert f"FAIL_CLOSED_NO_WITH_CHECK  {table}.{table}_tenant_fail_closed" in failures


@pytest.mark.parametrize(
    "table, rel",
    [
        (t, rel)
        for t, (_, _, parents) in sorted(
            check_core_rls.RISK_ACCEPTANCE_REPAIRED_TABLES.items()
        )
        for rel in parents
    ],
)
def test_risk_acceptance_removed_parent_check_is_caught(tmp_path, table, rel):
    """A restrictive WITH CHECK that no longer consults the parent lets a
    tenant attach its rows to a foreign or missing risk acceptance, approval,
    engagement or finding."""
    failures = _ra_edit(
        tmp_path, table, f"FROM {rel} ", "FROM pg_class ", policy="tenant_fail_closed"
    )
    assert failures == [
        f"RISK_ACCEPTANCE_FK_UNCHECKED {table}: WITH CHECK does not verify"
        f" the {rel} row belongs to the tenant"
    ]


@pytest.mark.parametrize(
    "table, rel",
    [
        (t, rel)
        for t, (_, _, parents) in sorted(
            check_core_rls.RISK_ACCEPTANCE_REPAIRED_TABLES.items()
        )
        for rel in parents
    ],
)
def test_risk_acceptance_unbound_parent_tenant_is_caught(tmp_path, table, rel):
    """Consulting the parent without binding it to the row's tenant leaves
    the parent check resting on the parent table's own RLS alone."""
    sql = (check_core_rls.MIGRATIONS_DIR / _RA_MIG).read_text(encoding="utf-8")
    start = sql.index(f"CREATE POLICY {table}_tenant_fail_closed")
    alias = re.search(rf"FROM {rel} (\w+)", sql[start:]).group(1)
    failures = _ra_edit(
        tmp_path,
        table,
        f"{alias}.tenant_id = {table}.tenant_id",
        "true",
        policy="tenant_fail_closed",
    )
    assert failures == [
        f"RISK_ACCEPTANCE_FK_UNCHECKED {table}: WITH CHECK does not verify"
        f" the {rel} row belongs to the tenant"
    ]


def test_risk_acceptance_added_unconditional_permissive_policy_is_caught(tmp_path):
    extra = (
        "CREATE POLICY syn_wide_open ON risk_acceptances"
        " AS PERMISSIVE FOR ALL USING (true) WITH CHECK (true);\n"
    )
    failures = check_core_rls.fail_open_policy_failures(_history(tmp_path, extra=extra))
    assert "FAIL_CLOSED_POLICY_SET" in _codes(failures)


# ── FG-C1-IDENTITY-WORKER-RESTRICTED-ROLE-001: role-bound policy registry ──
_WORKER_MIGRATION = check_core_rls.IDENTITY_WORKER_MIGRATION


def test_role_bound_registry_passes_on_actual_migrations():
    assert (
        check_core_rls.role_bound_policy_failures(check_core_rls.MIGRATIONS_DIR) == []
    )


def test_role_bound_registry_names_exactly_the_0218_worker_policies():
    assert set(check_core_rls.ROLE_BOUND_POLICIES) == {
        ("identity_projection_outbox", "identity_projection_outbox_worker_select"),
        ("identity_projection_outbox", "identity_projection_outbox_worker_update"),
    }
    for body in check_core_rls.ROLE_BOUND_POLICIES.values():
        assert "fg_identity_worker" in body
        assert "insert" not in body and "delete" not in body and " all " not in body


def test_unregistered_role_bound_policy_fails(tmp_path):
    extra = (
        "CREATE POLICY tenant_users_backdoor ON tenant_users\n"
        "    AS PERMISSIVE FOR SELECT USING (current_user = 'fg_app');\n"
    )
    failures = check_core_rls.role_bound_policy_failures(
        _history(tmp_path, extra=extra)
    )
    assert _codes(failures) == {"ROLE_BOUND_UNREGISTERED"}


@pytest.mark.parametrize("fn", ["session_user", "CURRENT_ROLE"])
def test_other_session_identity_functions_are_also_role_bound(tmp_path, fn):
    extra = (
        f"CREATE POLICY tenant_users_backdoor ON tenant_users\n"
        f"    FOR SELECT USING ({fn} = 'fg_identity_worker');\n"
    )
    failures = check_core_rls.role_bound_policy_failures(
        _history(tmp_path, extra=extra)
    )
    assert _codes(failures) == {"ROLE_BOUND_UNREGISTERED"}


def test_widened_worker_policy_fails(tmp_path):
    extra = (
        "DROP POLICY IF EXISTS identity_projection_outbox_worker_update"
        " ON identity_projection_outbox;\n"
        "CREATE POLICY identity_projection_outbox_worker_update"
        " ON identity_projection_outbox\n"
        "    AS PERMISSIVE FOR ALL USING (current_user = 'fg_identity_worker')"
        " WITH CHECK (current_user = 'fg_identity_worker');\n"
    )
    failures = check_core_rls.role_bound_policy_failures(
        _history(tmp_path, extra=extra)
    )
    assert _codes(failures) == {"ROLE_BOUND_ALTERED"}


def test_dropped_worker_policy_is_reported_missing(tmp_path):
    extra = (
        "DROP POLICY IF EXISTS identity_projection_outbox_worker_select"
        " ON identity_projection_outbox;\n"
    )
    failures = check_core_rls.role_bound_policy_failures(
        _history(tmp_path, extra=extra)
    )
    assert _codes(failures) == {"ROLE_BOUND_MISSING"}


def test_history_before_0218_has_no_role_bound_policies(tmp_path):
    d = _history(tmp_path, without={_WORKER_MIGRATION})
    assert check_core_rls.role_bound_policy_failures(d) == []


def test_worker_policies_are_not_fail_open_patterns():
    final = check_core_rls.final_policies(check_core_rls.MIGRATIONS_DIR)
    for key in check_core_rls.ROLE_BOUND_POLICIES:
        fname, body = final[key]
        assert fname == _WORKER_MIGRATION
        for pattern in check_core_rls._FAIL_OPEN_PATTERNS.values():
            assert not pattern.search(body)


# Phase 7D review: further role-keyed forms and ALTER POLICY must fail closed.
@pytest.mark.parametrize(
    "predicate",
    [
        "user = 'fg_identity_worker'",
        "pg_has_role('fg_app', 'MEMBER')",
        "getpgusername() = 'fg_identity_worker'",
        "current_setting('role') = 'fg_identity_worker'",
        "current_setting('session_authorization') = 'fg_identity_worker'",
    ],
)
def test_every_session_identity_form_is_role_bound(tmp_path, predicate):
    extra = (
        "CREATE POLICY tenant_users_backdoor ON tenant_users\n"
        f"    AS PERMISSIVE FOR SELECT USING ({predicate});\n"
    )
    failures = check_core_rls.role_bound_policy_failures(
        _history(tmp_path, extra=extra)
    )
    assert _codes(failures) == {"ROLE_BOUND_UNREGISTERED"}


def test_policy_targeted_at_a_named_role_is_role_bound(tmp_path):
    extra = (
        "CREATE POLICY tenant_users_worker ON tenant_users\n"
        "    AS PERMISSIVE FOR SELECT TO fg_identity_worker"
        " USING (tenant_id IS NOT NULL);\n"
    )
    failures = check_core_rls.role_bound_policy_failures(
        _history(tmp_path, extra=extra)
    )
    assert _codes(failures) == {"ROLE_BOUND_UNREGISTERED"}


def test_to_public_policies_are_not_role_bound():
    assert not check_core_rls._is_role_bound(
        "AS PERMISSIVE FOR ALL TO PUBLIC USING (tenant_id = "
        "current_setting('app.tenant_id', true))"
    )


@pytest.mark.parametrize(
    "clause",
    [
        "identity_projection_outbox_worker_select ON identity_projection_outbox"
        " USING (current_user IS NOT NULL)",
        "identity_projection_outbox_worker_update ON identity_projection_outbox"
        " TO fg_app",
        "identity_projection_outbox_worker_select ON identity_projection_outbox"
        " RENAME TO retired",
        "identity_projection_outbox_tenant_isolation ON identity_projection_outbox"
        " RENAME TO identity_projection_outbox_worker_select",
    ],
)
def test_alter_policy_on_registered_worker_policy_fails(tmp_path, clause):
    failures = check_core_rls.role_bound_policy_failures(
        _history(tmp_path, extra=f"ALTER POLICY {clause};\n")
    )
    assert "ROLE_BOUND_ALTERED" in _codes(failures)


def test_alter_policy_adding_role_predicate_fails(tmp_path):
    extra = (
        "ALTER POLICY tenant_users_tenant_isolation ON tenant_users\n"
        "    USING (current_user = 'fg_app');\n"
    )
    failures = check_core_rls.role_bound_policy_failures(
        _history(tmp_path, extra=extra)
    )
    assert _codes(failures) == {"ROLE_BOUND_UNREGISTERED"}


def test_registered_worker_policy_replaced_without_role_predicate_fails(tmp_path):
    extra = (
        "DROP POLICY IF EXISTS identity_projection_outbox_worker_select"
        " ON identity_projection_outbox;\n"
        "CREATE POLICY identity_projection_outbox_worker_select"
        " ON identity_projection_outbox\n"
        "    AS PERMISSIVE FOR SELECT USING (tenant_id IS NOT NULL);\n"
    )
    failures = check_core_rls.role_bound_policy_failures(
        _history(tmp_path, extra=extra)
    )
    assert _codes(failures) == {"ROLE_BOUND_ALTERED"}
