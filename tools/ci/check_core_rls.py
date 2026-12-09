"""CI check: every table with a tenant_id column must have RLS coverage.

fa_* tables that existed when the 0094/0095 catalog loops ran are covered by
those loops. Every fa_* table created by a later migration must state its RLS
explicitly, because the loops never see it on an incrementally upgraded
database (FG-FA-RLS-DRIFT-001).
Agent-phase2 tables are validated by check_agent_phase2_rls.py.
Connector tables are validated by check_connectors_rls.py.

This check validates all remaining non-FA tables with tenant_id have:
  1. ALTER TABLE <table> ENABLE ROW LEVEL SECURITY; (in any migration)
  2. CREATE POLICY <table>_tenant_isolation ON <table> (in any migration)

and, for every table including fa_* (FG-RLS-FAIL-CLOSED-001), that no final
CREATE POLICY definition grants access on a missing or empty tenant context
or unconditionally, and that the tables repaired by migration 0210 keep their
fail-closed permissive + restrictive policy pair with WITH CHECK.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
MIGRATIONS_DIR = REPO / "migrations" / "postgres"

_CREATE_TABLE_RE = re.compile(
    r"CREATE TABLE\s+(?:IF NOT EXISTS\s+)?(\w+)\s*\(([^;]+?)\);",
    re.DOTALL | re.IGNORECASE,
)
_RLS_ENABLE_RE = re.compile(
    r"ALTER TABLE\s+(?:IF EXISTS\s+)?(\w+)\s+ENABLE ROW LEVEL SECURITY",
    re.IGNORECASE,
)
_RLS_POLICY_RE = re.compile(
    r"CREATE POLICY\s+(\w+)_tenant_isolation\s+ON\s+\1",
    re.IGNORECASE,
)
_RLS_DISABLE_RE = re.compile(
    r"ALTER TABLE\s+(?:IF EXISTS\s+)?(\w+)\s+DISABLE ROW LEVEL SECURITY",
    re.IGNORECASE,
)
_WRONG_GUC_RE = re.compile(
    r"app\.current_tenant_id",
    re.IGNORECASE,
)
_SQL_LINE_COMMENT_RE = re.compile(r"--[^\n]*")

# Migration files known to contain app.current_tenant_id in policy USING clauses —
# all fixed at runtime by migration 0111. Exempt from the GUC regression check.
_LEGACY_GUC_PATCHED_MIGRATIONS: frozenset[str] = frozenset(
    {
        "0093_fa_engagement_audit_events_replay_repair.sql",
        "0094_fa_rls_replay_repair.sql",
        "0095_fa_rls_all_tables_replay_repair.sql",
        "0096_fa_quarantined_scans_replay_repair.sql",
        "0097_fa_orm_substrate_replay_repair.sql",
        "0105_fa_evidence_provenance.sql",
        "0107_evidence_report_link_authority.sql",
        "0108_trust_intelligence_authority.sql",
        "0109_auditor_proof_authority.sql",
    }
)
_DROP_POLICY_RE = re.compile(
    r"DROP POLICY\s+(?:IF EXISTS\s+)?(\w+_tenant_isolation)\s+ON\s+(\w+)",
    re.IGNORECASE,
)

# Tables that use non-standard policy names (e.g., abbreviated aliases or
# append-only multi-policy patterns). Each entry is validated manually and
# confirmed to have tenant-scoped access control via alternative policy names.
_NONSTANDARD_POLICY_TABLES: frozenset[str] = frozenset(
    {
        # 0027_control_plane_v2.sql: cp_commands_tenant_isolation ON control_plane_commands
        "control_plane_commands",
        # 0027_control_plane_v2.sql: cp_event_ledger_tenant_isolation ON control_plane_event_ledger
        "control_plane_event_ledger",
        # 0027_control_plane_v2.sql: cp_heartbeats_tenant_isolation ON control_plane_heartbeats
        "control_plane_heartbeats",
        # 0081_portal_grant_audit_append_only.sql: portal_grant_audit_select +
        # portal_grant_audit_insert (append-only; tenant scope via portal_grants FK)
        "portal_grant_audit_events",
        # 0027: control_plane_command_receipts — no tenant_id col; tenant scope via
        # the parent command (0210: cp_receipts_via_commands_isolation joins
        # control_plane_commands on command_id under the bound tenant)
        "control_plane_command_receipts",
    }
)

# Prefixes whose tables are covered by dedicated dynamic migrations or
# dedicated CI checks — exclude from this check to avoid double-reporting.
_DYNAMIC_PREFIXES: tuple[str, ...] = ("fa_",)
# A catalog loop only covers fa_* tables that exist when it runs (0094/0095:
# ENABLE + FORCE; 0111: policy), so on an incrementally upgraded database
# (production) an fa_* table created later gets nothing from them. Static
# migration order cannot tell which tables existed then (the ORM created many
# before their CREATE TABLE IF NOT EXISTS migration), so tables created up to
# the FG-FA-RLS-DRIFT-001 repair are classified by the PostgreSQL census in
# tests/test_fa_rls_drift_postgres.py (incremental replay) and by
# FA_DRIFT_REPAIRED_TABLES. Every fa_* table first created by a migration from
# this version on must state ENABLE ROW LEVEL SECURITY and its
# <table>_tenant_isolation policy explicitly.
_FA_EXPLICIT_RLS_FROM = "0212"

# Tables covered by check_agent_phase2_rls.py (0024/0025 migrations).
_AGENT_PHASE2_TABLES: frozenset[str] = frozenset(
    {
        "agent_device_identities",
        "agent_commands",
        "agent_policy_bundles",
        "agent_log_anchors",
        "agent_quarantine_events",
        "agent_update_rollouts",
        "agent_rate_budget_counters",
    }
)

# Tables covered by check_connectors_rls.py (0026 migration).
_CONNECTOR_TABLES: frozenset[str] = frozenset(
    {
        "connectors_tenant_state",
        "connectors_credentials",
        "connectors_audit_ledger",
        "connectors_idempotency",
    }
)

# Platform-level identity tables where tenant_id is the PRIMARY KEY (the
# identity itself), not a foreign-key scope column.  RLS on these tables is
# not just unnecessary — it would be circular: filtering the tenant registry
# by app.tenant_id would prevent platform operations from seeing all tenants.
# Added in R7 (migration 0156_canonical_tenants.sql).
_PLATFORM_IDENTITY_TABLES: frozenset[str] = frozenset(
    {
        # tenants: the authoritative tenant registry.  tenant_id IS the PK.
        "tenants",
        # tenant_lifecycle_transitions: platform audit trail for state changes.
        # tenant_id is a FK to tenants (the entity being transitioned), not a
        # per-request scope boundary.  RLS would prevent platform ops from
        # reading the full audit trail across tenants.
        "tenant_lifecycle_transitions",
    }
)


# FG-RLS-FAIL-CLOSED-001 — fail-open tenant policy guard (all tables, incl. fa_*).
#
# Computes the final definition of every policy created by a plain
# CREATE POLICY statement (migration order, DROP POLICY honoured) and rejects
# definitions that grant access on a missing or empty tenant context or
# unconditionally. Policies created by dynamic SQL inside DO blocks are not
# visible here. The semantic catalog guard in
# tests/test_rls_fail_closed_postgres.py evaluates every policy on a migrated
# PostgreSQL database instead.
_POLICY_CREATE_RE = re.compile(
    r"CREATE\s+POLICY\s+(\w+)\s+ON\s+(?:public\.)?(\w+)\b(.*?);",
    re.IGNORECASE | re.DOTALL,
)
_POLICY_DROP_RE = re.compile(
    r"DROP\s+POLICY\s+(?:IF\s+EXISTS\s+)?(\w+)\s+ON\s+(?:public\.)?(\w+)",
    re.IGNORECASE,
)
_CTX = r"current_setting\(\s*'app\.tenant_id'\s*(?:,\s*true\s*)?\)"
_FAIL_OPEN_PATTERNS: dict[str, re.Pattern[str]] = {
    # ... OR current_setting('app.tenant_id', true) = ''   (reused pooled connection)
    "EMPTY_CONTEXT_WILDCARD": re.compile(_CTX + r"\s*=\s*''", re.IGNORECASE),
    # ... OR current_setting('app.tenant_id', true) IS NULL (context never set)
    "MISSING_CONTEXT_WILDCARD": re.compile(_CTX + r"\s+IS\s+NULL", re.IGNORECASE),
    # COALESCE(current_setting(...), <default>) turns a missing context into a value
    "COALESCE_CONTEXT_DEFAULT": re.compile(
        r"COALESCE\s*\(\s*(?:NULLIF\s*\(\s*)?" + _CTX, re.IGNORECASE
    ),
    "UNCONDITIONAL_POLICY": re.compile(
        r"\b(?:USING|WITH\s+CHECK)\s*\(\s*true\s*\)", re.IGNORECASE
    ),
}
# Final policies allowed to match a pattern above. Each entry must name its
# reason; the set is empty after migration 0210 and should stay that way.
_FAIL_OPEN_ACKNOWLEDGED: dict[tuple[str, str], str] = {}

# FG-C1-IDENTITY-WORKER-RESTRICTED-ROLE-001 (C1-GAP-0035) — role-bound policies.
# A policy keyed on the session identity (current_user / session_user /
# current_role) grants a named role access without a tenant context, which the
# semantic catalog guard cannot see (it evaluates predicates as the superuser).
# Every such policy must therefore be registered here with its exact
# (whitespace-normalised, case-insensitive) body. Migration 0218 adds the only
# two: the identity projection worker drains the outbox for every tenant, and
# column-level grants (scripts/postgres/provision_identity_worker_role.sql)
# keep the tenant, subject and role columns immutable. "Role-bound" covers
# every identity form (USER is CURRENT_USER; pg_has_role / getpgusername /
# current_setting('role') key on the session too) and any TO <role> target
# other than PUBLIC. Registered policies may not be touched by ALTER POLICY.
_ROLE_IDENTITY_RE = re.compile(
    r"\b(?:current_user|session_user|current_role|user|getpgusername|pg_has_role)\b"
    r"|current_setting\s*\(\s*'(?:role|session_authorization)'",
    re.IGNORECASE,
)
_POLICY_ROLE_TARGET_RE = re.compile(r"\bTO\s+(?!PUBLIC\b)\"?\w+", re.IGNORECASE)
_POLICY_ALTER_RE = re.compile(
    r"ALTER\s+POLICY\s+(\w+)\s+ON\s+(?:public\.)?(\w+)\b(.*?);",
    re.IGNORECASE | re.DOTALL,
)
_POLICY_RENAME_RE = re.compile(r"\bRENAME\s+TO\s+(\w+)", re.IGNORECASE)
IDENTITY_WORKER_MIGRATION = "0218_identity_worker_outbox_access.sql"
ROLE_BOUND_POLICIES: dict[tuple[str, str], str] = {
    (
        "identity_projection_outbox",
        "identity_projection_outbox_worker_select",
    ): "as permissive for select using (current_user = 'fg_identity_worker')",
    (
        "identity_projection_outbox",
        "identity_projection_outbox_worker_update",
    ): (
        "as permissive for update using (current_user = 'fg_identity_worker')"
        " with check (current_user = 'fg_identity_worker')"
    ),
}


def _normalise_policy_body(body: str) -> str:
    return " ".join(body.split()).lower()


def _is_role_bound(body: str) -> bool:
    clause = re.split(r"\b(?:USING|WITH\s+CHECK)\b", body, maxsplit=1, flags=re.I)[0]
    return bool(_ROLE_IDENTITY_RE.search(body) or _POLICY_ROLE_TARGET_RE.search(clause))


def role_bound_policy_failures(migrations_dir: Path) -> list[str]:
    """Unregistered or altered role-bound policies, and registered ones missing."""
    final = final_policies(migrations_dir)
    failures: list[str] = []
    for (table, policy), (fname, body) in sorted(final.items()):
        expected = ROLE_BOUND_POLICIES.get((table, policy))
        if expected is None:
            if _is_role_bound(body):
                failures.append(
                    f"ROLE_BOUND_UNREGISTERED    {table}.{policy} ({fname})"
                )
        elif _normalise_policy_body(body) != expected:
            failures.append(f"ROLE_BOUND_ALTERED         {table}.{policy} ({fname})")
    for p in sorted(migrations_dir.glob("*.sql")):
        sql = _SQL_LINE_COMMENT_RE.sub("", p.read_text(encoding="utf-8"))
        for m in _POLICY_ALTER_RE.finditer(sql):
            table, policy, body = m.group(2).lower(), m.group(1).lower(), m.group(3)
            rename = _POLICY_RENAME_RE.search(body)
            renamed_to = (table, rename.group(1).lower()) if rename else None
            if (table, policy) in ROLE_BOUND_POLICIES or (
                renamed_to in ROLE_BOUND_POLICIES
            ):
                failures.append(
                    f"ROLE_BOUND_ALTERED         {table}.{policy} ({p.name})"
                )
            elif not rename and _is_role_bound(body):
                failures.append(
                    f"ROLE_BOUND_UNREGISTERED    {table}.{policy} ({p.name})"
                )
    if (migrations_dir / IDENTITY_WORKER_MIGRATION).exists():
        for table, policy in sorted(ROLE_BOUND_POLICIES):
            if (table, policy) not in final:
                failures.append(f"ROLE_BOUND_MISSING         {table}.{policy}")
    return failures


# Tables repaired by 0210: the final state must be exactly the corrected
# permissive policy plus the <table>_tenant_fail_closed RESTRICTIVE guard,
# both with WITH CHECK. tests/test_rls_fail_closed_postgres.py proves the
# runtime behaviour of the same set.
FAIL_CLOSED_POLICY_TABLES: dict[str, str] = {
    "control_plane_commands": "cp_commands_tenant_isolation",
    "control_plane_event_ledger": "cp_event_ledger_tenant_isolation",
    "control_plane_heartbeats": "cp_heartbeats_tenant_isolation",
    "control_plane_command_receipts": "cp_receipts_via_commands_isolation",
    "fa_governance_learning_records": "fa_glr_tenant_isolation",
    "fa_governance_learning_aggregates": "fa_gla_tenant_isolation",
    "fa_governance_recommendation_history": "fa_grh_tenant_isolation",
    "fa_governance_recommendation_outcomes": "fa_gro_tenant_isolation",
    "fa_governance_accuracy_aggregates": "fa_gaa_tenant_isolation",
    "fa_governance_playbooks": "fa_gpb_tenant_isolation",
    "fa_governance_optimization_decisions": "fa_god_tenant_isolation",
    "fa_governance_optimization_aggregates": "fa_goa_tenant_isolation",
    "fa_governance_optimization_snapshots": "fa_gos_tenant_isolation",
}

# FG-FA-RLS-DRIFT-001 — the 31 fa_* tables that production showed without RLS
# (FG-PRODUCTION-RLS-PROOF-001): created after the 0094/0095 loops, so an
# incrementally upgraded database never protected them. Migration 0211 states
# their protection explicitly. table -> (creating migration, ownership, the
# relations the restrictive guard's WITH CHECK must consult). Every one has a
# direct, NOT NULL tenant_id. Required final state: ENABLE + FORCE RLS and
# exactly <table>_tenant_isolation (PERMISSIVE) + <table>_tenant_fail_closed
# (RESTRICTIVE), both with WITH CHECK. "direct+fk" tables reference other
# tenant-owned rows (by foreign keys, which PostgreSQL checks without RLS, on
# at least one construction path), so the guard must also verify that the
# referenced rows belong to the row's tenant. Runtime proof:
# tests/test_fa_rls_drift_postgres.py, tests/test_fa_rls_drift_runtime_postgres.py.
FA_DRIFT_REPAIR_MIGRATION = "0211_fa_rls_drift_tenant_isolation.sql"
_FA_DIRECT: tuple[str, ...] = ()
FA_DRIFT_REPAIRED_TABLES: dict[str, tuple[str, str, tuple[str, ...]]] = {
    "fa_evidence": ("0123", "direct", _FA_DIRECT),
    "fa_evidence_audit_events": ("0123", "direct", _FA_DIRECT),
    "fa_evidence_ownership": ("0123", "direct", _FA_DIRECT),
    "fa_evidence_relationships": ("0123", "direct", _FA_DIRECT),
    "fa_evidence_trust_events": ("0123", "direct", _FA_DIRECT),
    "fa_evidence_control_links": ("0129", "direct", _FA_DIRECT),
    "fa_evidence_risk_links": ("0129", "direct", _FA_DIRECT),
    "fa_verifications": ("0129", "direct", _FA_DIRECT),
    "fa_verification_requests": ("0130", "direct", _FA_DIRECT),
    "fa_verification_request_audits": ("0130", "direct", _FA_DIRECT),
    "fa_verification_results": ("0130", "direct", _FA_DIRECT),
    "fa_evidence_freshness_records": ("0131", "direct", _FA_DIRECT),
    "fa_freshness_exceptions": ("0131", "direct", _FA_DIRECT),
    "fa_freshness_policies": ("0131", "direct", _FA_DIRECT),
    "fa_freshness_daily_snapshots": ("0132", "direct", _FA_DIRECT),
    "fa_freshness_score_snapshots": ("0132", "direct", _FA_DIRECT),
    "fa_freshness_trend_snapshots": ("0132", "direct", _FA_DIRECT),
    "fa_control_effectiveness": ("0133", "direct", _FA_DIRECT),
    "fa_control_effectiveness_history": ("0133", "direct", _FA_DIRECT),
    "fa_control_ranking": ("0134", "direct", _FA_DIRECT),
    "fa_remediation_learning": ("0135", "direct", _FA_DIRECT),
    "fa_remediation_outcome": ("0135", "direct", _FA_DIRECT),
    "fa_remediation_pattern": ("0135", "direct", _FA_DIRECT),
    "fa_remediation_persistence": ("0135", "direct", _FA_DIRECT),
    "fa_governance_chain_events": ("0136", "direct", _FA_DIRECT),
    "fa_governance_chain_executions": ("0136", "direct", _FA_DIRECT),
    "fa_governance_health_snapshots": ("0136", "direct", _FA_DIRECT),
    "fa_scan_authorizations": (
        "0200",
        "direct+fk",
        ("fa_engagements", "fa_customer_authorization_receipts"),
    ),
    "fa_evidence_custody_events": (
        "0201",
        "direct+fk",
        ("fa_scan_evidence_envelopes",),
    ),
    "fa_scan_evidence_envelopes": (
        "0201",
        "direct+fk",
        (
            "fa_engagements",
            "fa_scan_results",
            "fa_scan_authorizations",
            "fa_customer_authorization_receipts",
        ),
    ),
    "fa_customer_authorization_receipts": (
        "0203",
        "direct+fk",
        ("fa_engagements",),
    ),
}
# Name only: a CREATE TABLE body may contain ';' (in comments or defaults),
# which _CREATE_TABLE_RE cannot span.
_CREATE_TABLE_NAME_RE = re.compile(
    r"CREATE TABLE\s+(?:IF NOT EXISTS\s+)?(?:public\.)?(\w+)\s*\(",
    re.IGNORECASE,
)
_FA_GUARD_RE = re.compile(
    r"NULLIF\(\s*btrim\(\s*" + _CTX + r"\s*\)\s*,\s*''\s*\)\s+IS\s+NOT\s+NULL",
    re.IGNORECASE,
)
_FA_TENANT_RE = re.compile(r"\btenant_id\s*=\s*" + _CTX, re.IGNORECASE)
_RLS_FORCE_RE = re.compile(
    r"ALTER TABLE\s+(?:IF EXISTS\s+)?(\w+)\s+(NO\s+)?FORCE ROW LEVEL SECURITY",
    re.IGNORECASE,
)


# FG-OFFER-A-RLS-001: Offer A report/control tables (and the four tenant-bearing
# siblings their services write) that only ORM create_all built and that had
# no RLS in production. Migration 0212 adopts them (CREATE TABLE IF NOT EXISTS,
# DDL compiled from the models) and states their protection. Same required
# final state as FA_DRIFT_REPAIRED_TABLES (ENABLE + FORCE, the fail-closed
# permissive + restrictive pair with WITH CHECK, the shared guard expression in
# every clause), plus: each table must be created by a migration, so the
# migrations-only construction path cannot miss it. Parent identifiers are
# application references (no foreign keys), so nothing else is consulted.
# Runtime proof: tests/test_offer_a_rls_postgres.py,
# tests/test_offer_a_rls_runtime_postgres.py.
OFFER_A_REPAIR_MIGRATION = "0212_offer_a_tenant_isolation.sql"
OFFER_A_REPAIRED_TABLES: dict[str, tuple[str, str, tuple[str, ...]]] = {
    t: ("0212", "direct", ())
    for t in (
        "control_audits",
        "control_evidence_links",
        "control_registry",
        "control_reviews",
        "ga_asset_candidates",
        "governance_portal_audits",
        "portal_acknowledgements",
        "risk_acceptance_control_links",
        "risk_governance_attestations",
        "risk_governance_report_audits",
        "risk_governance_reports",
    )
}
# FG-RISK-ACCEPTANCE-RLS-001: the seven risk-acceptance / risk-governance
# tables (the #939 census gaps #950 left) that only ORM create_all built.
# Migration 0213 adopts them (as 0212 did) and states the same final state,
# plus parent integrity: each table's restrictive WITH CHECK must consult the
# listed parents (0211's direct+fk form; application references, no foreign
# keys). Runtime proof: tests/test_risk_acceptance_rls_postgres.py,
# tests/test_risk_acceptance_runtime_postgres.py.
RISK_ACCEPTANCE_REPAIR_MIGRATION = "0213_risk_acceptance_tenant_isolation.sql"
_RA = ("risk_acceptances",)
RISK_ACCEPTANCE_REPAIRED_TABLES: dict[str, tuple[str, str, tuple[str, ...]]] = {
    "risk_acceptances": (
        "0213",
        "direct+parent",
        ("fa_engagements", "fa_normalized_findings"),
    ),
    "risk_acceptance_audits": ("0213", "direct+parent", _RA),
    "risk_acceptance_approvals": ("0213", "direct+parent", _RA),
    "risk_acceptance_approval_audits": (
        "0213",
        "direct+parent",
        (*_RA, "risk_acceptance_approvals"),
    ),
    "risk_approval_policies": ("0213", "direct", ()),
    "risk_reviews": ("0213", "direct+parent", _RA),
    "risk_governance_escalations": ("0213", "direct+parent", _RA),
}
_REPAIR_REGISTRIES: tuple[
    tuple[str, dict[str, tuple[str, str, tuple[str, ...]]]], ...
] = (
    ("FA_DRIFT", FA_DRIFT_REPAIRED_TABLES),
    ("OFFER_A", OFFER_A_REPAIRED_TABLES),
    ("RISK_ACCEPTANCE", RISK_ACCEPTANCE_REPAIRED_TABLES),
)


def _registry_prefix(table: str) -> str | None:
    for prefix, registry in _REPAIR_REGISTRIES:
        if table in registry:
            return prefix
    return None


def final_policies(migrations_dir: Path) -> dict[tuple[str, str], tuple[str, str]]:
    """(table, policy) -> (migration file, policy body) after all migrations."""
    final: dict[tuple[str, str], tuple[str, str]] = {}
    for p in sorted(migrations_dir.glob("*.sql")):
        sql = _SQL_LINE_COMMENT_RE.sub("", p.read_text(encoding="utf-8"))
        events = [(m.start(), True, m) for m in _POLICY_CREATE_RE.finditer(sql)]
        events += [(m.start(), False, m) for m in _POLICY_DROP_RE.finditer(sql)]
        for _, created, m in sorted(events, key=lambda e: e[0]):
            key = (m.group(2).lower(), m.group(1).lower())
            if created:
                final[key] = (p.name, m.group(3))
            else:
                final.pop(key, None)
    return final


def final_force_state(migrations_dir: Path) -> dict[str, bool]:
    """table -> True (FORCE) / False (NO FORCE) after all explicit statements."""
    state: dict[str, bool] = {}
    for p in sorted(migrations_dir.glob("*.sql")):
        sql = _SQL_LINE_COMMENT_RE.sub("", p.read_text(encoding="utf-8"))
        for m in _RLS_FORCE_RE.finditer(sql):
            state[m.group(1).lower()] = m.group(2) is None
    return state


def final_enable_state(migrations_dir: Path) -> dict[str, bool]:
    """table -> True (ENABLE) / False (DISABLE) ROW LEVEL SECURITY at the end."""
    state: dict[str, bool] = {}
    for p in sorted(migrations_dir.glob("*.sql")):
        sql = _SQL_LINE_COMMENT_RE.sub("", p.read_text(encoding="utf-8"))
        ops = [(m.start(), True, m.group(1)) for m in _RLS_ENABLE_RE.finditer(sql)]
        ops += [(m.start(), False, m.group(1)) for m in _RLS_DISABLE_RE.finditer(sql)]
        for _, enabled, table in sorted(ops):
            state[table.lower()] = enabled
    return state


def first_created_in(migrations_dir: Path) -> dict[str, str]:
    """table -> migration version (4-digit prefix) of its first CREATE TABLE."""
    first: dict[str, str] = {}
    for p in sorted(migrations_dir.glob("*.sql")):
        sql = _SQL_LINE_COMMENT_RE.sub("", p.read_text(encoding="utf-8"))
        for m in _CREATE_TABLE_NAME_RE.finditer(sql):
            first.setdefault(m.group(1).lower(), p.name[:4])
    return first


def fail_open_policy_failures(migrations_dir: Path) -> list[str]:
    final = final_policies(migrations_dir)
    created = set(first_created_in(migrations_dir))
    failures: list[str] = []
    for (table, policy), (fname, body) in sorted(final.items()):
        if (table, policy) in _FAIL_OPEN_ACKNOWLEDGED:
            continue
        for code, pattern in _FAIL_OPEN_PATTERNS.items():
            if pattern.search(body):
                failures.append(f"{code:<26}{table}.{policy} ({fname})")
    pairs = dict(FAIL_CLOSED_POLICY_TABLES)
    for _, registry in _REPAIR_REGISTRIES:
        pairs.update({t: f"{t}_tenant_isolation" for t in registry})
    forced = final_force_state(migrations_dir)
    enabled = final_enable_state(migrations_dir)
    # A history that reaches the 0211 repair is the real one (or a copy of it):
    # from there on every Offer A table must be created by a migration, so
    # omitting 0212 (or one of its tables) cannot pass as "not in history".
    if (migrations_dir / FA_DRIFT_REPAIR_MIGRATION).exists():
        for table in sorted(OFFER_A_REPAIRED_TABLES):
            if table not in created:
                # ORM-only construction: the migrations-only path would lack it.
                failures.append(f"OFFER_A_NOT_ADOPTED       {table}")
                created.add(table)  # still report its RLS and policy state
    # Likewise from 0212 on, every risk-governance table must be adopted (0213).
    if (migrations_dir / OFFER_A_REPAIR_MIGRATION).exists():
        for table in sorted(RISK_ACCEPTANCE_REPAIRED_TABLES):
            if table not in created:
                failures.append(f"{'RISK_ACCEPTANCE_NOT_ADOPTED':<25} {table}")
                created.add(table)
    for prefix, registry in _REPAIR_REGISTRIES:
        for table, (_, _, consulted) in sorted(registry.items()):
            if table not in created:
                continue  # not part of the history under check
            if enabled.get(table) is not True:
                failures.append(f"{prefix + '_NOT_ENABLED':<25} {table}")
            if forced.get(table) is not True:
                failures.append(f"{prefix + '_NOT_FORCED':<25} {table}")
            body = final.get((table, f"{table}_tenant_fail_closed"), ("", ""))[1]
            check = re.split(r"\bWITH\s+CHECK\b", body, flags=re.IGNORECASE)[-1]
            for rel in consulted:
                # The parent must be consulted AND bound to this row's tenant.
                aliases = re.findall(rf"\bFROM\s+{rel}\s+(\w+)", check, re.IGNORECASE)
                if not any(
                    re.search(
                        rf"\b{a}\.tenant_id\s*=\s*{table}\.tenant_id\b",
                        check,
                        re.IGNORECASE,
                    )
                    for a in aliases
                ):
                    failures.append(
                        f"{prefix + '_FK_UNCHECKED':<25} {table}: WITH CHECK does not"
                        f" verify the {rel} row belongs to the tenant"
                    )
    for table, permissive in sorted(pairs.items()):
        if table not in created:
            continue  # not part of the history under check
        guard = f"{table}_tenant_fail_closed"
        names = {p for (t, p) in final if t == table}
        if names != {permissive, guard}:
            failures.append(
                f"FAIL_CLOSED_POLICY_SET     {table}: {sorted(names)}"
                f" (expected {sorted({permissive, guard})})"
            )
            continue
        for name, kind in ((permissive, "PERMISSIVE"), (guard, "RESTRICTIVE")):
            body = final[(table, name)][1]
            if not re.search(rf"\bAS\s+{kind}\b", body, re.IGNORECASE):
                failures.append(f"FAIL_CLOSED_NOT_{kind:<11}{table}.{name}")
            if not re.search(r"\bWITH\s+CHECK\b", body, re.IGNORECASE):
                failures.append(f"FAIL_CLOSED_NO_WITH_CHECK  {table}.{name}")
            registry_prefix = _registry_prefix(table)
            if registry_prefix is not None:
                # USING and WITH CHECK each keep the non-blank guard and the
                # tenant comparison (the shared 0210/0211/0212 rule).
                for clause in re.split(r"\bWITH\s+CHECK\b", body, flags=re.I):
                    if not (
                        _FA_GUARD_RE.search(clause) and _FA_TENANT_RE.search(clause)
                    ):
                        failures.append(
                            f"{registry_prefix + '_EXPRESSION':<25} {table}.{name}"
                        )
                        break
    return failures


def _is_excluded(table: str, first_created: dict[str, str] | None = None) -> bool:
    if any(table.startswith(p) for p in _DYNAMIC_PREFIXES):
        created = (first_created or {}).get(table.lower())
        return created is None or created < _FA_EXPLICIT_RLS_FROM
    return (
        table in _AGENT_PHASE2_TABLES
        or table in _CONNECTOR_TABLES
        or table in _NONSTANDARD_POLICY_TABLES
        or table in _PLATFORM_IDENTITY_TABLES
    )


def main() -> int:
    if not MIGRATIONS_DIR.exists():
        print(f"MISSING migrations directory: {MIGRATIONS_DIR}")
        return 1

    all_sql = ""
    rls_enabled: set[str] = set()
    rls_policies: set[str] = set()

    for p in sorted(MIGRATIONS_DIR.glob("*.sql")):
        sql = p.read_text(encoding="utf-8")
        all_sql += sql + "\n"

        # Per-file RLS enable/disable — process in position order so the
        # last statement in the file wins (handles DISABLE then re-ENABLE).
        enable_ops: list[tuple[int, bool, str]] = []
        for m in _RLS_ENABLE_RE.finditer(sql):
            enable_ops.append((m.start(), True, m.group(1)))
        for m in _RLS_DISABLE_RE.finditer(sql):
            enable_ops.append((m.start(), False, m.group(1)))
        for _, enabled, table in sorted(enable_ops):
            if enabled:
                rls_enabled.add(table)
            else:
                rls_enabled.discard(table)

        # Per-file policy create/drop — a DROP followed by CREATE in the same
        # file is the idempotent recreation pattern (net effect: policy exists).
        # A DROP with no subsequent CREATE in the same file is a regression.
        created_in_file: set[str] = {m.group(1) for m in _RLS_POLICY_RE.finditer(sql)}
        dropped_in_file: set[str] = {m.group(2) for m in _DROP_POLICY_RE.finditer(sql)}

        rls_policies.update(created_in_file)
        rls_policies -= dropped_in_file - created_in_file  # dropped but not recreated

    tables_with_tenant: set[str] = set()
    for m in _CREATE_TABLE_RE.finditer(all_sql):
        if "tenant_id" in m.group(2):
            tables_with_tenant.add(m.group(1))

    failures: list[str] = []

    # Scan every migration file for the wrong GUC name in policy USING clauses.
    # Strip single-line SQL comments first to avoid false positives from documentation.
    # Legacy migrations 0093-0109 are exempt: the bug is fixed at runtime by 0111.
    for p in sorted(MIGRATIONS_DIR.glob("*.sql")):
        if p.name in _LEGACY_GUC_PATCHED_MIGRATIONS:
            continue
        sql = p.read_text(encoding="utf-8")
        sql_code = _SQL_LINE_COMMENT_RE.sub("", sql)
        if _WRONG_GUC_RE.search(sql_code):
            failures.append(
                f"WRONG_GUC_NAME      {p.name}"
                " (uses app.current_tenant_id; must use app.tenant_id)"
            )
    failures.extend(fail_open_policy_failures(MIGRATIONS_DIR))
    failures.extend(role_bound_policy_failures(MIGRATIONS_DIR))
    first_created = first_created_in(MIGRATIONS_DIR)
    for table in sorted(tables_with_tenant):
        if _is_excluded(table, first_created):
            continue
        if table not in rls_enabled:
            failures.append(f"RLS_ENABLE_MISSING  {table}")
        if table not in rls_policies:
            failures.append(f"RLS_POLICY_MISSING  {table}")

    if failures:
        print("core RLS check: FAILED")
        for f in failures:
            print(f"  {f}")
        return 1

    covered = sum(1 for t in tables_with_tenant if not _is_excluded(t, first_created))
    print(f"core RLS check: OK ({covered} tables verified)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
