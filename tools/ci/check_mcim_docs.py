#!/usr/bin/env python3
from __future__ import annotations

import json
import os
import re
import subprocess
from pathlib import Path


REQUIRED_DOCS = (
    "docs/architecture/MCIM_18_6_MASTER_COMMAND_INFORMATION_MODEL.md",
    "docs/architecture/MCIM_18_6_NAVIGATION_DECISION_LOG.md",
    "docs/architecture/MCIM_18_6_VALIDATION_CHECKLIST.md",
)

REQUIRED_SECTIONS = (
    "## Section 1 - Executive Summary",
    "## Section 2 - Canonical Capability Registry",
    "## Section 3 - Authority-to-Surface Matrix",
    "## Section 4 - Screen Registry",
    "## Section 5 - Widget Registry",
    "## Section 6 - Action Registry",
    "## Section 7 - State Ownership Map",
    "## Section 8 - Source-of-Truth Map",
    "## Section 9 - Workflow Map",
    "## Section 10 - Persona Model",
    "## Section 11 - Navigation Classification Model",
    "## Section 12 - Module Lifecycle Map",
    "## Section 13 - Technical Debt Ranking",
    "## Section 14 - Proposed 18.6 PR Breakdown",
    "## Section 15 - Validation Rules for Future UI PRs",
    "## Section 16 - Machine-Readable Appendix",
)

REQUIRED_JSON_BLOCKS = (
    "capability_registry",
    "screen_registry",
    "action_registry",
    "state_ownership",
    "navigation_classification",
    "module_lifecycle",
    "technical_debt",
)

ALLOWED_CHANGED_PATHS = {
    # MCIM phase 0 — architecture spec
    "docs/architecture/MCIM_18_6_MASTER_COMMAND_INFORMATION_MODEL.md",
    "docs/architecture/MCIM_18_6_NAVIGATION_DECISION_LOG.md",
    "docs/architecture/MCIM_18_6_VALIDATION_CHECKLIST.md",
    "tools/ci/check_mcim_docs.py",
    "tests/tools/test_mcim_docs.py",
    "audits/2026-07-02_frostgate_console_portal_architecture_audit_phase1.md",
    "audits/2026-07-02_pr18-6_unified_governance_command_center_portal_ia_blueprint.md",
    # PR 18.6.1 — Unified Navigation Framework
    "packages/navigation/",
    "packages/navigation/package.json",
    "packages/navigation/tsconfig.json",
    "packages/navigation/navigation-registry.json",
    "packages/navigation/src/types.ts",
    "packages/navigation/src/registry.ts",
    "packages/navigation/src/resolver.ts",
    "packages/navigation/src/breadcrumbs.ts",
    "packages/navigation/src/search.ts",
    "packages/navigation/src/validator.ts",
    "packages/navigation/src/context.ts",
    "packages/navigation/src/index.ts",
    "packages/navigation/src/registrations/groups.ts",
    "packages/navigation/src/registrations/console.ts",
    "packages/navigation/src/registrations/portal.ts",
    "apps/console/components/layout/Sidebar.tsx",
    "apps/portal/app/layout.tsx",
    "apps/console/tsconfig.json",
    "apps/portal/tsconfig.json",
    "apps/console/package.json",
    "apps/portal/package.json",
    "apps/console/next.config.js",
    "apps/portal/next.config.js",
    "tools/ci/check_navigation_registry.py",
    "tests/tools/test_navigation_registry.py",
    "apps/console/tests/console-shell.test.js",
    "apps/console/tests/dashboard-mvp2.test.js",
    "apps/console/tests/field-assessment-workspace.test.js",
    "apps/console/tests/ai-workspace.test.js",
    "apps/console/tests/source-evidence-panel.test.js",
    "apps/console/tests/provenance-validation-panel.test.js",
    # PR 18.6.2 — Executive Command Center
    "apps/console/app/dashboard/page.tsx",
    "apps/console/components/command-center/",
    "apps/console/components/command-center/WidgetShell.tsx",
    "apps/console/components/command-center/ExecutiveKPIBar.tsx",
    "apps/console/components/command-center/ExecutiveHealthPanel.tsx",
    "apps/console/components/command-center/GovernanceOverview.tsx",
    "apps/console/components/command-center/TrustCenterSummary.tsx",
    "apps/console/components/command-center/ExecutiveRiskMap.tsx",
    "apps/console/components/command-center/ExecutiveActionQueue.tsx",
    "apps/console/components/command-center/FieldAssessmentStatus.tsx",
    "apps/console/components/command-center/GovernanceIntelligence.tsx",
    "apps/console/components/command-center/DecisionProvenancePanel.tsx",
    "apps/console/components/command-center/ExecutiveTimeline.tsx",
    "apps/console/components/command-center/ExecutiveNotifications.tsx",
    "apps/console/components/command-center/ReadinessSummary.tsx",
    "apps/console/components/command-center/ComplianceSummary.tsx",
    "apps/console/components/command-center/CustomerImpact.tsx",
    "apps/console/components/command-center/WorkloadDashboard.tsx",
    "apps/console/components/command-center/ExecutiveBriefing.tsx",
    "apps/console/components/command-center/GlobalSearch.tsx",
    "tools/ci/check_executive_dashboard.py",
    "tests/console/command-center.test.js",
    # Cross-PR shared artifacts (present on any 18.6.x branch)
    "docs/SOC_EXECUTION_GATES_2026-02-15.md",
    "docs/ai/PR_FIX_LOG.md",
    # PR 18.6.3 — Operations Workspace
    "apps/console/components/command-center/InvestigationDrawer.tsx",
    "apps/console/components/command-center/OperationalHealthMatrix.tsx",
    "apps/console/components/command-center/AuthorityMap.tsx",
    "apps/console/components/command-center/CorrelationGraph.tsx",
    "apps/console/components/command-center/ReplaySeam.tsx",
    "apps/console/components/command-center/FutureReservedPanels.tsx",
    "tools/ci/check_command_center_authority.py",
    "tests/console/command-center-actions.test.js",
    "docs/architecture/COMMAND_CENTER_AUTHORITY_18_6_3.md",
    "apps/console/tests/command-center.test.js",
    "apps/console/tests/dashboard-truth.test.js",
    "ROADMAP.md",
    # PR 18.6.4 — Enterprise Operations Workspace
    "apps/console/components/operations-workspace/",
    "apps/console/components/operations-workspace/WorkspaceShell.tsx",
    "apps/console/components/operations-workspace/UnifiedWorkQueue.tsx",
    "apps/console/components/operations-workspace/CaseWorkspace.tsx",
    "apps/console/components/operations-workspace/DecisionLedger.tsx",
    "apps/console/components/operations-workspace/WorkflowProgress.tsx",
    "apps/console/components/operations-workspace/InvestigationTimeline.tsx",
    "apps/console/components/operations-workspace/CrossAuthorityNav.tsx",
    "apps/console/components/operations-workspace/AuthorityHealthMap.tsx",
    "apps/console/components/operations-workspace/CorrelationGraph2.tsx",
    "apps/console/components/operations-workspace/CommandPalette.tsx",
    "apps/console/components/operations-workspace/PlaybookPanel.tsx",
    "apps/console/components/operations-workspace/DelegationPanel.tsx",
    "apps/console/components/operations-workspace/ExportPanel.tsx",
    "apps/console/app/workspace/",
    "apps/console/app/workspace/page.tsx",
    "apps/console/app/workspace/WorkspaceCommandPalette.tsx",
    "tools/ci/check_operations_workspace.py",
    "tests/console/operations-workspace.test.js",
    "docs/architecture/OPERATIONS_WORKSPACE_18_6_4.md",
    # PR 18.6.5 — Enterprise Trust Center
    "apps/console/components/trust-center/",
    "apps/console/components/trust-center/TrustCenterShell.tsx",
    "apps/console/components/trust-center/TrustScorecard.tsx",
    "apps/console/components/trust-center/ContinuousAssurancePanel.tsx",
    "apps/console/components/trust-center/TrustEvidenceGraph.tsx",
    "apps/console/components/trust-center/DecisionProvenanceExplorer.tsx",
    "apps/console/components/trust-center/GovernanceReplayCenter.tsx",
    "apps/console/components/trust-center/ChangeIntelligence.tsx",
    "apps/console/components/trust-center/TrustCertificates.tsx",
    "apps/console/components/trust-center/AuditReadinessWorkspace.tsx",
    "apps/console/components/trust-center/CustomerTrustView.tsx",
    "apps/console/components/trust-center/TrustTimeline.tsx",
    "apps/console/components/trust-center/OperationalMemory.tsx",
    "apps/console/components/trust-center/DecisionEffectiveness.tsx",
    "apps/console/components/trust-center/BottleneckAnalysis.tsx",
    "apps/console/components/trust-center/TrustBenchmarks.tsx",
    "apps/console/components/trust-center/CaseRelationships.tsx",
    "apps/console/components/trust-center/WorkspaceIntelligence.tsx",
    "apps/console/components/trust-center/SLAForecasting.tsx",
    "apps/console/components/trust-center/CommandCenterIntegration.tsx",
    "apps/console/app/trust-center/",
    "apps/console/app/trust-center/page.tsx",
    "tools/ci/check_trust_center.py",
    "tests/console/trust-center.test.js",
    "docs/architecture/TRUST_CENTER_18_6_5.md",
    # PR 18.6.6 — Enterprise Customer Portal Experience
    "apps/portal/components/portal/",
    "apps/portal/components/portal/PortalShell.tsx",
    "apps/portal/components/portal/CustomerDashboard.tsx",
    "apps/portal/components/portal/EngagementOverview.tsx",
    "apps/portal/components/portal/FindingsView.tsx",
    "apps/portal/components/portal/EvidenceSummary.tsx",
    "apps/portal/components/portal/ReportDelivery.tsx",
    "apps/portal/components/portal/AttestationCenter.tsx",
    "apps/portal/components/portal/RemediationCenter.tsx",
    "apps/portal/components/portal/ChangeSummary.tsx",
    "apps/portal/components/portal/TrustVerificationCenter.tsx",
    "apps/portal/components/portal/CustomerTrustTimeline.tsx",
    "apps/portal/components/portal/CustomerActionQueue.tsx",
    "apps/portal/components/portal/CustomerExportCenter.tsx",
    "apps/portal/components/portal/AssessmentDelivery.tsx",
    "apps/portal/components/portal/NotificationCenter.tsx",
    "apps/portal/components/portal/SupportCenter.tsx",
    "apps/portal/components/portal/ObservationsPanel.tsx",
    "apps/portal/components/portal/AuditEventsLog.tsx",
    "apps/portal/components/portal/DocumentCenter.tsx",
    "apps/portal/components/portal/ScanHistoryPanel.tsx",
    "apps/portal/components/portal/QuestionnaireSummary.tsx",
    "apps/portal/components/portal/ComplianceOverview.tsx",
    "apps/portal/app/dashboard/",
    "apps/portal/app/dashboard/page.tsx",
    "apps/portal/app/trust/",
    "apps/portal/app/trust/page.tsx",
    "apps/portal/app/timeline/",
    "apps/portal/app/timeline/page.tsx",
    "apps/portal/app/actions/",
    "apps/portal/app/actions/page.tsx",
    "apps/portal/app/changes/",
    "apps/portal/app/changes/page.tsx",
    "apps/portal/app/export/",
    "apps/portal/app/export/page.tsx",
    "apps/portal/app/notifications/",
    "apps/portal/app/notifications/page.tsx",
    "apps/portal/app/support/",
    "apps/portal/app/support/page.tsx",
    "tools/ci/check_customer_portal.py",
    "tests/portal/",
    "tests/portal/customer-portal.test.js",
    "docs/architecture/CUSTOMER_PORTAL_18_6_6.md",
    # PR 18.6.6 P2 — Portal Client-State Hardening
    "apps/portal/lib/engagementStore.ts",
    # PR 584 — Tenant Authority Classification Foundation
    "api/admin.py",
    "api/billing_v2.py",
    "api/entitlements.py",
    "api/portal.py",
    "api/portal_user_authority.py",
    "api/subscriptions.py",
    "api/tenant_authority.py",
    "api/tenant_repository.py",
    "apps/console/app/api/core/[...path]/route.ts",
    "apps/console/app/api/tenants/route.ts",
    "apps/console/app/dashboard/page.tsx",
    "apps/console/tests/core-credential-resolution.test.js",
    "apps/console/tests/tenant-registry-metadata.test.js",
    "apps/console/tests/tenant-resolution.test.js",
    "docs/SOC_ARCH_REVIEW_2026-02-15.md",
    "migrations/postgres/0166_tenant_authority_classification.sql",
    "services/portal_grant_service.py",
    "tests/test_r7_tenant_persistence.py",
    "tests/test_tenant_authority_classification.py",
    "tools/ci/check_plane_registry.py",
    "tools/ci/plane_registry_snapshot.json",
    "tools/ci/route_inventory.json",
    "tools/ci/route_inventory_summary.json",
    # PR 585 — Internal Platform Authority Bootstrap Foundation
    "api/internal_platform_authority.py",
    "api/main.py",
    "services/plane_registry/registry.py",
    "tools/ci/check_plane_registry.py",
    "migrations/postgres/0167_internal_platform_authority_bootstrap.sql",
    # PR 637 — Console tenant-admin gateway authority alignment
    "api/auth_scopes/resolution.py",
    "api/identity_providers/api_key.py",
    "apps/console/tests/delegation-proof-contract.test.js",
    "tests/admin_gateway_delegation.py",
    "tests/test_core_002_admin_gateway_tenant_binding.py",
    "docs/architecture/admin_gateway_identity_enforcement.md",
    "tests/test_core_invariants.py",
    "tests/test_console_tenant_admin_authorization.py",
    "tests/test_internal_platform_authority.py",
    "docs/ai/PR_FIX_LOG.md",
    "tools/ci/topology.sha256",
    # PR 706 — Tenant Isolation & Console End-to-End Authority Proof
    "apps/console/app/api/field-assessment/audio-url/route.ts",
    "apps/console/app/api/field-assessment/transcribe/route.ts",
    "apps/console/app/field-assessment/[engagementId]/page.tsx",
    "apps/console/components/common/TenantSwitcher.tsx",
    "apps/console/components/field-assessment/InterviewForm.tsx",
    "apps/console/lib/consoleAccess.d.ts",
    "apps/console/lib/consoleAccess.js",
    "apps/console/lib/tenantRequestAuthority.ts",
    "apps/console/tests/console-access-policy.test.js",
    "apps/console/tests/tenant-isolation-e2e.test.js",
    "apps/console/tests/workforce-invitation-authority.test.js",
    "docs/security/TENANT_ISOLATION_E2E_001.md",
    "tests/security/test_tenant_isolation_e2e.py",
    # PR 707 — Client Readiness & Billable Assessment Golden-Path Audit
    "docs/readiness/",
    "docs/readiness/CLIENT_READINESS_001.md",
    "tests/test_client_readiness_001.py",
}

# The repo currently uses untracked audit notes as source material for MCIM.
# They are explicitly read-only evidence inputs, not part of the deliverable set.
# .venv is gitignored but git status --porcelain may still show it as untracked.
IGNORED_STATUS_PREFIXES = ("audits/", ".venv")


def repo_root() -> Path:
    return Path(__file__).resolve().parents[2]


def read_text(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def validate_docs_exist(root: Path) -> list[str]:
    errors: list[str] = []
    for rel in REQUIRED_DOCS:
        if not (root / rel).is_file():
            errors.append(f"missing required doc: {rel}")
    return errors


def validate_required_sections(text: str) -> list[str]:
    return [
        f"missing required heading: {heading}"
        for heading in REQUIRED_SECTIONS
        if heading not in text
    ]


def extract_named_json_blocks(text: str) -> dict[str, str]:
    blocks: dict[str, str] = {}
    for name in REQUIRED_JSON_BLOCKS:
        pattern = rf"### {re.escape(name)}\s+```json\s+(.*?)\s+```"
        match = re.search(pattern, text, flags=re.DOTALL)
        if match:
            blocks[name] = match.group(1)
    return blocks


def validate_json_blocks(text: str) -> list[str]:
    errors: list[str] = []
    blocks = extract_named_json_blocks(text)
    for name in REQUIRED_JSON_BLOCKS:
        if name not in blocks:
            errors.append(f"missing JSON appendix block: {name}")
            continue
        try:
            json.loads(blocks[name])
        except json.JSONDecodeError as exc:
            errors.append(f"invalid JSON in block {name}: {exc}")
    return errors


def _git(args: list[str], root: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args], cwd=root, check=False, capture_output=True, text=True
    )


def _pr_diff_files(root: Path) -> list[str] | None:
    """Return files changed in the PR diff, or None if not in CI / fetch fails."""
    base_ref = (os.environ.get("GITHUB_BASE_REF") or "").strip()
    if not base_ref:
        return None
    if _git(["fetch", "origin", base_ref, "--depth=1"], root).returncode != 0:
        return None
    result = _git(["diff", "--name-only", f"origin/{base_ref}...HEAD"], root)
    if result.returncode == 0:
        return [ln.strip() for ln in result.stdout.splitlines() if ln.strip()]
    fallback = _git(["diff", "--name-only", "HEAD~1..HEAD"], root)
    if fallback.returncode == 0:
        return [ln.strip() for ln in fallback.stdout.splitlines() if ln.strip()]
    return None


def _status_files(root: Path) -> list[tuple[str, str]]:
    proc = subprocess.run(
        ["git", "status", "--porcelain"],
        cwd=root,
        check=True,
        capture_output=True,
        text=True,
    )
    entries: list[tuple[str, str]] = []
    for raw_line in proc.stdout.splitlines():
        if not raw_line:
            continue
        status = raw_line[:2]
        path = raw_line[3:]
        if " -> " in path:
            path = path.split(" -> ", 1)[1]
        entries.append((status, path))
    return entries


MCIM_DOC_PREFIX = "docs/architecture/MCIM_"


def validate_changed_paths(root: Path) -> list[str]:
    """An MCIM documentation change must stay within ALLOWED_CHANGED_PATHS.

    The scope rule applies only to a change that touches the MCIM documents.
    It used to apply to every change, so in pull-request CI (where
    GITHUB_BASE_REF is set) it failed every PR that did not edit MCIM docs
    (FG-RLS-FAIL-CLOSED-001, PR #938, nightly shard 1).
    """
    errors: list[str] = []
    pr_files = _pr_diff_files(root)
    if pr_files is not None:
        entries: list[tuple[str, str]] = [("diff", p) for p in pr_files]
    else:
        entries = _status_files(root)
    if not any(path.startswith(MCIM_DOC_PREFIX) for _, path in entries):
        return errors  # not an MCIM documentation change
    for status, path in entries:
        if status == "??" and any(
            path.startswith(prefix) for prefix in IGNORED_STATUS_PREFIXES
        ):
            continue
        if path in ALLOWED_CHANGED_PATHS:
            continue
        errors.append(f"unexpected changed path {path!r} with status {status!r}")
    return errors


def run_checks(root: Path) -> list[str]:
    errors = validate_docs_exist(root)
    master_path = root / REQUIRED_DOCS[0]
    if master_path.is_file():
        text = read_text(master_path)
        errors.extend(validate_required_sections(text))
        errors.extend(validate_json_blocks(text))
    errors.extend(validate_changed_paths(root))
    return errors


def main() -> int:
    root = repo_root()
    errors = run_checks(root)
    if errors:
        for error in errors:
            print(f"ERROR: {error}")
        return 1
    print("MCIM docs check passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
