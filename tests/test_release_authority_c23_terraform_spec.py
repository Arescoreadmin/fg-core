"""Stage C2.3A: static safety checks for the release-authority Terraform
specification (infra/release_authority_c23/). Text-level, offline: no
provider, no init, no plan. The specification is never applied under
C2.3A; these checks keep it from drifting into something that could be
applied by accident or that weakens the documented boundaries.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

pytestmark = pytest.mark.security

SPEC = Path(__file__).resolve().parents[1] / "infra" / "release_authority_c23"


def _tf() -> str:
    files = sorted(SPEC.glob("*.tf"))
    assert {p.name for p in files} == {
        "versions.tf",
        "variables.tf",
        "register.tf",
        "anchor.tf",
        "budget.tf",
        "outputs.tf",
    }
    return "\n".join(p.read_text() for p in files)


def _block(text: str, header: str) -> str:
    start = text.index(header)
    depth = 0
    for i in range(text.index("{", start), len(text)):
        depth += {"{": 1, "}": -1}.get(text[i], 0)
        if depth == 0:
            return text[start : i + 1]
    raise AssertionError(header)


def test_no_state_backend_and_never_applied_marker() -> None:
    tf = _tf()
    assert not re.search(r"^\s*(backend|cloud)\s", tf, re.M)
    assert "SPECIFICATION ONLY. NEVER APPLIED." in tf
    assert "Specification only. Never applied." in (SPEC / "README.md").read_text()


def test_no_real_identifiers_or_credentials() -> None:
    tf = _tf() + (SPEC / "README.md").read_text()
    assert not re.search(r"(?<![0-9])[0-9]{12}(?![0-9])", tf)
    assert not re.search(r"AKIA[0-9A-Z]{16}", tf)
    assert not re.search(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[a-z]{2,}", tf)
    for marker in ("secret_key", "access_key", "password", "private_key", "token ="):
        assert marker not in tf


def test_plan_requires_authorization_and_pins_accounts() -> None:
    tf = _tf()
    assert 'variable "provisioning_authorization"' in tf
    auth = _block(tf, 'variable "provisioning_authorization"')
    assert "default" not in auth and "001C2\\\\.3C/" in auth
    assert (
        len(
            re.findall(
                r"allowed_account_ids = \[var\.(register|anchor)_account_id\]", tf
            )
        )
        == 2
    )
    assert tf.count("var.register_account_id != var.anchor_account_id") == 2


def test_register_table_is_protected_and_writer_cannot_destroy() -> None:
    tf = _tf()
    table = _block(tf, 'resource "aws_dynamodb_table" "register"')
    assert 'billing_mode                = "PAY_PER_REQUEST"' in table
    assert "deletion_protection_enabled = true" in table
    assert "prevent_destroy = true" in table
    assert re.search(r"point_in_time_recovery \{\s*enabled = true", table)
    writer = _block(tf, 'data "aws_iam_policy_document" "register_writer"')
    allow = _block(writer, "statement {")
    allowed = set(re.findall(r'"(dynamodb:[A-Za-z]+)"', allow))
    assert allowed == {
        "dynamodb:GetItem",
        "dynamodb:Query",
        "dynamodb:PutItem",
        "dynamodb:ConditionCheckItem",
    }
    for denied in (
        "UpdateItem",
        "DeleteItem",
        "DeleteTable",
        "RestoreTableToPointInTime",
    ):
        assert (
            f'"dynamodb:{denied}"'
            in writer.split("NoDestructiveOrAdministrativeActions")[1]
        )


def test_anchor_bucket_is_versioned_locked_private_and_append_only() -> None:
    tf = _tf()
    assert "object_lock_enabled = true" in _block(
        tf, 'resource "aws_s3_bucket" "anchor"'
    )
    assert 'status = "Enabled"' in _block(
        tf, 'resource "aws_s3_bucket_versioning" "anchor"'
    )
    lock = _block(tf, 'resource "aws_s3_bucket_object_lock_configuration" "anchor"')
    assert "mode = var.retention_mode" in lock and "days = var.retention_days" in lock
    pab = _block(tf, 'resource "aws_s3_bucket_public_access_block" "anchor"')
    assert pab.count("= true") == 4
    policy = _block(tf, 'data "aws_iam_policy_document" "anchor_bucket"')
    for action in (
        "s3:DeleteObject",
        "s3:DeleteObjectVersion",
        "s3:BypassGovernanceRetention",
        "s3:PutObjectRetention",
        "s3:PutLifecycleConfiguration",
    ):
        assert f'"{action}"' in policy
    assert "aws:SecureTransport" in policy and "s3:object-lock-mode" in policy
    writer = _block(tf, 'data "aws_iam_policy_document" "anchor_writer"')
    actions = set(re.findall(r'"(s3:[A-Za-z]+)"', writer))
    assert actions == {
        "s3:PutObject",
        "s3:GetObject",
        "s3:GetObjectVersion",
        "s3:GetObjectRetention",
        "s3:ListBucketVersions",
        "s3:GetBucketVersioning",
        "s3:GetBucketObjectLockConfiguration",
    }
    assert not any("Delete" in a or "Bypass" in a or "PutBucket" in a for a in actions)


def test_compliance_mode_needs_separate_approval_and_governance_is_default() -> None:
    tf = _tf()
    mode = _block(tf, 'variable "retention_mode"')
    assert 'default     = "GOVERNANCE"' in mode
    bucket = _block(tf, 'resource "aws_s3_bucket" "anchor"')
    assert (
        "compliance_mode_authorization" in bucket
        and "001C2\\\\.3C/COMPLIANCE/" in bucket
    )


def test_writer_roles_trust_only_the_migrator_principal() -> None:
    tf = _tf()
    for name, session in (
        ("register_trust", "fg-release-register-writer"),
        ("anchor_trust", "fg-release-anchor-writer"),
    ):
        doc = _block(tf, f'data "aws_iam_policy_document" "{name}"')
        assert "identifiers = [var.migrator_principal_arn]" in doc
        assert '"*"' not in doc
        # C2.3B: each role only under its own purpose-specific session name
        assert "sts:RoleSessionName" in doc and f'"{session}"' in doc


def test_budgets_notify_and_do_not_claim_a_cap() -> None:
    tf = _tf()
    assert tf.count('resource "aws_budgets_budget"') == 2
    assert "does not cap" in tf
    assert "default     = 10" in _block(tf, 'variable "monthly_budget_usd"')


def test_each_provider_has_its_own_named_profile() -> None:
    """C2.3C REPAIR: one ambient credential set must not serve both accounts."""
    tf = _tf()
    for alias in ("register", "anchor"):
        prov = _block(tf, f'provider "aws" {{\n  alias               = "{alias}"')
        assert f"profile             = var.{alias}_aws_profile" in prov
        assert f"allowed_account_ids = [var.{alias}_account_id]" in prov
        for marker in ("access_key", "secret_key", "token", "shared_credentials"):
            assert marker not in prov
        var = _block(tf, f'variable "{alias}_aws_profile"')
        assert "default     =" not in var  # no default value: operator must name it
        assert 'var.{0}_aws_profile != "default"'.format(alias) in var
    anchor_var = _block(tf, 'variable "anchor_aws_profile"')
    assert "var.anchor_aws_profile != var.register_aws_profile" in anchor_var


def test_provider_identity_binding_is_blocking_and_role_exact() -> None:
    """Identity binding uses data-source postconditions (plan-blocking), never
    warning-only check blocks, and binds account AND exact operator role."""
    tf = _tf()
    assert not re.search(r'^\s*check\s+"', tf, re.M)
    for alias in ("register", "anchor"):
        ident = _block(tf, f'data "aws_caller_identity" "{alias}"')
        assert f"provider = aws.{alias}" in ident
        assert ident.count("postcondition {") == 2
        assert f"self.account_id == var.{alias}_account_id" in ident
        # D1 (#1018 review): no input is interpolated into a regex; the role
        # and account are compared literally after a fixed structural match.
        assert "${var." not in ident
        assert (
            '":sts::[0-9]{12}:assumed-role/[A-Za-z0-9+=,.@_-]{1,64}/'
            '[A-Za-z0-9+=,.@_-]{2,64}$"'
        ).strip('"') in ident
        assert f'split(":", self.arn)[4] == var.{alias}_account_id' in ident
        assert (
            f'split("/", split(":", self.arn)[5])[1] == var.{alias}_operator_role_name'
        ) in ident
        assert "false\n" in ident  # try(..., false): parse errors fail closed
        role = _block(tf, f'variable "{alias}_operator_role_name"')
        assert "default     =" not in role
        assert "/" not in role.split("regex(", 1)[1].split(",", 1)[0]
    # Honest claim: session identity, not upstream credential provenance.
    assert "does NOT prove upstream credential provenance" in tf
    assert "does not prove how the upstream" in tf


def test_provider_identity_mock_tests_cover_required_cases() -> None:
    """Offline terraform-test regression suite (mock providers, plan only)."""
    hcl = (SPEC / "tests" / "provider_identity.tftest.hcl").read_text()
    assert hcl.count('mock_provider "aws"') == 2
    assert "command = apply" not in hcl
    for run in (
        "valid_distinct_authorized_roles",
        "valid_distinct_role_names",
        "register_admin_role_refused",
        "anchor_wrong_role_refused",
        "role_name_prefix_refused",
        "swapped_identities_refused",
        "arn_account_mismatch_refused",
        "iam_user_refused",
        "root_refused",
        "shared_profile_refused",
        "default_profile_refused",
        "role_name_with_path_refused",
        "role_name_dot_is_literal",
        "role_name_plus_is_literal_refused",
        "role_name_plus_exact_accepted",
        "session_suffix_refused",
        "anchor_arn_account_mismatch_refused",
        "govcloud_partition_accepted",
        "malformed_session_refused",
        "iam_user_path_imitating_role_refused",
        "account_id_field_mismatch_refused",
        "register_plus_similar_refused",
        "anchor_dot_similar_refused",
        "anchor_admin_role_refused",
        "register_iam_user_refused",
        "anchor_root_refused",
        "anchor_malformed_session_refused",
        "anchor_wrong_account_refused",
    ):
        assert f'run "{run}"' in hcl, run
    swapped = _block(hcl, 'run "swapped_identities_refused"')
    assert (
        "expect_failures = [data.aws_caller_identity.register, "
        "data.aws_caller_identity.anchor]"
    ) in swapped
    # Only synthetic placeholder accounts appear in the test.
    for acct in set(re.findall(r"(?<![0-9])[0-9]{12}(?![0-9])", hcl)):
        assert len(set(acct)) == 1, acct
