# C2.3C provider identity binding (REPAIR) — offline regression tests.
# Mock providers only: no credentials, no AWS API calls, no plan against a
# real account, never apply. Run: terraform init -backend=false && terraform test
# Account ids below are synthetic placeholders.

mock_provider "aws" {
  alias = "register"

  # Valid default identity; individual runs override it.
  mock_data "aws_caller_identity" {
    defaults = {
      account_id = "111111111111"
      arn        = "arn:aws:sts::111111111111:assumed-role/FrostGateTerraformOperator/default-session"
    }
  }

  mock_data "aws_iam_policy_document" {
    defaults = {
      json = "{\"Version\":\"2012-10-17\",\"Statement\":[]}"
    }
  }
}

mock_provider "aws" {
  alias = "anchor"

  # Valid default identity; individual runs override it.
  mock_data "aws_caller_identity" {
    defaults = {
      account_id = "222222222222"
      arn        = "arn:aws:sts::222222222222:assumed-role/FrostGateTerraformOperator/default-session"
    }
  }

  mock_data "aws_iam_policy_document" {
    defaults = {
      json = "{\"Version\":\"2012-10-17\",\"Statement\":[]}"
    }
  }
}

variables {
  provisioning_authorization  = "FG-PRODUCTION-RELEASE-AUTHORITY-001C2.3C/test"
  environment                 = "production"
  region                      = "us-east-1"
  register_account_id         = "111111111111"
  anchor_account_id           = "222222222222"
  register_aws_profile        = "fg-c23-register"
  anchor_aws_profile          = "fg-c23-anchor"
  register_operator_role_name = "FrostGateTerraformOperator"
  anchor_operator_role_name   = "FrostGateTerraformOperator"
  migrator_principal_arn      = "arn:aws:iam::111111111111:role/FrostGateMigrator"
  retention_mode              = "GOVERNANCE"
  retention_days              = 42
  monthly_budget_usd          = 10
  budget_notification_email   = "ops@example.invalid"
  anchor_bucket_name          = "fg-release-anchor-test"
}

# Valid: distinct accounts, each provider a session of its authorized role.
run "valid_distinct_authorized_roles" {
  command = plan

  override_data {
    target = data.aws_caller_identity.register
    values = {
      account_id = "111111111111"
      arn        = "arn:aws:sts::111111111111:assumed-role/FrostGateTerraformOperator/founder-c23c"
    }
  }
  override_data {
    target = data.aws_caller_identity.anchor
    values = {
      account_id = "222222222222"
      arn        = "arn:aws:sts::222222222222:assumed-role/FrostGateTerraformOperator/founder-c23c"
    }
  }
}

# Valid: different authorized role names per account.
run "valid_distinct_role_names" {
  command = plan

  variables {
    register_operator_role_name = "FrostGateRegisterOperator"
    anchor_operator_role_name   = "FrostGateAnchorOperator"
  }

  override_data {
    target = data.aws_caller_identity.register
    values = {
      account_id = "111111111111"
      arn        = "arn:aws:sts::111111111111:assumed-role/FrostGateRegisterOperator/s1"
    }
  }
  override_data {
    target = data.aws_caller_identity.anchor
    values = {
      account_id = "222222222222"
      arn        = "arn:aws:sts::222222222222:assumed-role/FrostGateAnchorOperator/s2"
    }
  }
}

# Correct account, wrong role (administrator) on register.
run "register_admin_role_refused" {
  command = plan

  override_data {
    target = data.aws_caller_identity.register
    values = {
      account_id = "111111111111"
      arn        = "arn:aws:sts::111111111111:assumed-role/AdministratorAccess/founder"
    }
  }
  override_data {
    target = data.aws_caller_identity.anchor
    values = {
      account_id = "222222222222"
      arn        = "arn:aws:sts::222222222222:assumed-role/FrostGateTerraformOperator/s1"
    }
  }

  expect_failures = [data.aws_caller_identity.register]
}

# Correct account, wrong role (SSO admin permission set) on anchor.
run "anchor_wrong_role_refused" {
  command = plan

  override_data {
    target = data.aws_caller_identity.register
    values = {
      account_id = "111111111111"
      arn        = "arn:aws:sts::111111111111:assumed-role/FrostGateTerraformOperator/s1"
    }
  }
  override_data {
    target = data.aws_caller_identity.anchor
    values = {
      account_id = "222222222222"
      arn        = "arn:aws:sts::222222222222:assumed-role/AWSReservedSSO_AdministratorAccess_abc123/founder"
    }
  }

  expect_failures = [data.aws_caller_identity.anchor]
}

# Role-name prefix/suffix must not satisfy the binding.
run "role_name_prefix_refused" {
  command = plan

  override_data {
    target = data.aws_caller_identity.register
    values = {
      account_id = "111111111111"
      arn        = "arn:aws:sts::111111111111:assumed-role/FrostGateTerraformOperatorAdmin/s1"
    }
  }
  override_data {
    target = data.aws_caller_identity.anchor
    values = {
      account_id = "222222222222"
      arn        = "arn:aws:sts::222222222222:assumed-role/FrostGateTerraformOperator/s1"
    }
  }

  expect_failures = [data.aws_caller_identity.register]
}

# Swapped provider identities: register provider sees the anchor account and
# vice versa. Both must be refused.
run "swapped_identities_refused" {
  command = plan

  override_data {
    target = data.aws_caller_identity.register
    values = {
      account_id = "222222222222"
      arn        = "arn:aws:sts::222222222222:assumed-role/FrostGateTerraformOperator/s1"
    }
  }
  override_data {
    target = data.aws_caller_identity.anchor
    values = {
      account_id = "111111111111"
      arn        = "arn:aws:sts::111111111111:assumed-role/FrostGateTerraformOperator/s1"
    }
  }

  expect_failures = [data.aws_caller_identity.register, data.aws_caller_identity.anchor]
}

# Right account id but ARN from another account (inconsistent identity).
run "arn_account_mismatch_refused" {
  command = plan

  override_data {
    target = data.aws_caller_identity.register
    values = {
      account_id = "111111111111"
      arn        = "arn:aws:sts::333333333333:assumed-role/FrostGateTerraformOperator/s1"
    }
  }
  override_data {
    target = data.aws_caller_identity.anchor
    values = {
      account_id = "222222222222"
      arn        = "arn:aws:sts::222222222222:assumed-role/FrostGateTerraformOperator/s1"
    }
  }

  expect_failures = [data.aws_caller_identity.register]
}

# Long-lived IAM user identity refused (session identity check only).
run "iam_user_refused" {
  command = plan

  override_data {
    target = data.aws_caller_identity.register
    values = {
      account_id = "111111111111"
      arn        = "arn:aws:sts::111111111111:assumed-role/FrostGateTerraformOperator/s1"
    }
  }
  override_data {
    target = data.aws_caller_identity.anchor
    values = {
      account_id = "222222222222"
      arn        = "arn:aws:iam::222222222222:user/operator"
    }
  }

  expect_failures = [data.aws_caller_identity.anchor]
}

# Root identity refused.
run "root_refused" {
  command = plan

  override_data {
    target = data.aws_caller_identity.register
    values = {
      account_id = "111111111111"
      arn        = "arn:aws:iam::111111111111:root"
    }
  }
  override_data {
    target = data.aws_caller_identity.anchor
    values = {
      account_id = "222222222222"
      arn        = "arn:aws:sts::222222222222:assumed-role/FrostGateTerraformOperator/s1"
    }
  }

  expect_failures = [data.aws_caller_identity.register]
}

# One shared profile for both providers refused at variable validation.
run "shared_profile_refused" {
  command = plan

  variables {
    anchor_aws_profile = "fg-c23-register"
  }

  expect_failures = [var.anchor_aws_profile]
}

run "default_profile_refused" {
  command = plan

  variables {
    register_aws_profile = "default"
  }

  expect_failures = [var.register_aws_profile]
}

run "role_name_with_path_refused" {
  command = plan

  variables {
    register_operator_role_name = "admin/FrostGateTerraformOperator"
  }

  expect_failures = [var.register_operator_role_name]
}

# D1 regression: "." in a role name is literal, never a regex wildcard.
run "role_name_dot_is_literal" {
  command = plan

  variables {
    register_operator_role_name = "Frost.Gate"
  }

  override_data {
    target = data.aws_caller_identity.register
    values = {
      account_id = "111111111111"
      arn        = "arn:aws:sts::111111111111:assumed-role/FrostXGate/s1"
    }
  }

  expect_failures = [data.aws_caller_identity.register]
}

# D1 regression: "+" in a role name is literal, never a regex quantifier.
run "role_name_plus_is_literal_refused" {
  command = plan

  variables {
    anchor_operator_role_name = "Frost+Gate"
  }

  override_data {
    target = data.aws_caller_identity.anchor
    values = {
      account_id = "222222222222"
      arn        = "arn:aws:sts::222222222222:assumed-role/FrosttttGate/s1"
    }
  }

  expect_failures = [data.aws_caller_identity.anchor]
}

# D1 regression: the exact "+" role session is accepted (no false refusal).
run "role_name_plus_exact_accepted" {
  command = plan

  variables {
    register_operator_role_name = "Frost+Gate"
    anchor_operator_role_name   = "Frost.Gate"
  }

  override_data {
    target = data.aws_caller_identity.register
    values = {
      account_id = "111111111111"
      arn        = "arn:aws:sts::111111111111:assumed-role/Frost+Gate/s1"
    }
  }
  override_data {
    target = data.aws_caller_identity.anchor
    values = {
      account_id = "222222222222"
      arn        = "arn:aws:sts::222222222222:assumed-role/Frost.Gate/s1"
    }
  }
}

# Extra path segment after the session is refused (session anchoring).
run "session_suffix_refused" {
  command = plan

  override_data {
    target = data.aws_caller_identity.register
    values = {
      account_id = "111111111111"
      arn        = "arn:aws:sts::111111111111:assumed-role/FrostGateTerraformOperator/s1/extra"
    }
  }

  expect_failures = [data.aws_caller_identity.register]
}

# Anchor: right account id but ARN from another account.
run "anchor_arn_account_mismatch_refused" {
  command = plan

  override_data {
    target = data.aws_caller_identity.anchor
    values = {
      account_id = "222222222222"
      arn        = "arn:aws:sts::333333333333:assumed-role/FrostGateTerraformOperator/s1"
    }
  }

  expect_failures = [data.aws_caller_identity.anchor]
}

# Other partitions are accepted when account and role match exactly.
run "govcloud_partition_accepted" {
  command = plan

  override_data {
    target = data.aws_caller_identity.register
    values = {
      account_id = "111111111111"
      arn        = "arn:aws-us-gov:sts::111111111111:assumed-role/FrostGateTerraformOperator/s1"
    }
  }
}

# STS session names are 2-64 characters; a 1-character session is malformed.
run "malformed_session_refused" {
  command = plan

  override_data {
    target = data.aws_caller_identity.register
    values = {
      account_id = "111111111111"
      arn        = "arn:aws:sts::111111111111:assumed-role/FrostGateTerraformOperator/s"
    }
  }

  expect_failures = [data.aws_caller_identity.register]
}

# IAM user whose path imitates "<role>/<session>" is refused (sts + assumed-role only).
run "iam_user_path_imitating_role_refused" {
  command = plan

  override_data {
    target = data.aws_caller_identity.register
    values = {
      account_id = "111111111111"
      arn        = "arn:aws:iam::111111111111:user/FrostGateTerraformOperator/s1"
    }
  }

  expect_failures = [data.aws_caller_identity.register]
}

# account_id field disagrees with an otherwise valid ARN: refused by the
# independent account postcondition (defense in depth).
run "account_id_field_mismatch_refused" {
  command = plan

  override_data {
    target = data.aws_caller_identity.register
    values = {
      account_id = "333333333333"
      arn        = "arn:aws:sts::111111111111:assumed-role/FrostGateTerraformOperator/s1"
    }
  }

  expect_failures = [data.aws_caller_identity.register]
}

# Both-provider coverage (D1 corrective closure).
run "register_plus_similar_refused" {
  command = plan

  variables {
    register_operator_role_name = "Frost+Gate"
  }

  override_data {
    target = data.aws_caller_identity.register
    values = {
      account_id = "111111111111"
      arn        = "arn:aws:sts::111111111111:assumed-role/FrosttGate/s1"
    }
  }

  expect_failures = [data.aws_caller_identity.register]
}

run "anchor_dot_similar_refused" {
  command = plan

  variables {
    anchor_operator_role_name = "Frost.Gate"
  }

  override_data {
    target = data.aws_caller_identity.anchor
    values = {
      account_id = "222222222222"
      arn        = "arn:aws:sts::222222222222:assumed-role/Frost-Gate/s1"
    }
  }

  expect_failures = [data.aws_caller_identity.anchor]
}

run "anchor_admin_role_refused" {
  command = plan

  override_data {
    target = data.aws_caller_identity.anchor
    values = {
      account_id = "222222222222"
      arn        = "arn:aws:sts::222222222222:assumed-role/AdministratorAccess/s1"
    }
  }

  expect_failures = [data.aws_caller_identity.anchor]
}

run "register_iam_user_refused" {
  command = plan

  override_data {
    target = data.aws_caller_identity.register
    values = {
      account_id = "111111111111"
      arn        = "arn:aws:iam::111111111111:user/operator"
    }
  }

  expect_failures = [data.aws_caller_identity.register]
}

run "anchor_root_refused" {
  command = plan

  override_data {
    target = data.aws_caller_identity.anchor
    values = {
      account_id = "222222222222"
      arn        = "arn:aws:iam::222222222222:root"
    }
  }

  expect_failures = [data.aws_caller_identity.anchor]
}

run "anchor_malformed_session_refused" {
  command = plan

  override_data {
    target = data.aws_caller_identity.anchor
    values = {
      account_id = "222222222222"
      arn        = "arn:aws:sts::222222222222:assumed-role/FrostGateTerraformOperator/"
    }
  }

  expect_failures = [data.aws_caller_identity.anchor]
}

run "anchor_wrong_account_refused" {
  command = plan

  override_data {
    target = data.aws_caller_identity.anchor
    values = {
      account_id = "333333333333"
      arn        = "arn:aws:sts::333333333333:assumed-role/FrostGateTerraformOperator/s1"
    }
  }

  expect_failures = [data.aws_caller_identity.anchor]
}
