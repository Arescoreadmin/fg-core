# =============================================================================
# FG-PRODUCTION-RELEASE-AUTHORITY-001C2.3A — SPECIFICATION ONLY. NEVER APPLIED.
#
# Reviewed infrastructure specification for the release-authority providers:
# the replay register (DynamoDB, register account) and the independent
# recovery anchor (S3 Object Lock, anchor account). Provisioning is Stage
# C2.3C and needs its own founder authorization (procurement, account
# ownership, budget, retention mode). No backend is configured on purpose:
# this module has no state and must not be applied from this repository
# until C2.3C is authorized.
#
# COST-BEARING when applied. See README.md and
# docs/security/FG_PRODUCTION_RELEASE_AUTHORITY_001C2_3A.md (cost model).
# =============================================================================

terraform {
  required_version = "~> 1.16"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.64"
    }
  }
}

# Two accounts, two providers. allowed_account_ids refuses to plan or apply
# against any other account. Each provider reads its own named profile
# (C2.3C REPAIR), so one ambient credential set cannot serve both accounts.
# Credentials come from the operator's AWS config at C2.3C time, never from
# this repository.
provider "aws" {
  alias               = "register"
  region              = var.region
  profile             = var.register_aws_profile
  allowed_account_ids = [var.register_account_id]

  default_tags {
    tags = local.tags
  }
}

provider "aws" {
  alias               = "anchor"
  region              = var.region
  profile             = var.anchor_aws_profile
  allowed_account_ids = [var.anchor_account_id]

  default_tags {
    tags = local.tags
  }
}

# Blocking identity binding (postconditions fail the plan; not warning-only
# check blocks). Each provider must run as a session of its authorized
# operator role in its own account. An assumed-role ARN shows the session is
# temporary STS; it does NOT prove upstream credential provenance.
data "aws_caller_identity" "register" {
  provider = aws.register

  lifecycle {
    postcondition {
      condition     = self.account_id == var.register_account_id
      error_message = "register provider identity is not in register_account_id."
    }
    postcondition {
      condition     = can(regex("^arn:aws[a-z-]*:sts::${var.register_account_id}:assumed-role/${var.register_operator_role_name}/[^/]+$", self.arn))
      error_message = "register provider must run as an assumed-role session of register_operator_role_name in register_account_id (IAM users, root and other roles are refused)."
    }
  }
}

data "aws_caller_identity" "anchor" {
  provider = aws.anchor

  lifecycle {
    postcondition {
      condition     = self.account_id == var.anchor_account_id
      error_message = "anchor provider identity is not in anchor_account_id."
    }
    postcondition {
      condition     = can(regex("^arn:aws[a-z-]*:sts::${var.anchor_account_id}:assumed-role/${var.anchor_operator_role_name}/[^/]+$", self.arn))
      error_message = "anchor provider must run as an assumed-role session of anchor_operator_role_name in anchor_account_id (IAM users, root and other roles are refused)."
    }
  }
}

locals {
  tags = {
    "fg:system"        = "release-authority"
    "fg:stage"         = "C2.3"
    "fg:environment"   = var.environment
    "fg:authorization" = var.provisioning_authorization
  }
}
