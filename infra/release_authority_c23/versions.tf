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
# against any other account. Credentials come from the operator's
# environment at C2.3C time, never from this repository.
provider "aws" {
  alias               = "register"
  region              = var.region
  allowed_account_ids = [var.register_account_id]

  default_tags {
    tags = local.tags
  }
}

provider "aws" {
  alias               = "anchor"
  region              = var.region
  allowed_account_ids = [var.anchor_account_id]

  default_tags {
    tags = local.tags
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
