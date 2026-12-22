# Every identifier is an input. Nothing here names a real account, principal,
# bucket or address; synthetic values are used only in tests and examples.

variable "provisioning_authorization" {
  description = "Founder authorization reference for Stage C2.3C provisioning. Required; the module cannot be planned without it."
  type        = string

  validation {
    condition     = can(regex("^FG-PRODUCTION-RELEASE-AUTHORITY-001C2\\.3C/[A-Za-z0-9._-]{1,64}$", var.provisioning_authorization))
    error_message = "provisioning_authorization must reference a FG-PRODUCTION-RELEASE-AUTHORITY-001C2.3C founder authorization."
  }
}

variable "environment" {
  description = "Release environment (FG_RELEASE_ENVIRONMENT), e.g. a disposable test environment."
  type        = string

  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{1,30}$", var.environment))
    error_message = "environment must be a short lowercase identifier."
  }
}

variable "region" {
  description = "AWS region for both providers."
  type        = string
}

variable "register_account_id" {
  description = "Account that holds the replay register table."
  type        = string

  validation {
    condition     = can(regex("^[0-9]{12}$", var.register_account_id))
    error_message = "register_account_id must be a 12-digit account id."
  }
}

variable "anchor_account_id" {
  description = "Account that holds the recovery anchor bucket. Must differ from the register account."
  type        = string

  validation {
    condition     = can(regex("^[0-9]{12}$", var.anchor_account_id))
    error_message = "anchor_account_id must be a 12-digit account id."
  }
}

# C2.3C provider credential binding (REPAIR). Each provider reads its own
# named profile, so one ambient credential set cannot serve both accounts.
# Profiles live in the operator's AWS config at C2.3C time, never here.
variable "register_aws_profile" {
  description = "Named AWS profile for the register provider only. Not \"default\"; must differ from anchor_aws_profile."
  type        = string

  validation {
    condition     = can(regex("^[A-Za-z0-9_.+-]{1,64}$", var.register_aws_profile)) && var.register_aws_profile != "default"
    error_message = "register_aws_profile must be a named profile (1-64 chars [A-Za-z0-9_.+-]) and not \"default\"."
  }
}

variable "anchor_aws_profile" {
  description = "Named AWS profile for the anchor provider only. Not \"default\"; must differ from register_aws_profile."
  type        = string

  validation {
    condition     = can(regex("^[A-Za-z0-9_.+-]{1,64}$", var.anchor_aws_profile)) && var.anchor_aws_profile != "default"
    error_message = "anchor_aws_profile must be a named profile (1-64 chars [A-Za-z0-9_.+-]) and not \"default\"."
  }

  validation {
    condition     = var.anchor_aws_profile != var.register_aws_profile
    error_message = "anchor_aws_profile and register_aws_profile must differ: one credential set must not serve both accounts."
  }
}

# Authorized operator role per account. The plan is refused unless each
# provider's caller is a session of exactly this role in exactly its
# account (any other role, including administrator roles, is rejected).
# This binds the SESSION identity only; it does not prove how the upstream
# credentials that assumed the role were issued (that is a custody control:
# founder-issued temporary STS, no permanent keys).
variable "register_operator_role_name" {
  description = "IAM role name (no path) whose assumed-role session the register provider must run as."
  type        = string

  validation {
    condition     = can(regex("^[A-Za-z0-9+=,.@_-]{1,64}$", var.register_operator_role_name))
    error_message = "register_operator_role_name must be an IAM role name (1-64 chars, no path)."
  }
}

variable "anchor_operator_role_name" {
  description = "IAM role name (no path) whose assumed-role session the anchor provider must run as."
  type        = string

  validation {
    condition     = can(regex("^[A-Za-z0-9+=,.@_-]{1,64}$", var.anchor_operator_role_name))
    error_message = "anchor_operator_role_name must be an IAM role name (1-64 chars, no path)."
  }
}

variable "migrator_principal_arn" {
  description = "IAM role ARN of the dedicated migrator runtime (the only principal that may assume the writer roles). Never the API runtime."
  type        = string

  validation {
    condition     = can(regex("^arn:aws[a-z-]*:iam::[0-9]{12}:role/[A-Za-z0-9+=,.@_/-]{1,512}$", var.migrator_principal_arn))
    error_message = "migrator_principal_arn must be an IAM role ARN."
  }
}

variable "register_table_name" {
  description = "Replay register table name (FG_RELEASE_REGISTER_DYNAMODB_TABLE)."
  type        = string
  default     = "fg-release-register"
}

variable "anchor_bucket_name" {
  description = "Recovery anchor bucket name (FG_RELEASE_ANCHOR_S3_BUCKET). Globally unique."
  type        = string
}

variable "anchor_prefix" {
  description = "Object key prefix (FG_RELEASE_ANCHOR_S3_PREFIX)."
  type        = string
  default     = "fg-release-anchor/v1/"
}

variable "retention_mode" {
  description = "Object Lock default retention mode. GOVERNANCE for disposable testing; COMPLIANCE is irreversible and needs separate founder approval."
  type        = string
  default     = "GOVERNANCE"

  validation {
    condition     = contains(["GOVERNANCE", "COMPLIANCE"], var.retention_mode)
    error_message = "retention_mode must be GOVERNANCE or COMPLIANCE."
  }
}

variable "compliance_mode_authorization" {
  description = "Separate founder approval reference, required only when retention_mode is COMPLIANCE."
  type        = string
  default     = ""
}

variable "retention_days" {
  description = "Default retention in days. Must exceed the longest database backup retention plus the restore-detection window, and the chain lifetime until anchor checkpointing exists."
  type        = number
  default     = 1

  validation {
    condition     = var.retention_days >= 1 && var.retention_days <= 36500 && floor(var.retention_days) == var.retention_days
    error_message = "retention_days must be an integer between 1 and 36500."
  }
}

variable "monthly_budget_usd" {
  description = "Planning ceiling per account (notification only; AWS Budgets does not stop spending)."
  type        = number
  default     = 10
}

variable "budget_notification_email" {
  description = "Recipient for budget notifications."
  type        = string
}
