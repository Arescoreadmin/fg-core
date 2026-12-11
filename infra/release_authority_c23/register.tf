# Replay register (register account). Layout and access pattern:
# api/release_register_dynamodb.py (pk/sk strings, conditional Put and
# ConditionCheck inside TransactWriteItems, strongly consistent reads).

resource "aws_dynamodb_table" "register" {
  provider = aws.register

  name                        = var.register_table_name
  billing_mode                = "PAY_PER_REQUEST"
  table_class                 = "STANDARD"
  hash_key                    = "pk"
  range_key                   = "sk"
  deletion_protection_enabled = true

  attribute {
    name = "pk"
    type = "S"
  }

  attribute {
    name = "sk"
    type = "S"
  }

  # Continuous backups. A restore creates a NEW table; restoring over the
  # live register is exactly the rollback the recovery anchor detects.
  point_in_time_recovery {
    enabled = true
  }

  # AWS owned key (no KMS key charge). A customer managed key adds
  # $1/month plus requests and a key-administration authority to separate.
  server_side_encryption {
    enabled = false
  }

  lifecycle {
    prevent_destroy = true

    precondition {
      condition     = var.register_account_id != var.anchor_account_id
      error_message = "The register and the anchor must live in different accounts."
    }
  }
}

data "aws_iam_policy_document" "register_trust" {
  provider = aws.register

  statement {
    actions = ["sts:AssumeRole"]

    principals {
      type        = "AWS"
      identifiers = [var.migrator_principal_arn]
    }

    # C2.3B: this role is assumable only under its own purpose-specific
    # session name (api/release_continuity.py); the migrator assumes the
    # register writer and the anchor writer as separate sessions
    condition {
      test     = "StringEquals"
      variable = "sts:RoleSessionName"
      values   = ["fg-release-register-writer"]
    }
  }
}

resource "aws_iam_role" "register_writer" {
  provider = aws.register

  name                 = "fg-release-register-writer-${var.environment}"
  assume_role_policy   = data.aws_iam_policy_document.register_trust.json
  max_session_duration = 3600
}

data "aws_iam_policy_document" "register_writer" {
  provider = aws.register

  statement {
    sid = "ConditionalWritesAndConsistentReads"
    actions = [
      "dynamodb:GetItem",
      "dynamodb:Query",
      "dynamodb:PutItem",
      "dynamodb:ConditionCheckItem",
    ]
    resources = [aws_dynamodb_table.register.arn]
  }

  # Nothing is ever updated or removed by the writer; table-level and
  # backup/restore authority belongs to a separate register administrator.
  statement {
    sid    = "NoDestructiveOrAdministrativeActions"
    effect = "Deny"
    actions = [
      "dynamodb:UpdateItem",
      "dynamodb:DeleteItem",
      "dynamodb:BatchWriteItem",
      "dynamodb:DeleteTable",
      "dynamodb:UpdateTable",
      "dynamodb:UpdateContinuousBackups",
      "dynamodb:RestoreTableFromBackup",
      "dynamodb:RestoreTableToPointInTime",
      "dynamodb:DeleteBackup",
      "dynamodb:PartiQLUpdate",
      "dynamodb:PartiQLDelete",
      "dynamodb:PartiQLInsert",
    ]
    resources = ["*"]
  }
}

resource "aws_iam_role_policy" "register_writer" {
  provider = aws.register

  name   = "release-register-writer"
  role   = aws_iam_role.register_writer.id
  policy = data.aws_iam_policy_document.register_writer.json
}
