# Independent recovery anchor (anchor account). Access pattern:
# api/release_anchor_s3.py (conditional PutObject with explicit Object Lock
# retention, ListObjectVersions, GetObject per version).
#
# Object Lock protects stored VERSIONS. It does not stop new versions or
# delete markers (AWS documentation); the adapter detects both on read.

resource "aws_s3_bucket" "anchor" {
  provider = aws.anchor

  bucket              = var.anchor_bucket_name
  object_lock_enabled = true

  lifecycle {
    prevent_destroy = true

    precondition {
      condition     = var.register_account_id != var.anchor_account_id
      error_message = "The register and the anchor must live in different accounts."
    }

    precondition {
      condition = var.retention_mode == "GOVERNANCE" || can(regex(
        "^FG-PRODUCTION-RELEASE-AUTHORITY-001C2\\.3C/COMPLIANCE/[A-Za-z0-9._-]{1,64}$",
        var.compliance_mode_authorization,
      ))
      error_message = "COMPLIANCE retention is irreversible and needs a separate founder approval reference."
    }
  }
}

resource "aws_s3_bucket_versioning" "anchor" {
  provider = aws.anchor

  bucket = aws_s3_bucket.anchor.id

  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_object_lock_configuration" "anchor" {
  provider = aws.anchor

  bucket = aws_s3_bucket.anchor.id

  rule {
    default_retention {
      mode = var.retention_mode
      days = var.retention_days
    }
  }

  depends_on = [aws_s3_bucket_versioning.anchor]
}

resource "aws_s3_bucket_public_access_block" "anchor" {
  provider = aws.anchor

  bucket                  = aws_s3_bucket.anchor.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_ownership_controls" "anchor" {
  provider = aws.anchor

  bucket = aws_s3_bucket.anchor.id

  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

# SSE-S3: no KMS key charge and no key administrator to separate.
resource "aws_s3_bucket_server_side_encryption_configuration" "anchor" {
  provider = aws.anchor

  bucket = aws_s3_bucket.anchor.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

data "aws_iam_policy_document" "anchor_bucket" {
  provider = aws.anchor

  statement {
    sid     = "DenyInsecureTransport"
    effect  = "Deny"
    actions = ["s3:*"]
    resources = [
      aws_s3_bucket.anchor.arn,
      "${aws_s3_bucket.anchor.arn}/*",
    ]

    principals {
      type        = "*"
      identifiers = ["*"]
    }

    condition {
      test     = "Bool"
      variable = "aws:SecureTransport"
      values   = ["false"]
    }
  }

  # No principal (including account administrators acting through IAM)
  # removes, hides or unlocks evidence through this bucket. Changing this
  # policy is itself an administrator action: see the administrative
  # separation section of the design document.
  statement {
    sid    = "DenyEvidenceRemovalAndRetentionChanges"
    effect = "Deny"
    actions = [
      "s3:DeleteObject",
      "s3:DeleteObjectVersion",
      "s3:BypassGovernanceRetention",
      "s3:PutObjectRetention",
      "s3:PutObjectLegalHold",
      "s3:PutLifecycleConfiguration",
    ]
    resources = [
      aws_s3_bucket.anchor.arn,
      "${aws_s3_bucket.anchor.arn}/*",
    ]

    principals {
      type        = "*"
      identifiers = ["*"]
    }
  }

  # Every write must carry Object Lock retention. (s3:object-lock-mode is a
  # documented PutObject condition key; the If-None-Match condition key must
  # be confirmed against the service at C2.3C before relying on it.)
  statement {
    sid       = "DenyWritesWithoutRetention"
    effect    = "Deny"
    actions   = ["s3:PutObject"]
    resources = ["${aws_s3_bucket.anchor.arn}/*"]

    principals {
      type        = "*"
      identifiers = ["*"]
    }

    condition {
      test     = "Null"
      variable = "s3:object-lock-mode"
      values   = ["true"]
    }
  }
}

resource "aws_s3_bucket_policy" "anchor" {
  provider = aws.anchor

  bucket = aws_s3_bucket.anchor.id
  policy = data.aws_iam_policy_document.anchor_bucket.json

  depends_on = [aws_s3_bucket_public_access_block.anchor]
}

data "aws_iam_policy_document" "anchor_trust" {
  provider = aws.anchor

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
      values   = ["fg-release-anchor-writer"]
    }
  }
}

resource "aws_iam_role" "anchor_writer" {
  provider = aws.anchor

  name                 = "fg-release-anchor-writer-${var.environment}"
  assume_role_policy   = data.aws_iam_policy_document.anchor_trust.json
  max_session_duration = 3600
}

data "aws_iam_policy_document" "anchor_writer" {
  provider = aws.anchor

  statement {
    sid = "AppendAndReadEvidence"
    actions = [
      "s3:PutObject",
      "s3:GetObject",
      "s3:GetObjectVersion",
      "s3:GetObjectRetention",
    ]
    resources = ["${aws_s3_bucket.anchor.arn}/${var.anchor_prefix}*"]
  }

  statement {
    sid = "ListVersionsAndVerifyConfiguration"
    actions = [
      "s3:ListBucketVersions",
      "s3:GetBucketVersioning",
      "s3:GetBucketObjectLockConfiguration",
    ]
    resources = [aws_s3_bucket.anchor.arn]
  }
}

resource "aws_iam_role_policy" "anchor_writer" {
  provider = aws.anchor

  name   = "release-anchor-writer"
  role   = aws_iam_role.anchor_writer.id
  policy = data.aws_iam_policy_document.anchor_writer.json
}
