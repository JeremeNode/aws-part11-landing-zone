data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}

locals {
  account_id = data.aws_caller_identity.current.account_id
  partition  = data.aws_partition.current.partition
}

# -----------------------------------------------------------------------------
# IAM Service Role for AWS Config
# -----------------------------------------------------------------------------

data "aws_iam_policy_document" "config_assume" {
  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["config.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "config" {
  name               = "${var.name_prefix}-aws-config-role"
  assume_role_policy = data.aws_iam_policy_document.config_assume.json
}

resource "aws_iam_role_policy_attachment" "config_managed" {
  role       = aws_iam_role.config.name
  policy_arn = "arn:${local.partition}:iam::aws:policy/service-role/AWS_ConfigRole"
}

data "aws_iam_policy_document" "config_delivery" {
  statement {
    sid    = "AllowConfigDeliverSnapshotsToS3"
    effect = "Allow"
    actions = [
      "s3:PutObject",
      "s3:PutObjectAcl"
    ]
    resources = [
      "${var.s3_bucket_arn}/${var.s3_key_prefix}/AWSLogs/${local.account_id}/Config/*"
    ]
    condition {
      test     = "StringEquals"
      variable = "s3:x-amz-acl"
      values   = ["bucket-owner-full-control"]
    }
  }

  statement {
    sid    = "AllowConfigCheckBucketAccess"
    effect = "Allow"
    actions = [
      "s3:GetBucketAcl",
      "s3:ListBucket"
    ]
    resources = [var.s3_bucket_arn]
  }

  statement {
    sid    = "AllowConfigEncryptWithCMK"
    effect = "Allow"
    actions = [
      "kms:Decrypt",
      "kms:Encrypt",
      "kms:GenerateDataKey",
      "kms:DescribeKey"
    ]
    resources = [var.kms_key_arn]
  }
}

resource "aws_iam_role_policy" "config_delivery" {
  name   = "${var.name_prefix}-aws-config-delivery-policy"
  role   = aws_iam_role.config.id
  policy = data.aws_iam_policy_document.config_delivery.json
}

# -----------------------------------------------------------------------------
# AWS Config Recorder & Delivery Channel
# -----------------------------------------------------------------------------

resource "aws_config_configuration_recorder" "this" {
  name     = "${var.name_prefix}-recorder"
  role_arn = aws_iam_role.config.arn

  recording_group {
    all_supported                 = true
    include_global_resource_types = true
  }
}

resource "aws_config_delivery_channel" "this" {
  name           = "${var.name_prefix}-delivery-channel"
  s3_bucket_name = var.s3_bucket_id
  s3_key_prefix  = var.s3_key_prefix
  s3_kms_key_arn = var.kms_key_arn

  snapshot_delivery_properties {
    delivery_frequency = var.delivery_frequency
  }

  # AWS Config checks that it can write to the bucket when the channel is created.
  depends_on = [
    aws_config_configuration_recorder.this,
    aws_iam_role_policy.config_delivery
  ]
}

resource "aws_config_configuration_recorder_status" "this" {
  name       = aws_config_configuration_recorder.this.name
  is_enabled = true

  depends_on = [aws_config_delivery_channel.this]
}

# -----------------------------------------------------------------------------
# Managed AWS Config Rules Tailored for 21 CFR Part 11 / GxP Drift Detection
# -----------------------------------------------------------------------------

locals {
  managed_rules = {
    cloud-trail-enabled = {
      identifier  = "CLOUD_TRAIL_ENABLED"
      description = "Checks that AWS CloudTrail is enabled."
      input       = null
    }
    cloud-trail-log-file-validation-enabled = {
      identifier  = "CLOUD_TRAIL_LOG_FILE_VALIDATION_ENABLED"
      description = "Checks that CloudTrail log file integrity validation is enabled."
      input       = null
    }
    s3-bucket-server-side-encryption-enabled = {
      identifier  = "S3_BUCKET_SERVER_SIDE_ENCRYPTION_ENABLED"
      description = "Checks that S3 buckets enforce server-side encryption."
      input       = null
    }
    s3-bucket-public-read-prohibited = {
      identifier  = "S3_BUCKET_PUBLIC_READ_PROHIBITED"
      description = "Checks that S3 buckets do not allow public read access."
      input       = null
    }
    s3-bucket-public-write-prohibited = {
      identifier  = "S3_BUCKET_PUBLIC_WRITE_PROHIBITED"
      description = "Checks that S3 buckets do not allow public write access."
      input       = null
    }
    s3-bucket-ssl-requests-only = {
      identifier  = "S3_BUCKET_SSL_REQUESTS_ONLY"
      description = "Checks that S3 bucket policies deny non-TLS requests."
      input       = null
    }
    s3-bucket-versioning-enabled = {
      identifier  = "S3_BUCKET_VERSIONING_ENABLED"
      description = "Checks that S3 bucket versioning is enabled."
      input       = null
    }
    iam-user-mfa-enabled = {
      identifier  = "IAM_USER_MFA_ENABLED"
      description = "Checks that AWS IAM users have MFA enabled."
      input       = null
    }
    root-account-mfa-enabled = {
      identifier  = "ROOT_ACCOUNT_MFA_ENABLED"
      description = "Checks that the AWS account root user has MFA enabled."
      input       = null
    }
    kms-cmk-not-scheduled-for-deletion = {
      identifier  = "KMS_CMK_NOT_SCHEDULED_FOR_DELETION"
      description = "Checks that KMS CMKs are not scheduled for deletion."
      input       = null
    }
    cmk-backing-key-rotation-enabled = {
      identifier  = "CMK_BACKING_KEY_ROTATION_ENABLED"
      description = "Checks that automatic key rotation is enabled for KMS CMKs."
      input       = null
    }
    iam-password-policy = {
      identifier  = "IAM_PASSWORD_POLICY"
      description = "Checks that the IAM account password policy meets GxP complexity and rotation thresholds."
      # AWS Config rejects numbers in rule settings, so every value is sent as text.
      input = jsonencode({
        RequireUppercaseCharacters = "true"
        RequireLowercaseCharacters = "true"
        RequireSymbols             = "true"
        RequireNumbers             = "true"
        MinimumPasswordLength      = tostring(var.minimum_password_length)
        PasswordReusePrevention    = tostring(var.password_reuse_prevention)
        MaxPasswordAge             = tostring(var.max_password_age)
      })
    }
  }
}

resource "aws_config_config_rule" "this" {
  for_each    = local.managed_rules
  name        = "${var.name_prefix}-${each.key}"
  description = each.value.description

  source {
    owner             = "AWS"
    source_identifier = each.value.identifier
  }

  input_parameters = each.value.input

  depends_on = [aws_config_configuration_recorder.this]
}
