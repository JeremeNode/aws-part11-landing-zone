data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}
data "aws_region" "current" {}

locals {
  account_id = data.aws_caller_identity.current.account_id
  partition  = data.aws_partition.current.partition
  region     = data.aws_region.current.name
}

# -----------------------------------------------------------------------------
# KMS CMK: CloudTrail Logs & CloudWatch Log Group
# -----------------------------------------------------------------------------

data "aws_iam_policy_document" "cloudtrail_kms" {
  statement {
    sid    = "EnableAccountRootKeyManagement"
    effect = "Allow"
    principals {
      type        = "AWS"
      identifiers = ["arn:${local.partition}:iam::${local.account_id}:root"]
    }
    actions   = ["kms:*"]
    resources = ["*"]
  }

  statement {
    sid    = "AllowCloudTrailEncryptLogs"
    effect = "Allow"
    principals {
      type        = "Service"
      identifiers = ["cloudtrail.amazonaws.com"]
    }
    actions = [
      "kms:GenerateDataKey*",
      "kms:DescribeKey"
    ]
    resources = ["*"]
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [local.account_id]
    }
    condition {
      test     = "StringLike"
      variable = "kms:EncryptionContext:aws:cloudtrail:arn"
      values   = ["arn:${local.partition}:cloudtrail:*:${local.account_id}:trail/*"]
    }
  }

  statement {
    sid    = "AllowCloudTrailDescribeKey"
    effect = "Allow"
    principals {
      type        = "Service"
      identifiers = ["cloudtrail.amazonaws.com"]
    }
    actions   = ["kms:DescribeKey"]
    resources = ["*"]
  }

  # The buckets use S3 Bucket Keys, so CloudTrail needs kms:Decrypt to create the trail.
  # AWS documents this statement without a source condition.
  statement {
    sid    = "AllowCloudTrailDecryptTrail"
    effect = "Allow"
    principals {
      type        = "Service"
      identifiers = ["cloudtrail.amazonaws.com"]
    }
    actions   = ["kms:Decrypt"]
    resources = ["*"]
  }

  # The alarm topic is encrypted with this key, so CloudWatch needs the key to send an alert.
  statement {
    sid    = "AllowCloudWatchAlarmsPublishToEncryptedTopic"
    effect = "Allow"
    principals {
      type        = "Service"
      identifiers = ["cloudwatch.amazonaws.com"]
    }
    actions = [
      "kms:Decrypt",
      "kms:GenerateDataKey*"
    ]
    resources = ["*"]
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [local.account_id]
    }
  }

  statement {
    sid    = "AllowCloudWatchLogsUseKey"
    effect = "Allow"
    principals {
      type        = "Service"
      identifiers = ["logs.${local.region}.amazonaws.com"]
    }
    actions = [
      "kms:Encrypt*",
      "kms:Decrypt*",
      "kms:ReEncrypt*",
      "kms:GenerateDataKey*",
      "kms:Describe*"
    ]
    resources = ["*"]
    condition {
      test     = "ArnLike"
      variable = "kms:EncryptionContext:aws:logs:arn"
      values   = ["arn:${local.partition}:logs:${local.region}:${local.account_id}:log-group:*"]
    }
  }
}

resource "aws_kms_key" "cloudtrail" {
  description             = "CMK for CloudTrail audit trail logs and CloudWatch Logs (${var.name_prefix})"
  deletion_window_in_days = var.deletion_window_in_days
  enable_key_rotation     = var.enable_key_rotation
  policy                  = data.aws_iam_policy_document.cloudtrail_kms.json

  tags = {
    Name    = "${var.name_prefix}-cloudtrail-cmk"
    Purpose = "CloudTrail-Encryption"
  }
}

resource "aws_kms_alias" "cloudtrail" {
  name          = "alias/${var.name_prefix}-cloudtrail"
  target_key_id = aws_kms_key.cloudtrail.key_id
}

# -----------------------------------------------------------------------------
# KMS CMK: S3 Object Lock Audit Archive Bucket
# -----------------------------------------------------------------------------

data "aws_iam_policy_document" "s3_audit_kms" {
  statement {
    sid    = "EnableAccountRootKeyManagement"
    effect = "Allow"
    principals {
      type        = "AWS"
      identifiers = ["arn:${local.partition}:iam::${local.account_id}:root"]
    }
    actions   = ["kms:*"]
    resources = ["*"]
  }

  statement {
    sid    = "AllowCloudTrailWriteEncryptedObjects"
    effect = "Allow"
    principals {
      type        = "Service"
      identifiers = ["cloudtrail.amazonaws.com"]
    }
    actions = [
      "kms:Decrypt",
      "kms:GenerateDataKey*",
      "kms:DescribeKey"
    ]
    resources = ["*"]
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [local.account_id]
    }
  }
}

resource "aws_kms_key" "s3_audit" {
  description             = "CMK for immutable S3 Object Lock audit archive (${var.name_prefix})"
  deletion_window_in_days = var.deletion_window_in_days
  enable_key_rotation     = var.enable_key_rotation
  policy                  = data.aws_iam_policy_document.s3_audit_kms.json

  tags = {
    Name    = "${var.name_prefix}-s3-audit-cmk"
    Purpose = "S3-Audit-Archive-Encryption"
  }
}

resource "aws_kms_alias" "s3_audit" {
  name          = "alias/${var.name_prefix}-s3-audit"
  target_key_id = aws_kms_key.s3_audit.key_id
}

# -----------------------------------------------------------------------------
# KMS CMK: AWS Config Snapshots & Delivery
# -----------------------------------------------------------------------------

data "aws_iam_policy_document" "config_kms" {
  statement {
    sid    = "EnableAccountRootKeyManagement"
    effect = "Allow"
    principals {
      type        = "AWS"
      identifiers = ["arn:${local.partition}:iam::${local.account_id}:root"]
    }
    actions   = ["kms:*"]
    resources = ["*"]
  }

  statement {
    sid    = "AllowConfigServiceUseKey"
    effect = "Allow"
    principals {
      type        = "Service"
      identifiers = ["config.amazonaws.com"]
    }
    actions = [
      "kms:GenerateDataKey*",
      "kms:Encrypt",
      "kms:Decrypt",
      "kms:DescribeKey"
    ]
    resources = ["*"]
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [local.account_id]
    }
  }
}

resource "aws_kms_key" "config" {
  description             = "CMK for AWS Config snapshots and history delivery (${var.name_prefix})"
  deletion_window_in_days = var.deletion_window_in_days
  enable_key_rotation     = var.enable_key_rotation
  policy                  = data.aws_iam_policy_document.config_kms.json

  tags = {
    Name    = "${var.name_prefix}-config-cmk"
    Purpose = "AWS-Config-Encryption"
  }
}

resource "aws_kms_alias" "config" {
  name          = "alias/${var.name_prefix}-config"
  target_key_id = aws_kms_key.config.key_id
}
