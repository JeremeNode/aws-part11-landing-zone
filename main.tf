data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}

locals {
  account_id = data.aws_caller_identity.current.account_id
  partition  = data.aws_partition.current.partition

  name_prefix = "${var.project_name}-${var.environment}"

  # Globally unique, deterministic bucket names scoped by account & region
  audit_bucket_name  = "${local.name_prefix}-audit-archive-${local.account_id}-${var.aws_region}"
  config_bucket_name = "${local.name_prefix}-config-snapshots-${local.account_id}-${var.aws_region}"

  cloudtrail_prefix = "cloudtrail"
  config_prefix     = "config"

  audit_bucket_arn  = "arn:${local.partition}:s3:::${local.audit_bucket_name}"
  config_bucket_arn = "arn:${local.partition}:s3:::${local.config_bucket_name}"
}

# -----------------------------------------------------------------------------
# 1. Dedicated KMS Customer-Managed Keys (Automatic Annual Rotation Enabled)
# -----------------------------------------------------------------------------

module "kms" {
  source = "./modules/kms"

  name_prefix             = local.name_prefix
  deletion_window_in_days = var.kms_deletion_window_in_days
  enable_key_rotation     = true
}

# -----------------------------------------------------------------------------
# 2. Additional S3 Bucket Policy Documents for CloudTrail & AWS Config Delivery
# -----------------------------------------------------------------------------

data "aws_iam_policy_document" "cloudtrail_s3_delivery" {
  statement {
    sid    = "AWSCloudTrailAclCheck"
    effect = "Allow"
    principals {
      type        = "Service"
      identifiers = ["cloudtrail.amazonaws.com"]
    }
    actions   = ["s3:GetBucketAcl"]
    resources = [local.audit_bucket_arn]
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [local.account_id]
    }
  }

  statement {
    sid    = "AWSCloudTrailWrite"
    effect = "Allow"
    principals {
      type        = "Service"
      identifiers = ["cloudtrail.amazonaws.com"]
    }
    actions   = ["s3:PutObject"]
    resources = ["${local.audit_bucket_arn}/${local.cloudtrail_prefix}/AWSLogs/${local.account_id}/*"]
    condition {
      test     = "StringEquals"
      variable = "s3:x-amz-acl"
      values   = ["bucket-owner-full-control"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [local.account_id]
    }
  }
}

data "aws_iam_policy_document" "config_s3_delivery" {
  statement {
    sid    = "AWSConfigBucketPermissionsCheck"
    effect = "Allow"
    principals {
      type        = "Service"
      identifiers = ["config.amazonaws.com"]
    }
    actions   = ["s3:GetBucketAcl", "s3:ListBucket"]
    resources = [local.config_bucket_arn]
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [local.account_id]
    }
  }

  statement {
    sid    = "AWSConfigBucketDelivery"
    effect = "Allow"
    principals {
      type        = "Service"
      identifiers = ["config.amazonaws.com"]
    }
    actions   = ["s3:PutObject"]
    resources = ["${local.config_bucket_arn}/${local.config_prefix}/AWSLogs/${local.account_id}/Config/*"]
    condition {
      test     = "StringEquals"
      variable = "s3:x-amz-acl"
      values   = ["bucket-owner-full-control"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [local.account_id]
    }
  }
}

# -----------------------------------------------------------------------------
# 3. S3 Buckets: Immutable Audit Archive & AWS Config Snapshots
# -----------------------------------------------------------------------------

module "s3_audit_archive" {
  source = "./modules/s3_object_lock"

  bucket_name              = local.audit_bucket_name
  kms_key_arn              = module.kms.s3_audit_key_arn
  object_lock_mode         = var.audit_object_lock_mode
  retention_days           = var.audit_retention_days
  enable_lifecycle_tiering = var.enable_lifecycle_tiering

  additional_policy_statements_json = [
    data.aws_iam_policy_document.cloudtrail_s3_delivery.json
  ]
}

module "s3_config_snapshots" {
  source = "./modules/s3_object_lock"

  bucket_name              = local.config_bucket_name
  kms_key_arn              = module.kms.config_key_arn
  enable_lifecycle_tiering = var.enable_lifecycle_tiering

  # AWS Config cannot deliver to a bucket with default retention. Versioning and
  # the bucket policy, which denies deletion, protect these files instead.
  enable_default_retention = false

  additional_policy_statements_json = [
    data.aws_iam_policy_document.config_s3_delivery.json
  ]
}

# -----------------------------------------------------------------------------
# 4. Least-Privilege IAM Baseline, Password Policy & MFA Enforcement
# -----------------------------------------------------------------------------

module "iam_baseline" {
  source = "./modules/iam_baseline"

  name_prefix               = local.name_prefix
  audit_bucket_arn          = module.s3_audit_archive.bucket_arn
  config_bucket_arn         = module.s3_config_snapshots.bucket_arn
  kms_key_arns              = module.kms.all_key_arns
  minimum_password_length   = var.iam_minimum_password_length
  max_password_age          = var.iam_max_password_age
  password_reuse_prevention = var.iam_password_reuse_prevention
  create_iam_groups         = var.create_iam_groups
}

# -----------------------------------------------------------------------------
# 5. AWS CloudTrail with Log-File Integrity Validation & Security Alarms
# -----------------------------------------------------------------------------

module "cloudtrail" {
  source = "./modules/cloudtrail"

  name_prefix              = local.name_prefix
  s3_bucket_id             = module.s3_audit_archive.bucket_id
  s3_key_prefix            = local.cloudtrail_prefix
  kms_key_arn              = module.kms.cloudtrail_key_arn
  is_organization_trail    = var.is_organization_trail
  log_retention_days       = var.cloudwatch_log_retention_days
  create_alarm_sns_topic   = var.create_alarm_sns_topic
  alarm_notification_email = var.alarm_notification_email
}

# -----------------------------------------------------------------------------
# 6. AWS Config Continuous Drift Detection & GxP Managed Rules
# -----------------------------------------------------------------------------

module "config" {
  source = "./modules/config"

  name_prefix               = local.name_prefix
  s3_bucket_id              = module.s3_config_snapshots.bucket_id
  s3_bucket_arn             = module.s3_config_snapshots.bucket_arn
  s3_key_prefix             = local.config_prefix
  kms_key_arn               = module.kms.config_key_arn
  delivery_frequency        = var.config_snapshot_delivery_frequency
  minimum_password_length   = var.iam_minimum_password_length
  max_password_age          = var.iam_max_password_age
  password_reuse_prevention = var.iam_password_reuse_prevention
}
