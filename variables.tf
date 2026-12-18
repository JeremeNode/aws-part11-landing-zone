variable "aws_region" {
  description = "Primary AWS region where landing zone resources are deployed."
  type        = string
  default     = "us-east-1"
}

variable "project_name" {
  description = "Short slug used to prefix resource names (lowercase letters, numbers, hyphens)."
  type        = string
  default     = "gxp-part11-lz"

  validation {
    condition     = can(regex("^[a-z0-9-]+$", var.project_name)) && length(var.project_name) <= 32
    error_message = "project_name must be <= 32 characters and contain only lowercase letters, numbers, and hyphens."
  }
}

variable "environment" {
  description = "Deployment environment label (e.g., dev, val, prod)."
  type        = string
  default     = "prod"

  validation {
    condition     = contains(["sandbox", "dev", "val", "qa", "prod"], var.environment)
    error_message = "environment must be one of: sandbox, dev, val, qa, prod."
  }
}

variable "gxp_classification" {
  description = "GxP system classification tag (e.g., GxP-Direct, GxP-Indirect, Non-GxP-Sandbox)."
  type        = string
  default     = "GxP-Indirect"
}

variable "owner_team" {
  description = "Team or functional owner responsible for the landing zone (e.g., Pharma-Cloud-Platform)."
  type        = string
  default     = "Cloud-Platform-QA"
}

variable "additional_tags" {
  description = "Optional extra tags merged onto all taggable resources via provider default_tags."
  type        = map(string)
  default     = {}
}

# -----------------------------------------------------------------------------
# KMS Settings
# -----------------------------------------------------------------------------

variable "kms_deletion_window_in_days" {
  description = "Waiting period (7-30 days) before a scheduled CMK deletion completes."
  type        = number
  default     = 30

  validation {
    condition     = var.kms_deletion_window_in_days >= 7 && var.kms_deletion_window_in_days <= 30
    error_message = "kms_deletion_window_in_days must be between 7 and 30."
  }
}

# -----------------------------------------------------------------------------
# S3 Object Lock Retention Settings
# -----------------------------------------------------------------------------

variable "audit_object_lock_mode" {
  description = "S3 Object Lock default retention mode for audit records bucket (COMPLIANCE recommended for Part 11 alignment)."
  type        = string
  default     = "COMPLIANCE"

  validation {
    condition     = contains(["COMPLIANCE", "GOVERNANCE"], var.audit_object_lock_mode)
    error_message = "audit_object_lock_mode must be COMPLIANCE or GOVERNANCE."
  }
}

variable "audit_retention_days" {
  description = "Immutable retention period in days for the audit archive bucket. Default 2555 days (~7 years). Use a small value (e.g., 1) ONLY in disposable test accounts."
  type        = number
  default     = 2555

  validation {
    condition     = var.audit_retention_days >= 1
    error_message = "audit_retention_days must be at least 1 day."
  }
}

variable "config_object_lock_mode" {
  description = "S3 Object Lock default retention mode for AWS Config snapshots bucket."
  type        = string
  default     = "COMPLIANCE"

  validation {
    condition     = contains(["COMPLIANCE", "GOVERNANCE"], var.config_object_lock_mode)
    error_message = "config_object_lock_mode must be COMPLIANCE or GOVERNANCE."
  }
}

variable "config_retention_days" {
  description = "Immutable retention period in days for AWS Config snapshots. Default 2555 days (~7 years)."
  type        = number
  default     = 2555

  validation {
    condition     = var.config_retention_days >= 1
    error_message = "config_retention_days must be at least 1 day."
  }
}

variable "enable_lifecycle_tiering" {
  description = "Transition older immutable audit/config objects to Glacier Instant Retrieval and Deep Archive without expiring them."
  type        = bool
  default     = true
}

# -----------------------------------------------------------------------------
# IAM Password Policy & Role Settings
# -----------------------------------------------------------------------------

variable "iam_minimum_password_length" {
  description = "Minimum IAM password length (14+ recommended)."
  type        = number
  default     = 14

  validation {
    condition     = var.iam_minimum_password_length >= 14 && var.iam_minimum_password_length <= 128
    error_message = "iam_minimum_password_length must be between 14 and 128."
  }
}

variable "iam_max_password_age" {
  description = "Maximum IAM password age in days before rotation is required."
  type        = number
  default     = 90

  validation {
    condition     = var.iam_max_password_age >= 1 && var.iam_max_password_age <= 1095
    error_message = "iam_max_password_age must be between 1 and 1095."
  }
}

variable "iam_password_reuse_prevention" {
  description = "Number of previous passwords prevented from reuse."
  type        = number
  default     = 24

  validation {
    condition     = var.iam_password_reuse_prevention >= 1 && var.iam_password_reuse_prevention <= 24
    error_message = "iam_password_reuse_prevention must be between 1 and 24."
  }
}

variable "create_iam_groups" {
  description = "Create IAM groups (Admins, Auditors, Developers) wired to assume the corresponding RBAC roles with MFA."
  type        = bool
  default     = true
}

# -----------------------------------------------------------------------------
# CloudTrail & Monitoring Settings
# -----------------------------------------------------------------------------

variable "is_organization_trail" {
  description = "Set true only when deploying from an AWS Organizations management account or delegated admin."
  type        = bool
  default     = false
}

variable "cloudwatch_log_retention_days" {
  description = "Retention period in days for operational CloudTrail logs in CloudWatch Logs (long-term archive stays in S3 Object Lock)."
  type        = number
  default     = 365
}

variable "create_alarm_sns_topic" {
  description = "Create an KMS-encrypted SNS topic for CloudTrail security/integrity metric alarms."
  type        = bool
  default     = true
}

variable "alarm_notification_email" {
  description = "Optional email address to subscribe to the CloudTrail alarm SNS topic. Leave empty to skip subscription."
  type        = string
  default     = ""
}

# -----------------------------------------------------------------------------
# AWS Config Settings
# -----------------------------------------------------------------------------

variable "config_snapshot_delivery_frequency" {
  description = "How often AWS Config delivers configuration snapshots to S3."
  type        = string
  default     = "TwentyFour_Hours"

  validation {
    condition = contains([
      "One_Hour",
      "Three_Hours",
      "Six_Hours",
      "Twelve_Hours",
      "TwentyFour_Hours"
    ], var.config_snapshot_delivery_frequency)
    error_message = "Invalid config_snapshot_delivery_frequency value."
  }
}
