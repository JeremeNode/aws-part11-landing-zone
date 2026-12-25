variable "bucket_name" {
  description = "Globally unique name for the S3 Object Lock bucket."
  type        = string
}

variable "kms_key_arn" {
  description = "ARN of the KMS Customer-Managed Key used for default SSE-KMS encryption."
  type        = string
}

variable "enable_default_retention" {
  description = "Lock every new object for retention_days. Set to false for the AWS Config bucket: AWS Config cannot deliver to a bucket with default retention."
  type        = bool
  default     = true
}

variable "object_lock_mode" {
  description = "S3 Object Lock default retention mode (COMPLIANCE or GOVERNANCE)."
  type        = string
  default     = "COMPLIANCE"

  validation {
    condition     = contains(["COMPLIANCE", "GOVERNANCE"], var.object_lock_mode)
    error_message = "object_lock_mode must be COMPLIANCE or GOVERNANCE."
  }
}

variable "retention_days" {
  description = "Default Object Lock retention period in days (2555 = ~7 years typical for GxP)."
  type        = number
  default     = 2555

  validation {
    condition     = var.retention_days >= 1
    error_message = "retention_days must be at least 1 day."
  }
}

variable "enable_lifecycle_tiering" {
  description = "Enable cost-optimizing storage tier transitions (GLACIER_IR -> DEEP_ARCHIVE) without expiring records."
  type        = bool
  default     = true
}

variable "glacier_ir_transition_days" {
  description = "Days before transitioning immutable objects to GLACIER_IR."
  type        = number
  default     = 90
}

variable "deep_archive_transition_days" {
  description = "Days before transitioning immutable objects to DEEP_ARCHIVE."
  type        = number
  default     = 365
}

variable "additional_policy_statements_json" {
  description = "Optional list of JSON-encoded IAM policy statements merged into the bucket policy (e.g., CloudTrail or AWS Config delivery permissions)."
  type        = list(string)
  default     = []
}
