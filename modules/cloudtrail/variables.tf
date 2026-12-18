variable "name_prefix" {
  description = "Prefix for CloudTrail, CloudWatch Logs, IAM, and alarm resources."
  type        = string
}

variable "s3_bucket_id" {
  description = "Name/ID of the S3 Object Lock audit archive bucket."
  type        = string
}

variable "s3_key_prefix" {
  description = "S3 key prefix for CloudTrail log delivery."
  type        = string
  default     = "cloudtrail"
}

variable "kms_key_arn" {
  description = "ARN of the dedicated KMS CMK encrypting CloudTrail logs and CloudWatch Logs."
  type        = string
}

variable "is_organization_trail" {
  description = "Enable organization-wide trail (must run from AWS Organizations management or delegated admin account)."
  type        = bool
  default     = false
}

variable "log_retention_days" {
  description = "CloudWatch Logs retention period in days for operational querying."
  type        = number
  default     = 365
}

variable "create_alarm_sns_topic" {
  description = "Create a KMS-encrypted SNS topic to receive CloudWatch security alarms."
  type        = bool
  default     = true
}

variable "alarm_notification_email" {
  description = "Optional email endpoint subscribed to the SNS alarm topic."
  type        = string
  default     = ""
}
