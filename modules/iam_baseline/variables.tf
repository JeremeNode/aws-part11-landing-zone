variable "name_prefix" {
  description = "Prefix for IAM roles, groups, and managed policies."
  type        = string
}

variable "audit_bucket_arn" {
  description = "ARN of the immutable S3 audit archive bucket."
  type        = string
}

variable "config_bucket_arn" {
  description = "ARN of the immutable AWS Config snapshots S3 bucket."
  type        = string
}

variable "kms_key_arns" {
  description = "List of regulated CMK ARNs managed by the landing zone."
  type        = list(string)
}

variable "minimum_password_length" {
  description = "Minimum IAM password length."
  type        = number
  default     = 14
}

variable "max_password_age" {
  description = "Maximum password age in days before rotation is required."
  type        = number
  default     = 90
}

variable "password_reuse_prevention" {
  description = "Number of previous passwords prevented from reuse."
  type        = number
  default     = 24
}

variable "create_iam_groups" {
  description = "Whether to create IAM groups for Admins, Auditors, and Developers."
  type        = bool
  default     = true
}
