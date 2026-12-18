variable "name_prefix" {
  description = "Prefix used for KMS key alias names and descriptions."
  type        = string
}

variable "deletion_window_in_days" {
  description = "Waiting period (7-30 days) before scheduled CMK deletion takes effect."
  type        = number
  default     = 30

  validation {
    condition     = var.deletion_window_in_days >= 7 && var.deletion_window_in_days <= 30
    error_message = "deletion_window_in_days must be between 7 and 30."
  }
}

variable "enable_key_rotation" {
  description = "Enable automatic annual cryptographic key rotation for all CMKs."
  type        = bool
  default     = true
}

variable "cloudtrail_s3_prefix" {
  description = "Optional S3 key prefix used by CloudTrail logs (for scoping KMS condition docs)."
  type        = string
  default     = "cloudtrail"
}
