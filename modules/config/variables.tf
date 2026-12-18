variable "name_prefix" {
  description = "Prefix for AWS Config recorder, delivery channel, IAM role, and rule names."
  type        = string
}

variable "s3_bucket_id" {
  description = "Name/ID of the S3 Object Lock bucket storing AWS Config snapshots."
  type        = string
}

variable "s3_bucket_arn" {
  description = "ARN of the S3 Object Lock bucket storing AWS Config snapshots."
  type        = string
}

variable "s3_key_prefix" {
  description = "Optional S3 key prefix for AWS Config delivery."
  type        = string
  default     = "config"
}

variable "kms_key_arn" {
  description = "ARN of the dedicated KMS CMK encrypting AWS Config snapshots."
  type        = string
}

variable "delivery_frequency" {
  description = "Snapshot delivery frequency for AWS Config."
  type        = string
  default     = "TwentyFour_Hours"
}

variable "minimum_password_length" {
  description = "Expected minimum IAM password length for IAM_PASSWORD_POLICY rule."
  type        = number
  default     = 14
}

variable "max_password_age" {
  description = "Expected maximum IAM password age in days for IAM_PASSWORD_POLICY rule."
  type        = number
  default     = 90
}

variable "password_reuse_prevention" {
  description = "Expected password reuse prevention count for IAM_PASSWORD_POLICY rule."
  type        = number
  default     = 24
}
