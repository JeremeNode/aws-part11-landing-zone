output "cloudtrail_key_arn" {
  description = "ARN of the dedicated CloudTrail KMS Customer-Managed Key."
  value       = aws_kms_key.cloudtrail.arn
}

output "cloudtrail_key_id" {
  description = "Key ID of the dedicated CloudTrail KMS Customer-Managed Key."
  value       = aws_kms_key.cloudtrail.key_id
}

output "cloudtrail_alias_arn" {
  description = "Alias ARN for the CloudTrail CMK."
  value       = aws_kms_alias.cloudtrail.arn
}

output "s3_audit_key_arn" {
  description = "ARN of the dedicated S3 audit archive KMS Customer-Managed Key."
  value       = aws_kms_key.s3_audit.arn
}

output "s3_audit_key_id" {
  description = "Key ID of the dedicated S3 audit archive KMS Customer-Managed Key."
  value       = aws_kms_key.s3_audit.key_id
}

output "s3_audit_alias_arn" {
  description = "Alias ARN for the S3 audit archive CMK."
  value       = aws_kms_alias.s3_audit.arn
}

output "config_key_arn" {
  description = "ARN of the dedicated AWS Config KMS Customer-Managed Key."
  value       = aws_kms_key.config.arn
}

output "config_key_id" {
  description = "Key ID of the dedicated AWS Config KMS Customer-Managed Key."
  value       = aws_kms_key.config.key_id
}

output "config_alias_arn" {
  description = "Alias ARN for the AWS Config CMK."
  value       = aws_kms_alias.config.arn
}

output "all_key_arns" {
  description = "List of all CMK ARNs managed by this module."
  value = [
    aws_kms_key.cloudtrail.arn,
    aws_kms_key.s3_audit.arn,
    aws_kms_key.config.arn
  ]
}
