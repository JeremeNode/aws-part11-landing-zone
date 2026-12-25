output "aws_account_id" {
  description = "AWS Account ID where the landing zone is deployed."
  value       = local.account_id
}

output "aws_region" {
  description = "Primary AWS region of deployment."
  value       = var.aws_region
}

# KMS Outputs
output "kms_cloudtrail_key_arn" {
  description = "ARN of the dedicated CloudTrail KMS CMK."
  value       = module.kms.cloudtrail_key_arn
}

output "kms_s3_audit_key_arn" {
  description = "ARN of the dedicated S3 audit archive KMS CMK."
  value       = module.kms.s3_audit_key_arn
}

output "kms_config_key_arn" {
  description = "ARN of the dedicated AWS Config KMS CMK."
  value       = module.kms.config_key_arn
}

# S3 Object Lock Outputs
output "audit_archive_bucket_name" {
  description = "Immutable S3 Object Lock audit archive bucket name."
  value       = module.s3_audit_archive.bucket_id
}

output "audit_archive_bucket_arn" {
  description = "Immutable S3 Object Lock audit archive bucket ARN."
  value       = module.s3_audit_archive.bucket_arn
}

output "audit_archive_retention_summary" {
  description = "Object Lock mode and retention days for the audit archive bucket."
  value = {
    mode = module.s3_audit_archive.object_lock_mode
    days = module.s3_audit_archive.retention_days
  }
}

output "config_snapshots_bucket_name" {
  description = "Immutable S3 Object Lock AWS Config snapshots bucket name."
  value       = module.s3_config_snapshots.bucket_id
}

output "config_snapshots_bucket_arn" {
  description = "Immutable S3 Object Lock AWS Config snapshots bucket ARN."
  value       = module.s3_config_snapshots.bucket_arn
}

# IAM Outputs
output "gxp_admin_role_arn" {
  description = "ARN of the least-privilege GxPAdmin role."
  value       = module.iam_baseline.gxp_admin_role_arn
}

output "gxp_auditor_role_arn" {
  description = "ARN of the read-only GxPReadOnlyAuditor role (separation of duties)."
  value       = module.iam_baseline.gxp_auditor_role_arn
}

output "gxp_developer_role_arn" {
  description = "ARN of the scoped GxPDeveloper role."
  value       = module.iam_baseline.gxp_developer_role_arn
}

output "workload_boundary_policy_arn" {
  description = "ARN of the permissions boundary that GxPAdmin must set on every workload role it creates."
  value       = module.iam_baseline.workload_boundary_policy_arn
}

output "iam_group_names" {
  description = "IAM group names created for RBAC role assumption."
  value       = module.iam_baseline.iam_group_names
}

# CloudTrail Outputs
output "cloudtrail_arn" {
  description = "ARN of the multi-region CloudTrail audit trail."
  value       = module.cloudtrail.trail_arn
}

output "cloudtrail_log_group_arn" {
  description = "ARN of the CloudWatch Log Group receiving CloudTrail logs."
  value       = module.cloudtrail.cloudwatch_log_group_arn
}

output "cloudtrail_alarm_sns_topic_arn" {
  description = "SNS topic ARN receiving CloudTrail integrity/security alarms."
  value       = module.cloudtrail.alarm_sns_topic_arn
}

output "cloudtrail_alarm_names" {
  description = "List of CloudWatch metric alarms monitoring audit trail integrity."
  value       = module.cloudtrail.alarm_names
}

# AWS Config Outputs
output "config_recorder_name" {
  description = "Name of the AWS Config configuration recorder."
  value       = module.config.recorder_name
}

output "config_managed_rule_names" {
  description = "Names of managed AWS Config rules enforcing GxP/Part 11 drift detection."
  value       = module.config.managed_rule_names
}
