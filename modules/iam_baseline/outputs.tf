output "gxp_admin_role_arn" {
  description = "ARN of the GxPAdmin RBAC role."
  value       = aws_iam_role.gxp_admin.arn
}

output "gxp_auditor_role_arn" {
  description = "ARN of the GxPReadOnlyAuditor RBAC role."
  value       = aws_iam_role.gxp_auditor.arn
}

output "gxp_developer_role_arn" {
  description = "ARN of the GxPDeveloper RBAC role."
  value       = aws_iam_role.gxp_developer.arn
}

output "enforce_mfa_policy_arn" {
  description = "ARN of the shared MFA enforcement managed policy."
  value       = aws_iam_policy.enforce_mfa.arn
}

output "anti_tamper_policy_arn" {
  description = "ARN of the shared anti-tamper explicit Deny managed policy."
  value       = aws_iam_policy.anti_tamper_deny.arn
}

output "workload_boundary_policy_arn" {
  description = "ARN of the permissions boundary that every workload role must carry."
  value       = aws_iam_policy.workload_boundary.arn
}

output "iam_group_names" {
  description = "Map of created IAM group names keyed by role tier."
  value       = { for k, g in aws_iam_group.this : k => g.name }
}
