output "recorder_name" {
  description = "Name of the AWS Config configuration recorder."
  value       = aws_config_configuration_recorder.this.name
}

output "delivery_channel_name" {
  description = "Name of the AWS Config delivery channel."
  value       = aws_config_delivery_channel.this.name
}

output "config_role_arn" {
  description = "ARN of the IAM service role used by AWS Config."
  value       = aws_iam_role.config.arn
}

output "managed_rule_names" {
  description = "Names of all AWS Config managed rules deployed for drift detection."
  value       = [for r in aws_config_config_rule.this : r.name]
}
