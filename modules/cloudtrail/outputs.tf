output "trail_name" {
  description = "Name of the CloudTrail audit trail."
  value       = aws_cloudtrail.this.name
}

output "trail_arn" {
  description = "ARN of the CloudTrail audit trail."
  value       = aws_cloudtrail.this.arn
}

output "cloudwatch_log_group_arn" {
  description = "ARN of the CloudWatch Log Group receiving CloudTrail events."
  value       = aws_cloudwatch_log_group.cloudtrail.arn
}

output "alarm_sns_topic_arn" {
  description = "ARN of the SNS topic for CloudTrail security alarms (null if disabled)."
  value       = var.create_alarm_sns_topic ? aws_sns_topic.alarms[0].arn : null
}

output "alarm_names" {
  description = "Names of CloudWatch metric alarms deployed for integrity monitoring."
  value       = [for a in aws_cloudwatch_metric_alarm.this : a.alarm_name]
}
