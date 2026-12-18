output "bucket_id" {
  description = "Name/ID of the S3 Object Lock bucket."
  value       = aws_s3_bucket.this.id
}

output "bucket_arn" {
  description = "ARN of the S3 Object Lock bucket."
  value       = aws_s3_bucket.this.arn
}

output "object_lock_mode" {
  description = "Configured default Object Lock retention mode."
  value       = var.object_lock_mode
}

output "retention_days" {
  description = "Configured default Object Lock retention period in days."
  value       = var.retention_days
}
