output "bucket_id" {
  description = "Name/ID of the S3 Object Lock bucket."
  value       = aws_s3_bucket.this.id

  # CloudTrail and AWS Config check the bucket policy during setup, so they must wait for it.
  depends_on = [aws_s3_bucket_policy.this]
}

output "bucket_arn" {
  description = "ARN of the S3 Object Lock bucket."
  value       = aws_s3_bucket.this.arn
}

output "object_lock_mode" {
  description = "Default Object Lock retention mode (null when default retention is off)."
  value       = var.enable_default_retention ? var.object_lock_mode : null
}

output "retention_days" {
  description = "Default Object Lock retention period in days (null when default retention is off)."
  value       = var.enable_default_retention ? var.retention_days : null
}
