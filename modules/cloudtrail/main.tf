data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}

locals {
  account_id = data.aws_caller_identity.current.account_id
  partition  = data.aws_partition.current.partition
  trail_name = "${var.name_prefix}-audit-trail"
}

# -----------------------------------------------------------------------------
# CloudWatch Log Group & IAM Role for CloudTrail Streaming
# -----------------------------------------------------------------------------

resource "aws_cloudwatch_log_group" "cloudtrail" {
  name              = "/aws/cloudtrail/${local.trail_name}"
  retention_in_days = var.log_retention_days
  kms_key_id        = var.kms_key_arn
}

data "aws_iam_policy_document" "cloudtrail_cw_assume" {
  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["cloudtrail.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "cloudtrail_cw" {
  name               = "${var.name_prefix}-cloudtrail-cw-role"
  assume_role_policy = data.aws_iam_policy_document.cloudtrail_cw_assume.json
}

data "aws_iam_policy_document" "cloudtrail_cw_policy" {
  statement {
    sid    = "AllowCloudTrailWriteLogEvents"
    effect = "Allow"
    actions = [
      "logs:CreateLogStream",
      "logs:PutLogEvents"
    ]
    resources = [
      "${aws_cloudwatch_log_group.cloudtrail.arn}:*"
    ]
  }
}

resource "aws_iam_role_policy" "cloudtrail_cw" {
  name   = "${var.name_prefix}-cloudtrail-cw-policy"
  role   = aws_iam_role.cloudtrail_cw.id
  policy = data.aws_iam_policy_document.cloudtrail_cw_policy.json
}

# -----------------------------------------------------------------------------
# Multi-Region CloudTrail with Log-File Integrity Validation
# -----------------------------------------------------------------------------

resource "aws_cloudtrail" "this" {
  name                          = local.trail_name
  s3_bucket_name                = var.s3_bucket_id
  s3_key_prefix                 = var.s3_key_prefix
  include_global_service_events = true
  is_multi_region_trail         = true
  is_organization_trail         = var.is_organization_trail
  enable_log_file_validation    = true
  enable_logging                = true
  kms_key_id                    = var.kms_key_arn
  cloud_watch_logs_group_arn    = "${aws_cloudwatch_log_group.cloudtrail.arn}:*"
  cloud_watch_logs_role_arn     = aws_iam_role.cloudtrail_cw.arn

  depends_on = [aws_iam_role_policy.cloudtrail_cw]
}

# -----------------------------------------------------------------------------
# Optional SNS Topic for Alarm Notifications
# -----------------------------------------------------------------------------

resource "aws_sns_topic" "alarms" {
  count             = var.create_alarm_sns_topic ? 1 : 0
  name              = "${var.name_prefix}-part11-security-alarms"
  kms_master_key_id = var.kms_key_arn
}

resource "aws_sns_topic_subscription" "email" {
  count     = var.create_alarm_sns_topic && var.alarm_notification_email != "" ? 1 : 0
  topic_arn = aws_sns_topic.alarms[0].arn
  protocol  = "email"
  endpoint  = var.alarm_notification_email
}

# -----------------------------------------------------------------------------
# CloudWatch Metric Filters & Alarms (Tamper / Security Integrity Monitoring)
# -----------------------------------------------------------------------------

locals {
  metric_namespace = "${var.name_prefix}/Part11AuditIntegrity"

  security_alarms = {
    unauthorized_api_calls = {
      pattern     = "{ ($.errorCode = \"*UnauthorizedOperation\") || ($.errorCode = \"AccessDenied*\") }"
      metric_name = "UnauthorizedAPICallCount"
      description = "Alerts on unauthorized API calls or AccessDenied events in CloudTrail."
      threshold   = 5
    }
    iam_policy_changes = {
      pattern     = "{ ($.eventName = DeleteGroupPolicy) || ($.eventName = DeleteRolePolicy) || ($.eventName = DeleteUserPolicy) || ($.eventName = PutGroupPolicy) || ($.eventName = PutRolePolicy) || ($.eventName = PutUserPolicy) || ($.eventName = CreatePolicy) || ($.eventName = DeletePolicy) || ($.eventName = CreatePolicyVersion) || ($.eventName = DeletePolicyVersion) || ($.eventName = AttachRolePolicy) || ($.eventName = DetachRolePolicy) || ($.eventName = AttachUserPolicy) || ($.eventName = DetachUserPolicy) || ($.eventName = AttachGroupPolicy) || ($.eventName = DetachGroupPolicy) }"
      metric_name = "IAMPolicyChangeCount"
      description = "Alerts on IAM policy creation, modification, attachment, or deletion."
      threshold   = 1
    }
    cloudtrail_changes = {
      pattern     = "{ ($.eventName = CreateTrail) || ($.eventName = UpdateTrail) || ($.eventName = DeleteTrail) || ($.eventName = StartLogging) || ($.eventName = StopLogging) }"
      metric_name = "CloudTrailConfigChangeCount"
      description = "Alerts on any attempt to modify, stop, or delete CloudTrail logging."
      threshold   = 1
    }
    config_changes = {
      pattern     = "{ ($.eventSource = config.amazonaws.com) && (($.eventName = StopConfigurationRecorder) || ($.eventName = DeleteDeliveryChannel) || ($.eventName = PutDeliveryChannel) || ($.eventName = PutConfigurationRecorder) || ($.eventName = DeleteConfigurationRecorder) || ($.eventName = DeleteConfigRule)) }"
      metric_name = "AWSConfigChangeCount"
      description = "Alerts on AWS Config recorder, delivery channel, or rule tampering."
      threshold   = 1
    }
    kms_key_disable_or_delete = {
      pattern     = "{ ($.eventSource = kms.amazonaws.com) && (($.eventName = DisableKey) || ($.eventName = ScheduleKeyDeletion)) }"
      metric_name = "KMSKeyDisableOrDeleteCount"
      description = "Alerts on KMS CMK disablement or scheduled deletion."
      threshold   = 1
    }
    root_account_usage = {
      pattern     = "{ $.userIdentity.type = \"Root\" && $.userIdentity.invokedBy NOT EXISTS && $.eventType != \"AwsServiceEvent\" }"
      metric_name = "RootAccountUsageCount"
      description = "Alerts on direct AWS root account activity."
      threshold   = 1
    }
  }
}

resource "aws_cloudwatch_log_metric_filter" "this" {
  for_each       = local.security_alarms
  name           = "${var.name_prefix}-${each.key}"
  pattern        = each.value.pattern
  log_group_name = aws_cloudwatch_log_group.cloudtrail.name

  metric_transformation {
    name      = each.value.metric_name
    namespace = local.metric_namespace
    value     = "1"
  }
}

resource "aws_cloudwatch_metric_alarm" "this" {
  for_each            = local.security_alarms
  alarm_name          = "${var.name_prefix}-${each.key}"
  alarm_description   = each.value.description
  comparison_operator = "GreaterThanOrEqualToThreshold"
  evaluation_periods  = 1
  metric_name         = each.value.metric_name
  namespace           = local.metric_namespace
  period              = 300
  statistic           = "Sum"
  threshold           = each.value.threshold
  treat_missing_data  = "notBreaching"

  alarm_actions = var.create_alarm_sns_topic ? [aws_sns_topic.alarms[0].arn] : []
}
