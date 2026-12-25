# These tests catch design mistakes that terraform validate, TFLint and Trivy miss.
# They need no AWS account: the credentials and account ID are fake, and nothing is created.
# Run "terraform init -backend=false", then "terraform test" (Terraform 1.7 or later).

provider "aws" {
  region                      = "us-east-1"
  access_key                  = "test"
  secret_key                  = "test"
  skip_credentials_validation = true
  skip_metadata_api_check     = true
  skip_requesting_account_id  = true
}

# The admin role once had permission to detach the policy that stops it from
# tampering with the logs. Now it can change only capped roles under /workload/.
run "admin_cannot_remove_its_guardrails" {
  command = plan

  module {
    source = "./modules/iam_baseline"
  }

  variables {
    name_prefix       = "lz-test"
    audit_bucket_arn  = "arn:aws:s3:::lz-test-audit"
    config_bucket_arn = "arn:aws:s3:::lz-test-config"
    kms_key_arns      = ["arn:aws:kms:us-east-1:111122223333:key/example"]
  }

  override_data {
    target = data.aws_caller_identity.current
    values = { account_id = "111122223333" }
  }

  assert {
    condition = alltrue([
      for s in jsondecode(data.aws_iam_policy_document.gxp_admin.json).Statement :
      s.Resource == "arn:aws:iam::111122223333:role/workload/*" && can(s.Condition.StringEquals["iam:PermissionsBoundary"])
      if s.Effect == "Allow" && length(setintersection(flatten([s.Action]), ["iam:CreateRole", "iam:AttachRolePolicy", "iam:DetachRolePolicy", "iam:PutRolePolicy"])) > 0
    ])
    error_message = "GxPAdmin can change roles outside /workload/, or roles without the permissions boundary."
  }

  assert {
    condition = anytrue([
      for s in jsondecode(data.aws_iam_policy_document.anti_tamper_deny.json).Statement :
      s.Effect == "Deny" && s.Resource == "arn:aws:iam::111122223333:role/lz-test-*" && contains(flatten([s.Action]), "iam:DetachRolePolicy")
    ])
    error_message = "Nothing denies detaching policies from the landing zone's own roles."
  }

  assert {
    condition = alltrue([
      for action in flatten([for s in jsondecode(data.aws_iam_policy_document.workload_boundary.json).Statement : s.Action if s.Effect == "Allow"]) :
      !can(regex("^(\\*|iam:|sts:|organizations:|cloudtrail:|config:)", action))
    ])
    error_message = "The permissions boundary lets workload roles use IAM, CloudTrail or AWS Config."
  }

  assert {
    condition = anytrue([
      for s in jsondecode(data.aws_iam_policy_document.gxp_admin.json).Statement :
      s.Effect == "Deny" && s.Action == "kms:Decrypt" && s.Resource == "arn:aws:kms:us-east-1:111122223333:key/example"
    ])
    error_message = "GxPAdmin is not denied kms:Decrypt on the audit keys."
  }
}

# AWS Config cannot deliver to a bucket with default Object Lock retention.
run "config_bucket_is_deliverable_and_audit_archive_stays_locked" {
  command = plan

  override_data {
    target = data.aws_caller_identity.current
    values = { account_id = "111122223333" }
  }
  override_data {
    target = module.kms.data.aws_caller_identity.current
    values = { account_id = "111122223333" }
  }
  override_data {
    target = module.iam_baseline.data.aws_caller_identity.current
    values = { account_id = "111122223333" }
  }
  override_data {
    target = module.config.data.aws_caller_identity.current
    values = { account_id = "111122223333" }
  }

  assert {
    condition     = module.s3_config_snapshots.object_lock_mode == null
    error_message = "The AWS Config bucket has default Object Lock retention, so AWS Config cannot deliver to it."
  }

  assert {
    condition     = module.s3_audit_archive.object_lock_mode == var.audit_object_lock_mode && module.s3_audit_archive.retention_days == var.audit_retention_days
    error_message = "The CloudTrail archive must keep its default Object Lock retention."
  }
}

# AWS Config needs kms:Decrypt as well as kms:GenerateDataKey to write encrypted files.
run "config_role_can_use_its_key" {
  command = plan

  module {
    source = "./modules/config"
  }

  variables {
    name_prefix   = "lz-test"
    s3_bucket_id  = "lz-test-config"
    s3_bucket_arn = "arn:aws:s3:::lz-test-config"
    kms_key_arn   = "arn:aws:kms:us-east-1:111122223333:key/example"
  }

  override_data {
    target = data.aws_caller_identity.current
    values = { account_id = "111122223333" }
  }

  assert {
    condition = anytrue([
      for s in jsondecode(data.aws_iam_policy_document.config_delivery.json).Statement :
      s.Resource == var.kms_key_arn && length(setsubtract(["kms:Decrypt", "kms:GenerateDataKey"], flatten([s.Action]))) == 0
    ])
    error_message = "The AWS Config role is missing kms:Decrypt or kms:GenerateDataKey on its key."
  }
}

# The alarm topic is encrypted, so CloudWatch needs the key to send an alert.
# The buckets use S3 Bucket Keys, so CloudTrail needs kms:Decrypt to create the trail.
run "cloudwatch_and_cloudtrail_can_use_the_trail_key" {
  command = plan

  module {
    source = "./modules/kms"
  }

  variables {
    name_prefix = "lz-test"
  }

  override_data {
    target = data.aws_caller_identity.current
    values = { account_id = "111122223333" }
  }

  assert {
    condition = anytrue([
      for s in jsondecode(data.aws_iam_policy_document.cloudtrail_kms.json).Statement :
      s.Effect == "Allow" && try(s.Principal.Service, "") == "cloudwatch.amazonaws.com" && length(setsubtract(["kms:Decrypt", "kms:GenerateDataKey*"], flatten([s.Action]))) == 0
    ])
    error_message = "CloudWatch cannot use the key, so alarms would go off without telling anyone."
  }

  assert {
    condition = anytrue([
      for s in jsondecode(data.aws_iam_policy_document.cloudtrail_kms.json).Statement :
      s.Effect == "Allow" && try(s.Principal.Service, "") == "cloudtrail.amazonaws.com" && contains(flatten([s.Action]), "kms:Decrypt")
    ])
    error_message = "CloudTrail cannot decrypt with the key, so creating the trail would fail."
  }
}

# AWS Config rejects numbers in rule settings, so every value must be sent as text.
run "password_rule_settings_are_text" {
  command = plan

  module {
    source = "./modules/config"
  }

  variables {
    name_prefix   = "lz-test"
    s3_bucket_id  = "lz-test-config"
    s3_bucket_arn = "arn:aws:s3:::lz-test-config"
    kms_key_arn   = "arn:aws:kms:us-east-1:111122223333:key/example"
  }

  override_data {
    target = data.aws_caller_identity.current
    values = { account_id = "111122223333" }
  }

  assert {
    condition = alltrue([
      for value in values(jsondecode(aws_config_config_rule.this["iam-password-policy"].input_parameters)) : value == tostring(value)
    ])
    error_message = "The password rule sends a number or a true/false value, which AWS Config rejects."
  }
}
