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
