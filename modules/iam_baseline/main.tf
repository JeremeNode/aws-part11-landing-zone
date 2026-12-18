data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}

locals {
  account_id = data.aws_caller_identity.current.account_id
  partition  = data.aws_partition.current.partition
}

# -----------------------------------------------------------------------------
# Account-Level IAM Password Policy (21 CFR Part 11 §11.300 Alignment)
# -----------------------------------------------------------------------------

resource "aws_iam_account_password_policy" "strict" {
  minimum_password_length        = var.minimum_password_length
  require_lowercase_characters   = true
  require_uppercase_characters   = true
  require_numbers                = true
  require_symbols                = true
  allow_users_to_change_password = true
  max_password_age               = var.max_password_age
  password_reuse_prevention      = var.password_reuse_prevention
  hard_expiry                    = false
}

# -----------------------------------------------------------------------------
# Shared Guardrail Policies: MFA Enforcement & Anti-Tamper Deny
# -----------------------------------------------------------------------------

data "aws_iam_policy_document" "enforce_mfa" {
  statement {
    sid    = "AllowViewAccountInfo"
    effect = "Allow"
    actions = [
      "iam:GetAccountPasswordPolicy",
      "iam:ListVirtualMFADevices"
    ]
    resources = ["*"]
  }

  statement {
    sid    = "AllowManageOwnPasswords"
    effect = "Allow"
    actions = [
      "iam:ChangePassword",
      "iam:GetUser"
    ]
    resources = ["arn:${local.partition}:iam::${local.account_id}:user/$${aws:username}"]
  }

  statement {
    sid    = "AllowManageOwnVirtualMFADevice"
    effect = "Allow"
    actions = [
      "iam:CreateVirtualMFADevice",
      "iam:DeleteVirtualMFADevice"
    ]
    resources = ["arn:${local.partition}:iam::${local.account_id}:mfa/*"]
  }

  statement {
    sid    = "AllowManageOwnUserMFA"
    effect = "Allow"
    actions = [
      "iam:DeactivateMFADevice",
      "iam:EnableMFADevice",
      "iam:ListMFADevices",
      "iam:ResyncMFADevice"
    ]
    resources = ["arn:${local.partition}:iam::${local.account_id}:user/$${aws:username}"]
  }

  statement {
    sid    = "DenyAllSensitiveActionsExceptIfMFA"
    effect = "Deny"
    not_actions = [
      "iam:CreateVirtualMFADevice",
      "iam:EnableMFADevice",
      "iam:GetUser",
      "iam:ListMFADevices",
      "iam:ListVirtualMFADevices",
      "iam:ResyncMFADevice",
      "iam:ChangePassword",
      "sts:GetSessionToken"
    ]
    resources = ["*"]
    condition {
      test     = "BoolIfExists"
      variable = "aws:MultiFactorAuthPresent"
      values   = ["false"]
    }
  }
}

resource "aws_iam_policy" "enforce_mfa" {
  name        = "${var.name_prefix}-enforce-mfa"
  description = "Requires MFA (aws:MultiFactorAuthPresent=true) for sensitive AWS API actions while permitting self-service MFA setup."
  policy      = data.aws_iam_policy_document.enforce_mfa.json
}

data "aws_iam_policy_document" "anti_tamper_deny" {
  statement {
    sid    = "DenyAuditTrailAndConfigTampering"
    effect = "Deny"
    actions = [
      "cloudtrail:DeleteTrail",
      "cloudtrail:StopLogging",
      "cloudtrail:UpdateTrail",
      "cloudtrail:PutEventSelectors",
      "config:DeleteConfigurationRecorder",
      "config:DeleteDeliveryChannel",
      "config:DeleteConfigRule",
      "config:StopConfigurationRecorder",
      "logs:DeleteLogGroup",
      "logs:DeleteLogStream"
    ]
    resources = ["*"]
  }

  statement {
    sid    = "DenyKMSDestructiveActions"
    effect = "Deny"
    actions = [
      "kms:ScheduleKeyDeletion",
      "kms:DisableKey",
      "kms:DeleteAlias"
    ]
    resources = var.kms_key_arns
  }

  statement {
    sid    = "DenyImmutableArchiveTampering"
    effect = "Deny"
    actions = [
      "s3:DeleteBucket",
      "s3:DeleteObject",
      "s3:DeleteObjectVersion",
      "s3:PutBucketObjectLockConfiguration",
      "s3:PutBucketPolicy",
      "s3:DeleteBucketPolicy",
      "s3:BypassGovernanceRetention"
    ]
    resources = [
      var.audit_bucket_arn,
      "${var.audit_bucket_arn}/*",
      var.config_bucket_arn,
      "${var.config_bucket_arn}/*"
    ]
  }
}

resource "aws_iam_policy" "anti_tamper_deny" {
  name        = "${var.name_prefix}-anti-tamper-deny"
  description = "Explicitly denies tampering with CloudTrail, AWS Config, KMS keys, and S3 Object Lock audit archives."
  policy      = data.aws_iam_policy_document.anti_tamper_deny.json
}

# -----------------------------------------------------------------------------
# Role Trust Policy Requiring MFA from Account Principals
# -----------------------------------------------------------------------------

data "aws_iam_policy_document" "mfa_assume_role_trust" {
  statement {
    sid     = "AllowAccountAssumeWithMFA"
    effect  = "Allow"
    actions = ["sts:AssumeRole"]
    principals {
      type        = "AWS"
      identifiers = ["arn:${local.partition}:iam::${local.account_id}:root"]
    }
    condition {
      test     = "Bool"
      variable = "aws:MultiFactorAuthPresent"
      values   = ["true"]
    }
  }
}

# -----------------------------------------------------------------------------
# 1. GxPAdmin Role (Least-Privilege Platform Admin, Anti-Tamper Enforced)
# -----------------------------------------------------------------------------

data "aws_iam_policy_document" "gxp_admin" {
  statement {
    sid    = "ManageLandingZoneServices"
    effect = "Allow"
    actions = [
      "iam:Get*",
      "iam:List*",
      "iam:CreateRole",
      "iam:AttachRolePolicy",
      "iam:DetachRolePolicy",
      "iam:PutRolePolicy",
      "iam:TagRole",
      "cloudtrail:Describe*",
      "cloudtrail:Get*",
      "cloudtrail:List*",
      "config:Describe*",
      "config:Get*",
      "config:List*",
      "config:PutConfigRule",
      "cloudwatch:Describe*",
      "cloudwatch:Get*",
      "cloudwatch:List*",
      "logs:Describe*",
      "s3:GetBucket*",
      "s3:ListAllMyBuckets",
      "s3:ListBucket"
    ]
    resources = ["*"]
  }

  statement {
    sid    = "ManageRegulatedKMSKeyMetadata"
    effect = "Allow"
    actions = [
      "kms:DescribeKey",
      "kms:GetKeyPolicy",
      "kms:GetKeyRotationStatus",
      "kms:ListAliases",
      "kms:ListResourceTags",
      "kms:EnableKeyRotation",
      "kms:TagResource",
      "kms:UntagResource"
    ]
    resources = var.kms_key_arns
  }

  # Separation of duties: Admins do NOT receive kms:Decrypt on audit archives
  # or permission to mutate/delete audit trail history.
  statement {
    sid    = "DenyAuditRecordDecryptionForAdmin"
    effect = "Deny"
    actions = [
      "kms:Decrypt",
      "s3:GetObject"
    ]
    resources = [
      var.audit_bucket_arn,
      "${var.audit_bucket_arn}/*",
      var.config_bucket_arn,
      "${var.config_bucket_arn}/*"
    ]
  }
}

resource "aws_iam_role" "gxp_admin" {
  name                 = "${var.name_prefix}-GxPAdmin"
  description          = "Least-privilege platform administration role with MFA requirement and anti-tamper guardrails."
  assume_role_policy   = data.aws_iam_policy_document.mfa_assume_role_trust.json
  max_session_duration = 3600
}

resource "aws_iam_role_policy" "gxp_admin" {
  name   = "${var.name_prefix}-gxp-admin-policy"
  role   = aws_iam_role.gxp_admin.id
  policy = data.aws_iam_policy_document.gxp_admin.json
}

resource "aws_iam_role_policy_attachment" "gxp_admin_anti_tamper" {
  role       = aws_iam_role.gxp_admin.name
  policy_arn = aws_iam_policy.anti_tamper_deny.arn
}

# -----------------------------------------------------------------------------
# 2. GxPReadOnlyAuditor Role (Separation of Duties: QA / Inspection Review)
# -----------------------------------------------------------------------------

data "aws_iam_policy_document" "gxp_auditor" {
  statement {
    sid    = "ReadOnlyComplianceInspection"
    effect = "Allow"
    actions = [
      "cloudtrail:DescribeTrails",
      "cloudtrail:GetTrailStatus",
      "cloudtrail:GetEventSelectors",
      "cloudtrail:ListTrails",
      "cloudtrail:LookupEvents",
      "config:Describe*",
      "config:Get*",
      "config:List*",
      "iam:Get*",
      "iam:List*",
      "iam:GenerateCredentialReport",
      "cloudwatch:Describe*",
      "cloudwatch:Get*",
      "cloudwatch:List*",
      "logs:Describe*",
      "logs:GetLogEvents",
      "logs:FilterLogEvents",
      "s3:ListAllMyBuckets"
    ]
    resources = ["*"]
  }

  statement {
    sid    = "ReadImmutableAuditAndConfigArchives"
    effect = "Allow"
    actions = [
      "s3:GetObject",
      "s3:GetObjectVersion",
      "s3:GetObjectRetention",
      "s3:GetBucketObjectLockConfiguration",
      "s3:GetBucketVersioning",
      "s3:GetEncryptionConfiguration",
      "s3:GetBucketPolicy",
      "s3:ListBucket",
      "s3:ListBucketVersions"
    ]
    resources = [
      var.audit_bucket_arn,
      "${var.audit_bucket_arn}/*",
      var.config_bucket_arn,
      "${var.config_bucket_arn}/*"
    ]
  }

  statement {
    sid    = "InspectAndDecryptAuditRecordsForReview"
    effect = "Allow"
    actions = [
      "kms:Decrypt",
      "kms:DescribeKey",
      "kms:GetKeyPolicy",
      "kms:GetKeyRotationStatus",
      "kms:ListAliases",
      "kms:ListResourceTags"
    ]
    resources = var.kms_key_arns
  }

  statement {
    sid    = "DenyAllMutations"
    effect = "Deny"
    actions = [
      "s3:Put*",
      "s3:Delete*",
      "iam:Create*",
      "iam:Delete*",
      "iam:Update*",
      "iam:Put*",
      "iam:Attach*",
      "iam:Detach*",
      "kms:Create*",
      "kms:Put*",
      "kms:Update*",
      "kms:Disable*",
      "kms:ScheduleKeyDeletion",
      "cloudtrail:Create*",
      "cloudtrail:Update*",
      "cloudtrail:Delete*",
      "cloudtrail:Stop*",
      "config:Put*",
      "config:Delete*",
      "config:Stop*"
    ]
    resources = ["*"]
  }
}

resource "aws_iam_role" "gxp_auditor" {
  name                 = "${var.name_prefix}-GxPReadOnlyAuditor"
  description          = "Read-only Quality Assurance / regulatory inspection role with access to audit evidence and zero mutation rights."
  assume_role_policy   = data.aws_iam_policy_document.mfa_assume_role_trust.json
  max_session_duration = 3600
}

resource "aws_iam_role_policy" "gxp_auditor" {
  name   = "${var.name_prefix}-gxp-auditor-policy"
  role   = aws_iam_role.gxp_auditor.id
  policy = data.aws_iam_policy_document.gxp_auditor.json
}

resource "aws_iam_role_policy_attachment" "gxp_auditor_anti_tamper" {
  role       = aws_iam_role.gxp_auditor.name
  policy_arn = aws_iam_policy.anti_tamper_deny.arn
}

# -----------------------------------------------------------------------------
# 3. GxPDeveloper Role (Scoped Workload Role, No Audit/Control-Plane Access)
# -----------------------------------------------------------------------------

data "aws_iam_policy_document" "gxp_developer" {
  statement {
    sid    = "AllowBasicWorkloadRead"
    effect = "Allow"
    actions = [
      "ec2:Describe*",
      "cloudwatch:GetMetricData",
      "cloudwatch:ListMetrics",
      "logs:DescribeLogGroups",
      "tag:GetResources"
    ]
    resources = ["*"]
  }

  statement {
    sid    = "DenyAccessToRegulatedAuditArchives"
    effect = "Deny"
    actions = [
      "s3:*"
    ]
    resources = [
      var.audit_bucket_arn,
      "${var.audit_bucket_arn}/*",
      var.config_bucket_arn,
      "${var.config_bucket_arn}/*"
    ]
  }
}

resource "aws_iam_role" "gxp_developer" {
  name                 = "${var.name_prefix}-GxPDeveloper"
  description          = "Scoped developer role with no access to audit archives, CloudTrail, Config, or KMS key administration."
  assume_role_policy   = data.aws_iam_policy_document.mfa_assume_role_trust.json
  max_session_duration = 3600
}

resource "aws_iam_role_policy" "gxp_developer" {
  name   = "${var.name_prefix}-gxp-developer-policy"
  role   = aws_iam_role.gxp_developer.id
  policy = data.aws_iam_policy_document.gxp_developer.json
}

resource "aws_iam_role_policy_attachment" "gxp_developer_anti_tamper" {
  role       = aws_iam_role.gxp_developer.name
  policy_arn = aws_iam_policy.anti_tamper_deny.arn
}

# -----------------------------------------------------------------------------
# Optional IAM Groups Wired to RBAC Roles (with MFA Policy Attached)
# -----------------------------------------------------------------------------

locals {
  groups = var.create_iam_groups ? {
    admins     = { name = "${var.name_prefix}-Admins", role_arn = aws_iam_role.gxp_admin.arn }
    auditors   = { name = "${var.name_prefix}-Auditors", role_arn = aws_iam_role.gxp_auditor.arn }
    developers = { name = "${var.name_prefix}-Developers", role_arn = aws_iam_role.gxp_developer.arn }
  } : {}
}

resource "aws_iam_group" "this" {
  for_each = local.groups
  name     = each.value.name
}

resource "aws_iam_group_policy_attachment" "mfa" {
  for_each   = local.groups
  group      = aws_iam_group.this[each.key].name
  policy_arn = aws_iam_policy.enforce_mfa.arn
}

data "aws_iam_policy_document" "assume_group_role" {
  for_each = local.groups

  statement {
    sid       = "AllowAssumeTargetRoleWithMFA"
    effect    = "Allow"
    actions   = ["sts:AssumeRole"]
    resources = [each.value.role_arn]
    condition {
      test     = "Bool"
      variable = "aws:MultiFactorAuthPresent"
      values   = ["true"]
    }
  }
}

resource "aws_iam_group_policy" "assume_role" {
  for_each = local.groups
  name     = "${var.name_prefix}-assume-${each.key}"
  group    = aws_iam_group.this[each.key].name
  policy   = data.aws_iam_policy_document.assume_group_role[each.key].json
}
