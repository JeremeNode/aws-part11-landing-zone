# Validation Plan — Risk-Based FDA CSA Testing Matrix

**System:** 21 CFR Part 11-Aligned Regulated AWS Landing Zone (`aws-part11-landing-zone`)  
**Classification:** GxP-Indirect Infrastructure Foundation (configurable via `var.gxp_classification`)  
**Methodology:** FDA Final Guidance — *Computer Software Assurance (CSA) for Production and Quality System Software* (risk-based assurance proportionate to impact on product quality, patient safety, and record integrity)

> **Scope Note:** This document is a lightweight **technical validation template** for the Terraform-provisioned AWS landing zone controls. It does not substitute for a regulated company's Quality Management System (QMS), formal Validation Plan (VP), Change Control SOPs, or Periodic Review procedures.

---

## 1. Risk Assessment & Assurance Strategy

Under FDA CSA, testing rigor scales with **process risk** rather than treating every infrastructure setting with heavy paper-based screenshots:

- **High Process Risk (Scripted Testing Required):** Controls directly protecting the immutability, integrity, confidentiality, or tamper-evidence of electronic records and audit trails. Failures could compromise data integrity during an FDA inspection.
- **Medium Process Risk (Limited Scripted / Exploratory Testing):** Access governance, least-privilege separation of duties, and automated monitoring/drift rules where failure increases exposure or delays detection.
- **Low Process Risk (Unscripted / Ad-Hoc / Leveraged Vendor Testing):** Supporting metadata, tagging, cost-tiering transitions, and AWS-managed platform capabilities where AWS SOC 2 / ISO 27001 / GxP whitepaper documentation can be leveraged alongside automated `terraform plan` / AWS Config checks.

---

## 2. IQ / OQ / FDA CSA Control Testing Matrix

| Control Area | Terraform Module / Resource | Process Risk | Assurance Phase | Testing Approach (FDA CSA) | Test Objective & Pass Criteria | Objective Evidence |
| --- | --- | --- | --- | --- | --- | --- |
| **IaC Baseline & State Integrity** | Root `versions.tf`, `providers.tf`, `main.tf` | Low–Medium | **IQ** | Automated CLI verification (`terraform fmt`, `validate`, `test`, `plan`) | Code initializes cleanly with pinned versions (`>= 1.6`, AWS `~> 5.0`); `terraform plan` matches approved Git commit SHA with zero unintended drift. | CI/CD pipeline log + signed PR approval |
| **S3 Object Lock (`COMPLIANCE` Mode)** | `modules/s3_object_lock` (`aws_s3_bucket_object_lock_configuration`) | **High** | **OQ** | **Scripted Testing** (negative test in sandbox/val) | Write a test object to the audit archive bucket, then attempt `s3:DeleteObjectVersion` and `s3:PutBucketObjectLockConfiguration` using `GxPAdmin` and root-like test procedure; verify explicit `AccessDenied` / Object Lock rejection and confirm default retention (`2555` days in prod). The AWS Config bucket has no default retention because AWS Config cannot deliver to one; verify that its bucket policy still denies deletion. | CLI transcript + timestamped screenshot / automated Pytest/Terratest output |
| **S3 Encryption, Public Access Block & TLS** | `modules/s3_object_lock` (`aws_s3_bucket_server_side_encryption_configuration`, `public_access_block`, `bucket_policy`) | **High** | **OQ** | **Scripted Testing** | Verify HTTP (non-TLS) request returns `AccessDenied`; verify bucket rejects public ACLs/policies; confirm SSE-KMS uses dedicated CMK ARN. | AWS CLI output + AWS Config `COMPLIANT` status |
| **CloudTrail Multi-Region & Digest Validation** | `modules/cloudtrail` (`aws_cloudtrail`) | **High** | **OQ** | **Scripted Testing** | Confirm `IsMultiRegionTrail=true`, `IncludeGlobalServiceEvents=true`, `LogFileValidationEnabled=true`, and `aws cloudtrail validate-logs` reports zero invalid/tampered files. | `describe-trails` JSON + `validate-logs` output |
| **CloudWatch Anti-Tamper Metric Alarms** | `modules/cloudtrail` (`aws_cloudwatch_log_metric_filter`, `aws_cloudwatch_metric_alarm`) | **Medium** | **OQ** | **Limited Scripted Testing** | Trigger a harmless unauthorized API call (e.g., `s3:ListObjects` on denied resource) or inspect alarm state; verify CloudWatch metric increments and SNS topic receives alert payload. | Alarm history JSON + SNS/email alert record |
| **KMS CMK Rotation & Policy Separation** | `modules/kms` (`aws_kms_key`, `aws_kms_alias`) | **High** | **IQ / OQ** | **Scripted Testing** | Confirm all three CMKs return `KeyRotationEnabled=true`, deletion window is 30 days, and `GxPAdmin` cannot decrypt audit archive objects (`AccessDenied` on `kms:Decrypt`). | `get-key-rotation-status` + negative decrypt test log |
| **IAM Password Policy & MFA Enforcement** | `modules/iam_baseline` (`aws_iam_account_password_policy`, `enforce_mfa`) | **Medium** | **IQ / OQ** | **Limited Scripted Testing** | Verify account password policy parameters (`14` chars, `90`-day expiry, `24` reuse prevention) and verify an IAM user without MFA receives `AccessDenied` on sensitive API actions. | `get-account-password-policy` JSON + negative CLI output |
| **Separation of Duties (RBAC)** | `modules/iam_baseline` (`GxPAdmin`, `GxPReadOnlyAuditor`, `GxPDeveloper`) | **High** | **OQ** | **Scripted Testing** | Verify `GxPAdmin` cannot detach its anti-tamper policy, change a landing-zone role, or create a role without the workload permissions boundary; verify `GxPReadOnlyAuditor` can inspect CloudTrail/Config/S3 evidence but fails on any `Put*`/`Delete*`; verify `GxPDeveloper` cannot access audit/Config buckets or tamper with logging. | Role policy JSON + negative test transcript per role |
| **AWS Config Continuous Drift Detection** | `modules/config` (`configuration_recorder`, `delivery_channel`, `config_config_rule`) | **Medium** | **IQ / OQ** | **Leveraged AWS + Unscripted Exploratory** | Verify recorder status is `recording=true` covering all supported + global resources, snapshots deliver encrypted to the AWS Config bucket, and all 12 managed rules report evaluation results. | `describe-configuration-recorder-status` + Config compliance summary export |
| **Storage Lifecycle Tiering** | `modules/s3_object_lock` (`aws_s3_bucket_lifecycle_configuration`) | **Low** | **IQ** | **Unscripted / Automated Check** | Confirm transitions (`GLACIER_IR` at 90d, `DEEP_ARCHIVE` at 365d) exist and **zero** expiration/deletion rules are present. | `get-bucket-lifecycle-configuration` JSON |

---

## 3. Ongoing Assurance & Periodic Review

1. **Automated Continuous Verification:** AWS Config evaluates the 12 baseline rules continuously/periodically. Any `NON_COMPLIANT` transition should route to a tracked deviation or incident ticket under the organization's QMS.
2. **Change Control:** All modifications to Terraform modules, variables, or IAM policies require a Git pull request, peer review, `terraform plan` inspection, and formal change-control approval before applying to `val` or `prod`.
3. **Annual Re-Evaluation:** Confirm KMS key rotation status, IAM user/role access recertification, CloudTrail log-file integrity validation sample, and AWS shared-responsibility compliance artifacts (AWS Artifact SOC 2 / ISO 27001 reports) annually.
4. **Deviation Handling:** Any failed scripted test or unexpected `NON_COMPLIANT` Config rule must be documented with root cause, corrective action (CAPA), and re-test evidence before release.
