# 21 CFR Part 11-Aligned AWS Landing Zone

This Terraform repository (`>= 1.6.0`, AWS provider `~> 5.0`) builds a foundational AWS security and record-integrity baseline. It automates five things that regulated life-sciences teams have to configure before putting GxP workloads in an AWS account: encryption keys you control, immutable audit storage, tamper-evident API logging, MFA-enforced access boundaries, and continuous configuration drift checks.

## What this code does (and what it does not do)

AWS is not GxP compliant out of the box, and running `terraform apply` does not validate or certify an AWS account.

Under the AWS Shared Responsibility Model, the line is simple:

- **AWS owns** the physical data centers, networking hardware, hypervisors, and uptime of core services like S3, KMS, IAM, CloudTrail, and Config.
- **The regulated company owns** everything inside the account: IAM user lifecycle, periodic access reviews, Quality Management System (QMS), SOPs, formal validation testing, alert response, and change control.

This code implements technical controls aligned with 21 CFR Part 11. It gives a validation team real, repeatable mechanisms to test and govern. It does not replace a QMS.

## How the pieces fit together

```text
+---------------------------------------------------------------------------------+
|                   AWS Account (21 CFR Part 11-Aligned Baseline)                 |
|                                                                                 |
|  +---------------------------+          +------------------------------------+  |
|  |   modules/iam_baseline    |          |            modules/kms             |  |
|  | - Password policy (14ch)  |          | - CMK: cloudtrail   (annual rot.)  |  |
|  | - MFA Deny guardrail      |          | - CMK: s3_audit     (annual rot.)  |  |
|  | - Anti-tamper Deny policy |          | - CMK: config       (annual rot.)  |  |
|  | - RBAC Roles & Groups:    |          +--------+----------+----------+-----+  |
|  |   * GxPAdmin (no decrypt) |                   |          |          |        |
|  |   * GxPReadOnlyAuditor    |          encrypts | encrypts | encrypts |        |
|  |   * GxPDeveloper (scoped) |                   v          v          v        |
|  +---------------------------+   +------------------+ +----------------------+  |
|                                  | modules/         | | modules/config       |  |
|  +---------------------------+   | cloudtrail       | | - All + Global rec.  |  |
|  | CloudWatch Alarms + SNS   |<--+ - Multi-region   | | - 12 GxP Config      |  |
|  | - Unauthorized API calls  |   | - Log validation | |   managed rules      |  |
|  | - IAM / Trail / Config    |   | - CW Log Group   | +----------+-----------+  |
|  | - KMS disable / Root use  |   +--------+---------+            |              |
|  +---------------------------+            |                      |              |
|                                           v                      v              |
|                        +-----------------------+  +------------------------+    |
|                        | modules/s3_object_lock|  | modules/s3_object_lock |    |
|                        | (Audit Archive Bucket)|  | (Config Snapshots)     |    |
|                        | - Versioning: Enabled |  | - Versioning: Enabled  |    |
|                        | - COMPLIANCE (2555 d) |  | - COMPLIANCE (2555 d)  |    |
|                        | - TLS-only + SSE-KMS  |  | - TLS-only + SSE-KMS   |    |
|                        | - Public Access Block |  | - Public Access Block  |    |
|                        | - Tiering (no expire) |  | - Tiering (no expire)  |    |
|                        +-----------------------+  +------------------------+    |
+---------------------------------------------------------------------------------+
```

Every component has a narrow job:

- **`modules/kms`** creates three separate Customer-Managed Keys (CMKs) with automatic annual rotation and a 30-day deletion waiting window (minimum 7 days in sandbox): one for CloudTrail and CloudWatch Logs, one for the S3 audit archive, and one for AWS Config. Key policies delegate management to the account root ARN so IAM policies decide who can use each key without causing circular dependency errors on a first-time `terraform apply`.
- **`modules/s3_object_lock`** is reused twice: once for CloudTrail logs and once for AWS Config snapshots. Both buckets enforce versioning, block all public access, deny non-TLS requests (`aws:SecureTransport = false`), require SSE-KMS encryption via the assigned CMK, set `prevent_destroy = true`, and deny deletion or retention bypass in the bucket policy. When `enable_lifecycle_tiering = true`, older objects move to `GLACIER_IR` (90 days) and `DEEP_ARCHIVE` (365 days) with zero expiration rules.
- **`modules/iam_baseline`** sets an account password policy (14+ characters, mixed case, numbers, symbols, 90-day expiry, 24-password reuse prevention). It creates an MFA enforcement policy that denies sensitive API actions when `aws:MultiFactorAuthPresent` is `false` while letting users manage their own MFA device. It also creates an explicit anti-tamper deny policy blocking CloudTrail, Config, KMS, and Object Lock changes, plus three separated roles (`GxPAdmin`, `GxPReadOnlyAuditor`, `GxPDeveloper`) and optional IAM groups (`create_iam_groups = true`) wired to assume them with MFA. `GxPAdmin` manages platform metadata but is explicitly denied `kms:Decrypt` and `s3:GetObject` on the audit and Config archives. `GxPReadOnlyAuditor` can read and decrypt audit evidence for review but is denied all mutations.
- **`modules/cloudtrail`** turns on a multi-region trail that captures global IAM/STS events, writes digest files for SHA-256 log-file integrity validation (`enable_log_file_validation = true`), encrypts logs with the CloudTrail CMK, and streams events to a KMS-encrypted CloudWatch Log Group (default 365 days hot retention). Six CloudWatch metric filters and alarms watch for unauthorized API calls, IAM policy changes, CloudTrail changes, AWS Config changes, KMS disable/delete attempts, and direct root account usage, sending alerts to a KMS-encrypted SNS topic when enabled.
- **`modules/config`** runs a configuration recorder covering all supported regional and global resources, delivers snapshots to the locked Config bucket encrypted with the Config CMK, and deploys 12 managed AWS Config rules checking encryption, public access blocks, TLS-only bucket policies, versioning, CloudTrail enablement and validation, IAM MFA, root MFA, password policy thresholds, KMS rotation, and CMK deletion status.

## Repository layout

```text
aws-part11-landing-zone/
├── .github/
│   └── workflows/
│       └── terraform-ci.yml        # GitHub Actions CI: fmt, init, validate, TFLint/Trivy
├── .gitignore                      # Ignores local state, .terraform/, and *.tfvars (keeps *.example)
├── .terraform.lock.hcl             # Pinned provider lock file (hashicorp/aws v5.100.0)
├── Makefile                        # Local shortcuts: fmt, fmt-check, init, validate, plan, scan, clean
├── README.md
├── main.tf                         # Wires all five modules and bucket delivery policies
├── outputs.tf                      # Exports key ARNs, bucket names, role ARNs, trail, and rule names
├── providers.tf                    # AWS provider with GxP default_tags
├── sandbox.tfvars.example          # Disposable lab overrides (GOVERNANCE, 1-day retention)
├── terraform.tfvars.example        # Production/validation baseline (COMPLIANCE, 2555 days)
├── variables.tf                    # Root variables with input validation rules
├── versions.tf                     # Terraform >= 1.6.0, AWS ~> 5.0, remote backend template
├── docs/
│   └── validation-plan.md          # Risk-based FDA CSA IQ/OQ testing matrix
└── modules/
    ├── kms/
    ├── s3_object_lock/
    ├── iam_baseline/
    ├── cloudtrail/
    └── config/
```

## Control mapping: mechanism to regulation

| Module / resource | What it actually does | 21 CFR Part 11 | ALCOA+ | FDA CSA testing approach |
| --- | --- | --- | --- | --- |
| `modules/iam_baseline` (`aws_iam_account_password_policy`) | Forces 14+ character passwords, complexity, 90-day rotation, and blocks reusing the last 24 passwords. | **§11.300(a), (b)** Identification codes and passwords | Attributable | Low to medium risk: inspect with `get-account-password-policy` and the `iam-password-policy` Config rule. |
| `modules/iam_baseline` (`enforce_mfa` and role trust policies) | Denies sensitive API calls and role assumption unless the session carries MFA. Still allows self-service MFA enrollment. | **§11.10(d)** Limiting system access; **§11.300** | Attributable | Medium risk: limited scripted negative test verifying an API call without MFA returns `AccessDenied`. |
| `modules/iam_baseline` (`GxPAdmin`, `GxPReadOnlyAuditor`, `GxPDeveloper`, `anti_tamper_deny`) | Splits duties so admins cannot read or delete audit archives, auditors cannot change resources, and developers cannot touch logging or archive buckets. | **§11.10(d)** and **§11.10(g)** Authority checks | Attributable, Original, Enduring | High risk: scripted negative tests confirming each role is denied actions outside its lane. |
| `modules/kms` (3 rotating CMKs) | Encrypts CloudTrail, S3 audit archive, and Config separately with annual key rotation and a 30-day deletion waiting period. | **§11.10(c)** Protection of records | Accurate, Enduring, Available | High risk: verify `KeyRotationEnabled=true` and run a negative `kms:Decrypt` test using `GxPAdmin`. |
| `modules/s3_object_lock` (audit and Config buckets) | Stores versioned objects under Object Lock, blocks public access, denies HTTP and delete calls, and tiers cold data without expiring it. | **§11.10(b)** Accurate/complete copies; **§11.10(c)** Protection and retention | Original, Complete, Consistent, Enduring, Available | High risk: scripted negative test in sandbox/val attempting version deletion and retention override. |
| `modules/cloudtrail` (`aws_cloudtrail`, metric filters, alarms) | Records API activity across all regions plus global services, writes SHA-256 digests for tamper checks, and alerts on risky events. | **§11.10(e)** Secure, computer-generated, time-stamped audit trails | Attributable, Legible, Contemporaneous, Original, Accurate, Complete | High risk: run `aws cloudtrail validate-logs` and trigger a harmless denied call to confirm alarm delivery. |
| `modules/config` (recorder, delivery channel, 12 rules) | Tracks resource changes continuously and flags drift on encryption, versioning, TLS, MFA, password rules, CloudTrail, and KMS. | **§11.10(a)** Validation and ongoing control; **§11.10(e)** | Consistent, Available, Accurate | Medium risk: leverage AWS service docs and verify active recording plus compliance evaluations. |

## COMPLIANCE mode vs. GOVERNANCE mode (read before applying)

The two example variable files differ deliberately on Object Lock and retention:

- **Production / validation (`terraform.tfvars.example`):** Uses `COMPLIANCE` mode with `2555` days (roughly 7 years) for both the audit archive and Config snapshot buckets, `30`-day KMS deletion window, `365`-day CloudWatch hot log retention, and lifecycle tiering enabled. In `COMPLIANCE` mode, **no one can delete a locked object version or shorten its retention timer until it expires, including the AWS account root user.** Do not apply this setting to a disposable lab or demo account unless you are ready to keep that bucket for 7 years.
- **Disposable sandbox (`sandbox.tfvars.example`):** Uses `GOVERNANCE` mode with `1`-day retention for both buckets, `7`-day KMS deletion window, `7`-day CloudWatch log retention, and `enable_lifecycle_tiering = false`. `GOVERNANCE` mode lets an authorized principal with `s3:BypassGovernanceRetention` remove test objects after testing, and the short timers avoid locking lab storage or paying unnecessary retention costs.

Note that `modules/s3_object_lock` also sets `lifecycle { prevent_destroy = true }` in Terraform and adds an explicit `s3:DeleteBucket` / `s3:DeleteObjectVersion` deny in the bucket policy. That protects regulated records from accidental `terraform destroy` runs in production.

## Validation, planning, and CI

### Prerequisites
- Terraform `>= 1.6.0` (tested with `v1.9.8` and `hashicorp/aws v5.100.0`)
- AWS CLI configured for the target account when running `plan` or `apply`
- For production, configure an encrypted remote S3 backend with DynamoDB locking (template in `versions.tf`)

### Local format and validation check

```bash
make fmt-check && make validate
```

That runs `terraform fmt -check -recursive -diff`, `terraform init -backend=false`, and `terraform validate -no-color`.

### Safe sandbox dry run

```bash
cp sandbox.tfvars.example sandbox.tfvars
terraform plan -var-file=sandbox.tfvars
```

### Production or validation deployment

```bash
cp terraform.tfvars.example terraform.tfvars
make plan
terraform apply tfplan
```

### GitHub Actions CI

`.github/workflows/terraform-ci.yml` runs on pushes and pull requests affecting `.tf` files, `*.tfvars.example`, `Makefile`, or the workflow file itself:

1. **`validate` job (required):** runs `terraform fmt -check -recursive -diff`, `terraform init -backend=false -input=false`, and `terraform validate -no-color`.
2. **`lint-and-security` job (optional):** runs `tflint --recursive` and a Trivy IaC config scan (`continue-on-error: true`, `exit-code: "0"`). Teams can turn those into blocking gates when their QMS requires it.

## How to explain this in a pharma or CRO interview

- **Start with Shared Responsibility.** Be clear that AWS does not certify an account as GxP compliant. This repo automates the technical controls inside the account so QA and validation teams have something concrete to test and monitor.
- **Walk through the failure modes you actually designed for.** Point out why `GxPAdmin` cannot decrypt the audit archive (separation of duties), why `aws_kms_key` delegates to the account root ARN (avoids circular IAM dependencies on initial bootstrap), and why the S3 bucket policy uses `StringNotEqualsIfExists` for SSE-KMS (enforces KMS when a header is sent without breaking AWS service deliveries that rely on default bucket encryption).
- **Show you respect `COMPLIANCE` mode.** Anyone who has worked with S3 Object Lock in a real account knows you do not casually deploy 7-year `COMPLIANCE` retention into a sandbox. Explaining the split between `terraform.tfvars.example` and `sandbox.tfvars.example` signals practical judgment.
- **Tie automation to FDA CSA.** High-risk controls (immutability, digest validation, role separation) get scripted negative tests. Lower-risk controls and ongoing state monitoring lean on automated Terraform validation, AWS Config rules, and leveraged AWS documentation. See `docs/validation-plan.md`.
- **Be honest about what comes next at enterprise scale.** In a multi-account pharma organization, this single-account baseline would sit alongside AWS Organizations SCPs, IAM Identity Center (SSO), a dedicated log-archive account, blocking Checkov/Trivy/OPA checks in CI/CD, and formal change control in ServiceNow or Veeva.

## Further documentation

- [`docs/validation-plan.md`](docs/validation-plan.md): Risk-based FDA CSA IQ/OQ testing matrix.
