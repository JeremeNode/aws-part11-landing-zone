# 21 CFR Part 11-Aligned Regulated AWS Landing Zone

A modular, portfolio-ready Terraform repository (`>= 1.6.0`, AWS provider `~> 5.0`) that provisions a foundational, audit-ready AWS security and data-integrity baseline aligned with **21 CFR Part 11**, **ALCOA+** principles, and **FDA Computer Software Assurance (CSA)** practices.

> **Important Compliance Disclaimer (Shared Responsibility Model)**  
> AWS is **not** "GxP compliant" or "21 CFR Part 11 certified" out of the box—and deploying this Terraform repository does **not** make an AWS account legally compliant or validated. Under the AWS Shared Responsibility Model, AWS secures *security of the cloud* (physical data centers, hypervisors, core service infrastructure), while the regulated life-sciences organization owns *security in the cloud* (IAM governance, retention settings, encryption, audit monitoring, validation, QMS, SOPs, and periodic access reviews). Throughout this repository, the architecture is accurately described as **21 CFR Part 11-aligned**, providing technical controls that support a company's validated state.

---

## Architecture Overview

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

---

## Repository Structure

```text
aws-part11-landing-zone/
├── .github/
│   └── workflows/
│       └── terraform-ci.yml        # GitHub Actions CI: fmt, init, validate, TFLint/Trivy
├── .gitignore
├── Makefile
├── README.md
├── main.tf
├── outputs.tf
├── providers.tf
├── sandbox.tfvars.example          # Safe disposable override (GOVERNANCE, 1-day retention)
├── terraform.tfvars.example        # Production/validation defaults (COMPLIANCE, 2555 days)
├── variables.tf
├── versions.tf
├── docs/
│   └── validation-plan.md          # Risk-based FDA CSA IQ/OQ testing matrix
└── modules/
    ├── kms/                        # Dedicated rotating CMKs (CloudTrail, S3, Config)
    ├── s3_object_lock/             # Reusable immutable WORM S3 bucket module
    ├── iam_baseline/               # Password policy, MFA enforce, RBAC, anti-tamper
    ├── cloudtrail/                 # Multi-region trail + digest + CW alarms/SNS
    └── config/                     # Recorder, delivery channel, 12 GxP Config rules
```

---

## Regulatory Control Mapping

| Terraform Module / Resource | Key Technical Control | 21 CFR Part 11 Clause(s) | ALCOA+ Principle(s) | FDA CSA Testing Strategy |
| --- | --- | --- | --- | --- |
| `modules/iam_baseline` (`aws_iam_account_password_policy`) | 14+ char complexity, 90-day expiry, 24-password reuse prevention | **§11.300(a)-(b)** Identification codes & passwords | **Attributable** | Low–Med risk: Automated `get-account-password-policy` check + Config rule |
| `modules/iam_baseline` (`enforce_mfa` + role trust policies) | Explicit `Deny` without `aws:MultiFactorAuthPresent=true` for sensitive actions | **§11.10(d)** Limiting system access; **§11.300** | **Attributable** | High–Med risk: Limited scripted negative test without MFA |
| `modules/iam_baseline` (`GxPAdmin`, `GxPReadOnlyAuditor`, `GxPDeveloper`, `anti_tamper_deny`) | Separation of duties (admin cannot decrypt/delete audit archive; auditor is read-only) | **§11.10(d)** & **§11.10(g)** Authority checks | **Attributable, Original, Enduring** | High risk: Scripted negative tests confirming cross-role denials |
| `modules/kms` (3 dedicated CMKs) | Annual automatic rotation, 30-day deletion window, scoped service key policies | **§11.10(c)** Protection of records | **Accurate, Enduring, Available** | High risk: Automated rotation status check + negative `kms:Decrypt` test |
| `modules/s3_object_lock` (Audit & Config buckets) | Versioned WORM storage (`COMPLIANCE` mode, 2555-day default), TLS-only, public access blocked, lifecycle tiering without expiry | **§11.10(b)** Accurate/complete copies; **§11.10(c)** Protection & retention | **Original, Complete, Consistent, Enduring, Available** | High risk: Scripted deletion-rejection test in sandbox/val |
| `modules/cloudtrail` (`aws_cloudtrail` + CW alarms) | Multi-region trail, global events, SHA-256 log-file integrity validation, CloudWatch metric filters & SNS alarms | **§11.10(e)** Secure, computer-generated, time-stamped audit trails | **Attributable, Legible, Contemporaneous, Original, Accurate, Complete** | High risk: Scripted `validate-logs` + tamper/unauthorized API alarm test |
| `modules/config` (Recorder + 12 managed rules) | Continuous recording of all + global resources; rules for MFA, encryption, versioning, TLS, rotation, CloudTrail | **§11.10(a)** Validation & ongoing state of control; **§11.10(e)** | **Consistent, Available, Accurate** | Medium risk: Leveraged AWS docs + exploratory/automated Config checks |

---

## Deployment Instructions

### Prerequisites
- Terraform `>= 1.6.0`
- AWS CLI configured for the target AWS account with permissions to bootstrap IAM, KMS, S3, CloudTrail, CloudWatch, SNS, and AWS Config
- *(Recommended for production)* Dedicated remote S3 backend + KMS key + DynamoDB lock table (see commented block in `versions.tf`)

### Production / Validation Quickstart

```bash
# 1. Copy the example variables file and customize values
cp terraform.tfvars.example terraform.tfvars

# 2. Format check, initialize, and validate
make fmt-check
make validate

# 3. Review the execution plan carefully
make plan

# 4. Apply after change-control review
terraform apply tfplan
```

### Safe Disposable Sandbox Testing

To test in a disposable AWS sandbox without locking objects for 7 years, use `sandbox.tfvars.example` (configured with `GOVERNANCE` Object Lock mode, `1`-day retention, `7`-day KMS deletion window, and lifecycle tiering disabled):

```bash
cp sandbox.tfvars.example sandbox.tfvars
terraform plan -var-file=sandbox.tfvars
```

### Continuous Integration (GitHub Actions)

`.github/workflows/terraform-ci.yml` runs automatically on pushes and pull requests touching Terraform files:
- `terraform fmt -check -recursive -diff`
- `terraform init -backend=false -input=false`
- `terraform validate -no-color`
- Optional `tflint` and `trivy` IaC config scan job (`continue-on-error: true` so teams can graduate findings into hard gates under their QMS).

---

## CRITICAL Teardown Warning (`S3 Object Lock COMPLIANCE Mode`)

**Do NOT deploy `audit_retention_days = 2555` in a disposable lab or interview demo account unless you are prepared to keep the bucket for 7 years.**

Under AWS S3 Object Lock **`COMPLIANCE`** mode:
- **No user—not even the AWS account root user—can delete locked object versions or shorten the retention period** until the timer expires.
- `modules/s3_object_lock` also sets `lifecycle { prevent_destroy = true }` and an explicit `s3:DeleteBucket` / `s3:DeleteObjectVersion` deny policy to protect regulated evidence.
- **For testing or demos:** Always copy and pass `sandbox.tfvars.example` (`GOVERNANCE` mode, `1`-day retention) **before** the initial `terraform apply` inside a dedicated sandbox account. Once applied in `COMPLIANCE` mode, retention cannot be reduced.

---

## How to Explain This in a Pharma / CRO Interview

- **Lead with Shared Responsibility, not hype:** *"AWS isn't GxP compliant out of the box—this landing zone implements the technical controls aligned to 21 CFR Part 11 so the company's QMS and validation team have a defensible foundation."*
- **Highlight `COMPLIANCE` mode + KMS separation of duties:** *"Audit logs aren't just in S3—they're protected by Object Lock in COMPLIANCE mode, encrypted with a dedicated rotating CMK, and backed by CloudTrail log-file digest validation so even an admin with compromised credentials can't quietly alter history."*
- **Connect Terraform to FDA CSA:** *"Instead of treating infrastructure as static paperwork, I map each control to its process risk under FDA CSA—running scripted negative tests on high-risk immutability and RBAC controls while leveraging AWS Config for continuous drift evidence."*
- **Call out the root-lockout / deletion gotcha:** *"Before applying this anywhere, I always flag that 7-year COMPLIANCE retention can't be undone even by root—plus I provide a `sandbox.tfvars.example` override with `GOVERNANCE` mode and 1-day retention for safe testing, and designed the KMS key policy to avoid IAM circular dependencies during first-time account bootstrap."*
- **Mention operational next steps:** *"In an enterprise pharma org, I'd pair this baseline with AWS Organizations SCPs, IAM Identity Center (SSO), centralized log-archive accounts, automated Terraform CI/CD with Checkov/Trivy/OPA policy-as-code, and formal change control in ServiceNow/Veeva."*

---

## Further Documentation
- [docs/validation-plan.md](docs/validation-plan.md) — Risk-based FDA CSA IQ/OQ/scripted vs. unscripted testing matrix.
