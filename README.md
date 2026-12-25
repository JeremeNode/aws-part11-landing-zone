# AWS Part 11 Landing Zone

AWS infrastructure built with Terraform to help pharmaceutical and clinical research organizations protect electronic records, manage access, and track activity in the cloud.

## Overview

Clinical research organizations handle sensitive records that must remain secure, accurate, and accessible over time.

I built this project to explore how AWS services and infrastructure automation can support these requirements under 21 CFR Part 11.

The infrastructure is designed to address five problems:

- Unauthorized access to sensitive information.
- Changes to or deletion of audit records.
- Unencrypted data.
- Security settings being changed without notice.
- Limited visibility into AWS account activity.

## Architecture

| AWS Service | Purpose |
|---|---|
| AWS IAM | Controls who can access resources and what they can do. |
| AWS KMS | Manages encryption keys used to protect data. |
| Amazon S3 | Stores and protects audit records. |
| AWS CloudTrail | Records activity within the AWS account. |
| AWS Config | Monitors resources and identifies security configuration issues. |
| Amazon CloudWatch | Monitors activity and detects security events. |
| Amazon SNS | Sends notifications when security alarms are triggered. |

## Security Controls

### Identity and Access Management

Not everyone needs the same level of access.

The infrastructure defines separate roles for administrators, developers, and auditors. Each role has permissions based on its responsibilities.

Multi-factor authentication, password requirements, and restrictions on sensitive actions provide additional protection.

Administrators can create roles for workloads, but every new role must carry a permissions boundary. The boundary caps what the role can do, whatever policies are attached to it.

Administrators cannot change the landing zone's own roles or remove the policies that restrict them.

### Data Encryption

AWS KMS manages separate encryption keys for audit logs and configuration records.

Automatic key rotation is enabled, and access to encryption keys is restricted through key policies.

### Audit Record Protection

Amazon S3 stores CloudTrail audit records with Object Lock enabled.

Object Lock prevents protected versions of records from being deleted or overwritten during their retention period.

AWS Config cannot deliver files to a bucket with default Object Lock retention, so its bucket relies on versioning and a bucket policy that denies deletion.

Both buckets also block public access, require encrypted connections, and enable versioning.

### Activity Monitoring

AWS CloudTrail records API activity across AWS regions.

This helps organizations investigate who performed an action, when it occurred, and which resources were affected.

Log file validation helps detect changes to delivered CloudTrail logs.

### Configuration Monitoring

AWS Config continuously monitors resource configurations.

Twelve managed rules check security settings such as encryption, multi-factor authentication, logging, and storage protection.

Resources that fail these checks are flagged for review.

### Security Alerts

CloudWatch and SNS provide notifications for selected security events, including:

- Unauthorized API requests.
- Changes to IAM policies.
- Changes to CloudTrail or AWS Config.
- Encryption keys being disabled.
- Root account activity.

## Infrastructure as Code

The infrastructure is defined using Terraform rather than manually configured through the AWS console.

Each major security control is organized into a reusable module.

This makes the infrastructure easier to review, maintain, and reproduce across environments.

## Repository Structure

```text
aws-part11-landing-zone/
├── .github/workflows/
│   └── terraform-ci.yml
├── docs/
│   └── validation-plan.md
├── modules/
│   ├── cloudtrail/
│   ├── config/
│   ├── iam_baseline/
│   ├── kms/
│   └── s3_object_lock/
├── tests/
│   └── guardrails.tftest.hcl
├── main.tf
├── variables.tf
├── outputs.tf
├── providers.tf
├── versions.tf
├── Makefile
├── sandbox.tfvars.example
└── terraform.tfvars.example
```

## CI/CD

GitHub Actions automatically checks the Terraform configuration when relevant changes are pushed to the repository.

The pipeline includes:

- Terraform formatting checks.
- Terraform initialization.
- Terraform configuration validation.
- Terraform tests for access and delivery rules that validation and scanning miss.
- Infrastructure linting with TFLint.
- Security scanning with Trivy.

Linting and security scans are currently advisory rather than mandatory deployment gates.

The pipeline checks the infrastructure code without automatically deploying AWS resources.

## Regulatory Alignment

21 CFR Part 11 establishes requirements for electronic records and electronic signatures in FDA-regulated environments.

This project focuses on infrastructure controls that can support some of those requirements.

| Requirement | Infrastructure Control |
|---|---|
| Authorized access | IAM roles and MFA |
| Record protection | S3 Object Lock and encryption |
| Audit trails | AWS CloudTrail |
| Authority checks | Role-based permissions |
| Password management | IAM password policy |
| Ongoing monitoring | AWS Config and CloudWatch |

Additional validation procedures are documented in [docs/validation-plan.md](docs/validation-plan.md).

## Getting Started

### Requirements

- Terraform 1.6 or later (1.7 or later to run the tests)
- AWS CLI
- An AWS account with appropriate permissions

### Local Validation

```bash
terraform fmt -check -recursive
terraform init -backend=false
terraform validate
terraform test
```

The tests use fake credentials and do not create anything in AWS.

### Sandbox Testing

```bash
cp sandbox.tfvars.example sandbox.tfvars
terraform plan -var-file=sandbox.tfvars
```

Review the execution plan before deploying any resources.

AWS services may incur charges.

### Important Retention Warning

The standard configuration locks CloudTrail records with S3 Object Lock in Compliance mode for 2,555 days.

Protected object versions cannot be deleted before the retention period expires, even by the AWS root user.

The sandbox configuration uses Governance mode with a one-day retention period. This is intended for testing, although additional cleanup steps may still be required.

## Project Status

This repository provides an infrastructure implementation and a documented validation plan.

Successful Terraform validation and tests do not establish that the infrastructure has been deployed, tested in a live AWS environment, or formally validated for regulated use.

## Future Improvements

- Centralized logging across multiple AWS accounts.
- AWS Organizations and service control policies.
- AWS IAM Identity Center.
- Automated security policy enforcement.
- Automated infrastructure deployment with approval gates.
- Live infrastructure testing and validation evidence.

## Technology Stack

AWS · Terraform · HCL · GitHub Actions · TFLint · Trivy · Git

## Compliance Disclaimer

This project is an educational infrastructure implementation.

It supports selected technical controls associated with 21 CFR Part 11 but does not establish regulatory compliance or replace formal system validation, organizational procedures, or quality management requirements.
