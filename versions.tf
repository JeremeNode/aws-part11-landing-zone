terraform {
  required_version = ">= 1.6.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }

  # ---------------------------------------------------------------------------
  # Recommended Remote Backend (Uncomment and customize per environment)
  # ---------------------------------------------------------------------------
  # For GxP / 21 CFR Part 11-aligned deployments, store Terraform state in a
  # dedicated, versioned, SSE-KMS encrypted S3 bucket separate from the audit
  # archive bucket, with DynamoDB state locking and strict IAM access controls.
  #
  # backend "s3" {
  #   bucket         = "REPLACE-WITH-TERRAFORM-STATE-BUCKET"
  #   key            = "landing-zone/part11/terraform.tfstate"
  #   region         = "us-east-1"
  #   encrypt        = true
  #   kms_key_id     = "alias/REPLACE-WITH-TFSTATE-KMS-KEY"
  #   dynamodb_table = "REPLACE-WITH-TFSTATE-LOCK-TABLE"
  # }
}
