provider "aws" {
  region = var.aws_region

  default_tags {
    tags = merge(
      {
        Project             = var.project_name
        Environment         = var.environment
        ManagedBy           = "Terraform"
        ComplianceAlignment = "21-CFR-Part-11-Aligned"
        GxPClassification   = var.gxp_classification
        DataIntegrity       = "ALCOA-Plus"
        Owner               = var.owner_team
      },
      var.additional_tags
    )
  }
}
