.PHONY: fmt fmt-check init validate test plan scan clean help

TF ?= terraform

help: ## Show available targets
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-14s\033[0m %s\n", $$1, $$2}'

fmt: ## Format all Terraform files recursively
	$(TF) fmt -recursive

fmt-check: ## Verify Terraform formatting (CI check)
	$(TF) fmt -check -recursive -diff

init: ## Initialize Terraform providers and modules (no backend)
	$(TF) init -backend=false

validate: init ## Run terraform validate across root and modules
	$(TF) validate

test: init ## Run the guardrail tests (Terraform 1.7+, no AWS account needed)
	$(TF) test

plan: ## Generate execution plan using terraform.tfvars
	$(TF) plan -var-file=terraform.tfvars -out=tfplan

scan: ## Run optional static security scanners if installed (tflint / checkov)
	@command -v tflint >/dev/null 2>&1 && tflint --recursive || echo "tflint not installed (skipping)"
	@command -v checkov >/dev/null 2>&1 && checkov -d . --framework terraform || echo "checkov not installed (skipping)"

clean: ## Remove local Terraform plan and cache artifacts
	rm -rf .terraform tfplan *.tfplan
