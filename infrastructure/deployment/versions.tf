terraform {
  required_version = ">= 1.8.0" # OpenTofu
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.80"
    }
  }
  # State backend is chosen with the cloud account (S3 + DynamoDB lock, or OpenTofu state
  # encryption). Left unset on purpose: this skeleton has never been applied.
}

provider "aws" {
  region = var.region
  default_tags {
    tags = { project = "gojeta", environment = var.environment, managed_by = "opentofu" }
  }
}

provider "aws" {
  alias  = "backup"
  region = var.backup_region
}
