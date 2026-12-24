terraform {
  required_version = ">= 1.10"
  required_providers {
    aws     = { source = "hashicorp/aws", version = "~> 5.0" }
    archive = { source = "hashicorp/archive", version = "~> 2.0" }
  }
  backend "s3" {
    key = "remediation/terraform.tfstate"
  }
}

provider "aws" {
  region = "ap-southeast-2"
  default_tags {
    tags = { Project = "cspm-autoremediation", ManagedBy = "terraform" }
  }
}
