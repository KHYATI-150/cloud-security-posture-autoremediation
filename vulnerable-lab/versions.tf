terraform {
  required_version = ">= 1.10"
  required_providers {
    aws = { source = "hashicorp/aws", version = "~> 5.0" }
  }
  backend "s3" {
    key = "vulnerable-lab/terraform.tfstate"
  }
}

provider "aws" {
  region = "ap-southeast-2"
  default_tags {
    tags = {
      Project   = "cspm-autoremediation"
      ManagedBy = "terraform"
      Purpose   = "demo-vulnerable-lab"
    }
  }
}
