# DELIBERATELY INSECURE. Synthetic data only. Destroy after each demo.

data "aws_caller_identity" "current" {}
data "aws_vpc" "default" { default = true }

data "aws_subnets" "default" {
  filter {
    name   = "vpc-id"
    values = [data.aws_vpc.default.id]
  }
}

# ---- Customer-data export bucket (tagged as PII) ----
resource "aws_s3_bucket" "export" {
  bucket        = "sf-kyc-export-${data.aws_caller_identity.current.account_id}"
  force_destroy = true
  tags = {
    "data-classification" = "customer-pii"
  }
}

# Misconfiguration 1: public access protections switched off
resource "aws_s3_bucket_public_access_block" "export" {
  bucket                  = aws_s3_bucket.export.id
  block_public_acls       = false
  block_public_policy     = false
  ignore_public_acls      = false
  restrict_public_buckets = false
}

# Misconfiguration 1: anyone can read objects
data "aws_iam_policy_document" "public_read" {
  statement {
    sid = "PublicRead"
    principals {
      type        = "*"
      identifiers = ["*"]
    }
    actions   = ["s3:GetObject"]
    resources = ["${aws_s3_bucket.export.arn}/*"]
  }
}

resource "aws_s3_bucket_policy" "export" {
  bucket     = aws_s3_bucket.export.id
  policy     = data.aws_iam_policy_document.public_read.json
  depends_on = [aws_s3_bucket_public_access_block.export]
}

# Misconfigurations 2, 3, 4 come from what is NOT here:
# no KMS encryption, no deny-HTTP policy, no versioning.

resource "aws_s3_object" "export_csv" {
  bucket = aws_s3_bucket.export.id
  key    = "exports/salesforce_contacts_fake.csv"
  source = "${path.module}/../scripts/out/salesforce_contacts_fake.csv"
  etag   = filemd5("${path.module}/../scripts/out/salesforce_contacts_fake.csv")
}

# ---- Misconfiguration 5: ETL server security group open to the world on SSH ----
resource "aws_security_group" "etl" {
  name        = "sf-etl-open-ssh"
  description = "Demo: ETL server SSH open to the internet"
  vpc_id      = data.aws_vpc.default.id

  tags = {
    "data-classification" = "customer-pii"
  }

  ingress {
    description = "SSH from anywhere (deliberately insecure)"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

# A free network interface so the security group counts as "in use"
resource "aws_network_interface" "etl" {
  subnet_id       = data.aws_subnets.default.ids[0]
  security_groups = [aws_security_group.etl.id]
  description     = "Demo ENI so the Config SSH rule evaluates the group"
}

output "bucket_name" { value = aws_s3_bucket.export.id }
output "security_group_id" { value = aws_security_group.etl.id }
