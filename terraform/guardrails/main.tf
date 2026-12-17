data "aws_caller_identity" "current" {}

data "aws_iam_policy_document" "boundary" {
  statement {
    sid       = "AllowEverythingElse"
    actions   = ["*"]
    resources = ["*"]
  }

  statement {
    sid    = "DenyDisablingSecurityTooling"
    effect = "Deny"
    actions = [
      "cloudtrail:StopLogging",
      "cloudtrail:DeleteTrail",
      "cloudtrail:UpdateTrail",
      "guardduty:DeleteDetector",
      "guardduty:UpdateDetector",
      "config:StopConfigurationRecorder",
      "config:DeleteConfigurationRecorder",
      "config:DeleteDeliveryChannel",
      "securityhub:DisableSecurityHub",
      "s3:PutAccountPublicAccessBlock",
      "ec2:DisableEbsEncryptionByDefault",
      "iam:DeleteRolePermissionsBoundary",
      "iam:PutRolePermissionsBoundary",
    ]
    resources = ["*"]
  }
}

resource "aws_iam_policy" "boundary" {
  name   = "cspm-guardrail-boundary"
  policy = data.aws_iam_policy_document.boundary.json
}

data "aws_iam_policy_document" "trust" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "AWS"
      identifiers = ["arn:aws:iam::${data.aws_caller_identity.current.account_id}:root"]
    }
  }
}

resource "aws_iam_role" "guardrail_test" {
  name                 = "cspm-guardrail-test"
  assume_role_policy   = data.aws_iam_policy_document.trust.json
  permissions_boundary = aws_iam_policy.boundary.arn
}

resource "aws_iam_role_policy_attachment" "guardrail_test_admin" {
  role       = aws_iam_role.guardrail_test.name
  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
}

output "boundary_arn" { value = aws_iam_policy.boundary.arn }
output "test_role_arn" { value = aws_iam_role.guardrail_test.arn }
