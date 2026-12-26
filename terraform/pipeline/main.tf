variable "github_repo" {
  type    = string
  default = "KHYATI-150/cloud-security-posture-autoremediation"
}

# GitHub now puts immutable numeric IDs in the OIDC subject for repos created
# after 15 July 2026, so the trust policy pins both IDs.
variable "github_owner_id" {
  type    = string
  default = "175683096"
}

variable "github_repo_id" {
  type    = string
  default = "1498451771"
}

locals {
  gh_owner          = split("/", var.github_repo)[0]
  gh_name           = split("/", var.github_repo)[1]
  gh_subject_prefix = "repo:${local.gh_owner}@${var.github_owner_id}/${local.gh_name}@${var.github_repo_id}"
}

data "aws_iam_policy" "boundary" {
  name = "cspm-guardrail-boundary"
}

# Reuse the account's existing GitHub OIDC provider (an account can only have one).
data "aws_iam_openid_connect_provider" "github" {
  url = "https://token.actions.githubusercontent.com"
}

data "aws_iam_policy_document" "trust" {
  statement {
    actions = ["sts:AssumeRoleWithWebIdentity"]

    principals {
      type        = "Federated"
      identifiers = [data.aws_iam_openid_connect_provider.github.arn]
    }

    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:aud"
      values   = ["sts.amazonaws.com"]
    }

    condition {
      test     = "StringLike"
      variable = "token.actions.githubusercontent.com:sub"
      values = [
        "${local.gh_subject_prefix}:ref:refs/heads/main",
        "${local.gh_subject_prefix}:pull_request",
      ]
    }
  }
}

resource "aws_iam_role" "github" {
  name                 = "cspm-github-actions"
  assume_role_policy   = data.aws_iam_policy_document.trust.json
  permissions_boundary = data.aws_iam_policy.boundary.arn
  max_session_duration = 3600
}

# Read-only: enough for terraform plan and scanning, cannot change anything.
resource "aws_iam_role_policy_attachment" "readonly" {
  role       = aws_iam_role.github.name
  policy_arn = "arn:aws:iam::aws:policy/ReadOnlyAccess"
}

output "role_arn" { value = aws_iam_role.github.arn }
