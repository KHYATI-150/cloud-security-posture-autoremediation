resource "aws_iam_role_policy" "remediator_s3_fixes" {
  name = "fix-s3-encryption-tls-versioning"
  role = aws_iam_role.remediator.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid    = "FixCustomerDataBuckets"
      Effect = "Allow"
      Action = [
        "s3:PutEncryptionConfiguration",
        "s3:PutBucketVersioning",
        "s3:GetBucketPolicy",
        "s3:PutBucketPolicy"
      ]
      Resource = "arn:aws:s3:::sf-*"
    }]
  })
}
