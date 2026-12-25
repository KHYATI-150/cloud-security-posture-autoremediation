data "archive_file" "remediator" {
  type        = "zip"
  source_dir  = "${path.module}/../../lambdas/remediator"
  output_path = "${path.module}/build/remediator.zip"
}

resource "aws_iam_role" "remediator" {
  name                 = "cspm-remediator-role"
  assume_role_policy   = data.aws_iam_policy_document.lambda_trust.json
  permissions_boundary = data.aws_iam_policy.boundary.arn
}

resource "aws_iam_role_policy_attachment" "remediator_basic" {
  role       = aws_iam_role.remediator.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
}

resource "aws_iam_role_policy" "remediator" {
  name = "remediate-and-log"
  role = aws_iam_role.remediator.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "FixCustomerDataBuckets"
        Effect   = "Allow"
        Action   = ["s3:GetBucketTagging", "s3:PutBucketPublicAccessBlock"]
        Resource = "arn:aws:s3:::sf-*"
      },
      {
        Sid      = "UpdateAuditLog"
        Effect   = "Allow"
        Action   = ["dynamodb:UpdateItem"]
        Resource = aws_dynamodb_table.audit.arn
      }
    ]
  })
}

resource "aws_lambda_function" "remediator" {
  function_name    = "cspm-remediator"
  role             = aws_iam_role.remediator.arn
  runtime          = "python3.12"
  handler          = "handler.handler"
  timeout          = 30
  filename         = data.archive_file.remediator.output_path
  source_code_hash = data.archive_file.remediator.output_base64sha256

  environment {
    variables = {
      TABLE_NAME = aws_dynamodb_table.audit.name
    }
  }
}

resource "aws_cloudwatch_event_target" "remediator" {
  rule      = aws_cloudwatch_event_rule.noncompliant.name
  target_id = "remediator"
  arn       = aws_lambda_function.remediator.arn
}

resource "aws_lambda_permission" "events_remediator" {
  statement_id  = "AllowEventBridgeRemediator"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.remediator.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.noncompliant.arn
}
