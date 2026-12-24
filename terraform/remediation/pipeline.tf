data "aws_iam_policy" "boundary" {
  name = "cspm-guardrail-boundary"
}

# ---------- Audit log ----------
resource "aws_dynamodb_table" "audit" {
  name         = "cspm-audit-log"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "resource_id"
  range_key    = "detected_at"

  attribute {
    name = "resource_id"
    type = "S"
  }
  attribute {
    name = "detected_at"
    type = "S"
  }
}

# ---------- Alerts ----------
resource "aws_sns_topic" "alerts" {
  name = "cspm-alerts"
}

resource "aws_sns_topic_subscription" "email" {
  topic_arn = aws_sns_topic.alerts.arn
  protocol  = "email"
  endpoint  = var.alert_email
}

data "aws_iam_policy_document" "sns_events" {
  statement {
    actions = ["sns:Publish"]
    principals {
      type        = "Service"
      identifiers = ["events.amazonaws.com"]
    }
    resources = [aws_sns_topic.alerts.arn]
  }
}

resource "aws_sns_topic_policy" "alerts" {
  arn    = aws_sns_topic.alerts.arn
  policy = data.aws_iam_policy_document.sns_events.json
}

# ---------- Logger Lambda ----------
data "archive_file" "logger" {
  type        = "zip"
  source_file = "${path.module}/../../lambdas/logger/handler.py"
  output_path = "${path.module}/build/logger.zip"
}

data "aws_iam_policy_document" "lambda_trust" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "logger" {
  name                 = "cspm-logger-role"
  assume_role_policy   = data.aws_iam_policy_document.lambda_trust.json
  permissions_boundary = data.aws_iam_policy.boundary.arn
}

resource "aws_iam_role_policy_attachment" "logger_basic" {
  role       = aws_iam_role.logger.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
}

resource "aws_iam_role_policy" "logger_dynamodb" {
  name = "write-audit-log"
  role = aws_iam_role.logger.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["dynamodb:PutItem"]
      Resource = aws_dynamodb_table.audit.arn
    }]
  })
}

resource "aws_lambda_function" "logger" {
  function_name    = "cspm-logger"
  role             = aws_iam_role.logger.arn
  runtime          = "python3.12"
  handler          = "handler.handler"
  timeout          = 10
  filename         = data.archive_file.logger.output_path
  source_code_hash = data.archive_file.logger.output_base64sha256

  environment {
    variables = {
      TABLE_NAME = aws_dynamodb_table.audit.name
    }
  }
}

# ---------- EventBridge ----------
resource "aws_cloudwatch_event_rule" "noncompliant" {
  name        = "cspm-config-noncompliant"
  description = "Config rule flags a resource as non-compliant"
  event_pattern = jsonencode({
    source        = ["aws.config"]
    "detail-type" = ["Config Rules Compliance Change"]
    detail = {
      messageType   = ["ComplianceChangeNotification"]
      configRuleName = [{ prefix = "cspm-" }]
      newEvaluationResult = {
        complianceType = ["NON_COMPLIANT"]
      }
    }
  })
}

resource "aws_cloudwatch_event_target" "sns" {
  rule      = aws_cloudwatch_event_rule.noncompliant.name
  target_id = "sns-alert"
  arn       = aws_sns_topic.alerts.arn

  input_transformer {
    input_paths = {
      rule     = "$.detail.configRuleName"
      resource = "$.detail.resourceId"
      type     = "$.detail.resourceType"
      time     = "$.time"
    }
    input_template = "\"CSPM alert: <rule> flagged <resource> (<type>) at <time>\""
  }
}

resource "aws_cloudwatch_event_target" "logger" {
  rule      = aws_cloudwatch_event_rule.noncompliant.name
  target_id = "logger"
  arn       = aws_lambda_function.logger.arn
}

resource "aws_lambda_permission" "events" {
  statement_id  = "AllowEventBridge"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.logger.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.noncompliant.arn
}

output "audit_table" { value = aws_dynamodb_table.audit.name }
output "sns_topic_arn" { value = aws_sns_topic.alerts.arn }
