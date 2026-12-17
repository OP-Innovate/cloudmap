terraform {
  required_version = ">= 1.12.0"
  required_providers {
    aws   = { source = "hashicorp/aws", version = "6.73.0" }
    awscc = { source = "hashicorp/awscc", version = "1.110.0" }
  }
}
provider "aws" {
  region                   = "us-east-1"
  profile                  = "cloudmap-111122223333"
  shared_config_files      = [var.cloudmap_aws_config]
  shared_credentials_files = ["/dev/null"]
  allowed_account_ids      = ["111122223333"]
  skip_metadata_api_check  = true
}
provider "awscc" {
  alias                   = "us_east_1"
  region                  = "us-east-1"
  profile                 = "cloudmap-111122223333"
  shared_config_files     = [var.cloudmap_aws_config]
  skip_metadata_api_check = true
}
variable "cloudmap_aws_config" {
  type    = string
  default = "../aws-config.cloudmap"
}
variable "report_gen_api_token" {
  type      = string
  sensitive = true
}
resource "aws_lambda_function" "report_gen_51be07" {
  function_name = "report-gen"
  role          = "arn:aws:iam::111122223333:role/report-gen-role"
  runtime       = "python3.12"
  handler       = "app.handler"
  filename      = "cloudmap-placeholder.zip"
  environment {
    variables = { API_TOKEN = var.report_gen_api_token, LOG_LEVEL = "info" }
  }
  lifecycle {
    prevent_destroy = true
    ignore_changes  = [filename, source_code_hash, environment[0].variables["API_TOKEN"]]
  }
}
removed {
  from = aws_iam_account_password_policy.strict_0a1b2c
  lifecycle {
    destroy = false
  }
}
