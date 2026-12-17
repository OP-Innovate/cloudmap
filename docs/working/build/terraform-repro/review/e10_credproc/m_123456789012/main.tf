terraform {
  required_providers {
    aws = { source = "hashicorp/aws", version = "6.73.0" }
  }
}
provider "aws" {
  region                   = "us-east-1"
  profile                  = "cloudmap-123456789012"
  shared_config_files      = ["/tmp/claude-1000/-mnt-c-Users-miace-Desktop-personalProjects-cloudmap/366df38c-3f7a-42e1-bfb8-df6a21bac69c/scratchpad/build/terraform-repro/review/e10_credproc/aws-config.cloudmap"]
  shared_credentials_files = ["/dev/null"]
  allowed_account_ids      = ["123456789012"]
  skip_metadata_api_check  = true
  endpoints {
    sts = "http://127.0.0.1:46374"
    ec2 = "http://127.0.0.1:46374"
  }
}
data "aws_caller_identity" "me" {}
data "aws_vpcs" "all" {}
output "acct" { value = data.aws_caller_identity.me.account_id }
