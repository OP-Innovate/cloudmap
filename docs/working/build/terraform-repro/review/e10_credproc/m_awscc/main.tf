terraform {
  required_providers {
    awscc = { source = "hashicorp/awscc", version = "1.110.0" }
  }
}
provider "awscc" {
  region                  = "us-east-1"
  profile                 = "cloudmap-123456789012"
  shared_config_files     = ["/tmp/claude-1000/-mnt-c-Users-miace-Desktop-personalProjects-cloudmap/366df38c-3f7a-42e1-bfb8-df6a21bac69c/scratchpad/build/terraform-repro/review/e10_credproc/aws-config.cloudmap"]
  skip_metadata_api_check = true
  endpoints = {
    sts             = "http://127.0.0.1:44728"
    cloudcontrolapi = "http://127.0.0.1:44728"
  }
}
data "awscc_ec2_vpcs" "all" {}
