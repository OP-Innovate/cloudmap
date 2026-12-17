terraform {
  required_version = ">= 1.12.0"
  required_providers {
    aws   = { source = "hashicorp/aws", version = "6.73.0" }
    awscc = { source = "hashicorp/awscc", version = "1.110.0" }
  }
}

# one aws alias per sandbox account (per-resource region covers every Region)
provider "aws" {
  alias               = "sbx_888800000001"
  region              = "eu-central-1"
  allowed_account_ids = ["888800000001"]
  assume_role {
    role_arn        = "arn:aws:iam::888800000001:role/cloudmap-repro-writer"
    session_name    = "cloudmap-repro-r1a2b3c"
    source_identity = "cloudmap-repro-r1a2b3c"
  }
  default_tags {
    tags = { "cloudmap:run-id" = "r1a2b3c" }
  }
}

provider "aws" {
  alias               = "sbx_888800000002"
  region              = "eu-central-1"
  allowed_account_ids = ["888800000002"]
  assume_role {
    role_arn        = "arn:aws:iam::888800000002:role/cloudmap-repro-writer"
    session_name    = "cloudmap-repro-r1a2b3c"
    source_identity = "cloudmap-repro-r1a2b3c"
  }
  default_tags {
    tags = { "cloudmap:run-id" = "r1a2b3c" }
  }
}

# awscc has no per-resource region, no allowed_account_ids and no default_tags: one alias per (account, Region)
provider "awscc" {
  alias  = "sbx_888800000001_eu_west_1"
  region = "eu-west-1"
  assume_role = {
    role_arn = "arn:aws:iam::888800000001:role/cloudmap-repro-writer"
  }
}

resource "aws_ec2_transit_gateway" "hub_b88246" {
  provider    = aws.sbx_888800000001
  region      = "eu-west-1"
  description = "hub"
}

resource "aws_ram_resource_share" "hub_tgw_c0ffee" {
  provider                  = aws.sbx_888800000001
  region                    = "eu-west-1"
  name                      = "hub-tgw"
  allow_external_principals = false
}

resource "aws_ram_resource_association" "hub_tgw_c0ffee" {
  provider           = aws.sbx_888800000001
  region             = "eu-west-1"
  resource_arn       = aws_ec2_transit_gateway.hub_b88246.arn
  resource_share_arn = aws_ram_resource_share.hub_tgw_c0ffee.arn
}

# cross-account pair: both halves in one root, ordered by references
resource "aws_ec2_transit_gateway_vpc_attachment" "to_hub_1f6aaa" {
  provider           = aws.sbx_888800000002
  region             = "eu-west-1"
  transit_gateway_id = aws_ec2_transit_gateway.hub_b88246.id
  vpc_id             = "vpc-placeholder"
  subnet_ids         = ["subnet-placeholder"]
  depends_on         = [aws_ram_resource_association.hub_tgw_c0ffee]
}

resource "awscc_s3_storage_lens_group" "logs_9a8b7c" {
  provider = awscc.sbx_888800000001_eu_west_1
  name     = "logs"
  filter   = { match_any_prefix = ["logs/"] }
  tags     = [{ key = "cloudmap:run-id", value = "r1a2b3c" }]
}
