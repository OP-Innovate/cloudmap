terraform {
  required_providers {
    aws = { source = "hashicorp/aws", version = "6.73.0" }
  }
}
provider "aws" {
  region = "us-east-1"
}
variable "eph" {
  type      = string
  sensitive = true
  ephemeral = true
}
resource "aws_vpc" "a" {
  cidr_block = "10.0.0.0/16"
}
# N1: wrong identity attribute name
import {
  to       = aws_vpc.a
  identity = { name = "vpc-1" }
}
resource "aws_ssm_parameter" "p" {
  name  = "/x"
  type  = "SecureString"
  value = var.eph
}
resource "aws_iam_role" "r" {
  name               = "r"
  assume_role_policy = jsonencode({ Statement = [{ Resource = "arn:aws:s3:::b/$${aws:username}" }] })
}
