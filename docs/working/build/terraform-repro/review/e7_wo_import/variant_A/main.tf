terraform {
  required_version = ">= 1.12.0"
  required_providers {
    aws = { source = "hashicorp/aws", version = "6.73.0" }
  }
}
provider "aws" {
  region                      = "us-east-1"
  access_key                  = "testing"
  secret_key                  = "testing"
  skip_credentials_validation = true
  skip_requesting_account_id  = true
  skip_metadata_api_check     = true
  max_retries                 = 1
  endpoints {
    rds = "http://127.0.0.1:46792"
    sts = "http://127.0.0.1:46792"
  }
}
variable "pw" {
  type      = string
  sensitive = true
  ephemeral = true
}
import {
  to = aws_db_instance.orders
  id = "orders-db"
}
resource "aws_db_instance" "orders" {
  identifier          = "orders-db"
  engine              = "postgres"
  engine_version      = "16.4"
  instance_class      = "db.t4g.micro"
  allocated_storage   = 20
  username            = "orders_admin"
  password_wo         = var.pw
  password_wo_version = 1
  storage_encrypted   = true
  publicly_accessible = false
  skip_final_snapshot = true
  lifecycle { prevent_destroy = true }
}
