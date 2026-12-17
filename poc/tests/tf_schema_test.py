#!/usr/bin/env python3
"""Tests for POC/terraform/provider_schema.py (offline). Run: python3 POC/tests/tf_schema_test.py

When POC/out/terraform/ exists, also validates the generator output and writes
POC/out/terraform/schema_report.md.
"""
import os
import socket
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
POC = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(POC, "terraform"))

import provider_schema as ps  # noqa: E402

OUT = os.path.join(POC, "out", "terraform")


class _NoNetwork:
    """Fail loudly if anything opens a socket while loading."""

    def __enter__(self):
        self._orig = socket.socket.connect

        def boom(*a, **k):
            raise AssertionError("network access attempted")
        socket.socket.connect = boom
        return self

    def __exit__(self, *exc):
        socket.socket.connect = self._orig


S = None


def _write(path, text):
    with open(path, "w") as fh:
        fh.write(text)


def schema():
    global S
    if S is None:
        with _NoNetwork():
            S = ps.ProviderSchema.load()
    return S


GOOD = '''
# fixture
terraform {
  required_providers {
    aws = { source = "hashicorp/aws", version = "= 6.73.0" }
  }
}

provider "aws" {
  alias  = "a111111111111_us_east_1"
  region = "us-east-1"
  assume_role {
    role_arn = var.role_arn
  }
}

variable "db_password" {
  type      = string
  sensitive = true
}

resource "aws_vpc" "prod" {
  provider             = aws.a111111111111_us_east_1
  cidr_block           = "10.0.0.0/16"
  enable_dns_hostnames = true
  tags = {
    Name = "prod" # comment
  }
}

resource "aws_security_group" "web" {
  name   = "web-${var.env}"
  vpc_id = aws_vpc.prod.id
  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_vpc_security_group_ingress_rule" "https" {
  security_group_id = aws_security_group.web.id
  cidr_ipv4         = "10.0.0.0/8"
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
}

resource "aws_s3_bucket_policy" "logs" {
  bucket = "logs"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Deny"
      Principal = "*"
      Action    = "s3:*"
      Resource  = ["arn:aws:s3:::logs/*"]
    }]
  })
}

resource "aws_organizations_policy" "scp" {
  name    = "deny-root"
  content = <<-EOT
    {"Version": "2012-10-17", "Statement": []}
  EOT
  lifecycle {
    prevent_destroy = true
  }
}

resource "aws_instance" "app" {
  ami           = "ami-123"
  instance_type = "t3.micro"
  root_block_device {
    volume_size = 20
  }
  metadata_options {
    http_tokens = "required"
  }
}

import {
  to = aws_vpc.prod
  id = "vpc-0abc"
}
'''

BAD = '''
resource "aws_vpc" "bad" {
  cidr_block      = "10.1.0.0/16"
  arn             = "arn:aws:ec2:us-east-1:111111111111:vpc/vpc-1"
  not_a_real_attr = "x"
}

resource "aws_instance" "bad" {
  ami           = "ami-1"
  instance_type = "t3.micro"
  volume_size   = 20
  root_block_device = {
    volume_size = 10
  }
}

resource "aws_vpc_security_group_ingress_rule" "bad" {
  ip_protocol = "tcp"
}

resource "aws_made_up_thing" "x" {
  name = "x"
}

resource "aws_s3_bucket" "old" {
  bucket = "old"
  acl    = "private"
}

import {
  to = aws_vpc.missing
  id = "vpc-0def"
}
'''


class SchemaTests(unittest.TestCase):
    def test_loads_offline(self):
        s = schema()
        self.assertEqual(s.version, ps.mirror_version())
        self.assertGreater(len(s.resources), 1000)
        self.assertTrue(os.path.exists(ps.CACHE))

    def test_known_attributes(self):
        s = schema()
        for t, p in [("aws_vpc", "cidr_block"), ("aws_s3_bucket_policy", "policy"),
                     ("aws_ec2_transit_gateway_route", "destination_cidr_block"),
                     ("aws_vpc_security_group_ingress_rule", "cidr_ipv4"),
                     ("aws_organizations_policy", "content")]:
            self.assertTrue(s.has_attribute(t, p), f"{t}.{p}")
            self.assertTrue(s.is_settable(t, p), f"{t}.{p}")
        self.assertFalse(s.has_attribute("aws_vpc", "not_a_real_attr"))
        self.assertIsNone(s.resource("aws_made_up_thing"))

    def test_nested_paths(self):
        s = schema()
        self.assertTrue(s.has_attribute("aws_security_group", "ingress.cidr_blocks"))
        self.assertTrue(s.has_attribute("aws_instance", "root_block_device.0.volume_size"))
        self.assertIn("root_block_device", s.block_types("aws_instance"))

    def test_computed_only(self):
        s = schema()
        self.assertTrue(s.is_computed_only("aws_vpc", "arn"))
        self.assertFalse(s.is_settable("aws_vpc", "arn"))
        self.assertFalse(s.is_computed_only("aws_vpc", "cidr_block"))
        a = s.attribute("aws_vpc", "arn")
        self.assertEqual(set(a) >= {"type", "required", "optional", "computed", "sensitive",
                                    "deprecated", "description"}, True)

    def test_import_supported(self):
        s = schema()
        self.assertTrue(s.import_supported("aws_vpc"))
        self.assertFalse(s.import_supported("aws_main_route_table_association"))
        self.assertIn(s.import_supported("aws_organizations_account"), (True, None))

    def test_coverage(self):
        c = schema().coverage("aws_vpc", ["cidr_block", "tags", "arn"])
        self.assertIn("cidr_block", c["expressed"])
        self.assertIn("enable_dns_hostnames", c["not_expressed"])
        self.assertIn("arn", c["computed_only"])

    def test_mapping_helper(self):
        s = schema()
        self.assertEqual(ps.snake("CidrBlock"), "cidr_block")
        self.assertEqual(ps.snake("EnableDnsHostnames"), "enable_dns_hostnames")
        self.assertEqual(ps.snake("DBInstanceClass"), "db_instance_class")
        self.assertEqual(ps.snake("Ipv6CidrBlock"), "ipv6_cidr_block")
        self.assertEqual(ps.suggest_tf_attribute("aws_db_instance", "DBInstanceClass"), "instance_class")
        m = ps.map_configuration(s, "aws_vpc", {"CidrBlock": "10.0.0.0/16", "EnableDnsHostnames": True,
                                                "VpcId": "vpc-1", "State": "available", "Bogus": 1})
        st = {f["field"]: f["status"] for f in m["fields"]}
        self.assertEqual(st["CidrBlock"], "mapped")
        self.assertEqual(st["VpcId"], "read_only")
        self.assertEqual(st["Bogus"], "unmapped")
        self.assertEqual(m["tier_hint"], "partial")

    def test_parser_and_validation(self):
        s = schema()
        with tempfile.TemporaryDirectory() as d:
            _write(os.path.join(d, "good.tf"), GOOD)
            good = [f for f in s.validate_hcl_dir(d) if f["severity"] == "error"]
            self.assertEqual(good, [], good)
            _write(os.path.join(d, "bad.tf"), BAD)
            got = {(f["code"], f["type"], f["path"]) for f in s.validate_hcl_dir(d)}
        expect = {
            ("computed_only_set", "aws_vpc", "arn"),
            ("unknown_attribute", "aws_vpc", "not_a_real_attr"),
            ("misplaced_attribute", "aws_instance", "volume_size"),
            ("block_as_attribute", "aws_instance", "root_block_device"),
            ("missing_required", "aws_vpc_security_group_ingress_rule", "security_group_id"),
            ("unknown_resource_type", "aws_made_up_thing", None),
            ("deprecated_attribute", "aws_s3_bucket", "acl"),
            ("import_target_missing", "aws_vpc", "to"),
        }
        self.assertTrue(expect <= got, sorted(expect - got))

    def test_parse_error(self):
        with tempfile.TemporaryDirectory() as d:
            _write(os.path.join(d, "x.tf"), 'resource "aws_vpc" "x" {\n  cidr_block = "a"\n')
            f = schema().validate_hcl_dir(d)
        self.assertEqual(f[0]["code"], "parse_error")


@unittest.skipUnless(os.path.isdir(OUT) and any(
    fn.endswith(".tf") for _, _, fns in os.walk(OUT) for fn in fns), "no generator output yet")
class GeneratorOutput(unittest.TestCase):
    def test_generator_output(self):
        s = schema()
        f = s.validate_hcl_dir(OUT)
        with open(os.path.join(OUT, "schema_report.md"), "w") as fh:
            fh.write(ps.findings_markdown(f, OUT, s))
        errs = [x for x in f if x["severity"] == "error"]
        print(f"\n[generator output] {len(errs)} errors, {len(f) - len(errs)} warnings "
              f"-> {os.path.join(OUT, 'schema_report.md')}", file=sys.stderr)
        # Report-only: findings are for the generator agent; do not fail on them.


if __name__ == "__main__":
    unittest.main(verbosity=2)
