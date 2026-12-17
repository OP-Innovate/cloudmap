#!/usr/bin/env python3
"""Tests for tfgen's clone mode, copy-paste components and restore mode (offline, stdlib unittest).

    python3 POC/tests/tf_modes_test.py

Outputs: POC/out/terraform_clone (clone), POC/out/terraform (repro, components), POC/out/terraform_restore (restore).
"""
from __future__ import annotations

import glob
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
POC = os.path.dirname(HERE)
SP = os.environ.get("CMAP_TOOLCHAIN", os.path.dirname(POC))  # offline terraform + provider mirror
INV = os.path.join(POC, "inventory", "sample.cmap.sqlite")
CUR = os.path.join(POC, "inventory", "current.cmap.sqlite")
TFGEN = os.path.join(POC, "terraform", "tfgen.py")
TFENV = os.path.join(SP, "build", "terraform-repro", "tfenv.sh")
TERRAFORM = os.path.join(SP, "bin", "terraform")
OUT_REPRO = os.path.join(POC, "out", "terraform")
OUT_CLONE = os.path.join(POC, "out", "terraform_clone")
OUT_RESTORE = os.path.join(POC, "out", "terraform_restore")
ESTATE = ["111100000000"] + [f"2222000000{i:02d}" for i in range(1, 8)]
ORG_ID = "o-a1b2c3d4e5"


def slurp(p):
    with open(p, encoding="utf-8") as f:
        return f.read()


def run(args, cwd=None, timeout=900):
    return subprocess.run(args, cwd=cwd, capture_output=True, text=True, timeout=timeout)


def tf(cwd, *args):
    return run([TFENV, TERRAFORM, *args, "-no-color"], cwd=cwd)


def validate_tree(test, out):
    for args in (["init", "-backend=false", "-input=false"], ["validate"], ["fmt", "-check", "-recursive"]):
        p = tf(out, *args)
        test.assertEqual(p.returncode, 0, f"terraform {args[0]} in {out}:\n{p.stdout}\n{p.stderr}")


def hcl_files(root):
    return sorted(p for p in glob.glob(os.path.join(root, "**", "*.tf"), recursive=True)
                  if "/.terraform/" not in p and "/components/" not in p)


def block(text, header):
    i = text.index(header)
    return text[i:text.index("\n}\n", i) + 2]


def standalone_validate(test, files: dict, providers_from):
    """Validate a set of .tf files alone in an empty root with a provider block (providers hardlinked, offline)."""
    t = tempfile.mkdtemp(dir=SP)
    try:
        for name, text in files.items():
            with open(os.path.join(t, name), "w") as f:
                f.write(text)
        with open(os.path.join(t, "provider.tf"), "w") as f:
            f.write('provider "aws" {\n  region = "us-east-1"\n}\n')
        os.makedirs(os.path.join(t, ".terraform"))
        subprocess.run(["cp", "-al", os.path.join(providers_from, ".terraform", "providers"),
                        os.path.join(t, ".terraform", "providers")], check=True)
        shutil.copyfile(os.path.join(providers_from, ".terraform.lock.hcl"), os.path.join(t, ".terraform.lock.hcl"))
        p = tf(t, "init", "-backend=false", "-input=false")
        test.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        p = tf(t, "validate")
        return p
    finally:
        shutil.rmtree(t)


class Clone(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        p = run([sys.executable, TFGEN, "--inventory", INV, "-o", OUT_CLONE, "--mode", "clone"])
        assert p.returncode == 0, p.stderr
        cls.ledger = json.loads(slurp(os.path.join(OUT_CLONE, "gap_ledger.json")))

    def test_validate(self):
        validate_tree(self, OUT_CLONE)

    def test_nothing_imported_but_aws_created_objects(self):
        imports = []
        for p in glob.glob(os.path.join(OUT_CLONE, "**", "imports.tf"), recursive=True):
            if "/components/" in p:
                continue
            imports += re.findall(r"^  to\s+= (\S+)\n  id\s+= \"([^\"]+)\"", slurp(p), re.M)
        self.assertEqual(imports, [("aws_iam_role.organizationaccountaccessrole", "OrganizationAccountAccessRole")])

    def test_no_identity_literals(self):
        pat = re.compile("|".join(ESTATE + [ORG_ID]))
        bad = []
        for p in hcl_files(OUT_CLONE):
            for n, line in enumerate(slurp(p).split("\n"), 1):
                s = line.strip()
                if s.startswith("#") or not pat.search(s):
                    continue
                # labels and descriptive strings are names, not identities sent to AWS
                if re.match(r'^(module|provider|output) "|^(source|alias|providers|description)\s+=', s) or \
                        re.match(r"^[a-z0-9_]+\s+= module\.", s) or re.match(r'^(module|provider) ', s):
                    continue
                if os.path.basename(p) == "main.tf" and "aws." in s:
                    continue
                bad.append(f"{os.path.relpath(p, OUT_CLONE)}:{n}: {s}")
        self.assertEqual(bad, [])

    def test_bootstrap_and_inputs(self):
        prov = slurp(os.path.join(OUT_CLONE, "providers.tf"))
        self.assertIn('role_arn = "arn:${var.partition}:iam::${var.account_ids["prod"]}:role/${var.bootstrap_role_name}"', prov)
        self.assertIn("var.management_role_arn == null ? [] : [var.management_role_arn]", prov)
        v = slurp(os.path.join(OUT_CLONE, "variables.tf"))
        for n in ("account_ids", "bootstrap_role_name", "name_suffix", "secret_prod_email"):
            self.assertIn(f'variable "{n}"', v)
        self.assertIn("module.org.account_ids", slurp(os.path.join(OUT_CLONE, "outputs.tf")))
        org = slurp(os.path.join(OUT_CLONE, "org", "org.tf"))
        o = block(org, 'resource "aws_organizations_organization" "this"')
        self.assertIn('"sso.amazonaws.com"', o)
        self.assertIn('"RESOURCE_CONTROL_POLICY"', o)
        self.assertNotIn("prevent_destroy", org)
        self.assertIn('resource "aws_organizations_delegated_administrator" "audit_guardduty"', org)
        self.assertNotIn('resource "aws_organizations_policy_attachment" "fullawsaccess_', org)
        self.assertIn("parent_id = aws_organizations_organization.this.roots[0].id", org)
        data = slurp(os.path.join(OUT_CLONE, "shared-services-222200000004", "us-east-1", "data.tf"))
        self.assertIn('bucket = "artifacts${var.name_suffix}"', data)
        self.assertIn('"aws:PrincipalOrgID" = var.org_id', data)
        net = slurp(os.path.join(OUT_CLONE, "network-222200000003", "us-east-1", "network.tf"))
        self.assertIn('resource "aws_ram_resource_share" "tgw_hub"', net)
        self.assertIn('principal          = var.account_ids["prod"]', net)
        iam = slurp(os.path.join(OUT_CLONE, "management-111100000000", "us-east-1", "iam.tf"))
        self.assertIn("tolist(data.aws_ssoadmin_instances.this.arns)[0]", iam)
        self.assertIn("principal_id       = var.sso_principal_", iam)
        self.assertTrue(self.ledger["cannot_be_reproduced_by_any_iac"])
        self.assertEqual(self.ledger["summary"]["unreflected"], [])


class Components(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        p = run([sys.executable, TFGEN, "--inventory", INV, "-o", OUT_REPRO])
        assert p.returncode == 0, p.stderr
        if not os.path.isdir(os.path.join(OUT_REPRO, ".terraform", "providers")):
            assert tf(OUT_REPRO, "init", "-backend=false", "-input=false").returncode == 0
        cls.index = json.loads(slurp(os.path.join(OUT_REPRO, "components", "index.json")))
        cls.ledger = json.loads(slurp(os.path.join(OUT_REPRO, "gap_ledger.json")))

    def test_index_covers_every_uid(self):
        self.assertEqual(set(self.index), {e["uid"] for e in self.ledger["entries"]})
        for uid, e in self.index.items():
            self.assertTrue(e["addresses"], uid)
            for s in e["snippets"]:
                self.assertTrue(os.path.exists(os.path.join(OUT_REPRO, s)), s)
            for c in e["components"]:
                self.assertTrue(os.path.exists(os.path.join(OUT_REPRO, c, "main.tf")), c)
        kinds = {os.path.basename(d).split("-")[0] for d in glob.glob(os.path.join(OUT_REPRO, "components", "*-*"))}
        self.assertTrue({"vpc", "app", "bucket", "tgw", "dns", "baseline", "org"} <= kinds, kinds)

    def test_every_component_validates_alone(self):
        dirs = sorted(d for d in glob.glob(os.path.join(OUT_REPRO, "components", "*")) if os.path.isdir(d)
                      and not d.endswith("snippets"))
        self.assertGreaterEqual(len(dirs), 20)
        for d in dirs:
            files = {os.path.basename(p): slurp(p) for p in glob.glob(os.path.join(d, "*.tf"))}
            p = standalone_validate(self, files, OUT_REPRO)
            self.assertEqual(p.returncode, 0, f"{d}:\n{p.stdout}\n{p.stderr}")

    def test_snippets_validate_alone(self):
        snips = sorted(glob.glob(os.path.join(OUT_REPRO, "components", "snippets", "**", "*.tf"), recursive=True))
        self.assertGreater(len(snips), 300)
        for s in snips[::25]:
            p = standalone_validate(self, {"snippet.tf": slurp(s)}, OUT_REPRO)
            self.assertEqual(p.returncode, 0, f"{s}:\n{p.stdout}\n{p.stderr}")

    def test_app_component_contents(self):
        m = slurp(os.path.join(OUT_REPRO, "components", "app-prod-web-alb", "main.tf"))
        for h in ('resource "aws_lb" "web_alb"', 'resource "aws_lb_listener" "web_alb_https_443"',
                  'resource "aws_lb_target_group" "app_tg"', 'resource "aws_instance" "app_1"',
                  'resource "aws_security_group" "app_sg"', 'resource "aws_iam_role" "app_role"',
                  'resource "aws_lb_target_group_attachment"'):
            self.assertIn(h, m)
        self.assertIn("var.vpc_prod_vpc_id", m)
        self.assertIn("#   var.vpc_prod_vpc_id: aws_vpc.prod_vpc.id in prod-222200000005/us-east-1", m)


class Restore(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        p = run([sys.executable, os.path.join(POC, "inventory", "build_current.py")])
        assert p.returncode == 0, p.stderr
        p = run([sys.executable, TFGEN, "--mode", "restore", "--good", INV, "--current", CUR, "-o", OUT_RESTORE])
        assert p.returncode == 0, p.stderr
        cls.diff = json.loads(slurp(os.path.join(OUT_RESTORE, "restore_diff.json")))
        cls.prod = os.path.join(OUT_RESTORE, "prod-222200000005", "us-east-1")

    def test_current_inventory_deterministic(self):
        t = tempfile.mkdtemp(dir=SP)
        try:
            o = os.path.join(t, "c.sqlite")
            self.assertEqual(run([sys.executable, os.path.join(POC, "inventory", "build_current.py"), INV, o]).returncode, 0)
            def h(p):
                with open(p, "rb") as f:
                    return hashlib.sha256(f.read()).hexdigest()
            self.assertEqual(h(o), h(CUR))
        finally:
            shutil.rmtree(t)

    def test_validate(self):
        validate_tree(self, OUT_RESTORE)

    def test_diff_lists_exactly_the_clickops_changes(self):
        ch = {(c["change"], c["name"]) for c in self.diff["changes"]}
        self.assertEqual(ch, {("modified", "app-sg"), ("modified", "prod-rt"), ("modified", "artifacts"),
                              ("modified", "app-1"), ("modified", "default NACL (prod)"),  # subnet deletion side effect
                              ("deleted", "prod-db-b"), ("added", "temp-debug-sg")})
        f = next(c for c in self.diff["changes"] if c["name"] == "app-1")["fields"]
        self.assertEqual([(x["pointer"], x["current"], x["good"]) for x in f],
                         [("/configuration/InstanceType", "m5.large", "t3.medium")])
        self.assertEqual(sorted(self.diff["creates"]), [
            "prod-222200000005/us-east-1:aws_route.prod_rt_10_0_0_0_8",
            "prod-222200000005/us-east-1:aws_route_table_association.prod_rt_subnet_0f78f42d9b5b41e9b",
            "prod-222200000005/us-east-1:aws_subnet.prod_db_b"])
        md = slurp(os.path.join(OUT_RESTORE, "restore_diff.md"))
        self.assertIn('`/configuration/InstanceType` changed: current `"m5.large"` -> good `"t3.medium"`', md)
        self.assertIn("NetworkPerimeter", md)

    def test_plan_inputs_revert_exactly(self):
        net = slurp(os.path.join(self.prod, "network.tf"))
        sec = slurp(os.path.join(self.prod, "security.tf"))
        comp = slurp(os.path.join(self.prod, "compute.tf"))
        imp = slurp(os.path.join(self.prod, "imports.tf"))
        imported = set(re.findall(r"^  to\s+= (\S+)$", imp, re.M))
        created = set(re.findall(r"^#   \+ (\S+)$", imp, re.M))
        self.assertEqual(created, {"aws_route.prod_rt_10_0_0_0_8", "aws_subnet.prod_db_b",
                                   "aws_route_table_association.prod_rt_subnet_0f78f42d9b5b41e9b"})
        self.assertFalse(created & imported)
        rule = block(sec, 'resource "aws_vpc_security_group_ingress_rule" "app_sg_ingress_tcp_22_10_0_0_0_8"')
        self.assertIn('cidr_ipv4         = "10.0.0.0/8"', rule)
        self.assertIn("aws_vpc_security_group_ingress_rule.app_sg_ingress_tcp_22_10_0_0_0_8", imported)
        self.assertIn('"10.0.0.0/8"', block(net, 'resource "aws_route" "prod_rt_10_0_0_0_8"'))
        self.assertIn('instance_type', block(comp, 'resource "aws_instance" "app_1"'))
        self.assertIn('"t3.medium"', block(comp, 'resource "aws_instance" "app_1"'))
        self.assertIn("aws_instance.app_1", imported)
        data = slurp(os.path.join(OUT_RESTORE, "shared-services-222200000004", "us-east-1", "data.tf"))
        self.assertIn('Sid       = "NetworkPerimeter"', block(data, 'resource "aws_s3_bucket_policy" "artifacts"'))
        self.assertIn("aws_s3_bucket_policy.artifacts",
                      slurp(os.path.join(OUT_RESTORE, "shared-services-222200000004", "us-east-1", "imports.tf")))
        for p in hcl_files(OUT_RESTORE):
            self.assertNotIn("temp-debug-sg", slurp(p), p)   # additions are never managed automatically
        self.assertIn('resource "aws_security_group" "temp_debug_sg"',
                      slurp(os.path.join(OUT_RESTORE, "restore_cleanup.tf.example")))


if __name__ == "__main__":
    unittest.main(verbosity=2)
