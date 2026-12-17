#!/usr/bin/env python3
"""Tests for POC/terraform/tfgen.py against POC/inventory/sample.cmap.sqlite (offline, stdlib unittest).

    python3 POC/tests/tf_gen_test.py            # generates into POC/out/terraform and checks it

Covers: terraform init (mirror only) + validate + fmt -check; determinism (two runs, sha256 of every file);
redaction markers -> sensitive variables (and no marker text in any .tf); ledger completeness; import coverage;
provider-schema check; and the planted facts (TGW per-VPC routes, artifacts perimeter Deny, aud-only OIDC trust,
region-deny SCP + attachment, prod's own IGW route).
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
OUT = os.path.join(POC, "out", "terraform")
TFGEN = os.path.join(POC, "terraform", "tfgen.py")
TFENV = os.path.join(SP, "build", "terraform-repro", "tfenv.sh")
TERRAFORM = os.path.join(SP, "bin", "terraform")
sys.path.insert(0, os.path.join(POC, "inventory"))
sys.path.insert(0, os.path.join(POC, "terraform"))
from reader import open_inventory, find_markers  # noqa: E402

# Marker positions that are not Terraform arguments (read-only outputs): never a variable, never in HCL.
NOT_ARGUMENTS = {"/configuration/CustomerGatewayConfiguration"}


def slurp(p, mode="r"):
    with open(p, mode, **({} if "b" in mode else {"encoding": "utf-8"})) as f:
        return f.read()


def gen(out):
    p = subprocess.run([sys.executable, TFGEN, "--inventory", INV, "-o", out], capture_output=True, text=True)
    if p.returncode != 0:
        raise AssertionError(p.stdout + p.stderr)


def tree_hash(root):
    hs = {}
    for dp, dn, fn in os.walk(root):
        dn[:] = [d for d in dn if d != ".terraform"]
        for f in fn:
            if f == ".terraform.lock.hcl":
                continue
            p = os.path.join(dp, f)
            hs[os.path.relpath(p, root)] = hashlib.sha256(slurp(p, "rb")).hexdigest()
    return hs


def tf_files(root):
    return sorted(p for p in glob.glob(os.path.join(root, "**", "*.tf"), recursive=True) if "/.terraform/" not in p)


def module_imports(root):
    """imports.tf of every generated module (not the copy-paste components)."""
    return sorted(p for p in glob.glob(os.path.join(root, "**", "imports.tf"), recursive=True)
                  if "/components/" not in p and "/.terraform/" not in p)


def read(rel):
    return slurp(os.path.join(OUT, rel))


def block(text, header):
    """Text of the block starting at `header` (e.g. 'resource "aws_route" "x"') up to its closing brace."""
    i = text.index(header)
    j = text.index("\n}\n", i)
    return text[i:j + 2]


def blocks_of(text, tf_type):
    return [block(text, m.group(0)) for m in re.finditer(r'resource "%s" "[^"]+"' % re.escape(tf_type), text)]


class TfGen(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        gen(OUT)
        cls.ledger = json.loads(slurp(os.path.join(OUT, "gap_ledger.json")))
        cls.inv = open_inventory(INV)

    @classmethod
    def tearDownClass(cls):
        cls.inv.close()

    # ------------------------------------------------------------- terraform
    def test_01_validate_and_fmt(self):
        for args in (["init", "-backend=false", "-input=false", "-no-color"], ["validate", "-no-color"],
                     ["fmt", "-check", "-recursive", "-no-color"]):
            p = subprocess.run([TFENV, TERRAFORM] + args, cwd=OUT, capture_output=True, text=True, timeout=600)
            self.assertEqual(p.returncode, 0, f"terraform {args[0]} failed:\n{p.stdout}\n{p.stderr}")

    def test_02_determinism(self):
        tmp = tempfile.mkdtemp(dir=os.path.join(SP))
        try:
            a, b = os.path.join(tmp, "a"), os.path.join(tmp, "b")
            gen(a)
            gen(b)
            ha, hb = tree_hash(a), tree_hash(b)
            self.assertEqual(ha, hb)
            self.assertEqual(ha, tree_hash(OUT), "output differs from the run into POC/out/terraform")
            self.assertGreater(len(ha), 20)
        finally:
            shutil.rmtree(tmp)

    def test_03_schema(self):
        from provider_schema import ProviderSchema
        f = ProviderSchema.load().validate_hcl_dir(OUT)
        errs = [x for x in f if x.get("severity") == "error"]
        self.assertEqual(errs, [])
        self.assertEqual(self.ledger["schema_findings"], [])

    # ------------------------------------------------------------- secrets
    def test_04_markers_become_sensitive_variables(self):
        alltf = {p: slurp(p) for p in tf_files(OUT)}
        for p, t in alltf.items():
            self.assertNotIn("cmap:redacted", t, p)
        rootvars = read("variables.tf")
        entries = {e["uid"]: e for e in self.ledger["entries"]}
        n_markers = n_vars = 0
        for r in self.inv.resources():
            for col in ("configuration", "supplementary", "tags"):
                for ptr, m in find_markers(r.get(col), "/" + col):
                    n_markers += 1
                    e = entries[r["uid"]]
                    red = [x for x in e["redactions"] if x["pointer"] == ptr]
                    self.assertEqual(len(red), 1, f"{r['uid']} {ptr} missing from the ledger")
                    self.assertNotIn(m["text"], json.dumps([e["addresses"]]))
                    if e["status"] == "generated" and ptr not in NOT_ARGUMENTS:
                        v = red[0]["variable"]
                        self.assertTrue(v, f"{r['uid']} {ptr}: marker is not a variable")
                        vb = block(rootvars, f'variable "{v}"')
                        self.assertIn("sensitive   = true", vb)
                        self.assertTrue(any(f"var.{v}" in t for t in alltf.values()), v)
                        n_vars += 1
                    else:
                        self.assertIsNone(red[0]["variable"])
                        self.assertTrue(red[0]["disposition"].startswith("not_an_argument"))
        self.assertEqual(n_markers, 15)
        self.assertEqual(n_vars, 13)  # 2 left: CustomerGatewayConfiguration (read-only), management email (data source)

    # ------------------------------------------------------------- ledger / imports
    def test_05_ledger_complete(self):
        uids = {r["uid"] for r in self.inv.resources()}
        ent = {e["uid"]: e for e in self.ledger["entries"]}
        self.assertEqual(set(ent), uids)
        for e in ent.values():
            self.assertIn(e["status"], ("generated", "reflected", "not_yet_mapped"))
            self.assertIn(e["tier"], ("full", "full_operator_input", "reflected_read_only", "not_yet_mapped"), e["uid"])
            self.assertTrue(e["reason"], e["uid"])
            self.assertTrue(e["reflected_by"], e["uid"])
            self.assertEqual(e["missing"], [], e["uid"])
            if e["status"] == "generated":
                self.assertTrue(e["addresses"], e["uid"])
                self.assertEqual(e["fidelity"]["ratio"], 1.0, (e["uid"], e["fidelity"]["non_exact"]))
                for x in e["fidelity"]["non_exact"]:
                    self.assertEqual(x["class"], "read_only", (e["uid"], x))
                    self.assertTrue(x["reason"], (e["uid"], x))
        self.assertEqual(self.ledger["summary"]["totals"].get("not_yet_mapped", 0), 0)
        placeholders = [e for e in ent.values() if e["resource_type"] in ("AWS::Account", "AWS::ServicePrincipal",
                                                                           "cloudmap::IPAddress")]
        self.assertEqual(len(placeholders), 6)
        for e in placeholders:
            self.assertEqual(e["tier"], "reflected_read_only")
            self.assertEqual(e["reflected_by"][0]["file"], "external.tf")
            self.assertTrue(e.get("referenced_from"), e["uid"])   # wired into the policy / record that uses it
        self.assertTrue(self.ledger["cannot_be_reproduced_by_any_iac"])
        self.assertTrue(os.path.exists(os.path.join(OUT, "gap_ledger.md")))

    def test_05b_every_uid_has_an_address_in_the_tree(self):
        """Every inventory uid maps to at least one resource / data / local address that exists in the output."""
        present = set()
        for p in tf_files(OUT):
            rel = os.path.relpath(p, OUT)
            if rel.startswith("components" + os.sep):
                continue
            t = slurp(p)
            for kind, ty, nm in re.findall(r'^(resource|data) "([^"]+)" "([^"]+)"', t, re.M):
                present.add((rel, (f"data.{ty}.{nm}" if kind == "data" else f"{ty}.{nm}")))
            for blk in re.findall(r"^locals \{\n(.*?)^\}", t, re.M | re.S):
                for nm in re.findall(r"^  ([a-z0-9_]+)\s*=", blk, re.M):
                    present.add((rel, f"local.{nm}"))
        missing = []
        for e in self.ledger["entries"]:
            ok = any((x["file"], x["address"]) in present for x in e["reflected_by"])
            if not ok:
                missing.append(e["uid"])
        self.assertEqual(missing, [])
        self.assertEqual(len(self.ledger["entries"]), len(list(self.inv.resources())))

    def test_05c_unknown_type_is_not_yet_mapped(self):
        import sqlite3
        tmp = tempfile.mkdtemp(dir=SP)
        try:
            inv2 = os.path.join(tmp, "fake.cmap.sqlite")
            shutil.copyfile(INV, inv2)
            con = sqlite3.connect(inv2)
            cols = [r[1] for r in con.execute("PRAGMA table_info(resource)")]
            row = dict(zip(cols, con.execute("SELECT * FROM resource WHERE resource_type='AWS::EC2::CustomerGateway'").fetchone()))
            row.update(uid="AWS::Fake::Thing|aws|222200000003|us-east-1|fake-1", resource_type="AWS::Fake::Thing",
                       primary_id="fake-1", name="fake-thing", id_parts='["fake-1"]')
            con.execute(f"INSERT INTO resource ({','.join(cols)}) VALUES ({','.join('?' * len(cols))})",
                        [row[c] for c in cols])
            con.commit()
            con.close()
            out = os.path.join(tmp, "out")
            p = subprocess.run([sys.executable, TFGEN, "--inventory", inv2, "-o", out, "--no-components"],
                               capture_output=True, text=True)
            self.assertEqual(p.returncode, 0, p.stderr)
            led = json.loads(slurp(os.path.join(out, "gap_ledger.json")))
            e = next(x for x in led["entries"] if x["resource_type"] == "AWS::Fake::Thing")
            self.assertEqual((e["status"], e["tier"]), ("not_yet_mapped", "not_yet_mapped"))
            self.assertEqual(e["reflected_by"][0]["file"], "unmapped.tf")
            self.assertEqual(led["summary"]["totals"]["not_yet_mapped"], 1)
            um = slurp(os.path.join(out, "unmapped.tf"))
            self.assertIn(e["reflected_by"][0]["address"].split(".", 1)[1], um)
            self.assertIn("AWS::Fake::Thing|aws|222200000003|us-east-1|fake-1", um)
        finally:
            shutil.rmtree(tmp)

    def test_05d_failed_reads_are_not_captured(self):
        """Settings / values whose read failed (status unavailable) are never emitted half-filled; a resource missing
        a required argument is dropped with its dependents; everything is ledgered as not_captured; still valid."""
        import sqlite3
        tmp = tempfile.mkdtemp(dir=SP)
        try:
            inv2 = os.path.join(tmp, "unavail.cmap.sqlite")
            shutil.copyfile(INV, inv2)
            con = sqlite3.connect(inv2)
            uid = "cloudmap::EC2::RegionalSettings|aws|222200000005|us-east-1|222200000005:us-east-1"
            cfg, supp = [json.loads(x) for x in con.execute(
                "SELECT configuration, supplementary FROM resource WHERE uid=?", (uid,)).fetchone()]
            for k, op in (("ImageBlockPublicAccessState", "ec2:GetImageBlockPublicAccessState"),
                          ("SnapshotBlockPublicAccessState", "ec2:GetSnapshotBlockPublicAccessState")):
                cfg.pop(k)
                supp[op] = {"status": "unavailable", "error_code": "InternalError"}
            con.execute("UPDATE resource SET configuration=?, supplementary=? WHERE uid=?",
                        (json.dumps(cfg), json.dumps(supp), uid))
            # a whole settings object unreadable
            con.execute("UPDATE resource SET configuration='{}', supplementary=? WHERE resource_type="
                        "'cloudmap::S3::AccountPublicAccessBlock' AND account_id='222200000006'",
                        (json.dumps({"s3control:GetPublicAccessBlock": {"status": "denied", "error_code": "AccessDenied"}}),))
            # generic guard: a subnet whose VpcId is missing (required vpc_id) is dropped with its dependents
            sub = "AWS::EC2::Subnet|aws|222200000006|us-east-1|"
            r = con.execute("SELECT uid, configuration FROM resource WHERE uid LIKE ? || '%'", (sub,)).fetchone()
            c = json.loads(r[1])
            c.pop("VpcId")
            con.execute("UPDATE resource SET configuration=? WHERE uid=?", (json.dumps(c), r[0]))
            con.commit()
            con.close()
            out = os.path.join(tmp, "out")
            p = subprocess.run([sys.executable, TFGEN, "--inventory", inv2, "-o", out, "--no-components", "--validate"],
                               capture_output=True, text=True, timeout=900)
            self.assertEqual(p.returncode, 0, p.stdout[-3000:] + p.stderr[-3000:])
            st = slurp(os.path.join(out, "prod-222200000005/us-east-1/settings.tf"))
            self.assertNotIn("aws_ec2_image_block_public_access", st)
            self.assertNotIn("aws_ebs_snapshot_block_public_access", st)
            self.assertIn('resource "aws_ebs_encryption_by_default"', st)
            self.assertNotIn("aws_ec2_image_block_public_access", slurp(os.path.join(out, "prod-222200000005/us-east-1/imports.tf")))
            led = {e["uid"]: e for e in json.loads(slurp(os.path.join(out, "gap_ledger.json")))["entries"]}
            e = led[uid]
            self.assertEqual(e["tier"], "not_captured", e["missing"])
            self.assertEqual(sorted(x["reason"] for x in e["not_captured"]),
                             ["not captured: unavailable/InternalError"] * 2)
            pab = next(x for u, x in led.items() if u.startswith("cloudmap::S3::AccountPublicAccessBlock|aws|222200000006"))
            self.assertEqual(pab["tier"], "not_captured")
            self.assertTrue(pab["reflected_by"])
            self.assertIn("not captured: denied/AccessDenied", [x["reason"] for x in pab["not_captured"]])
            self.assertNotIn("aws_s3_account_public_access_block", slurp(os.path.join(out, "dev-222200000006/us-east-1/settings.tf")))
            se = led[r[0]]
            self.assertEqual(se["tier"], "not_captured")
            self.assertTrue(any("required argument(s) vpc_id" in x["reason"] for x in se["not_captured"]))
            dev_net = slurp(os.path.join(out, "dev-222200000006/us-east-1/network.tf"))
            self.assertNotIn('resource "aws_subnet"', dev_net)
            inst = led[next(u for u in led if u.startswith("AWS::EC2::Instance|aws|222200000006"))]
            self.assertTrue(any("depends on dropped aws_subnet." in x["reason"] for x in inst["not_captured"]))
        finally:
            shutil.rmtree(tmp)

    def test_06_imports(self):
        for imp_path in module_imports(OUT):
            mod = os.path.dirname(imp_path)
            res = set()
            for p in glob.glob(os.path.join(mod, "*.tf")):
                if p.endswith("imports.tf"):
                    continue
                res |= {f"{a}.{b}" for a, b in re.findall(r'^resource "([^"]+)" "([^"]+)"', slurp(p), re.M)}
            imp = slurp(imp_path)
            imported = set(re.findall(r"^  to\s+= (\S+)$", imp, re.M))
            listed = set(re.findall(r"^#   (\S+)$", imp, re.M))
            inplace = set(re.findall(r"^#   ~ (\S+)$", imp, re.M))
            self.assertEqual(res, imported | listed | inplace, mod)
            self.assertFalse(imported & (listed | inplace))
            self.assertEqual(listed, set(), mod)   # nothing would be created by surprise
            for a in inplace:
                self.assertRegex(a, r"^aws_(guardduty_detector_feature|ebs_encryption_by_default|ebs_default_kms_key|"
                                    r"ec2_instance_metadata_defaults)\.")
        notes = [n["note"] for e in self.ledger["entries"] for n in e["notes"]]
        self.assertTrue(any(n.startswith("applies as in-place update, no import") for n in notes))

    def test_06b_sg_rule_imports(self):
        """Rules captured by DescribeSecurityGroupRules are imported by their sgr- id."""
        sec = slurp(os.path.join(OUT, "prod-222200000005/us-east-1/security.tf"))
        imp = slurp(os.path.join(OUT, "prod-222200000005/us-east-1/imports.tf"))
        rules = re.findall(r'^resource "(aws_vpc_security_group_(?:ingress|egress)_rule)" "([^"]+)"', sec, re.M)
        self.assertTrue(rules)
        for t, n in rules:
            self.assertRegex(imp, r"to = %s\.%s\n  id = \"sgr-[0-9a-f]{17}\"" % (t, re.escape(n)))
        for e in self.ledger["entries"]:
            if e["resource_type"] == "AWS::EC2::SecurityGroup":
                self.assertFalse([m for m in e["missing"] if "no import id" in m["reason"]], e["uid"])

    def test_06c_sg_rule_fallback_without_ids(self):
        """Without DescribeSecurityGroupRules the rules are expanded from IpPermissions, get no import block,
        are listed in imports.tf and make the SG row partial in the ledger."""
        import sqlite3
        tmp = tempfile.mkdtemp(dir=SP)
        try:
            inv2 = os.path.join(tmp, "nosgr.cmap.sqlite")
            shutil.copyfile(INV, inv2)
            con = sqlite3.connect(inv2)
            uid = con.execute("SELECT uid FROM resource WHERE resource_type='AWS::EC2::SecurityGroup' AND name='app-sg'").fetchone()[0]
            supp = json.loads(con.execute("SELECT supplementary FROM resource WHERE uid=?", (uid,)).fetchone()[0])
            supp.pop("ec2:DescribeSecurityGroupRules")
            con.execute("UPDATE resource SET supplementary=? WHERE uid=?", (json.dumps(supp, sort_keys=True), uid))
            con.commit()
            con.close()
            out = os.path.join(tmp, "out")
            p = subprocess.run([sys.executable, TFGEN, "--inventory", inv2, "-o", out], capture_output=True, text=True)
            self.assertEqual(p.returncode, 0, p.stderr)
            imp = slurp(os.path.join(out, "prod-222200000005/us-east-1/imports.tf"))
            listed = re.findall(r"^#   (\S+)$", imp, re.M)
            self.assertEqual(sorted(listed), sorted(["aws_vpc_security_group_egress_rule.app_sg_egress_1_all_0_0_0_0_0",
                                                     "aws_vpc_security_group_ingress_rule.app_sg_ingress_tcp_22_10_0_0_0_8",
                                                     "aws_vpc_security_group_ingress_rule.app_sg_ingress_tcp_8080_sg_0a363523588d51ef1"]))
            for a in listed:
                self.assertNotIn(f"to = {a}\n", imp)
            led = json.loads(slurp(os.path.join(out, "gap_ledger.json")))
            e = next(x for x in led["entries"] if x["uid"] == uid)
            self.assertEqual(e["tier"], "partial")
            self.assertEqual(sum("no import id" in m["reason"] for m in e["missing"]), 3)
        finally:
            shutil.rmtree(tmp)

    def test_07_providers(self):
        prov = read("providers.tf")
        self.assertNotRegex(prov, r"access_key|secret_key|token\s*=")
        aliases = re.findall(r'alias\s+= "([^"]+)"', prov)
        self.assertEqual(len(aliases), len(set(aliases)))
        self.assertEqual(prov.count("role_arn = var.assume_role_arn_"), len(aliases))

    # ------------------------------------------------------------- planted facts
    def test_10_tgw_per_vpc_routes(self):
        net = read("network-222200000003/us-east-1/network.tf")
        rt = self.inv.find("AWS::EC2::TransitGatewayRouteTable", "tgw-rtb-0e996c60537c4160e")
        routes = rt["supplementary"]["ec2:SearchTransitGatewayRoutes"]["value"]["Routes"]
        rtb = block(net, 'resource "aws_ec2_transit_gateway_route_table" "rt_default"')
        props = blocks_of(net, "aws_ec2_transit_gateway_route_table_propagation")
        statics = blocks_of(net, "aws_ec2_transit_gateway_route")
        for r in routes:
            att = r["TransitGatewayAttachments"][0]
            att_row = self.inv.find("AWS::EC2::TransitGatewayAttachment", att["TransitGatewayAttachmentId"])
            if r["Type"] == "propagated":
                self.assertIn(f"propagated route {r['DestinationCidrBlock']} -> {att['TransitGatewayAttachmentId']}",
                              net[:net.index('resource "aws_ec2_transit_gateway_route_table" "rt_default"')])
                name = re.sub(r"[^a-z0-9]+", "_", att_row["name"])
                self.assertTrue(any(f'"rt_default_{name}"' in p for p in props), att_row["name"])
            else:
                b = [s for s in statics if f'"{r["DestinationCidrBlock"]}"' in s]
                self.assertEqual(len(b), 1, r)
                self.assertIn("transit_gateway_route_table_id = aws_ec2_transit_gateway_route_table.rt_default.id", b[0])
        self.assertIn("propagated route 10.0.4.0/22 -> tgw-attach-0952bde8c3690c8a7", net)
        p = [x for x in props if '"rt_default_att_inspection"' in x][0]
        self.assertIn("aws_ec2_transit_gateway_vpc_attachment.att_inspection.id", p)
        # cross-account attachment lives in the VPC owner's module, TGW id via a module variable
        prod = read("prod-222200000005/us-east-1/network.tf")
        att = block(prod, 'resource "aws_ec2_transit_gateway_vpc_attachment" "att_prod"')
        self.assertIn("transit_gateway_id                 = var.x_ec2_transit_gateway_tgw_hub_id", att)
        self.assertIn("vpc_id                             = aws_vpc.prod_vpc.id", att)
        self.assertIn("module.network_222200000003_us_east_1.x_ec2_transit_gateway_tgw_hub_id", read("main.tf"))
        self.assertTrue(rtb)

    def test_11_artifacts_perimeter_deny(self):
        data = read("shared-services-222200000004/us-east-1/data.tf")
        pol = block(data, 'resource "aws_s3_bucket_policy" "artifacts"')
        self.assertIn("bucket = aws_s3_bucket.artifacts.id", pol)
        i = pol.index('Sid       = "NetworkPerimeter"')
        stmt = pol[i:pol.index("},\n    ]", i)]
        self.assertIn('Effect    = "Deny"', stmt)
        self.assertIn('Action    = "s3:*"', stmt)
        self.assertIn('Resource  = [aws_s3_bucket.artifacts.arn, "${aws_s3_bucket.artifacts.arn}/*"]', stmt)
        self.assertIn('"aws:SourceVpce" = aws_vpc_endpoint.s3_interface.id', stmt)
        self.assertIn('"aws:SourceIp" = "3.120.0.10/32"', stmt)
        self.assertIn('Principal = { AWS = "arn:aws:iam::${var.ext_account_999988887777_unidentified}:root" }', pol)
        ext = read("external.tf")
        self.assertIn('ext_account_999988887777_unidentified = "999988887777"', ext)

    def test_12_oidc_aud_only_trust(self):
        iam = read("prod-222200000005/us-east-1/iam.tf")
        role = block(iam, 'resource "aws_iam_role" "ci_deploy"')
        self.assertIn('"token.actions.githubusercontent.com:aud" = "sts.amazonaws.com"', role)
        self.assertNotIn(":sub", role)
        self.assertIn("Federated = aws_iam_openid_connect_provider.token_actions_githubusercontent_com.arn", role)
        self.assertIn('resource "aws_iam_openid_connect_provider" "token_actions_githubusercontent_com"', iam)
        self.assertIn('resource "aws_iam_role_policy" "ci_deploy_deploy_passrole"', iam)
        self.assertIn('policy_arn = "arn:aws:iam::aws:policy/PowerUserAccess"', iam)

    def test_13_region_deny_scp(self):
        org = read("org/org.tf")
        pol = block(org, 'resource "aws_organizations_policy" "region_deny"')
        self.assertIn('Effect = "Deny"', pol)
        self.assertIn('"aws:RequestedRegion" = ["eu-west-1", "us-east-1"]', pol)
        self.assertIn('"organizations:*",', pol)
        att = block(org, 'resource "aws_organizations_policy_attachment" "region_deny_root"')
        self.assertIn("policy_id = aws_organizations_policy.region_deny.id", att)
        self.assertIn("target_id = aws_organizations_organization.this.roots[0].id", att)
        imp = read("org/imports.tf")
        self.assertIn('id = "r-a1b2:p-fb744de0"', imp)
        self.assertNotIn('resource "aws_organizations_policy" "fullawsaccess"', org)

    def test_14_prod_own_igw_route(self):
        net = read("prod-222200000005/us-east-1/network.tf")
        r = [b for b in blocks_of(net, "aws_route") if '"0.0.0.0/0"' in b]
        self.assertEqual(len(r), 1)
        self.assertIn("gateway_id             = aws_internet_gateway.igw_prod.id", r[0])
        self.assertIn("route_table_id         = aws_route_table.prod_rt.id", r[0])
        igw = block(net, 'resource "aws_internet_gateway" "igw_prod"')
        self.assertIn("vpc_id = aws_vpc.prod_vpc.id", igw)


    # ------------------------------------------------------------- full reflection (every row as code)
    def test_20_full_reflection_items(self):
        sec = read("prod-222200000005/us-east-1/compute.tf")
        att = blocks_of(sec, "aws_lb_target_group_attachment")
        self.assertEqual(len(att), 2)
        for b in att:
            self.assertIn("target_group_arn = aws_lb_target_group.app_tg.arn", b)
            self.assertRegex(b, r"target_id\s+= aws_instance\.app_\d\.id")
        self.assertRegex(read("prod-222200000005/us-east-1/imports.tf"),
                         r"identity = \{\n    port             = 8080\n    target_group_arn = \"arn:aws:elasticloadbalancing:"
                         r"[^\"]+\"\n    target_id        = \"i-[0-9a-f]+\"\n  \}")
        gd = read("audit-222200000002/us-east-1/security.tf")
        self.assertIn('resource "aws_guardduty_detector_feature" "guardduty_us_east_1_s3_data_events"', gd)
        self.assertNotIn('name        = "CLOUD_TRAIL"', gd)  # foundational source, not a feature
        db = block(read("prod-222200000005/us-east-1/data.tf"), 'resource "aws_db_instance" "orders_db"')
        self.assertIn("password ", db)
        self.assertIn("var.rds_master_password_orders_db", db)
        self.assertRegex(db, r"ignore_changes\s+= \[password")
        v = block(read("variables.tf"), 'variable "rds_master_password_orders_db"')
        self.assertIn("sensitive   = true", v)
        org = read("org/org.tf")
        acc = block(org, 'resource "aws_organizations_account" "prod"')
        self.assertIn("close_on_deletion = false", acc)
        self.assertIn("parent_id         = aws_organizations_organizational_unit.workloads.id", acc)
        self.assertIn('data "aws_organizations_account" "management"', org)
        self.assertIn('data "aws_organizations_policy" "fullawsaccess"', org)
        self.assertIn('data "aws_organizations_policy" "rcpfullawsaccess"', org)
        fa = [b for b in blocks_of(org, "aws_organizations_policy_attachment")
              if "data.aws_organizations_policy.fullawsaccess.id" in b]
        self.assertEqual(len(fa), 13)
        self.assertTrue(all("prevent_destroy = true" in b for b in fa))
        iam = read("prod-222200000005/us-east-1/iam.tf")
        i = iam.index('data "aws_iam_role" "awsreservedsso_administratoraccess_1a2b3c4d5e6f7"')
        head = iam[iam.rfind("\n\n", 0, i):i]
        self.assertIn("management-111100000000/us-east-1/iam.tf:aws_ssoadmin_permission_set.administratoraccess", head)
        self.assertIn("aws_ssoadmin_account_assignment.", head)
        self.assertIn('data "aws_iam_saml_provider" "awssso_1a2b3c4d5e6f7a8b_do_not_delete"', iam)
        dns = read("shared-services-222200000004/us-east-1/dns.tf")
        ns = block(dns, 'resource "aws_route53_record" "example_com_ns"')
        self.assertIn("allow_overwrite = true", ns)
        self.assertIn("prevent_destroy = true", ns)
        self.assertIn('id = "Z0694AA9781843D708211_example.com_NS"', read("shared-services-222200000004/us-east-1/imports.tf"))
        rec = block(dns, 'resource "aws_route53_record" "legacy_example_com_a"')
        self.assertIn("records = [var.ip_3_120_55_21]", rec)
        dd = block(read("management-111100000000/us-east-1/iam.tf"), 'resource "aws_iam_role" "datadog"')
        self.assertIn("var.ext_account_datadog", dd)

    def test_21_settings_and_repro_defaults(self):
        st = read("prod-222200000005/us-east-1/settings.tf")
        self.assertIn("enabled = true", block(st, 'resource "aws_ebs_encryption_by_default" "us_east_1"'))
        imds = block(st, 'resource "aws_ec2_instance_metadata_defaults" "us_east_1"')
        self.assertIn('http_tokens                 = "required"', imds)
        self.assertIn('resource "aws_s3_account_public_access_block" "account"', st)
        self.assertIn('resource "aws_iam_account_password_policy" "account"', read("management-111100000000/us-east-1/settings.tf"))
        e = next(x for x in self.ledger["entries"] if x["uid"].startswith("cloudmap::IAM::AccountPasswordPolicy|aws|222200000005"))
        self.assertEqual(e["tier"], "reflected_read_only")
        # repro: values equal to provider defaults are written explicitly
        vpc = block(read("prod-222200000005/us-east-1/network.tf"), 'resource "aws_vpc" "prod_vpc"')
        self.assertIn('instance_tenancy     = "default"', vpc)
        self.assertIn("enable_dns_support   = true", vpc)
        inst = block(read("prod-222200000005/us-east-1/compute.tf"), 'resource "aws_instance" "app_1"')
        for frag in ("root_block_device {", "volume_size           = 20", "cpu_options {", "monitoring ", "tenancy "):
            self.assertIn(frag, inst)

    def test_22_codify_mode_omits_defaults(self):
        tmp = tempfile.mkdtemp(dir=SP)
        try:
            out = os.path.join(tmp, "c")
            p = subprocess.run([sys.executable, TFGEN, "--inventory", INV, "-o", out, "--mode", "codify",
                                "--no-components"], capture_output=True, text=True)
            self.assertEqual(p.returncode, 0, p.stderr)
            vpc = block(slurp(os.path.join(out, "prod-222200000005/us-east-1/network.tf")), 'resource "aws_vpc" "prod_vpc"')
            self.assertNotIn("instance_tenancy", vpc)
            self.assertNotIn("enable_dns_support", vpc)
        finally:
            shutil.rmtree(tmp)


if __name__ == "__main__":
    unittest.main(verbosity=2)
