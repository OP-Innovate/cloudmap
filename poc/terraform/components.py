"""Copy-paste units for cloudmap tfgen.

* components/<kind>-<name>/ : standalone modules (main.tf, variables.tf, outputs.tf, versions.tf, imports.tf.example)
  - vpc-*      a VPC with its subnets, route tables, routes, associations, gateways, NACLs, SGs + rules, endpoints
  - app-*      an ALB with listeners, target groups, registered instances, their SGs + rules, profile and role
  - bucket-*   an S3 bucket with policy, public access block, encryption, versioning, ownership, object lock
  - tgw-*      a transit gateway with route tables, routes, associations, propagations, VPN and customer gateway
  - dns-*      a hosted zone with its records
  - baseline-* an account's settings: EBS / IMDS / BPA defaults, S3 account PAB, password policy, GuardDuty
* components/snippets/<module>/<address>.tf : one self-contained file per resource / data block
* components/index.json : inventory uid -> module address, file, components and snippet

A unit is self-contained: every reference to a block outside it becomes a `variable` (header comment says where
the value comes from in this estate), data lookups it needs are copied in, and imports are kept in
imports.tf.example (rename to adopt the live objects instead of creating new ones).
"""
from __future__ import annotations

import json
import re
from collections import defaultdict

from mappings.core import Attr, Block, JsonEncode, Raw, Ref, Tmpl, slug
from mappings.hcl import render_file

DATA_RE = re.compile(r"\bdata\.([a-z0-9_]+)\.([a-z0-9_]+)")
VAR_RE = re.compile(r"\bvar\.([a-z0-9_]+)")

NET = ("aws_subnet", "aws_default_subnet", "aws_route_table", "aws_route", "aws_route_table_association",
       "aws_default_route_table", "aws_internet_gateway", "aws_nat_gateway", "aws_eip", "aws_network_acl",
       "aws_default_network_acl", "aws_security_group", "aws_default_security_group",
       "aws_vpc_security_group_ingress_rule", "aws_vpc_security_group_egress_rule", "aws_vpc_endpoint",
       "aws_vpn_gateway", "aws_ec2_transit_gateway_vpc_attachment", "aws_networkfirewall_firewall")
APP = ("aws_lb_listener", "aws_lb_target_group", "aws_lb_target_group_attachment", "aws_instance",
       "aws_iam_instance_profile", "aws_iam_role", "aws_iam_role_policy", "aws_iam_role_policy_attachment",
       "aws_security_group", "aws_vpc_security_group_ingress_rule", "aws_vpc_security_group_egress_rule")
BUCKET = ("aws_s3_bucket_policy", "aws_s3_bucket_public_access_block", "aws_s3_bucket_server_side_encryption_configuration",
          "aws_s3_bucket_versioning", "aws_s3_bucket_ownership_controls", "aws_s3_bucket_object_lock_configuration")
TGW = ("aws_ec2_transit_gateway_route_table", "aws_ec2_transit_gateway_route",
       "aws_ec2_transit_gateway_route_table_association", "aws_ec2_transit_gateway_route_table_propagation",
       "aws_vpn_connection", "aws_customer_gateway", "aws_ram_resource_share", "aws_ram_resource_association",
       "aws_ram_principal_association", "aws_ec2_transit_gateway_vpc_attachment_accepter")
DNS = ("aws_route53_record",)
BASELINE = ("aws_ebs_encryption_by_default", "aws_ebs_default_kms_key", "aws_ec2_instance_metadata_defaults",
            "aws_ec2_serial_console_access", "aws_ec2_image_block_public_access", "aws_ebs_snapshot_block_public_access",
            "aws_s3_account_public_access_block", "aws_iam_account_password_policy", "aws_guardduty_detector",
            "aws_guardduty_detector_feature")


def _refs(v, out):
    """Collect (kind, value) references inside an IR value: ('ref', Ref) / ('var', name) / ('data', addr)."""
    if isinstance(v, Ref):
        out.append(("ref", v))
    elif isinstance(v, Raw):
        for m in VAR_RE.finditer(v.text):
            out.append(("var", m.group(1)))
        for m in DATA_RE.finditer(v.text):
            out.append(("data", f"data.{m.group(1)}.{m.group(2)}"))
    elif isinstance(v, Tmpl):
        for p in v.parts:
            if not isinstance(p, str):
                _refs(p, out)
    elif isinstance(v, JsonEncode):
        _refs(v.value, out)
    elif isinstance(v, (list, tuple)):
        for x in v:
            _refs(x, out)
    elif isinstance(v, dict):
        for x in v.values():
            _refs(x, out)
    elif isinstance(v, Attr):
        _refs(v.value, out)
    elif isinstance(v, Block):
        for x in v.body:
            _refs(x, out)
    return out


def block_refs(b):
    out = []
    for item in b.body:
        _refs(item, out)
    if b.import_id is not None and not isinstance(b.import_id, str):
        _refs(b.import_id, out)
    return out


class Unit:
    def __init__(self, gen, mod, blocks):
        self.gen, self.mod = gen, mod
        addr = {b.address: b for b in mod.blocks}
        sel = {b.address: b for b in blocks}
        # pull in the data sources the selection reads (they are lookups, safe to copy)
        changed = True
        while changed:
            changed = False
            for b in list(sel.values()):
                for kind, v in block_refs(b):
                    a = v.address if kind == "ref" else (v if kind == "data" else None)
                    if a and a.startswith("data.") and a not in sel and a in addr:
                        sel[a] = addr[a]
                        changed = True
        self.blocks = sorted(sel.values(), key=lambda b: (b.kind != "data", b.tf_type, b.name))
        self.inside = set(sel)
        self.vars: dict[str, dict] = {}
        self.ref_var: dict[tuple, str] = {}

    def _rewrite(self, v):
        if isinstance(v, Ref):
            if v.address in self.inside:
                return v
            key = (v.address, v.attr)
            if key not in self.ref_var:
                base = v.address[5:] if v.address.startswith("data.") else v.address
                n = slug(base.replace("aws_", "", 1) + "_" + v.attr, 64)
                while n in self.vars:
                    n = n + "_x"
                self.ref_var[key] = n
                self.vars[n] = {"description": f"{v.address}.{v.attr} in {self.mod.path} of this estate",
                                "type": "string"}
            return Raw(f"var.{self.ref_var[key]}")
        if isinstance(v, Raw):
            for m in VAR_RE.finditer(v.text):
                n = m.group(1)
                d = self.mod.vars.get(n, {"description": "input", "type": "string"})
                src = {"xref": f"output of module {d.get('owner')} in this estate",
                       "local": "root local in external.tf", "root": "root variable"}.get(d.get("source"), "input")
                dd = {"description": f"{d.get('description', '')} [{src}]".strip(), "type": d.get("type", "string")}
                for k in ("sensitive", "default"):
                    if k in d:
                        dd[k] = d[k]
                self.vars[n] = dd
            return v
        if isinstance(v, Tmpl):
            return Tmpl(tuple(p if isinstance(p, str) else self._rewrite(p) for p in v.parts))
        if isinstance(v, JsonEncode):
            return JsonEncode(self._rewrite(v.value))
        if isinstance(v, list):
            return [self._rewrite(x) for x in v]
        if isinstance(v, dict):
            return {k: self._rewrite(x) for k, x in v.items()}
        return v

    def _body(self, body):
        out = []
        for it in body:
            if isinstance(it, Block):
                out.append(Block(it.type, it.labels, self._body(it.body), it.lead_comments, it.inline))
            else:
                out.append(Attr(it.name, self._rewrite(it.value), it.comment, it.lead_comments))
        return out

    def hcl_blocks(self):
        out = []
        for b in self.blocks:
            rb = self.gen._resource_block(b)
            out.append(Block(rb.type, rb.labels, self._body(rb.body), rb.lead_comments, rb.inline))
        return out

    def import_blocks(self):
        out = []
        for b in self.blocks:
            ib = self.gen.import_block(b)
            if ib is not None:
                out.append(Block(ib.type, ib.labels, self._body(ib.body)))
        return out

    def var_blocks(self):
        vb = []
        for n in sorted(self.vars):
            d = self.vars[n]
            body = [Attr("description", d["description"]), Attr("type", Raw(d.get("type", "string")))]
            if d.get("sensitive"):
                body.append(Attr("sensitive", True))
            if "default" in d:
                body.append(Attr("default", d["default"]))
            vb.append(Block("variable", (n,), body))
        return vb

    def header(self, title):
        lines = [title, f"Source module: {self.mod.path} (cloudmap tfgen, mode {self.gen.mode}).",
                 "Inputs (where they come from in this estate):"]
        for n in sorted(self.vars):
            lines.append(f"  var.{n}: {self.vars[n]['description']}")
        if not self.vars:
            lines.append("  (none)")
        return tuple(lines)


def _closure_dependents(mod, roots, types, deps):
    """Blocks of the given types that depend (transitively) on any root."""
    sel = {b.address for b in roots}
    changed = True
    while changed:
        changed = False
        for b in mod.blocks:
            if b.address in sel or b.kind != "resource" or b.tf_type not in types:
                continue
            if deps[b.address] & sel:
                sel.add(b.address)
                changed = True
    return sel


def _components(gen, mod):
    byaddr = {b.address: b for b in mod.blocks}
    deps = defaultdict(set)
    for b in mod.blocks:
        for kind, v in block_refs(b):
            if kind == "ref" and v.address in byaddr:
                deps[b.address].add(v.address)
    comps = []
    acct = (gen.accts.get(mod.account) or {}).get("name") or mod.account
    for b in mod.blocks:
        if b.kind != "resource":
            continue
        t = b.tf_type
        if t in ("aws_vpc", "aws_default_vpc"):
            sel = _closure_dependents(mod, [b], NET, deps)
            # EIPs and other network blocks the selection itself needs
            for a in list(sel):
                for d in deps[a]:
                    if byaddr[d].tf_type in ("aws_eip",):
                        sel.add(d)
            comps.append(("vpc", b.name, sel))
        elif t == "aws_lb":
            sel = _closure_dependents(mod, [b], ("aws_lb_listener",), deps)
            tgs = {d for a in sel for d in deps[a] if byaddr[d].tf_type == "aws_lb_target_group"}
            sel |= tgs
            sel |= {x.address for x in mod.blocks if x.tf_type == "aws_lb_target_group_attachment" and deps[x.address] & tgs}
            inst = {d for a in list(sel) for d in deps[a] if byaddr[d].tf_type == "aws_instance"}
            sel |= inst
            # SGs, profiles, roles the app uses, plus their rules / policies
            frontier = set(sel)
            while frontier:
                nxt = set()
                for a in frontier:
                    for d in deps[a]:
                        if byaddr[d].tf_type in ("aws_security_group", "aws_iam_instance_profile", "aws_iam_role") and d not in sel:
                            nxt.add(d)
                sel |= nxt
                frontier = nxt
            sel |= {x.address for x in mod.blocks if x.tf_type in APP and x.tf_type.endswith(("_rule", "role_policy",
                    "role_policy_attachment")) and deps[x.address] & sel}
            comps.append(("app", b.name, sel))
        elif t == "aws_s3_bucket":
            comps.append(("bucket", b.name, _closure_dependents(mod, [b], BUCKET, deps)))
        elif t == "aws_ec2_transit_gateway":
            sel = _closure_dependents(mod, [b], TGW, deps)
            sel |= {d for a in list(sel) for d in deps[a] if byaddr[d].tf_type == "aws_customer_gateway"}
            sel = _closure_dependents(mod, [byaddr[a] for a in sel], TGW, deps)
            comps.append(("tgw", b.name, sel))
        elif t == "aws_route53_zone":
            comps.append(("dns", b.name, _closure_dependents(mod, [b], DNS, deps)))
    base = {b.address for b in mod.blocks if b.kind == "resource" and b.tf_type in BASELINE}
    if base:
        comps.append(("baseline", mod.region, base))
    if mod.key == "org":
        comps.append(("org", "organization", {b.address for b in mod.blocks if b.kind == "resource"}))
    return [(k, n, [byaddr[a] for a in sorted(sel)]) for k, n, sel in comps]


def build_components(gen, mods):
    files: dict[str, str] = {}
    index: dict[str, dict] = defaultdict(lambda: {"addresses": [], "components": [], "snippets": []})
    versions = render_file([Block("terraform", (), [Block("required_providers", (), [
        Attr("aws", {"source": "hashicorp/aws"})])])], ("Copy this directory into any root and add a provider block.",))
    used_dirs = set()
    for m in mods:
        for kind, name, blocks in _components(gen, m):
            acct = slug((gen.accts.get(m.account) or {}).get("name") or m.account, 20) if m.key != "org" else "org"
            d = f"components/{kind}-{slug(acct + '-' + name, 50).replace('_', '-')}"
            while d in used_dirs:
                d += "-x"
            used_dirs.add(d)
            u = Unit(gen, m, blocks)
            body = u.hcl_blocks()
            imps_ = u.import_blocks()  # may add inputs too
            files[f"{d}/main.tf"] = render_file(body, u.header(f"Component {kind}: {name}"))
            files[f"{d}/versions.tf"] = versions
            if u.vars:
                files[f"{d}/variables.tf"] = render_file(u.var_blocks(), (f"Inputs of component {kind}: {name}.",))
            outs = [Block("output", (slug(f"{b.tf_type[4:]}_{b.name}_id", 64),), [Attr("value", Raw(f"{b.address}.id"))])
                    for b in u.blocks if b.kind == "resource" and b.part == ""]
            if outs:
                files[f"{d}/outputs.tf"] = render_file(outs, (f"Outputs of component {kind}: {name}.",))
            imps = u.import_blocks()
            if imps:
                files[f"{d}/imports.tf.example"] = render_file(imps, (
                    "Rename to imports.tf to adopt the live objects of this estate instead of creating new ones.",))
            for b in u.blocks:
                index[b.uid]["components"].append(d)
    for m in mods:
        for b in m.blocks:
            u = Unit(gen, m, [b])
            rel = f"components/snippets/{m.path}/{b.address.replace('data.', 'data-', 1)}.tf"
            imps = u.import_blocks()
            hb = u.hcl_blocks()  # collects the inputs first
            text = render_file(u.var_blocks() + hb, u.header(f"Snippet: {b.address}"))
            if imps:
                imp_txt = render_file(imps)
                text += "\n" + "\n".join("# " + ln if ln else "#" for ln in
                                         ["Uncomment to adopt the live object instead of creating it:"] +
                                         imp_txt.rstrip("\n").split("\n")) + "\n"
            files[rel] = text
            ent = index[b.uid]
            ent["addresses"].append({"module": m.path, "file": f"{m.path}/{b.file}.tf", "address": b.address})
            ent["snippets"].append(rel)
    for uid, e in gen.ledger.items():
        if uid not in index:
            index[uid]["addresses"] = [{"module": "(root)", "file": x["file"], "address": x["address"]}
                                       for x in e.get("reflected_by", [])]
    doc = {}
    for uid in sorted(index):
        e = index[uid]
        doc[uid] = {"addresses": sorted(e["addresses"], key=lambda x: (x["file"], x["address"])),
                    "components": sorted(set(e["components"])), "snippets": sorted(set(e["snippets"]))}
    files["components/index.json"] = json.dumps(doc, indent=1, sort_keys=True) + "\n"
    return files
