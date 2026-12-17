#!/usr/bin/env python3
"""cloudmap tfgen (PoC): sealed inventory -> reviewable adoption Terraform + three-tier gap ledger.

    python3 tfgen.py --inventory POC/inventory/sample.cmap.sqlite -o POC/out/terraform
                     [--accounts ID,...] [--regions r1,r2] [--mode codify|repro] [--validate]

Pure, offline function of the inventory: it never calls AWS. Steps:
  1. read every inventory resource through POC/inventory/reader.py
  2. run the mapping registered for its type (terraform/mappings/*): blocks + import ids + foreign keys + gaps
  3. place blocks in modules: org/ and <account>-<id>/<region>/ (global types go to the account's home Region)
  4. name blocks (slug of Name tag / name / id; colliding groups get a short uid hash, deterministically)
  5. resolve references: same module -> aws_x.y.attr; other module -> module variable wired from the owner
     module's output at the root (cross-account / cross-region); unknown -> literal (ledger note).
     Policy documents (jsonencode) get same-module ARN / id references only, never creating a cycle.
  6. every redaction marker that reaches an argument -> sensitive variable (+ ignore_changes on that argument)
  7. check attribute names against the offline provider schema (provider_schema.py); drop + report unknowns
  8. render fmt-canonical HCL (mappings/hcl.py), imports.tf per module, root versions/providers/variables/main,
     gap_ledger.json / .md accounting for every inventory row.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from collections import defaultdict

HERE = os.path.dirname(os.path.abspath(__file__))
POC = os.path.dirname(HERE)
SP = os.environ.get("CMAP_TOOLCHAIN", os.path.dirname(POC))  # offline terraform + provider mirror
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(POC, "inventory"))

from mappings import REGISTRY, MapCtx, TfRes, FK, Var  # noqa: E402
from mappings import core as mcore  # noqa: E402
from mappings.core import slug, Attr, Block, JsonEncode, Raw, Ref, Tmpl, GLOBAL_READONLY  # noqa: E402
from mappings.hcl import render_file  # noqa: E402

try:
    from reader import open_inventory, parse_marker  # noqa: E402
except ImportError:  # pragma: no cover
    sys.exit("POC/inventory/reader.py not found")

try:
    from provider_schema import ProviderSchema, map_configuration  # noqa: E402
    SCHEMA = ProviderSchema.load()
except Exception:  # pragma: no cover - schema cache absent: fall back to the local allowlist
    SCHEMA = None
    map_configuration = None

GENERATOR = "cloudmap-tfgen-poc/0.1"
AWS_PROVIDER_VERSION = (SCHEMA.meta.get("provider_version") if SCHEMA and getattr(SCHEMA, "meta", None) else None) or "6.73.0"
TFENV = os.path.join(SP, "build", "terraform-repro", "tfenv.sh")
TERRAFORM = os.path.join(SP, "bin", "terraform")
FILE_ORDER = ["network", "compute", "data", "iam", "security", "dns", "settings", "org", "data_sources"]
ID_LIKE = re.compile(r"^[a-z]+(-[a-z0-9]+)*-[0-9a-f]{8,17}$")
PLACEHOLDER_STATUS = {"referenced_only", "discovered_only"}
# Local fallback when provider_schema.py is not available: attributes that are known computed-only.
LOCAL_READONLY = {"arn", "id", "tags_all", "owner_id"}


def h(s: str, n: int = 6) -> str:
    return hashlib.sha256(s.encode()).hexdigest()[:n]


def dir_name(name: str) -> str:
    return re.sub(r"[^A-Za-z0-9-]+", "-", name or "account").strip("-").lower() or "account"


class Module:
    def __init__(self, key, path, label, account, region):
        self.key, self.path, self.label, self.account, self.region = key, path, label, account, region
        self.blocks: list[TfRes] = []
        self.vars: dict[str, dict] = {}       # name -> {description, sensitive, default?, source: root|xref, owner?}
        self.outputs: dict[str, str] = {}     # name -> expression text


class Generator:
    def __init__(self, inv, accounts=None, regions=None, mode="repro"):
        self.inv = inv
        self.mode = mode
        mcore.EMIT_DEFAULTS = mode in ("repro", "restore", "clone")
        self.root_locals: dict[str, dict] = {}     # name -> {value, comments, uid, file}
        self.placeholders: dict[str, str] = {}     # literal -> root local name
        self.ext_accounts: dict[str, str] = {}     # 12-digit external account id -> root local name
        self.f_accounts = set(accounts) if accounts else None
        self.f_regions = set(regions) if regions else None
        self.scan = inv.scan()
        self.accts = {a["account_id"]: a for a in inv.accounts()}
        self.account_ids = set(self.accts)
        self._org = inv.org()
        self.rows = list(inv.resources())
        self.by_tp = {}
        self.by_arn = {}
        for r in self.rows:
            self.by_tp.setdefault((r["resource_type"], r["primary_id"]), r)
            if r.get("arn"):
                self.by_arn.setdefault(r["arn"], r)
        self.ctxs: list[MapCtx] = []
        self.ledger: dict[str, dict] = {}
        self.modules: dict[object, Module] = {}
        self.aliases: list[tuple] = []
        self.index: dict[str, list] = defaultdict(list)
        self.secret_names: dict[str, str] = {}     # marker text -> variable name
        self.secret_uses: list[dict] = []
        self.schema_findings: list[dict] = []
        self.edges: dict[str, set] = defaultdict(set)

    # ---------------------------------------------------------------- lookups used by mappings
    def find(self, rtype, pid):
        return self.by_tp.get((rtype, pid))

    def find_arn(self, arn):
        return self.by_arn.get(arn) if arn else None

    def account_row(self, aid):
        return self.accts.get(aid)

    def alias(self, literal, attr, target_literal):
        if literal and target_literal:
            self.aliases.append((literal, attr, target_literal))

    def org_root_id(self):
        return (self._org.get("root") or {}).get("node_id")

    def org_parent(self, node_id):
        for n in self._org.get("ous", []) + self._org.get("accounts", []):
            if n["node_id"] == node_id:
                return n.get("parent_id")
        a = self.accts.get(node_id)
        return a.get("parent_id") if a else None

    def org_node_name(self, node_id):
        if node_id == self.org_root_id():
            return "root"
        for n in self._org.get("ous", []) + self._org.get("accounts", []):
            if n["node_id"] == node_id:
                return n.get("name")
        a = self.accts.get(node_id)
        return a.get("name") if a else None

    def org_policies(self):
        return self._org.get("policies", [])

    def home_region(self, account):
        regs = (self.accts.get(account) or {}).get("regions_read") or self.scan.get("regions_read") or ["us-east-1"]
        return "us-east-1" if "us-east-1" in regs else sorted(regs)[0]

    def mgmt_account(self):
        return next((a for a, r in sorted(self.accts.items()) if r.get("is_management")), None)

    # ---------------------------------------------------------------- 1-2 map
    def run(self):
        for r in self.rows:
            e = self._entry(r)
            self.ledger[r["uid"]] = e
            if self.f_accounts and r["account_id"] not in self.f_accounts:
                e.update(status="excluded", tier="not_expressible", reason="excluded by --accounts")
                continue
            if self.f_regions and r["region"] not in self.f_regions and r["region"] != "global":
                e.update(status="excluded", tier="not_expressible", reason="excluded by --regions")
                continue
            if r["capture_status"] in PLACEHOLDER_STATUS or r.get("configuration") is None or r["account_id"] == "aws":
                self._placeholder(r, e)
                continue
            fn = REGISTRY.get(r["resource_type"])
            if fn is None:
                self._unmapped(r, e, "no Terraform mapper for this type yet")
                continue
            ctx = MapCtx(self, r)
            try:
                fn(ctx, r)
            except Exception as ex:  # a mapping bug must not hide the row
                import traceback
                traceback.print_exc()
                self._unmapped(r, e, f"mapping error: {ex!r}")
                continue
            self.ctxs.append(ctx)
        self._place()
        self._name()
        self._publish()
        self._resolve()
        self._ledger()

    def _root_local(self, kind, r, value, comments, file, label=None):
        base = slug(f"{kind}_{label or r.get('name') or r['primary_id']}", 60)
        name = base if base not in self.root_locals else f"{base[:52]}_{h(r['uid'])}"
        self.root_locals[name] = {"value": value, "comments": comments, "uid": r["uid"], "file": file}
        return name

    def _placeholder(self, r, e):
        t, pid = r["resource_type"], str(r["primary_id"])
        kind = {"AWS::Account": "ext_account", "AWS::ServicePrincipal": "service_principal",
                "cloudmap::IPAddress": "ip"}.get(t, "external")
        why = r.get("placeholder_reason") or r["capture_status"]
        name = self._root_local(kind, r, pid, (f"{t} {r.get('name') or pid}: {why} (inventory {r['uid']})",
                                               "Referenced by policies / records; not managed by this estate."),
                                "external.tf", label=None if t == "AWS::Account" else pid)
        self.placeholders[pid] = name
        if t == "AWS::Account" and re.fullmatch(r"\d{12}", pid):
            self.ext_accounts[pid] = name
        e.update(status="reflected", tier="reflected_read_only", module="(root)",
                 reason=f"placeholder ({why}): outside the estate; reflected as a root local and wired into every "
                        "policy or record that uses it",
                 reflected_by=[{"file": "external.tf", "address": f"local.{name}"}])

    def _unmapped(self, r, e, reason):
        name = self._root_local("unmapped", r, {"uid": r["uid"], "resource_type": r["resource_type"],
                                                "primary_id": str(r["primary_id"])},
                                (f"NOT YET MAPPED: {reason}.", "Captured in the inventory; no Terraform code is generated."),
                                "unmapped.tf")
        e.update(status="not_yet_mapped", tier="not_yet_mapped", module="(root)", reason=reason,
                 reflected_by=[{"file": "unmapped.tf", "address": f"local.{name}"}])

    def sso_links(self, ps_name, account):
        """Comment lines naming the permission set / assignment that make IAM Identity Center create an object."""
        out = []
        for r in self.rows:
            if r["resource_type"] == "AWS::SSO::Assignment" and (r.get("configuration") or {}).get("AccountId") == account:
                ps = (r["configuration"] or {}).get("PermissionSetArn")
                psr = self.find_arn(ps) or next((x for x in self.rows if x["resource_type"] == "AWS::SSO::PermissionSet"
                                                 and (x.get("configuration") or {}).get("PermissionSetArn") == ps), None)
                if ps_name and psr and (psr.get("configuration") or {}).get("Name") != ps_name:
                    continue
                if psr:
                    out.append(f"permission set {{{{uid:{psr['uid']}}}}}")
                out.append(f"account assignment {{{{uid:{r['uid']}}}}}")
        return sorted(set(out))

    def _entry(self, r):
        return {"uid": r["uid"], "resource_type": r["resource_type"], "account_id": r["account_id"],
                "region": r["region"], "name": r.get("name"), "primary_id": r["primary_id"],
                "status": None, "tier": None, "reason": None, "module": None, "addresses": [], "missing": [],
                "notes": [], "redactions": [], "reflected_by": [], "operator_inputs": [], "fidelity": None,
                "not_captured": [],
                "evidence": {"capture_status": r["capture_status"], "source_call_id": r.get("source_call_id"),
                             "collector": r.get("collector")}}

    # ---------------------------------------------------------------- 3 place
    def _module_for(self, b: TfRes, rtype: str) -> Module:
        if rtype.startswith("AWS::Organizations::"):
            key = "org"
            if key not in self.modules:
                self.modules[key] = Module(key, "org", "org", self.mgmt_account() or b.account, "us-east-1")
            return self.modules[key]
        region = b.region if b.region not in ("global", "", None) else self.home_region(b.account)
        key = (b.account, region)
        if key not in self.modules:
            name = (self.accts.get(b.account) or {}).get("name") or b.account
            path = f"{dir_name(name)}-{b.account}/{region}"
            label = f"{slug(name, 30)}_{b.account}_{slug(region)}"
            self.modules[key] = Module(key, path, label, b.account, region)
        return self.modules[key]

    def _place(self):
        for ctx in self.ctxs:
            for b in ctx.blocks:
                m = self._module_for(b, ctx.r["resource_type"])
                b.module = m.key
                if b.kind == "data" and any(x.kind == "data" and x.tf_type == b.tf_type and x.hint == b.hint
                                            for x in m.blocks):
                    b.dup_of = next(x for x in m.blocks if x.kind == "data" and x.tf_type == b.tf_type and x.hint == b.hint)
                    continue
                if b.part.startswith("singleton:") and any(x.part == b.part and x.tf_type == b.tf_type for x in m.blocks):
                    b.dup_of = next(x for x in m.blocks if x.part == b.part and x.tf_type == b.tf_type)
                    continue
                m.blocks.append(b)

    # ---------------------------------------------------------------- 4 name
    def _name(self):
        for m in self.modules.values():
            groups = defaultdict(list)
            for b in m.blocks:
                if b.kind == "data":
                    b.name = slug(b.hint)
                    continue
                groups[(b.tf_type, slug(b.hint))].append(b)
            taken = set()
            for (tf, base), bl in sorted(groups.items()):
                if len(bl) == 1:
                    bl[0].name = base
                else:
                    for b in bl:
                        b.name = f"{base[:40]}_{h(b.uid + '#' + b.part)}"
                for b in bl:
                    n, k = b.name, 6
                    while (tf, b.name) in taken:  # extremely unlikely; escalate the hash
                        k += 4
                        b.name = f"{base[:40]}_{h(b.uid + '#' + b.part, k)}"
                    taken.add((tf, b.name))
        for ctx in self.ctxs:
            for b in ctx.blocks:
                if getattr(b, "dup_of", None):
                    b.name = b.dup_of.name

    # ---------------------------------------------------------------- 5 publish / resolve
    def _canon(self, b):
        return getattr(b, "dup_of", None) or b

    def _publish(self):
        for ctx in self.ctxs:
            prim = next((b for b in ctx.blocks if b.kind == "resource" and b.part == ""), None)
            published = {id(self._canon(b)) for b, _, _ in ctx.publishes}
            if prim is not None and id(prim) not in published:
                self.index[str(ctx.r["primary_id"])].append((prim, "id"))
                if ctx.r.get("arn"):
                    self.index[ctx.r["arn"]].append((prim, "arn"))
            for b, attr, lit in ctx.publishes:
                b = self._canon(b)
                if (b, attr) not in self.index[lit]:
                    self.index[lit].append((b, attr))
        for lit, attr, target in self.aliases:
            for b, a in list(self.index.get(target, [])):
                if a == "id":
                    self.index[lit].append((b, attr))

    def _lookup(self, literal, blk, attr_pref=None, same_only=False):
        cands = [(b, a) for b, a in self.index.get(literal, []) if b is not blk]
        if not cands:
            return None
        same = [c for c in cands if c[0].module == blk.module]
        pool = same if same else ([] if same_only else cands)
        blocks = []
        for b, _ in pool:
            if b not in blocks:
                blocks.append(b)
        if len(blocks) != 1:
            return None
        b = blocks[0]
        attrs = [a for bb, a in pool if bb is b]
        attr = attr_pref or ("id" if "id" in attrs else attrs[0])
        return b, attr

    def _fk(self, fk: FK, blk: TfRes, path: str):
        hit = self._lookup(fk.value, blk, fk.attr)
        if hit is None:
            return fk.value
        b, attr = hit
        if b.module == blk.module:
            self.edges[blk.address].add(b.address)
            return Ref(b.address, attr)
        # cross-module (cross-account or cross-region): module variable fed from the owner module's output
        owner = self.modules[b.module]
        name = slug(f"x_{b.tf_type[4:] if b.tf_type.startswith('aws_') else b.tf_type}_{b.name}_{attr}", 64)
        owner.outputs[name] = f"{b.address}.{attr}"
        cons = self.modules[blk.module]
        cons.vars[name] = {"description": f"Cross-module reference: {owner.path} {b.address}.{attr} "
                                          f"(captured value {fk.value})", "sensitive": False,
                           "source": "xref", "owner": owner.label}
        blk.xrefs = getattr(blk, "xrefs", []) + [f"{path} <- module.{owner.label}.{name} ({fk.value})"]
        return Raw(f"var.{name}")

    def _secret(self, marker_text: str, blk: TfRes, path: str, top: str):
        m = parse_marker(marker_text)
        if marker_text in self.secret_names:
            name = self.secret_names[marker_text]
        else:
            base = slug(f"secret_{blk.name}_{path.replace('.', '_')}", 60)
            name = base
            if name in self.secret_names.values():
                name = f"{base[:52]}_{h(marker_text)}"
            self.secret_names[marker_text] = name
        required = False
        if SCHEMA is not None:
            try:
                info = SCHEMA.attribute(blk.tf_type, top) or {}
                required = bool(info.get("required"))
            except Exception:
                required = False
        decl = {"description": f"Sensitive: redacted in the inventory ({(m or {}).get('kind')}, rule "
                               f"{(m or {}).get('rule_id')}, fingerprint {(m or {}).get('fp')}). "
                               f"Used by {blk.address}.{path}.",
                "sensitive": True, "source": "root"}
        if not required:
            decl["default"] = None
        self.modules[blk.module].vars[name] = decl
        if top not in blk.ignore_changes:
            blk.ignore_changes.append(top)
        self.secret_uses.append({"uid": blk.uid, "marker": marker_text, "variable": name,
                                 "address": f"{self.modules[blk.module].path}:{blk.address}", "argument": path})
        return Raw(f"var.{name}")

    def _var(self, v: Var, blk: TfRes):
        d = {"description": v.description, "sensitive": v.sensitive, "source": "root"}
        if v.optional:
            d["default"] = None
        if v.default != "\0none":
            d["default"] = v.default
        self.modules[blk.module].vars[v.name] = d
        return Raw(f"var.{v.name}")

    def _local_var(self, name, blk):
        lv = self.root_locals[name]
        self.modules[blk.module].vars[name] = {"description": f"External value from the root local {name}: "
                                                              f"{lv['comments'][0]}", "sensitive": False,
                                               "source": "local"}
        blk.ph_uses = getattr(blk, "ph_uses", set()) | {lv["uid"]}
        return Raw(f"var.{name}")

    # ---- clone: identity-bound literals become inputs / references
    def _acct_ref(self, acct, blk):
        self.modules[blk.module].vars["account_ids"] = {
            "description": "Account ids of the new organization by logical name", "type": "map(string)", "source": "root"}
        return Raw(f'var.account_ids["{self.logical(acct)}"]')

    def _org_ref(self, blk):
        if blk.module == "org":
            return Raw("aws_organizations_organization.this.id")
        org = self.modules.get("org")
        if org is None:
            return Raw("var.org_id")
        org.outputs["org_id"] = "aws_organizations_organization.this.id"
        self.modules[blk.module].vars["org_id"] = {"description": "Id of the new organization", "sensitive": False,
                                                   "source": "xref", "owner": org.label}
        return Raw("var.org_id")

    def _clone_str(self, v, blk, anywhere=False):
        org_id = (self._org.get("organization") or {}).get("node_id")
        if v in self.accts:
            return self._acct_ref(v, blk)
        if org_id and v == org_id:
            return self._org_ref(blk)
        if v.startswith("arn:") or anywhere:
            pat = "|".join(re.escape(x) for x in sorted(self.accts) + ([org_id] if org_id else []))
            parts, last = [], 0
            for m in re.finditer(r"(?<![0-9a-z])(" + pat + r")(?![0-9a-z])", v):
                tok = m.group(1)
                parts += [v[last:m.start()], self._acct_ref(tok, blk) if tok in self.accts else self._org_ref(blk)]
                last = m.end()
            if parts:
                parts.append(v[last:])
                blk.clone_templated = True
                return Tmpl(tuple(p for p in parts if p != ""))
        return v

    def _placeholder_ref(self, v, blk):
        if v in self.placeholders:
            return self._local_var(self.placeholders[v], blk)
        if v.startswith("arn:") and self.ext_accounts:
            parts, last = [], 0
            for m in re.finditer(r"(?<!\d)(\d{12})(?!\d)", v):
                if m.group(1) in self.ext_accounts:
                    parts += [v[last:m.start()], self._local_var(self.ext_accounts[m.group(1)], blk)]
                    last = m.end()
            if parts:
                parts.append(v[last:])
                return Tmpl(tuple(p for p in parts if p != ""))
        return None

    def _val(self, v, blk, path, top, policy=False):
        if isinstance(v, FK):
            return self._fk(v, blk, path)
        if isinstance(v, Var):
            return self._var(v, blk)
        if isinstance(v, str):
            if parse_marker(v):
                return self._secret(v, blk, path, top)
            ph = self._placeholder_ref(v, blk)
            if ph is not None:
                return ph
            if policy:
                r = self._policy_str(v, blk)
                if not isinstance(r, str):
                    if self.mode == "clone" and isinstance(r, Tmpl):
                        parts = []
                        for p_ in r.parts:
                            c = self._clone_str(p_, blk, anywhere=True) if isinstance(p_, str) else p_
                            parts.extend(c.parts if isinstance(c, Tmpl) else [c])
                        return Tmpl(tuple(parts))
                    return r
            return self._clone_str(v, blk) if self.mode == "clone" else v
        if isinstance(v, JsonEncode):
            return JsonEncode(self._val(v.value, blk, path, top, policy=True))
        if isinstance(v, Tmpl):
            return Tmpl(tuple(p if isinstance(p, str) else self._val(p, blk, path, top) for p in v.parts))
        if isinstance(v, list):
            return [self._val(x, blk, f"{path}.{i}", top, policy) for i, x in enumerate(v)]
        if isinstance(v, dict):
            return {k: self._val(x, blk, f"{path}.{k}", top, policy) for k, x in v.items()}
        return v

    def _reaches(self, src, dst):
        seen, stack = set(), [src]
        while stack:
            n = stack.pop()
            if n == dst:
                return True
            if n in seen:
                continue
            seen.add(n)
            stack.extend(self.edges.get(n, ()))
        return False

    def _policy_str(self, s, blk):
        if not (s.startswith("arn:") or ID_LIKE.match(s)):
            return s
        hit = self._lookup(s, blk, None, same_only=True)
        suffix = ""
        if hit is None and s.startswith("arn:") and "/" in s:
            head, _, tail = s.partition("/")
            # ARN prefix: "arn:aws:s3:::bucket/*" -> "${aws_s3_bucket.b.arn}/*"
            for cut in range(len(s) - 1, 0, -1):
                if s[cut] == "/":
                    hit = self._lookup(s[:cut], blk, None, same_only=True)
                    if hit:
                        suffix = s[cut:]
                        break
        if hit is None:
            return s
        b, attr = hit
        if s.startswith("arn:") and attr not in ("arn",) and not suffix:
            attr = "arn" if any(a == "arn" for bb, a in self.index.get(s, []) if bb is b) else attr
        if self._reaches(b.address, blk.address):
            return s  # would close a cycle: keep the literal
        self.edges[blk.address].add(b.address)
        ref = Ref(b.address, attr)
        return Tmpl((ref, suffix)) if suffix else ref

    def _resolve_body(self, body, blk, prefix="", policy_pass=False):
        out = []
        for item in body:
            if isinstance(item, Block):
                out.append(Block(item.type, item.labels,
                                 self._resolve_body(item.body, blk, f"{prefix}{item.type}.", policy_pass),
                                 item.lead_comments, item.inline))
            else:
                top = (prefix.split(".")[0] if prefix else item.name)
                v = item.value
                if policy_pass:
                    if isinstance(v, JsonEncode):
                        v = JsonEncode(self._val(v.value, blk, prefix + item.name, top, policy=True))
                else:
                    if isinstance(v, JsonEncode):
                        v = JsonEncode(self._markers_only(v.value, blk, prefix + item.name, top))
                    else:
                        v = self._val(v, blk, prefix + item.name, top)
                out.append(Attr(item.name, v, item.comment, item.lead_comments))
        return out

    def _markers_only(self, v, blk, path, top):
        if isinstance(v, str) and parse_marker(v):
            return self._secret(v, blk, path, top)
        if isinstance(v, list):
            return [self._markers_only(x, blk, path, top) for x in v]
        if isinstance(v, dict):
            return {k: self._markers_only(x, blk, path, top) for k, x in v.items()}
        return v

    def _all_blocks(self):
        for k in sorted(self.modules, key=str):
            for b in self.modules[k].blocks:
                yield b

    def _resolve(self):
        blocks = list(self._all_blocks())
        for b in blocks:  # pass 1: foreign keys, variables, markers
            b.body = self._resolve_body(b.body, b)
            if b.import_id is not None and not isinstance(b.import_id, str):
                b.import_id = self._val(b.import_id, b, "import_id", "import_id")
        for b in sorted(blocks, key=lambda x: (str(x.module), x.address)):  # pass 2: policy documents
            b.body = self._resolve_body(b.body, b, policy_pass=True)
        for b in blocks:  # schema check of top-level argument names
            self._schema_check(b)
        self._drop_incomplete()

    def _drop_incomplete(self):
        """Never emit a resource that lacks a required argument (e.g. a value whose read failed). Dependents of a
        dropped block are dropped too (same-module references and cross-module variables)."""
        if SCHEMA is None:
            return
        from components import block_refs
        ctx_of = {c.uid: c for c in self.ctxs}
        dropped = {}   # (module key, address) -> reason
        for b in self._all_blocks():
            if b.kind != "resource":
                continue
            have = {i.name if isinstance(i, Attr) else i.type for i in b.body}
            miss = [a for a in (SCHEMA.required_attributes(b.tf_type) or []) if a not in have]
            if miss:
                dropped[(b.module, b.address)] = f"required argument(s) {', '.join(miss)} not captured"
        changed = bool(dropped)
        while changed:
            changed = False
            dead_out = {}
            for m in self.modules.values():
                for n, v in m.outputs.items():
                    txt = v if isinstance(v, str) else json.dumps(v, default=lambda x: getattr(x, "text", ""))
                    if any(k[0] == m.key and re.search(re.escape(k[1]) + r"\b", txt) for k in dropped):
                        dead_out[(m.label, n)] = True
            for b in self._all_blocks():
                key = (b.module, b.address)
                if key in dropped:
                    continue
                for kind, v in block_refs(b):
                    why = None
                    if kind == "ref" and (b.module, v.address) in dropped:
                        why = f"depends on dropped {v.address}"
                    elif kind == "var":
                        d = self.modules[b.module].vars.get(v) or {}
                        if d.get("source") == "xref" and (d.get("owner"), v) in dead_out:
                            why = f"depends on dropped cross-module value var.{v}"
                    if why:
                        dropped[key] = why
                        changed = True
                        break
        if not dropped:
            return
        for m in self.modules.values():
            gone = [b for b in m.blocks if (m.key, b.address) in dropped]
            m.blocks = [b for b in m.blocks if (m.key, b.address) not in dropped]
            for b in gone:
                c = ctx_of.get(b.uid)
                if c is not None:
                    c.blocks = [x for x in c.blocks if x is not b]
                    c.not_captured(f"{m.path}:{b.address}", "dropped", None)
                    c.not_captured_items[-1]["reason"] = "not emitted: " + dropped[(m.key, b.address)]
            for n in [n for n, v in m.outputs.items()
                      if any(k[0] == m.key and re.search(re.escape(k[1]) + r"\b", v if isinstance(v, str) else "")
                             for k in dropped)]:
                del m.outputs[n]
        live_outputs = {(m.label, n) for m in self.modules.values() for n in m.outputs}
        for m in self.modules.values():
            used = set()
            for b in m.blocks:
                used |= {v for k, v in block_refs(b) if k == "var"}
            for n in list(m.vars):
                d = m.vars[n]
                if d.get("source") == "xref" and ((d.get("owner"), n) not in live_outputs or n not in used):
                    del m.vars[n]

    def _schema_check(self, b: TfRes):
        kept = []
        for item in b.body:
            name = item.name if isinstance(item, Attr) else item.type
            ok, why = True, None
            if SCHEMA is not None and SCHEMA.resource(b.tf_type) is not None or (b.kind == "data"):
                if b.kind == "data":
                    ok = True
                elif isinstance(item, Attr):
                    if not SCHEMA.has_attribute(b.tf_type, name):
                        ok, why = False, "unknown argument"
                    elif not SCHEMA.is_settable(b.tf_type, name):
                        ok, why = False, "read-only (computed) attribute"
                else:  # nested block, or an "attribute as block" (e.g. aws_default_security_group ingress)
                    if name not in (SCHEMA.block_types(b.tf_type) or {}) and not SCHEMA.has_attribute(b.tf_type, name):
                        ok, why = False, "unknown nested block"
            elif isinstance(item, Attr) and name in LOCAL_READONLY:
                ok, why = False, "read-only (local allowlist)"
            if ok:
                kept.append(item)
            else:
                self.schema_findings.append({"address": b.address, "module": self.modules[b.module].path,
                                             "argument": name, "problem": why})
        b.body = kept
        if SCHEMA is not None and b.kind == "resource":
            b.ignore_changes = [a for a in b.ignore_changes if SCHEMA.has_attribute(b.tf_type, a)]

    # ---------------------------------------------------------------- 8 ledger
    def _readonly_reason(self, key, ctx, schema_reason=None):
        kl = key.lower()
        if kl in ctx.fixed_reasons:
            return ctx.fixed_reasons[kl]
        if re.search(r"(time|date|timestamp)$", kl) or kl in ("launchtime", "createdat", "updatedat"):
            return "timestamp (set by AWS)"
        if re.search(r"(id|arn|ids)$", kl):
            return "AWS-generated identifier"
        if kl in ("state", "status", "keystate") or kl.endswith("status") or kl.endswith("state"):
            return "read-only status"
        if kl in ("tags", "tagset", "taglist"):
            return "tags (expressed through the tags argument)"
        return schema_reason or "read-only / observed value computed by AWS"

    def _fidelity(self, ctx, e, primary_tf):
        cfg = ctx.cfg if isinstance(ctx.cfg, dict) else {}
        schema_status = {}
        if SCHEMA is not None and map_configuration is not None and primary_tf and SCHEMA.resource(primary_tf):
            for f in map_configuration(SCHEMA, primary_tf, cfg).get("fields", []):
                top = f["field"].split(".")[0]
                if f["status"] in ("mapped", "approximate", "companion") or top not in schema_status:
                    schema_status[top] = f
        missing = {m["pointer"]: m["reason"] for m in e["missing"]}
        fields = []
        for k in sorted(cfg):
            v = cfg[k]
            if v in (None, "", [], {}):
                continue
            ptr = f"/configuration/{k}"
            miss = [r for p, r in missing.items() if p == ptr or p.startswith(ptr + "/")]
            inex = [r for p, r in ctx.inexact_fields.items() if p == ptr or p.startswith(ptr + "/")]
            kl = k.lower()
            if miss:
                fields.append({"field": k, "class": "unmapped", "reason": miss[0]})
            elif inex:
                fields.append({"field": k, "class": "approximated", "reason": inex[0]})
            elif "c:" + kl in ctx.used:
                fields.append({"field": k, "class": "exact", "reason": None})
            elif kl in ("tags", "tagset", "taglist"):
                fields.append({"field": k, "class": "exact", "reason": "tags argument"})
            else:
                sf = schema_status.get(k) or {}
                if sf.get("status") == "mapped" and kl not in ctx.fixed_reasons and not ctx.status:
                    fields.append({"field": k, "class": "unmapped",
                                   "reason": f"settable as {sf.get('tf')} but not emitted by the mapping"})
                else:
                    fields.append({"field": k, "class": "read_only",
                                   "reason": self._readonly_reason(k, ctx, sf.get("reason"))})
        for k in sorted(ctx.supp_all):
            ent = ctx.supp_all[k]
            st = ent.get("status") if isinstance(ent, dict) and "status" in ent else "ok"
            if st != "ok":
                continue
            kl = k.lower()
            ptr = f"/supplementary/{k}"
            if ptr in missing:
                fields.append({"field": ptr, "class": "unmapped", "reason": missing[ptr]})
            elif "s:" + kl in ctx.used or any(t in kl for t in ("tagging", "listtags", "describetags")):
                fields.append({"field": ptr, "class": "companion", "reason": None})
            else:
                fields.append({"field": ptr, "class": "read_only",
                               "reason": self._readonly_reason(kl.split("#")[-1], ctx, "read-only status call")})
        good = sum(1 for f in fields if f["class"] in ("exact", "companion"))
        settable = sum(1 for f in fields if f["class"] in ("exact", "companion", "approximated", "unmapped"))
        return {"ratio": round(good / settable, 4) if settable else 1.0, "exact": good, "settable": settable,
                "fields_total": len(fields), "non_exact": [f for f in fields if f["class"] not in ("exact", "companion")]}

    def _addr_file(self, b):
        b = self._canon(b)
        return {"file": f"{self.modules[b.module].path}/{b.file}.tf", "address": b.address}

    def _ledger(self):
        secret_uids = {u["uid"] for u in self.secret_uses}
        for ctx in self.ctxs:
            e = self.ledger[ctx.uid]
            missing = ctx.missing + ctx.unconsumed() if ctx.status not in ("not_expressible", "reflected") else []
            seen, dedup = set(), []
            for mi in missing:
                k = (mi["pointer"], mi["reason"])
                if k not in seen:
                    seen.add(k)
                    dedup.append(mi)
            e["missing"] = dedup
            notes = sorted({(a["pointer"], a["note"]) for a in ctx.approximations})
            e["notes"] = [{"pointer": p, "note": n} for p, n in notes]
            blocks = [b for b in ctx.blocks]
            res_blocks = [b for b in blocks if b.kind == "resource"]
            mods = sorted({self.modules[self._canon(b).module].path for b in blocks})
            e["module"] = mods[0] if len(mods) == 1 else (mods or None)
            e["addresses"] = sorted(f"{self.modules[b.module].path}:{b.address}" for b in res_blocks)
            seen_rb = set()
            for b in blocks:
                af = self._addr_file(b)
                if (af["file"], af["address"]) not in seen_rb:
                    seen_rb.add((af["file"], af["address"]))
                    e["reflected_by"].append(af)
            for b in res_blocks:
                for x in getattr(b, "xrefs", []):
                    e["notes"].append({"pointer": b.address, "note": "cross-module reference: " + x})
                if self.mode != "clone":
                    if b.import_id is None and b.import_identity is None:
                        if b.no_import:
                            e["notes"].append({"pointer": b.address, "note": "applies as in-place update, no import: "
                                                                             + b.no_import})
                        else:
                            e["missing"].append({"pointer": b.address, "gap_class": "capture_gap",
                                                 "reason": "no import id available: the resource would be created, "
                                                           "not imported (review before apply)"})
            e["operator_inputs"] = sorted(ctx.operator_inputs, key=lambda x: x["variable"])
            if ctx.status == "implicit":
                target = None
                for lit, attr, tgt in self.aliases:
                    if lit == ctx.r["primary_id"]:
                        hits = self.index.get(tgt, [])
                        target = hits[0][0] if hits else None
                if target is not None:
                    e["addresses"] = [f"{self.modules[target.module].path}:{target.address}"]
                    e["reflected_by"] = [self._addr_file(target)]
            e["not_captured"] = sorted(ctx.not_captured_items, key=lambda x: x["pointer"])
            if not blocks and not ctx.status:
                ctx.status, ctx.reason = "not_captured", "no value of this object was captured: nothing is emitted"
            if ctx.status in ("reflected", "not_expressible", "not_captured") and not blocks:
                name = self._root_local("reflected", ctx.r, str(ctx.r["primary_id"]) if self.mode != "clone"
                                        else ctx.r["resource_type"],
                                        (f"REFLECTED: {ctx.reason}", f"inventory {ctx.uid}"), "external.tf")
                e["reflected_by"] = [{"file": "external.tf", "address": f"local.{name}"}]
            primary = next((b for b in res_blocks if b.part == ""), None)
            if ctx.status == "not_captured":
                e.update(status="not_captured", tier="not_captured", reason=ctx.reason)
            elif ctx.status in ("reflected", "not_expressible"):
                e.update(status="reflected", tier="reflected_read_only", reason=ctx.reason)
            else:
                e["fidelity"] = self._fidelity(ctx, e, primary.tf_type if primary else None)
                op = bool(e["operator_inputs"]) or ctx.uid in secret_uids
                tier = ("partial" if e["missing"] else "not_captured" if e["not_captured"] else
                        "full_operator_input" if op else "full")
                e.update(status="generated", tier=tier,
                         reason=ctx.reason or ("some values were not captured (read failed): those resources are "
                                               "not emitted; verify them in AWS" if tier == "not_captured" else
                                               "every captured setting is expressed" if tier == "full" else
                                               "every captured setting is expressed; secret / unreadable values are "
                                               "supplied by the operator" if tier == "full_operator_input" else
                                               "some captured settings are not expressed (see missing)"))
        # placeholder uses: point external rows at the places that reference them
        uses = defaultdict(set)
        for b in self._all_blocks():
            for u in getattr(b, "ph_uses", ()):
                uses[u].add(f"{self.modules[b.module].path}:{b.address}")
        for u, addrs in uses.items():
            self.ledger[u]["referenced_from"] = sorted(addrs)
        # redactions: every marker in every row
        muses = defaultdict(list)
        for u in self.secret_uses:
            muses[u["marker"]].append(u)
        for r in self.rows:
            e = self.ledger[r["uid"]]
            for col in ("configuration", "supplementary", "tags"):
                for ptr, m in _find_markers(r.get(col), "/" + col):
                    us = muses.get(m)
                    if us:
                        e["redactions"].append({"pointer": ptr, "variable": us[0]["variable"], "sensitive": True,
                                                "disposition": "sensitive_variable"})
                    else:
                        e["redactions"].append({"pointer": ptr, "variable": None, "sensitive": True,
                                                "disposition": "not_an_argument: read-only / not expressed, "
                                                               "never written to HCL"})
            e["redactions"].sort(key=lambda x: x["pointer"])
            for fs in self._field_status(r["uid"]):
                if fs["kind"] == "write_only":
                    p = fs["json_pointer"]
                    v = next((x["variable"] for x in e["operator_inputs"] if x["pointer"] == p), None)
                    e["notes"].append({"pointer": p, "note": "write-only: value never readable from AWS; supplied by "
                                                             "operator" + (f" (var.{v})" if v else "")})
            e["notes"].sort(key=lambda x: (x["pointer"], x["note"]))
            e["missing"].sort(key=lambda x: (x["pointer"], x["reason"]))
            e["reflected_by"].sort(key=lambda x: (x["file"], x["address"]))

    def _field_status(self, uid):
        try:
            return self.inv.field_status(uid)
        except Exception:
            return []

    # ---------------------------------------------------------------- cannot be reproduced by any IaC
    IRREPRODUCIBLE = [
        ("AWS::S3::Bucket", "data", "object contents are data: copy them separately (S3 replication / batch copy)"),
        ("AWS::RDS::DBInstance", "data", "database contents, snapshots and the endpoint hostname are data / AWS-assigned"),
        ("AWS::KMS::Key", "key_material", "key material cannot be exported or recreated: a new key cannot decrypt "
                                          "ciphertext made with the old one"),
        ("AWS::EC2::EIP", "address", "the public IPv4 address is allocated by AWS; a new allocation gets a new address"),
        ("AWS::EC2::Instance", "data", "AMI contents, root volume data, instance id and assigned IPs are data / "
                                       "AWS-assigned"),
        ("AWS::EC2::VPNConnection", "address", "tunnel outside IPs are assigned by AWS; the customer side must be "
                                               "reconfigured"),
        ("AWS::Organizations::Account", "identity", "account ids, root emails and account-scoped ARNs are identities, "
                                                    "not configuration"),
        ("AWS::Route53::HostedZone", "delegation", "name servers are assigned per zone; registrar delegation must be "
                                                   "updated for a new public zone"),
        ("AWS::IAM::OIDCProvider", "external", "the external IdP's trust (thumbprints, audiences) lives outside AWS"),
        ("AWS::SSO::Assignment", "external", "identity-store principals (Okta / SCIM groups) live outside AWS"),
    ]

    def _irreproducible(self):
        out = []
        for t, cls, why in self.IRREPRODUCIBLE:
            uids = sorted(e["uid"] for e in self.ledger.values() if e["resource_type"] == t)
            if uids:
                out.append({"resource_type": t, "class": cls, "reason": why, "uids": uids})
        out.append({"resource_type": "*", "class": "identity", "reason": "every AWS-generated id and ARN (vpc-, subnet-, "
                    "sg-, sgr-, arn:...) is assigned at creation; references in this tree are symbolic so a rebuild "
                    "gets new ids", "uids": []})
        return out

    # ---------------------------------------------------------------- account / region settings
    SETTINGS = [  # (inventory type, per, terraform types it reflects into)
        ("cloudmap::EC2::RegionalSettings", "account_region", "aws_ebs_encryption_by_default, aws_ebs_default_kms_key, "
         "aws_ec2_instance_metadata_defaults, aws_ec2_serial_console_access, aws_ec2_image_block_public_access, "
         "aws_ebs_snapshot_block_public_access"),
        ("cloudmap::S3::AccountPublicAccessBlock", "account", "aws_s3_account_public_access_block"),
        ("cloudmap::IAM::AccountPasswordPolicy", "account", "aws_iam_account_password_policy"),
    ]
    SCANNER_TODO = [
        ("GuardDuty organization configuration (auto-enable, admin account)", "aws_guardduty_organization_configuration"),
        ("Security Hub / Config / Access Analyzer enablement", "aws_securityhub_account, aws_config_*, aws_accessanalyzer_analyzer"),
        ("IAM Identity Center instance settings and identity-store groups", "data aws_ssoadmin_instances (instance is enabled manually)"),
        ("VPC Block Public Access (account level)", "aws_vpc_block_public_access_options"),
    ]

    def _scanner_must_collect(self):
        have = defaultdict(set)
        for r in self.rows:
            have[r["resource_type"]].add((r["account_id"], r["region"]))
        out = []
        for t, per, tf in self.SETTINGS:
            for a in sorted(self.accts):
                regs = [self.home_region(a)] if per == "account_region" else ["global"]
                for reg in regs:
                    if not any(x[0] == a and (per == "account" or x[1] == reg) for x in have.get(t, ())):
                        out.append({"setting": t, "account_id": a, "region": reg, "terraform": tf,
                                    "note": "not in the inventory: the scanner must record it (or record 'not set' "
                                            "explicitly) so the clone reproduces it"})
        for what, tf in self.SCANNER_TODO:
            out.append({"setting": what, "account_id": "*", "region": "*", "terraform": tf,
                        "note": "not collected by the scanner yet"})
        return out

    # ---------------------------------------------------------------- render
    def render(self) -> dict[str, str]:
        files: dict[str, str] = {}
        mods = [self.modules[k] for k in sorted(self.modules, key=lambda k: self.modules[k].path)]
        if self.mode == "clone" and "org" in self.modules:
            org = self.modules["org"]
            ids = {}
            for b in org.blocks:
                if b.tf_type == "aws_organizations_account" and b.part == "" and b.kind == "resource":
                    ids[self.logical(b.uid.rsplit("|", 1)[-1])] = Raw(f"{b.address}.id")
            mg = self.mgmt_account()
            if mg:
                ids[self.logical(mg)] = Raw("aws_organizations_organization.this.master_account_id")
            org.outputs["account_ids"] = dict(sorted(ids.items()))
        for m in mods:
            files.update(self._render_module(m))
        files.update(self._render_root(mods))
        files["gap_ledger.json"] = json.dumps(self._ledger_doc(), indent=1, sort_keys=True, ensure_ascii=False) + "\n"
        files["gap_ledger.md"] = self._ledger_md()
        files["README.md"] = self._readme(mods)
        if getattr(self, "components", True):
            from components import build_components
            files.update(build_components(self, mods))
        return files

    def _resolve_comment(self, c):
        def ref(m):
            kind, val = m.group(1), m.group(2)
            if kind == "uid":
                e = self.ledger.get(val) or {}
                rb = e.get("reflected_by") or []
                return ", ".join(f"{x['file']}:{x['address']}" for x in rb[:3]) or val
            hits = self.index.get(val, [])
            return ", ".join(f"{self.modules[b.module].path}:{b.address}" for b, _ in hits[:1]) or val
        return re.sub(r"\{\{(uid|ref):([^}]+)\}\}", ref, c)

    def _resource_block(self, b: TfRes, imports_inline=False) -> Block:
        body = list(b.body)
        lc = []
        if b.prevent_destroy and self.mode != "clone":
            lc.append(Attr("prevent_destroy", True))
        if b.ignore_changes:
            lc.append(Attr("ignore_changes", [Raw(a) for a in sorted(set(b.ignore_changes))]))
        if lc:
            body.append(Block("lifecycle", (), lc))
        comments = [f"cloudmap: {b.uid}" + (f" [{b.part}]" if b.part else "")]
        comments += [self._resolve_comment(c) for c in b.comments]
        return Block(b.kind, (b.tf_type, b.name), body, tuple(comments))

    def import_block(self, b: TfRes):
        if b.kind != "resource" or (self.mode == "clone" and not b.clone_import):
            return None
        if self.mode == "restore":
            from restore import import_for
            cb = import_for(self, b)
            if cb is None:
                return None
            src = cb  # the CURRENT scan's id for the same object / part; the address stays GOOD's
        else:
            src = b
        if src.import_identity is not None:
            return Block("import", (), [Attr("to", Raw(b.address)), Attr("identity", dict(sorted(src.import_identity.items())))])
        if src.import_id is not None:
            return Block("import", (), [Attr("to", Raw(b.address)), Attr("id", src.import_id)])
        return None

    def _var_blocks(self, vars_):
        vb = []
        for n in sorted(vars_):
            d = vars_[n]
            body = [Attr("description", d["description"]), Attr("type", Raw(d.get("type", "string")))]
            if d.get("sensitive"):
                body.append(Attr("sensitive", True))
            if "default" in d:
                body.append(Attr("default", d["default"]))
            vb.append(Block("variable", (n,), body))
        return vb

    def _render_module(self, m: Module) -> dict[str, str]:
        out = {}
        byfile = defaultdict(list)
        for b in m.blocks:
            byfile[b.file].append(b)
        hdr = (f"Generated by {GENERATOR} ({self.mode}) from inventory "
               f"{self.scan.get('content_sha256') or self.scan.get('scan_id')}.",
               "Do not edit by hand: regenerate from the inventory.")
        for f in sorted(byfile, key=lambda x: (FILE_ORDER.index(x) if x in FILE_ORDER else 99, x)):
            bl = sorted(byfile[f], key=lambda b: (b.kind != "data", b.tf_type, b.name))
            out[f"{m.path}/{f}.tf"] = render_file([self._resource_block(b) for b in bl], hdr)
        out[f"{m.path}/versions.tf"] = render_file([Block("terraform", (), [Block("required_providers", (), [
            Attr("aws", {"source": "hashicorp/aws"})])])], hdr)
        if m.vars:
            out[f"{m.path}/variables.tf"] = render_file(self._var_blocks(m.vars), hdr)
        if m.outputs:
            out[f"{m.path}/outputs.tf"] = render_file(
                [Block("output", (n,), [Attr("value", Raw(m.outputs[n]) if isinstance(m.outputs[n], str) else m.outputs[n])])
                 for n in sorted(m.outputs)], hdr)
        imps, noimp, inplace = [], [], []
        for b in sorted((b for b in m.blocks if b.kind == "resource"), key=lambda b: b.address):
            ib = self.import_block(b)
            if ib is not None:
                imps.append(ib)
            elif self.mode != "clone":
                (inplace if b.no_import else noimp).append(b.address)
        if self.mode == "clone":
            ih = hdr + ("Clone mode: nothing is imported (except objects AWS creates with a fixed id); every other "
                        "resource is created in the new organization.",)
        elif self.mode == "restore":
            ih = hdr + (("Restore: import ids come from the CURRENT scan.",) +
                        ((("CREATED (gone since the GOOD scan):",) + tuple("  + " + a for a in noimp)) if noimp else ())
                        + ((("Applied in place, no import exists:",) + tuple("  ~ " + a for a in inplace))
                           if inplace else ()))
        else:
            ih = hdr + (("Import blocks (Terraform >= 1.12 for identity imports; validated offline for syntax only).",)
                        + ((("Resources WITHOUT an import id (they would be created; see gap_ledger):",) +
                            tuple("  " + a for a in noimp)) if noimp else ())
                        + ((("Applied in place, no import exists (idempotent update of an existing object):",) +
                            tuple("  ~ " + a for a in inplace)) if inplace else ()))
        out[f"{m.path}/imports.tf"] = render_file(imps, ih)
        return out

    def _provider_alias(self, account, region):
        name = (self.accts.get(account) or {}).get("name") or account
        return f"{slug(name, 30)}_{account}_{slug(region)}"

    def logical(self, acct):
        return slug((self.accts.get(acct) or {}).get("name") or acct, 40)

    def _render_root(self, mods) -> dict[str, str]:
        hdr = (f"Generated by {GENERATOR} ({self.mode}). Root module: one module per account x Region, plus org/.",)
        out = {}
        out["versions.tf"] = render_file([Block("terraform", (), [
            Attr("required_version", ">= 1.12.0"),
            Block("required_providers", (), [Attr("aws", {"source": "hashicorp/aws", "version": AWS_PROVIDER_VERSION})])])], hdr)
        provs, rvars, mblocks = [], {}, []
        pairs = sorted({(m.account, m.region) for m in mods})
        clone = self.mode == "clone"
        mgmt = self.mgmt_account()
        if clone:
            rvars["account_ids"] = {"description": "Account ids of the NEW organization by logical name ("
                                    + ", ".join(sorted(self.logical(a) for a in self.accts)) + "). Stage 1 "
                                    "(-target=module.org) creates the accounts; copy `terraform output account_ids` here.",
                                    "type": "map(string)"}
            rvars["bootstrap_role_name"] = {"description": "Role created in every new member account by "
                                            "Organizations and assumed by the per-account providers.",
                                            "default": "OrganizationAccountAccessRole"}
            rvars["management_role_arn"] = {"description": "Optional role in the new management account; null = "
                                            "use the caller's credentials.", "default": None}
            rvars["partition"] = {"description": "Partition of the new organization.", "default": "aws"}
        for acct, reg in pairs:
            alias = self._provider_alias(acct, reg)
            if not clone:
                rvars[f"assume_role_arn_{acct}"] = {
                    "description": f"Role Terraform assumes in account {acct} "
                                   f"({(self.accts.get(acct) or {}).get('name')}); a read-only role is enough to plan. "
                                   "Never put credentials here."}
                provs.append(Block("provider", ("aws",), [
                    Attr("alias", alias), Attr("region", reg), Attr("allowed_account_ids", [acct]),
                    Block("assume_role", (), [Attr("role_arn", Raw(f"var.assume_role_arn_{acct}"))])]))
            elif acct == mgmt:
                provs.append(Block("provider", ("aws",), [
                    Attr("alias", alias), Attr("region", reg),
                    Block("dynamic", ("assume_role",), [
                        Attr("for_each", Raw("var.management_role_arn == null ? [] : [var.management_role_arn]")),
                        Block("content", (), [Attr("role_arn", Raw("assume_role.value"))])])]))
            else:
                lg = self.logical(acct)
                provs.append(Block("provider", ("aws",), [
                    Attr("alias", alias), Attr("region", reg),
                    Attr("allowed_account_ids", [Raw(f'var.account_ids["{lg}"]')]),
                    Block("assume_role", (), [Attr("role_arn", Tmpl(("arn:", Raw("var.partition"), ":iam::",
                                                                     Raw(f'var.account_ids["{lg}"]'), ":role/",
                                                                     Raw("var.bootstrap_role_name"))))])]))
        out["providers.tf"] = render_file(provs, hdr + (
            ("Clone: the management provider uses the caller (or var.management_role_arn); member providers assume "
             "var.bootstrap_role_name in the NEW accounts.",) if clone else
            ("One aliased provider per account x Region. Credentials come from the caller's environment; only role "
             "ARNs are inputs.",)))
        for m in mods:
            body = [Attr("source", f"./{m.path}"),
                    Attr("providers", {"aws": Raw(f"aws.{self._provider_alias(m.account, m.region)}")})]
            ins = []
            for n in sorted(m.vars):
                d = m.vars[n]
                if d["source"] == "xref":
                    ins.append(Attr(n, Raw(f"module.{d['owner']}.{n}")))
                elif d["source"] == "local":
                    ins.append(Attr(n, Raw(f"local.{n}")))
                else:
                    ins.append(Attr(n, Raw(f"var.{n}")))
                    rv = {k: v for k, v in d.items() if k in ("description", "sensitive", "default", "type")}
                    rvars.setdefault(n, rv)
            mblocks.append(Block("module", (m.label,), body + ins))
        out["main.tf"] = render_file(mblocks, hdr)
        out["variables.tf"] = render_file(self._var_blocks(rvars), hdr)
        if clone and "org" in self.modules:
            out["outputs.tf"] = render_file([Block("output", ("account_ids",), [
                Attr("description", "New account ids by logical name: feed back into var.account_ids for stage 2"),
                Attr("value", Raw("module.org.account_ids"))])], hdr)
        for fname, title in (("external.tf", "External values (placeholder rows: outside the estate), reflected as "
                                             "locals and wired into the modules that use them."),
                             ("unmapped.tf", "Inventory rows with no Terraform mapper yet (reflected, not managed).")):
            ls = [Attr(n, d["value"], lead_comments=tuple(d["comments"])) for n, d in sorted(self.root_locals.items())
                  if d["file"] == fname]
            if ls:
                out[fname] = render_file([Block("locals", (), ls)], hdr + (title,))
        return out

    # ---------------------------------------------------------------- ledger docs
    TIERS = ["full", "full_operator_input", "reflected_read_only", "not_captured", "not_yet_mapped", "partial", "excluded"]

    def _summary(self):
        by_type = defaultdict(lambda: {t: 0 for t in self.TIERS})
        tot = defaultdict(int)
        fid = [e["fidelity"]["ratio"] for e in self.ledger.values() if e.get("fidelity")]
        for e in self.ledger.values():
            t = e["tier"] if e["status"] != "excluded" else "excluded"
            by_type[e["resource_type"]][t] += 1
            tot[t] += 1
        return {"inventory_resources": len(self.ledger), "totals": dict(sorted(tot.items())),
                "by_type": {k: by_type[k] for k in sorted(by_type)},
                "secrets": len(self.secret_names), "schema_findings": len(self.schema_findings),
                "modules": len(self.modules), "mode": self.mode,
                "fidelity": {"resources": len(fid), "min": min(fid) if fid else None,
                             "exact_100": sum(1 for x in fid if x == 1.0)},
                "unreflected": sorted(u for u, e in self.ledger.items() if not e.get("reflected_by")
                                      and e["status"] != "excluded"),
                "resource_blocks": sum(1 for b in self._all_blocks() if b.kind == "resource"),
                "data_blocks": sum(1 for b in self._all_blocks() if b.kind == "data"),
                "root_locals": len(self.root_locals)}

    def _ledger_doc(self):
        return {"generator": GENERATOR, "aws_provider": AWS_PROVIDER_VERSION, "mode": self.mode,
                "inventory": {"scan_id": self.scan.get("scan_id"), "org_id": self.scan.get("org_id"),
                              "content_sha256": self.scan.get("content_sha256"),
                              "schema_version": self.scan.get("schema_version")},
                "tiers": {"full": "managed as code; every captured setting expressed",
                          "full_operator_input": "managed as code; secret or write-only values (never readable from "
                                                 "AWS) are supplied by the operator through sensitive variables",
                          "reflected_read_only": "reflected as a data source or local: AWS-owned, managed elsewhere "
                                                 "(Identity Center, AWS-managed policies) or outside the estate",
                          "not_yet_mapped": "no mapper for the type yet: reflected as a local only",
                          "not_captured": "a value's read failed (denied, unavailable, error): the resources that "
                                          "need it are not emitted (never with a missing required argument); listed "
                                          "under not_captured",
                          "partial": "managed as code, but some captured settings are not expressed (listed)"},
                "summary": self._summary(), "schema_findings": self.schema_findings,
                "cannot_be_reproduced_by_any_iac": self._irreproducible(),
                "scanner_must_collect": self._scanner_must_collect(),
                "entries": [self.ledger[k] for k in sorted(self.ledger)]}

    def _ledger_md(self):
        s = self._summary()
        L = ["# cloudmap Terraform gap ledger", "",
             f"Inventory scan `{self.scan.get('scan_id')}` (org `{self.scan.get('org_id')}`), "
             f"hashicorp/aws {AWS_PROVIDER_VERSION}, mode `{self.mode}`.", "",
             f"Every inventory resource is reflected in the tree: {s['inventory_resources']} rows -> "
             f"{s['resource_blocks']} resources, {s['data_blocks']} data sources, {s['root_locals']} root locals "
             f"in {s['modules']} modules; {s['secrets']} sensitive variables. Field fidelity: "
             f"{s['fidelity']['exact_100']}/{s['fidelity']['resources']} managed resources 100% exact "
             f"(min {s['fidelity']['min']}).", "", "| Tier | rows |", "|---|---:|"]
        for k, v in s["totals"].items():
            L.append(f"| {k} | {v} |")
        L += ["", "## Per type", "", "| Type | full | full + operator input | reflected read-only | not captured | "
              "not yet mapped | partial |", "|---|---:|---:|---:|---:|---:|---:|"]
        for t, c in s["by_type"].items():
            L.append(f"| `{t}` | {c['full']} | {c['full_operator_input']} | {c['reflected_read_only']} | "
                     f"{c['not_captured']} | {c['not_yet_mapped']} | {c['partial']} |")
        L += ["", "## Cannot be reproduced by any IaC", ""]
        for x in self._irreproducible():
            L.append(f"- **{x['resource_type']}** ({x['class']}): {x['reason']}" +
                     (f" — {len(x['uids'])} rows: " + ", ".join(f"`{u}`" for u in x["uids"][:4]) +
                      (" ..." if len(x["uids"]) > 4 else "") if x["uids"] else ""))
        L += ["", "## Scanner must collect", ""]
        for x in self._scanner_must_collect():
            L.append(f"- {x['setting']} ({x['account_id']} {x['region']}) -> {x['terraform']}: {x['note']}")
        if self.schema_findings:
            L += ["", "## Schema findings (dropped arguments)", ""]
            for f in self.schema_findings:
                L.append(f"- `{f['module']}` `{f['address']}`.{f['argument']}: {f['problem']}")
        for tier in self.TIERS:
            rows = [self.ledger[k] for k in sorted(self.ledger) if self.ledger[k]["tier"] == tier]
            if not rows:
                continue
            L += ["", f"## {tier} ({len(rows)})", ""]
            for e in rows:
                L.append(f"- `{e['uid']}`")
                rb = e.get("reflected_by") or []
                if rb:
                    L.append("  - reflected by: " + ", ".join(f"`{x['file']}` `{x['address']}`" for x in rb[:6]) +
                             (f" (+{len(rb) - 6} more)" if len(rb) > 6 else ""))
                if e["reason"]:
                    L.append(f"  - reason: {e['reason']}")
                if e.get("fidelity"):
                    f = e["fidelity"]
                    L.append(f"  - fidelity: {f['exact']}/{f['settable']} settable fields exact ({f['ratio']})")
                    for x in f["non_exact"]:
                        if x["class"] != "read_only":
                            L.append(f"    - {x['class']} `{x['field']}`: {x['reason']}")
                for mi in e["missing"]:
                    L.append(f"  - missing `{mi['pointer']}` ({mi['gap_class']}): {mi['reason']}")
                for nc in e.get("not_captured") or []:
                    L.append(f"  - not captured `{nc['pointer']}`: {nc['reason']}")
                for oi in e.get("operator_inputs") or []:
                    L.append(f"  - operator input `var.{oi['variable']}`: {oi['note']}")
                for rd in e["redactions"]:
                    L.append(f"  - redacted `{rd['pointer']}`: " +
                             (f"sensitive variable `{rd['variable']}`" if rd["variable"] else rd["disposition"]))
        return "\n".join(L) + "\n"

    def _readme(self, mods):
        s = self._summary()
        noimp = sorted(f"{self.modules[b.module].path}:{b.address}" for b in self._all_blocks()
                       if b.kind == "resource" and b.import_id is None and b.import_identity is None
                       and not b.no_import) if self.mode != "clone" else []
        inplace = [b for b in self._all_blocks() if b.kind == "resource" and b.no_import]
        mode_txt = {
            "repro": "Same organization, adopt as-is with every captured value written explicitly (defaults "
                     "included), so behaviour never depends on provider defaults. Import blocks adopt existing objects.",
            "codify": "Same organization, adopt as-is; provider defaults are omitted for a shorter diff.",
            "clone": "NEW organization: nothing is imported, everything is created. Account ids, emails, the org root "
                     "and OU ids, ARNs that embed account ids and globally unique names are inputs or references.",
            "restore": "Same organization, revert to the GOOD scan: configuration from GOOD, import ids from CURRENT "
                       "(see restore_diff.md).",
        }[self.mode]
        L = [f"# cloudmap generated Terraform ({self.mode})", "",
             f"Generated by `{GENERATOR}` from inventory scan `{self.scan.get('scan_id')}` "
             f"(org `{self.scan.get('org_id')}`). The generator read the sealed inventory only; it never called AWS.", "",
             mode_txt, "", "## Layout", "",
             "- `versions.tf`, `providers.tf`, `variables.tf`, `main.tf`: the root module. One aliased `aws` provider per "
             "account x Region (no credentials in code).",
             "- `external.tf`: locals for objects outside the estate (external accounts, service principals, IPs), "
             "wired into the modules whose policies or records use them. `unmapped.tf`: rows with no mapper yet.",
             "- `org/`: the organization, OUs, accounts, policies and attachments, delegated administrators.",
             "- `<account>-<id>/<region>/`: one child module per account and Region (`network.tf`, `compute.tf`, "
             "`data.tf`, `iam.tf`, `security.tf`, `dns.tf`, `settings.tf`, `imports.tf`). Global types live in the "
             "account's home Region module.",
             "- `components/`: copy-paste units. `components/<kind>-<name>/` are standalone modules (VPC, app stack, "
             "bucket, account baseline); `components/snippets/` holds one self-contained file per resource; "
             "`components/index.json` maps every inventory uid to its component, snippet and address.",
             "- Cross-account and cross-Region references are module variables wired at the root from the owner "
             "module's outputs (`x_*`).",
             "- Every redacted or write-only value is a `sensitive` variable with `ignore_changes` on the argument.",
             "- `gap_ledger.json` / `gap_ledger.md`: every inventory row with its tier, the file and address that "
             "reflect it, per-field fidelity, what cannot be reproduced by any IaC and what the scanner must collect.",
             ""]
        if self.mode == "clone":
            L += ["## Build the duplicate (two stages)", "", "```sh",
                  "terraform init -backend=false",
                  "terraform apply -target=module.org     # stage 1: organization, OUs, accounts, SCPs (management credentials)",
                  "terraform output -json account_ids     # -> var.account_ids",
                  "terraform apply                        # stage 2: per-account providers assume var.bootstrap_role_name",
                  "```", ""]
        else:
            L += ["## Review, init and plan", "", "```sh",
                  "terraform init -backend=false   # with a CLI config pointing at a provider filesystem mirror",
                  "terraform validate && terraform fmt -check -recursive",
                  "terraform plan                  # import blocks show as 'will be imported'",
                  "```", "",
                  "Import blocks were validated offline for syntax only. " + (
                      f"All {s['resource_blocks']} resource blocks have an import block or apply in place "
                      f"({len(inplace)} idempotent in-place updates with no import, e.g. GuardDuty features)."
                      if not noimp else
                      f"{len(noimp)} resource blocks have no import id (they would be created): " +
                      ", ".join(f"`{a}`" for a in noimp[:10]) + (" ..." if len(noimp) > 10 else "")), ""]
        L += [f"Summary: {s['inventory_resources']} inventory rows, {s['resource_blocks']} resources, "
              f"{s['data_blocks']} data sources, {s['root_locals']} root locals, {s['modules']} modules, tiers "
              f"{json.dumps(s['totals'], sort_keys=True)}.", ""]
        return "\n".join(L)


def _find_markers(obj, base):
    if isinstance(obj, dict):
        for k in sorted(obj):
            yield from _find_markers(obj[k], f"{base}/{k.replace('~', '~0').replace('/', '~1')}")
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            yield from _find_markers(v, f"{base}/{i}")
    elif isinstance(obj, str) and parse_marker(obj):
        yield base, obj


def write_tree(files: dict[str, str], out: str):
    out = os.path.abspath(out)
    if os.path.isdir(out) and os.listdir(out):
        if not os.path.exists(os.path.join(out, "gap_ledger.json")) and set(os.listdir(out)) - {".terraform", ".terraform.lock.hcl"}:
            sys.exit(f"refusing to overwrite {out}: not a tfgen output directory")
        for e in os.listdir(out):
            if e in (".terraform", ".terraform.lock.hcl"):
                continue  # keep an offline init between runs
            p = os.path.join(out, e)
            shutil.rmtree(p) if os.path.isdir(p) else os.remove(p)
    for rel in sorted(files):
        p = os.path.join(out, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w", encoding="utf-8", newline="\n") as f:
            f.write(files[rel])


def validate(out: str) -> dict:
    res = {}
    for name, args in (("init", ["init", "-backend=false", "-input=false", "-no-color"]),
                       ("validate", ["validate", "-no-color"]),
                       ("fmt", ["fmt", "-check", "-recursive", "-no-color"])):
        p = subprocess.run([TFENV, TERRAFORM] + args, cwd=out, capture_output=True, text=True)
        res[name] = {"rc": p.returncode, "out": (p.stdout + p.stderr).strip()}
        if p.returncode != 0 and name != "fmt":
            break
    return res


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--inventory", default=os.path.join(POC, "inventory", "sample.cmap.sqlite"))
    ap.add_argument("-o", "--out", default=os.path.join(POC, "out", "terraform"))
    ap.add_argument("--accounts")
    ap.add_argument("--regions")
    ap.add_argument("--mode", choices=["repro", "codify", "clone", "restore"], default="repro")
    ap.add_argument("--good", help="restore: the known-good inventory (configuration source)")
    ap.add_argument("--current", help="restore: the current inventory (import ids, drift)")
    ap.add_argument("--no-components", action="store_true", help="skip components/ (copy-paste units)")
    ap.add_argument("--validate", action="store_true", help="run terraform init (mirror only), validate, fmt -check")
    a = ap.parse_args(argv)
    accts = a.accounts.split(",") if a.accounts else None
    regs = a.regions.split(",") if a.regions else None
    if a.mode == "restore":
        if not (a.good and a.current):
            ap.error("--mode restore needs --good and --current")
        import restore
        gc = Generator(open_inventory(a.current), accts, regs, "repro")
        gc.components = False
        gc.run()
        g = Generator(open_inventory(a.good), accts, regs, "restore")
        g.components = not a.no_components
        g.run()
        diff = restore.plan_restore(g, gc)
        files = g.render()
        files.update(restore.render_restore(g, gc, diff))
    else:
        inv = open_inventory(a.inventory)
        g = Generator(inv, accts, regs, a.mode)
        g.components = not a.no_components
        g.run()
        files = g.render()
    write_tree(files, a.out)
    s = g._summary()
    print(json.dumps({"out": a.out, "files": len(files), "totals": s["totals"], "resource_blocks": s["resource_blocks"],
                      "modules": s["modules"], "secrets": s["secrets"], "schema_findings": g.schema_findings},
                     indent=1))
    if a.validate:
        r = validate(a.out)
        for k, v in r.items():
            print(f"== terraform {k}: rc={v['rc']}\n{v['out'][-3000:]}")
        return 0 if all(v["rc"] == 0 for v in r.values()) else 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
