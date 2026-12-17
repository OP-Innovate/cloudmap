"""Policy edges: every policy document a Tier A resource carries is parsed.

- trust policies (IAM role AssumeRolePolicyDocument)         -> can_assume  (principal -> role, with conditions)
- identity policies (role inline RolePolicyList)             -> data_access (role -> data store), can_pass_role
- resource policies (S3 bucket policy, KMS key policy)       -> grants_access (principal -> resource),
                                                                perimeter_allows (network source -> resource)
- snapshot sharing (EBS / RDS, Sharing in configuration)      -> grants_access (account -> snapshot; outside accounts get a placeholder)
- VPC endpoint policies                                       -> grants_access when they name a principal
- instance profile / role plumbing                            -> uses_profile, has_role
- data plumbing named in configuration                        -> encrypted_by, delivers_to
SCP / RCP attachment edges are emitted by stitch.py (policy_attached); their content needs no edge.
"""
from __future__ import annotations

import ipaddress

from ._common import (as_list, cfg, edge, find, iter_principals, policy_doc, principal_node, statements, supp,
                      supp_ptr)

ROLE, BUCKET, KEY = "AWS::IAM::Role", "AWS::S3::Bucket", "AWS::KMS::Key"
DATA_SERVICES = {"s3": BUCKET, "kms": KEY, "dynamodb": "AWS::DynamoDB::Table",
                 "secretsmanager": "AWS::SecretsManager::Secret", "sqs": "AWS::SQS::Queue", "sns": "AWS::SNS::Topic"}


def _actions(st):
    return as_list(st.get("Action"))


def _assume_action(st):
    acts = [a for a in _actions(st) if isinstance(a, str) and (a.lower().startswith("sts:assumerole") or a in ("*", "sts:*"))]
    return acts


def _cond_keys(cond):
    out = {}
    for op, kv in (cond or {}).items():
        for k, v in (kv or {}).items():
            out[k.lower()] = (op, v)
    return out


class PolicyExtractor:
    name = "policy"

    def extract(self, index):
        out = []
        for fn in (self._trust, self._identity, self._resource_policies, self._snapshots, self._profiles, self._plumbing):
            out.extend(fn(index))
        return out

    # ---------------------------------------------------------- trust
    def _trust(self, ix):
        for r in ix.by_type(ROLE):
            doc = policy_doc(cfg(r).get("AssumeRolePolicyDocument"))
            for i, st in enumerate(statements(doc)):
                if st.get("Effect") != "Allow" or "Principal" not in st:
                    continue
                acts = _assume_action(st)
                if not acts:
                    continue
                cond = st.get("Condition") or {}
                ck = _cond_keys(cond)
                for kind, val, suffix in iter_principals(st["Principal"]):
                    uid, ph, info = principal_node(ix, kind, val, r.account)
                    if uid is None or uid == r.uid:
                        continue
                    props = {"action": acts[0] if len(acts) == 1 else acts, "conditions": cond}
                    if kind == "AWS":
                        props["external_id"] = "sts:externalid" in ck
                    if kind == "Federated":
                        oidc_aud = [k for k in ck if k.endswith(":aud") and not k.startswith("saml:")]
                        if oidc_aud:
                            host = oidc_aud[0][:-4]
                            if f"{host}:sub" not in ck:
                                props["missing_conditions"] = [f"{host}:sub"]
                                props["audience_only"] = True
                    yield edge(uid, "can_assume", r.uid,
                               [("dst", r.uid, f"/configuration/AssumeRolePolicyDocument/Statement/{i}/Principal{suffix}")],
                               props, dst_class=None, certainty="conditional" if cond else "definite")

    # ---------------------------------------------------------- identity (inline) policies
    def _identity(self, ix):
        roles_by_acct: dict = {}
        for r in ix.by_type(ROLE):
            roles_by_acct.setdefault(r.account, []).append(r)
        for r in ix.by_type(ROLE):
            data: dict = {}
            for pi, pol in enumerate(cfg(r).get("RolePolicyList") or []):
                doc = policy_doc(pol.get("PolicyDocument"))
                for si, st in enumerate(statements(doc)):
                    if st.get("Effect") != "Allow":
                        continue
                    base = f"/RolePolicyList/{pi}/PolicyDocument/Statement/{si}/Resource"
                    acts = [a for a in _actions(st) if isinstance(a, str)]
                    if any(a.lower() in ("iam:passrole", "iam:*", "*") for a in acts):
                        for res_ in as_list(st.get("Resource")):
                            for tgt in self._passable(ix, roles_by_acct.get(r.account, []), res_):
                                if tgt.uid != r.uid:
                                    yield edge(r.uid, "can_pass_role", tgt.uid, base, {"resource": res_})
                    for res_ in as_list(st.get("Resource")):
                        t = self._data_target(ix, res_)
                        if t is None:
                            continue
                        svc = t.type
                        mine = sorted({a for a in acts if a.split(":")[0].lower() in
                                       [k for k, v in DATA_SERVICES.items() if v == svc] or a == "*"})
                        if not mine:
                            continue
                        ent = data.setdefault(t.uid, {"ptr": base, "actions": set()})
                        ent["actions"] |= set(mine)
            for tu, ent in data.items():
                yield edge(r.uid, "data_access", tu, ent["ptr"], {"actions": sorted(ent["actions"])})

    @staticmethod
    def _passable(ix, roles, res_):
        """Roles in the account an iam:PassRole statement covers that can be handed to a service (trust has a
        Service principal). '*' covers all of them."""
        out = []
        for t in roles:
            doc = policy_doc(cfg(t).get("AssumeRolePolicyDocument"))
            svc = any(isinstance(st.get("Principal"), dict) and "Service" in st["Principal"] for st in statements(doc))
            if not svc:
                continue
            if res_ == "*" or res_ == t.arn or (isinstance(res_, str) and res_.endswith("*") and (t.arn or "").startswith(res_[:-1])):
                out.append(t)
        return out

    @staticmethod
    def _data_target(ix, res_):
        if not isinstance(res_, str) or not res_.startswith("arn:"):
            return None
        parts = res_.split(":", 5)
        if len(parts) < 6:
            return None
        svc = parts[2]
        if svc == "s3":
            bucket = parts[5].split("/", 1)[0]
            if "*" in bucket or "?" in bucket or not bucket:
                return None
            return ix.by_arn(f"arn:{parts[1]}:s3:::{bucket}")
        if "*" in res_:
            return None
        r = ix.by_arn(res_)
        return r if r is not None and r.type in DATA_SERVICES.values() else None

    # ---------------------------------------------------------- resource policies
    def _resource_docs(self, ix):
        for b in ix.by_type(BUCKET):
            v = supp(b, "s3:GetBucketPolicy") or {}
            d = policy_doc(v.get("Policy"))
            if d:
                yield b, d, supp_ptr("s3:GetBucketPolicy", "/Policy"), "bucket_policy"
        for k in ix.by_type(KEY):
            v = supp(k, "kms:GetKeyPolicy") or {}
            d = policy_doc(v.get("Policy"))
            if d:
                yield k, d, supp_ptr("kms:GetKeyPolicy", "/Policy"), "key_policy"
        for e in ix.by_type("AWS::EC2::VPCEndpoint"):
            d = policy_doc(cfg(e).get("PolicyDocument"))
            if d:
                yield e, d, "/configuration/PolicyDocument", "endpoint_policy"

    def _resource_policies(self, ix):
        for r, doc, ptr, via in self._resource_docs(ix):
            sts = statements(doc)
            denies = [st for st in sts if st.get("Effect") == "Deny"]
            for st in sts:
                if st.get("Effect") != "Allow" or "Principal" not in st:
                    continue
                for kind, val, _suffix in iter_principals(st["Principal"]):
                    if kind != "AWS":
                        continue
                    uid, ph, info = principal_node(ix, kind, val, r.account)
                    if uid is None:
                        continue
                    acts = [a for a in _actions(st) if isinstance(a, str)]
                    props = {"via": via, "sid": st.get("Sid"), "actions": acts}
                    if st.get("Condition"):
                        props["conditions"] = st["Condition"]
                    blockers = [d for d in denies if self._overlap(acts, _actions(d))]
                    if blockers:
                        props["constrained_by"] = [d.get("Sid") or f"deny#{sts.index(d)}" for d in blockers]
                        reqs = []
                        for d in blockers:
                            ck = _cond_keys(d.get("Condition"))
                            if "aws:sourcevpce" in ck:
                                reqs.append("SourceVpce " + " ".join(as_list(ck["aws:sourcevpce"][1])))
                            if "aws:sourceip" in ck:
                                reqs.append("SourceIp " + " ".join(x.split("/")[0] if x.endswith("/32") else x
                                                                   for x in as_list(ck["aws:sourceip"][1])))
                            if "aws:sourcevpc" in ck:
                                reqs.append("SourceVpc " + " ".join(as_list(ck["aws:sourcevpc"][1])))
                        props["satisfiable"] = ("dormant: perimeter requires " + " or ".join(reqs)) if reqs else "constrained"
                    yield edge(uid, "grants_access", r.uid, [("dst", r.uid, ptr)], props,
                               certainty="conditional" if blockers or st.get("Condition") else "definite")
            for d in denies:
                yield from self._perimeter(ix, r, d, ptr)

    def _snapshots(self, ix):
        for t in ("AWS::EC2::Snapshot", "AWS::RDS::DBSnapshot", "AWS::RDS::DBClusterSnapshot"):
            for r in ix.by_type(t):
                for acct in (cfg(r).get("Sharing") or {}).get("Accounts") or []:
                    uid, _ph, _info = principal_node(ix, "AWS", acct, r.account)
                    if uid is not None:
                        yield edge(uid, "grants_access", r.uid, [("dst", r.uid, "/configuration/Sharing")],
                                   {"via": "snapshot_sharing", "actions": ["restore"]})

    @staticmethod
    def _overlap(a1, a2):
        def m(x, y):
            x, y = x.lower(), y.lower()
            return x == y or y == "*" or x == "*" or (y.endswith("*") and x.startswith(y[:-1])) or (x.endswith("*") and y.startswith(x[:-1]))
        return any(m(x, y) for x in a1 for y in as_list(a2) if isinstance(y, str))

    def _perimeter(self, ix, r, st, ptr):
        ck = _cond_keys(st.get("Condition"))
        sid = st.get("Sid")
        if "aws:sourcevpce" in ck and ck["aws:sourcevpce"][0].lower().startswith("stringnotequals"):
            for v in as_list(ck["aws:sourcevpce"][1]):
                e = find(ix, "AWS::EC2::VPCEndpoint", v)
                if e:
                    yield edge(e.uid, "perimeter_allows", r.uid, [("dst", r.uid, ptr)], {"condition_key": "aws:SourceVpce", "sid": sid})
        if "aws:sourcevpc" in ck and ck["aws:sourcevpc"][0].lower().startswith("stringnotequals"):
            for v in as_list(ck["aws:sourcevpc"][1]):
                e = find(ix, "AWS::EC2::VPC", v)
                if e:
                    yield edge(e.uid, "perimeter_allows", r.uid, [("dst", r.uid, ptr)], {"condition_key": "aws:SourceVpc", "sid": sid})
        if "aws:sourceip" in ck and ck["aws:sourceip"][0].lower().startswith("notipaddress"):
            for v in as_list(ck["aws:sourceip"][1]):
                try:
                    net = ipaddress.ip_network(v, strict=False)
                except ValueError:
                    continue
                for owner in self._ip_owners(ix, net):
                    yield edge(owner.uid, "perimeter_allows", r.uid, [("dst", r.uid, ptr)],
                               {"condition_key": "aws:SourceIp", "value": v, "sid": sid})

    @staticmethod
    def _ip_owners(ix, net):
        """The egress device that owns a public address: NAT gateway first (it is what traffic leaves through),
        else the instance, else the bare EIP."""
        def inside(ip):
            try:
                return ip and ipaddress.ip_address(ip) in net
            except ValueError:
                return False
        nats = [n for n in ix.by_type("AWS::EC2::NatGateway")
                if any(inside(a.get("PublicIp")) for a in cfg(n).get("NatGatewayAddresses") or [])]
        if nats:
            return nats
        insts = [i for i in ix.by_type("AWS::EC2::Instance") if inside(cfg(i).get("PublicIpAddress"))]
        if insts:
            return insts
        return [e for e in ix.by_type("AWS::EC2::EIP") if inside(cfg(e).get("PublicIp"))]

    # ---------------------------------------------------------- instance profiles
    def _profiles(self, ix):
        for r in ix.by_type("AWS::EC2::Instance"):
            a = (cfg(r).get("IamInstanceProfile") or {}).get("Arn")
            p = ix.by_arn(a) if a else None
            if p:
                yield edge(r.uid, "uses_profile", p.uid, "/IamInstanceProfile/Arn")
        for p in ix.by_type("AWS::IAM::InstanceProfile"):
            for i, ro in enumerate(cfg(p).get("Roles") or []):
                t = ix.by_arn(ro.get("Arn")) if ro.get("Arn") else None
                if t:
                    yield edge(p.uid, "has_role", t.uid, f"/Roles/{i}/Arn")

    # ---------------------------------------------------------- data plumbing
    def _key(self, ix, ref, account, region):
        if not ref:
            return None
        r = ix.by_arn(ref)
        if r is not None and r.type == KEY:
            return r
        kid = ref.rsplit("key/", 1)[-1] if "key/" in ref else ref
        r = find(ix, KEY, kid, account, region)
        if r:
            return r
        alias = ref.split(":", 5)[-1] if ref.startswith("arn:") else ref
        if alias.startswith("alias/"):
            for k in ix.by_type(KEY):
                if (supp(k, "kms:ListAliases") or {}).get("AliasName") == alias and k.account == account:
                    return k
        return None

    def _plumbing(self, ix):
        for b in ix.by_type(BUCKET):
            role = "s3:GetBucketEncryption"
            for i, rule in enumerate(((supp(b, role) or {}).get("ServerSideEncryptionConfiguration") or {}).get("Rules") or []):
                ref = (rule.get("ApplyServerSideEncryptionByDefault") or {}).get("KMSMasterKeyID")
                k = self._key(ix, ref, b.account, b.region)
                if k:
                    yield edge(b.uid, "encrypted_by", k.uid,
                               [("src", b.uid, supp_ptr(role, f"/ServerSideEncryptionConfiguration/Rules/{i}/ApplyServerSideEncryptionByDefault/KMSMasterKeyID"))])
        for t in ix.by_type("AWS::CloudTrail::Trail"):
            c = cfg(t)
            bk = c.get("S3BucketName")
            b = ix.by_arn(f"arn:aws:s3:::{bk}") if bk else None
            if b:
                yield edge(t.uid, "delivers_to", b.uid, "/S3BucketName")
            k = self._key(ix, c.get("KmsKeyId"), t.account, t.region)
            if k:
                yield edge(t.uid, "encrypted_by", k.uid, "/KmsKeyId")
        for d in ix.by_type("AWS::RDS::DBInstance"):
            k = self._key(ix, cfg(d).get("KmsKeyId"), d.account, d.region)
            if k:
                yield edge(d.uid, "encrypted_by", k.uid, "/KmsKeyId")


EXTRACTORS = [PolicyExtractor()]
