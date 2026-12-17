"""Review experiments: corrected semantics for recon tier 0a (offline, stdlib only)."""
from __future__ import annotations
import ipaddress, re

# 1. Strict address parsing (EC2/IAM forms only) -------------------------------------
_V4 = r"\d{1,3}(?:\.\d{1,3}){3}"
_CIDR = re.compile(rf"^(?:{_V4}|[0-9A-Fa-f:.]+)(?:/\d{{1,3}})?$")
def parse_net_strict(text: str):
    if not isinstance(text, str) or len(text) > 64 or text != text.strip():
        raise ValueError("not an EC2/IAM address form")
    if not _CIDR.match(text):            # rejects '%zone', netmask/hostmask forms, unicode digits
        raise ValueError("not an EC2/IAM address form")
    addr, _, plen = text.partition("/")
    if plen and "." in plen:
        raise ValueError("netmask/hostmask notation")
    net = ipaddress.ip_network(text, strict=False)
    mapped = net.version == 6 and net.network_address.ipv4_mapped is not None
    if mapped and net.prefixlen == 128:  # fold single mapped addresses only
        net = ipaddress.ip_network(f"{net.network_address.ipv4_mapped}/32")
    return net, mapped

# 2. Route 53 names: split on unescaped dots, then decode per label ---------------------
_ESC = re.compile(r"\\([0-7]{3})")
def r53_labels(name: str) -> tuple[str, ...]:
    labels, cur, i = [], [], 0
    while i < len(name):
        c = name[i]
        if c == "\\" and i + 3 < len(name) + 0 and re.match(r"[0-7]{3}", name[i+1:i+4]):
            cur.append(chr(int(name[i+1:i+4], 8))); i += 4; continue
        if c == ".":
            labels.append("".join(cur)); cur = []; i += 1; continue
        cur.append(c); i += 1
    if cur:
        labels.append("".join(cur))
    return tuple(l.lower() for l in labels if l != "" or False)
def r53_presentation(labels) -> str:
    return ".".join(l.replace("\\", "\\\\").replace(".", "\\.") for l in labels)

# 3. AWS names: add NLB, bare S3 endpoints, EC2 IP-encoded public names ---------------
REGION = r"(?P<region>[a-z]{2,4}(?:-[a-z]+)+-\d+)"   # covers us-gov-*, eusc-de-east-1; catalog supplies per-partition regexes
SUFFIX = r"amazonaws\.com(?:\.cn)?"
S3_ENDPOINT = re.compile(rf"^(?:(?P<key>.+)\.)?(?:s3|s3-website|s3-external-1)(?:[-.](?:dualstack\.)?{REGION})?\.{SUFFIX}$")
S3_WEBSITE  = re.compile(rf"^(?:(?P<key>.+)\.)?s3-website[-.]{REGION}\.{SUFFIX}$")
NLB = re.compile(rf"^(?:[a-z0-9-]+\.)?(?P<key>[a-z0-9-]+)\.elb\.{REGION}\.{SUFFIX}$")
ALB = re.compile(rf"^(?:dualstack\.)?(?P<key>[a-z0-9-]+)\.{REGION}\.elb\.{SUFFIX}$")
EC2_V4 = re.compile(rf"^ec2-(?P<a>\d{{1,3}})-(?P<b>\d{{1,3}})-(?P<c>\d{{1,3}})-(?P<d>\d{{1,3}})\.(?:compute-1|{REGION}\.compute)\.{SUFFIX}$")
def classify_target(host: str):
    for name, rx in (("s3-website", S3_WEBSITE), ("s3", S3_ENDPOINT), ("nlb", NLB), ("alb", ALB)):
        m = rx.match(host)
        if m:
            return name, m.groupdict().get("key")
    m = EC2_V4.match(host)
    if m:
        return "ec2-ip-name", ".".join(m.group(x) for x in "abcd")
    return None, None

def effective_bucket(record_name: str, mechanism: str, target_key: str | None) -> str:
    """S3 resolves the bucket from the Host header: for DNS CNAME/alias that is the record name;
    for a CloudFront origin it is the bucket label in the origin domain."""
    return record_name if mechanism == "dns" else (target_key or "")

# 4. Delegation: exploitable NS = parent NS not in any child delegation set -----------
AWSDNS = re.compile(r"^ns-\d+\.awsdns-\d+\.(?:com|net|org|co\.uk)$")
def delegation_verdict(parent_ns: set[str], child_sets: list[set[str]], reusable: list[set[str]], closer_zone: bool):
    if closer_zone:
        return "skips_level", [4], sorted(parent_ns)
    union = set().union(*child_sets) if child_sets else set()
    dangling = sorted(n for n in parent_ns - union)
    if child_sets and not dangling:
        return ("ok" if any(parent_ns == s for s in child_sets) else "subset_of_child_set"), [], []
    if not all(AWSDNS.match(n) for n in dangling):
        return "external_provider", [], dangling
    if not child_sets:
        if any(set(dangling) <= s for s in reusable):
            return "reusable_set_without_zone", [3], dangling
        return "no_zone_route53", [1, 2, 5], dangling
    return "parent_ns_not_child_set", [1, 2, 5], dangling

# 5. Position matrix for IP, account and org keys --------------------------------------
NEG = ("Not", "StringNot", "ArnNot")
def position(effect: str, operator: str) -> str:
    op = operator.split(":")[-1]                    # strip ForAnyValue:/ForAllValues:
    negated = op.startswith(NEG) and not op.startswith("Null")
    if effect == "Allow":
        return "allow_except" if negated else "permitted"
    return "allowlist_via_deny" if negated else "denied"

if __name__ == "__main__":
    ok = True
    def t(name, cond):
        global ok; ok &= bool(cond); print(("PASS " if cond else "FAIL ") + name)
    for bad in ["10.0.0.0/255.255.255.0", "10.0.0.0/0.0.0.255", "fe80::1%eth0", " 10.0.0.1", "１０.0.0.1"]:
        try: parse_net_strict(bad); t(f"reject {bad!r}", False)
        except ValueError: t(f"reject {bad!r}", True)
    n, m = parse_net_strict("::ffff:0:0/96"); t("::ffff:0:0/96 stays IPv6 (no fold to 0.0.0.0/0)", n.version == 6 and m)
    n, m = parse_net_strict("::ffff:1.2.3.4"); t("single mapped address folds to IPv4", str(n) == "1.2.3.4/32")
    t("escaped dot stays inside a label", r53_labels("a\\056b.example.com.") == ("a.b", "example", "com"))
    t("presentation re-escapes the dot", r53_presentation(r53_labels("a\\056b.example.com.")) == "a\\.b.example.com")
    t("wildcard decodes", r53_labels("\\052.preview.example.com.")[0] == "*")
    t("NLB name parsed", classify_target("my-nlb-0123456789abcdef.elb.us-east-2.amazonaws.com")[0] == "nlb")
    t("NLB per-AZ node name parsed", classify_target("us-east-2b.my-nlb-0123456789abcdef.elb.us-east-2.amazonaws.com")[0] == "nlb")
    t("ALB name parsed", classify_target("dualstack.my-alb-123.us-east-1.elb.amazonaws.com")[0] == "alb")
    t("bare regional S3 endpoint", classify_target("s3.us-east-1.amazonaws.com") == ("s3", None))
    t("bare global S3 endpoint", classify_target("s3.amazonaws.com") == ("s3", None))
    t("S3 dash-region website", classify_target("b.s3-website-us-east-1.amazonaws.com") == ("s3-website", "b"))
    t("S3 China partition", classify_target("b.s3.cn-north-1.amazonaws.com.cn") == ("s3", "b"))
    t("EUSC region", classify_target("b.s3.eusc-de-east-1.amazonaws.com") == ("s3", "b"))
    t("EC2 IP name decodes to IPv4", classify_target("ec2-52-1-2-3.compute-1.amazonaws.com") == ("ec2-ip-name", "52.1.2.3"))
    t("EC2 IP name (region form)", classify_target("ec2-52-54-55-66.ap-southeast-2.compute.amazonaws.com") == ("ec2-ip-name", "52.54.55.66"))
    t("S3 Host rule: CNAME uses record name", effective_bucket("cdn.example.com", "dns", "mybucket") == "cdn.example.com")
    t("S3 Host rule: CloudFront origin uses origin label", effective_bucket("d1.cloudfront.net", "cloudfront_origin", "mybucket") == "mybucket")
    A = {"ns-1.awsdns-01.com", "ns-2.awsdns-02.net", "ns-3.awsdns-03.org", "ns-4.awsdns-04.co.uk"}
    t("parent equals child set -> ok", delegation_verdict(A, [A], [], False)[0] == "ok")
    t("parent subset of child set -> no finding", delegation_verdict(set(list(sorted(A))[:2]), [A], [], False)[0] == "subset_of_child_set")
    B = {"ns-9.awsdns-09.com", "ns-2.awsdns-02.net"}
    v = delegation_verdict(B, [A], [], False)
    t("partial overlap -> dangling NS listed", v[0] == "parent_ns_not_child_set" and v[2] == ["ns-9.awsdns-09.com"])
    t("no child, reusable set -> scenario 3", delegation_verdict(A, [], [A], False)[1] == [3])
    t("no child -> scenarios 1/2/5 (hold may apply)", delegation_verdict(A, [], [], False)[1] == [1, 2, 5])
    t("Deny+StringEquals aws:ResourceAccount is a deny list", position("Deny", "StringEquals") == "denied")
    t("Deny+StringNotEquals is an allowlist", position("Deny", "StringNotEquals") == "allowlist_via_deny")
    t("ForAnyValue prefix stripped", position("Deny", "ForAnyValue:StringNotEquals") == "allowlist_via_deny")
    t("Allow+NotIpAddressIfExists is allow_except", position("Allow", "NotIpAddressIfExists") == "allow_except")
    print("ALL PASS" if ok else "SOME FAILED")
