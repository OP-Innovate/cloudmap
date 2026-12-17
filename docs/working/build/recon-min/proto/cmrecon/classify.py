"""Precedence classifier (prototype of cloudmap/map/recon/classify.py).

Order (lower rank wins): ours 0 > declared (cloudmap.toml) 1 > catalog 2 >
provider range 3 > special-purpose 4 > unidentified 5. Inside one rank the most
specific match wins (service attribution, then longest prefix), then a stable
lexical key, so results never depend on input order.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from .ipspace import IntervalIndex, Net
from .names import canon_host, is_subdomain, parse_aws_name

RANK = {"ours": 0, "declared": 1, "catalog": 2, "provider": 3, "special": 4, "unidentified": 5}


@dataclass(frozen=True)
class Label:
    cls: str
    label: str
    tenancy: str = "n/a"         # rentable | multi_tenant | provider | single | private | n/a
    provider: str = ""
    service: str = ""
    region: str = ""
    specificity: int = 0
    prefixlen: int = 0
    source_ref: str = ""
    dataset_id: str = ""
    strength: str = "definitive"  # definitive | declared | documented | community_claimed | heuristic

    def key(self):
        return (RANK[self.cls], -self.specificity, -self.prefixlen, self.label, self.source_ref,
                self.dataset_id, self.tenancy)


UNIDENTIFIED = Label("unidentified", "unidentified", strength="heuristic")


@dataclass
class Composition:
    parts: list[tuple[Label, int]] = field(default_factory=list)   # (label, address count)

    @property
    def total(self) -> int:
        return sum(n for _, n in self.parts)

    def count(self, pred) -> int:
        return sum(n for lab, n in self.parts if pred(lab))

    def headline(self) -> Label:
        if len(self.parts) == 1:
            return self.parts[0][0]
        top = max(self.parts, key=lambda p: (p[1], -RANK[p[0].cls]))[0]
        return Label("unidentified" if top.cls == "unidentified" else top.cls,
                     f"mixed ({len(self.parts)} classes)", top.tenancy)


class Classifier:
    def __init__(self) -> None:
        self.ip = IntervalIndex()
        self.labels: list[Label] = []
        self.accounts: dict[str, Label] = {}
        self.account_layers: dict[str, list[Label]] = {}
        self.zones_ours: dict[str, str] = {}        # zone name -> zone uid (public zones held)
        self.names_ours: dict[str, str] = {}        # exact hostname -> resource uid
        self.domains_declared: dict[str, str] = {}  # domain -> party/source
        self.special_domains: list[str] = []
        self.aws_private_dns: list[str] = []
        self.conflicts: list[tuple[str, str]] = []

    # -- building ---------------------------------------------------------
    def add_ip(self, net: Net, lab: Label) -> None:
        if lab.prefixlen == 0 and net.prefixlen > 0:
            lab = Label(**{**lab.__dict__, "prefixlen": net.prefixlen})
        self.labels.append(lab)
        self.ip.add_net(net, len(self.labels) - 1)

    def add_account(self, acct: str, lab: Label) -> None:
        self.account_layers.setdefault(acct, []).append(lab)

    def freeze(self) -> None:
        self.ip.freeze()
        for acct, labs in self.account_layers.items():
            labs.sort(key=Label.key)
            self.accounts[acct] = labs[0]
            classes = {l.cls for l in labs}
            if "ours" in classes and "declared" in classes:
                self.conflicts.append((acct, "cloudmap.toml names a scanned-organization account as an outside party"))

    # -- queries ----------------------------------------------------------
    def classify_ip(self, net: Net) -> tuple[Label, list[Label]]:
        ids = self.ip.at(net.family, net.start)
        if not ids:
            return UNIDENTIFIED, []
        labs = sorted((self.labels[i] for i in ids), key=Label.key)
        return labs[0], labs[1:]

    def classify_cidr(self, net: Net) -> Composition:
        agg: dict[Label, int] = {}
        for s, e, ids in self.ip.overlap(net.family, net.start, net.end):
            lab = min((self.labels[i] for i in ids), key=Label.key) if ids else UNIDENTIFIED
            agg[lab] = agg.get(lab, 0) + (e - s + 1)
        parts = sorted(agg.items(), key=lambda kv: (kv[0].key(), -kv[1]))
        return Composition(parts)

    def classify_account(self, acct: str) -> Label:
        lab = self.accounts.get(acct)
        if lab:
            return lab
        return UNIDENTIFIED

    def classify_host(self, host: str) -> Label:
        h = canon_host(host)
        if h in self.names_ours:
            return Label("ours", f"held resource name", source_ref=self.names_ours[h])
        for zone in sorted(self.zones_ours, key=len, reverse=True):
            if is_subdomain(h, zone):
                return Label("ours", f"in hosted zone {zone}", source_ref=self.zones_ours[zone])
        for dom in sorted(self.domains_declared, key=len, reverse=True):
            if is_subdomain(h, dom):
                return Label("declared", f"declared domain {dom}", source_ref=self.domains_declared[dom], strength="declared")
        aws = parse_aws_name(h)
        if aws:
            return Label("provider", f"AWS {aws.service} name not held by any scanned account",
                         tenancy="rentable" if aws.claimable else "provider",
                         provider="AWS", service=aws.service, region=aws.region or "")
        for dom in self.aws_private_dns:
            if is_subdomain(h, dom) or h.endswith("." + dom):
                return Label("special", f"AWS private DNS ({dom})", tenancy="private")
        tld_or_suffix = [d for d in self.special_domains if is_subdomain(h, d)]
        if tld_or_suffix:
            return Label("special", f"special-use name (.{max(tld_or_suffix, key=len)})", tenancy="private")
        return UNIDENTIFIED
