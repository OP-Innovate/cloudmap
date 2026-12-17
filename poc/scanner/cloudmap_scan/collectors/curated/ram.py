"""AWS RAM resource shares owned by the account (regional): who a TGW / subnet / resolver rule is shared with.

configuration = GetResourceShares item (resourceOwner=SELF); supplementary "ram:ListResources" and
"ram:ListPrincipals" (bodies filtered to this share). No row in the PoC sample yet (tfgen lists it under
"scanner must collect"), so the shape is the wire shape.
"""
from __future__ import annotations

from cloudmap_scan.collectors.base import Call, Emit

from ._common import Curated, ok


class ResourceShare(Curated):
    type = "AWS::RAM::ResourceShare"
    service = "ram"
    ops = ("GetResourceShares", "ListResources", "ListPrincipals")

    def list_calls(self, ctx):
        return [Call("ram", "GetResourceShares", {"resourceOwner": "SELF"})]

    def is_detail(self, call):
        return call.op != "GetResourceShares"

    def on_list(self, ctx, call, body):
        em = Emit()
        for s in body.get("resourceShares") or []:
            if s.get("status") in ("DELETED",):
                continue
            a = s["resourceShareArn"]
            tags = {t["key"]: t["value"] for t in s.get("tags") or []}
            k, res = self.new(ctx, a, s, arn=a, name=s.get("name"), tags=tags)
            em.resources.append((k, res))
            p = {"resourceOwner": "SELF", "resourceShareArns": [a]}
            em.calls += [self.detail("ListResources", dict(p), k, paginate=True),
                         self.detail("ListPrincipals", dict(p), k, paginate=True)]
        return em

    def on_detail(self, ctx, call, res, body):
        res.supplementary[self.role(call)] = ok(body)


COLLECTORS = [ResourceShare()]
