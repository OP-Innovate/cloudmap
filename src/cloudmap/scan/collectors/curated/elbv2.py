"""Elastic Load Balancing v2 curated collectors (regional)."""
from __future__ import annotations

from cloudmap.scan.collectors.base import Call, Emit

from ._common import Curated, ListThenDetail, ok


class LoadBalancer(ListThenDetail):
    type = "AWS::ElasticLoadBalancingV2::LoadBalancer"
    service = "elbv2"
    ops = ("DescribeLoadBalancers", "DescribeLoadBalancerAttributes", "DescribeTags")
    list_op, list_key, id_field = "DescribeLoadBalancers", "LoadBalancers", "LoadBalancerArn"

    def arn_of(self, ctx, item):
        return item["LoadBalancerArn"]

    def on_list(self, ctx, call, body):
        em = Emit()
        for item in self.items(body):
            a = item["LoadBalancerArn"]
            k, res = self.new(ctx, a, item, arn=a, name=item.get("LoadBalancerName"), tags={})
            em.resources.append((k, res))
            em.calls += [self.detail("DescribeLoadBalancerAttributes", {"LoadBalancerArn": a}, k),
                         self.detail("DescribeTags", {"ResourceArns": [a]}, k)]
        return em

    def on_detail(self, ctx, call, res, body):
        res.supplementary[self.role(call)] = ok(body)
        if call.op == "DescribeTags":
            for d in body.get("TagDescriptions") or []:
                if d.get("ResourceArn") == res.provider_id:
                    res.tags = {t["Key"]: t["Value"] for t in d.get("Tags") or []}
                    res.name = res.name or res.tags.get("Name")


class Listener(Curated):
    """DescribeListeners needs a LoadBalancerArn: list the LBs first, then one call per LB. The rules of an HTTP(S)
    listener (DescribeRules, paged) are its detail; network and gateway listeners have their default action only."""
    type = "AWS::ElasticLoadBalancingV2::Listener"
    service = "elbv2"
    ops = ("DescribeLoadBalancers", "DescribeListeners", "DescribeRules")

    def list_calls(self, ctx):
        return [Call("elbv2", "DescribeLoadBalancers", {})]

    def on_list(self, ctx, call, body):
        em = Emit()
        if call.op == "DescribeLoadBalancers":
            em.calls = [Call("elbv2", "DescribeListeners", {"LoadBalancerArn": lb["LoadBalancerArn"]})
                        for lb in body.get("LoadBalancers") or []]
            return em
        for ln in body.get("Listeners") or []:
            a = ln["ListenerArn"]
            lbname = ln.get("LoadBalancerArn", "").split("/")[-2] if ln.get("LoadBalancerArn") else ""
            k, res = self.new(ctx, a, ln, arn=a, name=f"{lbname}:{ln.get('Port')}", tags={})
            em.resources.append((k, res))
            if ln.get("Protocol") in ("HTTP", "HTTPS"):
                em.calls.append(self.detail("DescribeRules", {"ListenerArn": a}, k, paginate=True))
        return em


class TargetGroup(ListThenDetail):
    type = "AWS::ElasticLoadBalancingV2::TargetGroup"
    service = "elbv2"
    ops = ("DescribeTargetGroups", "DescribeTargetHealth")
    list_op, list_key, id_field = "DescribeTargetGroups", "TargetGroups", "TargetGroupArn"

    def on_list(self, ctx, call, body):
        em = Emit()
        for item in self.items(body):
            a = item["TargetGroupArn"]
            k, res = self.new(ctx, a, item, arn=a, name=item.get("TargetGroupName"), tags={})
            em.resources.append((k, res))
            em.calls.append(self.detail("DescribeTargetHealth", {"TargetGroupArn": a}, k))
        return em


COLLECTORS = [LoadBalancer(), Listener(), TargetGroup()]
