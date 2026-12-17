"""Managed-by engine from tags the service itself writes. `aws:`-prefixed tags are reserved (a user cannot set them),
so they are definitive; the others can be copied by hand and stay hints. A resource with a definitive engine is not
a ClickOps resource and Terraform adoption must not take it as a second owner."""
from __future__ import annotations

from ._base import lab, tag_ptr, tags_of

CFN = "aws:cloudformation:stack-id"
CT_STACKS = ("StackSet-AWSControlTower", "AWSControlTower", "aws-controltower")


def managed_by(r) -> list:
    t = tags_of(r)
    out = []

    def add(engine, strength, key, rule):
        out.append(lab(f"managed_by:{engine}", strength, rule, pointer=tag_ptr(r, key), value=t[key]))

    stack = t.get("aws:cloudformation:stack-name") or ""
    if CFN in t:
        add("cloudformation", "definitive", CFN, "managed_by.cfn_tag")
        if stack.startswith(CT_STACKS):
            add("control_tower", "definitive", "aws:cloudformation:stack-name", "managed_by.ct_stack")
        if stack.startswith("awseb-") and "elasticbeanstalk:environment-name" in t:
            add("elasticbeanstalk", "definitive", "elasticbeanstalk:environment-name", "managed_by.eb_stack")
    if "aws-control-tower" in t and not any(x[0] == "managed_by:control_tower" for x in out):
        add("control_tower", "hint", "aws-control-tower", "managed_by.ct_tag")
    if "elasticbeanstalk:environment-name" in t and not any(x[0] == "managed_by:elasticbeanstalk" for x in out):
        add("elasticbeanstalk", "hint", "elasticbeanstalk:environment-name", "managed_by.eb_tag")
    if "aws:autoscaling:groupName" in t:
        add("autoscaling", "definitive", "aws:autoscaling:groupName", "managed_by.asg_tag")
    if "aws:eks:cluster-name" in t:
        add("eks", "definitive", "aws:eks:cluster-name", "managed_by.eks_tag")
    return out
