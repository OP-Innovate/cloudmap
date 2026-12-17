#!/usr/bin/env python3
"""Build POC/inventory/current.cmap.sqlite: the GOOD sample after a day of ClickOps breakage (restore-mode fixture).

    python3 build_current.py [GOOD] [OUT]

Derived from sample.cmap.sqlite by editing resource rows (a later scan of the same org, new scan id). Planted
changes, all in prod (222200000005, us-east-1) / shared-services:
  1. app-sg: the SSH rule's source edited from 10.0.0.0/8 to 0.0.0.0/0 (same sgr- id: an in-place console edit)
  2. prod-rt: the 10.0.0.0/8 -> TGW route deleted
  3. artifacts bucket policy: the NetworkPerimeter Deny statement removed
  4. app-1: instance type changed (t3.medium -> m5.large)
  5. a new, unknown security group temp-debug-sg (22/tcp from 0.0.0.0/0) added
  6. subnet prod-db-b deleted (with its route table association and NACL association)
Deterministic: same input -> byte-identical output.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import sqlite3
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
SP = HERE.parent.parent
sys.path.insert(0, str(SP / "build" / "inventory"))
import canon  # noqa: E402

PROD = "222200000005"
CURRENT_SCAN = "019a9f10-2a00-7d2e-8f30-5a0e77c0ffee"
CHANGES = [
    ("modified", "AWS::EC2::SecurityGroup", "app-sg", "SSH rule source 10.0.0.0/8 -> 0.0.0.0/0"),
    ("modified", "AWS::EC2::RouteTable", "prod-rt", "route 10.0.0.0/8 -> TGW deleted (and the prod-db-b association)"),
    ("modified", "AWS::S3::Bucket", "artifacts", "bucket policy statement NetworkPerimeter removed"),
    ("modified", "AWS::EC2::Instance", "app-1", "instance type changed"),
    ("added", "AWS::EC2::SecurityGroup", "temp-debug-sg", "new security group, 22/tcp from 0.0.0.0/0"),
    ("deleted", "AWS::EC2::Subnet", "prod-db-b", "subnet deleted"),
]


def main(good=HERE / "sample.cmap.sqlite", out=HERE / "current.cmap.sqlite"):
    out = Path(out)
    if out.exists():
        out.unlink()
    shutil.copyfile(good, out)
    con = sqlite3.connect(out)
    con.row_factory = sqlite3.Row
    cols = [r[1] for r in con.execute("PRAGMA table_info(resource)")]

    def row(rtype, name, acct=PROD):
        r = con.execute("SELECT * FROM resource WHERE resource_type=? AND name=? AND account_id=?", (rtype, name, acct)).fetchone()
        assert r, (rtype, name)
        d = dict(r)
        for c in ("configuration", "supplementary", "tags", "id_parts"):
            if d[c] is not None:
                d[c] = json.loads(d[c])
        return d

    def save(d, insert=False):
        d = dict(d)
        whole = {"configuration": d["configuration"], "supplementary": d["supplementary"], "tags": d["tags"]}
        d["config_sha256"] = d["stable_sha256"] = canon.sha256_hex(whole)
        for c in ("configuration", "supplementary", "tags", "id_parts"):
            if d[c] is not None:
                d[c] = canon.dumps(d[c])
        if insert:
            con.execute(f"INSERT INTO resource ({','.join(cols)}) VALUES ({','.join('?' * len(cols))})", [d[c] for c in cols])
        else:
            con.execute(f"UPDATE resource SET {', '.join(c + '=?' for c in cols if c != 'uid')} WHERE uid=?",
                        [d[c] for c in cols if c != "uid"] + [d["uid"]])

    # 1. SG rule edited in place
    sg = row("AWS::EC2::SecurityGroup", "app-sg")
    for p in sg["configuration"]["IpPermissions"]:
        if p.get("FromPort") == 22:
            p["IpRanges"] = [{"CidrIp": "0.0.0.0/0", "Description": "ssh from internal"}]
    for r in sg["supplementary"]["ec2:DescribeSecurityGroupRules"]["value"]["SecurityGroupRules"]:
        if r.get("FromPort") == 22 and not r["IsEgress"]:
            r["CidrIpv4"] = "0.0.0.0/0"
    save(sg)
    # 6 (first, other rows refer to it). subnet deleted
    sub = row("AWS::EC2::Subnet", "prod-db-b")
    sid = sub["primary_id"]
    con.execute("DELETE FROM edge_evidence WHERE src_uid=? OR dst_uid=?", (sub["uid"], sub["uid"]))
    con.execute("DELETE FROM edge WHERE src_uid=? OR dst_uid=?", (sub["uid"], sub["uid"]))
    for t in ("resource_evidence", "field_status", "attr", "label", "provenance", "observation"):
        con.execute(f"DELETE FROM {t} WHERE uid=?", (sub["uid"],))
    con.execute("DELETE FROM resource WHERE uid=?", (sub["uid"],))
    # 2. route deleted (+ the deleted subnet's association)
    rt = row("AWS::EC2::RouteTable", "prod-rt")
    rt["configuration"]["Routes"] = [x for x in rt["configuration"]["Routes"] if x.get("DestinationCidrBlock") != "10.0.0.0/8"]
    rt["configuration"]["Associations"] = [a for a in rt["configuration"]["Associations"] if a.get("SubnetId") != sid]
    save(rt)
    for n in con.execute("SELECT uid FROM resource WHERE resource_type='AWS::EC2::NetworkAcl' AND account_id=?", (PROD,)).fetchall():
        acl = dict(con.execute("SELECT * FROM resource WHERE uid=?", (n[0],)).fetchone())
        for c in ("configuration", "supplementary", "tags", "id_parts"):
            if acl[c] is not None:
                acl[c] = json.loads(acl[c])
        acl["configuration"]["Associations"] = [a for a in acl["configuration"].get("Associations", []) if a.get("SubnetId") != sid]
        save(acl)
    # 3. bucket policy statement removed
    b = row("AWS::S3::Bucket", "artifacts", "222200000004")
    pol = json.loads(b["supplementary"]["s3:GetBucketPolicy"]["value"]["Policy"])
    pol["Statement"] = [s for s in pol["Statement"] if s.get("Sid") != "NetworkPerimeter"]
    b["supplementary"]["s3:GetBucketPolicy"]["value"]["Policy"] = json.dumps(pol)
    save(b)
    # 4. instance type changed
    i = row("AWS::EC2::Instance", "app-1")
    i["configuration"]["InstanceType"] = "m5.large"
    save(i)
    # 5. unknown SG added (console, no tags beyond Name)
    new = row("AWS::EC2::SecurityGroup", "app-sg")
    gid = "sg-0" + hashlib.sha256(b"temp-debug-sg").hexdigest()[:16]
    rid = "sgr-" + hashlib.sha256(b"temp-debug-sg:22").hexdigest()[:17]
    new["uid"] = new["uid"].rsplit("|", 1)[0] + "|" + gid
    new.update(primary_id=gid, name="temp-debug-sg", id_parts=[gid], parent_uid=new["parent_uid"],
               arn=f"arn:aws:ec2:us-east-1:{PROD}:security-group/{gid}")
    c = new["configuration"]
    c.update(GroupId=gid, GroupName="temp-debug-sg", Description="launch-wizard debugging",
             SecurityGroupArn=new["arn"], Tags=[{"Key": "Name", "Value": "temp-debug-sg"}],
             IpPermissions=[{"FromPort": 22, "IpProtocol": "tcp", "IpRanges": [{"CidrIp": "0.0.0.0/0"}], "Ipv6Ranges": [],
                             "PrefixListIds": [], "ToPort": 22, "UserIdGroupPairs": []}],
             IpPermissionsEgress=[{"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}], "Ipv6Ranges": [],
                                   "PrefixListIds": [], "UserIdGroupPairs": []}])
    new["tags"] = {"Name": "temp-debug-sg"}
    new["supplementary"] = {"ec2:DescribeSecurityGroupRules": {"status": "ok", "value": {"SecurityGroupRules": [
        {"CidrIpv4": "0.0.0.0/0", "FromPort": 22, "GroupId": gid, "GroupOwnerId": PROD, "IpProtocol": "tcp",
         "IsEgress": False, "SecurityGroupRuleId": rid, "ToPort": 22},
        {"CidrIpv4": "0.0.0.0/0", "FromPort": -1, "GroupId": gid, "GroupOwnerId": PROD, "IpProtocol": "-1",
         "IsEgress": True, "SecurityGroupRuleId": "sgr-" + hashlib.sha256(b"temp-debug-sg:eg").hexdigest()[:17], "ToPort": -1}]}}}
    save(new, insert=True)
    # new scan identity
    old_scan = con.execute("SELECT scan_id FROM scan").fetchone()[0]
    con.execute("UPDATE scan SET scan_id=?, started_at='2026-11-20T08:12:00Z', finished_at='2026-11-20T08:19:00Z'",
                (CURRENT_SCAN,))
    digest = hashlib.sha256()
    for r in con.execute("SELECT uid, config_sha256 FROM resource ORDER BY uid"):
        digest.update(f"{r[0]}\0{r[1]}\n".encode())
    meta = {"scan_id": CURRENT_SCAN, "content_sha256": digest.hexdigest(), "derived_from_scan": old_scan,
            "generator": "poc/inventory/build_current.py", "planted_changes": json.dumps(CHANGES)}
    for k, v in meta.items():
        con.execute("INSERT OR REPLACE INTO meta(key, value) VALUES (?, ?)", (k, v))
    con.commit()
    con.execute("VACUUM")
    con.close()
    print(json.dumps({"out": str(out), "scan_id": CURRENT_SCAN, "changes": len(CHANGES)}))


if __name__ == "__main__":
    a = sys.argv[1:]
    main(*(a[:2] or []))
