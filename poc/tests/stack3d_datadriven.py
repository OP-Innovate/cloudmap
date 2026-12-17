#!/usr/bin/env python3
"""Prove the stack3d view has no hard-coded positions or facts.

Copies POC/sample/view.json, renames an account, adds a new VPC (with a subnet, an instance
and a TGW attachment) in a new account under a new OU, strips layout_hints positions, rebuilds
the page with the generator and checks with Playwright that the stack renders the new things
with no console errors. Standard library only (Playwright is driven through node).
"""
import json, os, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
POC = os.path.dirname(HERE)
OUT = os.path.join(HERE, "dd")
os.makedirs(OUT, exist_ok=True)

m = json.load(open(os.path.join(POC, "sample", "view.json")))
# 1. rename an account (prod -> payments-prod) everywhere the name is shown
acct = next(a for a in m["org"]["accounts"] if a["name"] == "prod")
acct["name"] = "payments-prod"
for n in m["nodes"]:
    if n["id"] == acct["id"]:
        n["name"] = n["short"] = "payments-prod"
# 2. a new OU with a new account holding a new VPC
m["org"]["ous"].append({"id": "ou-lab", "name": "Lab", "parent": m["org"]["root"]["id"], "policies": [], "missing": ["deny-leave-org"]})
m["org"]["accounts"].append({"id": "333300000009", "name": "ml-lab", "ou": "ou-lab", "email_fp": "x", "is_management": False, "delegated_admin": [], "tags": {}})
tgw = next(n for n in m["nodes"] if n["type"] == "transit-gateway")
new_nodes = [
    {"id": "333300000009", "type": "account", "icon": "account-group", "name": "ml-lab", "plane": "accounts", "account": "333300000009", "layers": ["accounts"]},
    {"id": "ou-lab", "type": "ou", "icon": "ou", "name": "Lab", "plane": "accounts", "layers": ["accounts"]},
    {"id": "n-vlab", "type": "vpc", "icon": "vpc-group", "name": "lab VPC", "short": "lab VPC", "plane": "network", "account": "333300000009", "cidr": "10.9.0.0/16", "layers": ["network"]},
    {"id": "sn-lab-a", "type": "subnet", "icon": "private-subnet", "name": "lab private a", "short": "private", "plane": "network", "account": "333300000009", "vpc": "n-vlab", "cidr": "10.9.1.0/24", "layers": ["network"]},
    {"id": "sn-lab-b", "type": "subnet", "icon": "public-subnet", "name": "lab public b", "short": "public", "plane": "network", "account": "333300000009", "vpc": "n-vlab", "cidr": "10.9.2.0/24", "layers": ["network"], "attrs": {"public": True}},
    {"id": "n-labgpu", "type": "ec2-instance", "icon": "ec2-instance", "name": "gpu-trainer", "short": "gpu-trainer", "plane": "network", "account": "333300000009", "vpc": "n-vlab", "subnet": "sn-lab-a", "layers": ["network"]},
    {"id": "n-labgpu2", "type": "ec2-instance", "icon": "ec2-instance", "name": "gpu-trainer-2", "short": "gpu-2", "plane": "network", "account": "333300000009", "vpc": "n-vlab", "subnet": "sn-lab-a", "layers": ["network"]},
    {"id": "n-at-lab", "type": "tgw-attachment", "icon": "tgw-attachment", "name": "att-lab", "short": "att-lab", "plane": "network", "account": tgw["account"], "vpc": "n-vlab", "layers": ["network"]},
    {"id": "b-labdata", "type": "s3-bucket", "icon": "s3-bucket", "name": "lab-datasets", "short": "lab-datasets", "plane": "data", "account": "333300000009", "layers": ["data"]},
]
m["nodes"].extend(new_nodes)
m["edges"].extend([
    {"id": "a-lab", "kind": "tgw_attachment", "from": "n-at-lab", "to": tgw["id"], "directed": True, "layers": ["network"], "label": "attachment lab"},
    {"id": "d-lab", "kind": "data_access", "from": "n-labgpu", "to": "b-labdata", "directed": True, "layers": ["network", "data"], "label": "s3:GetObject"},
    {"id": "h-ou-lab", "kind": "hierarchy", "from": m["org"]["root"]["id"], "to": "ou-lab", "directed": True, "layers": ["accounts"]},
    {"id": "h-333300000009", "kind": "hierarchy", "from": "ou-lab", "to": "333300000009", "directed": True, "layers": ["accounts"]},
])
m["scan"]["accounts_total"] += 1; m["scan"]["accounts_scanned"] += 1
# 3. no position hints at all: the layout must come from the data
hints = m.get("layout_hints", {})
for k in ("pos", "rect", "globe_pos", "ou_order"):
    hints.pop(k, None)

src = os.path.join(OUT, "view-dd.json")
html = os.path.join(OUT, "cloudmap-map-dd.html")
json.dump(m, open(src, "w"), indent=1)
r = subprocess.run([sys.executable, os.path.join(POC, "generator", "cloudmap_map.py"), "--from", src, "-o", html], capture_output=True, text=True)
print(r.stdout.strip(), r.stderr.strip())
if r.returncode:
    sys.exit("generator failed")

js = r"""
const path = %(poc)r;
const { chromium } = require(path + '/../shot/node_modules/playwright');
(async () => {
  const b = await chromium.launch(); const p = await b.newPage({ viewport: { width: 1440, height: 920 } });
  const errs = []; p.on('console', m => { if (m.type() === 'error') errs.push(m.text()); }); p.on('pageerror', e => errs.push(e.message));
  await p.goto('file://' + %(html)r); await p.waitForTimeout(1500);
  const r = await p.evaluate(() => {
    const a = document.querySelector('.s3d').__s3d, L = a.layout();
    const strip = (id) => L.strips.filter(s => s.id === id)[0];
    const lab = strip('333300000009'), vpc = a.node('n-vlab'), sa = a.node('sn-lab-a'), g1 = a.node('n-labgpu'), g2 = a.node('n-labgpu2'), att = a.node('n-at-lab');
    const inside = (n, r) => n && r && n.x >= r[0] && n.x <= r[2] && n.y >= r[1] && n.y <= r[3];
    const corner = Array.from(document.querySelectorAll('.s3d-t-corner')).map(t => t.textContent);
    return { PW: L.PW, strips: L.strips.length, lab, vpcRect: vpc && vpc.rect, vpcInStrip: !!(vpc && lab && vpc.rect[0] >= lab.x0 && vpc.rect[2] <= lab.x1),
      gpuInSubnet: inside(g1, sa.rect) && inside(g2, sa.rect), subnetInVpc: sa.rect[0] >= vpc.rect[0] && sa.rect[2] <= vpc.rect[2],
      attOnBorder: att && Math.abs(att.y - vpc.rect[3]) < 0.5, renamed: corner.indexOf('payments-prod') >= 0, oldName: corner.indexOf('prod') >= 0,
      drawn: !!document.querySelector('.s3d-node[data-id="n-labgpu"]') && !!document.querySelector('.s3d-node[data-id="333300000009"]') && !!document.querySelector('.s3d-node[data-id="ou-lab"]'),
      cable: !!document.querySelector('.s3d-conn[data-e="a-lab"]') && !!document.querySelector('.s3d-conn[data-e="d-lab"]') };
  });
  await p.screenshot({ path: %(shot)r });
  await p.locator('.s3d-ptbtn[data-expand="accounts"]').click({ force: true }); await p.waitForTimeout(1000);
  r.treeHasLab = await p.evaluate(() => !!document.querySelector('.s3d-tnode[data-id="ou-lab"]') && !!document.querySelector('.s3d-tnode[data-id="333300000009"]'));
  await p.screenshot({ path: %(shot2)r });
  r.errors = errs; console.log(JSON.stringify(r)); await b.close();
})();
""" % {"poc": POC, "html": html, "shot": os.path.join(OUT, "dd-overview.png"), "shot2": os.path.join(OUT, "dd-expanded.png")}
with tempfile.NamedTemporaryFile("w", suffix=".js", delete=False, dir=OUT) as f:
    f.write(js); jsp = f.name
out = subprocess.run(["node", jsp], capture_output=True, text=True, timeout=120)
os.unlink(jsp)
print(out.stdout.strip(), out.stderr.strip()[-2000:])
res = json.loads(out.stdout.strip().splitlines()[-1])
checks = [("new strip for ml-lab", bool(res["lab"])), ("lab VPC inside its account strip", res["vpcInStrip"]),
          ("subnet inside VPC", res["subnetInVpc"]), ("instances inside their subnet", res["gpuInSubnet"]),
          ("attachment on the VPC border", res["attOnBorder"]), ("renamed account label shown", res["renamed"] and not res["oldName"]),
          ("new nodes drawn", res["drawn"]), ("new cables drawn", res["cable"]), ("OU tree has the new OU and account", res["treeHasLab"]),
          ("no console errors", not res["errors"])]
for n, ok in checks:
    print(("PASS " if ok else "FAIL ") + n)
sys.exit(0 if all(ok for _, ok in checks) else 1)
