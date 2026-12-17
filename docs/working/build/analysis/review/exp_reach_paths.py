"""Local, offline checks of two prototype behaviours (no AWS, no network)."""
import heapq, sys
sys.path.insert(0, sys.argv[1])
import reach_proto as rp

# 1) NACL return path: the prototype only accepts return traffic to ports 1024-65535.
default_in = [
    {"RuleNumber": 100, "Protocol": "-1", "RuleAction": "allow", "CidrBlock": "0.0.0.0/0", "Egress": False},
    {"RuleNumber": 32767, "Protocol": "-1", "RuleAction": "deny", "CidrBlock": "0.0.0.0/0", "Egress": False}]
strict_out = [
    {"RuleNumber": 100, "Protocol": "6", "RuleAction": "allow", "CidrBlock": "0.0.0.0/0", "Egress": True, "PortRange": {"From": 443, "To": 443}},
    {"RuleNumber": 32767, "Protocol": "-1", "RuleAction": "deny", "CidrBlock": "0.0.0.0/0", "Egress": True}]
routes = [("10.0.0.0/16", "local"), ("0.0.0.0/0", "igw-1")]
ssh_any = [{"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]
eni = {"public_ip": "54.1.2.3"}
r = rp.exposure(eni, routes, default_in + strict_out, ssh_any, 22)
print("prototype (return ports 1024-65535):", r["exposed"])
nout_any = rp.nacl_space(default_in + strict_out, 1, 65535, egress=True)
print("return path if the attacker binds source port 443 (ports 1-65535):", bool(nout_any))

# 2) Stage-1 'hop-capped' Dijkstra with one label per node (as in paths_proto.py) vs exact per-hop labels.
# s -a1-...-a7- v : 8 cheap hops to v ; s -> v : 1 expensive hop ; v -> T
edges = {}
def add(u, v, c): edges.setdefault(u, []).append((v, c))
chain = ["s"] + [f"a{i}" for i in range(1, 8)] + ["v"]
for u, w in zip(chain, chain[1:]): add(u, w, 1)
add("s", "v", 100); add("v", "T", 1)
def node_label(src, cap=8):
    dist, hops = {src: 0}, {src: 0}; pq = [(0, 0, src)]
    while pq:
        d, h, v = heapq.heappop(pq)
        if d > dist.get(v, 1e18) or h >= cap: continue
        for w, c in edges.get(v, []):
            if d + c < dist.get(w, 1e18):
                dist[w] = d + c; hops[w] = h + 1; heapq.heappush(pq, (d + c, h + 1, w))
    return dist
def per_hop(src, cap=8):  # hop-bounded Bellman-Ford: exact best cost with <= cap hops
    best = {src: 0}; frontier = {src: 0}
    for _ in range(cap):
        nxt = {}
        for v, d in frontier.items():
            for w, c in edges.get(v, []):
                if d + c < nxt.get(w, 1e18): nxt[w] = d + c
        for w, d in nxt.items():
            if d < best.get(w, 1e18): best[w] = d
        frontier = nxt
    return best
print("node-label Dijkstra reaches T:", "T" in node_label("s"), "| exact per-hop labels reach T at cost", per_hop("s").get("T"))
