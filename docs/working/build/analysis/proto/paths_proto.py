"""Prototype of map/paths: integer-weighted Dijkstra, Yen k-shortest loopless paths with a hop cap and
an A* heuristic from a reverse Dijkstra, a node-pop budget that yields 'inconclusive', greedy choke
points over the found paths, and hop-bounded blast radius.  Weights are milli-nats: cost = -1000*ln(p)."""
from __future__ import annotations

import heapq
import math
import random
import time
from collections import defaultdict


class Graph:
    """CSR-like adjacency: out[u] = list of (v, cost, eid)."""

    def __init__(self, n: int):
        self.n = n
        self.out = [[] for _ in range(n)]
        self.inn = [[] for _ in range(n)]
        self.edges = []  # eid -> (u, v, cost)

    def add(self, u, v, p):
        cost = max(1, round(-1000 * math.log(p)))
        eid = len(self.edges)
        self.edges.append((u, v, cost))
        self.out[u].append((v, cost, eid))
        self.inn[v].append((u, cost, eid))
        return eid


class Budget:
    def __init__(self, pops: int):
        self.left = pops

    def take(self) -> bool:
        self.left -= 1
        return self.left >= 0


def reverse_dijkstra(g: Graph, target: int) -> list:
    INF = float("inf")
    dist = [INF] * g.n
    dist[target] = 0
    pq = [(0, target)]
    while pq:
        d, v = heapq.heappop(pq)
        if d > dist[v]:
            continue
        for u, c, _ in g.inn[v]:
            nd = d + c
            if nd < dist[u]:
                dist[u] = nd
                heapq.heappush(pq, (nd, u))
    return dist


def astar(g, s, t, h, banned_nodes, banned_edges, max_hops, budget):
    """Cheapest s->t path with at most max_hops edges, avoiding banned nodes/edges. Ties broken by
    (cost, hops, node id) so results are deterministic."""
    if h[s] == float("inf"):
        return None
    best = {(s, 0): 0}
    pq = [(h[s], 0, 0, s, ())]
    while pq:
        f, gcost, hops, v, path = heapq.heappop(pq)
        if not budget.take():
            raise TimeoutError
        if v == t:
            return gcost, path
        if hops == max_hops:
            continue
        for w, c, eid in g.out[v]:
            if w in banned_nodes or eid in banned_edges or h[w] == float("inf"):
                continue
            ng = gcost + c
            key = (w, hops + 1)
            if ng < best.get(key, float("inf")):
                best[key] = ng
                heapq.heappush(pq, (ng + h[w], ng, hops + 1, w, path + (eid,)))
    return None


def path_nodes(g, s, path):
    nodes = [s]
    for eid in path:
        nodes.append(g.edges[eid][1])
    return nodes


def yen(g, s, t, k=3, max_hops=8, h=None, budget=None):
    h = h or reverse_dijkstra(g, t)
    budget = budget or Budget(200_000)
    first = astar(g, s, t, h, set(), set(), max_hops, budget)
    if not first:
        return []
    A = [first]
    B = []
    seen = {first[1]}
    while len(A) < k:
        prev_cost, prev = A[-1]
        prev_nodes = path_nodes(g, s, prev)
        for i in range(len(prev)):
            spur = prev_nodes[i]
            root = prev[:i]
            root_cost = sum(g.edges[e][2] for e in root)
            banned_edges = {p[i] for c, p in A if p[:i] == root and len(p) > i}
            banned_nodes = set(prev_nodes[:i])
            res = astar(g, spur, t, h, banned_nodes, banned_edges, max_hops - i, budget)
            if res:
                cand = root + res[1]
                if cand not in seen:
                    seen.add(cand)
                    heapq.heappush(B, (root_cost + res[0], len(cand), cand))
        if not B:
            break
        c, _, p = heapq.heappop(B)
        A.append((c, p))
    return A


def choke_points(paths_with_score, removable, limit=10):
    """Greedy weighted max-coverage: repeatedly pick the removable edge on the most remaining score."""
    remaining = {i: (sc, set(p) & removable) for i, (sc, p) in enumerate(paths_with_score)}
    picks = []
    while remaining and len(picks) < limit:
        gain = defaultdict(int)
        cnt = defaultdict(int)
        for sc, es in remaining.values():
            for e in es:
                gain[e] += sc
                cnt[e] += 1
        if not gain:
            break
        e = max(gain, key=lambda x: (gain[x], cnt[x], -x))
        picks.append((e, cnt[e], gain[e]))
        remaining = {i: v for i, v in remaining.items() if e not in v[1]}
    return picks


def blast(g, seed, max_hops=3, direction="out"):
    adj = g.out if direction == "out" else g.inn
    seen = {seed: 0}
    frontier = [seed]
    for hop in range(1, max_hops + 1):
        nxt = []
        for v in frontier:
            for w, _, _ in adj[v]:
                if w not in seen:
                    seen[w] = hop
                    nxt.append(w)
        frontier = nxt
    return seen


def synthetic(n_accounts=200, per_account=250, seed=7):
    rnd = random.Random(seed)
    n = n_accounts * per_account + 1
    g = Graph(n)
    internet = n - 1
    targets = []
    for a in range(n_accounts):
        base = a * per_account
        admin = base  # AccountAdmin node
        targets.append(admin)
        jewels = [base + 1 + j for j in range(2)]
        targets += jewels
        for i in range(per_account):
            u = base + i
            for _ in range(4):  # intra-account edges
                v = base + rnd.randrange(per_account)
                if v != u:
                    g.add(u, v, rnd.choice([0.9, 0.7, 0.5, 0.3]))
            if rnd.random() < 0.02:
                g.add(internet, u, rnd.choice([0.6, 0.3]))
            if rnd.random() < 0.01:  # cross-account trust
                b = rnd.randrange(n_accounts) * per_account + rnd.randrange(per_account)
                g.add(u, b, 0.5)
            if rnd.random() < 0.05:  # escalation to admin
                g.add(u, admin, 0.7)
    return g, internet, targets


if __name__ == "__main__":
    t0 = time.perf_counter()
    g, internet, targets = synthetic()
    print(f"graph: {g.n:,} nodes, {len(g.edges):,} edges, built in {time.perf_counter()-t0:.2f}s")
    # stage 1: one forward Dijkstra (hop-capped) from the internet to every target
    t0 = time.perf_counter()
    INF = float("inf")
    dist = [INF] * g.n
    dist[internet] = 0
    pq = [(0, 0, internet)]
    hops_at = [99] * g.n
    while pq:
        d, hp, v = heapq.heappop(pq)
        if d > dist[v] or hp >= 8:
            continue
        for w, c, _ in g.out[v]:
            if d + c < dist[w]:
                dist[w] = d + c
                hops_at[w] = hp + 1
                heapq.heappush(pq, (d + c, hp + 1, w))
    reach = [t for t in targets if dist[t] < INF]
    print(f"forward Dijkstra: {len(reach)}/{len(targets)} targets reachable in {time.perf_counter()-t0:.2f}s")
    # stage 2: Yen k=3 for the top 50 pairs by likelihood
    top = sorted(reach, key=lambda t: (dist[t], t))[:50]
    t0 = time.perf_counter()
    found, inconclusive, all_paths = 0, 0, []
    for t in top:
        try:
            ps = yen(g, internet, t, k=3, max_hops=8, budget=Budget(200_000))
            found += len(ps)
            for c, p in ps:
                all_paths.append((round(10000 * math.exp(-c / 1000)), p))
        except TimeoutError:
            inconclusive += 1
    dt = time.perf_counter() - t0
    print(f"Yen k=3 on 50 pairs: {found} paths, {inconclusive} inconclusive, {dt:.2f}s ({dt/50*1000:.0f} ms/pair)")
    t0 = time.perf_counter()
    removable = set(range(len(g.edges)))
    cps = choke_points(all_paths, removable)
    print(f"choke points: top={cps[:3]} in {time.perf_counter()-t0:.3f}s")
    t0 = time.perf_counter()
    br = blast(g, top[0], max_hops=3, direction="in")
    print(f"blast radius (inbound, 3 hops) from a target: {len(br):,} nodes in {time.perf_counter()-t0:.3f}s")
