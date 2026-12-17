"""Discrete-event simulation of the collection scheduler: global worker pool, per-(account,region) cap,
token buckets per (rate_class, account, region). Synthetic workload; latencies lognormal. No AWS."""
import heapq, math, random, sys, collections, time
random.seed(7)
ACCOUNTS = int(sys.argv[1]) if len(sys.argv) > 1 else 200
REGIONS = 17
WORKERS = int(sys.argv[2]) if len(sys.argv) > 2 else 32
PER_SCOPE = 4
CC_FRACTION = float(sys.argv[3]) if len(sys.argv) > 3 else 0.2   # share of tier-A Cloud Control list calls kept after hint pruning
RATES = {"ec2": 10.0, "iam": 5.0, "s3": 20.0, "cloudcontrol": 5.0, "misc": 10.0, "cloudtrail": 1.0, "tag": 5.0}
def lat(): return random.lognormvariate(math.log(0.15), 0.5)
tasks = []   # (scope, rate_class)
for a in range(ACCOUNTS):
    for r in range(REGIONS):
        sc = (a, r)
        tasks += [(sc, "ec2")] * 30 + [(sc, "misc")] * 15 + [(sc, "tag")] * 2
        tasks += [(sc, "cloudtrail")] * random.choice([2, 5, 10, 40])          # LookupEvents pages (write events, 90 days)
        tasks += [(sc, "cloudcontrol")] * int(150 * CC_FRACTION)
    g = (a, "global")
    tasks += [(g, "iam")] * (6 + 3 * random.randint(5, 60))                      # GAAD pages + per-user key/MFA/login-profile
    nb = random.randint(5, 120)
    for b in range(nb):                                                          # per-bucket supplementary calls, bucket region
        tasks += [((a, random.randrange(REGIONS)), "s3")] * 8
N = len(tasks)
by_scope = collections.defaultdict(collections.deque)
for t in tasks: by_scope[t[0]].append(t[1])
scopes = list(by_scope)          # round-robin order across scopes (account-interleaved)
running = collections.Counter(); bucket = {}
def take_token(key, now):
    rate = RATES[key[0]]; cap = max(1.0, rate)
    tok, last = bucket.get(key, (cap, now))
    tok = min(cap, tok + (now - last) * rate)
    if tok >= 1.0: bucket[key] = (tok - 1.0, now); return 0.0
    bucket[key] = (tok, now); return (1.0 - tok) / rate
now = 0.0; free = WORKERS; done = 0; events = []; rr = 0; busy_time = 0.0
deferred = []   # (time, scope)
t0 = time.time()
while done < N:
    progressed = False
    # dispatch as many as possible
    tries = 0
    while free > 0 and tries < len(scopes):
        sc = scopes[rr % len(scopes)]; rr += 1; tries += 1
        q = by_scope[sc]
        if not q or running[sc] >= PER_SCOPE: continue
        rc = q[0]; key = (rc,) + (sc if isinstance(sc[1], int) else (sc[0], -1))
        wait = take_token(key, now)
        if wait > 0: heapq.heappush(deferred, (now + wait, sc)); continue
        q.popleft(); running[sc] += 1; free -= 1; d = lat(); busy_time += d
        heapq.heappush(events, (now + d, sc)); progressed = True; tries = 0
    nxt = min(events[0][0] if events else math.inf, deferred[0][0] if deferred else math.inf)
    now = nxt
    while events and events[0][0] <= now:
        _, sc = heapq.heappop(events); running[sc] -= 1; free += 1; done += 1
    while deferred and deferred[0][0] <= now: heapq.heappop(deferred)
    scopes = [s for s in scopes if by_scope[s] or running[s]] if done % 5000 == 0 else scopes
print(f"accounts={ACCOUNTS} regions={REGIONS} workers={WORKERS} cc_fraction={CC_FRACTION} tasks={N}")
print(f"makespan_min={now/60:.1f} mean_calls_per_s={N/now:.0f} worker_utilisation={busy_time/(now*WORKERS):.2f} sim_wall_s={time.time()-t0:.1f}")
