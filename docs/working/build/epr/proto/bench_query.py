"""Query-side micro-bench: column-major who-can bitsets and decide() latency on the moto-derived store."""
import json, os, random, sys, time
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
import kernel as K
import epr_build as E

random.seed(3)
# 1) column-major who-can: one int per action class with one bit per principal pclass
N_PRIN, N_CLS = 50000, 2000
rows = [random.getrandbits(N_CLS) & random.getrandbits(N_CLS) & random.getrandbits(N_CLS) for _ in range(N_PRIN)]
t0 = time.perf_counter()
cols = [0] * N_CLS
for p, r in enumerate(rows):
    while r:
        low = r & -r
        cols[low.bit_length() - 1] |= 1 << p
        r ^= low
t_transpose = time.perf_counter() - t0
def members(x):
    out = []
    while x:
        low = x & -x; out.append(low.bit_length() - 1); x ^= low
    return out
t1 = time.perf_counter()
Q = 200
tot = 0
for _ in range(Q):
    c = random.randrange(N_CLS)
    tot += cols[c].bit_count()           # count-only answer (May set size)
t_count = (time.perf_counter() - t1) / Q
t2 = time.perf_counter()
for _ in range(20):
    c = random.randrange(N_CLS)
    m = members(cols[c])
t_list = (time.perf_counter() - t2) / 20
# 2) decide() latency on the moto store (cross-account, joint vantage scenarios)
inv = json.load(open(os.path.join(HERE, "mini_inventory.json")))
st = E.Store(inv, os.path.join(HERE, "bench_q.db"))
P, S = inv["meta"]["accounts"]["P"], inv["meta"]["accounts"]["S"]
dev = f"arn:aws:iam::{S}:role/dev"; obj = "arn:aws:s3:::prod-data/x"
vantage = [{"aws:sourcevpce": ("vpce-0aaaabbbbcccc1111",), "aws:sourceip": None},
           {"aws:sourcevpce": None, "aws:sourceip": ("203.0.113.10",)}]
L = st.layers_for(dev, obj, P); pr = st.principal(dev)
lat = []
for i in range(2000):
    t = time.perf_counter()
    K.decide("s3:GetObject", obj, P, pr, L, st.ctx_for(dev, scenarios=vantage))
    lat.append(time.perf_counter() - t)
lat.sort()
print({"principals": N_PRIN, "classes": N_CLS, "transpose_s": round(t_transpose, 2),
       "who_can_count_us": round(t_count * 1e6, 1), "who_can_list_ms": round(t_list * 1e3, 2),
       "avg_members": round(tot / Q), "decide_p50_ms": round(lat[1000] * 1e3, 3), "decide_p95_ms": round(lat[1900] * 1e3, 3)})
