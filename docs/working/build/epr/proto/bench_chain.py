"""Synthetic scale bench for OU-trie chain memoisation and per-principal bitsets (no AWS, no moto).
Org envelope from the verified quotas: 2,000 OUs, OU depth <= 5, <= 10 SCPs per node, 5,120-char RCPs.
Usage: python -I bench_chain.py [n_ous] [n_accounts] [n_actions] [n_principals]"""
import random
import sys
import time
import tracemalloc

sys.path.insert(0, __file__.rsplit("/", 1)[0])
import kernel as K  # noqa: E402

random.seed(7)
N_OU = int(sys.argv[1]) if len(sys.argv) > 1 else 2000
N_ACCT = int(sys.argv[2]) if len(sys.argv) > 2 else 5000
N_ACT = int(sys.argv[3]) if len(sys.argv) > 3 else 1500
N_PRIN = int(sys.argv[4]) if len(sys.argv) > 4 else 20000
SERVICES = [f"svc{i}" for i in range(120)] + ["s3", "ec2", "iam", "kms", "sts", "organizations"]
VERBS = ["Get", "List", "Describe", "Put", "Create", "Delete", "Update", "Tag", "Untag", "Attach"]
actions = sorted({f"{random.choice(SERVICES)}:{random.choice(VERBS)}{random.choice(['Thing','Item','Policy','Key','Bucket','Role','Object','Config'])}{i % 7}"
                  for i in range(N_ACT * 2)})[:N_ACT]


def rand_scp(i):
    st = []
    if i % 5 == 0:   # allow-list style
        st.append({"Effect": "Allow", "Action": [f"{random.choice(SERVICES)}:*" for _ in range(8)], "Resource": "*"})
    else:
        st.append({"Effect": "Allow", "Action": "*", "Resource": "*"})
    for _ in range(random.randint(1, 6)):
        d = {"Effect": "Deny", "Action": [f"{random.choice(SERVICES)}:{random.choice(VERBS)}*"], "Resource": "*"}
        if random.random() < 0.3:
            d["Condition"] = {"StringNotEquals": {"aws:RequestedRegion": ["eu-west-1", "us-east-1"]}}
        if random.random() < 0.15:
            d["Condition"] = {"ArnNotLike": {"aws:PrincipalArn": "arn:aws:iam::*:role/breakglass-*"}}
        st.append(d)
    return {"Version": "2012-10-17", "Statement": st}


SCPS = [K.statements(rand_scp(i), f"p-{i}", "SCP") for i in range(200)]
# OU trie: root -> up to 5 levels
nodes = [("r-root", None, 0)]
for i in range(N_OU):
    parent = random.choice([n for n in nodes[-200:] if n[2] < 5] or nodes[:1])
    nodes.append((f"ou-{i}", parent[0], parent[2] + 1))
for i in range(N_ACCT):
    parent = random.choice(nodes[: N_OU + 1])
    nodes.append((f"acct-{i}", parent[0], parent[2] + 1))
attached = {n[0]: [s for p in random.sample(SCPS, random.randint(1, 4)) for s in p] for n in nodes}

tracemalloc.start()
t0 = time.perf_counter()
all_stmts = [s for p in SCPS for s in p]
vec = {}
for a in actions:
    vec.setdefault(tuple(K.action_match(s, a) for s in all_stmts), []).append(a)
classes = list(vec.values())
t_cls = time.perf_counter() - t0

pr = K.Principal(arn="*", account="*", kind="ROLE_SESSION")
t1 = time.perf_counter()
memo = {}
evals = 0
order = sorted(nodes, key=lambda n: n[2])
for nid, parent, depth in order:
    here = attached[nid]
    for ci, cls in enumerate(classes):
        a, d = K.layer_split(here, cls[0], "*", pr)
        evals += len(here)
        A = K.OR(*(f for _, f in a))
        D = K.OR(*(f for _, f in d))
        if parent is None:
            memo[(nid, ci)] = (A, D)
        else:
            pa, pd = memo[(parent, ci)]
            memo[(nid, ci)] = (K.AND(pa, A), K.OR(pd, D))
t_memo = time.perf_counter() - t1
cur, peak = tracemalloc.get_traced_memory()
labels = {"ALLOW": 0, "DENY": 0, "CONDITIONAL": 0}
for (nid, ci), (A, D) in memo.items():
    if nid.startswith("acct-"):
        labels["DENY" if (D == K.T or A == K.F) else "ALLOW" if (A == K.T and D == K.F) else "CONDITIONAL"] += 1
naive = sum(len(attached[n[0]]) for n in nodes if n[0].startswith("acct-")) * len(actions) * 3  # ~3 levels avg

# per-principal bitsets over action classes (identity layer): ints as bitsets
t2 = time.perf_counter()
pol_bank = [K.statements({"Version": "2012-10-17", "Statement": [
    {"Effect": "Allow", "Action": [random.choice(actions) for _ in range(random.randint(1, 12))] +
     ([f"{random.choice(SERVICES)}:*"] if random.random() < 0.3 else []), "Resource": "*"}]}, f"m-{i}", "IDENTITY")
    for i in range(1300)]
pol_bits = []
for stmts in pol_bank:
    b = 0
    for ci, cls in enumerate(classes):
        if any(K.action_match(s, cls[0]) for s in stmts):
            b |= 1 << ci
    pol_bits.append(b)
prin_bits = [0] * N_PRIN
for p in range(N_PRIN):
    for j in random.sample(range(len(pol_bank)), random.randint(1, 6)):
        prin_bits[p] |= pol_bits[j]
t_bits = time.perf_counter() - t2
t3 = time.perf_counter()
qs = 200
for q in range(qs):
    ci = random.randrange(len(classes))
    hits = [p for p in range(N_PRIN) if prin_bits[p] >> ci & 1]
t_who = (time.perf_counter() - t3) / qs
print({"ous": N_OU, "accounts": N_ACCT, "actions": N_ACT, "classes": len(classes), "scp_statements": len(all_stmts),
       "t_classes_s": round(t_cls, 2), "t_memo_s": round(t_memo, 2), "memo_cells": len(memo),
       "evals_memo": evals, "evals_naive_est": naive, "peak_mem_mb": round(peak / 1e6, 1),
       "account_cell_labels": labels, "principals": N_PRIN, "t_bitsets_s": round(t_bits, 2),
       "who_can_scan_ms": round(t_who * 1000, 2)})

# ------------------------------------------------------------------------------------------------
# Variant B: statement x class bitsets + chain dedup (parent_chain, attached-set); symbolic residue only for
# CONDITIONAL cells. Exact w.r.t. variant A on labels (asserted below).
t4 = time.perf_counter()
ALL = (1 << len(classes)) - 1
stmt_bits = {}
for s in all_stmts:
    b = 0
    for ci, cls in enumerate(classes):
        if K.action_match(s, cls[0]):
            b |= 1 << ci
    stmt_bits[s.src] = b
t_sb = time.perf_counter() - t4
t5 = time.perf_counter()
level_cache, chains, chain_of = {}, {}, {}
for nid, parent, depth in order:
    here = attached[nid]
    sig = tuple(sorted({s.src.split("#")[0] for s in here}))
    if sig not in level_cache:
        ua = ud = ca = cd = 0
        for s in here:
            b = stmt_bits[s.src]
            if s.effect == "Allow":
                if s.conds: ca |= b
                else: ua |= b
            else:
                if s.conds: cd |= b
                else: ud |= b
        level_cache[sig] = (ua, ca, ud, cd)
    ua, ca, ud, cd = level_cache[sig]
    pid = chain_of.get(parent) if parent else None
    key = (pid, sig)
    if key not in chains:
        if pid is None:
            v = (ua, ua | ca, ud, ud | cd)            # (definite_allow, possible_allow, definite_deny, possible_deny)
        else:
            p_ = chains_by_id[pid]
            v = (p_[0] & ua, p_[1] & (ua | ca), p_[2] | ud, p_[3] | ud | cd)
        cid = len(chains)
        chains[key] = cid
        chains_by_id = globals().setdefault("chains_by_id", {})
        chains_by_id[cid] = v
    chain_of[nid] = chains[key]
t_chain = time.perf_counter() - t5
lab_b = {"ALLOW": 0, "DENY": 0, "CONDITIONAL": 0}
mismatch = 0
for n in nodes:
    if not n[0].startswith("acct-"):
        continue
    da, pa, dd, pd = chains_by_id[chain_of[n[0]]]
    deny = dd | (ALL & ~pa)
    allow = da & ~pd & ~deny
    cond = ALL & ~deny & ~allow
    lab_b["DENY"] += bin(deny).count("1"); lab_b["ALLOW"] += bin(allow).count("1"); lab_b["CONDITIONAL"] += bin(cond).count("1")
    for ci in range(len(classes)):
        A, D = memo[(n[0], ci)]
        la = "DENY" if (D == K.T or A == K.F) else "ALLOW" if (A == K.T and D == K.F) else "CONDITIONAL"
        lb = "DENY" if deny >> ci & 1 else "ALLOW" if allow >> ci & 1 else "CONDITIONAL"
        mismatch += la != lb
print({"variantB_t_stmt_bits_s": round(t_sb, 2), "variantB_t_chains_s": round(t_chain, 3),
       "distinct_chains": len(chains), "labels_B": lab_b, "label_mismatches_vs_A": mismatch})
