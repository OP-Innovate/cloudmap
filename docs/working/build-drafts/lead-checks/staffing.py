"""Makespan for K interchangeable engineers (list scheduling, longest-remaining-path priority).
Within-part milestone order is kept as a precedence (part knowledge continuity); cross-part deps from cpm.py."""
import importlib.util, io, contextlib, heapq, sys
spec = importlib.util.spec_from_file_location('cpm', sys.argv[1]); mod = importlib.util.module_from_spec(spec)
with contextlib.redirect_stdout(io.StringIO()): spec.loader.exec_module(mod)
M = mod.M
L = mod.lanes('team')
deps = {m: set(d) for m, (_, _, d) in M.items()}
for lane, ms in L.items():           # keep order inside each lane of the 'team' plan, except the split extra lanes
    for a, b in zip(ms, ms[1:]): deps[b].add(a)
succ = {m: set() for m in M}
for m, ds in deps.items():
    for d in ds: succ[d].add(m)
memo = {}
def tail(m):
    if m not in memo: memo[m] = M[m][0] + max([tail(s) for s in succ[m]] or [0])
    return memo[m]
def makespan(K):
    t, done, running, started = 0.0, {}, [], set()
    free = K
    while len(done) < len(M):
        ready = [m for m in M if m not in started and all(d in done for d in deps[m])]
        ready.sort(key=lambda m: -tail(m))
        while free and ready:
            m = ready.pop(0); started.add(m); free -= 1; heapq.heappush(running, (t + M[m][0], m))
        t, m = heapq.heappop(running); done[m] = t; free += 1
    return max(done.values())
print('critical-path lower bound (infinite staff):', round(max(tail(m) for m in M), 1))
for K in (1, 3, 4, 5, 6, 8, 10, 12):
    print(f'K={K:2d} engineers: makespan {makespan(K):6.1f} working days (effort bound {650/K:6.1f})')
