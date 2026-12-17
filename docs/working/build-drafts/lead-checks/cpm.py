"""Resource-constrained critical-path estimate for the cloudmap v1 build (lead synthesis, local only).
Durations are the reviewed part estimates after the lead's de-duplication adjustments. Each 'lane' is one
engineer; milestones in a lane run in the listed order; a milestone starts when its lane is free and all
hard dependencies have finished. Prints finish day per milestone, per-phase exit day and the critical chain."""
import sys
# id: (duration, phase, [hard deps])
M = {
 # inventory
 'M0':(7,0,[]),'M1':(9,1,['M0']),'M2':(12,2,['M1']),'M3':(3,3,['M2']),'M4':(4,4,['M3']),
 'M5':(9,5,['M4']),'M6':(2,6,['M5']),'M7':(2,7,['M6']),
 # scan-core
 'SC0-2':(4,0,[]),'SC0-3':(5,0,['SC0-2']),'SC0-1':(2.5,0,[]),'SC0-4':(2.5,0,['M0']),
 'SC1-3':(6,1,['SC0-2','SC0-3','SC0-4']),'SC1-1':(4,1,['SC0-1','SC0-2','SC0-3']),'SC1-2':(4.5,1,['SC1-1','SC0-4']),
 'SC1-4':(2.5,1,['SC1-2','SC1-3','CO-1']),'SC1-5':(1,1,['SC1-3','QR0']),
 'SC2-1':(1.5,2,['SC1-2','OD-1']),'SC2-3':(3,2,['SC1-3']),'SC2-4':(3.5,2,['SC1-3']),'SC2-8':(6,2,['SC0-3']),
 'SC2-2':(2,2,['SC2-1','OD-2b']),'SC2-9':(1.5,2,['SC2-2']),'SC2-5':(3,2,['SC2-2']),'SC2-6':(5,2,['SC2-3']),
 'SC2-7':(3,2,['SC1-3']),'SC4-1':(2,4,['SC2-1']),'SC5-1':(4,5,['SC2-3','SC2-4']),'SC7-1':(3,7,['SC5-1','SC2-6']),
 # collectors (new part)
 'CO-1':(10,1,['SC1-3']),'CO-2':(26,2,['CO-1']),'CO-3':(16,2,['CO-1']),'CO-4':(17,3,['CO-1']),
 'CO-5':(22,4,['CO-2']),'CO-6':(12,5,['CO-2']),'CO-7':(2,7,['CO-5','CO-6']),
 # analysis
 'A0':(3.5,0,['M0','SC0-2']),'A1':(5,1,['A0','CO-1','M1']),'A2':(17,2,['A1']),'A3':(13,3,['A2','OD-2b']),
 'A4':(15,3,['A3','CO-4']),'A5':(10,3,['A4','R2']),'A6':(14,4,['A1','CO-5']),'A7':(12,4,['A6','A2']),
 'A8':(9,5,['A4','A6']),'A9':(4,7,['A8']),
 # map-ui
 'MU-0':(5,0,[]),'MU-1':(9,1,['MU-0','M1','A0']),'MU-2a':(10,2,['MU-1']),'MU-2b':(9,2,['MU-1']),
 'MU-3a':(11,3,['MU-2a','MU-2b','A4']),'MU-3b':(10,3,['MU-3a','A3','R2']),'MU-4':(15,4,['MU-3b','A7']),
 'MU-5':(14,5,['MU-4']),'MU-6':(2.5,6,['MU-5','RP-6']),'MU-7':(3,7,['MU-5']),
 # terraform-repro
 'TF-0':(3,0,['M0']),'TF-1':(8.5,1,['TF-0','CO-1','OD-0','M1']),'TF-2':(12,2,['TF-1']),'TF-5a':(14,5,['TF-2']),
 'TF-5b':(8,5,['TF-5a','OD-2a','A3']),'RP-6':(24,6,['TF-5b','SC2-1','OD-2c']),'RP-7':(5,7,['RP-6']),
 # org-deploy
 'OD-0':(2.5,0,['SC0-2','M0']),'OD-1':(4.5,1,['OD-0','SC1-1']),'OD-2a':(4,2,['OD-1']),
 'OD-2b':(5.5,2,['OD-1','SC1-2']),'OD-2c':(8,2,['OD-2a','OD-2b']),'OD-2d':(3,2,['OD-2c']),'OD-3':(3.5,3,['OD-2c','A3']),
 'OD-4':(4.5,4,['OD-2d','CO-5']),'OD-5':(3,5,['OD-4']),'OD-7':(3.5,7,['OD-5']),
 # recon-min
 'R0':(0.5,0,['QR0']),'R1':(7,2,['R0','CO-2']),'R2':(10.5,3,['R1','CO-4','A2']),'R3':(2.5,4,['R2','CO-5']),
 'R4':(3,5,['R2']),'R5':(2.5,7,['R2']),
 # quality-release
 'QR0':(7.5,0,[]),'QR1':(7.5,1,['QR0','SC1-4']),'QR2':(15.5,2,['QR1']),'QR3':(14,3,['QR2','A3']),
 'QR4':(10,4,['QR3','A7','MU-4']),'QR5a':(7,5,['QR3']),'QR5b':(8,5,['QR4','TF-5a','QR5a']),'QR6':(4,6,['QR5b','RP-6']),
 'QR7':(9.5,7,['QR6','A9','MU-7','RP-7','SC7-1','OD-7','R5','M7','CO-7']),
 # integration (lead)
 'IN-0':(4,0,[]),'IN-1':(6,2,['IN-0','SC1-4']),
 # epr v1 hooks (moto overlay items; schema freeze merged into A3)
 'EPR-H':(1,3,['A3']),
}
def lanes(variant):
    L = {
     'inventory':['M0','M1','M2','M3','M4','M5','M6','M7'],
     'scan-core':['SC0-2','SC0-3','SC0-1','SC0-4','SC1-3','SC1-1','SC1-2','SC1-4','SC1-5','SC2-1','SC2-3','SC2-4','SC2-8','SC2-2','SC2-9','SC2-5','SC2-6','SC2-7','SC4-1','SC5-1','SC7-1'],
     'collectors-a':['CO-1','CO-2','CO-5','CO-7'],'collectors-b':['CO-3','CO-4','CO-6'],
     'map-ui':['MU-0','MU-1','MU-2a','MU-2b','MU-3a','MU-3b','MU-4','MU-5','MU-6','MU-7'],
     'terraform-repro':['TF-0','TF-1','TF-2','TF-5a','TF-5b','RP-6','RP-7'],
     'org-deploy':['OD-0','OD-1','OD-2a','OD-2b','OD-2c','OD-2d','OD-3','OD-4','OD-5','OD-7'],
     'recon':['R0','R1','R2','R3','R4','R5','EPR-H'],
     'quality':['QR0','QR1','QR2','QR3','QR5a','QR4','QR5b','QR6','QR7'],
     'integration':['IN-0','IN-1'],
    }
    if variant == 'team':
        L['scan-core'] = ['SC0-2','SC0-3','SC1-3','SC1-4','SC1-5','SC2-3','SC2-4','SC2-8','SC2-6','SC2-7','SC5-1','SC7-1']
        L['scan-core-2'] = ['SC0-1','SC0-4','SC1-1','SC1-2','SC2-1','SC2-2','SC2-9','SC2-5','SC4-1']
        variant = 'analysis2'
    if variant == 'analysis1':
        L['analysis'] = ['A0','A1','A2','A3','A4','A5','A6','A7','A8','A9']
    else:  # two analysis engineers, second also takes MU-2b
        L['analysis'] = ['A0','A1','A2','A3','A4','A5','A8','A9']
        L['analysis-2'] = ['A6','A7']
        L['map-ui'] = [m for m in L['map-ui'] if m != 'MU-2b']; L['map-ui-2'] = ['MU-2b']
    return L
def schedule(variant):
    L = lanes(variant); lane_of = {m: l for l, ms in L.items() for m in ms}
    assert set(lane_of) == set(M), set(M) ^ set(lane_of)
    fin, start, why = {}, {}, {}
    pending = {l: list(ms) for l, ms in L.items()}; free = {l: 0.0 for l in L}
    while any(pending.values()):
        progressed = False
        for l, ms in pending.items():
            if not ms: continue
            m = ms[0]; d, ph, deps = M[m]
            if all(x in fin for x in deps):
                s = max([free[l]] + [fin[x] for x in deps])
                prev = max(deps, key=lambda x: fin[x]) if deps and max(fin[x] for x in deps) >= free[l] else ('lane:' + l)
                start[m], fin[m], why[m] = s, s + d, prev; free[l] = s + d; ms.pop(0); progressed = True
        if not progressed: sys.exit('deadlock: ' + str({l: ms[:1] for l, ms in pending.items() if ms}))
    # walk back the critical chain from QR7
    chain, m = [], 'QR7'
    while True:
        chain.append(m); w = why[m]
        if w.startswith('lane:'):
            l = w[5:]; seq = L[l]; i = seq.index(m)
            if i == 0: break
            m = seq[i - 1]
        else: m = w
    phases = {}
    for k, (d, ph, _) in M.items(): phases[ph] = max(phases.get(ph, 0), fin[k])
    return fin, list(reversed(chain)), phases
for v in ('analysis1', 'analysis2', 'team'):
    fin, chain, phases = schedule(v)
    print(f'== {v}: release (QR7) finishes on working day {fin["QR7"]:.1f}; total effort {sum(d for d,_,_ in M.values()):.1f} pd')
    print('   phase exit days:', {f'P{k}': round(v_, 1) for k, v_ in sorted(phases.items())})
    print('   critical chain:', ' -> '.join(f'{m}({fin[m]:.0f})' for m in chain))
