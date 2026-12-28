"""Expand family-(d) partition-representative results to all 351 cells. Later files override earlier ones
(only decided results override)."""
import sys, json
from vcore import *
rep = {}
for (p, s) in CELLS:
    rep.setdefault(groups(p, s), (p, s))
res = {}
for fn in sys.argv[1:]:
    for line in open(fn):
        f = line.rstrip('\n').split('\t')
        if f[0] != 'K4': continue
        ks, p, s, r, nodes, ver = f[1], int(f[2]), int(f[3]), f[4], int(f[5]), f[6]
        if r == 'solvable': assert ver == 'Some(true)', line
        key = (ks, groups(p, s))
        if key not in res or r != 'undecided':
            res[key] = (r, nodes, f[7] if len(f) > 7 else '')
out = {}
for ks in ('III-V', 'III-B', 'IV-V', 'IV-B'):
    per = {}
    for (p, s) in CELLS:
        per[(p, s)] = res[(ks, groups(p, s))][0]
    nv = [c for c in CELLS if checks(*c) > 0]
    cnt = {k: sum(per[c] == k for c in nv) for k in ('solvable', 'impossible', 'undecided')}
    allimp = [p for p in range(1, 27) if all(per[(p, s)] == 'impossible' for s in range(p))]
    print(ks, 'nonvacuous counts', cnt, 'vacuous', [c for c in CELLS if checks(*c) == 0])
    print('  impossible at every shift:', allimp)
    for p in range(1, 27):
        sol = [s for s in range(p) if per[(p, s)] == 'solvable']
        und = [s for s in range(p) if per[(p, s)] == 'undecided']
        print(f'  p={p:2d} solvable s={sol} undecided s={und}')
    out[ks] = {f'{p},{s}': per[(p, s)] for (p, s) in CELLS}
json.dump(out, open('d_cells.json', 'w'), indent=0)
