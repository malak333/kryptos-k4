import numpy as np, json
from vcore import *
cls = {}
for c in CELLS: cls.setdefault(groups(*c), []).append(c)
w = {g: sum(1 for c in cs if checks(*c) > 0) for g, cs in cls.items()}
k4 = json.load(open('d_cells.json'))
stats = {}
res = {}
for l in open('raw/null_d_fc_1e5.tsv'):
    f = l.split('\t')
    res[(f[0], f[1], groups(int(f[2]), int(f[3])))] = f[4]
seeds = [f'seed{i}' for i in range(1, 201)]
out = {}
for ks in ('III-V', 'III-B', 'IV-V'):
    lo = []; hi = []; und = 0
    for sd in seeds:
        a = b = 0
        for g in cls:
            r = res[(sd, ks, g)]
            if r == 'solvable': a += w[g]; b += w[g]
            elif r == 'undecided': b += w[g]; und += 1
        lo.append(a); hi.append(b)
    lo = np.array(lo); hi = np.array(hi)
    kv = sum(1 for c in CELLS if checks(*c) > 0 and k4[ks][f'{c[0]},{c[1]}'] == 'solvable')
    out[ks] = dict(k4=kv, null_mean_undecided_as_no=float(lo.mean()), sd=float(lo.std(ddof=1)),
                   p_ge_lo=float((lo >= kv).mean()), p_ge_hi=float((hi >= kv).mean()), null_undecided_class_problems=und)
    print(ks, out[ks])
json.dump(out, open('null_d_summary.json', 'w'), indent=1)
