"""G4 null statistics from verifier TSV, by cell, plus cycle-rank stratification."""
import sys, collections, statistics as st, json
K4 = {(10,2):0,(10,3):0,(10,4):3,(10,5):39,(10,6):412,(10,7):3834,(10,8):41178,(26,2):0,(26,3):0,(26,4):0,(26,5):4860,(26,6):137952}
rank = {}
for line in open('structure_seeds.txt'):
    s, r = line.split(); rank[int(s)] = int(r)
d = collections.defaultdict(dict)
for path in sys.argv[1:]:
    for line in open(path):
        if line.startswith('seed'): continue
        seed, cell, cls, cyc, coll, fit, und = line.rstrip('\n').split('\t')
        if not cls.startswith('G4'): continue
        m = int(cell.split()[0][2:]); L = int(cell.split()[1][2:])
        d[(m, L)][int(seed)] = int(fit)
out = {}
for (m, L), v in sorted(d.items()):
    k4 = K4[(m, L)]
    vals = list(v.values())
    ge = sum(1 for x in vals if x >= k4)
    solv = sum(1 for x in vals if x > 0)
    byr = collections.defaultdict(list)
    for s, x in v.items(): byr[rank[s]].append(x)
    strat = {r: (len(xs), st.median(xs), sum(1 for x in xs if x >= k4)) for r, xs in sorted(byr.items())}
    print(f"m={m} L={L} n={len(vals)} K4={k4} median={st.median(vals)} solvable={solv} ge_K4={ge} p(add-one)={(1+ge)/(1+len(vals)):.3f} by_rank(n,median,ge)={strat}")
    out[f"m={m} L={L}"] = dict(n=len(vals), k4=k4, median=st.median(vals), solvable=solv, ge_k4=ge, by_rank={str(r): s for r, s in strat.items()})
json.dump(out, open('g4_null_stats.json', 'w'), indent=1)
