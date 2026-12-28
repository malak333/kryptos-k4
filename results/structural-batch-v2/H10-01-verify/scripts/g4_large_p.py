"""G4 large-cell null: combine verifier-exact counts (rank-2/3 seeds, seeds 179/181)
with the analyst's values for the rest; report how many shuffles have count >= K4,
and by provenance."""
import json, collections
K4 = {(10,7):3834,(10,8):41178,(26,5):4860,(26,6):137952}
rank = {int(a): int(b) for a, b in (l.split() for l in open('structure_seeds.txt'))}
d = json.load(open('../H10-01/linear_k4_null200.json'))
an = {(r['seed'], r['m'], r['L']): r for r in d['rows'] if r['variant']=='G4' and r['sign']=='vigenere'}
mine = {}
for path in ['null_G4vig_large_rank23.tsv', 'null_G4vig_close_seeds.tsv']:
    try:
        for line in open(path):
            s, cell, cls, cyc, coll, fit, und = line.rstrip('\n').split('\t')
            m = int(cell.split()[0][2:]); L = int(cell.split()[1][2:])
            mine[(int(s), m, L)] = (int(fit), int(und))
    except FileNotFoundError:
        pass
out = {}
for cell, k4 in K4.items():
    m, L = cell
    ge = 0; prov = collections.Counter(); agree = 0; disagree = []; und_total = 0
    for s in range(1, 201):
        r = an[(s, m, L)]
        if (s, m, L) in mine:
            v, u = mine[(s, m, L)]; und_total += u
            prov['verifier_exact'] += 1
            if r['exact']:
                if r['fit'] == v: agree += 1
                else: disagree.append((s, v, r['fit']))
            ge_s = v >= k4
            if u and v < k4 <= v + u: ge_s = None
        else:
            v = r['fit'] if r['exact'] else r['fit_estimate']
            prov['analyst_exact' if r['exact'] else 'analyst_sampled'] += 1
            ge_s = v >= k4
        ge += bool(ge_s)
    out[f"m={m} L={L}"] = dict(k4=k4, ge_k4=ge, p_add_one=(1+ge)/201, provenance=dict(prov),
                               verifier_vs_analyst_exact_agree=agree, disagree=disagree, verifier_undecided_streams=und_total)
    print(f"m={m} L={L}", out[f"m={m} L={L}"])
json.dump(out, open('g4_large_null.json', 'w'), indent=1)
