"""Compare verifier null rows (TSV) with the analyst's linear_k4_null200.json, cell by cell."""
import json, sys, collections
A = '/Users/michaelnobile/Antigravity/Ciphers/results/structural-batch-v2/H10-01/linear_k4_null200.json'
d = json.load(open(A))
an = {}
for r in d['rows']:
    an[(r['seed'], r['variant'], r['sign'], r['m'], r['L'])] = r
stats = collections.Counter()
mism = []
for path in sys.argv[1:]:
    for line in open(path):
        if line.startswith('seed'):
            continue
        seed, cell, cls, cyc, coll, fit, und = line.rstrip('\n').split('\t')
        m = int(cell.split()[0][2:]); L = int(cell.split()[1][2:])
        var, sign = cls.split()
        key = (int(seed), var, sign, m, L)
        r = an.get(key)
        if r is None:
            stats['missing_in_analyst'] += 1; continue
        if int(und) != 0:
            stats['verifier_undecided'] += 1
        if not r['exact']:
            stats['analyst_sampled'] += 1
            continue
        stats['compared'] += 1
        if int(fit) != r['fit']:
            mism.append(('fit', key, int(fit), r['fit']))
        if var in ('G3', 'G4') and int(cyc) != r['uf_pass']:
            # analyst uf_pass may include the collision test; record separately
            stats['cyc_vs_ufpass_differ'] += 1
            if int(coll) != r['uf_pass'] and int(cyc) != r['uf_pass']:
                mism.append(('uf', key, int(cyc), int(coll), r['uf_pass']))
print(dict(stats))
print('fit mismatches:', sum(1 for x in mism if x[0]=='fit'))
for x in mism[:20]:
    print(x)
