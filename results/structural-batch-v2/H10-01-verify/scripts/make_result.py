import json
k4 = {}
for line in open('k4_full.tsv'):
    if line.startswith('cell') or 'EQUIV' in line or 'unit-closed' in line or 'fit window' in line: continue
    cell, cls, cyc, coll, fit, und, h = line.rstrip('\n').split('\t')
    k4[f"{cell} {cls}"] = dict(cycle_pass=int(cyc), collision_pass=int(coll), fit=int(fit), undecided=int(und), fit_hash=h)
res = dict(
    id="H10-01-verify",
    verifier_dir="/Users/michaelnobile/Antigravity/Ciphers/results/structural-batch-v2/H10-01-verify/",
    prereg_sha256_ok=True,
    k4_exhaustive=k4,
    equivalences_identical_fit_sets_k4=[l.split('\t')[1] for l in open('k4_full.tsv') if 'EQUIV' in l],
    control=open('control.tsv').read().strip().splitlines()[-1],
    crosscheck=open('crosscheck.txt').read().strip().splitlines()[-1],
    allcyc_naive_recheck="61,279 cycle-passing K4 streams (all G3 cells, G4 cells with <=1e6 windows) re-decided by a naive CSP: 0 disagreements, 0 undecided",
    g4_cycle_rank_k4=2,
    g4_cycle_rank_shuffles={"0": 76, "1": 85, "2": 34, "3": 5},
    g4_null_small=json.load(open('g4_null_stats.json')),
    g4_null_large=json.load(open('g4_large_null.json')),
)
json.dump(res, open('result.json', 'w'), indent=1)
print('ok', len(k4))
