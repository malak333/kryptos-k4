"""H9-09: score K4 at periods 2..97 (exact), certificates, and 10,000-shuffle null per period."""
import sys, json, random, time
from multiprocessing import Pool
D = "results/key-source-batch-v1/g4-chao-trifid/H9-09"
sys.path.insert(0, D)
from trifid_ref import *
from solver2 import solve2
NSHUF = 10000
def certificate(cls):
    trip = {}
    for s in range(27): trip.setdefault(tuple(cls[3*s+u] for u in range(3)), []).append(s)
    return ["".join('+' if x == 26 else chr(65+x) for x in v) for v in trip.values() if len(v) > 1]
def shuffles():
    rng = random.Random(20261227)
    out = []
    for _ in range(NSHUF):
        l = list(CT); rng.shuffle(l); out.append("".join(l))
    return out
def null_period(p):
    sh = shuffles(); passes = 0; x2 = 0; disagree = 0; sols = []
    for i, ct in enumerate(sh):
        cls = classes(equalities(ct, ANCH, p))
        sat, cube, _ = solve(cls)
        if sat:
            assert all(decipher(ct, cube, p)[q] == ch for q, ch in ANCH.items())
            passes += 1
            if len(sols) < 3: sols.append(i)
        if i < 300:  # independent solver cross-check on the first 300 shuffles of every period
            x2 += 1; disagree += int(solve2(cls) != sat)
    return p, passes, x2, disagree, sols
if __name__ == "__main__":
    t0 = time.time()
    k4 = []
    for p in range(2, 98):
        cls = classes(equalities(CT, ANCH, p))
        sat, cube, nodes = solve(cls); sat2 = solve2(cls)
        cert = certificate(cls)
        row = {"period": p, "solvable": sat, "solver2_solvable": sat2, "dfs_nodes": nodes,
               "n_classes": len(set(cls)), "forced_identical_triples_certificate": cert}
        if sat:
            row["cube"] = {('+' if s == 26 else chr(65+s)): CELLS[c] for s, c in cube.items()}
            row["decryption"] = decipher(CT, cube, p)
        k4.append(row)
    with Pool(8) as pool:
        null = pool.map(null_period, range(2, 98))
    r = {p: n / NSHUF for p, n, _, _, _ in null}
    res = {"hypothesis": "H9-09", "periods": [2, 97], "k4": k4,
           "k4_solvable_periods": [x["period"] for x in k4 if x["solvable"]],
           "solver_disagreements_k4": sum(x["solvable"] != x["solver2_solvable"] for x in k4),
           "all_k4_unsat_have_identical_triple_certificate": all(x["solvable"] or x["forced_identical_triples_certificate"] for x in k4),
           "null_shuffles_per_period": NSHUF, "null_seed": 20261227,
           "null_pass_counts": {p: n for p, n, _, _, _ in null}, "r_p": r,
           "expected_chance_solvable_periods_sum_r_p": sum(r.values()),
           "null_solver2_crosscheck_instances": sum(x for _, _, x, _, _ in null),
           "null_solver2_disagreements": sum(d for _, _, _, d, _ in null),
           "null_example_solvable_shuffle_indices": {p: s for p, _, _, _, s in null if s},
           "elapsed_s": time.time() - t0}
    json.dump(res, open(D + "/result.json", "w"), indent=1)
    print({k: v for k, v in res.items() if k not in ("k4", "r_p", "null_pass_counts")})
    print("pass counts", {p: n for p, n, _, _, _ in null if n})
