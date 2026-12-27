import sys, json, random
sys.path.insert(0, "results/key-source-batch-v1/g4-chao-trifid-verify/H9-09")
from vtrifid import *
rng = random.Random(4242); out = []
for t in range(60):
    p = rng.randrange(2, 14); cube = random_cube(rng)
    pt = [rng.choice(SYMS[:26]) for _ in range(97)]
    for q, ch in ANCH.items(): pt[q] = ch
    ct = trifid_encrypt("".join(pt), cube, p)
    q = rng.choice(sorted(ANCH)); bad = dict(ANCH); bad[q] = rng.choice([c for c in SYMS[:26] if c != ANCH[q]])
    sol = solve(ct, bad, p)
    ok = sol is not None and all(trifid_decrypt(ct, sol, p)[x] == ch for x, ch in bad.items())
    out.append({"p": p, "pos": q, "from": ANCH[q], "to": bad[q], "sat_at_planted_p": sol is not None, "verified": ok if sol else None})
r = {"n": len(out), "n_still_sat": sum(x["sat_at_planted_p"] for x in out), "all_sat_verified": all(x["verified"] for x in out if x["sat_at_planted_p"]), "trials": out}
json.dump(r, open("corrupt_result.json", "w"), indent=1); print({k: v for k, v in r.items() if k != "trials"})
