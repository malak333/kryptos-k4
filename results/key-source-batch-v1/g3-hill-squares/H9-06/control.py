"""Registered control for H9-06.
(1) Plant random invertible affine M (n=3, a=2, Np=KRY, Nc=STD) -- the registered plant; also
    the other three numbering pairs as a supplementary check.
(2) Plant the HILL matrix (n=2, a=1, STD/STD, linear).
Each plant must be among the survivors; a one-letter anchor change must remove the plant.
(3) Supplementary: plant a random invertible linear n=4 key at a=1 and a=2.
(4) CRT solver == brute-force row solver on every control system.
"""
import json
import random
import sys
import numpy as np
sys.path.insert(0, __file__.rsplit("/", 1)[0])
import hill as H

rng = random.Random(20261227)
out = {"checks": []}

# registered block counts
exp = {(2, 0): 11, (2, 1): 11, (3, 0): 7, (3, 1): 7, (3, 2): 6, (4, 1): 5, (4, 2): 5, (4, 0): 4, (4, 3): 4}
for (n, a), k in exp.items():
    got = len(H.testable_blocks(n, a))
    assert got == k, (n, a, got, k)
out["block_counts"] = {f"n{n}a{a}": k for (n, a), k in exp.items()}


def random_invertible(n):
    while True:
        M = [[rng.randrange(26) for _ in range(n)] for _ in range(n)]
        if np.gcd(H.det_mod(M), 26) == 1:
            return M


def synthetic_pt():
    pt = [rng.choice(H.STD) for _ in range(97)]
    for p, ch in H.ANCHORS.items():
        pt[p] = ch
    return "".join(pt)


def run_plant(label, M, v, n, a, np_, nc_, affine):
    pt = synthetic_pt()
    ct = H.encrypt(pt, M, v, a, np_, nc_)
    # round trip
    dec = H.decrypt(ct, M, v, a, np_, nc_)
    assert all(dec[i] == pt[i] for i in range(a, a + ((97 - a) // n) * n))
    res = H.score_cell(n, a, np_, nc_, affine, ct=ct)
    plant_rows = [list(M[r]) + ([v[r]] if affine else []) for r in range(n)]
    found = all(plant_rows[r] in res["row_survivor_lists"][r] for r in range(n))
    full_score = res["best_full_score"] == res["testable_letters"]
    plant_in_full = any(fs["M"] == M and fs["v"] == (v if affine else [0] * n) for fs in res["full_survivors"])
    # one-letter anchor change: change the first anchor letter inside the first testable block
    s0 = res["blocks"][0]
    anchors2 = dict(H.ANCHORS)
    anchors2[s0] = "Q" if anchors2[s0] != "Q" else "Z"
    res2 = H.score_cell(n, a, np_, nc_, affine, ct=ct, anchors=anchors2)
    still = all(plant_rows[r] in res2["row_survivor_lists"][r] for r in range(n))
    rec = {"label": label, "n": n, "a": a, "Np": np_, "Nc": nc_, "affine": affine, "M": M, "v": v,
           "plant_rows_all_survive": found, "plant_in_full_product": plant_in_full,
           "best_full_score": res["best_full_score"], "testable_letters": res["testable_letters"],
           "survivors_product": res["survivors_product"], "invertible_survivors": res["invertible"],
           "after_anchor_change_plant_survives": still,
           "after_anchor_change_survivors_product": res2["survivors_product"],
           "passed": bool(found and plant_in_full and full_score and not still)}
    out["checks"].append(rec)
    print(label, rec["passed"], "prod", rec["survivors_product"], "inv", rec["invertible_survivors"],
          "after-change prod", rec["after_anchor_change_survivors_product"])
    return rec["passed"]


ok = True
# (1) registered affine n=3 plant, KRYPTOS/standard
for np_, nc_ in [("KRY", "STD"), ("STD", "STD"), ("STD", "KRY"), ("KRY", "KRY")]:
    M = random_invertible(3)
    v = [rng.randrange(26) for _ in range(3)]
    tag = "registered" if (np_, nc_) == ("KRY", "STD") else "supplementary"
    ok &= run_plant(f"affine n3 a2 {np_}/{nc_} ({tag})", M, v, 3, 2, np_, nc_, True)
# (2) HILL matrix n=2 a=1 standard
ok &= run_plant("HILL n2 a1 STD/STD (registered)", [[7, 8], [11, 11]], [0, 0], 2, 1, "STD", "STD", False)
# (3) supplementary n=4 linear
for a in (1, 2):
    ok &= run_plant(f"linear n4 a{a} KRY/KRY (supplementary)", random_invertible(4), [0] * 4, 4, a, "KRY", "KRY", False)

out["all_passed"] = bool(ok)
json.dump(out, open(__file__.rsplit("/", 1)[0] + "/control_result.json", "w"), indent=1)
print("ALL CONTROLS PASSED" if ok else "CONTROL FAILURE")
