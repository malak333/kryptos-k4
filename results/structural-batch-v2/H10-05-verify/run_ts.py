"""Two-square exact solver: control, K4, shuffle null.  Usage: python3 run_ts.py [nshuf]"""
import json
import random
import sys
import time

import fs
import ts

NSHUF = int(sys.argv[1]) if len(sys.argv) > 1 else 200
RULES = [(o, d) for o in ("nat", "rev") for d in "TS"]
READ_G = ["G0", "G1", "R00", "R01", "R10", "R11"]
t0 = time.time()
OUT = {}


def plant(rng, reading, enc_pair, A, B):
    pt = [rng.choice(fs.AL) for _ in range(fs.N)]
    ct = [rng.choice(fs.AL) for _ in range(fs.N)]
    if reading in ("G0", "G1"):
        p = int(reading[1])
        pairs = [(i, i + 1) for i in range(p, fs.N - 1, 2)]
    else:
        p1, p2 = int(reading[1]), int(reading[2])
        pairs = [(i, i + 1) for i in range(p1, 34, 2) if i + 1 <= 34]
        pairs += [(i, i + 1) for i in range(62 if p2 == 0 else 63, fs.N - 1, 2)]
    for i, j in pairs:
        pt[i] = rng.choice(A)
        pt[j] = rng.choice(B)
        ct[i], ct[j] = enc_pair(pt[i], pt[j])
    return "".join(pt), "".join(ct)


rng = random.Random(2024)
ctl = {}
for orient in "VH":
    for order, deg in RULES:
        d = ctl.setdefault(f"{orient}-{order}-{deg}", {"planted": 0, "solvable": 0, "witness_ok": 0, "undecided": 0,
                                                          "impossible": 0, "rand_imp": 0, "rand_total": 0})
        for reading in READ_G:
            for t in range(10):
                S1, S2 = fs.rand_sq(rng), fs.rand_sq(rng)
                pt, ct = plant(rng, reading, lambda a, b: fs.ts_enc(S1, S2, a, b, orient, order, deg),
                               list(S1.pos), list(S2.pos))
                fs.ANCH = {i: pt[i] for i in list(range(21, 34)) + list(range(63, 74))}
                # For H planted texts, the vertical solver must still accept (transposition equivalence).
                st, w, _ = ts.ts_solve(ct, reading, order, deg)
                d["planted"] += 1
                d[st] += 1
                if st == "solvable" and ts.ts_verify(ct, reading, order, deg, w):
                    d["witness_ok"] += 1
                rt = "".join(rng.choice(fs.AL) for _ in range(fs.N))
                st2, _, _ = ts.ts_solve(rt, reading, order, deg)
                d["rand_total"] += 1
                d["rand_imp"] += st2 == "impossible"
        print(orient, order, deg, d, round(time.time() - t0), flush=True)
fs.ANCH = fs.anchors()
OUT["control"] = ctl

k4 = {}
for reading in fs.ALL_READINGS:
    for order, deg in RULES:
        for mem in (True, False):
            st, w, leaves = ts.ts_solve(fs.CT, reading, order, deg, member=mem)
            k4[f"{reading}|{order}-{deg}|{'mem' if mem else 'nomem'}"] = [st, leaves]
print("K4", k4, flush=True)
OUT["k4"] = k4

null = {}
for seed in range(1, NSHUF + 1):
    L = list(fs.CT)
    random.Random(seed).shuffle(L)
    txt = "".join(L)
    for reading in fs.ALL_READINGS:
        for order, deg in RULES:
            st, w, _ = ts.ts_solve(txt, reading, order, deg, budget=100000)
            if st == "solvable":
                assert ts.ts_verify(txt, reading, order, deg, w), (seed, reading, order, deg)
                null.setdefault("solvable_list", []).append([seed, reading, order + "-" + deg])
            k = f"{reading}|{order}-{deg}"
            null.setdefault(k, {}).setdefault(st, 0)
            null[k][st] += 1
    if seed % 50 == 0:
        print("null", seed, round(time.time() - t0), flush=True)
OUT["null"] = null
OUT["seconds"] = round(time.time() - t0, 1)
json.dump(OUT, open("ts_out.json", "w"), indent=1)
print(json.dumps(null))
