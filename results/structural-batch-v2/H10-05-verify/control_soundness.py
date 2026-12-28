"""Soundness test of the free four-square solver: 480 planted texts (seed 99), must never say impossible."""
import json
import random
from collections import Counter

import fs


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


c = Counter()
rng = random.Random(99)
for reading in ["G0", "G1", "R00", "R01", "R10", "R11", "R00'", "R10'"]:
    for k in range(60):
        P1, C1, C2, P2 = (fs.rand_sq(rng) for _ in range(4))
        pt, ct = plant(rng, reading.rstrip("'"), lambda a, b: fs.fs_enc(P1, C1, C2, P2, a, b), list(P1.pos), list(P2.pos))
        fs.ANCH = {i: pt[i] for i in list(range(21, 34)) + list(range(63, 74))}
        st, w, n = fs.fs_free_solve(ct, reading, budget=3000000, want_witness=True)
        ok = fs.fs_verify_witness(ct, reading, w)[0] if st == "solvable" else None
        c[f"{st}|witness_ok={ok}"] += 1
print(dict(c))
json.dump(dict(c), open("control_soundness.json", "w"), indent=1)
