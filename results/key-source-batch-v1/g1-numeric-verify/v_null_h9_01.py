import sys, os, json
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
import numpy as np
from vlib import *
import v_h9_01 as V
rng = np.random.default_rng(424242)
streams = [(V.stream(c, g, ph), np.array(st)) for c, g, ph, st in V.configs()]
bests = []
for _ in range(30):
    ct = "".join(rng.permutation(list(CT)))
    K = implied_all(ct)
    bests.append(max(int(score_stream_starts(S, st, K).max()) for S, st in streams))
r = {"shuffles": 30, "bests": bests, "frac_ge_8": sum(b >= 8 for b in bests) / 30,
     "familywise_expected_best8": 2_400_000 * binom_sf(24, 8)}
print(r); json.dump(r, open(os.path.join(HERE, "v_null_h9_01.json"), "w"))
