import json, random, sys, time
import numpy as np
sys.path.insert(0, "results/key-source-batch-v1/corpora/H9-18-verify")
from v918 import *

OUT = "results/key-source-batch-v1/corpora/H9-18-verify/"
res = {}
cor = load_corpora()
cfgs = configs()
perms, n15, dups = permutations()
res["perm_count"] = len(perms); res["carved_distinct"] = n15; res["double_rot_dups_removed"] = dups
res["perm_labels"] = [p[0] for p in perms]
print("perms", len(perms), "carved", n15, "dups", dups, flush=True)
offs = sum(len(a) - 96 for a in cor.values())
print("registered offsets", offs)
res["registered_offsets"] = offs

rng = random.Random(20261227)
def synth_plain():
    P = [rng.randrange(26) for _ in range(N)]
    for pos, p in anchors():
        P[pos] = p
    return P

# ---- controls with my own encryption ----
controls = []
def plant(perm_lab, which, cfg_idx, cname, off):
    order = dict(perms)[perm_lab]
    P = synth_plain()
    key = [int(x) for x in cor[cname][off:off + N]]
    C = encrypt(P, key, order, which, cfgs[cfg_idx])
    assert decrypt(C, key, order, which, cfgs[cfg_idx]) == P
    # scan only the planted perm (all orders, all cfgs, all corpora) for speed, plus full-perm scan of planted corpus
    h, hits, _, _ = scan(C, [(perm_lab, order)], cor, cfgs, record_min=24)
    ok = any(x["perm"] == perm_lab and x["order"] == which and x["cfg"] == cfg_label(cfgs[cfg_idx])
             and x["corpus"] == cname and x["offset"] == off for x in hits)
    rec = dict(perm=perm_lab, order=which, cfg=cfg_label(cfgs[cfg_idx]), corpus=cname, offset=off,
               recovered_24=ok, n_full_hits=len(hits), full_hits=hits[:5], best=int(np.nonzero(h)[0].max()))
    print("control", rec, flush=True)
    controls.append(rec)
    return ok

kv = [i for i, c in enumerate(cfgs) if cfg_label(c) == "vigenere pt=kryptos ct=kryptos key=pt"][0]
for which in "AB":
    off = rng.randrange(0, len(cor["k1k3-plain"]) - 96)
    assert plant("carved-e", which, kv, "k1k3-plain", off)
# extra random plants across perms/configs/corpora incl. end-of-corpus offsets
for t in range(12):
    pl = rng.choice(perms)[0]; which = rng.choice("AB"); ci = rng.randrange(18)
    cn = rng.choice(list(cor)); L = len(cor[cn])
    off = L - 97 if t % 4 == 0 else rng.randrange(0, L - 96)
    assert plant(pl, which, ci, cn, off)
res["controls"] = controls

# ---- K4 scan ----
C = [ord(ch) - 65 for ch in K4]
t0 = time.time()
hist, hits, perbest, total = scan(C, perms, cor, cfgs, record_min=9)
print("scan time", time.time() - t0, "total", total, flush=True)
best = int(np.nonzero(hist)[0].max())
p = binom_tail(24, best, 1 / 26)
res.update(total_configs=int(total), histogram=hist.tolist(), best=best, p_tail_best=p,
           familywise_expected=total * p, full_matches=int(hist[24]),
           expected_hist=[total * math.comb(24, k) * (1/26)**k * (25/26)**(24-k) for k in range(25)],
           hits_ge9=hits, per_perm_best=perbest)
print("hist", hist.tolist(), "best", best, "FWE", total * p, flush=True)
for h in hits:
    if h["score"] >= best:
        print(h)
# extra offset reading
h2, hits2, _, tot2 = scan(C, perms, cor, cfgs, offset_mode="extra", record_min=7)
b2 = int(np.nonzero(h2)[0].max())
res["extra_offsets"] = dict(total=int(tot2), histogram=h2.tolist(), best=b2, hits_ge7=hits2)
print("extra", tot2, b2)
# sensitivity reading: opposite direction convention (every permutation inverted)
inv_perms = [(l + " [as-inverse]", inv(o)) for l, o in perms]
h3, hits3, pb3, tot3 = scan(C, inv_perms, cor, cfgs, record_min=10)
b3 = int(np.nonzero(h3)[0].max())
res["opposite_direction"] = dict(total=int(tot3), histogram=h3.tolist(), best=b3, hits_ge10=hits3,
                                 familywise_expected=tot3 * binom_tail(24, b3, 1/26))
print("opposite direction", tot3, b3, h3.tolist()[8:])
json.dump(res, open(OUT + "result.json", "w"), indent=1)
