import sys, json, re, random
import numpy as np
sys.path.insert(0, "results/key-source-batch-v1/g5-layout-text-verify/common")
from vlib import *
H = {h["id"]: h for h in json.load(open("experiments/key-source-batch/hypotheses-v1.json"))["accepted"]}["H9-22"]
m = H["material"]
I1 = re.search(r"\(I1\) ([A-Z]+) \(49", m).group(1)
assert re.search(r"\(I2\) I1 \+ JOHNVIIIXXXII \(62\)", m)
I2 = I1 + "JOHNVIIIXXXII"
I3 = re.search(r"\(I3\) ([A-Z]+) \(94", m).group(1)
assert (len(I1), len(I2), len(I3)) == (49, 62, 94)
TEXTS = {}
for nm, s in (("I1", I1), ("I2", I2), ("I3", I3)):
    TEXTS[nm + "-fwd"] = s; TEXTS[nm + "-rev"] = s[::-1]
def configs(alphas):
    out = []
    for P in alphas:
        for Q in alphas:
            for s in SIGNS:
                kas = [("key=pt", P)] if P == Q else [("key=pt", P), ("key=ct", Q)]
                for kl, ka in kas: out.append((P, Q, s, kl, ka))
    return out
PRIM = configs([STDA, KRYA]); SEC = configs(reg_alphas())
assert len(PRIM) == 18 and len(SEC) == 8103
APOS = np.array(sorted(ANCH))
# implied keys via a lookup table built by brute-force encipher (independent of algebra)
def implied_table(P, Q, s):
    T = {}
    for p in STDA:
        for k in range(26): T[(p, encipher(p, k, P, Q, s))] = k
    return T
def scan(text, cfgs, ct=K4, anchors=ANCH):
    n = len(text); cyc = (np.arange(n)[:, None] + APOS[None, :]) % n
    cache = {}; res = []
    for P, Q, s, kl, ka in cfgs:
        if ka not in cache: cache[ka] = np.array([ka.index(ch) for ch in text])[cyc]
        T = implied_table(P, Q, s)
        imp = np.array([T[(anchors[q], ct[q])] for q in sorted(anchors)])
        res.append(((P[:8], Q[:8], s, kl), (cache[ka] == imp[None, :]).sum(1)))
    return res
out = {}
# plants (my encryption) at wrapping offsets for each text, on primary and some secondary configs; check with scorer's scan too
sys.path.insert(0, "results/key-source-batch-v1/g5-layout-text/H9-22")
import score_h9_22 as SC
sc_sec = SC.configs(SC.registered_alphabets())
pl = []
rng = random.Random(99)
for i in range(12):
    ci = rng.randrange(len(SEC)); P, Q, s, kl, ka = SEC[ci]
    L = rng.choice([49, 62, 94]); text = "".join(chr(65 + rng.randrange(26)) for _ in range(L))
    o = L - 30 + rng.randrange(20)  # wrapping offset
    pt = rand_pt(900 + i)
    ct = "".join(encipher(pt[j], ka.index(text[(o + j) % L]), P, Q, s) for j in range(97))
    mine = scan(text, [SEC[ci]], ct=ct)[0][1]
    th = dict(SC.scan(text, [sc_sec[ci]], ct=ct))
    thm = list(th.values())[0]
    pl.append(dict(cfg=(P[:8], Q[:8], s, kl), L=L, o=o, mine_at_o=int(mine[o]), scorer_at_o=int(thm[o]), scorer_cfg_label=list(th)[0]))
    print(pl[-1])
out["plants"] = pl
def summ(cfgs):
    hist = np.zeros(25, np.int64); n = 0; best = -1; bl = []
    for nm, s in TEXTS.items():
        for lab, mm in scan(s, cfgs):
            n += len(mm); hist += np.bincount(mm, minlength=25)
            mx = int(mm.max())
            rows = [dict(text=nm, cfg=lab, offset=int(o), matches=mx) for o in np.nonzero(mm == mx)[0]]
            if mx > best: best, bl = mx, rows
            elif mx == best: bl += rows
    return dict(configs=n, hist=hist.tolist(), best=best, n_best=len(bl), best_rows=bl, fwe=n * btail(24, best))
out["primary"] = summ(PRIM); out["secondary"] = summ(SEC)
sres = json.load(open("results/key-source-batch-v1/g5-layout-text/H9-22/result.json"))
out["agree"] = dict(primary=out["primary"]["hist"] == sres["primary"]["histogram"], secondary=out["secondary"]["hist"] == sres["secondary"]["histogram"])
json.dump(out, open("result.json", "w"), indent=1)
for k in ("primary", "secondary"): print(k, {kk: vv for kk, vv in out[k].items() if kk != "best_rows"})
print(out["agree"])
