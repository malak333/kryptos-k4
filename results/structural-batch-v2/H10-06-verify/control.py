import sys, os; sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import numpy as np, json, time
from vcore import *
labels, table = build_tableaux()
AL = dict(ALPHS)
NSH = int(os.environ.get("NSH", 100)); NTXT = int(os.environ.get("NTXT", 6))
rng = None
def make_text(keyfun):
    t = int(rng.integers(len(labels))); pn, cn, s = labels[t]
    pt = rng.integers(0, 26, 97)
    for n, p in enumerate(POS): pt[p] = PT[n]
    k, info = keyfun()
    ct = "".join(chr(65 + encrypt_letter(AL[pn], AL[cn], s, int(pt[i]), int(k[i]))) for i in range(97))
    return t, ct, k, info
def lin():
    a = int(rng.integers(1, 26)); b = int(rng.integers(26)); return (a * np.arange(97) + b) % 26, dict(a=a, b=b)
def per():
    p = int(rng.integers(3, 13)); base = rng.integers(0, 26, p); return base[np.arange(97) % p], dict(p=p)
def shf():
    d = int(rng.integers(40, 43)); delta = int(rng.integers(26)); k = rng.integers(0, 26, 97)
    for i in RUN1:
        if i + d in RUN2: k[i + d] = (k[i] + delta) % 26
    return k, dict(d=d, delta=delta)
def iid():
    return rng.integers(0, 26, 97), {}
def signature(fam, K, info):
    """boolean per tableau: carries the planted relation exactly"""
    if fam == "linear":
        return stats(K)["AP"] == len(APW)
    if fam == "periodic":
        p = info["p"]; m = np.array([(POS[a] - POS[b]) % p == 0 for a, b in PAIRS])
        return (K[:, PI[m]] == K[:, PJ[m]]).all(1)
    if fam == "shifted":
        a, b = XD[info["d"]]; diff = (K[:, b] - K[:, a]) % 26
        return (diff == diff[:, :1]).all(1)
    return np.zeros(K.shape[0], bool)
DET = ["EQ_max", "XD_max", "AP_max", "XDmult_max", "EQ_total", "XD_total", "AP_total"]
def job(args):
    fam, n = args
    global rng
    rng = np.random.default_rng([20261228, ["linear", "periodic", "shifted", "random"].index(fam), n])
    kf = dict(linear=lin, periodic=per, shifted=shf, random=iid)[fam]
    t, ct, k, info = make_text(kf)
    Kt = keys_for(table, ct)
    assert (Kt[t] == k[POS]).all()
    sig = signature(fam, Kt, info) if fam != "random" else None
    obs = summary(stats(Kt))
    nulls = np.array([[summary(stats(keys_for(table, shuffled(ct, s))))[d] for d in DET] for s in range(1, NSH + 1)])
    pv = {d: float(((nulls[:, j] >= obs[d]).sum() + 1) / (NSH + 1)) for j, d in enumerate(DET)}
    rec = dict(family=fam, n=n, true=labels[t], info=info, obs={d: obs[d] for d in DET}, p=pv)
    if sig is not None:
        twin = t + 2 if labels[t][2] == "vigenere" else (t - 2 if labels[t][2] == "variant-beaufort" else None)
        wrong = [x for x in np.nonzero(sig)[0].tolist() if x != t and x != twin]
        rec.update(true_found=bool(sig[t]), twin_has=bool(sig[twin]) if twin is not None else None,
                   wrong_with_sig=len(wrong), wrong_checked=len(labels) - 1 - (twin is not None))
    print(rec, flush=True)
    return rec
from multiprocessing import Pool
FAMS = ["linear", "periodic", "shifted", "random"]
NRND = int(os.environ.get("NRND", NTXT))
jobs = [(f, n) for f in FAMS[:3] for n in range(NTXT)] + [("random", n) for n in range(NRND)]
import multiprocessing as mp
with mp.get_context("fork").Pool(int(os.environ.get("PROCS", 8))) as pool:
    recs = pool.map(job, jobs, chunksize=1)
out = {f: [r for r in recs if r["family"] == f] for f in FAMS}
json.dump(out, open("control_result.json", "w"), indent=1)
for fam, recs in out.items():
    line = {d: sum(r["p"][d] <= 1 / (NSH + 1) + 1e-12 for r in recs) for d in DET}
    line05 = {d: sum(r["p"][d] < 0.05 for r in recs) for d in DET}
    print(fam, "n=", len(recs), "found", sum(r.get("true_found", False) for r in recs), "wrong", sum(r.get("wrong_with_sig", 0) for r in recs),
          "\n  p=min:", line, "\n  p<0.05:", line05)
