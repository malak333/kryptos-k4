"""Independent H9-10 check (verifier's own code; the scorer's code is imported only to feed it planted texts).
Per anchor and tableau the key value is found by FORWARD search over k in 0..25 (enc is a bijection in k)."""
import sys, json, random
from collections import defaultdict
sys.path.insert(0, "results/key-source-batch-v1/g2-schedules-verify/common")
import vc
TABS = vc.reg_tableaux()
T6I = [i for i, t in enumerate(TABS) if (t.pname, t.cname) in (("standard", "standard"), ("kryptos", "kryptos"))]
assert len(T6I) == 6
WS = [i for i, c in enumerate(vc.K4) if c == "W"]
assert [w + 1 for w in WS] == [21, 37, 49, 59, 75]

def kfwd(T, p, c):
    ks = [k for k in range(26) if T.e(p, k) == c]
    assert len(ks) == 1
    return ks[0]

def keymat(ct):
    return [[kfwd(T, vc.ANCH[q], ct[q]) for q in vc.AP] for T in TABS]

def idx_restart(ws, L):
    def f(q):
        st = 0
        for w in sorted(ws):
            if w < q: st = w + 1
        return (q - st) % L
    return f

def idx_delete(ws, p):
    nonw = [q for q in range(97) if q not in set(ws)]
    rank = {q: r for r, q in enumerate(nonw)}
    return lambda q: rank[q] % p

def free_cells(K, ws):
    cells = []
    for var, rngp, mk in (("a", range(1, 16), idx_restart), ("b", range(1, 47), idx_delete)):
        for per in rngp:
            f = mk(ws, per)
            cls = [f(q) for q in vc.AP]
            ncls = len(set(cls)); c = 24 - ncls
            surv = []
            for ti, row in enumerate(K):
                first = {}
                if all(first.setdefault(cl, k) == k for cl, k in zip(cls, row)):
                    surv.append(ti)
            for tset, idx in (("T6", T6I), ("Treg", range(len(TABS)))):
                n = len(idx); exp = n * 26.0 ** -c
                cells.append({"variant": var, "set": tset, "period": per, "c": c, "n": n, "expected": exp,
                              "decidable": exp <= 1e-3, "survivors": [i for i in surv if i in set(idx)]})
    return cells

def wcount(K, ws):
    wq = [sum(1 for w in ws if w < q) for q in vc.AP]
    hist = [0] * 25; full = []; best = []
    for ti, row in enumerate(K):
        for a in range(26):
            for b in range(1, 26):
                s = sum(k == (a + b * w) % 26 for k, w in zip(row, wq))
                hist[s] += 1
                if s >= 8: best.append((s, TABS[ti].label(), a, b))
                if s == 24: full.append((ti, a, b))
    return hist, full, best, wq

def g_ok(ct, colf):
    f, b = {}, {}
    for q in vc.AP:
        col = colf(q); p, c = vc.ANCH[q], ct[q]
        if (col, p) in f and f[(col, p)] != c: return False
        if (col, c) in b and b[(col, c)] != p: return False
        f[(col, p)] = c; b[(col, c)] = p
    return True

def g_cells(ct, ws):
    r = {}
    for L in range(1, 16): r[f"a/L{L}"] = g_ok(ct, idx_restart(ws, L))
    for p in range(1, 47): r[f"b/p{p}"] = g_ok(ct, idx_delete(ws, p))
    r["c/segment-mono"] = g_ok(ct, lambda q: sum(1 for w in ws if w < q))
    return r

def insert_w(stream92, ws):
    it = iter(stream92); return "".join("W" if q in set(ws) else next(it) for q in range(97))

if __name__ == "__main__":
    K = keymat(vc.K4)
    cells = free_cells(K, WS)
    res = {"cells": []}
    for c in cells:
        res["cells"].append({k: (len(v) if k == "survivors" else v) for k, v in c.items()})
        if c["survivors"] or not c["decidable"]:
            print(c["variant"], c["set"], c["period"], "c", c["c"], "DEC" if c["decidable"] else "undec", "surv", len(c["survivors"]), "exp", round(c["expected"], 4))
    dec_surv = [c for c in cells if c["decidable"] and c["survivors"]]
    print("decidable cells with survivors:", len(dec_surv))
    hist, full, best, wq = wcount(K, WS)
    bmax = max(i for i, v in enumerate(hist) if v)
    print("wcount w(q) runs:", sorted(set(wq[:13])), sorted(set(wq[13:])), "configs", sum(hist), "best", bmax, hist[bmax], [b for b in best if b[0] == bmax], "full", full)
    g = g_cells(vc.K4, WS)
    print("G impossible:", [k for k, v in g.items() if not v])
    # shuffle null for G (own seed, 10,000 shuffles of non-W letters, W positions fixed)
    rnd = random.Random(101010); NS = 10000; passes = defaultdict(int)
    nonw = [c for i, c in enumerate(vc.K4) if i not in set(WS)]
    for _ in range(NS):
        l = nonw[:]; rnd.shuffle(l); s = insert_w(l, WS)
        for k, v in g_cells(s, WS).items(): passes[k] += v
    gsol = {k: passes[k] / NS for k, v in g.items() if v}
    print("G solvable cells min pass rate:", min(gsol.items(), key=lambda x: x[1]), "n solvable", len(gsol))
    res.update({"wcount": {"configs": sum(hist), "hist": hist, "best": bmax, "n_best": hist[bmax], "full": full,
                           "fw_expected": sum(hist) * vc.binom_tail(24, bmax)},
                "G": {k: {"k4": v, "shuffle_pass_rate": passes[k] / NS} for k, v in g.items()},
                "decidable_cells_with_survivors": len(dec_surv)})
    json.dump(res, open("verify_h910_k4.json", "w"), indent=1)
