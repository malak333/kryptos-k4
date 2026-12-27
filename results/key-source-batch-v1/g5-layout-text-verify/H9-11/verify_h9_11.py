import sys, json, re, itertools
import numpy as np
sys.path.insert(0, "results/key-source-batch-v1/g5-layout-text-verify/common")
from vlib import *

H = {h["id"]: h for h in json.load(open("experiments/key-source-batch/hypotheses-v1.json"))["accepted"]}["H9-11"]
lines = dict(re.findall(r"(L\d) '([^']*)'", H["material"]))
assert sorted(lines) == ["L%d" % i for i in range(1, 8)], lines
reg107 = re.search(r"stream is 107 letters.*?: ([A-Z]+)\.", H["material"]).group(1)
reg81 = re.search(r"standalone E tokens: ([A-Z]+) \(81", H["material"]).group(1)

def toks(name, spelling):
    t = lines[name].replace("|", " ").split()
    return [spelling if x == "INTERPRETATIT" else x for x in t]

def build(order, spelling, rev, mode):
    # mode: 'E107' (all tokens), 'E106' (drop L5 final E token), 'S81' (drop every standalone E token)
    out = ""
    for nm in order:
        t = toks(nm, spelling)
        if mode == "E106" and nm == "L5":
            assert t[-1] == "E"; t = t[:-1]
        if mode == "S81": t = [x for x in t if x != "E"]
        s = "".join(t)
        out += s[::-1] if rev else s
    return out

W = ["L1", "L2", "L3", "L4", "L5", "L6", "L7"]
assert build(W, "INTERPRETATIT", False, "E107") == reg107 and len(reg107) == 107
assert build(W, "INTERPRETATIT", False, "S81") == reg81 and len(reg81) == 81
assert len(build(W, "INTERPRETATIT", False, "E106")) == 106

APOS = np.array(sorted(ANCH))
CFG = [(A, s) for A in (STDA, KRYA) for s in SIGNS]

def implied_vec(ct, anchors=ANCH):
    return [np.array([implied(anchors[q], ct[q], A, A, s) for q in sorted(anchors)]) for A, s in CFG]

def scores(S, cyclic, imp):
    n = len(S); res = []
    for ci, (A, s) in enumerate(CFG):
        idx = np.array([A.index(ch) for ch in S])
        if cyclic:
            g = idx[(np.arange(n)[:, None] + APOS[None, :]) % n]
        else:
            # key at K4 position i = S[o+i], o in 0..len-97
            g = idx[np.arange(n - 96)[:, None] + APOS[None, :]]
        res.append((ci, (g == imp[ci][None, :]).sum(1)))
    return res

def run(orders, imp, dirs=(False, True)):
    hist = np.zeros(25, np.int64); n = 0; full = []; best = -1; bl = []
    for oi, order in orders:
        for sp in ("INTERPRETATIT", "INTERPRETATIU"):
            for rev in dirs:
                for mode in ("E107", "E106", "S81"):
                    S = build(order, sp, rev, mode)
                    for ci, m in scores(S, mode == "S81", imp):
                        n += len(m); hist += np.bincount(m, minlength=25)
                        mx = int(m.max())
                        for o in np.nonzero(m == mx)[0]:
                            row = dict(order_index=oi, order=list(order), spelling=sp, reversed=rev, mode=mode, alpha=CFG[ci][0][:7], sign=CFG[ci][1], offset=int(o), matches=mx)
                            if mx == 24: full.append(row)
                            if mx > best: best, bl = mx, [row]
                            elif mx == best: bl.append(row)
    return dict(configs=n, hist=hist.tolist(), best=best, n_best=len(bl), best_rows=bl[:40], full=full)

perms = list(itertools.permutations(W))
out = {}
# ---- Plant 1 (registered): order #1234, INTERPRETATIU, reversed, o=5, Beaufort, KRYPTOS (E-kept 107) with MY encryption
for label, oi, sp, rev, mode, o, A, s, seed in [
        ("registered plant", 1234, "INTERPRETATIU", True, "E107", 5, KRYA, "beau", 101),
        ("extra plant stripped cyclic wrap", 4321, "INTERPRETATIT", False, "S81", 70, STDA, "var", 102),
        ("extra plant E106 last offset", 77, "INTERPRETATIU", True, "E106", 9, STDA, "vig", 103)]:
    S = build(perms[oi], sp, rev, mode)
    pt = rand_pt(seed)
    n = len(S)
    syn = "".join(encipher(pt[i], A.index(S[(o + i) % n] if mode == "S81" else S[o + i]), A, A, s) for i in range(97))
    imp = implied_vec(syn)
    r = run([(oi, perms[oi])], imp)
    hit = [f for f in r["full"] if f["spelling"] == sp and f["reversed"] == rev and f["mode"] == mode and f["offset"] == o and f["sign"] == s and f["alpha"] == A[:7]]
    bad = dict(ANCH); q = 66; bad[q] = "Q" if bad[q] != "Q" else "R"
    imp_bad = implied_vec(syn, bad)
    ci = CFG.index((A, s))
    m_bad = dict(scores(S, mode == "S81", imp_bad))[ci][o]
    # and run the SCORER's scanner on my synthetic ciphertext
    sys.path.insert(0, "results/key-source-batch-v1/g5-layout-text/H9-11")
    import importlib; sc = importlib.import_module("score_h9_11")
    sc_imp = [sc.implied(t, ct=syn) for t in sc.TABS]
    sr = sc.run([(oi, sc.perms[oi])], sc_imp, True)
    out[label] = dict(my_found=bool(hit), my_full=len(r["full"]), one_anchor_changed=int(m_bad),
                      scorer_full=[(f["spelling"], f["direction"], f["variant"], f["tableau"], f["offset"]) for f in sr["full_score_configs"]])
    print(label, out[label])
# ---- K4
imp = implied_vec(K4)
prim = run([(0, tuple(W))], imp, dirs=(False,))
sec = run(list(enumerate(perms)), imp)
prim["fwe"] = prim["configs"] * btail(24, prim["best"]); sec["fwe"] = sec["configs"] * btail(24, sec["best"])
out["primary"] = prim; out["secondary"] = sec
sres = json.load(open("results/key-source-batch-v1/g5-layout-text/H9-11/result.json"))
out["agree_with_scorer"] = dict(primary_hist=prim["hist"] == sres["primary_wiki_order_forward"]["histogram"],
                                secondary_hist=sec["hist"] == sres["secondary_all_orders"]["histogram"])
json.dump(out, open("result.json", "w"), indent=1)
print("primary", prim["configs"], prim["best"], prim["n_best"], prim["fwe"], prim["hist"])
print("secondary", sec["configs"], sec["best"], sec["n_best"], sec["fwe"], len(sec["full"]), sec["hist"])
print(out["agree_with_scorer"])
