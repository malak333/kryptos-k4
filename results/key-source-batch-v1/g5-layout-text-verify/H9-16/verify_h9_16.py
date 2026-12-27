import sys, json, random
sys.path.insert(0, "results/key-source-batch-v1/g5-layout-text-verify/common")
from vlib import *

def rotate(seq, w, d):
    """Write row-wise at width w (full rectangle), cw: read columns bottom->top, left->right;
    ccw: read columns top->bottom, right->left."""
    n = len(seq); assert n % w == 0
    h = n // w
    grid = [seq[r * w:(r + 1) * w] for r in range(h)]
    out = []
    cols = range(w) if d == "cw" else range(w - 1, -1, -1)
    for c in cols:
        rs = range(h - 1, -1, -1) if d == "cw" else range(h)
        for r in rs: out.append(grid[r][c])
    return out

def perm(f, n=98): return f(list(range(n)))
def inv(p):
    q = [0] * len(p)
    for j, x in enumerate(p): q[x] = j
    return q
WS = (2, 7, 14, 49)
base = []
for d in ("cw", "ccw"):
    for w1 in WS:
        for w2 in WS:
            base.append((f"dbl-{d}({w1},{w2})", perm(lambda s: rotate(rotate(s, w1, d), w2, d))))
for d in ("cw", "ccw"):
    for w in WS:
        base.append((f"rot-{d}({w})", perm(lambda s: rotate(s, w, d))))
assert len(base) == 40
seen = set(); PERMS = []
for nm, p in base:
    for suf, v in (("", p), ("-inv", inv(p))):
        if tuple(v) not in seen:
            seen.add(tuple(v)); PERMS.append((nm + suf, v))
TABS = [(A, s) for A in (STDA, KRYA) for s in SIGNS]

def triples_A(ct, pi, anchors=ANCH):
    S = ["?"] + [(c, m) for m, c in enumerate(ct)]
    X = [S[i] for i in pi]
    Y = [x for x in X if x != "?"]
    return [(a, anchors[a], Y[a][0]) for a in sorted(anchors)]
def triples_B(ct, pi, anchors=ANCH):
    Dp = ["?"] + list(range(97))      # D'[0]='?', D'[m+1] = D[m] (carry key index m)
    Z = [Dp[i] for i in pi]
    F = [z for z in Z if z != "?"]
    return [(F[a], anchors[a], ct[F[a]]) for a in sorted(anchors)]

def score(ct, maxp=12):
    rows = []
    for nm, pi in PERMS:
        for o, fn in (("A", triples_A), ("B", triples_B)):
            tr = fn(ct, pi)
            for A, s in TABS:
                for p in range(1, maxp + 1):
                    c, f, bf = periodic_free_key_ok(tr, p, A, A, s)
                    rows.append(dict(perm=nm, order=o, alpha=A[:7], sign=s, period=p, checks=c, failures=f, best_fit=bf))
    return rows

def plant_A(P, pi, A, s, key):
    p = len(key)
    Y = [encipher(P[i], key[i % p], A, A, s) for i in range(97)]
    j0 = pi.index(0)
    X = Y[:j0] + ["?"] + Y[j0:]
    S = [None] * 98
    for j in range(98): S[pi[j]] = X[j]
    assert S[0] == "?"
    return "".join(S[1:])
def plant_B(P, pi, A, s, key):
    p = len(key)
    j0 = pi.index(0)
    Z = list(P[:j0]) + ["?"] + list(P[j0:])
    Dp = [None] * 98
    for j in range(98): Dp[pi[j]] = Z[j]
    assert Dp[0] == "?"
    return "".join(encipher(Dp[m + 1], key[m % p], A, A, s) for m in range(97))
def decrypt_A(ct, pi, A, s, key):
    S = ["?"] + list(ct); X = [S[i] for i in pi]; Y = [x for x in X if x != "?"]
    return "".join(next(ch for ch in STDA if encipher(ch, key[i % len(key)], A, A, s) == Y[i]) for i in range(97))
def decrypt_B(ct, pi, A, s, key):
    D = [next(ch for ch in STDA if encipher(ch, key[m % len(key)], A, A, s) == ct[m]) for m in range(97)]
    Dp = ["?"] + D; Z = [Dp[i] for i in pi]
    return "".join(z for z in Z if z != "?")

out = {"n_perms": len(PERMS), "perms": [p[0] for p in PERMS]}
sys.path.insert(0, "results/key-source-batch-v1/g5-layout-text/H9-16")
import score_h9_16 as SC
sp = SC.perm_set()
out["perm_sets_equal"] = sorted(tuple(v) for _, v in sp) == sorted(tuple(v) for _, v in PERMS)
# K3 sanity with MY rotation code on the scorer's from-memory K3 texts
from k3_from_memory import K3_CT, K3_PT
k3hits = []
n3 = len(K3_CT)
for d in ("cw", "ccw"):
    for w1 in (w for w in range(2, n3) if n3 % w == 0):
        for w2 in (w for w in range(2, n3) if n3 % w == 0):
            if "".join(rotate(rotate(list(K3_CT), w1, d), w2, d)) == K3_PT: k3hits.append((d, w1, w2))
out["k3_my_rotation_hits"] = k3hits
sa = {"vig": "vigenere", "beau": "beaufort", "var": "variant-beaufort"}
pl = []
R = perm(lambda s: rotate(rotate(s, 14, "cw"), 7, "cw"))
cases = [("registered", inv(R), "A", KRYA, "vig", 5), ("regB", inv(R), "B", KRYA, "vig", 5)]
# extras: a non-trivial perm in each order
for i, (nm, v) in enumerate(PERMS[:13]):
    cases.append((nm, v, "AB"[i % 2], [STDA, KRYA][i % 2], SIGNS[i % 3], 1 + (i * 5) % 12))
for i, (lab, pi, o, A, s, p) in enumerate(cases):
    key = [random.Random(700 + i).randrange(26) for _ in range(p)]
    P = rand_pt(800 + i)
    ct = (plant_A if o == "A" else plant_B)(P, pi, A, s, key)
    dec = (decrypt_A if o == "A" else decrypt_B)(ct, pi, A, s, key)
    assert dec == P
    name = [n for n, v in PERMS if v == pi][0]
    mine = [r for r in score(ct) if r["perm"] == name and r["order"] == o and r["alpha"] == A[:7] and r["sign"] == s and r["period"] == p][0]
    sname = [n for n, v in sp if v == pi][0]
    th = [r for r in SC.score(sp, ct=ct) if r["perm"] == sname and r["order"].startswith(o) and r["tableau"].split()[1] == sa[s] and (("pt=kryptos" in r["tableau"]) == (A == KRYA)) and r["period"] == p][0]
    pl.append(dict(label=lab, perm=name, order=o, alpha=A[:7], sign=s, p=p, mine=(mine["checks"], mine["failures"]), scorer=(th["checks"], th["failures"])))
    print(pl[-1])
out["plants"] = pl
rows = score(K4)
minf = min(r["failures"] for r in rows)
out["k4"] = dict(configs=len(rows), survivors=[r for r in rows if r["failures"] == 0], min_failures=minf,
                 best=[r for r in rows if r["failures"] == minf], max_best_fit=max(r["best_fit"] for r in rows),
                 expected_false=sum((1/26)**r["checks"] for r in rows))
json.dump(out, open("result.json", "w"), indent=1)
print(out["n_perms"], out["perm_sets_equal"], out["k3_my_rotation_hits"][:4], {k: v for k, v in out["k4"].items() if k != "best"}, out["k4"]["best"])
