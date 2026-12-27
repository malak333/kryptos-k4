import sys, json, re, random
sys.path.insert(0, "results/key-source-batch-v1/g5-layout-text-verify/common")
from vlib import *
H = {h["id"]: h for h in json.load(open("experiments/key-source-batch/hypotheses-v1.json"))["accepted"]}["H9-15"]
m = H["material"]
l0 = re.search(r"'([A-Z?]{31})'", m).group(1)
rest = re.search(r"then ([A-Z]{31}), ([A-Z]{31}), ([A-Z]{31})", m).groups()
LINES = [l0] + list(rest)
assert "".join(LINES)[27:] == K4 and l0[27:] == "OBKR"
# grid: (r,c) -> K4 index, only cells holding K4 letters
G = {}
for r, line in enumerate(LINES):
    for c in range(31):
        lin = r * 31 + c
        if lin >= 27: G[(r, c)] = lin - 27
assert len(G) == 97
def col(c, up=False):
    rs = [r for r in range(4) if (r, c) in G]
    return [G[(r, c)] for r in (reversed(rs) if up else rs)]
def row(r, rtl=False):
    cs = [c for c in range(31) if (r, c) in G]
    return [G[(r, c)] for c in (reversed(cs) if rtl else cs)]
BASE = {
 "a": sum((col(c) for c in range(31)), []),
 "b": sum((col(c, True) for c in range(31)), []),
 "c": sum((col(c) for c in range(30, -1, -1)), []),
 "d": sum((col(c, True) for c in range(30, -1, -1)), []),
 "e": sum((col(c, c % 2 == 1) for c in range(31)), []),
 "f": sum((row(r, True) for r in range(4)), []),
 "g": sum((row(r) for r in range(3, -1, -1)), []),
}
for k, v in BASE.items(): assert sorted(v) == list(range(97)), k
def inv(p):
    q = [0] * len(p)
    for j, x in enumerate(p): q[x] = j
    return q
seen = {tuple(range(97)), tuple(range(96, -1, -1))}; ROUTES = []
for k, pi in BASE.items():
    for suf, v in (("", pi), ("-inv", inv(pi)), ("-rev", pi[::-1]), ("-inv-rev", inv(pi)[::-1])):
        if tuple(v) not in seen:
            seen.add(tuple(v)); ROUTES.append((k + suf, v))
TABS = [(A, s) for A in (STDA, KRYA) for s in SIGNS]
ORD = ("substitute-then-transpose", "transpose-then-substitute")
def triples(ct, perm, o, anchors=ANCH):
    where = {x: j for j, x in enumerate(perm)}
    return [((q if o == ORD[0] else where[q]), anchors[q], ct[where[q]]) for q in sorted(anchors)]
def score(ct, maxp=12):
    rows = []
    for rn, perm in ROUTES:
        for o in ORD:
            tr = triples(ct, perm, o)
            for A, s in TABS:
                for p in range(1, maxp + 1):
                    c, f, bf = periodic_free_key_ok(tr, p, A, A, s)
                    rows.append(dict(route=rn, order=o, alpha=A[:7], sign=s, period=p, checks=c, failures=f, best_fit=bf))
    return rows
def encrypt(pt, perm, o, A, s, key):
    p = len(key)
    if o == ORD[0]:
        sub = [encipher(pt[i], key[i % p], A, A, s) for i in range(97)]
        return "".join(sub[perm[j]] for j in range(97))
    return "".join(encipher(pt[perm[j]], key[j % p], A, A, s) for j in range(97))
out = {"n_routes": len(ROUTES), "routes": [r[0] for r in ROUTES]}
sys.path.insert(0, "results/key-source-batch-v1/g5-layout-text/H9-15")
import score_h9_15 as SC
scr = SC.route_set()
out["route_sets_equal"] = sorted(tuple(v) for _, v in scr) == sorted(tuple(v) for _, v in ROUTES)
pl = []
sa = {"vig": "vigenere", "beau": "beaufort", "var": "variant-beaufort"}
for i, (rn, A, s, p) in enumerate([("b-inv", KRYA, "vig", 7), ("e-rev", STDA, "beau", 12), ("f-rev", KRYA, "var", 11), ("d-inv-rev", STDA, "vig", 3)]):
    perm = dict(ROUTES)[rn]
    key = [random.Random(500 + i).randrange(26) for _ in range(p)]
    for o in ORD:
        ct = encrypt(rand_pt(600 + i), perm, o, A, s, key)
        mine = [r for r in score(ct) if r["route"] == rn and r["order"] == o and r["alpha"] == A[:7] and r["sign"] == s and r["period"] == p][0]
        their_name = [n for n, v in scr if v == perm][0]
        th = [r for r in SC.score(scr, ct=ct) if r["route"] == their_name and r["order"] == o and r["tableau"].split()[1] == sa[s] and (("pt=kryptos" in r["tableau"]) == (A == KRYA)) and r["period"] == p][0]
        pl.append(dict(route=rn, scorer_route=their_name, order=o, alpha=A[:7], sign=s, p=p, mine=(mine["checks"], mine["failures"]), scorer=(th["checks"], th["failures"])))
        print(pl[-1])
out["plants"] = pl
rows = score(K4)
minf = min(r["failures"] for r in rows)
out["k4"] = dict(configs=len(rows), survivors=[r for r in rows if r["failures"] == 0], min_failures=minf,
                 best=[r for r in rows if r["failures"] == minf], max_best_fit=max(r["best_fit"] for r in rows),
                 expected_false=sum((1/26)**r["checks"] for r in rows))
json.dump(out, open("result.json", "w"), indent=1)
print(out["n_routes"], out["route_sets_equal"], {k: v for k, v in out["k4"].items() if k != "best"}, out["k4"]["best"])
