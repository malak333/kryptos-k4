import sys, json, re, random
sys.path.insert(0, "results/key-source-batch-v1/g5-layout-text-verify/common")
from vlib import *
H = {h["id"]: h for h in json.load(open("experiments/key-source-batch/hypotheses-v1.json"))["accepted"]}["H9-14"]
phr_words = re.search(r"from: (.*?) \(8 phrase alphabets\)", H["material"]).group(1).replace(" ", "").split(",")
assert len(phr_words) == 8, phr_words
PH = [kw_alpha(w) for w in phr_words]
assert len(set(PH)) == 8
POOL = PH + [STDA, KRYA, kw_alpha("PALIMPSEST"), kw_alpha("ABSCISSA")]
assert len(set(POOL)) == 12
name = {a: w for a, w in zip(POOL, phr_words + ["STANDARD", "KRYPTOS", "PALIMPSEST", "ABSCISSA"])}

def cell_list():
    cells = []
    for a in PH:
        for p in (13, 16):
            for s in SIGNS: cells.append(("QI", a, STDA, s, p))
        for s in SIGNS: cells.append(("QII", STDA, a, s, 16))
    prs = [(x, y) for x in POOL for y in POOL if x != y and (x in PH or y in PH)]
    assert len(prs) == 120
    for x, y in prs:
        for p in (8, 13, 16):
            for s in SIGNS: cells.append(("QIV", x, y, s, p))
    assert len(cells) == 1152
    return cells

def evalcell(ct, P, Q, s, p, anchors=ANCH):
    tr = [(q, anchors[q], ct[q]) for q in sorted(anchors)]
    return periodic_free_key_ok(tr, p, P, Q, s)

out = {"phrase_alphabets": {w: a for w, a in zip(phr_words, PH)}}
# Plants with my encryption: QIV SHADOWFORCES/KRYPTOS p8 (registered), plus QI p13 and QII p16 extras
sys.path.insert(0, "results/key-source-batch-v1/g5-layout-text/common")
import g5lib as G
def g5alpha(a): return G.KA("x", a)
sa = {"vig": "vigenere", "beau": "beaufort", "var": "variant-beaufort"}
pl = []
for i, (P, Q, p) in enumerate([(kw_alpha("SHADOWFORCES"), KRYA, 8), (kw_alpha("LUCIDMEMORY"), STDA, 13), (STDA, kw_alpha("XLAYERTWO"), 16), (kw_alpha("ABSCISSA"), kw_alpha("DIGETALINTERPRETATIU"), 16)]):
    for s in SIGNS:
        key = [random.Random(1000 + i).randrange(26) for _ in range(p)]
        pt = rand_pt(400 + i)
        ct = "".join(encipher(pt[j], key[j % p], P, Q, s) for j in range(97))
        c, f, bf = evalcell(ct, P, Q, s, p)
        t = G.Tab(g5alpha(P), g5alpha(Q), sa[s])
        c2, f2 = G.periodic_outcome(G.tableau_offsets(t, G.problem_pairs(ct=ct)), p)
        pl.append(dict(P=name.get(P, P), Q=name.get(Q, Q), sign=s, period=p, mine=(c, f), scorer_lib=(c2, f2)))
out["plants"] = pl
for x in pl: print(x)
rows = []
for fam, P, Q, s, p in cell_list():
    c, f, bf = evalcell(K4, P, Q, s, p)
    rows.append(dict(family=fam, P=name[P], Q=name[Q], sign=s, period=p, checks=c, failures=f, best_fit=bf))
sc = json.load(open("results/key-source-batch-v1/g5-layout-text/H9-14/per_config.json"))
agree = all((a["checks"], a["failures"]) == (b["checks"], b["failures"]) for a, b in zip(rows, sc))
minf = min(r["failures"] for r in rows)
out["k4"] = dict(configs=len(rows), survivors=[r for r in rows if r["failures"] == 0], min_failures=minf,
                 best=[r for r in rows if r["failures"] == minf], rows_agree_with_scorer=agree,
                 expected_false=sum((1/26)**r["checks"] for r in rows), max_best_fit=max(r["best_fit"] for r in rows),
                 checks_by_period={p: sorted({r["checks"] for r in rows if r["period"] == p}) for p in (8, 13, 16)})
json.dump(out, open("result.json", "w"), indent=1)
print({k: v for k, v in out["k4"].items() if k != "best"}); print(out["k4"]["best"])
