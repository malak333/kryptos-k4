"""Independent H9-17 check. Line starts one-based 1,5,36,67. (b) forward encryption with keyword; (a),(c) free keys:
exhaustive over the key value of every class (classes independent -> per-class max of forward matches = exact best)."""
import sys, json, random
from collections import defaultdict
sys.path.insert(0, "results/key-source-batch-v1/g2-schedules-verify/common")
import vc
STARTS1 = [1, 5, 36, 67]
assert [vc.K4[s - 1:e - 1] for s, e in zip(STARTS1, STARTS1[1:] + [98])] == ["OBKR", "UOXOGHULBSOLIFBBWFLRVQQPRNGKSSO",
        "TWTQSJQSSEKZZWATJKLUDIAWINFBNYP", "VTTMZFPKWGDKZXTJCDIGKUHUAUEKCAR"]
def line(q):  # q 0-based
    return max(n for n, s in enumerate(STARTS1) if s - 1 <= q)
def jj(q):
    return q - (STARTS1[line(q)] - 1)
TABS = vc.same_alpha_tabs()
WORDS = ["PALIMPSEST", "ABSCISSA", "KRYPTOS"]

def free_best(T, ct, clsfn):
    groups = defaultdict(list)
    for q in vc.AP: groups[clsfn(q)].append(q)
    tot = 0; full = True
    for g, qs in groups.items():
        m = max(sum(T.e(vc.ANCH[q], k) == ct[q] for q in qs) for k in range(26))   # forward, every key value
        tot += m; full &= (m == len(qs))
    return tot, 24 - len(groups), full

def scan(ct):
    rows = []
    for T in TABS:
        A = T.porder
        s, c, f = free_best(T, ct, line); rows.append(("a", T.label(), None, s, c))
        for w in WORDS:
            s = sum(T.e(vc.ANCH[q], A.index(vc.L(w[jj(q) % len(w)]))) == ct[q] for q in vc.AP)
            rows.append(("b", T.label(), w, s, 24))
        for p in range(1, 13):
            s, c, f = free_best(T, ct, lambda q: jj(q) % p); rows.append(("c", T.label(), p, s, c))
    return rows

if __name__ == "__main__":
    rows = scan(vc.K4); assert len(rows) == 96
    out = {}
    for v in "abc":
        rv = [r for r in rows if r[0] == v]; b = max(r[3] for r in rv)
        out[v] = {"configs": len(rv), "best": b, "best_rows": [r for r in rv if r[3] == b],
                  "fw_expected": sum(vc.binom_tail(r[4], r[4] - (24 - b)) for r in rv),
                  "full_expected": sum(26.0 ** -r[4] for r in rv), "n_full": sum(r[3] == 24 for r in rv)}
        print(v, out[v])
    sys.path.insert(0, "results/key-source-batch-v1/g2-schedules/common")
    sys.path.insert(0, "results/key-source-batch-v1/g2-schedules/H9-17")
    import reg, lines
    srows = lines.scan(reg.CT, reg.ANCHORS)
    same = [(r["variant"], r["tableau"], r.get("word", r.get("period")), r["score"], r["c"]) for r in srows] == rows
    print("scorer rows identical (variant, tableau, word/period, score, c):", same)
    # plants with the verifier's encryption, all 6 tableaux x 3 keywords in (b), plus random (a) and (c) plants
    rnd = random.Random(1717); plants = []
    for T in TABS:
        for w in WORDS:
            pt = vc.anchored_plain(rnd)
            ct = T.encrypt(pt, [T.porder.index(vc.L(w[jj(i) % len(w)])) for i in range(97)])
            sr = [r for r in lines.scan(ct, reg.ANCHORS) if r["score"] == 24]
            ok = any(r["variant"] == "b" and r["tableau"] == T.label() and r["word"] == w for r in sr)
            plants.append({"variant": "b", "tableau": T.label(), "word": w, "scorer_found": ok}); assert ok
        p = rnd.randrange(1, 13); key = [rnd.randrange(26) for _ in range(p)]
        pt = vc.anchored_plain(rnd); ct = T.encrypt(pt, [key[jj(i) % p] for i in range(97)])
        ok = any(r["variant"] == "c" and r["tableau"] == T.label() and r["period"] == p and r["score"] == 24 for r in lines.scan(ct, reg.ANCHORS))
        plants.append({"variant": "c", "tableau": T.label(), "period": p, "scorer_found": ok}); assert ok
        lk = [rnd.randrange(26) for _ in range(4)]
        ct = T.encrypt(pt, [lk[line(i)] for i in range(97)])
        ok = any(r["variant"] == "a" and r["tableau"] == T.label() and r["score"] == 24 for r in lines.scan(ct, reg.ANCHORS))
        plants.append({"variant": "a", "tableau": T.label(), "scorer_found": ok}); assert ok
    print("plants all found:", all(p["scorer_found"] for p in plants), len(plants))
    TK = [t for t in TABS if t.label() == "vigenere pt=kryptos ct=kryptos"][0]
    k1 = TK.decrypt("EMUFPHZLRFAXYUSDJKZLDKRNSHGNFIVJ", [vc.KRY_ORDER.index(vc.L("PALIMPSEST"[i % 10])) for i in range(32)])
    print("K1 line 1:", k1)
    json.dump({"variants": out, "scorer_rows_identical": same, "plants": plants, "k1_line1": k1}, open("verify_h917.json", "w"), indent=1, default=str)
