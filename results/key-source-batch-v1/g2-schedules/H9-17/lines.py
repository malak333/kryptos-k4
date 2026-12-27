"""H9-17 line-restart keys. Carved K4 lines start at one-based 1,5,36,67 (0-based 0,4,35,66). j(q) = q - line_start(q).
Tableaux: Vigenere/Beaufort/variant Beaufort with A in {standard,KRYPTOS} on both sides (6).
(a) free constant shift per line (6 cfgs). (b) keyword K in {PALIMPSEST,ABSCISSA,KRYPTOS}, k=A.idx(K[j mod |K|]) (18).
(c) free periodic key period p 1..12 shared by all lines, phase reset at line start (72).
Free-key score = max anchors reproducible by any key = sum over key classes of the modal implied-key count."""
import sys, json
from collections import Counter
sys.path.insert(0, "results/key-source-batch-v1/g2-schedules/common")
import reg

STARTS = [0, 4, 35, 66]
LINES = ["OBKR", "UOXOGHULBSOLIFBBWFLRVQQPRNGKSSO", "TWTQSJQSSEKZZWATJKLUDIAWINFBNYP", "VTTMZFPKWGDKZXTJCDIGKUHUAUEKCAR"]
assert "".join(LINES) == reg.CT
WORDS = ["PALIMPSEST", "ABSCISSA", "KRYPTOS"]
TABS = [(an, A, an, A, s) for an, A in (("standard", reg.STD), ("kryptos", reg.KRY)) for s in reg.SIGNS]


def line_of(q):
    return max(i for i, s in enumerate(STARTS) if s <= q)


def j(q):
    return q - STARTS[line_of(q)]


def free_score(off, classfn):
    cls = {}
    for q, k in off.items():
        cls.setdefault(classfn(q), []).append(k)
    sc = sum(Counter(v).most_common(1)[0][1] for v in cls.values())
    return sc, 24 - len(cls), {str(c): Counter(v).most_common(1)[0][0] for c, v in cls.items()}


def scan(ct, anchors):
    rows = []
    for t in TABS:
        off = reg.offsets(t, ct, anchors)
        sc, c, key = free_score(off, line_of)
        rows.append({"variant": "a", "tableau": reg.tlabel(t), "score": sc, "c": c, "key": key})
        A = t[1]
        for w in WORDS:
            sc = sum(1 for q, k in off.items() if k == A.index(w[j(q) % len(w)]))
            rows.append({"variant": "b", "tableau": reg.tlabel(t), "word": w, "score": sc, "c": 24})
        for p in range(1, 13):
            sc, c, key = free_score(off, lambda q: j(q) % p)
            rows.append({"variant": "c", "tableau": reg.tlabel(t), "period": p, "score": sc, "c": c, "key": key})
    return rows


def keystream_word(A, w):
    return [A.index(w[j(q) % len(w)]) for q in range(97)]


if __name__ == "__main__":
    rows = scan(reg.CT, reg.ANCHORS)
    assert len(rows) == 96
    full = [r for r in rows if r["score"] == 24]
    out = {"hypothesis": "H9-17", "configs_tested": len(rows), "rows": rows, "full_score_configs": full}
    for v in "abc":
        rv = [r for r in rows if r["variant"] == v]
        best = max(r["score"] for r in rv)
        out[f"variant_{v}"] = {"configs": len(rv), "best_score": best, "best": [r for r in rv if r["score"] == best],
                               "histogram": dict(sorted(Counter(r["score"] for r in rv).items())),
                               # chance: per config, P(all c checks pass) = 26^-c ; for partial score use binomial on c checks
                               "expected_full_by_chance": sum(26.0 ** -r["c"] for r in rv),
                               "familywise_expected_at_best": sum(reg.binom_sf(r["c"], r["c"] - (24 - best)) for r in rv)}
    json.dump(out, open(sys.argv[1], "w"), indent=1)
    for v in "abc":
        d = out[f"variant_{v}"]
        print(v, d["configs"], d["best_score"], d["histogram"], d["expected_full_by_chance"], d["familywise_expected_at_best"], [(r["tableau"], r.get("period"), r.get("word")) for r in d["best"]])
    print("full:", full)
