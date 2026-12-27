import sys, json, re, random
sys.path.insert(0, "results/key-source-batch-v1/g5-layout-text-verify/common")
from vlib import *
H = {h["id"]: h for h in json.load(open("experiments/key-source-batch/hypotheses-v1.json"))["accepted"]}["H9-13"]
mat = H["material"]
words = re.search(r"experiments/k4-candidates.csv: (.*?) \(19 words\)", mat).group(1).replace(" ", "").split(",")
assert len(words) == 19, words
D11 = [3,8,5,7,6,5,7,7,8,4,4]; D10 = [3,8,5,7,6,7,7,8,4,4]
assert "D11 = 3,8,5,7,6,5,7,7,8,4,4" in mat and "D10 = 3,8,5,7,6,7,7,8,4,4" in mat

def column_read_sequence(key, ties):
    """Return list of column indices in reading order. Implemented by selection: repeatedly take the
    smallest remaining key value; among ties take leftmost (ltr) or rightmost (rtl)."""
    remaining = list(range(len(key))); seq = []
    while remaining:
        mv = min(key[c] for c in remaining)
        cands = [c for c in remaining if key[c] == mv]
        c = cands[0] if ties == "ltr" else cands[-1]
        seq.append(c); remaining.remove(c)
    return seq

def columnar_encrypt(seq_symbols, key, ties):
    w = len(key); n = len(seq_symbols)
    rows = [seq_symbols[i:i + w] for i in range(0, n, w)]
    out = []
    for c in column_read_sequence(key, ties):
        for r in rows:
            if c < len(r): out.append(r[c])
    return out

def perm_of(f, n=97):
    """Permutation 'output j takes input perm[j]' of a symbol-shuffling function f."""
    return f(list(range(n)))

def inv(p):
    q = [None] * len(p)
    for j, x in enumerate(p): q[x] = j
    return q

KEYS = [(w, [ord(c) for c in w], "ltr") for w in words] + [("D11", D11, "ltr"), ("D11", D11, "rtl"), ("D10", D10, "ltr"), ("D10", D10, "rtl")]

def variants(key, ties):
    t = perm_of(lambda s: columnar_encrypt(s, key, ties))
    tt = perm_of(lambda s: columnar_encrypt(columnar_encrypt(s, key, ties), key, ties))
    return {"tau": t, "tau^-1": inv(t), "tau.tau": tt, "(tau.tau)^-1": inv(tt)}

TABS = [(A, s) for A in (STDA, KRYA) for s in SIGNS]

def encrypt_pipeline(pt, perm, order, A, s, key):
    p = len(key)
    if order == "substitute-then-transpose":
        sub = [encipher(pt[i], key[i % p], A, A, s) for i in range(97)]
        return "".join(sub[perm[j]] for j in range(97))
    tr = [pt[perm[j]] for j in range(97)]
    return "".join(encipher(tr[j], key[j % p], A, A, s) for j in range(97))

def triples(ct, perm, order, anchors=ANCH):
    # track where plaintext index q lands: output j with perm[j] == q
    where = {x: j for j, x in enumerate(perm)}
    out = []
    for q in sorted(anchors):
        j = where[q]
        out.append((q if order == "substitute-then-transpose" else j, anchors[q], ct[j]))
    return out

ORD = ("substitute-then-transpose", "transpose-then-substitute")
def score(ct, anchors=ANCH, maxp=13):
    rows = []
    for name, key, ties in KEYS:
        for vn, perm in variants(key, ties).items():
            for o in ORD:
                tr = triples(ct, perm, o, anchors)
                for A, s in TABS:
                    for p in range(1, maxp + 1):
                        c, f, bf = periodic_free_key_ok(tr, p, A, A, s)
                        rows.append(dict(key=name, ties=ties, variant=vn, order=o, alpha=A[:7], sign=s, period=p, checks=c, failures=f, best_fit=bf))
    return rows

out = {}
# textbook check: ZEBRAS / WEAREDISCOVEREDFLEEATONCE (Wikipedia columnar example) -> EVLNACDTESEAROFODEECWIREE
out["textbook"] = "".join(columnar_encrypt(list("WEAREDISCOVEREDFLEEATONCE"), [ord(c) for c in "ZEBRAS"], "ltr")) == "EVLNACDTESEAROFODEECWIREE"
# repeated-letter: key 'TOMATO' ranks (ltr ties): A=1,M=2,O=3,O=4,T=5,T=6 -> T O M A T O ranks 5 3 2 1 6 4
seq = column_read_sequence([ord(c) for c in "TOMATO"], "ltr"); rk = [0]*6
for r, c in enumerate(seq): rk[c] = r + 1
out["TOMATO_ranks"] = rk; assert rk == [5, 3, 2, 1, 6, 4]
# Plants by my own encryption; check with my scorer and the scorer's scorer
sys.path.insert(0, "results/key-source-batch-v1/g5-layout-text/H9-13")
import score_h9_13 as SC
sa = {"vig": "vigenere", "beau": "beaufort", "var": "variant-beaufort"}
plants = [("BERLINCLOCK", "ltr", "tau.tau", KRYA, "beau", 9), ("D11", "rtl", "tau^-1", STDA, "vig", None),
          ("KRYPTOSSCULPTURE", "ltr", "(tau.tau)^-1", KRYA, "var", 13), ("D10", "rtl", "tau", STDA, "beau", 1),
          ("UNDERGRUUND", "ltr", "tau", STDA, "var", 12)]
res = []
for i, (kn, ties, vn, A, s, p) in enumerate(plants):
    key = [ord(c) for c in kn] if kn not in ("D11", "D10") else (D11 if kn == "D11" else D10)
    perm = variants(key, ties)[vn]
    kk = [A.index(c) for c in "ABSCISSA"] if p is None else [random.Random(i).randrange(26) for _ in range(p)]
    per = len(kk)
    for o in ORD:
        pt = rand_pt(300 + i)
        ct = encrypt_pipeline(pt, perm, o, A, s, kk)
        mine = [r for r in score(ct) if r["key"] == kn and r["ties"] == ties and r["variant"] == vn and r["order"] == o and r["alpha"] == A[:7] and r["sign"] == s and r["period"] == per][0]
        theirs = [r for r in SC.score_all(ct=ct) if r["key"] == kn and r["ties"] == ties and r["variant"] == vn and r["order"] == o and r["tableau"].endswith(f"{sa[s]} pt={'kryptos' if A == KRYA else 'standard'} ct={'kryptos' if A == KRYA else 'standard'}") and r["period"] == per][0]
        res.append(dict(plant=(kn, ties, vn, o, A[:7], s, per), mine_fail=mine["failures"], mine_checks=mine["checks"], scorer_fail=theirs["failures"], scorer_checks=theirs["checks"]))
        print(res[-1])
out["plants"] = res
rows = score(K4)
assert len(rows) == 14352
surv = [r for r in rows if r["failures"] == 0]
minf = min(r["failures"] for r in rows)
sc_rows = json.load(open("results/key-source-batch-v1/g5-layout-text/H9-13/per_config.json"))
agree = [(a["checks"], a["failures"]) == (b["checks"], b["failures"]) for a, b in zip(rows, sc_rows)]
out["k4"] = dict(configs=len(rows), survivors=surv, min_failures=minf, n_best=sum(r["failures"] == minf for r in rows),
                 best=[r for r in rows if r["failures"] == minf], max_best_fit=max(r["best_fit"] for r in rows),
                 rows_agree_with_scorer=all(agree), n_agree=sum(agree),
                 expected_false_full=sum((1/26)**r["checks"] for r in rows))
json.dump(out, open("result.json", "w"), indent=1)
print({k: v for k, v in out["k4"].items() if k != "best"}, out["k4"]["best"])
