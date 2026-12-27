"""Adversarial verification of H9-06 (Hill). Independent re-implementation:
 - own alphabet construction (KRYPTOS keyed alphabet derived from the keyword),
 - own testable-block selection, own row solver (pure brute force via itertools/numpy, separate code),
 - own encryption for plants, in three conventions (column vector, row vector, decrypt-direction),
 - plants in EVERY one of the 48 registered cells, scanned by both my solver and the scorer's score_cell,
 - full K4 re-score of all 48 cells and comparison with the scorer's result.json row counts / row best.
"""
import itertools, json, random, sys, math
import numpy as np

OUT = __file__.rsplit("/", 1)[0]
SCORER = "results/key-source-batch-v1/g3-hill-squares/H9-06"

K4 = "OBKRUOXOGHULBSOLIFBBWFLRVQQPRNGKSSOTWTQSJQSSEKZZWATJKLUDIAWINFBNYPVTTMZFPKWGDKZXTJCDIGKUHUAUEKCAR"
assert len(K4) == 97
AZ = "".join(chr(65 + i) for i in range(26))


def keyed(word):
    s = ""
    for ch in word + AZ:
        if ch not in s:
            s += ch
    return s


ALPH = {"STD": AZ, "KRY": keyed("KRYPTOS")}
assert ALPH["KRY"] == "KRYPTOSABCDEFGHIJLMNQUVWXZ"
CRIB = {}
for st, w in ((22, "EASTNORTHEAST"), (64, "BERLINCLOCK")):  # 1-based starts
    for i, ch in enumerate(w):
        CRIB[st - 1 + i] = ch
assert len(CRIB) == 24 and K4[32] == CRIB[32] == "S" and K4[73] == CRIB[73] == "K"  # F15 self-enc at 1-based 33, 74


def blocks(n, a, anchors=CRIB, L=97):
    known = set(anchors)
    return [s for s in range(a, L - n + 1, n) if all((s + j) in known for j in range(n))]


def mat_det(M):
    M = [list(r) for r in M]
    n = len(M)
    if n == 1:
        return M[0][0]
    return sum((-1) ** j * M[0][j] * mat_det([r[:j] + r[j + 1:] for r in M[1:]]) for j in range(n))


def inv26(M):
    n = len(M)
    d = mat_det(M) % 26
    di = pow(d, -1, 26)
    C = [[(-1) ** (i + j) * mat_det([r[:j] + r[j + 1:] for k, r in enumerate(M) if k != i]) for j in range(n)]
         for i in range(n)]
    return [[(C[j][i] * di) % 26 for j in range(n)] for i in range(n)]


def matvec(M, x):
    return [sum(M[r][k] * x[k] for k in range(len(x))) % 26 for r in range(len(M))]


def my_encrypt(pt, M, v, a, Np, Nc, conv):
    """conv: 'col' c = M p + v; 'row' c = p M + v; 'dec' p = M c + v (cipher defined by decryption)."""
    n = len(M)
    Ap, Ac = ALPH[Np], ALPH[Nc]
    out = list(pt)
    for s in range(a, len(pt) - n + 1, n):
        p = [Ap.index(pt[s + j]) for j in range(n)]
        if conv == "col":
            c = [(x + y) % 26 for x, y in zip(matvec(M, p), v)]
        elif conv == "row":
            MT = [list(r) for r in zip(*M)]
            c = [(x + y) % 26 for x, y in zip(matvec(MT, p), v)]
        else:
            Mi = inv26(M)
            c = matvec(Mi, [(x - y) % 26 for x, y in zip(p, v)])
        for j in range(n):
            out[s + j] = Ac[c[j]]
    return "".join(out)


def equivalent_key(M, v, conv):
    """Key in the scanner's model c = K p + w."""
    if conv == "col":
        return M, v
    if conv == "row":
        return [list(r) for r in zip(*M)], v
    Mi = inv26(M)
    return Mi, [(-x) % 26 for x in matvec(Mi, v)]


CANDS = {}


def cands(m):
    if m not in CANDS:
        CANDS[m] = np.array(list(itertools.product(range(26), repeat=m)), dtype=np.int64)
    return CANDS[m]


def my_scan(ct, n, a, Np, Nc, affine, anchors=CRIB):
    Ap, Ac = ALPH[Np], ALPH[Nc]
    bl = blocks(n, a, anchors, len(ct))
    X = cands(n + (1 if affine else 0))
    rows_surv, rows_best = [], []
    for r in range(n):
        match = np.zeros(len(X), dtype=np.int64)
        for s in bl:
            p = [Ap.index(anchors[s + j]) for j in range(n)] + ([1] if affine else [])
            pred = np.zeros(len(X), dtype=np.int64)
            for j, pj in enumerate(p):
                pred += X[:, j] * pj
            match += (pred % 26 == Ac.index(ct[s + r]))
        rows_surv.append([tuple(map(int, x)) for x in X[match == len(bl)]])
        rows_best.append(int(match.max()))
    return bl, rows_surv, rows_best


def my_decrypt(ct, K, w, a, Np, Nc):
    n = len(K)
    Ap, Ac = ALPH[Np], ALPH[Nc]
    Ki = inv26(K)
    out = list(ct)
    for s in range(a, len(ct) - n + 1, n):
        c = [(Ac.index(ct[s + j]) - w[j]) % 26 for j in range(n)]
        p = matvec(Ki, c)
        for j in range(n):
            out[s + j] = Ap[p[j]]
    return "".join(out)


CELLS = ([(2, a, p, c, f) for a in (0, 1) for p in ("STD", "KRY") for c in ("STD", "KRY") for f in (False, True)] +
         [(3, a, p, c, f) for a in (0, 1, 2) for p in ("STD", "KRY") for c in ("STD", "KRY") for f in (False, True)] +
         [(4, a, p, c, False) for a in (1, 2) for p in ("STD", "KRY") for c in ("STD", "KRY")])
assert len(CELLS) == 48

# registered block counts
reg = {(2, 0): 11, (2, 1): 11, (3, 0): 7, (3, 1): 7, (3, 2): 6, (4, 1): 5, (4, 2): 5, (4, 0): 4, (4, 3): 4}
for (n, a), k in reg.items():
    assert len(blocks(n, a)) == k, (n, a)
# registered determinants of the named HILL matrix
assert mat_det([[7, 8], [11, 11]]) % 26 == 15 and mat_det([[14, 15], [17, 17]]) % 26 == 9
assert [[ALPH["KRY"].index(ch) for ch in row] for row in ("HI", "LL")] == [[14, 15], [17, 17]]

sys.path.insert(0, SCORER)
import hill as H  # scorer's scanner, used only as the object under test

rng = random.Random(777)


def rand_inv(n):
    while True:
        M = [[rng.randrange(26) for _ in range(n)] for _ in range(n)]
        if math.gcd(mat_det(M) % 26, 26) == 1:
            return M


def synth_pt():
    pt = [rng.choice(AZ) for _ in range(97)]
    for p, ch in CRIB.items():
        pt[p] = ch
    return "".join(pt)


plants = []
all_ok = True
for cell in CELLS:
    n, a, Np, Nc, aff = cell
    for conv in ("col", "row", "dec"):
        M = rand_inv(n)
        v = [rng.randrange(26) for _ in range(n)] if aff else [0] * n
        pt = synth_pt()
        ct = my_encrypt(pt, M, v, a, Np, Nc, conv)
        K, w = equivalent_key(M, v, conv)
        # mine
        bl, rs, rb = my_scan(ct, n, a, Np, Nc, aff)
        want = [tuple(K[r]) + ((w[r],) if aff else ()) for r in range(n)]
        mine_ok = all(want[r] in rs[r] for r in range(n)) and sum(rb) == n * len(bl)
        # recovered key decrypts whole text
        dec_ok = my_decrypt(ct, K, w, a, Np, Nc)[a:a + ((97 - a) // n) * n] == pt[a:a + ((97 - a) // n) * n]
        # scorer's scanner
        res = H.score_cell(n, a, Np, Nc, aff, ct=ct, enumerate_limit=10 ** 5)
        sc_ok = (all(list(want[r]) in res["row_survivor_lists"][r] for r in range(n))
                 and res["best_full_score"] == res["testable_letters"]
                 and any(fs["M"] == [list(x) for x in K] and fs["v"] == list(w) and fs["invertible"]
                         for fs in res["full_survivors"]))
        # one-letter anchor change in first testable block must kill it (scorer scanner)
        anc2 = dict(CRIB)
        anc2[bl[0]] = "Q" if anc2[bl[0]] != "Q" else "Z"
        _, rs2, _ = my_scan(ct, n, a, Np, Nc, aff, anchors=anc2)
        killed = not all(want[r] in rs2[r] for r in range(n))
        ok = mine_ok and dec_ok and sc_ok and killed
        all_ok &= ok
        plants.append({"cell": list(cell), "conv": conv, "M": M, "v": v, "mine_found": mine_ok, "decrypts": dec_ok,
                       "scorer_found": sc_ok, "anchor_change_kills": killed,
                       "my_row_survivor_counts": [len(x) for x in rs], "scorer_product": res["survivors_product"]})
        if not ok:
            print("PLANT FAIL", cell, conv, mine_ok, dec_ok, sc_ok, killed)
print("plants", len(plants), "all ok", all_ok)

# named HILL plant on its registered cell, my encryption
pt = synth_pt()
ctH = my_encrypt(pt, [[7, 8], [11, 11]], [0, 0], 1, "STD", "STD", "col")
_, rsH, rbH = my_scan(ctH, 2, 1, "STD", "STD", False)
named_plant_ok = (7, 8) in rsH[0] and (11, 11) in rsH[1]
print("HILL plant", named_plant_ok, [len(x) for x in rsH])

# K4: all 48 cells, compare to scorer
scorer = json.load(open(SCORER + "/result.json"))
sc_cells = {(c["n"], c["a"], c["Np"], c["Nc"], c["affine"]): c for c in scorer["cells"]}
k4 = []
mismatch = 0
total_surv = 0
for cell in CELLS:
    bl, rs, rb = my_scan(K4, *cell)
    prod = math.prod(len(x) for x in rs)
    total_surv += prod
    sc = sc_cells[cell]
    same = [len(x) for x in rs] == sc["row_survivors"] and rb == sc["row_best"] and bl == sc["blocks"]
    mismatch += (not same)
    rec = {"cell": list(cell), "blocks": bl, "row_survivors": [len(x) for x in rs], "row_best": rb,
           "product": prod, "matches_scorer": same,
           "row_survivor_lists": [x for x in rs] if any(rs) else []}
    k4.append(rec)
    print(cell, rec["row_survivors"], rb, prod, "same" if same else "DIFF")

# named HILL sub-check, independent
named = []
for num, M in (("STD", [[7, 8], [11, 11]]), ("KRY", [[14, 15], [17, 17]])):
    MT = [list(r) for r in zip(*M)]
    for nm, K in (("M", M), ("MT", MT), ("Minv", inv26(M)), ("MTinv", inv26(MT))):
        for a in (0, 1):
            A = ALPH[num]
            sc = 0
            for s in blocks(2, a):
                c = matvec(K, [A.index(CRIB[s]), A.index(CRIB[s + 1])])
                sc += sum(A[c[j]] == K4[s + j] for j in range(2))
            named.append({"num": num, "variant": nm, "a": a, "score": sc})
nbest = max(x["score"] for x in named)
print("named best", nbest, sorted(x["score"] for x in named))

json.dump({"plants_all_ok": all_ok, "n_plants": len(plants), "named_plant_ok": named_plant_ok,
           "k4_cells": k4, "k4_total_full_survivors": total_surv, "cells_mismatching_scorer": mismatch,
           "named": named, "named_best": nbest, "plants": plants},
          open(OUT + "/verify_result.json", "w"), indent=1)
