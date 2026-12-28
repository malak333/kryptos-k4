"""Independent re-check of the exact impossibility arguments of H10-05.

Does not use the search solver in squares.py. Three checks:

1. Two-square lemma.  In every two-square variant (vertical/horizontal,
   ct1 from pt1's square ('nat') or from pt2's square ('rev')), a
   non-degenerate digraph (a,b)->(x,y) has x != a and y != b ('nat') or
   x != b and y != a ('rev'), because the forbidden equality puts two letters
   of one square in the same row (or column) and the same column (or row),
   i.e. in the same cell, which forces the degenerate case.  A degenerate
   digraph gives (x,y) = (a,b) or (b,a).  The lemma is checked by brute force
   on random squares, then applied to K4's anchor digraphs.
2. Four-square, standard plaintext squares: list the anchor digraphs that
   demand two letters in one ciphertext-square cell (or one letter in two
   cells), for both 25-letter conventions and both parities of each run.
3. Four-square, all four squares free, run-1 parity 1 and run-2 parity 1:
   digraphs ST->RV (23,24), RT->PR (27,28), RL->PV (65,66) are inconsistent
   for every placement of S, R in P1 and T, L in P2 (exhaustive, 25*24*25*24).
"""
import itertools
import json
import random

CT = "OBKRUOXOGHULBSOLIFBBWFLRVQQPRNGKSSOTWTQSJQSSEKZZWATJKLUDIAWINFBNYPVTTMZFPKWGDKZXTJCDIGKUHUAUEKCAR"
ANCH = {}
for s, w in ((21, "EASTNORTHEAST"), (63, "BERLINCLOCK")):
    for i, ch in enumerate(w):
        ANCH[s + i] = ch
LET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
out = {}


def ts_enc(A, B, a, b, orient, order, degen):
    ia, ib = A.index(a), B.index(b)
    r1, c1, r2, c2 = ia // 5, ia % 5, ib // 5, ib % 5
    if (orient == "V" and c1 == c2) or (orient == "H" and r1 == r2):
        return (a, b) if degen == "T" else (b, a), True
    if orient == "V":
        ac, bc = A[5 * r1 + c2], B[5 * r2 + c1]
    else:
        ac, bc = A[5 * r2 + c1], B[5 * r1 + c2]
    return ((ac, bc) if order == "nat" else (bc, ac)), False


# 1a. brute-force check of the lemma
rng = random.Random(12345)
viol = 0
checked = 0
for t in range(300):
    L = list(LET); rng.shuffle(L); A = "".join(L[:25])
    L = list(LET); rng.shuffle(L); B = "".join(L[:25])
    for orient in "VH":
        for order in ("nat", "rev"):
            for a in A:
                for b in B:
                    (x, y), deg = ts_enc(A, B, a, b, orient, order, "T")
                    if deg:
                        continue
                    checked += 1
                    if order == "nat" and (x == a or y == b):
                        viol += 1
                    if order == "rev" and (x == b or y == a):
                        viol += 1
out["two_square_lemma_bruteforce"] = dict(generic_digraphs_checked=checked, violations=viol)
print("lemma brute force:", checked, "generic digraphs, violations:", viol)


# 1b. apply to K4
def run_pairs(parity, run):
    lo, hi = run
    return [(i, i + 1) for i in range(lo, hi) if i % 2 == parity and i + 1 <= hi]


killers = {}
for parity in (0, 1):
    for order in ("nat", "rev"):
        ks = []
        for (i, j) in run_pairs(parity, (21, 33)):
            a, b, x, y = ANCH[i], ANCH[j], CT[i], CT[j]
            forbidden = (x == a or y == b) if order == "nat" else (x == b or y == a)
            if forbidden and (x, y) not in ((a, b), (b, a)):
                ks.append(f"({i},{j}) {a}{b}->{x}{y}")
        killers[f"run1_parity{parity}_{order}"] = ks
        print(f"run 1 parity {parity}, ordering {order}: killing digraphs {ks}")
out["two_square_killing_digraphs_run1"] = killers
assert all(killers.values())

# 2. four-square with standard plaintext squares
STD = {"IJ": "ABCDEFGHIKLMNOPQRSTUVWXYZ", "noQ": "ABCDEFGHIJKLMNOPRSTUVWXYZ"}
fs = {}
for name, sq in STD.items():
    loc = {c: (k // 5, k % 5) for k, c in enumerate(sq)}
    for run_name, run in (("run1", (21, 33)), ("run2", (63, 73))):
        for parity in (0, 1):
            cells = {1: {}, 2: {}}
            for (i, j) in run_pairs(parity, run):
                a, b, x, y = ANCH[i], ANCH[j], CT[i], CT[j]
                (r1, c1), (r2, c2) = loc[a], loc[b]
                cells[1].setdefault((r1, c2), set()).add((x, f"({i},{j}){a}{b}->{x}{y}"))
                cells[2].setdefault((r2, c1), set()).add((y, f"({i},{j}){a}{b}->{x}{y}"))
            conf = []
            for s in (1, 2):
                for cell, st in cells[s].items():
                    if len({l for l, _ in st}) > 1:
                        conf.append(f"C{s} cell {cell}: " + ", ".join(sorted(d for _, d in st)))
                where = {}
                for cell, st in cells[s].items():
                    for l, d in st:
                        where.setdefault(l, set()).add((cell, d))
                for l, st in where.items():
                    if len({c for c, _ in st}) > 1:
                        conf.append(f"C{s} letter {l} in two cells: " + ", ".join(sorted(d for _, d in st)))
            fs[f"{name}_{run_name}_parity{parity}"] = conf
            print(f"FS-std {name} {run_name} parity {parity}: {len(conf)} conflicts {conf[:2]}")
out["four_square_standard_conflicts_within_one_run"] = fs
for name in STD:
    for parity in (0, 1):
        assert fs[f"{name}_run1_parity{parity}"], (name, parity)

# 3. four-square, all free, parity 1 in both runs
digs = [((23, 24), "S", "T", "R", "V"), ((27, 28), "R", "T", "P", "R"), ((65, 66), "R", "L", "P", "V")]
for (i, j), a, b, x, y in digs:
    assert ANCH[i] == a and ANCH[j] == b and CT[i] == x and CT[j] == y
cells25 = [(r, c) for r in range(5) for c in range(5)]
consistent = 0
total = 0
for pS, pR in itertools.permutations(cells25, 2):
    for pT, pL in itertools.permutations(cells25, 2):
        total += 1
        P1 = {"S": pS, "R": pR}
        P2 = {"T": pT, "L": pL}
        C1, C2, ok = {}, {}, True
        for _, a, b, x, y in digs:
            for C, cell, l in ((C1, (P1[a][0], P2[b][1]), x), (C2, (P2[b][0], P1[a][1]), y)):
                if C.get(cell, l) != l:
                    ok = False
                C[cell] = l
        for C in (C1, C2):
            if len(set(C.values())) != len(C):  # one letter in two cells
                ok = False
        consistent += ok
out["four_square_free_parity11_three_digraphs"] = dict(placements=total, consistent=consistent)
print("FS-free parity (1,1): placements", total, "consistent", consistent)
assert consistent == 0
json.dump(out, open("verify_proofs.json", "w"), indent=1)
