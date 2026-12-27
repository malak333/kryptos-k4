# H9-12 Layered keyword sum (KRYPTOS, PALIMPSEST, ABSCISSA)

A.idx(c_i) = s0*A.idx(p_i) + sum_j s_j*A.idx(w_j[(i+o_j) mod L_j]), A in {standard,KRYPTOS}, pairs and triple.
Scripts: `layer.py`, `control.py`.

Control (passed): plant PALIMPSEST o=3 (+) + ABSCISSA o=6 (-), KRYPTOS, s0=+1 recovered at 24/24 as the only
full-score config (no algebraic duplicates in this space). Zero-weight reduction: a single-word plant is recovered,
and on K4 the 200 single-word configs give 0 full scores (best 4), matching F15's periodic-key elimination.

K4: configs 21,216 (17,920 triple + 3,296 pair); best 6/24 (2 configs: KRYPTOS PALIMPSEST o=2 + ABSCISSA o=6(-), s0=-1;
KRYPTOS triple o=(6,8,2) signs (+,+,-), s0=+1). No 24/24. Family-wise expected at >= 6:
21,216 x P(Bin(24,1/26) >= 6) = 5.08. Side check: a free period-40 key is already inconsistent on all six
same-alphabet tableaux, so the PALIMPSEST+ABSCISSA pair could never fit. Verdict: eliminated.
