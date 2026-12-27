# H9-17 Line-restart keys (carved lines start one-based 1, 5, 36, 67)

j(q) = q - line_start(q); 6 same-alphabet tableaux (std, KRYPTOS x Vig/Beau/var Beau).
Scripts: `lines.py`, `control.py`.

Control (passed): KRYPTOS Vigenere PALIMPSEST restarting per line is the sole (b) survivor (in (c) it is contained
in the p=10 cell, also matched by its variant-Beaufort mirror, which is the same free key negated). K1 line 1
EMUFPHZLRFAXYUSDJKZLDKRNSHGNFIVJ with PALIMPSEST (continuous, KRYPTOS Vigenere) gives BETWEENSUBTLESHADINGANDTHEABSENC,
which validates the tableau convention.

K4 (96 configs): (a) free shift per line: best 7/24 (c=21); (b) fixed keywords: best 5/24 (c=24);
(c) free periodic key p 1..12 with line reset: best 13/24 (p=11/12, standard). No 24/24 anywhere.
Chance: expected full matches (a) 1.2e-29, (b) 2.0e-33, (c) 6.5e-17. Family-wise expected at best (binomial on each
config's c checks, approximate for free keys): (a) 0.046, (b) 0.035, (c) 2.88. Verdict: eliminated.
