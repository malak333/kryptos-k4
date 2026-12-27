# H9-04 ALBERTI-1 stepped key: k_i = a + b*floor((i+s)/m) mod 26

Scripts: `alberti.py` (scanner + K4 score), `control.py`; shared tableau code in `../common/reg.py`
(re-implements src/eliminate.rs: 37 registered alphabets after dedup, 4,107 tableaux, Sign::key offsets).

Method: exact per-anchor constraints. For each (tableau, m, s, b), the residues r_q = K_q - b*floor((q+s)/m)
(K_q = implied key at anchor q) give, for every a, the score #{q : r_q = a}. Every one of the 3,136,721,250
registered configs is scored exactly; "solve a from anchor 1, verify 23" is the score-24 special case.

Control (passed): two random plants (vigenere berlinwall/scheidt m=15 s=4 b=16 a=23; vigenere standard/lucid
m=47 s=30 b=9 a=18) recovered at 24/24 (other 24/24 hits are (m,s) duplicates with identical anchor
keystreams, all verified by re-encryption). 100 K4 shuffles on the 12 standard/KRYPTOS tableaux: 0 survivors
(best per shuffle 6-9).

K4: configs 3,136,721,250; best 11/24 (33 configs, all Beaufort pt=weltzeituhr with ct=abscissa or ct=scheidt,
b=3, m >= 38, i.e. a near two-valued key). No 24/24. Family-wise expected count at >= 11:
3.14e9 x P(Bin(24,1/26) >= 11) = 1.34 (configs are highly redundant, so this overstates independence).
Verdict: eliminated for every m 2..48, phase, step, offset and registered tableau.
