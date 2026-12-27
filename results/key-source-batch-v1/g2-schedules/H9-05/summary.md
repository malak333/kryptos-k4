# H9-05 PROG-1 affine-multiplier polynomial progressive key

N_c(c) = alpha*N_p(p) + a + b*i + d*i^2 (mod 26); alpha in 12 units, a,b,d in 0..25, (N_p,N_c) in {standard,KRYPTOS}^2.
Scripts: `prog.py` (exhaustive scanner), `control.py`.

Control (passed): 5 random plants each recovered at 24/24; each has exactly one other survivor, its algebraic twin
(b+13, d+13), which gives an identical keystream because 13*i*(i+1) = 0 mod 26 and decrypts identically.
So the registered 843,648 configs are 421,824 distinct keystreams.

K4: configs 843,648; best 8/24 (4 configs = 2 twin pairs: std/std alpha=25 a=4 b=12 d=2; std/KRYPTOS alpha=11 a=11
b=3 d=4). No 24/24. Family-wise expected at >= 8: 843,648 x P(Bin(24,1/26) >= 8) = 1.71 (0.85 counting distinct
keystreams). Built-in checks: alpha=1, d=0 same-numbering slice has 0 survivors; an independent period-26 Vigenere
test on std/std and KRY/KRY is inconsistent (agrees with F15); Bean check (b+d = 0 mod 13) has no survivors to violate.
Verdict: eliminated.
