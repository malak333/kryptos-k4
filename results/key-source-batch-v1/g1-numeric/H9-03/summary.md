# H9-03: progressive (incrementing) periodic keys

Verdict: **eliminated.** There are zero consistent cells in (A) and no 24/24 configuration in (B).

- Configurations: 100,800 = (A) 22,800 + (B) 78,000, as registered.
- (A) Generic exact union check, L 2..20:
  - Method: r_i = K_i - increment(i), and a cell is consistent iff r_i is constant on every residue class mod L. This is exact: such a primer exists iff that holds.
  - Phase absorption is exact for mod-26 primers: for P1, m'_j = m[(j+phi) mod L] + s*[j >= L-phi]; for P2, the phase is a constant.
  - The registered c(L) values were verified.
  - Result: 0 of 11,400 mod-26 cells are consistent, so 0 digit cells are consistent under any reading (the digit cells are a subset).
  - Expected false consistent cells: 1.5e-7 for mod-26 and 1.4e-14 for digits, which matches the registration.
  - Best partial: L=7 reaches 6 of its c=17 checks (binomial family-wise 0.017 for that L). 5.5% of shuffles reach it, and 19 values of L were tried, so this is at chance.
  - The 64 P2 (L, s) cells with key period <= 26 are flagged as already covered by F15 for std/std and K/K.
- (B) Specific primers M1..M7, plus the 7 words read with both standard and KRYPTOS indices:
  - Best score 7/24, from one configuration: M1 phase 6, s=23, P1, variant Beaufort, std/std.
  - Family-wise expected count = 78,000 x P(Bin(24, 1/26) >= 7) = 1.88.
  - Since no (A) cell is consistent, every (B) configuration is eliminated as well.
- Controls (all passed):
  - A random mod-26 primer (L=9, s=5, P1, Beaufort, P=KRYPTOS, Q=std) was recovered, both at phase 0 and at phase 4 (in absorbed form).
  - A digit primer (L=13, s=2, P2, Vigenere, std/std) was recovered.
  - M1 P1 phi=3 s=7 and ABSCISSA P1 phase 2 s=7 (Beaufort, K/K, both readings) each came back at 24/24 in (B) and as consistent mod-26 cells in (A).
  - Regression with s=0: all 156 cells (6 same-alphabet tableaux x periods 1..26) are inconsistent, which reproduces F15.
- Deviation, about the digit type in (A): phase absorption does not keep the digits in 0..9. The control shows this: M1 with phi=3 fails the registered digit test but passes the phase-extended digit test. Both readings were scored, and both give 0.
