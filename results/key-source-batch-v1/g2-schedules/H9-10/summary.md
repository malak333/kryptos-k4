# H9-10 W-delimited schedules (restart, delete, W-count, per-segment mono)

W's at 0-based 20, 36, 48, 58, 74 (one-based 21, 37, 49, 59, 75; verified against CT). Scripts: `wstop.py`, `control.py`.
Free-key cells: exact (a config fits iff the implied key is constant on every key class; score = sum of modal counts).
G: per-column forward + backward injectivity (same test as periodic_substitution_consistent).

Control (passed): KRYPTOS Vigenere period 6 planted under (a) restart and (b) deletion with W's inserted: both cells
survive with the planted key recovered and the G cell solvable (the only other Treg survivor is the variant-Beaufort
mirror). Null: 1,000 draws of 5 random non-anchor 'null' positions. Decidable Treg cells gave 0 survivors against
0.78 expected; undecidable gave 9,563,824 against 9,534,233 expected.

K4, configs 2,920,139 ((a) 61,620, (b) 188,968, (c) 2,669,551):
- (a) restart, L 1..15, T6 and Treg: all cells decidable, 0 survivors -> eliminated.
- (b) delete, p 1..46: decidable cells 0 survivors. Undecidable cells (Treg p=23..30, 46; T6 p=24..28) are at chance
  (p=24: 5 survivors vs 6.08 expected; p=25,26: c=0, all pass trivially; p=27: 177 vs 158.0; p=28: 3 vs 6.08; others 0
  vs <= 0.23).
- (c) W-count on Treg: best 8/24 (beaufort pt=weltzeituhr ct=scheidt a=21 b=1), no 24/24; family-wise expected at
  >= 8 = 5.40. The G per-segment monoalphabetic variant is impossible (exact elimination).
- G (per-column arbitrary substitution): impossible in 28 of 62 cells (a: L 1-7, 9, 12; b: p 1-10, 13, 14, 20, 21, 31,
  39, 40, 42; c). Solvable in 34, none with a shuffle pass rate below 1e-3 (smallest a/L8 0.0163). Supplementary
  min-p calibration over the same 10,000 shuffles: family-wise p = 0.031 (above the batch threshold of 0.002).
Verdict: decidable cells eliminated; undecidable and G-solvable cells are survivors at chance. No candidate.
