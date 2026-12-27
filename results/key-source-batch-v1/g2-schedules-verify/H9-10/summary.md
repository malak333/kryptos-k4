# H9-10 verification: confirmed
- verify_h910.py independently implements the key per anchor by forward search, and the (a) restart, (b) delete,
  (c) W-count and G injectivity tests. Its own 10,000-shuffle null (seed 101010) gives the same cells, the same c
  values and the same decidability labels. Undecidable cells: Treg b p=23..30 and 46; T6 b p=24..28. Survivor counts
  match the scorer (p24 5 vs 6.08 expected, p27 177 vs 158, p28 3 vs 6.08, p25/26 trivial). Decidable survivors: 0.
- W-count: best 8/24 (beaufort weltzeituhr/scheidt a=21 b=1), no 24/24, family-wise expected 5.40.
- G: the same 28 impossible cells. 34 solvable, with the smallest shuffle pass rate a/L8 = 0.0134 (the scorer's seed
  gave 0.0163), all far above 1e-3.
- Plants (plant_h910.py), with W's inserted and never enciphered: the registered KRYPTOS Vigenere p6 under (a) and
  (b); edge cases (a) L=13 and L=15, (b) p=1, 33 and 46 on mixed tableaux; 3 W-count plants; and random per-column
  permutation plants for G (a/L8, b/p15, b/p33, segment-mono). The scorer's functions recovered all of them.
