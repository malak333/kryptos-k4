# H9-12 verification: confirmed
- verify_h912.py runs a forward brute force over 21,216 configs. The histogram is identical to the scorer's. Best 6/24
  (the same 2 configs), no 24/24. The single-word reduction (200 configs) reaches at most 4/24 with 0 full matches,
  in line with F15.
- 5 plants made with the verifier's encryption (the registered PALIMPSEST o3 +, ABSCISSA o6 -, KRYPTOS, s0=+1,
  plus 4 random ones) were each recovered by the scorer's scan as the sole 24/24.
- Family-wise expected count at 6: 5.08. Full-match chance: 2.3e-30.
