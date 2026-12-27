# H9-17 verification: confirmed
- verify_h917.py independently implements the line layout (verified against the CT), the forward keyword test and an
  exhaustive per-class free key. All 96 (variant, tableau, word/period, score, c) rows are identical to the scorer's.
  Best scores: (a) 7, (b) 5, (c) 13. No 24/24.
- 30 plants made with the verifier's encryption, covering every tableau x keyword in (b) plus random (a) and (c) plants,
  were all recovered by the scorer's scan. K1 line 1 with PALIMPSEST (continuous) gives BETWEENSUBTLESHADINGANDTHEABSENC.
- Caveat, already disclosed by the scorer: the K1 line is not in the repo. It came from memory, but the readable
  decryption validates it.
