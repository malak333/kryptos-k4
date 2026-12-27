# H9-01: pi, e, sqrt2, phi as non-periodic numeric running keys

Verdict: **eliminated.** No configuration reproduces all 24 anchors.

- Configurations: 2,400,000, as registered. That is 4 constants x (g1, g2, g3, g4 with 10,000 starts each, plus b26 with 10,000 starts) x 12 tableaux.
- Material:
  - 59,991 decimal digits per constant. pi was computed with the Machin and Gauss formulas, which agree. e was computed as a series at two guard sizes, which agree. sqrt2 and phi are exact (isqrt).
  - 10,201 base-26 digits per constant, from exact integer conversion. The pi and e digits are certified by an interval check.
  - The 50-digit decimal prefixes and the 11-digit base-26 prefixes all equal the critic-verified material. The Feynman point (999999 at pi decimal place 762) is present.
  - The filtered g3/g4 streams have at least 5,096 entries each, which is what the registration requires.
- Controls (all passed):
  - Planted: pi g1 o=1234 (Beaufort, P=KRYPTOS, Q=standard); e b26 o=777 (variant Beaufort, P=standard, Q=KRYPTOS); sqrt2 g3 phase 1 o=2500 (Vigenere, P=standard, Q=KRYPTOS); phi g4 phase 1 o=31 (Beaufort, KRYPTOS/KRYPTOS).
  - Each plant came back at 24/24. No key-equivalent duplicates appeared.
  - Converting B[0..10] back to decimal reproduces each constant with an error below 7e-15.
  - Shuffle null: 100 shuffles of the K4 letters x 2.4e6 configurations. The pooled histogram follows Bin(24, 1/26) within 0.2% in bins 0-5. The chi-square is inflated only by the 2.4e8 correlated counts. Null best scores per shuffle: 8 (77 times), 9 (18), 10 (2), 7 (3).
- K4 result:
  - Best score 8/24, from a single configuration: sqrt2 b26 o=5053, Vigenere, P=standard, Q=KRYPTOS.
  - Histogram for scores 0-8: 946726, 898722, 408217, 117969, 24074, 3755, 484, 52, 1.
  - Family-wise expected count = 2.4e6 x P(Bin(24, 1/26) >= 8) = 4.85. 97% of shuffled ciphertexts score 8 or more. K4 is at chance.
  - Expected full false matches: 2.6e-28.
- Not run: the optional `kryptos-k4 running-key --corpus` cross-check. It is marked optional in the registration.
