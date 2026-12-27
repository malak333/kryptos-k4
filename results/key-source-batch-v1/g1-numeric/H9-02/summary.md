# H9-02: integer-sequence key streams

Verdict: **eliminated.** No configuration reproduces all 24 anchors.

- Configurations: 168,624, as registered.
  - Digit streams: 6 streams x (g1 with 1,000 starts + g2 with 2 phases x 500 starts) x 12 tableaux.
  - Term streams: primes mod 26 (n0 1..1000), primes mod 10 (n0 1..1000), and T_n mod 26 (n0 0..51), each x 12 tableaux.
- Material is generated locally. The prefixes match the registered material: Champernowne, Copeland-Erdos, Fibonacci from F0, triangular from T1, squares from 1. The 1/97 repetend from long division equals the registered 96-digit string. p_1000 = 7919. T_n mod 26 has minimal period 52. No OEIS download was made, so "check against OEIS" means the registered prefixes plus independent generation.
- Controls (both passed):
  - Copeland-Erdos g2 phase 1 o=300 (Vigenere, KRYPTOS/KRYPTOS) came back at 24/24.
  - Primes mod 26 n0=97 (Beaufort, standard/standard) came back at 24/24.
  - Neither plant produced a duplicate.
  - Shuffle null: 100 shuffles. The pooled histogram matches the binomial. Null best scores: 7 (67 times), 8 (24), 9 (3), 6 (6).
- K4 result:
  - Best score 7/24, from 4 configurations: Copeland-Erdos g2 phase 1 o=108 (Vigenere, K/K); triangular g1 o=521 (Vigenere, K/K); squares g2 phase 1 o=188 (Vigenere, std/K); primes mod 26 n0=810 (variant, K/K).
  - Family-wise expected count = 168,624 x P(Bin(24, 1/26) >= 7) = 4.07. 94% of shuffles score 7 or more. K4 is at chance.
