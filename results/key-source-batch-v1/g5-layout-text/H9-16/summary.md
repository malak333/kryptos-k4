# H9-16 K3-style rotations of '?'+K4 (98) with '?' deleted + periodic tableau, p<=12: ELIMINATED

- The 40 base permutations (32 double rotations and 8 single, cw and ccw, widths 2, 7, 14, 49), each forward and inverse, collapse to 13 distinct permutations. On a full 98-symbol rectangle many coincide. For example, every double rotation with w1*w2 = 98 is the global reversal, and that includes double-rot-cw(14,7). The identity is not in the set.
- 13 x 2 orders (A and B as registered) x 6 tableaux x 12 periods = 1,872 configs (registered limit: <=11,520).
- K3 sanity: double-rot-cw(24,8), and several equivalent width pairs, map the K3 ciphertext exactly onto the K3 plaintext. The K3 texts were typed from memory, not downloaded, and their letter multisets are identical.
- Control: the plant ('?' inserted, Kryptos Vigenere p5, double-rot-cw(14,7) inverse) is recovered with 0 failures in Order A. An extra Order B plant is also recovered.
- K4: 0 survivors. Expected chance survivors: 1.4e-15.
- Best partial: 9 failures out of 12 checks (rot-cw(14), Order B, Kryptos Beaufort, p12). Family-wise expected count: 1.44, which is at chance.
