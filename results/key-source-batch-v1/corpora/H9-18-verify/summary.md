# H9-18 adversarial verification

Independent re-implementation (v918.py, run_verify.py, extra_checks.py); written from the
registration and src/eliminate.rs / src/route_elimination.rs, not from the scorer's code.

- Corpora: forward SHA-256 match the v1 registration; letters normalized as normalize_letters
  (ASCII alphabetic, uppercased, non-ASCII bytes dropped); counts 769/768/871/282392;
  reversed files equal the reversed forward letter streams.
- 18 configs rebuilt (2 alphabets, 3 signs, key=pt/key=ct only when pt!=ct). Required key letters
  found by brute force through my own encryption function, not the algebraic key formula.
- Permutations rebuilt from scratch: 20 distinct carved-layout routes (a/d and b/c are mutual
  reversals, f is an involution, g = reverse(f)), global reversal, 6 distinct double rotations
  (ccw 8,24 duplicates ccw 24,8 on 97 letters). Set equal to the scorer's 27.
- Offsets o = 0..len-97 (sum 568,832, the registered count). Extra reading: len-96..len-1-max(key idx).
- Controls (my encryption, synthetic anchor-bearing plaintext): registered plant (k1k3-plain,
  Kryptos Vigenere, carved route e) recovered 24/24 in both orders; 12 more random plants over
  random routes/configs/corpora, including the last offset len-97 and Carter: 14/14 recovered.
- K4: 552,904,704 configs; histogram identical to the scorer's bin for bin; best 11/24 (2 configs,
  same decryption, not language). Family-wise expected = 0.236. No 24/24.
- Extra offsets: best 6/24. Opposite route-direction convention (every permutation inverted): best 11/24.
- 10 own K4 shuffles: best 10 (7 runs) and 11 (3 runs).
Verdict: confirmed.
