# H9-16 verification: confirmed
- My rotation code works directly on the grid. The 80 forms collapse to 13 distinct permutations, and the set is identical to the scorer's. My code also maps the scorer's from-memory K3 ciphertext onto its plaintext at (8,24) and equivalent width pairs.
- The registered plant permutation, double-rot-cw(14,7) inverse, is the global reversal. I therefore planted every one of the 13 permutations (Orders A and B, mixed signs and periods), each with my own literal encrypt and decrypt pipeline, including a round-trip check. All give 0 failures in my scorer and in the scorer's score().
- K4: 1,872 configs, 0 survivors. Best partial 9 failures of 12. Expected false survivors 1.4e-15.
