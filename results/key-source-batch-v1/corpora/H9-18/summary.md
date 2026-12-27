# H9-18: route x running key (L5). Result: eliminated, best score at chance

Scripts: `score_h9_18.py` (driver), `h918lib.py` (tableaux, routes, scanner), `hashcheck.py`, `check_extra.py`.
Run with `python3 -I score_h9_18.py` from this directory (H918_SHUFFLES=40 was used). Full output: `result.json`.

## Material
- Corpora: the 8 pinned files. The forward files match the v1 SHA-256 values. Each reversed file holds exactly the forward letters reversed. Its letters plus a newline reproduce the v1 hash prefix for k1k3-plain and k1k3-cipher.
- Cross-check: the identity route at the running-key command's own offsets (len-73) reproduces the archived `results/running-key/corpus-v1/*.json` histograms exactly for all 8 corpora. So the 18 configurations and the sign conventions match `scan_running_key`.
- Permutations: global reversal (1), the H9-15 carved-layout routes rebuilt and checked against the archived H9-15 result.json (20), and the double rotations (24,8) and (8,24), cw and ccw, each forward and inverse (8). ccw (8,24) is the same permutation as ccw (24,8) on 97 letters, so 2 duplicates were removed. That leaves 27 permutations (registered: at most 37).
- Orders: `routed_pairs` semantics (output j takes input order[j]). The key sits on the plaintext position (substitute then transpose) or on the output position (transpose then substitute).
- Offsets: o = 0..len-97, so the key covers all 97 positions. That gives 568,832 offsets in total, the registered count.

## Configurations
27 x 2 x 18 x 568,832 = 552,904,704.

## Controls (passed)
- Plant: a k1k3-plain window as the key, Kryptos Vigenere (KRYPTOS/KRYPTOS, key=pt), H9-15 route (e) column serpentine, synthetic anchor-bearing plaintext, random offsets. Order A (offset 654) and order B (offset 380) each recovered 24/24 at the planted offset, route, order and configuration, and nowhere else. An extra Carter plant (offset 163,376) also came back 24/24, again uniquely.
- Shuffles: 40 K4 letter shuffles were scanned in full. Best scores: 10/24 in 30 runs and 11/24 in 10. Binomial expectation at 10: 4.44 configs per scan (shuffle mean 4.78). At 11: 0.23 (shuffle mean 0.25).

## K4
- Best: 11/24, from 2 configs. Both are the global reversal with Quagmire III variant Beaufort (KRYPTOS) on Carter: forward corpus at offset 66,222 with order A, and reversed corpus at offset 216,073 with order B. These are the same decryption by construction, so they count as one event. The decryption, EFUTZSVVWKUSNEEWDYGEQQZSSNOXIHEADTLNEK..., is not language.
- Family-wise expected count: 552,904,704 x P(Bin(24,1/26) >= 11) = 552,904,704 x 4.27e-10 = 0.236. That is at chance. 25% of the shuffles scored >= 11.
- Histogram vs binomial expectation (k = 8..12): 979/1040, 53/74, 4/4.4, 2/0.23, 0/0.01.
- 24/24 configs: none. Expected chance full matches: 5.5e8 x 26^-24, about 6e-26.
- Manual page-scan check (family-wise expected < 1e-3 means a score of 13 or more): no config qualifies.
- Extra reading: offsets past len-97 where the corpus still covers every anchor key index (118,224 configs) give a best of 6/24.

Decision: no 24/24, so the family is eliminated. The best partial score is at the binomial expectation.
