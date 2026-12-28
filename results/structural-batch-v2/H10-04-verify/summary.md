# H10-04 adversarial verification

The preregistration hash matches (`d563c1f8...a5b`). I wrote the checker from the prereg text before reading the analyst's code. Exact commands are in `commands.txt` and the numbers are in `result.json`.

## What I built

- **Cells a–e.** Every cell has one unknown injective alphabet X, and each anchor gives one linear equation `c_idx + sp*p_idx + sk*k_idx = 0 (mod 26)`. The signs are: Vigenère c = p + k, Beaufort c = k − p, variant c = p − k. I used two independent exact solvers:
  - a CRT solver: GF(13) enumeration with at most two letters per residue, plus an incremental GF(2) parity system;
  - a plain Z26 solver: arc consistency, alldiff and a Hall matching check.
  
  A pure-Python check covers a, b, e-a and e-b. For every solvable K4 cell in a–d, the witness was completed to a full 97-letter plaintext plus primer. It was then re-encrypted with separate forward code, and it reproduced the K4 ciphertext and all 24 anchors.
- **Cell f.** This uses the repo's `registered_routes(48)` (18,849 routes) and the 37 registered alphabets, giving 8,103 tableau/key-alphabet configurations. The analyst's reading takes the key at i to be ct[order[i]]. I also scored a second reading, ct[inverse(order)[i]], which I disclose as an extra reading of an ambiguous step.
- **Shuffles.** My own 200 shuffles use a different RNG (splitmix64 Fisher-Yates). I also re-ran the analyst's dumped 200 shuffles.

## Controls

- **Cells a–e.** 100 planted trials per cell × sign (21 rows). Planted configurations were accepted 100/100 in every row, with none undecided.
- **Random ciphertext at the same lag.** Rejection rates: a 95–96%, b 93–97%, c 75–86%, d 71–80%, e-a 69–72%, e-b 67–80%, e-c 34–67%.
- **Random ciphertext at a low lag** (all anchors checked for a–d): 100% rejected in a–d.
- **Cell f.** 20 planted trials. The planted configuration was found every time, and it was the only 24/24 match each time. Between 296 and 382 non-full configurations scored 8/24 or better, against a binomial expectation of 309.

## Results against the analyst

- **K4, cells a–e.** All 2,016 per-lag verdicts (21 rows × 96 lags) match the analyst's lists exactly. Nothing is undecided. The generic solver agrees on its 2,009 decided cells. Turning symmetry breaking off changes nothing.
- **Analyst's shuffles.** My per-seed solvable-lag counts match `shuffle_counts` in their `autokey.json` in all 4,200 (row, seed) entries. So their n≥K4 values (112, 108, 147, 141, 100, 62, 166, 48, 180, 86, 141, 12, 103, 94, 88) are reproduced.
- **My shuffles.** Every row is still well inside the null. The smallest upper-tail count is 16/200 (e-b Vigenère/Beaufort; the analyst had 12/200).
- **Cell f, K4, analyst's reading.** 0 full matches in 152,733,447 configurations. The best is 9/24, reached by 12 configurations, with a mean of 0.912219. Best per variant: base 9, inverse 9, reversed 9, inverse reversed 8. The variant counts are 4,697 + 4,727 + 4,698 + 4,727, and the literal subset (without inverse reversed) is 14,122.
- **Cell f, extra reading** (π = inverse(order)). 0 full matches; best 9/24 in 8 configurations.
- **Cell f, shuffle null.** On the analyst's shuffles my numbers are identical to theirs: configurations at 9/24 or better have range [12,33] and mean 21.8, with 1/200 as low as K4; the mean is 0.9251, with 3/200 as low as K4. On my shuffles: [10,42], mean 21.8, 2/200 as low; mean 0.9256, 1/200 as low. The deficit is exploratory and not significant.

## Corrections to the analyst

1. **"In cell b, none [of the shuffles] is solvable below lag 44."** This is true for the analyst's 200 shuffles (smallest solvable lags: 67 for Vigenère/Beaufort, 44 for variant). It does not carry over to another seed set. On my 200 shuffles, b is solvable at lag 36 (Vigenère/Beaufort) and 35 (variant). The broader point stands: no shuffle is solvable at lags 1–21 in a–d on either set.
2. **"Smallest possible empirical p is 1/200."** With the +1 convention it is 1/201 ≈ 0.00498. With the raw count/200 it is 0. The analyst's conclusion is right only under the +1 convention, where p < 0.002 can never be reached with 200 shuffles. Under the raw convention, a count of 0/200 would pass. The prereg does not say which convention it uses.

## Other checks

- The scope gap the analyst noted in c and e-c (Quagmire II indicator offset fixed at 0) is real. With C' = C + t a nonzero offset cancels out for Vigenère/Beaufort, and only even offsets can be absorbed for variant.
- The identity self-key is impossible: ct[25] = ct[26] = Q, with plaintext N and O.
- The repo's `consistent` uses only a `debug_assert!` guard. This is confirmed, and no current caller is affected.
- I found no bug in the analyst's equation building (`build`), their encryption, or their self-key scan.
