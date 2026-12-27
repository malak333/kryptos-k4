# H9-20: German running key, scored by a key-language model

This is not a claimed solution. No configuration was promoted.

## What was run

- Corpus: `german-v1.txt`. This is Project Gutenberg #5323, Fontane, *Effi Briest*. It has 477,573 letters, and its SHA-256 `feb2c220...6f` matches the addendum. The raw `pg5323.txt` hash `fc2cc841...df` also matches. I re-derived the normalization (START/END markers, Ä/Ö/Ü to AE/OE/UE, ß to SS, A–Z only) from the raw file, and it gives an identical letter stream.
- The registered command, with defaults:
  `kryptos-k4 key-language --corpus german-v1.txt --format json`.
  It used repo HEAD 008b465, and the binary hash is in `binary-sha256.txt`.
- I ran a second time with `--top 8103` only, to list the score of every configuration. The statistic is the same.

## Registered statistic

| Quantity | Value |
| --- | --- |
| Training letters / held-out windows | 238,786 / 238,714 |
| Configurations | 8,103 |
| Threshold (0.1% held-out German quantile) | -9.0069 (German median -7.1907) |
| Uniform median | -12.2666 |
| Uniform pass rate r_u (CLI, 200,000 samples, seed 1) | 0 / 200,000 = 0.0 (95% upper bound 1.5e-5) |
| Expected compatible, 8,103 x r_u | 0.0 by the CLI (upper bound 0.12) |
| Refined r_u (my own check, not registered) | 2.45e-6 by Monte Carlo over 20M samples; exact DP bounds [2.42e-6, 2.54e-6] |
| Refined expected compatible | about 0.020 |
| **Compatible configurations** | **0** |
| Poisson p, P(X >= 0) | 1.0 (threshold p < 0.002) |

**Decision (registered rule):** 0 compatible, against an expectation of about 0.02. That fits Poisson at the batch-corrected level, so a German running key is eliminated for the registered alphabets. A true German key would have been rejected only about 0.1% of the time.

Best K4 configuration: `quagmire-iv beaufort pt=giza ct=tutankhamun key=pt`. Its key is RRLODEHMLSEMN ECHEINKKGVO and its score is -9.1859. That is held-out German quantile 5.7e-4, which is under the 1e-3 threshold, so it is not compatible. Its uniform tail is 6.7e-6 to 7.0e-6. Across the family, that means about 0.055 configurations would be expected to score this well by chance, so P(any of 8,103) is about 0.054. This is not significant. The same configuration was the 13th-ranked key in the earlier English run (F17), at a non-compatible score.

The scores of the 8,103 configurations run from -13.11 to -9.19, with a median of -12.30. The histogram is in `histogram.json`.

## Control (registered)

The CLI cannot take synthetic anchors without a code change. So I ran the control on a Python replica of `key-language`, which matches the CLI exactly:
- threshold, median and compatible count are identical;
- all 8,103 labels, key fragments and held-out quantiles are identical;
- the largest score difference is 0.0.

1. **Held-out German windows score as German.** 99.90% of the 238,714 held-out windows pass the threshold, which is 0.999 by construction. Their median is 5.08 nats per trigram above the uniform median. As a supplementary check, English held-out windows (Carter) pass the German threshold at only 33%.
2. **A planted German key survives.** I took the held-out window at offset 189477 (key SIEJASCHONDRU ICHTVIELDAV) and enciphered a synthetic plaintext containing the anchors on `quagmire-iv vigenere pt=carter ct=tutankhamun key=pt`. The key was recovered exactly and all 97 letters decrypt. It scored -7.340, so it is compatible and ranks 1st of 8,103 on that synthetic ciphertext. It was the only compatible configuration there. In a batch of 5,000 random plants (random tableau, random window), the key was recovered 5,000/5,000 times and 4,995/5,000 = 0.999 were compatible, as expected.
3. **The uniform pass rate matches r_u.** The CLI found 0 in 200,000. My independent Monte Carlo found 2.45e-6, and the exact DP gives 2.42e-6 to 2.54e-6. These agree.

## Deviations

- The CLI's K4 run happened before the control instead of after it. Nothing was tuned, and the statistic is fixed by the CLI defaults.
- The control used the Python replica, because the CLI's anchors are hard-coded. The replica is verified bit-exact against the CLI's output for K4.
- The registered r_u came out as 0, so the registered expected count is 0.0. With 0 observed, the p-value is 1 for any expectation. I also report a refined r_u, which is supplementary and not registered.
- The extra `--top 8103` listing is only a listing and does not change the statistic.

## Files

`result.json`, `cli-registered.json`, `cli-all-configs.json`, `all-scores.json`, `control.json`, `uniform.json`, `replica-check.json`, `best-tail.json`, `histogram.json`, `normalization-check.txt`, `command.txt`, `scripts/`.
