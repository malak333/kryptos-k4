# H10-06 adversarial verification

Target: `results/structural-batch-v2/H10-06/`. The prereg hash checks out (d563c1f8…a52a5b). I wrote my own implementation (`vcore.py`) from the prereg text before reading the analyst's code. It uses its own alphabet construction, its own encryption, and a numpy `default_rng` shuffle rather than Python `random`.

## Result

**Confirmed, with small corrections.** On the 4,107 registered tableaux, no relation type in the anchor-implied key exceeds the shuffle null. Every K4 count the analyst reported is reproduced exactly:

- EQ 45,416 (cross-run 24,997, within-run 20,419)
- XD 78,007; XD_m4 342; XD_contig4 15
- AP 260; AP_nonconst 259
- EQ_max 31, on worldclock/scheidt Beaufort
- XD_max 37
- AP_max 3, on scheidt/giza Vigenère and its variant-Beaufort mirror

| statistic | K4 | my null200 mean (sd) | p200 mine | p200 analyst | p_ext mine (3,000) | p_ext analyst (20,000) |
|---|---|---|---|---|---|---|
| EQ_total | 45416 | 43520 (3048) | 0.274 | 0.239 | 0.262 | 0.258 |
| XD_total | 78007 | 78195 (760) | 0.592 | 0.607 | 0.586 | 0.585 |
| AP_total | 260 | 227.6 (29.8) | 0.119 | 0.134 | 0.125 | 0.121 |
| EQ_max | 31 | 26.8 | 0.149 | 0.164 | 0.163 | 0.160 |
| XD_max | 37 | 39.7 | 0.896 | 0.831 | 0.863 | 0.867 |
| AP_max | 3 | 2.37 | 0.328 | 0.299 | 0.318 | 0.315 |
| AP_nonconst | 259 | 219.2 | 0.090 | 0.119 | 0.084 | 0.077 |
| XD_m4 / XD_contig4 | 342 / 15 | 369 / 17.2 | 0.796 / 0.687 | 0.836 / 0.687 | 0.819 / 0.732 | 0.815 / 0.722 |

I added one extra reading of my own: the longest constant-difference run at any offset (`XDmult_max`). K4 scores 5 against a null mean of 5.3, p = 1.0. My Westfall-Young adjusted p-values, over 3,000 shuffles and 13 statistics, have a minimum of 0.45. The minimum raw p is 0.084. Nothing is near p < 0.002.

## Planted control

I encrypted synthetic texts with my own code, using 100 shuffles per text:

- **Linear keys (8 texts):** the planted relation was found on the true tableau 8/8. No wrong tableau out of 32,841 carried it. XD_max, AP_max and XDmult_max all hit the minimum p of 1/101 in 8/8.
- **Periodic keys, period 3–12 (8 texts):** found 8/8, wrong tableaux 0. XD_max hit the minimum p in 7/8 and EQ_max in 3/8.
- **Shifted-copy keys, offset 40–42 (8 texts):** found 8/8, wrong tableaux 0. XD_max hit the minimum p in 8/8. XD_total reached p < 0.05 in only 2/8.
- **Random iid keys (12 texts):** no statistic reached the minimum p. At most 1/12 was below 0.05 for any statistic.

This agrees with the analyst's power picture: the summed statistics are weak, and the max statistics have power.

## Claims checked

- **37 AP windows, none spanning the gap:** confirmed by enumeration and by the spacing argument. A cross-gap progression needs spacing of at least 30, but at most 12 fits inside one run.
- **Pair 27/65 is the only pair forced equal; 22 are forced unequal:** confirmed, both analytically and on all 4,107 tableaux.
- **Variant Beaufort gives exactly the negated key of Vigenère:** confirmed.
- **4,107 distinct key vectors and 2,738 affine classes:** confirmed. The analyst calls the 2,738 "distinct relation structures". That number is the count of affine classes of key vectors, which is an upper bound on the number of distinct relation patterns, not that number itself.
- **anchor-elimination-v6 Vigenère/variant-Beaufort twins:** confirmed. All 188 periodic-tableau survivors have period 26 with a single check, k21 = k73. They split into 76 Vigenère, 76 variant Beaufort and 36 Beaufort, and 76/76 Vigenère survivors have their variant-Beaufort twin.
- **p < 0.002 is unreachable with 200 shuffles:** true under (b+1)/(N+1), the repo's own convention (src/key_test.rs, baseline.rs, ciphertext_profile.rs). The prereg itself does not fix the estimator. Under b/N, p = 0 is attainable when no shuffle reaches the observed count.
- **Bean pair as the source of the EQ excess:** confirmed, and in fact stronger than stated. Dropping pair 27/65 leaves K4 at 41,309 against a null of 43,397 (sd 2,876). That is below the mean, with p_upper = 0.73. The whole EQ excess comes from the forced pair.

## Not checked, and corrections

- **Per-tableau p < 0.002 counts (EQ 9, XD 5, AP 2, …):** I did not check these, because they need the analyst's 20,000-shuffle per-tableau exceedances. The "about 8.2 expected" comparison is an upper bound only. The per-tableau statistics are discrete, which makes p-values conservative. The twin tableaux are also double-counted: the AP 2 is a single scheidt/giza twin pair.
- **Analyst's planted-control figures:** I did not re-run the analyst's own control. Mine was run independently at a smaller size.
- **No bug found in the analyst's code.** k4rel.py and h10_06.py were read in full. The sign conventions, the contiguous-block logic, the null (anchor plaintext fixed, ciphertext read at the same positions) and Westfall-Young are all correct. The one inconsistency is minor: null-replicate p-values use the denominator N while the observed p uses N+1, which is slightly conservative.

## Protocol note

My sanity script printed the K4 statistics before my control had run, which is the same order deviation the analyst disclosed. No definition changed afterwards. I discarded two serial runs that were too slow: a 4-text control and a 4,000-shuffle null.
