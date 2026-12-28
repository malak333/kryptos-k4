# H10-02 adversarial verification

Verdict: the analyst's result holds, with no correction to any count or verdict.

## Method

I wrote my own Rust implementation (`v02/src/main.rs`) from the preregistration
text alone, before reading the analyst's code. It uses no repo code. It
builds its own 37 alphabets from the keyword list, its own sign conventions
(Vig c=p+k, Beau c=k-p, Var c=p-k), and its own RREF mod 2/13 and mod 2/5.
The single-stream model enumerates the run-1 solution space for each prime
separately. This is exact by CRT, because the recurrence and the run-2 match
both split mod 2 and mod 13 (or mod 5). The tool also has a brute-force mode,
a planted control and the shuffle null. I confirmed the prereg SHA-256
(d563c1f8…6552a5b).

## Results (all identical to the analyst's)

- **K4, m=26, within-run:** 0 fits at r=1..6, both linear and affine, and 0 at r=7 linear.
  At r=7 affine, 9 fits: vig/var scheidt/clock, vig/var scheidt/berlinwall,
  vig/var berlin/tutankhamun, beau worldclock/digetal, and vig/var
  magnetic/standard (2 solutions). The others have a unique solution mod 26.
  Every a7 is nonzero (16, 23, 13, 1, and 3 or 16), so the exact-order reading
  gives the same count.
- **K4, m=10, and every single-stream cell:** 0 fits. No cell is undecided.
  The best tableau has 18 of 24 digit anchors (vig enigma/scheidt and
  enigma/carter), and no tableau has all 24.
- **Null:** I used the same seeds 1..200 with ChaCha8 and shuffle. The null
  counts agree with the analyst's in all 11,200 seed-by-cell entries.
  - r=7 affine: mean 4.84, sd 2.64, max 15. 17 shuffles reach at least 9,
    so p = 18/201 = 0.090.
  - r=7 linear: mean 0.275, max 4.
  - Every other cell is 0 in all 200 shuffles.
- **Planted control:** I used my own encryption code (seed 424242) and
  planted the true anchor plaintext. The planted tableau was accepted in
  5,600 of 5,600 trials. Other tableaux were accepted at a rate of at most
  1.4e-3 (r7 affine), and at most 1.2e-3 with the Vig/Var twin excluded. In
  every other cell the rate is about 1-2e-4 or 0.
- **Brute force:** I enumerated every coefficient vector (up to 3 unknowns
  at m26, up to 4 at m10) and checked it against the elimination. This
  covered K4, shuffles 1-3 and 2 planted texts per cell. Across 591,408
  tableau-level comparisons there were 0 mismatches, and the number of
  solutions also matched. There were 63 positive fits.
- **Extensions of the r7-affine fits:** I extended all 11 coefficient
  solutions forward to positions 74-96, and backward to 0-20 where a7 is a
  unit. I also extended run 1 across the gap, which the analyst did not do.
  All of these give unreadable text.

## Review of the analyst's code (h10_02/src/main.rs)

I found no bugs.
- The conventions match `Sign::key`.
- The RREF is correct.
- The equations require that i-r and i lie in the same run.
- The single-stream enumeration reuses `seq` safely, and the CRT split by
  prime is valid.
- The null uses the same permutation for every cell.
- The p-value uses `>=`.

One difference: the analyst's planted control uses random anchor plaintext,
not EASTNORTHEAST/BERLINCLOCK. That is harmless, because the checker takes
the plaintext as input. My control plants the true anchors, and it also passes.

## Notes

- The digit by-product is consistent with the null. In 200 numpy
  permutations, a mean of 1.1 tableaux reach at least 18 of 24, against the
  analyst's binomial figure of 1.25. K4 has 2 such tableaux. It is new
  relative to F15's Gronsfeld result, which covers same-alphabet tableaux and
  periods 1-26 only.
- Twin claim: negating the key keeps the a's and maps b to -b, so Var
  duplicates Vig exactly at m=26. "2,738 distinct" is an upper bound.
- The p-floor point is correct under the (b+1)/(n+1) convention: 1/201 is
  about 0.005, which is above 0.002. The prereg does not fix the convention.
  Under a raw b/n, a count of 0/200 would pass.
- The analyst's note mentions `results/structural-batch-v2/k4.py`, but that
  file does not exist now. The only k4.py is in key-source-batch-v1/k4lib.
  This is immaterial.
