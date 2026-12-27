# H9-06 Hill cipher (linear/affine), n = 2, 3 exhaustive; n = 4 linear survivor count; named HILL matrix

Scripts: hill.py (model and solvers), control.py (registered control), score_k4.py (K4 + named check + null).
Results: control_result.json, result.json.

## Control (passed)
- Registered plants: random invertible affine M, n=3, a=2, Np=KRYPTOS / Nc=standard; HILL [[7,8],[11,11]], n=2, a=1, STD/STD.
  Each plant was the unique survivor of its cell (product 1, invertible), at full score; a one-letter anchor change removed it (product 0).
- Supplementary: the other three numbering pairs for the n=3 affine plant, and n=4 linear plants at a=1, 2. All passed.
- Registered block counts reproduced: n=2: 11/11; n=3: 7/7/6; n=4: a=1, 2 give 5 (a=0, 3 give 4).

## K4
- 48 registered cells (n=2 lin+aff x 2 alignments x 4 numberings; n=3 lin+aff x 3 x 4; n=4 lin x 2 x 4).
- Every row was enumerated by brute force (26^n or 26^(n+1) candidates per row). The CRT count (mod 2 x mod 13, Gaussian elimination) matched the brute-force count on every row.
- **Zero full-score survivors in every cell** (no invertible or non-invertible M). Only one row in any n=4 cell matched all 5 of its equations (KRY/STD a=1, row 4). The product is still 0.
- Best partial scores (sum of per-row maxima): n2 lin 8/22, n2 aff 10/22, n3 lin 12/21 (and 12/18 at a=2), n3 aff 14/21, n4 lin 17/20.
  These scores come from the structure, not from evidence. A row with m unknowns can usually fit m of its equations. So the binomial family-wise expectation is far above 1 (n4 cell with 17/20: 39; group totals: n2 lin 218, n2 aff 656, n3 lin 6.3e5, n3 aff 5.0e5, n4 2.9e4). That is chance level.
- Expected false full matches (configs x 26^-c): n4 1.75e-5, n3 affine 1.29e-8, n3 linear 7.4e-13, n2 under 2e-22. This matches the registered estimate.
- Named HILL sub-check (16 configurations: M, M^T, M^-1, (M^T)^-1; a=0, 1; STD/STD and KRY/KRY): best 2/22 (KRY, M^-1 and (M^T)^-1, a=1). Family-wise expectation 16 x P(Bin(22,1/26)>=2) = 3.3. Chance.
- 1,000-shuffle null (K4 ciphertext letters permuted, anchors fixed), CRT counts, brute-force cross-check on the first 25 shuffles:
  n=4 linear total survivors: K4 0, null 0 in 1000/1000 shuffles, p = 1.0. n=3 lin and aff: same (all zero).

## Verdict (registered decision rule)
Zero survivors, so Hill is eliminated as K4's single layer for n = 2 and 3, linear and affine, all 4 numberings and every alignment, and for n = 4 linear at alignments 1 and 2. The n=4 survivor count (0) is no higher than the null (p = 1.0).

## Deviations / notes
- The registered note says to check Bauer, Link and Molle (2016) for an earlier Hill test. That was not done because it would need a download. Record that this is a replication if the paper reports one.
- The null statistic is read as the total survivor count (product over rows, summed over the 8 n=4 cells; also over the n=3 lin and n=3 aff groups), with p = (1 + #null >= obs)/1001.
- The named-key score is the number of matching ciphertext letters over the 22 testable letters, with v = 0.
