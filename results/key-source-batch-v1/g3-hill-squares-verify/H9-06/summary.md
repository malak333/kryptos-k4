# H9-06 adversarial verification: confirmed

My own code: verify.py, null_spot.py. Results: verify_result.json, null_spot.json.

- I built the KRYPTOS alphabet from the keyword myself. It equals the scorer's KRY and src/alphabet.rs Alphabet::kryptos().
- I wrote my own testable-block selector, row brute-force solver, encryption, decryption and det/inverse code.
- Registered block counts reproduced: 11/11; 7/7/6; 5/5 (4/4 at n=4 a=0 and a=3). Registered dets reproduced: 15 (STD) and 9 (KRY). The KRY numbering of HILL is [[14,15],[17,17]].
- Plants: 144, all made with my own encryption. That is all 48 registered cells x 3 conventions: column vector c = Mp + v, row vector c = pM + v, and a cipher defined by decryption (p = Mc + v). Every plant was found at full score by my scanner and by the scorer's score_cell, as an invertible full survivor in the scanner's model. Each recovered key decrypted the whole synthetic text, and a one-letter anchor change removed every plant. This confirms that M being free absorbs both the row/column convention and the encrypt/decrypt direction.
- K4: for all 48 cells, my per-row survivor counts, per-row best scores and block lists match the scorer's result.json exactly. The total full survivors are 0. The only nonzero row is n=4 a=1 KRY/STD row 4 (1 survivor), and the product is still 0.
- Named HILL: 16 configurations. Best 2/22, matching the scorer.
- Shuffle-null spot check with my own scanner: 100 shuffles gave 0 survivors for n=3 linear, n=3 affine and n=4. This matches the scorer's 1000/1000 zeros. With obs = 0, p = 1.0.
- Coverage note: an A=1 numbering (Z=0) is not registered. It is in any case contained in the affine cells (v = M*1 - 1), which have 0 survivors.
- Chance accounting checked by hand: the n=4 17/20 cell gives 26^16 x P(Bin(20,1/26)>=17), about 39. Named HILL: 16 x 0.206 = 3.3.
- No bug was found. The scorer's deviation (1), Bauer/Link/Molle not checked because it needs a download, is legitimate.
