# Key-Source Batch Preregistration (v1)

Registered: 2026-12-27, before any hypothesis below was scored.

This is not a claimed solution. It uses only the public anchors and public material.

## How this batch was made

Five proposer agents each drafted hypotheses from one angle (numeric streams, cipher families, sculpture text, layered procedures, contextual texts). They were told not to compute or look at anchor fits. A critic agent then removed duplicates of prior work (F15–F22, the candidate CSV, the running-key corpus) and of each other, tightened each procedure, and set decision rules. 30 raw proposals became 22. The machine-readable copy is `hypotheses-v1.json`; this file is a rendering of it, and the JSON is authoritative.

## Rules

- Nothing is added to, removed from, or widened in any hypothesis after scoring starts. A later idea gets a v2 file.
- Each scorer must first show that its test recovers a planted true key (the control test) before scoring K4.
- A 24/24 configuration is a candidate for review, never a solution. It needs a fully readable 97-letter decryption and an independent re-check.
- A hypothesis needing a downloaded file is registered now but scored only after the owner approves the download; its source is named below.

## Batch correction

Two tiers. (1) Exact-match hypotheses (H9-01..07, 10-13, 15-19, 21, 22 and the decidable cells of H9-14): the batch's total chance of any false 24/24 full match is the sum of configs x 26^-c over every registered decidable cell. It is dominated by H9-06 n=4 linear (about 2e-5) and H9-06 n=3 (about 1e-8), and is below 1e-4 for the whole batch, so a 24/24 hit stays a candidate for review after correction. It is never promoted without whole-text readability and independent checks. Each hypothesis also reports its best partial score as a family-wise expected count, configs x P(Bin(c, 1/26) >= best). The batch-wide best is judged against the summed config count of all hypotheses (about 1.2e18 effective, mostly H9-06's implicit matrix space, so partial scores from Hill are reported apart from the explicitly enumerated families, about 4e9 configs). (2) Survivor-vs-null hypotheses (H9-06 n=4, H9-09 trifid, H9-10 general-substitution and undecidable cells, H9-14 optional all-period run, H9-20 German key-language): each yields one p-value from its preregistered null (shuffle pass rates or Poisson expectation). Apply Bonferroni across these 5 statistical tests at family alpha 0.01, so per-test threshold p < 0.002. Inside H9-09, also correct across its 96 periods (Holm). Cells labelled undecidable in advance (c below the stated thresholds) are excluded from both tiers and cannot generate leads. Nothing may be added to any hypothesis after scoring starts. A hypothesis whose material must first be transcribed or downloaded (H9-18..21, and H9-22's wording check) is frozen by SHA-256 in a preregistration addendum before any of its configurations are scored.

## Summary

| ID | Angle | Hypothesis | Configurations | Download |
| --- | --- | --- | --- | --- |
| H9-01 | numeric | Mathematical constants (pi, e, sqrt2, phi) as non-periodic numeric running keys: decimal digit groupings and base-26 expansion (merged N1 + N2) | Decimal: 4 constants x 4 groupings x 10,000 starts x 12 tableaux = 1,920,000. Base-26: 4 x 10,000 x 12 = 480,000. Total 2,400,000. | no |
| H9-02 | numeric | Integer-sequence key streams: concatenated-digit sequences and term-wise residues (N3) | Digit streams: 6 x 2 groupings x 1,000 starts x 12 = 144,000. Term streams: (1000 + 1000 + 52) x 12 = 24,624. Total 168,624. | no |
| H9-03 | numeric / families / sculpture | Progressive (incrementing) periodic keys: generic arbitrary primer, exact union check, with specific sourced primers as fully determined sub-checks (merged N5 + N4 + H-S3) | (A) 19 lengths x 25 steps x 2 rules x 12 tableaux x 2 primer types = 22,800. (B) Digit materials: phases 11+7+4+8+8+8+2 = 48, so 48 x 25 x 2 x 12 = 28,800. Words: phases 7+10+8+4x4 = 41, so 41 x 25 x 2 x 12 x 2 readings = 49,200. Total 100,800. | no |
| H9-04 | families | Stepped Alberti-disk key k_i = a + b*floor((i+s)/m) on all 37x37 registered tableaux, step length 2-48 (ALBERTI-1) | sum_{m=2..48} m = 1,175 (m,s) pairs x 25 x 26 x 4,107 = 3,136,721,250. | no |
| H9-05 | families | Affine-multiplier polynomial progressive key: c = alpha*p + a + b*i + d*i^2 (mod 26) (PROG-1) | 12 x 26^3 x 4 = 843,648. | no |
| H9-06 | families / sculpture | Hill cipher (linear and affine), block sizes 2 and 3 exhaustive, size-4 linear as a survivor count, with the tableau 'HILL' matrix as a named sub-check (merged HILL-1 + H-S4) | n=2: linear 26^4 x 2 x 4 = 3.7e6, affine 26^6 x 2 x 4 = 2.5e9. n=3: linear 26^9 x 3 x 4 = 6.5e13, affine 26^12 x 3 x 4 = 1.1e18. n=4 linear: 26^16 x 2 alignments x 4 = 3.5e23 (searched as 4 x 456,976 row candidates per cell). Named HILL: 16. All are searched row-wise in seconds. | no |
| H9-07 | families | Chaocipher with initial wheels taken from the registered keyword alphabets and their reversals, at all rotations (CHAO-1) | (74 x 26)^2 = 3,701,776 wheel pairs. | no |
| H9-08 | families | Structural elimination of 25-symbol square ciphers (Playfair, two-square, four-square, 5x5 bifid, Polybius letter forms) as K4's final layer (SQ25-1) | 0 searched; a deterministic proof covering the whole family. | no |
| H9-09 | families | Delastelle trifid with an arbitrary 27-symbol cube, periods 2-97, exact constraint search (TRIFID-1) | 96 period cells, each decided exactly. | no |
| H9-10 | families / layered | Key schedules delimited by the five ciphertext W's: restart at W, W as deleted nulls, W-count stepped key, per-segment monoalphabetic (merged WSTOP-1 + L3) | (a) 15 x (4,107 + 1) = 61,620. (b) 46 x 4,108 = 188,968. (c) 26 x 25 x 4,107 + 1 = 2,669,551. Total about 2.92 million. | no |
| H9-11 | sculpture | Entrance Morse-plate letter stream (extra E's kept, or standalone E's removed) as a direct running key (H-S1) | E-kept: 5,040 x 2 spellings x 2 directions x 21 offsets (11 + 10 over the trailing-E variants) x 3 signs x 2 alphabets = 2,540,160. Stripped: 5,040 x 2 x 2 x 81 x 6 = 9,797,760. Total 12,337,920. Wikipedia-order, forward-only subset: 252 + 972 = 1,224. | no |
| H9-12 | sculpture | Layered keyword sum ('LAYER TWO'): sums of the periodic keys KRYPTOS, PALIMPSEST, ABSCISSA (effective periods 40, 56, 70, 280) (H-S2) | Triple: 560 phase triples x 16 sign patterns x 2 = 17,920. Pairs: (70 + 56 + 80) = 206 phase pairs x 8 x 2 = 3,296. Total 21,216. | no |
| H9-13 | layered / sculpture | Keyword- and coordinate-keyed columnar transposition at widths 9-16 (single and double), combined with a free periodic tableau key (merged L6 + H-S5) | (19 + 2 x 2) = 23 orders x 4 variants x 2 orders x 6 tableaux x 13 periods = 14,352. | no |
| H9-14 | sculpture | Sculpture-phrase keyed alphabets in Quagmire I, II and IV, restricted to the anchor-decidable solvable cells (H-S6, tightened) | Quagmire I/II: 8 alphabets x 3 cells x 3 signs = 72. Quagmire IV: (12 x 11 - 4 x 3) = 120 pairs x 3 periods x 3 signs = 1,080. Total 1,152. | no |
| H9-15 | layered | Physical carved layout (K4 starting at column 27 of a 31-wide panel) read by column and mirror routes, plus a periodic tableau key (L1) | <= 28 x 2 x 6 x 12 = 4,032. | no |
| H9-16 | layered | K3-style full-rectangle rotations of the 98-symbol carved stream '?' + K4, with '?' as a deleted pad, plus a periodic tableau key (L2) | <= 80 x 2 x 6 x 12 = 11,520. | no |
| H9-17 | layered | K1/K2-style key restarting at each carved line (lines start at one-based 1, 5, 36, 67) (L4) | (a) 6 + (b) 18 + (c) 72 = 96. | no |
| H9-18 | layered | Simple stated transposition followed by a preregistered running key (route x running key) (L5) | About 37 x 2 x 18 x 568,832 offsets = about 7.6e8 (exact offsets from the corpus files). | yes |
| H9-19 | context | GDR provisional travel regulation of 9 Nov 1989 (German ADN text) as a direct running key (H-B) | About 850 letters, so about 750 offsets: primary about 750 x 4 x 18 = 5.4e4; secondary about 750 x 4 x 8,103 = 2.4e7 (exact counts from the hashed file). | yes |
| H9-20 | context | Running key from any German prose on the registered tableaux, by language model (German analogue of F17) (H-C) | 8,103. | yes |
| H9-21 | context | Acrostic (word-initial letter) running key from K1-K3 plaintext and Carter Vol. I (H-D) | W1 about 140 words: about 44 offsets x 2 X-variants x 2 directions x 18 = about 3.2e3. W2 about 64,000 words: about 1.28e5 x 18 = about 2.3e6. Total about 2.3e6. | yes |
| H9-22 | context | CIA Headquarters inscriptions (John 8:32 lobby text, Memorial Wall dedication) as cyclic keys (H-E) | 205 offsets x 2 directions x 18 = 7,380 primary; 205 x 2 x 8,103 = about 3.3e6 secondary. | no |

## H9-01: Mathematical constants (pi, e, sqrt2, phi) as non-periodic numeric running keys: decimal digit groupings and base-26 expansion (merged N1 + N2)

**Material.** Four constants: pi = 3.14159265358979323846264338327950288419716939937510..., e = 2.71828182845904523536028747135266249775724709369995..., sqrt(2) = 1.41421356237309504880168872420969807856967187537694..., phi = (1+sqrt5)/2 = 1.61803398874989484820458683436563811772030917980576... (50-digit prefixes checked by the critic). Decimal digit stream D with D[0] = integer digit. Base-26 stream B with B[0] = integer part, then b_k = floor(frac*26) iterated; critic-verified prefixes: pi [3;3,17,18,16,11,14,11,24,17,19], e [2;18,17,14,13,14,12,11,1,9,25], sqrt2 [1;10,20,0,5,17,2,1,7,24,12], phi [1;16,1,20,14,18,5,5,24,21,19].

**Source.** Mathematical constants computed locally (Python decimal or mpmath, exact integer arithmetic for radix conversion). Cross-check decimal prefixes against OEIS A000796 (pi), A001113 (e), A002193 (sqrt 2), A001622 (phi). No download.

**Procedure.** i = 0-based K4 position; the key is k_i, never cycled. Five stream types per constant: (g1) k_i = D[o+i], o in 0..9999. (g2) pairs: k_i = (10*D[q+2i] + D[q+2i+1]) mod 26 with q = phase + 2*o, phase in {0,1}, o in 0..4999. (g3) the same non-overlapping pair sequence starting at digit index phase, keep only pairs n in 00..25 (k = n), discard 26..99, then k_i = filtered[o+i], phase in {0,1}, o in 0..4999. (g4) as g3 but keep pairs 01..26 with k = n-1, discard others. (b26) k_i = B[o+i], o in 0..9999. Twelve tableaux: plaintext alphabet P in {standard, KRYPTOSABCDEFGHIJLMNQUVWXZ} x ciphertext alphabet Q in {standard, KRYPTOS} x sign: Vigenere Q.idx(c) = P.idx(p) + k; variant Beaufort Q.idx(c) = P.idx(p) - k; Beaufort Q.idx(c) = k - P.idx(p) (all mod 26). The numeric key is used directly; there is no key-alphabet reading. Check all 24 anchors (one-based 22-34 EASTNORTHEAST, 64-74 BERLINCLOCK).

**Configurations.** Decimal: 4 constants x 4 groupings x 10,000 starts x 12 tableaux = 1,920,000. Base-26: 4 x 10,000 x 12 = 480,000. Total 2,400,000.

**Chance expectation.** c = 24 for every config: 2.4e6 x 26^-24 (about 1.1e-34) = about 2.6e-28 full false matches.

**Decision rule.** 24/24 makes a candidate for review: decrypt all 97 letters and inspect them, with no promotion. Otherwise the family is eliminated for these constants, groupings, start ranges and tableaux. Report the best score and the family-wise expected count configs x P(Bin(24,1/26) >= best). Nothing may be added after scoring.

**Test method.** A standalone Python script (run with -I) generates the streams and checks the 24 anchors on the 12 tableaux, with an early exit, and prints a match-count histogram. Precision: g3/g4 keep only about 26% of pairs and need (4999+97)/0.26 pairs, so compute at least 45,000 decimal digits (the raw proposal's 20,300 was too few). Base-26 needs at least 10,097 radix digits, so use 14,600 or more decimal digits of working precision plus guard digits. An optional cross-check: write a stream as letters A+k and run `kryptos-k4 running-key --corpus` for the standard/standard rows only.

**Control test.** (1) Plant pi g1 o=1234, Beaufort, P=KRYPTOS, Q=standard, and e b26 o=777, variant Beaufort, P=standard, Q=KRYPTOS. Encipher random 97-letter plaintexts that carry both anchors. The scanner must report each plant at 24/24, plus any key-equivalent duplicates. (2) Plant one g3 config with phase 1. (3) Convert 10 base-26 digits back to decimal; this must reproduce the constant to about 14 places. (4) Run 100 shuffles of K4 letters; the histograms must follow the binomial.

**Notes.** Merged N1 and N2, which use the same constants and tableaux. The integer-digit convention is covered by the offsets (o >= 1 skips it). Prior is low (Sanborn: the solution is 'not necessarily mathematical'), but the test is cheap and fully decisive. Not covered by F15, which is periodic Gronsfeld only, or by F16/F17, which use letter texts.

## H9-02: Integer-sequence key streams: concatenated-digit sequences and term-wise residues (N3)

**Material.** Digit streams, concatenated: (a) Champernowne 123456789101112... (OEIS A033307); (b) Copeland-Erdos 2357111317192329... (A033308); (c) Fibonacci from F0: 0112358132134558914423337761...; (d) triangular from T1: 136101521283645556678...; (e) squares from 1: 149162536496481100121...; (f) the 96-digit repetend of 1/97, repeated (critic-verified: 010309278350515463917525773195876288659793814432989690721649484536082474226804123711340206185567). Term streams: (g) p_n mod 26, (h) p_n mod 10, for primes p_1 = 2, ...; (i) T_n = n(n+1)/2 mod 26, which has period 52.

**Source.** OEIS A033307, A033308, A000045, A000217, A000290, A000040, generated locally. K4's length of 97 is from the CIA Kryptos page (cia-sculpture). No download.

**Procedure.** i = 0-based K4 position, never cycled (except that stream (f) is periodic by nature). Digit streams (a)-(f): (g1) k_i = S[o+i], o in 0..999; (g2) k_i = (10*S[q+2i] + S[q+2i+1]) mod 26, q = phase + 2o, phase in {0,1}, o in 0..499. Term streams: (g),(h) k_i = p_{n0+i} mod m, n0 in 1..1000; (i) k_i = T_{n0+i} mod 26, n0 in 0..51. Same 12 tableaux as H9-01. Excluded in advance: Fibonacci mod 10 and mod 26 (Gromark lag 2, F15), and squares or cubes mod 26 (period divides 26, F15).

**Configurations.** Digit streams: 6 x 2 groupings x 1,000 starts x 12 = 144,000. Term streams: (1000 + 1000 + 52) x 12 = 24,624. Total 168,624.

**Chance expectation.** c = 24: 168,624 x 26^-24 = about 1.9e-29.

**Decision rule.** 24/24 makes a candidate for review. Otherwise every listed sequence is eliminated as a direct additive key under these tableaux and start ranges. Report the best score against the binomial family-wise expectation. No sequence may be added after scoring.

**Test method.** The same standalone scanner as H9-01, with sequence generators added (a sieve for primes). Stream (f) for (g1) needs offsets 0..999, so generate at least 1,100 digits by repetition.

**Control test.** Plant Copeland-Erdos g2 phase 1 o=300 (Vigenere, P=Q=KRYPTOS) and primes mod 26 n0=97 (Beaufort, standard/standard) in anchor-bearing synthetic ciphertexts. Both must be recovered at 24/24. Check generator prefixes against OEIS. Run a K4 shuffle null.

**Notes.** T_n mod 26 has period 52 (T_{n+52} - T_n = 52n + 1378, and 1378 = 53 x 26), which is outside F15's period 1-26 range. Prime residues are aperiodic. Low prior; cheap and decisive.

## H9-03: Progressive (incrementing) periodic keys: generic arbitrary primer, exact union check, with specific sourced primers as fully determined sub-checks (merged N5 + N4 + H-S3)

**Material.** (A) Generic: any primer m of length L, either mod 26 (free letters) or Gronsfeld digits 0..9. (B) Specific primers, phase not absorbed: digit or number lists M1 K2 coordinate digits [3,8,5,7,6,5,7,7,8,4,4]; M2 K2 coordinate numbers [38,57,6,5,77,8,44] mod 26 = [12,5,6,5,25,8,18]; M3 1986 = [1,9,8,6]; M4 19891109; M5 11091989; M6 09111989; M7 [9,7]. Words: KRYPTOS, PALIMPSEST, ABSCISSA, and the misspelling-letter words QUAE, LOEI, EQUA, ILOE.

**Source.** K2 plaintext coordinates (38 deg 57 min 6.5 sec N, 77 deg 8 min 44 sec W): English Wikipedia 'Kryptos' and the CIA Kryptos page. The 1986 Egypt trip and 9 Nov 1989: Scientific American 2025 (scientific-american-2025). K1/K2 keys PALIMPSEST and ABSCISSA, and the misspellings IQLUSION (L to Q), UNDERGRUUND (O to U), DESPARATLY (E to A), and Morse DIGETAL (I to E): Wikipedia 'Kryptos'. Progressive key: classical ACA cipher type.

**Procedure.** i = 0-based K4 position. Rules: P1 (block-progressive) k_i = m[i mod L] + s*floor(i/L) mod 26; P2 (per-letter) k_i = m[i mod L] + s*i mod 26, with s in 1..25. Same 12 tableaux as H9-01; each anchor gives an implied shift K_i under the tableau. (A) Generic, L in 2..20: set r_i = K_i - (increment term). The config is consistent iff r_i is constant within every residue class i mod L. For the digit type, that constant must also lie in 0..9. A phase offset is absorbed exactly: for P2, s*(i+phi) = s*i + const; for P1, floor((i+phi)/L) - floor(i/L) = [i mod L >= L - phi], a function of i mod L. (B) Specific: for each material, phase phi in 0..L-1, k_i = m[(i+phi) mod L] + s*floor((i+phi)/L) (P1) or m[(i+phi) mod L] + s*i (P2). Letter words are read twice, as standard index (A=0) and as KRYPTOS index. Flag every (L, s, P2) whose key period lcm(L, 26/gcd(s,26)) is at most 26 as 'already covered by F15' for the standard/standard and KRYPTOS/KRYPTOS tableaux.

**Configurations.** (A) 19 lengths x 25 steps x 2 rules x 12 tableaux x 2 primer types = 22,800. (B) Digit materials: phases 11+7+4+8+8+8+2 = 48, so 48 x 25 x 2 x 12 = 28,800. Words: phases 7+10+8+4x4 = 41, so 41 x 25 x 2 x 12 x 2 readings = 49,200. Total 100,800.

**Chance expectation.** (A) c(L) = 24 - (distinct residues of the anchor positions mod L), from positions only: 22..13 for L = 2..11, 12 at 12, 11 at 13, 14 and 20, 9 at 15 and 19, 8 at 16, 7 at 17 and 18. Expected false survivors: about 1.5e-7 for mod-26 primers (dominated by L = 17, 18 at 600 x 26^-7 = 7.5e-8 each) and about 7e-15 for digit primers. (B) c = 24: 78,000 x 26^-24 = about 9e-30.

**Decision rule.** (A) Every inconsistent (L, s, rule, tableau, type) is eliminated exactly, and with it every specific material of that length. Report any consistent cell with its solved primer and full decryption, for review only. (B) 24/24 makes a candidate for review. Otherwise the material is eliminated as a progressive key. L = 21-26 are excluded in advance as underpowered. The material list is closed before scoring.

**Test method.** Standalone script modelled on periodic_outcome in src/eliminate.rs, with the increment term subtracted before grouping into columns. (B) is a direct 24-anchor comparison. Runs in under a second.

**Control test.** Plant a random primer (L=9, s=5, P1, Beaufort, P=KRYPTOS, Q=standard) and a digit primer (L=13, s=2, P2, Vigenere standard). Both must come back consistent, with the primer recovered. Plant M1 P1 phi=3 s=7 and ABSCISSA P1 o=2 s=7 (Beaufort, KRYPTOS/KRYPTOS); both must give 24/24. Regression: with s = 0, the code must reproduce F15's periodic elimination on standard/standard and KRYPTOS/KRYPTOS.

**Notes.** N4 and H-S3 are strict subsets of N5 (every material has L <= 20 and the tableaux are a subset), so they are kept only as the fully determined sub-check (B), which has c = 24 instead of c(L). The misspelling-letter set is a community reading; only IQLUSION is explicitly called intentional on Wikipedia. INTERPRETATIT/U is excluded as ambiguous.

## H9-04: Stepped Alberti-disk key k_i = a + b*floor((i+s)/m) on all 37x37 registered tableaux, step length 2-48 (ALBERTI-1)

**Material.** Exact derivation: the disk turns b positions after every m letters, starting at phase s. Tableaux: all ordered pairs of the 37 registered alphabets in src/eliminate.rs KEYWORDS (standard plus 36 keyword alphabets) x 3 signs, i.e. 4,107 tableaux, exactly as in all_tableaux().

**Source.** Alberti, De componendis cifris (c. 1467, public domain). Alphabets: src/eliminate.rs KEYWORDS.

**Procedure.** i = 0-based. k_i = a + b*floor((i+s)/m) mod 26, with m in 2..48, s in 0..m-1, b in 1..25, a in 0..25. Encipher with Tableau{plain, cipher, sign} exactly as src/eliminate.rs defines offset (sign conventions per Sign::key). Check all 24 anchors. Solve a from the first anchor, then verify the other 23.

**Configurations.** sum_{m=2..48} m = 1,175 (m,s) pairs x 25 x 26 x 4,107 = 3,136,721,250.

**Chance expectation.** c = 24: about 3.1e9 x 1.1e-34 = about 3.4e-25.

**Decision rule.** 24/24 makes a candidate for review. Otherwise the stepped key is eliminated for every m <= 48, phase, step and registered tableau pair. m = 1 is a linear key with period dividing 26, covered by F15, and b = 0 is period 1.

**Test method.** Standalone Rust (scratchpad) linking the kryptos-k4 library, or a re-implementation of Tableau.offset. Loop order: tableau, m, s, b; a is solved from anchor 1. Use an early exit.

**Control test.** Plant a random (tableau pair, sign, m, s, b, a) on anchor-bearing synthetic plaintext; it must be recovered at 24/24. Run the standard/KRYPTOS subset on 100 K4 shuffles; expect zero survivors.

**Notes.** Overlaps H9-03 (P1 with a constant primer, m <= 20, on 12 tableaux). It is kept separately because it extends to m 21-48 and to all 4,107 registered tableaux. Configurations with key period at most 26 duplicate F15 for those tableaux, which is harmless.

## H9-05: Affine-multiplier polynomial progressive key: c = alpha*p + a + b*i + d*i^2 (mod 26) (PROG-1)

**Material.** Exact derivation, with no external text. alpha in the 12 units mod 26 {1,3,5,7,9,11,15,17,19,21,23,25}; a, b, d in 0..25. Numbering pairs (N_p, N_c) in {standard, KRYPTOS index} x {standard, KRYPTOS index}.

**Source.** Classical progressive-key (Trithemius-style) and affine ciphers. KRYPTOS alphabet from the sculpture tableau (src/alphabet.rs).

**Procedure.** For every anchor at 0-based i with plaintext p and ciphertext c, require N_c(c) = alpha*N_p(p) + a + b*i + d*i^2 (mod 26). Beaufort-style forms (alpha -> -alpha), decipher forms and 1-based indexing are reparametrisations, so they add nothing.

**Configurations.** 12 x 26^3 x 4 = 843,648.

**Chance expectation.** c = 24: 843,648 x 26^-24 = about 9e-29.

**Decision rule.** 24/24 makes a candidate for review. Otherwise affine-multiplier linear and quadratic progressive keys are eliminated on these numberings. Built-in consistency checks: (1) the alpha = 1, d = 0 slice on standard/standard and KRYPTOS/KRYPTOS is a period-26 key, so it must return zero survivors (F15); (2) by Bean's equality (0-based positions 27 and 65 are both R->P, documented in docs/negative-results.md), any survivor must satisfy 38b + 3496d = 0 mod 26, i.e. b + d = 0 mod 13. A survivor that violates this indicates a bug.

**Test method.** Standalone script: nested loops with an early exit. Under 1e6 configurations.

**Control test.** Plant a random (alpha, a, b, d, numbering) on anchor-bearing synthetic plaintext; it must be the unique or near-unique survivor. The alpha = 1, d = 0 slice must agree with the F15 period-26 result.

**Notes.** alpha != 1 makes a decimated plaintext alphabet with a period-26 key, a Quagmire I cell at period 26 that F22 calls solvable with free alphabets and that no registered alphabet covers. The quadratic term also has period dividing 26, but the key here is fully determined, so c = 24.

## H9-06: Hill cipher (linear and affine), block sizes 2 and 3 exhaustive, size-4 linear as a survivor count, with the tableau 'HILL' matrix as a named sub-check (merged HILL-1 + H-S4)

**Material.** Whole key space: c_blk = M p_blk + v (mod 26), M n x n over Z/26, v = 0 (linear) or free (affine). Numbering pairs (N_p, N_c) in {standard A=0, KRYPTOS index}^2 (4 pairs). Named key: the HILL column, M = [[H,I],[L,L]] = [[7,8],[11,11]] in standard numbering (det -11 = 15 mod 26, invertible) and [[14,15],[17,17]] in KRYPTOS numbering (det -17 = 9, invertible); critic-verified.

**Source.** L. S. Hill, Amer. Math. Monthly 36 (1929). The extra L on the tableau and HILL down the right column: Wikipedia 'Kryptos' (verified by the critic 2026-12-27), citing Bauer, Link and Molle, 'James Sanborn's Kryptos and the Matrix Encryption Conjecture', Cryptologia 40(6), 2016. CIA page: K1-K3 combined the chart with 'matrix coding systems'.

**Procedure.** Blocks are [a + n*t, a + n*t + n - 1] (0-based), alignment a in 0..n-1. A block is testable iff all n positions lie inside 21..33 or 63..73 (0-based). Testable blocks: n=2, a=0 or 1: 6 + 5 = 11. n=3: a=0 and a=1 give 4 + 3 = 7, a=2 gives 3 + 3 = 6. n=4: a=1 and a=2 give 3 + 2 = 5 (only these; a=0 and a=3 give 4 blocks, which is undecidable). Each row r of M is independent: c_r = M_r . p + v_r. Enumerate 26^n (linear) or 26^(n+1) (affine) row candidates against every testable block, keep the survivors, and take the Cartesian product. Report survivors with gcd(det M, 26) = 1 as decipherable; list non-invertible ones separately. The row-vector convention and the encrypt/decrypt direction are absorbed by M being free. Named sub-check: M, M^T, M^-1, (M^T)^-1 for the HILL matrix, n=2, both alignments, same numbering on both sides.

**Configurations.** n=2: linear 26^4 x 2 x 4 = 3.7e6, affine 26^6 x 2 x 4 = 2.5e9. n=3: linear 26^9 x 3 x 4 = 6.5e13, affine 26^12 x 3 x 4 = 1.1e18. n=4 linear: 26^16 x 2 alignments x 4 = 3.5e23 (searched as 4 x 456,976 row candidates per cell). Named HILL: 16. All are searched row-wise in seconds.

**Chance expectation.** n=2 affine: 2.5e9 x 26^-22 = about 1.8e-22. n=3 affine: 4 x (2 x 26^-9 + 26^-6) = about 1.3e-8. n=4 linear: 8 x 26^16 x 26^-20 = about 1.8e-5. Total below 2e-5. These are estimates; zero divisors mod 2 and mod 13 can add solutions, so the n=3 and n=4 survivor counts are also compared with a 1,000-shuffle null of K4.

**Decision rule.** A configuration that reproduces every testable anchor letter with an invertible M is a candidate for review: decrypt all 97 letters and inspect manually (the final partial block is padding). Zero survivors eliminates Hill as the single layer of K4 for n = 2 and 3, linear and affine, 4 numberings, every alignment, and n=4 linear at the two decidable alignments. For n=4 the survivor count must be compared with the shuffle null before anything is said. n=4 affine and n >= 5 are not decidable by the anchors and are not registered.

**Test method.** Standalone script. Per (n, a, numbering, linear/affine): build the testable blocks, brute-force each row, report per-row survivor counts and the product, then check det invertibility.

**Control test.** Plant a random invertible affine M (n=3, a=2, KRYPTOS/standard numbering) and the HILL matrix (n=2, a=1, standard) on anchor-bearing synthetic plaintext; each plant must be among the survivors. Run 1,000 K4 shuffles for the null survivor rate. A one-letter anchor change must remove the plant.

**Notes.** H-S4's HILL key and its 2x2/3x3 search are contained in HILL-1; merged and extended to the mixed numberings. Bauer, Link and Molle (2016) may already report a Hill test on the anchors known then; check the paper before scoring, and if it does, record this as a replication. The Tableau/HILL entry in negative-results.md was a position model, not a Hill cipher.

## H9-07: Chaocipher with initial wheels taken from the registered keyword alphabets and their reversals, at all rotations (CHAO-1)

**Material.** Left (ciphertext) and right (plaintext) initial wheels, each one of 74 base alphabets (the 37 registered alphabets in src/eliminate.rs and their reversals) at any of 26 rotations.

**Source.** Algorithm: Moshe Rubin, 'Chaocipher Revealed: The Algorithm' (2010), public, chaocipher.com. Alphabets: src/eliminate.rs KEYWORDS.

**Procedure.** 0-based wheel indices; zenith = 0, nadir = 13. Decipher each K4 letter c in order from position 1 to 97: j = index of c in the left wheel; p = right[j]. Permute the left wheel: rotate so c is at index 0, remove the letter at index 1, shift indices 2..13 down by one, insert the removed letter at index 13. Permute the right wheel: rotate so p is at index 0, rotate one more step (the letter after p is now at index 0), remove the letter at index 2, shift indices 3..13 down by one, insert the removed letter at index 13. Compare plaintext at one-based 22-34 and 64-74 with the anchors.

**Configurations.** (74 x 26)^2 = 3,701,776 wheel pairs.

**Chance expectation.** c = 24: 3.7e6 x 26^-24 = about 4e-28.

**Decision rule.** 24/24 makes a candidate for review. Otherwise Chaocipher with these wheels is eliminated. The prior is low: the algorithm was secret until 2010, after Kryptos was dedicated.

**Test method.** Standalone Rust or PyPy script, about 2.7e8 wheel steps. Abort a config at the first anchor mismatch, from position 22 on.

**Control test.** Validate against Rubin's published test vector, which must be confirmed against the paper before use: left HXUCZVAMDSLKPEFJRIGTWOBNYQ, right PTLNBQDEOYSFAVZKGJRIHWXUMC, plaintext WELLDONEISBETTERTHANWELLSAID, ciphertext OAHQHCNYNXTSZJRRHJBYHQKSOUJY. Then plant a random registered wheel pair on anchor-bearing synthetic plaintext; it must be recovered.

**Notes.** The test vector is from memory. If it does not match the paper, use the paper's vector. Chaocipher is state-dependent and non-periodic, so it is outside F15-F22.

## H9-08: Structural elimination of 25-symbol square ciphers (Playfair, two-square, four-square, 5x5 bifid, Polybius letter forms) as K4's final layer (SQ25-1)

**Material.** No key material. Facts from the K4 ciphertext (critic-verified): 97 letters, all 26 letters A-Z present, with M and Y occurring once each. Doubled adjacent letters at one-based (19,20) BB, (26,27) QQ, (33,34) SS, (43,44) SS, (47,48) ZZ, (68,69) TT. Self-encryption at anchor positions 33 (S) and 74 (K) (F15).

**Source.** K4 ciphertext (src/data.rs); F15 / docs/negative-results.md; cipher definitions: Wheatstone/Playfair (1854), Delastelle (1902).

**Procedure.** Structural proof, no search. (1) Any cipher whose output alphabet is a 25-cell Polybius square (Playfair, two-square, four-square, 5x5 bifid, Polybius-coordinate letter forms, any merged-letter square) emits at most 25 distinct letters. K4 emits 26, so none of these can be the last layer. (2) Playfair fails three more ways: no self-encryption (33 and 74 self-encrypt); no doubled ciphertext digraph (alignment from position 1 contains BB at 19-20; alignment from position 2 contains QQ at 26-27); and even length is required (97 is odd, though padding could change this). (3) Numeric Nihilist outputs digits, not letters; Nihilist transposition is a pure transposition, which F15 rules out.

**Configurations.** 0 searched; a deterministic proof covering the whole family.

**Chance expectation.** Not applicable: exact impossibility, independent of key.

**Decision rule.** structural proof

**Test method.** Script: assert len(set(K4)) == 26; list the doubled adjacent pairs and their parity; cite F15 for self-encryption.

**Control test.** Encipher random English with a random 5x5 Playfair and a random four-square; the output must have at most 25 distinct letters, and the Playfair output no doubled digraphs and no self-encryptions.

**Notes.** Correction to the raw proposal: M and Y each occur only once, so a transcription dispute at K4 position 69 (M) or 63 (Y) would be the only way a single-letter change could matter. Neither is disputed in public transcriptions. Scope: last layer only. A 25-symbol cipher followed by a 26-letter substitution is not covered, and neither are 6x6 or 27-symbol (trifid, H9-09) variants.

## H9-09: Delastelle trifid with an arbitrary 27-symbol cube, periods 2-97, exact constraint search (TRIFID-1)

**Material.** No key text. The cube is a free bijection from 26 letters plus one extra symbol to {0,1,2}^3. The period p in 2..97 is enumerated.

**Source.** F. Delastelle, Traite elementaire de cryptographie (1902), public domain. K4 and the anchors from src/data.rs.

**Procedure.** Blocks of length p start at K4 position 1, and the last block is short (97 mod p). Within a block of length Lb starting at 0-based s, the digit sequence is all layer trits of the Lb plaintext letters, then all row trits, then all column trits (3*Lb trits). Ciphertext letter k of the block takes trits 3k, 3k+1, 3k+2. So for an anchor at 0-based q and u in {0,1,2}: coord(P[q])[u] = coord(C[s + floor(t/3)])[t mod 3], with t = u*Lb + (q - s). The ciphertext letter is known whether or not it is an anchor. That gives 72 trit equalities per period. Decide satisfiability: merge with union-find on the 81 trit variables, then backtrack or use a SAT solver under the constraints that the 27 triples are distinct and each coordinate takes each value exactly 9 times. The 27th symbol never appears in the ciphertext. Axis order is absorbed by the free cube.

**Configurations.** 96 period cells, each decided exactly.

**Chance expectation.** No closed form. Run the same solver on 10,000 K4 letter-shuffles per period to get the pass rate r_p; the expected number of chance-solvable periods is sum_p r_p.

**Decision rule.** Impossible at p: trifid of period p is eliminated with any cube. Solvable at p: report one solution and r_p. It is a candidate for review only if r_p < 1e-3 and the full 97-letter decryption under the solved cube (free trits completed in every consistent way, or enumerated) reads as text. Otherwise the period is 'undecidable by the anchors', like the solvable Quagmire cells in F22.

**Test method.** Standalone script: generate the equalities, union-find, then a backtracking or CNF (pysat, if installed) solve. Re-verify every solution by forward encipherment of the anchors.

**Control test.** Plant a random cube and period on anchor-bearing synthetic plaintext; the solver must report that period solvable and be consistent with the planted cube on the anchor letters. A corrupted anchor letter must make small periods impossible.

**Notes.** Convention is fixed now: blocks start at position 1, the final block is short, and there is no wrap. An alternative convention needs a separate preregistration. Survivor-vs-null design.

## H9-10: Key schedules delimited by the five ciphertext W's: restart at W, W as deleted nulls, W-count stepped key, per-segment monoalphabetic (merged WSTOP-1 + L3)

**Material.** Ciphertext W's at one-based 21, 37, 49, 59, 75 (critic-verified; external sources sometimes list 20, 36, 48, 58, 74 as 0-based). Segments (one-based): S0 1-20, S1 22-36, S2 38-48, S3 50-58, S4 60-74, S5 76-97. No W lies inside an anchor run.

**Source.** K4 ciphertext (src/data.rs). The W-delimiter idea is community methodology context (kryptosbot-findings-2026; experiments/coordinate-reconciliations/kryptosbot-w-delimiter-v1.md), previously scored only as a position observation (docs/negative-results.md). Analogy: K2 uses X as a sentence separator (Wikipedia 'Kryptos').

**Procedure.** Tableau sets: T6 = {standard/standard, KRYPTOS/KRYPTOS} x 3 signs (primary); Treg = the 4,107 registered tableaux (secondary); G = arbitrary substitution per key column (union-find consistency plus injectivity, as in the general-periodic test of F15/F18). W's are never deciphered. (a) RESTART: key index j(q) = q - start(segment(q)); key = K[j mod L] for a free key K, L in 1..15 (every L >= 15 is equivalent, because anchor j ranges are 0..12 in S1 and 4..14 in S4). (b) DELETE: j(q) = 0-based rank of q among the 92 non-W positions (anchors become stripped one-based 21-33 and 60-70); free periodic key of period p in 1..46. (c) W-COUNT: k(q) = a + b*w(q), where w(q) = number of W before q, a in 0..25, b in 1..25, on Treg; plus G-variant: each W-segment has its own arbitrary monoalphabetic substitution (exact union-find test).

**Configurations.** (a) 15 x (4,107 + 1) = 61,620. (b) 46 x 4,108 = 188,968. (c) 26 x 25 x 4,107 + 1 = 2,669,551. Total about 2.92 million.

**Chance expectation.** For free-key cells, c = 24 - (distinct key residues hit by the anchors), from positions only. (a) at L >= 15, c = 9: 4,107 x 26^-9 = 7.5e-10. (b) c falls to about 4 near p = 46, so Treg cells there can exceed 1e-3 expected. (c) Treg: c = 24, about 3e-28. The G variants are compared with a 10,000-shuffle null of the non-W letters, with W positions fixed.

**Decision rule.** Each (variant, tableau set, period) cell is labelled decidable if configs x 26^-c <= 1e-3, otherwise undecidable and reported only as survivors versus expectation. A decidable configuration reproducing all 24 anchors is a candidate for review. A G result of 'impossible' is an exact elimination; 'solvable' counts as nothing unless the shuffle pass rate is below 1e-3.

**Test method.** Standalone script: build the key-index map per variant, form (key index, plain, cipher) anchor triples, then run the periodic_outcome and tableau_offsets logic (re-implemented, no repo edit) or the union-find for G.

**Control test.** Plant Kryptos Vigenere period 6 under the deletion index (b) and under restart (a); insert W's at 21, 37, 49, 59, 75; both plants must be recovered. Null: 1,000 draws of five random non-anchor null positions; survivor counts must match chance.

**Notes.** L3 is a subset of WSTOP-1 (deletion plus reset, T6, p <= 12), so they are merged. In (c), w(q) is constant within each anchor run (1 for 22-34, 4 for 64-74), so (c) amounts to a per-run constant shift; it is cheap and exact.

## H9-11: Entrance Morse-plate letter stream (extra E's kept, or standalone E's removed) as a direct running key (H-S1)

**Material.** Morse transcription, English Wikipedia 'Kryptos' raw page (critic re-fetched 2026-12-27 and it matches): L1 'E E VIRTUALLY E | E E E E E E INVISIBLE', L2 'DIGETAL E E E | INTERPRETATIT', L3 'E E SHADOW E E | FORCES E E E E E', L4 'LUCID E E E | MEMORY E', L5 'T IS YOUR | POSITION E', L6 'SOS', L7 'RQ'. The E-kept stream is 107 letters with 32 E's, 26 of them standalone (critic-verified): EEVIRTUALLYEEEEEEEINVISIBLEDIGETALEEEINTERPRETATITEESHADOWEEFORCESEEEEELUCIDEEEMEMORYETISYOURPOSITIONESOSRQ. The stripped stream removes only standalone E tokens: VIRTUALLYINVISIBLEDIGETALINTERPRETATITSHADOWFORCESLUCIDMEMORYTISYOURPOSITIONSOSRQ (81 letters). Variants: INTERPRETATIT or INTERPRETATIU; final E after POSITION present (107) or absent (106).

**Source.** en.wikipedia.org/wiki/Kryptos (Morse section). Physical context: NSA declassified doc_3 (nsa-declassified-kryptos-doc3). No archive or auction material.

**Procedure.** Alphabet A in {standard, KRYPTOS}, the same on both sides. Build S from lines L1..L7 in a given order and direction (forward, or every line's letters reversed). E-kept: k_i = A.idx(S[o+i]), o in 0..len(S)-97 (11 or 10 offsets). Stripped: cyclic, k_i = A.idx(S[(o+i) mod 81]), o in 0..80. Signs: Vigenere A.idx(c) = A.idx(p) + k; Beaufort A.idx(c) = k - A.idx(p); variant A.idx(c) = A.idx(p) - k. Line orders: primary = the Wikipedia order; secondary = all 7! = 5,040 permutations.

**Configurations.** E-kept: 5,040 x 2 spellings x 2 directions x 21 offsets (11 + 10 over the trailing-E variants) x 3 signs x 2 alphabets = 2,540,160. Stripped: 5,040 x 2 x 2 x 81 x 6 = 9,797,760. Total 12,337,920. Wikipedia-order, forward-only subset: 252 + 972 = 1,224.

**Chance expectation.** c = 24: 12.3e6 x 1.1e-34 = about 1.4e-27.

**Decision rule.** 24/24 makes a candidate for review: full decryption, read manually, not promoted. Otherwise the Morse stream is eliminated as a running key on these tableaux in every registered variant. Report the primary and secondary best scores against the binomial expectation, separately. No variant may be added after scoring.

**Test method.** Primary: CLI `kryptos-k4 running-key --corpus <file> --format json` on the E-kept files, plus the stripped stream doubled (162 letters, counting offsets 0..80 only). The CLI's 18 tableau configurations are a superset, so read only the same-alphabet rows. Secondary: a standalone script.

**Control test.** The script must reproduce the CLI's best score and offset on the Wikipedia-order 107-letter file. Plant order #1234, INTERPRETATIU, reversed, o=5, Beaufort, KRYPTOS; it must give 24/24, and a one-letter anchor change must drop it to 23.

**Notes.** The transcription is confirmed against the current Wikipedia text, but the placement and count of the extra E's differ between transcriptions, and a different count shifts every key letter after it. If a second public transcription with different E counts is found before scoring, register it as a separate variant. The stripped stream is English and is covered statistically by F17; it is included only as a cheap exact closure.

## H9-12: Layered keyword sum ('LAYER TWO'): sums of the periodic keys KRYPTOS, PALIMPSEST, ABSCISSA (effective periods 40, 56, 70, 280) (H-S2)

**Material.** KRYPTOS (7), PALIMPSEST (10, K1 key), ABSCISSA (8, K2 key), combined additively in pairs (periods 70, 56, 40) and all three (period 280).

**Source.** K1/K2 keys and the KRYPTOS-keyed tableau: Wikipedia 'Kryptos'; Stein's CIA article (stein-courtyard-crypto). K2's corrected ending 'X LAYER TWO' (Sanborn 2006, Wikipedia). CIA page: 'matrix coding systems'.

**Procedure.** A in {standard, KRYPTOS}, the same on both sides. For a subset J of size 2 or 3, phases o_j in 0..L_j-1 and signs s_j in {+1,-1}: S_i = sum_j s_j * A.idx(w_j[(i+o_j) mod L_j]); encryption A.idx(c_i) = s0*A.idx(p_i) + S_i (mod 26), with s0 in {+1,-1}; i is the 0-based position.

**Configurations.** Triple: 560 phase triples x 16 sign patterns x 2 = 17,920. Pairs: (70 + 56 + 80) = 206 phase pairs x 8 x 2 = 3,296. Total 21,216.

**Chance expectation.** c = 24: about 2.3e-30.

**Decision rule.** 24/24 makes a candidate for review. Otherwise the layered keyword family is eliminated for these keywords, alphabets, phases and signs. No keyword may be added after scoring.

**Test method.** Standalone script; well under a second.

**Control test.** Plant PALIMPSEST o=3 (+) plus ABSCISSA o=6 (-), KRYPTOS, s0 = +1; it must be recovered at 24/24, with algebraic duplicates listed. With one weight set to zero, the code must reproduce F15's elimination of the single periodic word.

**Notes.** Globally negating all signs duplicates configurations, which is harmless. PALIMPCEST (a reading of the original coding chart) is excluded because it may come from archive material.

## H9-13: Keyword- and coordinate-keyed columnar transposition at widths 9-16 (single and double), combined with a free periodic tableau key (merged L6 + H-S5)

**Material.** Transposition keys of length at least 9, from the registered KEYWORDS (src/eliminate.rs) and experiments/k4-candidates.csv: PALIMPSEST, UNDERGRUUND, INVISIBLE, BERLINCLOCK, WORLDCLOCK, WELTZEITUHR, ALEXANDERPLATZ, MENGENLEHREUHR, NORTHEAST, EASTNORTHEAST, LODESTONE, TUTANKHAMUN, HOWARDCARTER, BERLINWALL, BERLINWORLDCLOCK, KRYPTOSSCULPTURE, VIGENERETABLE, MATRIXCODING, NINETYSEVEN (19 words). K2 coordinate digit keys D11 = 3,8,5,7,6,5,7,7,8,4,4 and D10 = 3,8,5,7,6,7,7,8,4,4.

**Source.** Words: src/eliminate.rs KEYWORDS and experiments/k4-candidates.csv (sources cia-sculpture, scientific-american-2025, elonka-kryptos). Coordinates: K2 plaintext (Wikipedia 'Kryptos'); motive: Morse 'T IS YOUR POSITION'.

**Procedure.** Column ranks: alphabetical (or numeric) order, ties broken left to right; the digit keys are also run with ties broken right to left. Write the text row-wise at width w = key length (the last row is partial; its cells are the leftmost 97 mod w columns), read columns top to bottom in rank order, giving tau (output j takes input tau[j], the same semantics as columnar_order in src/eliminate.rs). Variants: tau, tau^-1, tau o tau (double columnar, same key), (tau o tau)^-1. Both orders: substitute then transpose (key indexed on plaintext position), or transpose then substitute (key indexed on output position). Substitution: Vigenere, Beaufort or variant Beaufort on standard/standard or KRYPTOS/KRYPTOS, free periodic key of period 1..13.

**Configurations.** (19 + 2 x 2) = 23 orders x 4 variants x 2 orders x 6 tableaux x 13 periods = 14,352.

**Chance expectation.** c = 24 - d with d <= p, from positions only. Expected false survivors <= 1,104 x sum_{p=1..13} 26^-(24-p), about 3e-13.

**Decision rule.** Any configuration reproducing all 24 anchors is a candidate for review. Otherwise keyed columnar at these widths with these keys (single or double), plus a periodic tableau of period <= 13, is eliminated. The free periodic key contains the H-S5 keyword keys (KRYPTOS, PALIMPSEST, ABSCISSA), so those are reported as a sub-result.

**Test method.** Standalone script: build each tau from the ranks, compose for the double variant, and apply the routed_pairs plus periodic-consistency logic of src/route_elimination.rs and src/eliminate.rs.

**Control test.** Plant double columnar with BERLINCLOCK plus Kryptos Beaufort period 9, and D11 (ties right to left) tau^-1 plus Vigenere ABSCISSA; both must survive. Check the rank builder against a textbook repeated-letter keyed columnar example.

**Notes.** H-S5's primary set (keyword Vigenere) is strictly inside its own secondary set (free periodic key, p <= 13), so only the free-key version is registered. The word list is widened from L6's ad hoc 13 to a closed rule (every registered or CSV word of length >= 9), fixed before scoring. F15 covers columnar widths 2-8 only, and F18 has no keyword-ranked orders.

## H9-14: Sculpture-phrase keyed alphabets in Quagmire I, II and IV, restricted to the anchor-decidable solvable cells (H-S6, tightened)

**Material.** Keyword alphabets (phrase letters without repeats, then the rest of A-Z in order) from: CANYOUSEEANYTHING, VIRTUALLYINVISIBLE, SHADOWFORCES, LUCIDMEMORY, TISYOURPOSITION, DIGETALINTERPRETATIU, DIGETALINTERPRETATIT, XLAYERTWO (8 phrase alphabets). The Quagmire IV partner pool adds standard, KRYPTOS, PALIMPSEST and ABSCISSA (12 alphabets).

**Source.** Morse phrases: Wikipedia 'Kryptos' Morse section (as in H9-11). K3 ending 'CAN YOU SEE ANYTHING Q' and K2 ending 'X LAYER TWO': Wikipedia 'Kryptos' plaintexts.

**Procedure.** Free periodic key. Only cells that F22 left solvable and where c = 24 - (distinct anchor residues mod p) >= 8: Quagmire I at p = 13 (c = 11) and 16 (c = 8); Quagmire II at p = 16 (c = 8); Quagmire IV at p = 8 (c = 16), 13 (c = 11) and 16 (c = 8). All 3 signs, as Sign::ALL in src/eliminate.rs. Quagmire I: phrase alphabet as plaintext alphabet, standard ciphertext alphabet. Quagmire II: the reverse. Quagmire IV: ordered pairs from the 12 alphabets, excluding identical pairs and pairs with no phrase alphabet. Every other period is already impossible for any alphabet (F22), or has c < 8 and is not registered.

**Configurations.** Quagmire I/II: 8 alphabets x 3 cells x 3 signs = 72. Quagmire IV: (12 x 11 - 4 x 3) = 120 pairs x 3 periods x 3 signs = 1,080. Total 1,152.

**Chance expectation.** Sum of 26^-c over configs: Quagmire IV p=8, 360 x 26^-16 = about 8e-21; p=13, 360 x 26^-11 = about 1e-13; p=16, 360 x 26^-8 = about 1.7e-9; Quagmire I/II about 5e-10. Total about 2e-9.

**Decision rule.** A survivor is a candidate for review: full decryption under the fitted key, read manually, not promoted. Zero survivors eliminates these phrase alphabets in every anchor-decidable Quagmire cell. Optionally, the CLI run over all periods 1-26 may be reported, but survivors at cells with c < 8 are labelled chance-level and carry no weight.

**Test method.** Quagmire I/II: CLI `kryptos-k4 eliminate --wordlist phrases.txt --max-columnar-width 0 --max-route-width 0 --route-random-permutations 0 --route-ciphertext-shuffles 0 --format json`, filtered to the registered cells. Quagmire IV pairs: standalone script (per-column consistency of implied keys for a fixed alphabet pair).

**Control test.** Plant Quagmire IV pt=SHADOWFORCES ct=KRYPTOS period 8 on synthetic anchors; it must survive with c = 16. The script must reproduce F15's outcome for one registered Quagmire IV pair (pt=PALIMPSEST ct=KRYPTOS).

**Notes.** Tightened from the raw proposal: Quagmire III Beaufort 23/26 and Quagmire I/II/IV at 19-26 are dropped because c <= 5 makes them undecidable. The new material is the alphabet only; registered single words (SHADOW, LUCID, MEMORY, INVISIBLE, DIGETAL, LAYERTWO) give different alphabets. Whether K3's final Q is a letter is unresolved, so it is excluded.

## H9-15: Physical carved layout (K4 starting at column 27 of a 31-wide panel) read by column and mirror routes, plus a periodic tableau key (L1)

**Material.** Carved lines (critic re-checked against Wikipedia 'Kryptos', 2026-12-27): 'ECDMRIPFEIMEHNLSSTTRTVDOHW?OBKR' (31 symbols, OBKR at 0-based columns 27-30), then UOXOGHULBSOLIFBBWFLRVQQPRNGKSSO, TWTQSJQSSEKZZWATJKLUDIAWINFBNYP, VTTMZFPKWGDKZXTJCDIGKUHUAUEKCAR (31 each). K4 index i (0-based) sits at linear cell 27 + i: row = floor((27+i)/31), col = (27+i) mod 31. Rows 1-3 hold one-based K4 5-35, 36-66 and 67-97.

**Source.** Wikipedia 'Kryptos' sculpture text block; elonka.com/kryptos (elonka-kryptos). The line split 4/31/31/31 matches src/data.rs.

**Procedure.** Seven base orders over occupied cells only, each listing K4 indices: (a) columns top to bottom, left to right; (b) columns bottom to top, left to right; (c) columns top to bottom, right to left; (d) columns bottom to top, right to left; (e) column serpentine (col 0 down, col 1 up, ...); (f) each line read right to left, lines in order; (g) lines in reverse order, each read forward. Each order is taken as pi, pi^-1, reverse(pi) and reverse(pi^-1); duplicates, the identity and the plain global reversal are removed (at most 28). Order semantics follow src/route_elimination.rs (output j takes input order[j]). Both orders: substitute then transpose (key on plaintext position), or transpose then substitute (key on output position), as in routed_pairs. Tableaux: Vigenere, Beaufort, variant Beaufort on standard/standard or KRYPTOS/KRYPTOS, free key of period 1..12.

**Configurations.** <= 28 x 2 x 6 x 12 = 4,032.

**Chance expectation.** <= 336 x sum_{p=1..12} 26^-(24-p), about 4e-15.

**Decision rule.** Any configuration reproducing all 24 anchors is a candidate for review: full decryption, not promoted. Zero survivors eliminates the carved-layout route family with a periodic tableau of period <= 12. Report per-config c.

**Test method.** Standalone script or small Rust binary linking the library: build the orders, then routed_pairs and periodic tableau consistency.

**Control test.** Plant route (b)-inverse plus Kryptos Vigenere period 7 on anchor-bearing synthetic plaintext; it must survive. Run 1,000 K4 letter shuffles; the survivor count must match chance.

**Notes.** F18's width-31 routes start K4 at cell 0, which is not this layout. Physical line lengths elsewhere on the sculpture vary; only these four lines matter here. The layout rests on transcriptions, not a photo checked in the repo; a photo check is recommended before scoring.

## H9-16: K3-style full-rectangle rotations of the 98-symbol carved stream '?' + K4, with '?' as a deleted pad, plus a periodic tableau key (L2)

**Material.** S = '?' + K4 (98 symbols; the '?' is carved directly before OBKR). Widths are the proper divisors of 98: {2, 7, 14, 49}.

**Source.** Carved line '...VDOHW?OBKR' (Wikipedia 'Kryptos', critic-verified). K3 as a rotation transposition: Wikipedia 'Kryptos' (method 'Transposition'); NSA declassified doc_7 (nsa-kryptos-doc7-technical-analysis).

**Procedure.** rot-cw(w): write row-wise at width w and read columns bottom to top, left to right (the repo's 'columns-up'). rot-ccw(w): read columns top to bottom, right to left ('columns-down-rtl'). Every grid is a full rectangle. Base permutations: double rotations rot(w1) then rot(w2), same direction, for (w1, w2) in {2,7,14,49}^2 and both directions (32), plus single rotations (8); each forward and inverse, deduplicated, at most 80. Order A: X = pi(S); delete the '?' wherever it lands, giving 97 letters Y; decrypt Y with a periodic key indexed by position in Y. Order B: decrypt the 97 carved letters with the key indexed 0..96, prepend '?', apply pi, delete '?'. Compare the final 97 letters with the anchors at one-based 22-34 and 64-74. Tableaux: 6 (standard/standard, KRYPTOS/KRYPTOS x 3 signs), free key period 1..12.

**Configurations.** <= 80 x 2 x 6 x 12 = 11,520.

**Chance expectation.** <= 960 x sum_{p=1..12} 26^-(24-p), about 1e-14.

**Decision rule.** Any configuration reproducing all 24 anchors is a candidate for review. Zero survivors eliminates this family at p <= 12.

**Test method.** Standalone script with a 98-length copy of grid_route and compose (N is hard-coded to 97 in src/route_elimination.rs), then periodic consistency.

**Control test.** Plant: insert '?' into anchor-bearing synthetic plaintext, encrypt with Kryptos Vigenere period 5, then apply double-rot-cw(14,7) inverse; it must be recovered. Sanity: the rotation code applied to the K3 ciphertext must reproduce K3 plaintext under its published widths.

**Notes.** Weak prior: the '?' is usually assigned to K3's ending. The K3 length (336 letters, excluding '?') and its grid widths were not stated on the Wikipedia page the critic fetched, so confirm them from a published K3 solution before running the K3 sanity control. The raw clause about '?' landing on an anchor is dropped: under these definitions the '?' is always deleted.

## H9-17: K1/K2-style key restarting at each carved line (lines start at one-based 1, 5, 36, 67) (L4)

**Material.** Carved K4 lines OBKR / UOXOGHULBSOLIFBBWFLRVQQPRNGKSSO / TWTQSJQSSEKZZWATJKLUDIAWINFBNYP / VTTMZFPKWGDKZXTJCDIGKUHUAUEKCAR. Keywords PALIMPSEST, ABSCISSA, KRYPTOS.

**Source.** Layout as H9-15 (Wikipedia 'Kryptos', critic-verified). K1/K2 keys: Wikipedia 'Kryptos' and the CIA page. 'X LAYER TWO' correction of 'ID BY ROWS' (Sanborn 2006).

**Procedure.** Key index j(q) = q - line_start(q) (one-based starts 1, 5, 36, 67). Tableaux: Vigenere A.idx(c) = A.idx(p) + k, Beaufort, variant Beaufort, with A = standard or KRYPTOS on both sides. (a) One free constant shift per line. (b) Fixed keyword K, k = A.idx(K[j mod |K|]). (c) Free periodic key of period p in 1..12, shared by all lines, with the phase reset at each line start.

**Configurations.** (a) 6 + (b) 18 + (c) 72 = 96.

**Chance expectation.** (a) anchors fall in 3 lines (22-34 in line 2; 64-66 in line 3; 67-74 in line 4), so c = 21: about 1e-29. (b) c = 24: about 2e-33. (c) <= 6 x sum_{p<=12} 26^-(24-p), about 7e-17.

**Decision rule.** 24/24 makes a candidate for review. Otherwise the line-restart method is eliminated for these keys and periods.

**Test method.** Standalone script with custom key indices and the src/eliminate.rs tableau definitions.

**Control test.** Plant Kryptos Vigenere PALIMPSEST restarting per line; it must be the sole survivor. Decrypt the first K1 line with PALIMPSEST (continuous) to readable text, which validates the tableau convention.

**Notes.** Depends on the H9-15 layout transcription. (c) amounts to a periodic key with a phase shift of 31 mod p between lines, which F15 does not cover.

## H9-18: Simple stated transposition followed by a preregistered running key (route x running key) (L5)

**Material.** Corpora exactly as in experiments/running-key/preregistration.md v1 (same SHA-256): k1k3-plain, k1k3-cipher, tableau, carter-v1, each forward and reversed. Permutations: (i) global reversal; (ii) the H9-15 carved-layout permutations (at most 28); (iii) double rotations of the 97-letter stream with (w1, w2) in {(24,8), (8,24)}, cw and ccw, each forward and inverse (8). At most 37.

**Source.** Preregistration file (Wikipedia 'Kryptos' action=raw; Internet Archive in.ernet.dli.2015.77344, Carter and Mace 1923). K3 widths: published K3 solution.

**Procedure.** For each permutation pi and order (key indexed on plaintext position, or on ciphertext/output position, as routed_pairs does), for each corpus offset o and each of the running-key command's 18 tableau/key-alphabet configurations: key at index t = corpus[o + t]. Score the number of the 24 anchors reproduced.

**Configurations.** About 37 x 2 x 18 x 568,832 offsets = about 7.6e8 (exact offsets from the corpus files).

**Chance expectation.** Full match: about 7.6e8 x 1.1e-34 = about 8e-26. Top score per Binomial(24, 1/26) family-wise.

**Decision rule.** 24/24 makes a candidate for review. Because of Carter OCR noise, any score whose family-wise expected count is below 1e-3 (about 13/24 or more) gets a manual check of that offset against the page scan. Otherwise the family is eliminated, with its best score reported against the binomial expectation.

**Test method.** Standalone script extending scan_running_key: permute anchor pairs by pi for each order, then scan offsets. Rebuild the corpora and verify their SHA-256 first.

**Control test.** Plant a k1k3-plain window as the key with Kryptos Vigenere and route (e) of H9-15; it must return 24/24 at that offset, route and order. A shuffled ciphertext must give binomial-tail best scores.

**Download source.** https://en.wikipedia.org/w/index.php?title=Kryptos&action=raw and https://archive.org/details/in.ernet.dli.2015.77344 (_djvu.txt); both must reproduce the preregistered SHA-256 values.

**Notes.** Reversing the ciphertext is not the same as reversing the corpus (F16), because the anchor-to-ciphertext pairing changes. The double rotations in (iii) are F18 permutations, but F18 used only periodic keys.

## H9-19: GDR provisional travel regulation of 9 Nov 1989 (German ADN text) as a direct running key (H-B)

**Material.** The ADN report of the Council of Ministers' provisional travel regulation, as printed in Neues Deutschland, 10 Nov 1989, page 1. Body text only, from the first word of the article body through the end of point 4. Excluded: headline, point numerals, other digits. Abbreviations kept as printed. Normalizations: N1 = Ä/Ö/Ü to AE/OE/UE, ß to SS; N2 = Ä/Ö/Ü to A/O/U, ß to SS. Each used forward and reversed (4 streams). The proposer's wording was from memory and must not be used; transcribe from the facsimile and record its SHA-256 in a preregistration addendum before scoring.

**Source.** Neues Deutschland 1989-11-10, p. 1, facsimile via ZEFYS DDR-Presse (Staatsbibliothek zu Berlin); secondary: Chronik der Mauer (bpb/ZZF). Official decree text (amtliches Werk, §5 UrhG). Context: Sanborn's 2025 Berlin Wall clue (scientific-american-2025).

**Procedure.** k at one-based position i = T[offset + i - 1], offset 0..len(T)-97 (non-cyclic, as `running-key`). Primary: the 18 standard/KRYPTOS configurations of `running-key`. Secondary: the 8,103 registered-tableau configurations used by F17.

**Configurations.** About 850 letters, so about 750 offsets: primary about 750 x 4 x 18 = 5.4e4; secondary about 750 x 4 x 8,103 = 2.4e7 (exact counts from the hashed file).

**Chance expectation.** c = 24: primary about 6e-30, secondary about 3e-27.

**Decision rule.** 24/24 makes a candidate for review. Otherwise the text is eliminated as a direct running key on these tableaux. If the facsimile and the secondary transcription differ, the facsimile wins, fixed before scoring. If the facsimile cannot be obtained, defer; do not substitute a remembered text.

**Test method.** CLI `kryptos-k4 running-key --corpus <stream>.txt --format json` for the 4 streams. The secondary set needs a standalone registered-tableau loop.

**Control test.** Plant the 24 required key letters for a random tableau at a random offset, and also at the last valid offset, in copies of each stream; the CLI must report 24/24 at those offsets.

**Download source.** https://zefys.staatsbibliothek-berlin.de/ddr-presse/ (Neues Deutschland 1989-11-10, p. 1); https://www.chronik-der-mauer.de

**Notes.** Prior is low: there is no evidence Sanborn used German text. It is included because it is the canonical text of the 1989 event and the test is decisive. Offsets corrected to len-97 for a 97-letter window, which matches the CLI.

## H9-20: Running key from any German prose on the registered tableaux, by language model (German analogue of F17) (H-C)

**Material.** One public-domain German prose text of at least 200,000 letters: Theodor Fontane, 'Effi Briest' (1896), Project Gutenberg plain-text German edition (if several exist, the lowest ebook number), text between the *** START/END markers, normalized Ä/Ö/Ü to AE/OE/UE and ß to SS, letters only. Record the ebook ID and SHA-256 before scoring.

**Source.** https://www.gutenberg.org/browse/languages/de. Context: the German Berlin clues (scientific-american-2025). F17 lists non-English keys as open.

**Procedure.** Run `kryptos-k4 key-language --corpus german-v1.txt --format json` with its defaults (first half trains a trigram model; the second half gives held-out 0.1% quantile windows; 200,000 uniform samples, seed 1). Every one of the 8,103 configurations is scored only by this fixed statistic.

**Configurations.** 8,103.

**Chance expectation.** Not an equality test: 8,103 x r_u expected compatible configurations, with r_u (the uniform-key pass rate under the German model) measured by the run (for English it was 1.40e-4, about 1.1 expected). A true German key is wrongly rejected about 0.1% of the time.

**Decision rule.** If the compatible count is consistent with Poisson(8,103 x r_u) at the batch-corrected level, a German running key is eliminated for the registered alphabets. A compatible configuration is a lead only; following it up needs a new preregistration naming a specific source.

**Test method.** Existing CLI, no code change. Normalize to ASCII first (the CLI drops non-ASCII letters).

**Control test.** Take a held-out German window as a true key, encipher synthetic anchors on one registered tableau, and confirm that configuration scores compatible. Confirm the uniform pass rate is about r_u.

**Download source.** https://www.gutenberg.org/browse/languages/de (Fontane, Effi Briest; ebook ID and SHA-256 recorded at download)

**Notes.** Statistical survivor-vs-chance test, as F17. Only the AE/OE/UE normalization is registered.

## H9-21: Acrostic (word-initial letter) running key from K1-K3 plaintext and Carter Vol. I (H-D)

**Material.** (W1) K1, K2 and K3 plaintext with Wikipedia word spacing and misspellings kept. K2's X separators count as words (variant a) or are dropped (variant b). (W2) carter-v1 (Internet Archive in.ernet.dli.2015.77344 _djvu.txt, preregistered SHA-256). Word = maximal run of letters after rejoining words hyphenated across line breaks, so 'Tut.ankh.Amen' gives three words. Each stream forward and in reversed word order.

**Source.** Wikipedia 'Kryptos' (action=raw) and Internet Archive, as in experiments/running-key/preregistration.md. Context: K3 paraphrases Carter; Egypt 1986 clue (scientific-american-2025).

**Procedure.** Initials stream I (one letter per word). k at one-based i = I[w0 + i - 1], every valid word offset w0 (non-cyclic). The 18 `running-key` tableau configurations.

**Configurations.** W1 about 140 words: about 44 offsets x 2 X-variants x 2 directions x 18 = about 3.2e3. W2 about 64,000 words: about 1.28e5 x 18 = about 2.3e6. Total about 2.3e6.

**Chance expectation.** c = 24: about 2.5e-28. OCR follow-up thresholds by chance: at least 11/13 on the first run, about 5e-8 family-wide; at least 9/11 on the second run, about 2.3e-5 family-wide.

**Decision rule.** 24/24 makes a candidate for review. A configuration at or above either OCR threshold gets a manual page-scan check before any conclusion. Otherwise word-initial keys from these texts are eliminated on these tableaux.

**Test method.** Short extractor script writes the initials files; then `kryptos-k4 running-key --corpus initials-<name>.txt --format json` on the 6 files. Corpus SHA-256 checks come first.

**Control test.** Synthetic 5,000-word list with planted initials for one tableau at one word offset, including an artificial line-break hyphen inside the window; extractor plus CLI must give 24/24 at that offset.

**Download source.** https://en.wikipedia.org/w/index.php?title=Kryptos&action=raw and https://archive.org/details/in.ernet.dli.2015.77344 (_djvu.txt)

**Notes.** Offset counts corrected: a 97-letter window needs words - 96 offsets. Exact counts come from the files.

## H9-22: CIA Headquarters inscriptions (John 8:32 lobby text, Memorial Wall dedication) as cyclic keys (H-E)

**Material.** (I1) ANDYESHALLKNOWTHETRUTHANDTHETRUTHSHALLMAKEYOUFREE (49 letters, critic-counted; KJV John 8:32 as carved in the Original Headquarters Building lobby). (I2) I1 + JOHNVIIIXXXII (62). (I3) INHONOROFTHOSEMEMBERSOFTHECENTRALINTELLIGENCEAGENCYWHOGAVETHEIRLIVESINTHESERVICEOFTHEIRCOUNTRY (94, critic-counted). Each forward and reversed.

**Source.** CIA public Headquarters and Memorial Wall pages (cia.gov); KJV text is public domain. Both inscriptions predate Kryptos and stand in the same complex.

**Procedure.** k at one-based i = I[(offset + i - 1) mod len(I)], offset 0..len-1. Primary: the 18 `running-key` configurations; secondary: the 8,103 registered-tableau configurations.

**Configurations.** 205 offsets x 2 directions x 18 = 7,380 primary; 205 x 2 x 8,103 = about 3.3e6 secondary.

**Chance expectation.** c = 24: primary about 8e-31; secondary about 4e-28.

**Decision rule.** 24/24 makes a candidate for review. Otherwise all three texts are eliminated exactly as cyclic keys on these tableaux. Before scoring, verify the wording against cia.gov and fix it; if it differs (for example the citation form), the verified form replaces I2, recorded before scoring.

**Test method.** CLI on files repeated to at least len + 97 letters, counting offsets 0..len-1 only. The secondary set needs a standalone loop.

**Control test.** Plant the required key letters in a synthetic 49-letter cyclic text at a wrapping offset; repeat the text and confirm 24/24 at that offset mod 49.

**Notes.** Low novelty: F17 already rejects English keys statistically, and this closes them exactly. Periods 49, 62 and 94 lie outside F15's range.

## Rejected at vetting

- **WHEEL-1: US Army M-94 25-disk cylinder, free disk order, free generatrix per line.** Not decisive enough, and the material is not pinned down. The proposer's own estimate is about 1e-2 false survivors, at the rejection threshold. The 25 disk alphabets are not transcribed: they would have to be downloaded and cross-checked, and the proposer declined to give them. No public source links Kryptos to a wheel cipher. It can be re-proposed with a verified, hashed disk transcription and a shuffle-null decision rule.
- **H-A: Berlin Weltzeituhr city list (pre-1997 engraving) as a cyclic running key.** The material cannot be pinned down. No verified pre-1997 engraving list exists: the proposer could not transcribe it, the city set, order, spelling and facet assignment are all unknown, and the 1997 renovation changed entries. Dated photographs would have to be found and transcribed first. The adjacent Bonifacino Weltzeituhr derivations are quarantined (F13). Defer until a hashed transcription from dated public photographs is registered.
- **N2: base-26 expansions of constants.** Merged into H9-01 (same constants and tableaux).
- **N4: progressive Gronsfeld keys from K2 coordinates and dates.** Duplicate. A strict subset of N5 (every material has L <= 20 and the tableaux are a subset). Merged into H9-03 as the fully determined sub-check (B).
- **H-S3: progressive-key Vigenere with the K1-K3 keywords and misspelling letters.** Duplicate. Its rules B and P are N5's P1 and P2 with fixed primers of length <= 10 on a subset of the tableaux. Merged into H9-03 sub-check (B).
- **H-S4: Hill cipher with the tableau HILL matrix, plus exhaustive 2x2/3x3.** Duplicate of HILL-1, which is more general (affine, all alignments). Merged into H9-06, which keeps the HILL matrix as a named sub-check.
- **L3: five W's as nulls or key-phase resets with a periodic tableau.** Duplicate. A subset of WSTOP-1 (deletion and reset variants, T6 tableaux, p <= 12). Merged into H9-10.
- **H-S5: K2 coordinate digits as a columnar key (width 10/11) plus keyword Vigenere.** Merged into H9-13. Its primary set (fixed keyword Vigenere) is strictly contained in its own secondary set (free periodic key, p <= 13), so only the free-key form is registered. The digit keys D10/D11, with both tie rules, are kept.
- **L6: keyword-ordered columnar width > 8 with a periodic tableau.** Merged into H9-13. The word list is widened to a closed rule (every registered or CSV word of length >= 9) instead of an ad hoc 13 words.
- **HILL-1 n=4 affine and n>=5 (sub-cases).** Not decisive. At every alignment, the testable blocks give no more equations per row than unknowns, so the anchors cannot decide. Only n=4 linear at alignments 1 and 2 is kept, as a survivor-vs-null count in H9-06.
- **H-S6 cells at periods 19, 20, 23, 24, 26 and Quagmire III Beaufort 23/26.** Not decisive: c = 24 - distinct residues <= 5, so chance survivors are expected. Dropped from H9-14, which keeps only the solvable cells with c >= 8.

## Addendum (2026-12-27, after scoring): H9-22 wording check

The registration asked for the inscription wording to be checked on cia.gov
and frozen by SHA-256 before scoring. That step was missed, and the check was
done after scoring. The cia.gov pages `legacy/headquarters/bible-quote-carving/`
and `legacy/headquarters/cia-memorial-wall/` (read 2026-12-27) give wording
whose letters match I1 and I3 exactly:

| Text | Letters | SHA-256 of the A–Z letters |
| --- | ---: | --- |
| I1 (John 8:32) | 49 | `1aa209b7a2aa18099980a53f0606f33d9d5414ad8aa48c2c73a17ba185aa291f` |
| I3 (Memorial Wall) | 94 | `f1b8412604f6d4ed84a6fd5a369b833c21121d6057e910885b2e7b359497ca92` |

I2 is I1 plus the registered `JOHNVIIIXXXII`; the lobby carving gives the
citation as "John 8:32". The H9-22 result is unchanged.

## Addendum (2026-12-27, before scoring H9-18, H9-20, H9-21): corpus files

Downloaded 2026-12-27 with the owner's approval. The files are not
committed; each is pinned here before it is scored.

| File | Source | Letters | SHA-256 |
| --- | --- | ---: | --- |
| `kryptos-1383311672.wiki` | English Wikipedia "Kryptos", revision 1383311672 (2026-11-02; the revision live on 2026-11-04), `action=raw` | n/a | MediaWiki SHA-1 `8fd7ca7ae2187faa34925a36cd323d388848988e` |
| `k1k3-plain.txt`, `k1k3-cipher.txt`, `tableau.txt` | Extracted from that revision | 769, 768, 871 | Match the v1 running-key preregistration exactly |
| `carter-v1.txt` | archive.org `in.ernet.dli.2015.77344`, `_djvu.txt` (425,324 bytes) | 282,392 | `355086705f8d02be7f49efcb41f4652deaab74a3b438d8e3bf20e2fb6e0a6e9b`, matching v1 |
| `*-reversed.txt` | Letters only, reversed | same | k1k3-plain and k1k3-cipher match v1. tableau and carter-v1 differ in file bytes from the v1 hashes, but `running-key` gives output identical to the archived `results/running-key/corpus-v1` JSON (every offset, every configuration), so the letter streams are the same |
| `german-v1.txt` (H9-20) | Project Gutenberg ebook #5323, Fontane, *Effi Briest* (German), `pg5323.txt`, raw SHA-256 `fc2cc841038004b845426452f808e6537045604d66d2878c7007a8909e9240df` | 477,573 | `feb2c22041ce9d8d2f6f34e3f5dd19dc17f3d4235ac283ce6a4547ae4dec626f` |

For `german-v1.txt`: text between the `*** START` and `*** END` markers;
Ä/Ö/Ü to AE/OE/UE and ß to SS, then A–Z only. The few French accented letters
(à â ç è é ô) are dropped by the A–Z filter.

H9-19 is not scored. Its registered source, the *Neues Deutschland*
1989-11-10 facsimile on ZEFYS DDR-Presse, redirects to a login page, and the
registration forbids wording from memory or an unnamed source.
