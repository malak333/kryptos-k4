# H10-01 adversarial verification (Gromark with arbitrary mixed alphabets)

This is not a claimed solution. It uses only the public ciphertext and the 24 public anchors.
The preregistration hash matches (`d563c1f8…6552a5b`).

## Method

I wrote my own Rust checker (`vgromark/`) from the preregistration text, before reading the analyst's code.

- **Stream.** k[i] = k[i−L] + k[i−L+1] mod m. The window is the L values at positions 21..21+L−1. For m=10, the digits are added mod 26.
- **G1 and G2.** I check directly that the 24 values form a partial bijection. This is exact.
- **G3 and G4.**
  1. Signed spanning-tree propagation over the anchor graph. G3 uses one alphabet. G4 uses a P/C bipartite graph.
  2. A non-tree edge either forces a residual of 0 (when its coefficient is 0) or restricts the root to a set (when the coefficient is ±2, an odd cycle).
  3. Within each component, I enumerate all 26 root values with a collision test.
  4. A DFS then looks for a disjoint placement across components.
- **Every window is enumerated.** There is no linear prefilter. The analyst's main pipeline used one.

### Independent checks of the checker

- **Planted control.** I built 432 synthetic 97-letter encryptions with my own encryptor: 12 classes × 12 (m,L) cells × 3 trials. Each used random plaintext carrying both anchor words, random alphabets and a random primer at position 0.
  - All 432 planted windows were accepted.
  - The window-to-stream regeneration was asserted equal to the true stream.
  - In the 96 cells small enough for full enumeration, the planted window was among the fits in 96/96.
  - On planted ciphertexts, the share of random windows that fit was:

    | Variant | Median | Maximum |
    | --- | --- | --- |
    | G1 | 0 | 1.1% |
    | G2 | 0 | 1.1% |
    | G3 | 0 | 3.4% |
    | G4 | 0.8% | 43% |

    The G4 maximum is at m=26, so G4 is weakly constrained.
- **Naive CSP cross-check.** I wrote a second, deliberately naive CSP: backtracking over letter values in a different variable order, with no tree and no masks.
  - It agreed with the fast solver on 15,816 sampled streams (K4 and shuffles 1–10), with 0 disagreements.
  - On K4 it re-decided **all 61,279** streams that pass the cycle filter in every G3 cell and in every G4 cell with ≤ 1e6 windows. There were 0 disagreements and 0 undecided. These include every K4 cell that the analyst calls impossible.

## K4: exhaustive results, cell by cell

These come from `k4_full.tsv`. All 12 classes (4 variants × 3 signs) were run over every window in every (m,L) cell.

| Cell | G1 (all signs) | G2 (all signs) | G3 vig/var | G3 beau | G4 (all signs) |
| --- | --- | --- | --- | --- | --- |
| m=10 L=2 | 0 | 0 | 0 | 0 | 0 |
| m=10 L=3 | 0 | 0 | 0 | 0 | 0 |
| m=10 L=4 | 0 | 0 | 0 (10 cyc) | 0 (2 cyc) | **3** |
| m=10 L=5 | 0 | 0 | 0 (4) | 0 (17) | **39** |
| m=10 L=6 | 0 | 0 | 0 (55) | 0 (127) | **412** |
| m=10 L=7 | 0 | 0 | 0 (550) | 0 (1,341) | **3,834** |
| m=10 L=8 | 0 | 0 | 0 (5,500) | 0 (12,520) | **41,178** |
| m=26 L=2 | 0 | 0 | 0 | 0 | 0 |
| m=26 L=3 | 0 | 0 | 0 | 0 | 0 (26 cyc) |
| m=26 L=4 | 0 | 0 | 0 (4) | 0 (52) | 0 (676 cyc) |
| m=26 L=5 | 0 | 0 | 0 (26) | 0 (338) | **4,860** |
| m=26 L=6 | 0 | 0 | 0 (676) | 0 (8,788) | **137,952** |

Every number matches the analyst, including the cycle-pass counts. No window passes even the cycle stage for G1 or G2.

- **Sign equivalences.** The fit sets are identical in all 12 cells for G1 Beaufort = variant, G2 Vigenère = Beaufort, G3 Vigenère = variant, and G4 Vigenère = Beaufort = variant. Each also has a one-line proof by negating an alphabet.
- **Units of Z26.** At m=26 the G4 fit sets are closed under the 11 non-trivial units, checked directly at L=5 and L=6.

## Structure claims

- **Under G4,** K4's anchor graph has 27 vertices (13 P, 14 C), 5 components and cycle rank 2. The two relations are k27 = k65 (the double edge R→P) and k23 + k33 ≡ k28 + k32 (the 4-cycle). I derived this by hand and checked it against the rank.
- **Under G3 Vigenère/variant,** there are 21 letters, 1 component and rank 4. The relations are k32 = 0, k73 = 0, k27 = k65 and k28 = k23 + k33, all confirmed. Under G3 Beaufort, 3 of the 4 cycles are odd (coefficient ±2), so the relations are different.
- **Shuffles.** Using the same RNG (ChaCha8 seed_from_u64 with SliceRandom::shuffle, rand 0.9.4), the G4 cycle rank over 200 shuffles is distributed 0: 76, 1: 85, 2: 34, 3: 5. So 161/200 shuffles have rank ≤ 1, as claimed. Within the rank-2 stratum, K4 sits mid-distribution:

  | Cell | K4 | Rank-2 median |
  | --- | --- | --- |
  | m=10 L=4 | 3 | 2 |
  | m=10 L=5 | 39 | 35.5 |
  | m=10 L=6 | 412 | 400.5 |

  At m=26 L=4, 4 of the 34 rank-2 shuffles are also impossible.

## Null comparison

| Scope | Comparison with the analyst |
| --- | --- |
| G1–G3, all 200 seeds, cells m=10 L ≤ 6 and m=26 L ≤ 4 | 14,400 rows; fit and cycle counts identical |
| G4, all 200 seeds, same cells | 1,600 rows identical |
| G1–G3, large cells, seeds 1, 2, 3, 51, 72, 81, 115, 160, 190 | identical; 6 of these rows were sampled by the analyst, and my exact fit is 0 in each, as their estimate was |
| G4, large cells, all 39 seeds with rank ≥ 2, plus seeds 179 and 181 (the sampled seeds closest to K4) | identical where the analyst was exact |

- **Seeds 179 and 181.** Seed 179 at m=10 L=8 gives exactly 44,442, which is ≥ 41,178. Seed 181 at m=26 L=6 gives exactly 130,932, which is < 137,952. Both agree with how the analyst's sampled estimates classified them.
- **G4 shuffles with counts ≥ K4,** recomputed by combining my exact values with the analyst's for the remaining seeds:

  | m | L | Shuffles ≥ K4 |
  | --- | --- | --- |
  | 10 | 4 | 161 |
  | 10 | 5 | 164 |
  | 10 | 6 | 166 |
  | 10 | 7 | 166 |
  | 10 | 8 | 167 |
  | 26 | 5 | 173 |
  | 26 | 6 | 174 |

  The p-values are 0.81–0.87. These are not evidence.
- **Not checked by me:** the rank-0 and most rank-1 shuffles in the four large G4 cells, which the analyst sampled. This cannot move K4 toward significance: in the small cells, rank-0 shuffles have 10–100× K4's count.
- **G1 and G2:** 0 passes in every shuffle I checked.

## Issues found

1. The analyst's note says registered alphabets are "a subset of G1/G2". This is inaccurate. `all_tableaux` pairs every one of the 37 registered plain alphabets with every cipher alphabet. So F15's Gromark test covered registered tableaux in G1, G2, G3 and G4 (mostly G4). The conclusion that nothing contradicts the repo still holds, because zero survivors in a subset is consistent with the solvable G4 cells.
2. My own limit: in one null cell (seed 31, m=26 L=4, G4), my simple DFS left 36 streams undecided at 5e7 nodes. The analyst's MRV search decided them. My fit count there equals theirs, so those 36 are non-fits. K4 is not affected.
3. The add-one p floor observation, 1/201 > 0.002, is arithmetically right. The preregistration does not name an estimator.
4. The docs/conclusions.md wording point is confirmed. The Gromark row does not state the registered-alphabet limit.

## Verdict

Every K4 cell verdict and every count is confirmed by independent exhaustive search. That includes the 108 impossible G1–G3 cells, the G4 impossibilities at m=10 L ≤ 3 and m=26 L ≤ 4, and the G4 counts. The null p-values are confirmed where they were rechecked. The structural claims are confirmed. Only the analyst's side remark that registered alphabets are "a subset of G1/G2" is wrong.
