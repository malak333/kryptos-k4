# H10-03 verification (adversarial)

I re-implemented H10-03 from the preregistration text alone, before reading the analyst's code. I read the shift as follows: run 1 (zero-based 21..33) uses key column i mod p, and run 2 (63..73) uses column (i+s) mod p, for s in 0..p-1. Ciphertext letters are read at their true positions. This is the same reading the analyst used. The preregistration SHA-256 matches `preregistration.sha256`.

## Implementations

- `vabc.py` handles (a), (b) and (c).
  - (a): the 4,107 registered tableaux, re-derived from `KEYWORDS`.
  - (b): a per-column bijection test.
  - (c): Quagmire I and II, all three signs, using weighted union-find followed by an exact packing search.
- `vsolver` (Rust, no dependency on the repo crate) has two exact solvers for (d), Quagmire III (both signs) and Quagmire IV (both signs):
  - `vsolver`: a depth-first search over alphabet values with propagation. Symmetry breaking fixes one letter at 0 and a second at {1, 2, 13}.
  - `uf`: branches on column keys and propagates with a signed weighted union-find, then does an exact packing search. Its forward-checking mode (`FC=1`) is the strong one.
- Every solution either solver finds is completed to full alphabets and re-checked against all 24 anchors.

## Controls

- Every planted true configuration was accepted:
  - (a)-(c): 1000 trials each.
  - DFS solver: 100 trials per kind/sign.
  - FC solver: 200 trials per kind/sign.
  - Hardest cells: 50 trials per kind/sign at each of (13,1), (17,3), (18,6), (11,8), (13,3), (16,12), (16,2), (17,5), (16,0) and (19,9).
- 3 of the 500 planted cases at those hardest cells were undecided at the 1e7 control budget. All were Quagmire III Beaufort: one at (13,1) and two at (16,0). None was rejected. The (13,1) case was accepted when re-run at 1e9.
- Most random ciphertexts were rejected (counts in `raw/control_all.txt`).

## Results, cell by cell against the analyst

On every cell the analyst decided, my verdict is the same, for every family, all 351 cells:

- (a): 1,505 fits. The fit counts match cell by cell (25 cells with fits).
- (b): 223 solvable cells.
- Quagmire I: 133 solvable. Quagmire II: 137 solvable.
- Quagmire III Vigenère: 19 solvable non-vacuous cells, at exactly the analyst's shifts.
- Quagmire III Beaufort: 77 solvable.
- Quagmire IV: 189 solvable.

The only label difference is that the analyst marks the 6 zero-check cells "vacuous" where I mark them "solvable".

The analyst left 6 distinct problems (9 cells) undecided. I decide all of them, and each one is **impossible**:

- **Quagmire III Beaufort (13,1), (17,3), (18,6).** With one alphabet and the Beaufort sign, each column's substitution is an involution, so if p goes to c then c goes to p. Cells with s ≡ -48 (mod p) put positions 22 (A->L) and 70 (L->Z) in one column. That would need L to go to both A and Z, so M(A) = M(Z), which is impossible. This covers (16,0), (17,3), (18,6) and the whole class of (24,0), including (19,9), (20,12), (21,15), (22,18), (23,21), (25,2) and (26,4). At (13,1), positions 25 (N->Q) and 63 (B->N) share a column, which needs M(Q) = M(B). Brute force over each single column confirms all of this (`qiiib_column_proof.py`). The archived F22 runs that needed 1.2e9 nodes (period 16) and 9.1e8 nodes (period 24) have this 2-letter proof.
- **Quagmire IV (11,8), (13,3), (16,12), and (10,4) as well.** In any fixed-alphabet tableau, one (p, c) pair fixes the column key. So two columns that share a pair have the same key and the same substitution. When s ≡ -36 (mod p), columns {27,63} and {29,65} both contain R->P, so they have one substitution. That substitution would send both B and H to N, which is impossible. This rules out the s ≡ -36 cell at every period, for every Quagmire I-IV and both signs.
  - Applied to a fixpoint, this merge test alone rules out exactly the 156 non-vacuous Quagmire IV-impossible cells (`merge_argument.py`).
  - The DFS solver also decides these cells in 1,875 to 41,553 nodes.

My final counts for (d):

| Family | Solvable | Impossible | Undecided |
|---|---|---|---|
| Quagmire III Vigenère | 19 | 326 | 0 |
| Quagmire III Beaufort | 77 | 268 | 0 |
| Quagmire IV (each sign) | 189 | 156 | 0 |

All 208 shift-0 cells match the archived F21/F22 verdicts.

## Structural claims checked

- The 351 cells form 157 distinct partitions.
- For p >= 23, each cell is one offset delta, and there are exactly 6 vacuous cells.
- The class of (19,0) is the delta=4 class {(15,7), (16,10), ..., (26,14)}.
- The delta=1 shifts are -41 mod p, which gives 7, 11, 1, 4, 7, 10, 13, 16, 19, 1, 3 for p = 12..22.
- The analyst's p=12, s=7 witness re-encrypts 24/24.
- Standard and Kryptos Vigenère/Beaufort/variant fit only the 6 zero-check cells, both with matching alphabets on the two sides and with all four standard/Kryptos pairings.

## Nulls

I used different permutations from the analyst (numpy `default_rng(seed).permutation`, seeds 1..200), so the exact numbers differ.

| Family | K4 | Null mean | Null sd | p(>=) |
|---|---|---|---|---|
| (a) | 1505 | 1293 | 337 | 0.245 |
| (b) | 223 | 180.8 | 26.0 | 0.045 (per period: p=8 gives 0.01) |
| Quagmire I | 133 | 107.6 | | 0.08 |
| Quagmire II | 137 | 131.4 | | 0.435 |
| Quagmire III Vigenère | 19 | 98.4 | | 0.92 |
| Quagmire III Beaufort | 77 | 92.3 | | 0.725-0.74 |
| Quagmire IV | 189 | 177.9 | | 0.30-0.32 |

The (d) rows use the FC solver at 1e5, and the p ranges cover treating undecided cells as either solvable or not. None comes near 0.002.

Union-find passed but exact completion failed in 30 (Quagmire I) and 10 (Quagmire II) of the 70,200 null cells per family. This confirms that union-find alone is not sufficient. On every K4 cell the two agree.

## Bugs and notes

- In `src/quagmire_search.rs`, the doc comment on `Search::sa` says "+1 for Vigenère ... -1 for Beaufort". The code sets Vigenère = -1 and Beaufort = +1, which is correct for k = b + sa*a. Only the comment is wrong; no verdict is affected.
- The repo search has no Beaufort reciprocity rule and no shared-pair key merging. That is why it needs about 1e9 nodes, or stays undecided, on cells that have 2-line proofs. This is a cost problem, not a soundness problem.
- My first DFS build had no per-column bijection precheck. It was added before the precheck run and is used in the later controls.
- The FC run on K4 was stopped at 620 of 628 problems. The 8 it left are Quagmire IV cells that the DFS solver decides, as does the merge test.
