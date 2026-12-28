# Structural Batch v2: Results

Scored: 2026-12-28, against `experiments/structural-batch-v2/preregistration.md`
(SHA-256 `d563c1f8…52a5b`, frozen 2026-12-28T15:01:32Z before scoring). Not a
claimed solution. Each item was scored by one agent and then re-implemented
from the preregistration by an independent verifier, and a critic checked
which results are new. Per-item detail: `<ID>/summary.md`,
`<ID>/result.json` and `<ID>-verify/`.

**No result is evidence for any method.** No fit count exceeds its
ciphertext-shuffle null. The smallest upper-tail p is about 0.05.

## Findings (all exact and verified)

| Rank | ID | Result |
| --- | --- | --- |
| 1 | H10-03 | **Most period eliminations depend on assuming one key phase.** If the BERLINCLOCK run has an unknown key-phase shift (letters inserted or deleted in the ciphertext between the runs, or a key that pauses), the impossibilities hold at every shift only for: general periodic substitution 1–5, 7, 9; Quagmire I/II 1–12; Quagmire III Vigenère/variant 1–11; Quagmire III Beaufort 1–12; Quagmire IV 1–7, 9. Standard and Kryptos Vigenère, Beaufort and variant Beaufort still fail in every cell that has checks, periods 1–26. The F19 "period 19" survival is one alignment class (run offset 4), not a property of period 19. |
| 2 | H10-01 | **Gromark with an arbitrary mixed alphabet is impossible** (classic G1, plus G2 and G3, every sign) for m = 10, L = 2–8 and m = 26, L = 2–6. F15 covered only the 37 registered alphabets. With two free alphabets (G4) it is impossible only at m = 10 L ≤ 3 and m = 26 L ≤ 4; at longer lags the anchors cannot decide it, and its fit counts are at chance (p 0.80–0.87). |
| 3 | H10-04 | **Ciphertext autokey with arbitrary alphabets is impossible**: free key alphabet at lags 1–68; Quagmire I style at lags 1–69; Quagmire II style (indicator offset 0) at lags 1–36 (Vig/Beau) and 1–31 (variant); one shared alphabet at lags 1–36/31/40. K4 used as its own running key under the 18,849 repo routes: 0 of 152.7 million configurations fit, and the best (9/24) is at chance. |
| 4 | H10-05 | **Two-square is impossible** in every reading with both squares free, and so is **four-square with standard plaintext squares** (I/J merged or Q omitted), each from run 1 alone. Four-square with all four squares free is impossible only when both runs pair from odd positions; in the other alignments it is solvable (witnesses verified). |
| 5 | A0 | **Audit found no false-elimination bug**, and `cargo test --locked` passes. One omission: general periodic substitution is also impossible at **period 50** (zero-based 21 E→F and 71 O→F share a column). F15 stops at 48 because `src/eliminate.rs:1137` calls `structural_facts(48)`. The self-encryption rule alone decides every impossible Quagmire III Vigenère/variant cell, periods 1–96. Lists extended to period 96: see `A0/summary.md`. |
| 6 | H10-02 | Arbitrary-coefficient linear-recurrence keys of order 1–7 on the 4,107 registered tableaux are impossible, except order 7 affine within-run: 9 tableaux fit, 4.84 expected (p = 0.090). Their extensions do not read as text. A by-product: no registered tableau has all 24 anchor keys in 0–9. |
| 7 | H10-06 | No relation type in the anchor-implied keys exceeds the null (smallest family-wise adjusted p 0.43). Only 27/65 (Bean's equality) is forced equal on every tableau; this restates Bean 2021. |

New relations from H10-01: under two free alphabets, the anchors force exactly
two linear relations on any key, `k[27] = k[65]` (Bean) and
`k[23] + k[33] ≡ k[28] + k[32] (mod 26)`. Under one free alphabet (Vigenère or
variant) they also force `k[32] = k[73] = 0` and `k[28] ≡ k[23] + k[33]`.

## Corrections and caveats

- **Verifier corrections.** The 9 H10-03 cells the scorer left undecided are
  impossible by two short proofs: Beaufort reciprocity, and merging columns
  that share the R→P pair at s ≡ −36. The H10-04 claim that no cell-(b) shuffle
  is solvable below lag 44 holds only for that seed set. The H10-01
  justification "registered alphabets are a subset of G1/G2" is wrong; the
  conclusion stands.
- **Preregistration flaws.** With 200 shuffles and the (b+1)/(N+1) estimator
  the smallest p is 0.005, so the p < 0.002 threshold could not be reached. "Seeds
  1..200" did not fix an RNG, so scorers used different ones. H10-06's heading
  and body disagree on whether it gets a p-value. None of these changes a
  conclusion. A v3 should use at least 1,000 shuffles and name the RNG.
- **Scope of H10-03.** Plaintext nulls enciphered in place do not shift a key
  indexed by ciphertext position. The shift model covers ciphertext
  insertions or deletions, or a key that pauses.
- **Repo nits found (no false elimination):** the `Search::sa` doc comment in
  `src/quagmire_search.rs` has the signs swapped (the code is right); the Bean doc
  comment is misplaced at `src/eliminate.rs:1509`;
  `route_elimination::consistent` guards fixed 26×48 arrays only with
  `debug_assert!`; the inverse of a reversed route is not generated;
  `docs/conclusions.md` omits the registered-alphabet limit on the Gromark
  row. The F17 English threshold was calibrated on one author and was not
  checked.
- Six intermediates over 1 MB and the Rust `target/` directories are not
  committed (see `.gitignore` here). Each item's scripts regenerate them.
