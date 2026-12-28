# H10-03: periodic keys with an unknown phase shift of the BERLINCLOCK run

Preregistration: `experiments/structural-batch-v2/preregistration.md` (SHA-256
`d563c1f8…52a5b`, checked before scoring). I used only the public ciphertext and
the 24 public anchors. This is not a claimed solution.

## Model, and how I read the ambiguous steps

- Zero-based positions 21..=33 use key column `i mod p`. Positions 63..=73 use
  column `(i + s) mod p`, with s in 0..p−1. Ciphertext letters are always read
  at their true positions. Only the column assignment moves. One shift per
  run: nulls inside an anchor run are not modelled. A negative shift (deleted
  letters) is the same as `s mod p`.
- (a) All 4,107 `all_tableaux(registered_alphabets())` configurations, each
  counted separately. Tableaux that are equivalent, such as Vigenère and
  variant Beaufort on the same pair of alphabets, are counted twice, as in F15.
- (b) Any substitution per column, decided by per-column injectivity.
- (c) Quagmire I and II with any alphabet. Union-find test first (the repo's
  `quagmire_any_alphabet_consistent`), then exact completion (the repo's
  `search_quagmire`). I ran both signs; they agree in every cell, because
  reflecting the alphabet turns one sign into the other.
- (d) Quagmire III is split into Vigenère-or-variant (variant Beaufort is
  Vigenère with the key negated) and Beaufort. Quagmire IV is run with both
  signs; they agree in every cell, again by reflection.
- **Vacuous cells.** At (24,19), (25,21), (25,22), (26,23), (26,24) and
  (26,25), every key column holds at most one anchor, so there are 0 checks.
  Every family fits there trivially. I flag these cells and leave them out of
  the counts.

## Method

- The wrapper crate is `h1003/`. It calls the repo's `search_quagmire` with
  shifted `AnchorLetter.position` values, so the column is the shifted
  position mod p.
- A second, independent exact solver is in `h1003/src/solver.rs`. It is a
  domain-based CSP with arc consistency on the ternary equations, an
  all-different constraint per mixed alphabet, and branching on letters only.
  Every solution it returns is rebuilt into full alphabets and re-encrypted
  (24/24 required, enforced by an assert).
- `crosscheck.py` re-implements (a), (b) and the union-find test in plain
  Python. It matches the Rust output in all 351 cells.
- **Same problem, many cells.** Each family's constraint system depends only
  on which anchors share a column. The 351 (p, s) cells collapse to 157
  distinct column partitions (`canon.py`). For p ≥ 23 a cell is fixed by a
  single run-to-run offset δ = i − j, where run-1 letter i shares a column
  with run-2 letter j. Within each class, every decided stage-1 repo result
  agreed (0 violations). A class is decided once any exact solver decides it
  in any of its cells.
- **Budgets.**
  - Every cell got the repo search at 2e7 nodes.
  - The independent solver got 2e6 nodes on one cell per class.
  - The 8 distinct problems still open got the repo search at 2e8.
  - Two classes are decided by archived F22 runs at shift 0, which used the
    same code at a 2e9 budget:
    - Quagmire III Beaufort at (16,0): impossible after 1,227,905,546 nodes.
    - The δ = −6 class, which includes (24,0): impossible after 914,429,498
      nodes. This class covers (19,9), (20,12), (21,15), (22,18), (23,21),
      (24,0), (25,2) and (26,4).
  - **Deviation from the preregistration:** I did not reach the full 2e9
    budget on the remaining hard cells. The machine was heavily contended
    (load average about 260 on 10 cores). The repo search ran at about 1.07M
    nodes per CPU-second but got about 13% of a core per thread, so 2e8 nodes
    already took 16–27 minutes per cell. Those cells are reported as
    **undecided at 2e8**.

## Validation and controls

- **Shift 0 against the archived F22 table.** 206 of the 208 (kind, sign,
  period) cells reproduce F22's verdict and node count exactly. The other two
  need more than 2e7 nodes (Quagmire III Beaufort at 16 and 24); I took those
  from the archive. The independent solver agrees on the 124 shift-0 cells it
  decided (4 undecided). The two solvers never disagree on any K4 cell, nor
  on about 6,300 control, wrong-shift and random-ciphertext searches.
- **Planted controls.** Each is a 97-letter random plaintext encrypted under a
  random key of the family, with random p, s, and a random null cut point in
  34..63.
  - (a): 2,000 of 2,000 accepted. Random other tableaux rejected 39,630 of
    39,971 times. Wrong shifts rejected 24,371 of 24,820 times (5,249 of
    5,252 at p ≤ 12).
  - (b): 2,000 of 2,000 accepted. Wrong shifts rejected 11,955 of 24,820
    times. (b) is weak at large periods.
  - (c)/(d): 60 trials per kind and sign, random alphabets.
    - The independent solver accepted 480 of 480.
    - The repo search accepted 478 of 480. The other 2 were Quagmire III
      Beaufort runs that hit the control's 2e6 budget; they were undecided,
      not rejected.
    - With uniformly random ciphertext at the true (p, s), most cells were
      rejected: 37–51 of 60 per kind and sign, and 20–32 of 24–34 at p ≤ 12.

## Results: periods at which an F15–F22 impossibility survives every shift

| Shift-0 claim | Impossible at shift 0 | Impossible at **every** shift |
| --- | --- | --- |
| F15 general periodic substitution | 1–7, 9, 10, 14, 15, 17, 21, 25 | **1–5, 7, 9** (6 falls at s=1) |
| F15 Vigenère/Beaufort/variant, standard or Kryptos alphabet | 1–26 | **1–23**. At 24–26 they fit only the vacuous cells; every non-vacuous cell is eliminated |
| F15 4,107 registered tableaux | chance-level survivors | No fit at any shift for p ≤ 21. At 22–26, survivors only where there are ≤ 2 checks, at the chance rate |
| F19/F22 Quagmire I | 1–12, 14, 15, 17, 18, 20–22, 25 | **1–12** |
| F19/F22 Quagmire II | 1–15, 17, 18, 21, 22, 25 | **1–12** (13 falls at s=12) |
| F21/F22 Quagmire III Vigenère/variant | 1–26 | **1–11** |
| F21/F22 Quagmire III Beaufort | 1–22, 24, 25 | **1–12** |
| F21 Quagmire IV | 1–7, 9–12, 14, 15, 17, 18, 21, 22, 25 | **1–7, 9** |

The robust lists above are exact. Every period not listed has at least one
shift with an exact solvable verdict, so the undecided cells do not affect
them.

### Solvable shifts per period (non-vacuous; full lists in `result.json`)

- (b): first solvable at p = 6 (s = 1). After that, 5, 5, 7 and 7 solvable
  shifts at p = 8, 10, 11 and 12, and most shifts at p ≥ 13.
- Quagmire I: first at 13 (s = 0, 11). Quagmire II: first at 13 (s = 12).
- Quagmire III Vigenère: **exactly one shift per period for p = 12–22**:
  s = 7, 11, 1, 4, 7, 10, 13, 16, 19, 1, 3. Each is the δ = 1 alignment. At
  23–26 the extra solvable shifts have δ = 12, a single check, or are vacuous.
- Quagmire III Beaufort: first at 13 (s = 6). s = 1 and 3 are undecided.
- Quagmire IV: first at 8 (s = 0, 1, 2, 7). At p = 10 it is solvable at
  s = 1, 2, 3, 9. s = 4 is impossible (exact, 72.5M nodes).

### Undecided at 2e8 nodes (all with the repo search; the independent solver was undecided at 2e6)

- Quagmire III Beaufort: (13,1), (17,3), (18,6).
- Quagmire IV, both signs: (11,8), (13,3), (16,12).

Quagmire III Beaufort (13,3) was decided impossible at 192,069,458 nodes.

## Ciphertext-shuffle nulls (seeds 1..200, `ChaCha8Rng::seed_from_u64(seed)` and rand 0.9 `shuffle`)

Each statistic is a count over the 345 non-vacuous cells.

| Statistic | K4 | Null mean (sd) | p (≥ K4) |
| --- | ---: | ---: | ---: |
| (a) fitting tableaux summed over cells | 1,505 | 1,336 (363) | 0.36 |
| (b) solvable cells | 223 | 181.5 (28.5) | 0.070 |
| Quagmire I solvable cells (exact) | 133 | 106.5 (18.9) | 0.080 |
| Quagmire II solvable cells (exact) | 137 | 128.4 (34.4) | 0.42 |
| Quagmire III Vig, solvable within 1e5 nodes* | 19 | 96.5 (60.3) | 0.94 |
| Quagmire III Beau, solvable within 1e5 nodes* | 77 | 90.5 (25.7) | 0.72 |
| Quagmire IV, solvable within 1e5 nodes* | 189 | 177.8 (28.1) | 0.37 |

\* For (d), the null used the repo search at 1e5 nodes on one cell per class,
weighted by class size. The K4 statistic uses the same budget, so the two are
comparable. In the null, cells undecided at 1e5 count as not solvable.

No statistic comes near p < 0.002. The smallest per-period value is (b) at
p = 8 (5 solvable shifts against a mean of 1.5, p = 0.01), before correcting
for 26 periods. **Nothing here is evidence for any method.**

## Observations

1. **F19's "period 19" is an alignment.** At shift 0, period 19 puts
   BERLINCLO (positions 63–71) in the same columns as NORTHEAST (25–33),
   38 = 2 × 19 apart. That is the δ = 4 alignment. It is the same column
   partition, so the same problem, as (15,7), (16,10), …, (26,14). One
   alignment fits Quagmire I, Quagmire II and (b) with 9 checks, at a shuffle
   rate of about 2–3% per cell. With free shifts it appears at every period
   from 15 to 26, so it says nothing about the period.
2. **The Quagmire III Vigenère obstruction is the self-encryption.** With any
   phase shift and at least 2 checks, the only non-vacuous fits are the
   δ = 1 cells, where the two self-encrypting anchors (S at 32, K at 73) share
   one key-0 column, plus single-check δ = 12 cells.
   - Example witness: p = 12, s = 7, M = `EFTSYVCRALPMKOGHDJUZIQWXBN`,
     re-encrypts 24/24, checked again in Python.
   - Every other Quagmire III Vigenère cell is impossible. The search
     decided all of them within 26 nodes in total, through the bijection
     check and the key-0 rule.
3. **Union-find is not sufficient in general.** It passed but the exact
   completion failed in 22 of 140,400 shuffle cells. In all K4 cells, the
   union-find verdict and the exact result agreed.

## Bugs and discrepancies

- None found in `src/quagmire_search.rs`, `quagmire_any_alphabet_consistent`
  or `Sign`. All 206 shift-0 cells that the 2e7 stage reached reproduce F22
  exactly. Two solvers and a Python re-implementation agree everywhere.
- The prereg's 2e9 budget was not reached on 6 distinct problems (9 cells,
  counting both Quagmire IV signs). See Budgets.
- I stopped two development runs myself. Both were on earlier builds, one of
  them with a weaker branching heuristic in the independent solver. Their
  partial outputs are kept in `raw/` under `discarded_`/`partial` names and
  are not used.
