# H10-02: linear-recurrence keys with arbitrary coefficients

Scored 2026-12-28 against `experiments/structural-batch-v2/preregistration.md`
(SHA-256 `d563c1f8…6552a5b`, matches `preregistration.sha256`). Repo at
`4a45855`. Only the public ciphertext and the 24 public anchors are used. This
is not a claimed solution.

## Result

No cell gives evidence for a recurrence key.

- **m = 26, within-run (primary).** Impossible at every order 1–6, affine and
  linear, on all 4,107 registered tableaux. At order 7 the linear case is
  impossible and the affine case fits 9 tableaux. The shuffle null gives a mean
  of 4.84 (sd 2.64, max 15), and 17 of 200 shuffles fit at least 9, so
  p = 0.090 with the (b+1)/(n+1) convention. That is chance.
- **m = 10 (keys ≤ 9 at all 24 anchors).** Impossible in every cell. The
  reason is simple: no registered tableau puts all 24 anchor keys in 0..9. The
  best has 18 of 24.
- **Single-stream (secondary).** Impossible at every order 1–7, for m = 26 and
  m = 10, affine and linear. Here run 1 is carried through the 29-position gap
  into run 2.
- Every "impossible" verdict is exact. It comes from Gaussian elimination over
  GF(2) and GF(13), or GF(2) and GF(5), with CRT; the single-stream model adds
  a full enumeration of the run-1 solution space. No instance hit the
  enumeration budget, either on K4 or in the null.

| m | model | r = 1–6 | r = 7 linear | r = 7 affine |
| --- | --- | --- | --- | --- |
| 26 | within-run | 0 fits (null max 0) at every r | 0 (null mean 0.28, max 4) | **9** (null mean 4.84, p = 0.090) |
| 10 | within-run | 0 (null 0) | 0 (null 0) | 0 (null 0) |
| 26 | single-stream | 0 (null 0) | 0 (null 0) | 0 (null 0) |
| 10 | single-stream | 0 (null 0) | 0 (null 0) | 0 (null 0) |

Per-cell counts, the 200 null counts, and p-values are in `result.json` under
`cells`.

### The 9 fits at m = 26, r = 7, affine, within-run

There are 10 equations for 8 unknowns. The 9 fits are 5 distinct hypotheses,
because a Vigenère tableau and the variant-Beaufort tableau with the same
alphabets are the same hypothesis (see note 3).

| tableau(s) | coefficients a1..a7, b (mod 26) | solutions mod 26 |
| --- | --- | --- |
| vigenere / variant pt=scheidt ct=clock | 17 3 23 24 14 23 16, b = 10 (var: 16) | 1 |
| vigenere / variant pt=scheidt ct=berlinwall | 7 3 4 4 4 13 23, b = 19 (var: 7) | 1 |
| vigenere / variant pt=berlin ct=tutankhamun | 18 17 23 20 15 21 13, b = 20 (var: 6) | 1 |
| beaufort pt=worldclock ct=digetal | 9 12 9 3 9 19 1, b = 20 | 1 |
| vigenere / variant pt=magnetic ct=standard | not unique | 2 |

Where the coefficients are unique, I extended the key forward from run 2
(positions 74–96) and, when a7 is a unit mod 26, backward from run 1
(positions 0–20). Every extension is unreadable. Examples: `LNHBUBLTZODDNIPCUBHQEHZ`
(scheidt/clock), `RAXHIJZUBACFMYZTQGVVE…GRSMCSIAKFZWMCZROAYKJGB`
(scheidt/berlinwall), `ASDRATVZDLYPOCPRLNICI…OWEOTSPJQVEXUOAGOTBSTFN`
(worldclock/digetal). None of the 9 is a candidate.

## Control

- **Planted control.** I ran 100 trials for each of the 56 cells (seed
  20261228). Each trial used a random tableau, random coefficients (and b if
  affine), random seeds and random plaintext, and produced a 97-letter
  encryption. In the within-run model the gap 34–62 is random and run 2 is
  reseeded. The planted tableau was accepted in **5,600 of 5,600** trials. The
  other 4,106 tableaux were accepted at rates of at most 1.4 × 10⁻³ (r = 7
  affine) and about 10⁻⁴ elsewhere. These rates include the variant twin of a
  planted Vigenère tableau, which always fits.
- **Solver cross-checks.**
  - (a) Brute force over every coefficient vector mod m, for all cells with
    at most 3 unknowns (m = 26) or at most 4 (m = 10). It ran on K4, on
    shuffles 1–3, and on 3 planted texts per cell, all 4,107 tableaux each:
    168 comparisons, 0 mismatches, including 91 positive fits.
  - (b) An independent Python re-implementation, `check_k4.py`, with no repo
    code. It rebuilds the alphabets from the keywords and has its own signs,
    elimination and enumeration. It reproduces every K4 count and the exact
    set of fitting tableaux in all 56 cells.

## Readings disclosed

1. **Equations.** k[i] = Σ a_j k[i−j] + b is required only where i−r and i
   lie in the same anchor run: i = 21+r..33 and 63+r..73. That is 13−r and
   11−r equations, and the coefficients are shared by both runs.
2. **Arbitrary coefficients.** Any a_j and b in Z/m are allowed, including
   a_r = 0 and non-invertible a_r. So an order-r fit implies an order-(r+1)
   fit, and the counts are monotone in r. All 9 order-7 fits have a7 ≠ 0, so
   an "exact order 7" reading gives the same K4 count. Linear means b = 0.
3. **m = 26.** The system is linear in (a, b), so it is decided exactly mod 2
   and mod 13; Z/26 ≅ Z/2 × Z/13. Note that negating every key preserves the
   recurrence: a stays the same and b becomes −b. So for m = 26 the 1,369
   variant-Beaufort tableaux duplicate the Vigenère ones exactly. The 4,107
   tableaux are only 2,738 distinct hypotheses. Counts and the null both
   include the duplicates, so the comparison is fair. This symmetry does not
   hold for m = 10, because the ≤ 9 filter is not symmetric under negation.
4. **m = 10.** The tableau's implied key (mod 26) must be in 0..9 at all 24
   anchors. The recurrence is then over Z/10 ≅ GF(2) × GF(5).
5. **Single-stream.** Run-1 equations (i = 21+r..33) are solved mod each
   prime. Every solution is then propagated forward through positions 34–62,
   and the stream must reproduce all 11 run-2 keys. Each prime is handled
   separately, which is exact by CRT. Only forward propagation is used; for
   unit a_r it is equivalent to backward propagation. The budget was 13⁷
   vectors per prime and was never reached.
6. **Shuffle null.** For each seed 1..200, `ChaCha8Rng::seed_from_u64(seed)`
   and `SliceRandom::shuffle` permute the 97 K4 letters once. The same anchor
   plaintext is read at the same positions, and the search is the same.

## Notes and possible issues

- **The prereg threshold cannot be reached with 200 shuffles.** With
  200 shuffles the smallest (b+1)/(n+1) p-value is 1/201 = 0.005, which is
  above the preregistered 0.002. Only a raw b/n = 0 could pass. This does not
  matter for H10-02, because nothing is near significance. It does affect every
  H10 hypothesis that relies on the shuffle null; about 500 or more shuffles
  would be needed.
- **By-product, exact but outside H10-02's preregistered scope.** No key
  stream with values 0..9 at the anchors fits any of the 4,107 registered
  tableaux, whatever its source: digits of a constant, dates, coordinates, or
  a Gronsfeld key of any period or none. The best tableau,
  vigenere pt=enigma ct=scheidt (and ct=carter), has 18 of 24 anchor keys
  ≤ 9; by chance 1.25 tableaux are expected to reach 18. This generalizes the
  periodic Gronsfeld result of F15 and the specific numeric keys of F23 to any
  digit key on registered tableaux. It is only for the record and is not a
  scored claim.
- **Why the low orders fail.** At r ≤ 6, the within-run m = 26 system has at
  least 5 more equations than unknowns per prime. A random key passes with
  probability about 26⁻⁵ or less, so 0 fits is what chance predicts as well
  (every shuffle also gives 0). The elimination is exact, but it is not
  surprising.
- I found no repo bugs in the parts used: `registered_alphabets`, `Sign::key`,
  `Sign::plain`, `anchor_letters` and `K4_CIPHERTEXT`. Each matches the
  independent Python rebuild.
- `results/structural-batch-v2/k4.py` (outside this directory) was not written
  by this scorer.

## Files

- `h10_02/`: Rust scorer (`src/main.rs`). Build with `cargo build --release`.
- `result_raw.json`: full scorer output.
- `result.json`: curated result.
- `check_k4.py` and `check_k4.json`: independent re-check.
- `make_result.py`, `commands.txt`, `run.log`.
