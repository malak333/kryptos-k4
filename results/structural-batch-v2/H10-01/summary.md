# H10-01: Gromark with an arbitrary mixed alphabet

Scored 2026-12-28 against the frozen preregistration
`experiments/structural-batch-v2/preregistration.md`. Its SHA-256 is
`d563c1f8…52a5b`, which matches `preregistration.sha256`. The scoring used only
the public ciphertext and the 24 public anchor letters. This is not a claimed
solution.

## Result in one paragraph

G1 (classic Gromark, free cipher-side alphabet), G2 (free plaintext-side
alphabet) and G3 (one free alphabet on both sides) are **impossible** in every
cell: all three signs, m = 10 with L = 2–8, and m = 26 with L = 2–6. That is
108 cells, decided exactly by exhaustive enumeration. Two independent counters
agree, and so does a pure-Python recount of the small cells. G4 (two free
alphabets) is **impossible** at m = 10, L = 2–3 and at m = 26, L = 2–4. It is
**solvable** at m = 10, L = 4–8 and at m = 26, L = 5–6. The G4 fit counts are
at the low end of the ciphertext-shuffle null: 80–87 % of shuffles fit at
least as often, so p is between 0.80 and 0.87. That is not evidence. No
configuration has a fully determined key, so there is no candidate for review.

## Readings of the preregistered steps (all disclosed)

- **Stream.** k[i] = k[i−L] + k[i−L+1] (mod m). It is enumerated by its L
  values at zero-based positions 21..21+L−1 (the "window"), m^L windows per
  cell, all of them. The degenerate streams are included, for example the all-zero
  stream. The recurrence is invertible: the code regenerates the full 97-letter
  stream backward and forward, and the control checks this. For m = 10 the
  digits 0–9 are added mod 26 on alphabet indices, as in classic Gromark.
- **Signs.** g(a,k) is a+k (Vigenère), k−a (Beaufort) or a−k (variant
  Beaufort), mod 26.
  G1: M(c) = g(S(p),k). G2: S(c) = g(P(p),k). G3: M(c) = g(M(p),k).
  G4: C(c) = g(P(p),k). M, P and C are arbitrary bijections. A partial
  injective assignment always extends to a full alphabet.
- **G3 Beaufort** gives M(c) + M(p) = k. That is a *sum* constraint, not the
  difference system the prereg's wording describes. It is handled exactly by a
  signed weighted union-find. An odd cycle (including the self-encryptions at 32
  and 73) restricts a component's root to the solutions of 2r ≡ d (mod 26).
- **Fit** means the variant's alphabet(s) can be completed injectively. For
  G3/G4, a union-find pass alone is not counted. Every union-find pass was
  completed by an exact search for the component shifts (MRV with forward
  checking, budget 2·10^9 nodes per stream). No stream was undecided.
- **Null.** For seeds s = 1..200 the code uses
  `ChaCha8Rng::seed_from_u64(s)` and one `SliceRandom::shuffle` (rand 0.9.4) of
  the 97 K4 letters. The anchors are read at the same positions and the same
  search is run. The repo's own Quagmire null uses a single RNG stream instead,
  so the seeds are not interchangeable with it.
- **Heavy null cells.** If a null cell has more than 2·10^6 linear candidates
  (defined below), its fit count is estimated from 2·10^5 uniform samples drawn
  with replacement, and the standard error is recorded. Only G4 and some
  G3-Beaufort null cells needed this (G4 m=10 L=8: 171/200 seeds sampled). Every
  K4 count is exact. In at most one seed per G4 cell does the sampled estimate
  lie within 3 SE of K4's count, so no p-value depends on the sampling.

## Method: two independent exact counters

1. **Brute force.** Every window is enumerated by an odometer with incremental
   keys, and each stream gets the exact check. This covers all 144 K4 cells,
   up to 3.1·10^8 windows per cell.
2. **Linear filter + exact check.** The letter structure gives
   stream-independent necessary equations on the 24 anchor keys:
   - G1/G2: pairs with the same ciphertext letter (G1) or the same plaintext
     letter (G2).
   - G3/G4: the cycle space of the anchor graph. For G3 Beaufort, odd cycles give
     parity equations.

   For m = 26 these are linear over Z26 = GF(2)×GF(13) in the window. For
   m = 10 an equation Σ±k ≡ t (mod 26) on digits 0–9 becomes one integer
   equation when the range admits a single t; otherwise only its parity is kept.
   It is then solved over GF(2)×GF(5). Every solution gets the same exact
   check. This is exact because the equations are only necessary and every
   solution is checked.

The two counters give identical fit counts and identical order-independent
hashes of the fit sets in all 144 K4 cells. They also agree in all 584 exact
null cells of seeds 1–5 where brute force was run. A separate pure-Python
implementation (`verify_independent.py`, no shared code) recounts all 60 cells
with m^L ≤ 17,576 and agrees. It also rebuilds explicit alphabets for 63
reported fits and re-encrypts all 24 anchors correctly.

## Planted control (before scoring K4)

The control ran once for every variant × sign × (m, L), 144 synthetic
encryptions. Each uses random plaintext with the two anchor words in place, a
random alphabet or pair of alphabets, and a random primer. Results:

- 144/144 planted windows are accepted by the exact check and lie in the linear
  candidate set.
- The brute and linear counts are identical in the 96 controls small enough
  for brute force.
- Random windows on the planted ciphertexts are mostly rejected. The median fit
  fraction is 6·10^−6 (G1, G2), 1.8·10^−5 (G3) and 9.5·10^−3 (G4). The maximum is
  1 % (G1, G2), 1.8 % (G3) and 37 % (G4, m=26 L=2). G4 is weakly constrained by
  24 anchors.

## Results on K4

The anchor ciphertext letters are `FLRVQQPRNGKSS NYPVTTMZFPK`. There are 13
distinct plaintext letters and 14 distinct ciphertext letters.

**G1, G2, G3: impossible in all 108 cells.** For G1 and G2, no window even
passes the necessary conditions. G3 has union-find passes (up to 12,520 in
Beaufort m=10 L=8), but none completes: the 21 letters of one alphabet cannot
all receive distinct values. The null is similar. G1 and G2 had zero passes in
every shuffle. G3 fits occurred in at most 5 of 200 shuffles in any cell (and
only at m=10 L=8 and m=26 L=6). A true G1–G3 Gromark would have passed (see
the control), so this is a real elimination, not a low-power one.

**G4.** The three signs give identical fit sets (proof below).

| m | L | windows | K4 union-find pass | K4 fit | null median fit | shuffles solvable | shuffles ≥ K4 | p (b/200) |
|---|---|---|---|---|---|---|---|---|
| 10 | 2 | 100 | 1 | **0** | 0 | 30 | 200 | 1.00 |
| 10 | 3 | 1,000 | 8 | **0** | 2 | 115 | 200 | 1.00 |
| 10 | 4 | 10^4 | 62 | 3 | 30.5 | 179 | 161 | 0.805 |
| 10 | 5 | 10^5 | 670 | 39 | 293.5 | 196 | 164 | 0.82 |
| 10 | 6 | 10^6 | 6,700 | 412 | 3,193 | 199 | 166 | 0.83 |
| 10 | 7 | 10^7 | 67,000 | 3,834 | 31,301 | 200 | 166 | 0.83 |
| 10 | 8 | 10^8 | 670,000 | 41,178 | ≈322,000 | 200 | 167 | 0.835 |
| 26 | 2 | 676 | 1 | **0** | 0 | 80 | 200 | 1.00 |
| 26 | 3 | 17,576 | 26 | **0** | 180 | 165 | 200 | 1.00 |
| 26 | 4 | 456,976 | 676 | **0** | 4,350 | 189 | 200 | 1.00 |
| 26 | 5 | 1.19·10^7 | 17,576 | 4,860 | 108,432 | 200 | 173 | 0.865 |
| 26 | 6 | 3.09·10^8 | 456,976 | 137,952 | ≈3.0·10^6 | 199 | 174 | 0.87 |

No cell is above the null, let alone at p < 0.002. The low K4 counts are fully
explained by K4's anchor graph. Under G4 it has two independent cycles; among
the 200 shuffles, 76 have 0, 85 have 1, 34 have 2 and 5 have 3. Among the 34
shuffles that also have two cycles, K4's count sits mid-distribution. For
example, at m=26 L=6, 15 of the 34 are ≥ K4. K4 being G4-impossible at m=26 L=4
is shared by only 11/200 shuffles (p = 0.055). That has the same cause and is
not evidence.

The G4 fits are not candidates for review. Each fixes only 13 plaintext and 14
ciphertext alphabet letters, and even those only up to free per-component
shifts. The other 73 letters cannot be decrypted, so no fit is a fully
determined key.

## Structural facts found along the way (exact, any key stream, not only Gromark)

The equations come from `describe_k4.txt`; positions are zero-based.

- **Two free alphabets, C(c) = P(p) ± k or k − P(p)** (Quagmire-IV type with any
  key). The anchors impose exactly two stream-independent linear relations on
  the 24 keys, and every other relation is an inequality:
  - k[27] = k[65]. This is Bean's equality, R→P at one-based 28/66.
  - k[23] + k[33] ≡ k[28] + k[32] (mod 26). This comes from the 4-cycle
    S→R (23), T→R (28), T→S (33), S→S (32).
- **One free alphabet, M(c) = M(p) ± k** (Quagmire-III type with any key). The
  constraints are k[32] = k[73] = 0 (the self-encryptions), k[27] = k[65], and
  k[28] ≡ k[23] + k[33] (mod 26), plus injectivity of 21 letters, which here is
  never met by a Gromark stream.
- **Sign equivalences, exact for every key and every m.**
  - G4: all three signs are equivalent (negate P; negate P and C).
  - G1: Beaufort ≡ variant (negate M).
  - G2: Vigenère ≡ Beaufort (negate P).
  - G3: Vigenère ≡ variant (negate M).

  These were checked in 11,048 exact cell pairs (K4 and nulls), with identical
  fit sets and 0 violations.
- **Unit scaling at m = 26.** Under G3/G4, (alphabets, k) → (u·alphabets, u·k)
  for the 12 units u of Z26 maps fits to fits. Every m=26 G3/G4 fit count is a
  multiple of 12: 4,860 = 12·405 and 137,952 = 12·11,496.

## Notes, caveats, things noticed

- **The prereg threshold is unreachable with the add-one estimator.** With 200
  shuffles, the add-one p-value floor is 1/201 ≈ 0.005 > 0.002, so the
  threshold can only be met with p = b/200 and b = 0. That does not matter
  here, since every p ≥ 0.8, but it affects the whole batch.
- **Wording in `docs/conclusions.md`.** The row "Gronsfeld, ciphertext autokey,
  Gromark (lag 2–12) | Zero survivors" does not say "registered alphabets".
  That limit appears only in `docs/negative-results.md`. This run extends the
  Gromark elimination to arbitrary alphabets for G1–G3, but only for L ≤ 8
  (m=10) and L ≤ 6 (m=26), not for 2–12.
- **No repo code was used for scoring.** I found no bug in
  `src/eliminate.rs::eliminate_gromark`; it is consistent with this run, since
  registered alphabets are a subset of G1/G2.
- **The machine was heavily oversubscribed** (load average 250+). That affected
  wall times only, not results.

## Files

- `gromark/`: the Rust scorer (`src/main.rs`, `Cargo.toml`, `Cargo.lock`).
- `control.json`, `brute_full_k4.json`, `brute_small_k4_seeds1-5.json`,
  `linear_k4_null200.json`, `independent_recheck.json`, `describe_k4.txt`:
  raw outputs.
- `verify_independent.py`, `analyze.py`: the independent re-check and the
  assembly of `result.json`.
- `commands.txt`: the exact commands.
