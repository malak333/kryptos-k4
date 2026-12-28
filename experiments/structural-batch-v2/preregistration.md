# Structural Batch Preregistration (v2)

Registered: 2026-12-28, before any hypothesis below was scored. Its SHA-256 is
recorded in `experiments/structural-batch-v2/preregistration.sha256` before
scoring starts. This is not a claimed solution. It uses only the public
ciphertext and the 24 public anchor letters (zero-based 21–33
`EASTNORTHEAST`, 63–73 `BERLINCLOCK`). No leaked, archive-discovered or
claimed plaintext is used.

## Why this batch

F15–F23 tested most families with a fixed list of 37 registered alphabets, and
tested arbitrary alphabets only for periodic Quagmire keys. Several classical
families with *arbitrary* alphabets, or with relaxations that real
encipherers introduce (nulls between the two anchor runs), can still be
decided exactly from the anchors. This batch decides them. It also includes an
independent audit of the data and of the exact claims already made.

## Rules

- Nothing is added to, removed from, or widened in any hypothesis after
  scoring starts. A later idea gets a v3 file. Alternative readings of an
  ambiguous step may be scored, but each must be disclosed.
- Each scorer first shows its checker accepts a planted true configuration
  (synthetic 97-letter encryption of random plaintext under a random key of the
  family) and rejects most random ones, before scoring K4.
- Results go to `results/structural-batch-v2/<ID>/` with `summary.md`,
  `result.json`, the scripts and the exact commands.
- Every cell is reported as **impossible** (no configuration fits all 24
  anchors), **solvable** (at least one fits; the anchors cannot rule it out),
  or **undecided** (search budget exhausted). Where a family has many
  configurations, the number that fit is compared with a ciphertext-shuffle
  null: 200 seeded permutations (seeds 1..200) of the 97 ciphertext letters,
  anchors read at the same positions, same search.
- "Solvable" is not evidence for a method. A count of fitting configurations
  is evidence only if it exceeds the shuffle null at p < 0.002 (Bonferroni
  over the six hypotheses at family alpha 0.01).
- A 24/24 configuration with a fully determined key is a candidate for review,
  never a solution. It needs a readable 97-letter decryption and an
  independent re-check.

Notation: positions zero-based; S = standard alphabet index; M, P, C, K are
unknown 26-letter alphabets (bijections letters → 0..25); signs as in
`src/eliminate.rs`: Vigenère c = p + k, Beaufort c = k − p, variant
Beaufort c = p − k (mod 26) on alphabet indices. "Registered tableaux" are the
37 × 37 × 3 = 4,107 tableaux of `all_tableaux(registered_alphabets())`.

## A0: Independent audit (not a hypothesis)

Re-check, without trusting the repo's code: the ciphertext and anchors against
the archived public sources; the structural facts of F15 (three `E` needed,
self-encryption at one-based 33 and 74, Bean's equality 28/66); the full list
of periods 1–96 at which a general periodic substitution (any alphabet per
column) cannot fit; the Quagmire I/II any-alphabet period lists of F19/F22;
the one-line Quagmire III Vigenère period-24 proof. Review
`src/eliminate.rs`, `src/quagmire_search.rs`, `src/route_elimination.rs` and
`src/key_language.rs` for errors that could wrongly eliminate a correct
configuration. Run `cargo test --locked`. Report every discrepancy.

## H10-01: Gromark with an arbitrary mixed alphabet

Bean (HistoCrypt 2021) names Gromark as a candidate family. F15 tested it only
with the 37 registered alphabets; real Gromark uses a keyword-mixed alphabet
the solver does not know.

Key: lagged-Fibonacci stream k[i] = k[i−L] + k[i−L+1] (mod m). The stream is
invertible, so it is enumerated by its L values at positions 21..21+L−1.
m = 10: L = 2..=8 (10^L streams). m = 26: L = 2..=6 (26^L streams).
Encryption variants, each with all three signs:

- G1 (classic Gromark): c = M[S(p) ± k]: M must be a partial bijection from
  the 24 values S(p_i) ⊕ k_i to the ciphertext letters.
- G2 (mixed plaintext side): S(c) = P(p) ⊕ k.
- G3 (one alphabet both sides): M(c) = M(p) ⊕ k, a difference-constraint
  system on M; necessary check by weighted union-find with collision test,
  completed by search if it passes.
- G4 (two free alphabets): C(c) = P(p) ⊕ k, union-find on the bipartite graph.

Per (variant, sign, m, L): count of streams that fit; shuffle null. Planted
control: encrypt random plaintext with a random alphabet and primer.

## H10-02: Linear-recurrence keys with arbitrary coefficients

Generalizes Gromark, Fibonacci and LFSR-style keys. On each registered tableau,
the implied key at the 24 anchors must satisfy
k[i] = a_1 k[i−1] + … + a_r k[i−r] + b (mod m) for some coefficients, applied
within each anchor run separately (so nulls or a gap of any length between the
runs are covered), with shared coefficients. Orders r = 1..=7, affine (b free)
and linear (b = 0). m = 26, solved exactly by Gaussian elimination over GF(2)
and GF(13) with CRT; m = 10 (keys must be ≤ 9 at all 24 anchors), over GF(2)
and GF(5). Secondary (disclosed, not separately corrected): the single-stream
version, propagating run 1 through the gap to run 2. Report per (m, r,
affine/linear): tableaux that fit, against the shuffle null.

## H10-03: Periodic keys robust to nulls between the anchor runs

F15/F19/F21/F22 assume one key phase for the whole text. If letters were
inserted, deleted or skipped anywhere in one-based 35–63, the BERLINCLOCK run
has an unknown phase shift s relative to EASTNORTHEAST. For periods 1–26 and
every shift s in 0..p−1, decide: (a) the 4,107 registered tableaux with a
periodic key; (b) general periodic substitution, any alphabet per column; (c)
Quagmire I and II with any alphabet (union-find, then exact completion); (d)
Quagmire III (each sign) and IV with any alphabets, exact search with the
repo's propagation rules (budget 2e9 nodes per cell; else undecided). Report,
per family and period, the shifts at which the cell is solvable, and which
F15–F22 eliminations survive for every shift.

## H10-04: Autokey with arbitrary alphabets, and K4 as its own key

F15 tested autokey only with registered alphabets. Lags L = 1..=96, all signs.

- (a) Ciphertext autokey, key alphabet K free, plain and cipher standard:
  S(c_i) ⊖ S(p_i) = K(c_{i−L}); K must be injective. Exact.
- (b) Ciphertext autokey, Quagmire I style: P free, key read in standard,
  S(c_i) = P(p_i) ⊕ S(c_{i−L}). Union-find, exact.
- (c) Ciphertext autokey, Quagmire II style: C free, key read in C,
  C(c_i) = S(p_i) ⊕ C(c_{i−L}). Union-find, exact.
- (d) Ciphertext autokey, Quagmire III style: one free alphabet M for plain,
  cipher and key: M(c_i) = M(p_i) ⊕ M(c_{i−L}). Exact search with budget 2e9
  nodes per cell; else undecided.
- (e) Plaintext autokey (a)–(c) analogues: checks only where both i and i−L
  are anchors.
- (f) Self-keyed transposition: key letter at i is the K4 ciphertext letter at
  π(i), for every permutation π of the route families in
  `src/route_elimination.rs` (each route, its inverse and its reversal) and
  every registered tableau, key read in the plaintext or ciphertext alphabet.
  Full-match count against configs × 26^−24; best partial against chance.

## H10-05: Two-square and four-square with two different squares

H9-08's 26-letter proof covers only squares that share one 25-letter alphabet.
Digraph alignments: pairs start at position 0 or 1, and (null-robust variant)
independently for each anchor run.

- Necessary for any alignment: the ciphertext letters in first-of-pair
  positions number ≤ 25 distinct, and likewise second-of-pair.
- Four-square, plaintext squares standard (I/J merged, and Q omitted, both
  readings), two free ciphertext squares, each a 5 × 5 square over any 25 of the
  26 letters: exact consistency of the anchor digraphs.
- Four-square with all four squares free; two-square horizontal and vertical
  (Wheatstone, with and without the same-row transparency rule), both squares
  free: exact search with budget; else undecided.

## H10-06: Integrity of the anchor-implied key stream (exploratory, no p-value)

Not scored as evidence. For the record, list for each registered tableau the
implied key at the 24 anchors and every exact relation that holds within it
(equal keys at two positions, constant differences across the runs at a fixed
offset, arithmetic progressions of length ≥ 4). Compare the number of
relations of each type with the shuffle null. Any type above the null at
p < 0.002 is reported as a lead to preregister, not as a finding.
