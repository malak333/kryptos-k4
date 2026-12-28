# H10-04: Autokey with arbitrary alphabets, and K4 as its own key

Scored 2026-12-28 against `experiments/structural-batch-v2/preregistration.md`
(SHA-256 `d563c1f8…a5b`, re-checked before scoring and again in `result.json`).
Only the public ciphertext and the 24 public anchors are used. This is not a claimed solution.

## Result in one paragraph

None of the cells shows evidence for a method. Ciphertext autokey with a
free alphabet is **impossible at every lag 1–68** when the free alphabet is the
key alphabet (a), and **impossible at every lag 1–69** in the Quagmire I style (b), for all
three signs. At higher lags only ≤ 5 anchors are checked, and above 73 none are. The
Quagmire II and III styles (c, d) are impossible at every lag up to 31–40, depending on
sign, and solvable at scattered lags that have 10–13 checks. The number of solvable lags
matches the ciphertext-shuffle null in every cell (smallest upper-tail p = 12/200 = 0.06).
The plaintext-autokey pair checks (e) are impossible at lags 1–6 to 1–10, depending on
cell, and at a band near 35–48. For (f), none of the 152,733,447 self-keyed route
configurations reproduces the anchors (chance expectation 1.7 × 10⁻²⁶). The best match is
9/24, which is at or below the shuffle null.

## What was tested

Conventions follow `src/eliminate.rs`: Vigenère c = p + k, Beaufort c = k − p, variant
Beaufort c = p − k (mod 26) on alphabet indices. S = standard alphabet. Lags L = 1..=96.

| cell | relation at each checked anchor i | which anchors are checked |
|---|---|---|
| a | S(c_i) ⊖ S(p_i) = K(c_{i−L}), K free | every anchor with i ≥ L |
| b | S(c_i) = P(p_i) ⊕ S(c_{i−L}), P free | every anchor with i ≥ L |
| c | C(c_i) = S(p_i) ⊕ C(c_{i−L}), C free | every anchor with i ≥ L |
| d | M(c_i) = M(p_i) ⊕ M(c_{i−L}), one M free | every anchor with i ≥ L |
| e-a, e-b, e-c | a–c with c_{i−L} replaced by p_{i−L} | only where both i and i − L are anchors (as preregistered) |
| f | key letter at i = K4 letter at π(i), every repo route π × 8,103 registered tableau/key-alphabet configs | all 24 |

"⊕ / ⊖" is the sign's relation. The free alphabet must be injective; letters outside the
constraints can take the unused values.

**Solver (cells a–e).** Every cell is a system of linear equations mod 26 with at most
three unknown alphabet values per equation, plus injectivity. It is solved exactly by the
Chinese remainder theorem (`h1004/src/crt.rs`). The search branches only on residues
mod 13, with at most two letters per residue class, and uses forward checking. Parity
is linear: the equations mod 2, plus x_a + x_b = 1 for every two letters that share a
residue, are kept in an incremental GF(2) basis. A full residue assignment whose parity
system is consistent gives a solution, so the search is complete. For the homogeneous
cell d, the first letter is restricted to residue 0 or 1, because scaling by GF(13)* is a
symmetry. Every "solvable" cell has a witness alphabet, re-verified in Rust and in Python
(`result.json` → `autokey_cells[].witnesses`). The budget was 2 × 10⁹ nodes per cell. The
largest search was 27,107 nodes on K4 and 8.6 × 10⁸ on a shuffle. **No cell, K4 or
shuffle, was undecided.**

**Cell f.** Routes come from the repo's own `registered_routes(48)`, the pub API of
`src/route_elimination.rs`, called through a wrapper crate. This is the F18 set: 18,849
distinct permutations of widths 2–48, with the identity removed. The tableaux are the
repo's `registered_alphabets()` in `all_tableaux` order (37 × 37 × 3 = 4,107). The key is
read in the plaintext alphabet, or in the ciphertext alphabet when that differs, as in
`eliminate::key_alphabets`: 8,103 configs. In total that is 152,733,447 configurations.

## Planted controls (before scoring K4)

For each cell and sign there were 100 trials, each with a random alphabet, random
plaintext, random primer and a random lag that has at least 2 checks. Each trial
ciphertext was made with the family's own encryption rule.

- **Accepted: 100/100 in all 21 cell × sign rows.**
- Rejected, for a uniformly random ciphertext at the planted lag: a 96–97%, b 91–96%,
  c 70–90%, d 76–78%, e-a 72–77%, e-b 67–76%, e-c 42–63%.
- The (e) cells, and the high lags of (a)–(d), have only 1–8 checks, so random
  ciphertexts often pass there. That is the limit of the preregistered check, not a solver
  fault. At lags 1–21, where all 24 anchors are checked, no shuffled ciphertext was
  solvable in any of a–d. For b, none was solvable below lag 44.
  For per-lag false-acceptance rates, see `per_lag_shuffle_solvable_fraction` in
  `autokey.json`.
- Cell f (12 trials): random ciphertext, a random route and config, and plaintext defined
  by the decryption rule. The planted config scored 24/24 every time and was the only
  24/24 config of the 152.7 M each time. Other configs reached at most chance level
  (281–403 configs with ≥ 8/24 per trial; binomial expectation 309).

## K4 results, cells a–e (exact; shuffle null: seeds 1..200)

Numbers in parentheses are the number of anchor checks at that lag. Vacuous lags (0
checks) are always solvable. The count statistic is "number of solvable lags out of 96".

| cell | sign | impossible lags | solvable lags with ≥ 1 check | vacuous | solvable count K4 / null mean [min,max] | P(null ≥ K4) |
|---|---|---|---|---|---|---|
| a | vig | 1–68 | 69(5), 70(4), 71(3), 72(2), 73(1) | 74–96 | 28 / 27.98 [24,38] | 112/200 |
| a | beau | 1–68 | same | 74–96 | 28 / 28.02 [24,48] | 108/200 |
| a | var | 1–68 | same | 74–96 | 28 / 27.98 [24,38] | 112/200 |
| b | vig, beau, var | 1–69 | 70(4), 71(3), 72(2), 73(1) | 74–96 | 27 / 26.7 [24,28] | 147, 147, 141 /200 |
| c | vig = beau | 1–36, 38–42, 44–50, 53–55, 58, 62, 65, 71 | 37, 43, 51, 52, 56, 57, 59, 60, 61, 63 (11 each), 64(10), 66(8), 67(7), 68(6), 69(5), 70(4), 72(2), 73(1) | 74–96 | 41 / 39.95 [26,52] | 100/200 |
| c | var | 1–31, 33–36, 38, 41, 42, 44, 46, 49, 50, 53, 55, 58, 65 | 32(13), 37, 39, 40, 43, 45, 47, 48, 51, 52, 54, 56, 57, 59–63 (11 each), 64(10), 66–73 | 74–96 | 50 / 45.95 [27,59] | 62/200 |
| d | vig | 1–36, 38–40, 42–45, 47–59, 61–63, 65, 66, 68 | 37, 41, 46, 60 (11 each), 64(10), 67(7), 69–73 | 74–96 | 34 / 42.55 [26,60] | 166/200 |
| d | beau | 1–31, 33, 35, 37, 39, 40, 42, 44, 45, 49–51, 53, 55, 58, 62, 63, 65, 71 | 32(13), 34, 36, 38, 41, 43, 46–48, 52, 54, 56, 57, 59–61 (11 each), 64(10), 66–70, 72, 73 | 74–96 | 47 / 42.10 [24,56] | 48/200 |
| d | var | 1–40, 42, 44–59, 62–66, 68, 71 | 41, 43, 60, 61 (11 each), 67(7), 69, 70, 72, 73 | 74–96 | 32 / 42.46 [25,59] | 180/200 |
| e-a | vig = var | 1–10, 35–45 | 11, 12, 30–34, 46–52 (1–7 checks) | 13–29, 53–96 | 75 / 73.63 [66,78] | 86/200 |
| e-a | beau | 1–10, 33–45 | 11, 12, 30–32, 46–52 | 13–29, 53–96 | 73 / 73.66 [67,77] | 141/200 |
| e-b | vig = beau | 1–7, 36–48 | 8(8), 9(6), 10(4), 11, 12, 30–35, 49–52 | 13–29, 53–96 | 76 / 73.56 [70,78] | 12/200 |
| e-b | var | 1–9, 37–49 | 10(4), 11, 12, 30–36, 50–52 | 13–29, 53–96 | 74 / 73.50 [70,77] | 103/200 |
| e-c | vig = beau | 1–10, 34, 35, 38–40, 42–44 | 11, 12, 30–33, 36(7), 37(8), 41(11), 45–52 | 13–29, 53–96 | 78 / 77.18 [69,85] | 94/200 |
| e-c | var | 1–6, 10, 35, 38, 40, 42, 44 | 7(10), 8(8), 9(6), 11, 12, 30–34, 36, 37, 39(10), 41(11), 43(10), 45–52 | 13–29, 53–96 | 84 / 83.13 [74,90] | 88/200 |

Some sign pairs give identical results, by an exact symmetry: a vig ≡ a var (K → −K),
c vig ≡ c beau (C → −C), e-a vig ≡ e-a var, e-c vig ≡ e-c beau. The results show these
identities, which is a sanity check. At every K4-solvable lag with 10–13 checks, 24–50% of
shuffled ciphertexts are solvable at the same lag (per-lag fractions in `result.json`).
None of these lags is unusual.

**Verdict per cell:** solvable as a family, because at least one lag fits in every
cell × sign. The listed lags are exactly impossible. No count exceeds the null. With 200
shuffles the smallest possible empirical p is 0.005, so p < 0.002 could not be shown in
any case. No observed count was at the top of its null, so no extended null was needed.

## K4 result, cell f

| quantity | value |
|---|---|
| configurations | 152,733,447 (18,849 routes × 8,103 tableau/key configs) |
| 24/24 matches | **0** (expected by chance 1.68 × 10⁻²⁶) |
| best partial | 9/24, in 12 configs (binomial expectation at ≥ 9: 21.7; at ≥ 10: 1.29) |
| best by route variant | base 9, inverse 9, reversed 9, inverse-reversed 8 |
| shuffle null (200) | best partial 9–12 in every shuffle (200/200 ≥ 9); configs at ≥ 9: mean 21.8, min 12, max 33 |

Verdict: **impossible** for this exhaustively enumerated finite set. The best partial is
at chance. Exploratory and not preregistered: K4 sits at the *low* end of the null. Only
1/200 shuffles has ≤ 12 configs at ≥ 9/24. The mean matches per config is 0.9122,
against 0.9251 for the shuffle mean and 24/26 = 0.9231 for chance; only 3/200 shuffles
are as low. This is a deficit, not an excess, and the prereg does not count it as
evidence.

## Cross-checks

- **Python, independent code** (`independent_check.py`, written from the prereg formulas,
  with per-component enumeration plus disjoint-set backtracking):
  - Cells a, b, c, e-a, e-b, e-c: all 1,728 K4 cells agree, and all 3,600 shuffle
    solvable-lag counts (18 cell × sign × 200 seeds) agree.
  - All 113 cell-d K4 witnesses verify.
- **Second Rust solver** (plain backtracking over Z26 with forward checking, `Solver` in
  `main.rs`):
  - K4: 2,016/2,016 cells agree (budget 2 × 10⁹).
  - K4 plus seeds 1–20: 42,271 cells agree, 0 disagree. Another 65 hard cells were
    undecided for the second solver at its 2 × 10⁷ budget and were not compared.
- The repo's ciphertext and anchors match the task facts (asserted at start-up).

## Readings and limitations (disclosed)

1. **Indicator offset.** The prereg fixes each relation with no additive constant. For a,
   b, d, e-a and e-b, any constant offset (the indicator position of a classical tableau)
   is absorbed by relabelling the free alphabet, so no generality is lost. For c and e-c
   (vig/beau) it is **not** absorbed, and only even offsets are absorbed for var. A
   Quagmire II tableau whose indicator is not under plaintext A was therefore **not
   tested**. It would widen the hypothesis, so it is left for a v3 file. The offset-0
   reading is the convention of `eliminate.rs` (`tableau.offset` vs `key_alphabet.index`).
2. **Cell e covers pair checks only, as preregistered.** "Impossible" is exact, because
   a subset of the necessary conditions already fails. "Solvable" means only that these
   pair checks pass. Anchors on the same residue chain that are further apart, linked
   through non-anchor plaintext, add constraints that were not used.
3. **Cells a–d are complete.** For ciphertext autokey every key at i ≥ L is a known
   ciphertext letter, and the plaintext outside the anchors and the primer are free. So the
   anchor equations are all the constraints, and "solvable" means a full configuration
   exists.
4. **Route variants.** The prereg says "each route, its inverse and its reversal". The repo
   generator also includes inverse-reversed (4,727 of 18,849). Results are given for each
   variant. The literal prereg subset (14,122 routes) has the same best, 9/24, and no full
   match.
5. **The identity permutation** is excluded by the repo generator. Under any substitution
   it is impossible anyway: ciphertext Q appears at anchor positions 25 and 26 with
   plaintext N and O, and with key = c_i the plaintext must be a function of c_i.
6. **Shuffle RNG:** `ChaCha8Rng::seed_from_u64(seed)` with `SliceRandom::shuffle` (rand
   0.9), seeds 1..200. The shuffled texts are in `shuffled_ciphertexts.json`.
7. **Process note.** A first scoring attempt used the plain Z26 backtracking solver. It
   was stopped because some shuffle cells needed more than 10⁷ nodes (several hours at
   budget). It is kept only as the second, cross-check solver. No result from the stopped
   runs is used. The machine was heavily loaded (load average about 250), so wall times in
   the logs are not CPU times.

## Repo issues noticed

No bug was found that could wrongly eliminate a configuration in the code this cell
touches (`eliminate.rs` autokey functions and tableau conventions,
`route_elimination::registered_routes`). F15's ciphertext-autokey result is consistent
with cells a–c. Its standard-tableau configs, and its Quagmire I configs with the key
read in the standard alphabet, are special cases of a and b, which are impossible at
every lag 1–52, as F15 found. Its Quagmire II configs with key=ct are special cases of c
(offset 0). Here c is solvable at a few lags in 37–52, which does not conflict with F15's
zero survivors among 37 registered alphabets. One minor point: `route_elimination::consistent` indexes
arrays of size 26 × 48 with only a `debug_assert!(period <= 48)`. In release builds a
period above 48 would panic rather than misreport, so this is not a correctness risk.

## Files

`h1004/` (Rust wrapper crate: `src/main.rs`, `src/crt.rs`) · `run_all.sh` ·
`commands.txt` · `control.json/.log` · `autokey.json/.log` · `selfkey.json/.log` ·
`crosscheck.json/.log`, `crosscheck_k4only.json` · `shuffled_ciphertexts.json` ·
`independent_check.py/.json` · `make_result.py` · `result.json`.
