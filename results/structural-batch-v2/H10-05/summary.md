# H10-05: two-square and four-square with two different squares

Preregistration: `experiments/structural-batch-v2/preregistration.md`. Its SHA-256 (d563c1f8…a52a5b) was re-checked before scoring and still matches. Only the ciphertext and the 24 public anchor letters are used.

## Verdict

| Family | G0 | G1 | R00 | R01 | R10 | R11 | R′ (all four) |
|---|---|---|---|---|---|---|---|
| Four-square, standard plaintext squares (I/J merged) | impossible | impossible | impossible | impossible | impossible | impossible | impossible |
| Four-square, standard plaintext squares (Q omitted) | impossible | impossible | impossible | impossible | impossible | impossible | impossible |
| Four-square, all four squares free | **solvable** | impossible | **solvable** | **solvable** | **solvable** | impossible | same as R |
| Two-square, all 8 readings (V/H × nat/rev × T/S) | impossible | impossible | impossible | impossible | impossible | impossible | impossible |

- G0 and G1 are global alignments: pairs start at even or odd positions.
- Rab gives each run its own alignment: parity a for run 1 and parity b for run 2, so nulls can sit between the runs.
- R′ is the same as R, except that a partner on the gap side of a run is a free letter.

Every "impossible" verdict comes from an exhaustive search, and each one is backed by a short hand proof (below) that `verify_proofs.py` re-checks independently. Every "solvable" verdict has a witness: four complete 25-letter squares. A separate encryption routine checked each witness on every digraph of the constrained text. No cell is undecided.

The necessary condition passes in both alignments. Under G0, first-of-pair positions hold 24 distinct letters (F and M are missing) and second-of-pair positions hold 21 (C, E, V, W, Y missing). G1 is the mirror image.

## Exact arguments

1. **Two-square lemma (every convention).**
   - Each ciphertext letter of a non-degenerate digraph sits in the same square as one plaintext letter. It shares that letter's row (or column) and the other letter's column (or row).
   - So it equals that plaintext letter only if both letters fall in one line. That is the degenerate case, whose output is (a,b) or (b,a).
   - In the "nat" readings, x ≠ a and y ≠ b. In the "rev" readings, x ≠ b and y ≠ a.
   - A brute-force check over 600,000 generic digraphs found 0 violations.
   - Run 1 has a killing digraph in each parity:
     - parity 0: (32,33) ST→SS, for both orderings;
     - parity 1, nat: (31,32) AS→KS;
     - parity 1, rev: (27,28) RT→PR.
   - Each of these breaks the lemma, and its ciphertext is neither ST/TS, AS/SA nor RT/TR.
   - So every two-square is impossible from run 1 alone, whatever happens outside run 1. That includes nulls anywhere else and any letter omitted from either square.
2. **Four-square with standard plaintext squares.** Two anchor digraphs demand different letters in one cell of C1, inside run 1, in both parities:
   - I/J merged, parity 0: TN→VQ and TH→RN both use C1 cell (3,2).
   - I/J merged and Q omitted, parity 1: ST→RV and RT→PR both use C1 cell (3,3).
   - Q omitted, parity 0: TN→VQ and ST→SS both use C1 cell (3,3).
3. **Four-square with all squares free, both runs at parity 1 (G1, R11).**
   - In C2, V comes from both ST→RV (23,24) and RL→PV (65,66). That forces row₂(T) = row₂(L) and col₁(S) = col₁(R).
   - Then RT→PR (27,28) needs R in C2 cell (row₂(T), col₁(R)), the cell that already holds V.
   - An exhaustive check of all 360,000 placements of S, R, T, L found none consistent.

Single-run verdicts are in `single_run.json`.
- Run 1 alone kills every two-square reading and both standard four-square readings.
- Run 2 alone kills the standard I/J four-square only at parity 0, and never the Q-omitted one.
- The free four-square is solvable from either run alone.

## Planted control (passed)

For each of the 11 families and 6 alignments (G0, G1 and the four R readings), 20 random texts were made: random squares and random plaintext, enciphered (per-run texts carry random nulls in the gap). That is 1,320 texts.
- **Planted texts:** all 1,320/1,320 were accepted at the anchor level.
- **Full witnesses, bijective readings:** found for every planted text (840/840).
- **Full witnesses, mixed readings (nat-S, rev-T):** 345/480. The random completion is only a heuristic there and sometimes fails to make every non-anchor digraph decryptable. This does not matter for K4, which fails those readings at the anchor level already.
- **Random configurations:** 66,000/66,000 random key configurations were rejected on the planted texts.
- **Uniformly random 97-letter texts carrying the planted anchors:**
  - standard four-square: impossible 240/240;
  - two-square: impossible 957/960;
  - free four-square: about 29% impossible.

## Shuffle null (seeds 1..200, `random.Random(seed).shuffle`, anchors at the same positions)

H10-05 does not ask for counts. As context, the verdict of each cell was recorded over 200 shuffles, with a budget of 5,000 nodes per null cell.
- **Standard four-square:** impossible in 200/200 shuffles in every reading.
- **Two-square:** impossible in at least 199/200 in every reading; the rest are budget-undecided or, in R01, one solvable.
- **Free four-square:** impossible in 40/200 (G0), 70/200 (G1), 38/200 (R00), 44/200 (R01), 49/200 (R10) and 67/200 (R11), with 7–20 undecided per reading. The R′ readings of this family were not run in the null, to save time.

So the eliminations of two-square and of the standard four-square are what any text with these anchor letters would give. They are real eliminations, because planted true encryptions always survive, but they are not unusual for K4. The G1 impossibility of the free four-square happens in about 35% of shuffles.

## Readings disclosed

- **Pairs.** Pairs are adjacent ciphertext letters. Each run has one partial pair. Its non-anchor plaintext letter is unknown and its partner ciphertext letter is known; in R′, a gap-side partner is free.
- **Unpaired end letter.** The one unpaired end letter (position 96 in G0, position 0 in G1) is unconstrained.
- **Gap in the R readings.** In the R readings, the gap 34–62 is unconstrained.
- **"Standard" plaintext square.** This means the row-wise alphabetical 5 × 5 square, with J merged into I, or with Q omitted.
- **Four-square layout.** Four-square uses the usual layout: ct1 = C1[row(a in P1)][col(b in P2)] and ct2 = C2[row(b)][col(a)].
- **Two-square orientations.** Both vertical (columns shared) and horizontal (rows shared) are scored. Each has two orderings of the output and two same-line rules (transparent or swapped), so all four combinations are scored. Only nat-T and rev-S are bijections. In those two, each square must also contain the ciphertext letters assigned to it across the whole constrained text, and it omits exactly one letter.
- **Symmetry breaking.** The search treats row and column labels that are not yet used in a free family as interchangeable. This is exact, because the cipher rule never refers to the absolute index of a free family.

## Caveats

- **Same-line rule.** A Playfair-style "shift right/down" rule for letters on one line was not registered and is not scored. Lemma 1 still covers the generic digraphs that do the killing.
- **Starting squares.** Keyword-mixed plaintext squares are covered only by the "all four free" four-square cell. That cell is solvable under G0, R00, R01 and R10, so it is not eliminated.
- **Witnesses.** A solvable witness is just one arbitrary fitting set of squares. Its decryption is gibberish outside the anchors, so it is not evidence for the method.
- **Bug found by the control and fixed.** In the first version of the solver, the second plaintext letter's cell options were computed before the cell of an unknown first plaintext letter was reserved, which could hide valid choices for partial pairs. The planted control caught this, because planted two-square texts were wrongly rejected. All results here come from the fixed solver, and the hand proofs above do not depend on partial pairs.
- **Null budget.** The null uses a 5,000-node budget per cell, so some shuffles are undecided (counts above).

## Files

`squares.py` (solver, witness completion, independent encoder), `run_all.py` (K4, control, null), `verify_proofs.py`, `single_run.py`, `make_result.py`, `cells_k4.json`, `control.json`, `null.json`, `verify_proofs.json`, `single_run.json`, `result.json`, `commands.txt`, `run_all.log`.
