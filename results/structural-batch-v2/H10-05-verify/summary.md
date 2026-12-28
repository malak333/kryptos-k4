# H10-05 adversarial verification

Verifier for the analyst result in `../H10-05/`. I wrote my own implementation from the preregistration text before reading the analyst's code: `fs.py`, `ts.py`, `run_verify.py`, `run_ts.py` and `control_soundness.py`. It uses the Python 3 standard library only. The commands are in `commands.txt`.

## Verdict: confirmed, with small corrections

Every K4 verdict matches cell by cell.

- **Necessary condition.** Confirmed. Under G0 the first-of-pair letters number 24 (F and M missing) and the second-of-pair letters number 21 (C, E, V, W, Y missing). G1 is the mirror image.
- **Four-square with standard plaintext squares (I/J merged and Q omitted).** Impossible in every reading. This is exact and comes from run 1 alone. The collisions are exactly the ones the analyst listed.
  - I/J p0: C1(3,2), TN->VQ against TH->RN.
  - p1 (both conventions): C1(3,3), ST->RV against RT->PR.
  - Q-omitted p0: C1(3,3), TN->VQ against ST->SS.
- **Four-square with all four squares free.**
  - Impossible under G1, R11 and R11'. My union-find reaches the contradiction at the root: V and R land in the same C2 cell. A second derivation gives the same result: RL->PV and RT->PR force col_P2(T) = col_P2(L), and the two V digraphs force row_P2(T) = row_P2(L).
  - Solvable under G0, R00, R01, R10 and their R' forms. My solver's witnesses pass a decryption check. The analyst's witnesses also pass my encoder. Their G0 witness decrypts to EASTNORTHEAST and BERLINCLOCK at the anchors and to gibberish elsewhere.
- **Two-square.** Impossible in every reading and every rule. I checked this two ways:
  - the lemma, brute-forced on 160,000 digraphs with 0 violations;
  - an exact two-square solver that branches on whether each digraph is degenerate.
  The killing digraphs are the same as the analyst's.

## Controls

- **Two-square.** 480 planted texts (V and H, 4 rules, 6 alignments): 480 solvable, all with verified witnesses. Random texts: 478/480 impossible.
- **Standard four-square.** All 240 planted texts accepted. All 2,400 random key pairs rejected. All 240 random texts impossible.
- **Free four-square.**
  - 119/120 planted texts solvable with verified witnesses; 1 undecided at the budget.
  - Separate soundness test: 480 planted texts, 0 impossible, 2 undecided at 3e6 nodes.
  - Random texts: about 42% impossible.

## Null (seeds 1..200, `random.Random(seed).shuffle`)

- **Standard four-square.** 200/200 impossible.
- **Free four-square.** All 200 shuffles were decided in every reading. Impossible counts:

  | G0 | G1 | R00 | R01 | R10 | R11 |
  |---|---|---|---|---|---|
  | 60 | 77 | 58 | 53 | 69 | 74 |

  The solvable counts are identical to the analyst's, so all of the analyst's 5,000-node "undecided" shuffles are in fact impossible. I also ran the R' readings, which the analyst skipped: 55, 53, 62 and 71 impossible.
- **Two-square.** 200/200 impossible everywhere except one solvable shuffle (seed 126) in R01 and R01', for both rev-T and rev-S.

## Corrections and notes

1. **Mislabelled "undecided" in the analyst's null.** For R01 rev-T, the analyst's single undecided shuffle (seed 126) is not a budget-undecided case. Their solver found anchor-consistent squares, then the completion heuristic failed: ciphertext digraph 12,13 ES had no preimage. My exact solver finds it solvable at the anchor level.

   This also contradicts the analyst's caveat that membership is applied only in the bijective readings. In `decide`, `verify_witness` checks the decryptability of every member pair for the mixed readings too. So for those readings "solvable" needs a full decryptable completion, and "undecided" includes completion failures. The K4 verdicts are not affected.
2. **Vertical and horizontal two-square are the same family.** With free squares, the horizontal two-square equals the vertical one on transposed squares. The 8 two-square readings therefore collapse to 4, and the V and H results match.
3. **A Playfair-style shift rule would not change the result.** This rule is not registered, so this is not a widened verdict. The killing digraphs also rule out the shift rule when its output order matches the corner order (nat gives (a',b'), rev gives (b',a')), because a shifted letter is never the original letter.
4. **Minor wording points.**
   - The "the two squares different" condition in the standard four-square claim is not needed: the proof holds for any C1 and C2.
   - The analyst's "about 29%" random-text impossibility figure for the free four-square uses a 5,000-node budget. With the budget lifted it is about 40%.
5. **No repo bug found.** I did not edit any repo files.
