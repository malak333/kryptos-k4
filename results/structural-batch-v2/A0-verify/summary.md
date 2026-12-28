# A0 adversarial verification

Verifier for the A0 audit in `results/structural-batch-v2/A0/`. I wrote my own code from the
preregistration text before reading the analyst's code: a Rust crate in `verifier/` with no repo
dependency, plus two stdlib Python scripts in `scripts/`. Only the 24 public anchors are used.

## Method

- **General periodic substitution:** the anchors in each column must form a partial bijection.
- **Quagmire I, II and III (Vigenere and variant):** an exact letter-assignment DFS with
  propagation and the translation symmetry fixed. Every solvable cell is completed to a full
  alphabet and key and re-checked by forward encryption, which is asserted.
- **Quagmire III, second solver:** branches on column keys, checks the difference constraints
  with a weighted union-find, and packs the components exactly at the leaf. The search uses unit
  symmetry, so the first free key is one of 1, 2 or 13.
- **Quagmire I/II, union-find stage alone:** a Python script, used to test the analyst's claim
  that packing never decides a cell.

## Controls

- **Planted configurations:** 300 of 300 were accepted for general periodic substitution
  (periods 1-96) and for each of Quagmire I and II under each of the three signs, at both periods
  1-26 and periods 27-96. Each plant used a random alphabet and key, with the real anchor words
  placed in random plaintext.
- **Quagmire III Vigenere:** the letter DFS accepted 599 of 600 plants and left 1 undecided. The
  key-branching solver accepted 300 of 300 at a budget of 2e7, and 288 of 300 at 1e5 with 12
  undecided. No planted configuration was ever rejected.
- **Random ciphertexts:** at period 3, every checker rejected 200 of 200. At period 1 the same
  holds, except that the letter DFS left 2 Quagmire III ciphertexts undecided; the key-branching
  solver rejected all 200. Rejection falls toward 3% at period 26-30.
  See `planted_dfs_300.txt` and `q3k_planted_b1e5.jsonl`.

## Results on K4 (all exact, none undecided)

| Cell | Impossible | Agrees with analyst |
| --- | --- | --- |
| General periodic substitution, 1-96 | 1-7, 9, 10, 14, 15, 17, 21, 25, 34, 42, 43, 45, 50 (untestable 27-29, 53-96) | yes |
| Quagmire I, Vigenere, Beaufort and variant, separately | 1-12, 14, 15, 17, 18, 20-22, 25, 34, 36, 37, 40, 42-45, 50 | yes |
| Quagmire II, three signs | 1-15, 17, 18, 21, 22, 25, 34-36, 41-45, 50 | yes |
| Quagmire III Vigenere / variant, 1-96 | 1-26, 31-40, 42-52; solvable 27-30, 41, 53-96 | yes |

- **Witnesses:** the analyst's Quagmire III alphabets at periods 30 and 41 re-verify under my own
  code.
- **Quagmire I/II decision stage:** union-find alone gives exactly the exact lists for all six
  family-sign cells over periods 1-96. Packing never decides a cell, as the analyst claims.
- **Structural facts:**
  - The anchors need three E and K4 has two.
  - Letters encrypt to themselves at one-based 33 (S) and 74 (K).
  - The only repeated pair is R->P at 28 and 66.
  - Period 24: zero-based 73 (K->K) and 25 (N->Q) are both in column 1.
  - Period 50: one-based 22 (E->F) and 72 (O->F) share a column.
- **Ciphertext checks:** the ciphertext equals `K4_CIPHERTEXT`. No archive snapshot contains it.
  The longest K4 substring found in any archive is DIAWINFBN, which appears in
  kryptosbot-findings at one-based 56-64. The W positions are 21, 37, 49, 59 and 75.
- **`cargo test --locked`:** 77 lib tests and 46 cli_e2e tests pass. I ran it with
  `CARGO_TARGET_DIR` set to this directory.

## A finding the analyst stated only in part

The self-encryption rule decides **every** impossible Quagmire III Vigenere/variant cell in
periods 1-96, not only those in 1-26. The rule is that a column holding S->S (one-based 33) or
K->K (74) must have key 0. The second solver rejects all 47 such cells at its root node.

The analyst attributes 34, 42, 43, 45 and 50 to the general test, which also fires there. Both
attributions are exact.

The solvable set is exactly the complement of the periods where the rule fires. Period 41 is
solvable because 74 - 33 = 41 puts the two self-encryptions in one column, with no other anchor
in it.

## Discrepancies confirmed

- **Period 50 is missing from the published list.** F15 (`src/findings.rs:184`) and
  `docs/negative-results.md` list the general periodic impossible periods without saying that the
  run stops at 48 (`src/eliminate.rs:1137`, `structural_facts(48)`). Period 50 is also impossible.
- **Misplaced doc comment (nit).** The Bean doc comment at `src/eliminate.rs:1508-1509` is
  attached to the wrong test.
- **Release-build panic (nit).** In `src/route_elimination.rs`, `consistent()` uses fixed
  `26*48` arrays guarded only by `debug_assert!`. A period above 48 in a release build would
  panic on an index out of bounds rather than return a wrong verdict.
- **Missing route variant (coverage).** `inverse(reverse(route))` is not generated; only
  `reverse(inverse(route))` is. The two differ in general.

## Reviewed for false eliminations, none found

I checked the following against the conventions:

- `quagmire_search.rs`: the self-encryption and key-0 rules, the translation fixing for I, II,
  III and IV, and leaf verification.
- `eliminate.rs`: the union-find path compression and offsets, and the sign absorption by
  reflection for Quagmire I/II.
- `periodic_substitution_consistent`.

I did not audit `key_language.rs` statistically (not checked).

## Shuffle null (context only; A0 registers no count test)

The null uses 200 seeds and a splitmix64 Fisher-Yates shuffle. That differs from the analyst's
Python RNG, so the counts differ by noise. Shuffles that still fit, out of 200:

- **Quagmire I:** 41 at period 13, 87 at 16, 3 at 19, 120 at 23, 162 at 24 and 193 at 26.
  The analyst reports 43, 88, 3, 117, 172 and 195.
- **Quagmire II:** 116 at 16, 3 at 19, 50 at 20, 127 at 23, 160 at 24 and 193 at 26. The
  analyst reports 120, 7, 70, 132, 173 and 195. The two runs agree within noise, though the
  analyst's 70 at period 20 against my 50 is a large gap.
- **General periodic, period 43:** 0 of 200 shuffles fit. At this period E (one-based 22) and E
  (65) share a column, and so do N (26) and N (69).
- **Quagmire III Vigenere:** the null was run at a budget of 1e5 nodes. Its undecided counts
  are given in `null_q3vig.jsonl`.
