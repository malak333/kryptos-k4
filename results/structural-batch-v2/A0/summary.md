# A0: Independent audit (structural-batch-v2)

Run 2026-12-28. Uses only the public ciphertext and the 24 public anchor letters.
No leaked, archive-discovered or claimed plaintext was read or used. The preregistration is
unchanged (SHA-256 `d563c1f8…52a5b` matches `preregistration.sha256`). This is an audit and
claims no solution.

All derivations are fresh Python (`audit.py`, `q3_vig_extension.py`). They do not import the
repo crate or `k4lib`. The repo's own functions were run once afterwards, only as a
cross-check (`repo_crosscheck/`).

## Verdicts

| Item | Verdict |
| --- | --- |
| Ciphertext and anchors vs `src/data.rs` | Confirmed: 97 letters A–Z. The anchors are EAST 21–24 (FLRV), NORTHEAST 25–33 (QQPRNGKSS), BERLIN 63–68 (NYPVTT), CLOCK 69–73 (MZFPK), all zero-based. Each ciphertext field equals its slice of K4. |
| Ciphertext vs `sources/archives/*.md` | Partly checkable. All 30 snapshots are "quote-free": none contains the ciphertext or even a 12-letter substring of it. What they do state matches: 97 characters; the clue words EAST, NORTHEAST, BERLIN, CLOCK; `W` at one-based 21, 37, 49, 59, 75; `DIAWINFBN` at one-based 56–64; the lag-4 +5 relation in that window (all five differences are 5). The letters themselves cannot be checked against an archived copy. |
| F15 structural facts | Confirmed. The anchors need three `E` and K4 has two. Self-encryption at one-based 33 (S) and 74 (K). The only repeated (pt, ct) pair is R→P at 28 and 66 (Bean). |
| General periodic substitution, 1–96 | **Discrepancy.** It is impossible at 1–7, 9, 10, 14, 15, 17, 21, 25, 34, 42, 43, 45 **and 50**. `negative-results.md:149-150` and F15 (`src/findings.rs:184`) omit 50 because `run_elimination` calls `structural_facts(48)` (`src/eliminate.rs:1137`). At period 50, one-based 22 (E→F) and 72 (O→F) share a column. Periods 49, 51 and 52 are solvable. At 53 and above, no two anchors share a column, so nothing can be tested. |
| Quagmire I, any alphabet, 1–26 | Confirmed for each of the three signs, computed separately: impossible at 1–12, 14, 15, 17, 18, 20–22, 25. Solvable at 13, 16, 19, 23, 24, 26, each with an explicit alphabet and key re-verified by encryption. |
| Quagmire II, any alphabet, 1–26 | Confirmed for all three signs: impossible at 1–15, 17, 18, 21, 22, 25. Solvable at 16, 19, 20, 23, 24, 26 (witnesses verified). |
| Quagmire I/II, 27–96 (beyond the claims) | I: also impossible at 34, 36, 37, 40, 42–45, 50. II: also impossible at 34–36, 41–45, 50. All other periods are solvable. The repo's own `search_quagmire` and union-find give identical lists. |
| Quagmire III Vigenère, period-24 proof | Confirmed. One-based 74 (K→K) and 26 (N→Q) both sit in column 1 mod 24. Under one shared alphabet with c = p ± k, K→K forces k = 0, and k = 0 cannot send N to Q. The general periodic test passes at 24, so this rule is what decides the cell. |
| `cargo test --locked` | Passed: 77 lib tests and 46 CLI end-to-end tests, 0 failed. |
| Code review (4 files) | No error found that could wrongly eliminate a correct configuration. Nits are listed below. |
| Quagmire III Beaufort, Quagmire IV | Not re-derived; outside A0's list. |

## New results (exact)

1. **Period 50 is missing from the general-substitution list.** The complete list for 1–96 is
   1–7, 9, 10, 14, 15, 17, 21, 25, 34, 42, 43, 45, 50.
2. **Quagmire III Vigenère (and variant Beaufort) needs no search at any period 1–26.** At
   every period from 1 to 26, a non-self-encrypting anchor shares a column with one-based 33
   (S→S) or 74 (K→K). That column's key must be 0, which is a contradiction. The witness pair
   for every period is in `audit_python.json` and `q3_vig_extension.json`. For example, at 12
   the pair is 33 / 69 (N→T), and at 26 it is 74 / 22 (E→F). The 20-billion-node F21 run was
   avoidable at every period, not only at 24.
3. **The same family over periods 1–96** is impossible at 1–26, 31–40 and 42–52. It is
   solvable at 27–30, 41 and 53–96, with witness alphabets at 30 and 41. Periods 27–29 and 53+
   are untestable, because no two anchors share a column.
4. **The completion step never decides a K4 cell.** For Quagmire I and II at every period
   1–96, each impossible cell is already decided by the difference constraints (contradiction,
   or two letters forced to one position). Packing the components never decides one. This
   matches F22's remark that the union-find test lost nothing, and extends it to 96.

## Planted controls

| Checker | Planted true configuration accepted | Random configurations rejected |
| --- | --- | --- |
| General periodic substitution (random alphabet per column, period 1–96) | 300/300 | 200/200 random ciphertexts at periods 1, 3 and 5; 123/200 at 8; 68/200 at 13; 5/200 at 26 |
| Quagmire I and II, each of the three signs (random alphabet, random key, period 1–26) | 300/300 for each of the 6 cells | 200/200 at periods 1, 3, 5 and 8; about 157/200 at 13; 5/200 at 26 |
| Q-III Vigenère self-encryption rule | never fires on 300 planted Q-III Vigenère encryptions | — |
| Q-III Vigenère search, periods 30 and 41 | 200/200 (0 undecided) | 144/200 random ciphertexts at period 41 (6 undecided at 2e5 nodes) |

Rejection is low at large periods because those periods give few checks. That is the limit of
the anchors, not a fault in the checkers.

## Ciphertext-shuffle null (context only; A0 registers no count test)

Python `random.Random(seed).shuffle`, seeds 1–200. The table gives the number of shuffles that
can still be fitted. At K4's solvable Quagmire periods these counts match the repo's
2,000-shuffle rates:

| Cell | 200-shuffle count here | Repo rate (2,000 shuffles) |
| --- | --- | --- |
| Q-I period 13 | 43/200 (21.5%) | 21.5% |
| Q-I period 19 | 3/200 (1.5%) | 1.5% |
| Q-II period 19 | 7/200 (3.5%) | 2.1% (within binomial noise) |

The full per-period counts are in `audit_python.json`. The general test fails for every
shuffle at period 43. One-based 22 and 65 both carry plaintext E and sit in one column, so any
ciphertext with different letters there fails.

## Code review: `eliminate.rs`, `quagmire_search.rs`, `route_elimination.rs`, `key_language.rs`

I checked each item for errors that would wrongly eliminate a correct configuration. **None
was found.**

- **Signs** (`eliminate.rs` `Sign::key`/`plain`). These are correct for c = p + k, c = k − p
  and c = p − k, and the round-trip test covers them.
- **Union-find offset math** (`eliminate.rs:597-649`). Path compression, the merge offset
  `off_column + known − off_letter` and the collision test are correct. Because a reflected
  alphabet absorbs the sign, one check serves all three signs. My separate per-sign
  derivation agrees.
- **Exact search propagation** (`quagmire_search.rs:108-157`).
  - The rules k = b ∓ a, a = ±(k − b) and b = k ∓ a are correct for both signs.
  - The self-encryption rule (line 114) fires only for Quagmire III with the Vigenère sign,
    where b == a.
  - The key-0 rule (line 125) applies only when both terms are on one shared alphabet.
  - Dropping single-anchor columns (line 266) is sound, because their key is free.
  - The translation-symmetry fixes (lines 306-316) are sound. For Quagmire IV, A and C can be
    fixed independently because the key absorbs u − t (or u + t for Beaufort).
- **Plaintext autokey chain** (`eliminate.rs:806-850`). Forward and backward propagation are
  correct, and no check falls in the primer region. key=pt and key=ct are both read through
  the chosen key alphabet, consistently in the autokey, running-key and key-language code.
- **Gromark** (`eliminate.rs:857-907`). k[i] = k[i−L] + k[i−L+1] runs across the gap from
  position 21, and the derived key is compared at 63–73. The mod-10 digit check is applied to
  the first run only, which is correct because derived keys are already ≤ 9.
- **Columnar and route conventions** (`eliminate.rs:912`, `route_elimination.rs:204-218`).
  "Output j takes input order[j]", and the key is read at the input position for
  substitute-then-transpose and at the output position for transpose-then-substitute. Both
  are correct, and the column-order convention is moot because every permutation is
  enumerated.

Nits and coverage limits (none of them a false elimination):

1. `src/eliminate.rs:1137`: `structural_facts(48)` is the cause of the missing period 50, and
   the docs and F15 present the list as if it were complete.
2. `src/eliminate.rs:1509`: the Bean doc comment sits above the wrong test
   (`planted_quagmire_with_scrambled_alphabet…`), not above `bean_equality_holds_in_the_data`
   (line 1594).
3. `src/route_elimination.rs:224-226`: the fixed `26*48` arrays are guarded only by
   `debug_assert!`. A period above 48 in a release build would panic with an out-of-bounds
   index, not give a silent wrong answer.
4. `src/route_elimination.rs:160-174`: the four route variants are the route, its inverse, its
   reversal and the reversal of its inverse. The inverse of the reversal (read the plaintext
   backwards, then the inverse route) is not included. H10-04(f) asks only for "each route,
   its inverse and its reversal", so this is a coverage note.
5. `src/key_language.rs:137-150`: the English threshold (0.1% quantile) comes from the held-out
   half of the same corpus the model was trained on. English from a different author or
   period would score lower on average, so the real false-rejection rate of the F17 "any
   English" elimination may exceed the nominal 0.1% per tableau. This is a statistical
   elimination, not an exact one. I could not quantify it, because no second English prose
   corpus is in the repo and network access is not allowed.
6. Ragged grids (97 is prime) make K3-style "rotation" ambiguous. The repo uses one reading
   (missing cells are skipped). This is a coverage limit for F18.

## Files

- `audit.py`, `audit_python.json`: the fresh audit and its full output (per-period
  status, stage, witnesses, shuffle counts, controls).
- `q3_vig_extension.py`, `q3_vig_extension.json`, `q3_vig_control.txt`: the Quagmire III
  Vigenère check over periods 1–96, with its control.
- `repo_crosscheck/` (`src/main.rs`, `crosscheck_output.txt`): the repo functions over periods
  the repo never ran. They agree with every list above.
- `cargo_test.log`, `commands.txt`.
