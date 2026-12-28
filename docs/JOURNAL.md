# Journal

Short dated entries, newest first. One entry per meaningful change in
direction or result. Record what was tried, the outcome, and what it rules out.
Routine runs that repeat an earlier result do not get an entry.

The earlier long-form log (96 entries, 2026-05-20 through 2026-06-01) is
`experiments/PROGRESS_LOG.md` at git tag `pre-slimdown`.

## 2026-12-28: Structural batch v2 (F24)

- Preregistered an audit (A0) and six structural hypotheses (H10-01 to
  H10-06) in `experiments/structural-batch-v2/`, frozen by SHA-256 before
  scoring. Each was scored with planted controls, then re-implemented by an
  independent verifier. Results are in `results/structural-batch-v2/`.
- Audit: no false-elimination bug. Periodic substitution is also impossible
  at period 50, missed because `eliminate` checked only to 48; it now checks
  to 96.
- New exact eliminations: Gromark with any mixed alphabet, ciphertext
  autokey with any alphabet, two-square, and four-square with standard
  plaintext squares. Recurrence keys of order 1–7 on registered tableaux are
  dead except one cell at chance.
- Most period eliminations assume one key phase across the two anchor runs.
  With an unknown shift, they hold only up to about period 12. The F19
  period-19 survivor is one alignment of the runs.
- Nothing is evidence for a method. The preregistered threshold could not be
  reached with 200 shuffles; a v3 should use at least 1,000 and name the RNG.

## 2026-12-27: Key-source batch v1 (F23)

- Preregistered 22 specific hypotheses (H9-01 to H9-22) in
  `experiments/key-source-batch/`. Five agents each proposed from one angle
  without looking at anchor fits, and a critic removed overlaps with F15–F22.
  The file was committed before scoring.
- Scored the 18 that need no download first. Every control recovered a planted key
  at 24/24, and every independent verifier confirmed its group. No
  configuration reproduces the anchors, and every best partial is at chance.
  Results are in `results/key-source-batch-v1/`.
- Deviation: the H9-22 inscription wording was checked on cia.gov after
  scoring, not before. It matches the registered letters, so the result is
  unchanged (addendum in the preregistration).
- After the owner approved the downloads, pinned the corpora by SHA-256
  (`008b465`) and scored H9-18, H9-20 and H9-21. All negative: 27 routes
  combined with the v1 running-key corpora (best 11/24, 0.24 expected), German
  prose (0 of 8,103 tableaux compatible), and acrostic keys (best 7/24).
- Open: H9-19. Its registered *Neues Deutschland* facsimile on ZEFYS needs a
  login.

## 2026-11-05: Every Quagmire cell decided (F22)

- The last undecided cell, Quagmire III Vigenère period 24, has a one-line
  proof the search had not encoded: `K`→`K` and `N`→`Q` share a column, and
  self-encryption under one alphabet forces key 0. With that rule the cell
  takes one node instead of more than 20 billion.
- Extended the exact search to Quagmire I and II. Every period that passes
  the F19 union-find test is genuinely solvable, so that necessary test lost
  nothing at K4. All Quagmire I–IV cells up to period 26 are decided.
  Archive `anchor-elimination-v6` replaces v5.
- Checked Paradigm's K4 page: it verifies full 97-letter submissions against
  a commitment of Sanborn's plaintext, and its hint shows only the two known
  anchors. No new letters, so nothing to rerun.

## 2026-11-05: Quagmire III retry at 2 billion nodes

- Re-ran the exact search with a 2-billion-node budget per period. Four of
  the five undecided Quagmire III cells are now impossible: Vigenère 19 and
  23, Beaufort 16 and 24. Only Vigenère period 24 stays undecided, even at 20 billion nodes. Archive
  `anchor-elimination-v5` replaces v4 (F21).

## 2026-11-05: Exact Quagmire III/IV search (phase 8)

- Added an exact depth-first search for Quagmire III and IV with arbitrary
  alphabets. Quagmire III with Vigenère is impossible at every period to 26
  except three undecided ones. Quagmire IV is fully decided: solvable at 8,
  13, 16, 19, 20, 23, 24, and 26, impossible elsewhere (F21).

## 2026-11-04: Route transpositions (phase 6)

- Added the route family to `eliminate`: 18,849 route permutations (ten grid
  routes at widths 2–48, K3-style double rotations, inverses, reversals).
  With a periodic tableau key: chance-level survivors only. With any alphabet
  per key column: no excess over a ciphertext-shuffle null (F18).
- Exact any-alphabet test for Quagmire I and II (weighted union-find): ruled
  out at every period to 12 and most to 26; period 19 is the weakest gap,
  p = 0.049 post hoc (F19).
- Added `eliminate --wordlist`: every Webster's Second and proper-name keyword
  alphabet as Quagmire I–III. No survivor at periods 1–25 (F20).
- Wrote `docs/conclusions.md`: what the anchors rule out, what stays open
  (methods with more free key values than 24 letters can test), and what
  would move K4 forward.

## 2026-11-04: Running keys (phase 5)

- Preregistered a running-key corpus before scoring: K1–K3 plaintext and
  ciphertext, tableau rows, and Carter Vol. I, forward and reversed. 10.2
  million configurations, no full match, best 9/24 at chance level (F16).
- Added `key-language`: no registered tableau implies an English-looking key
  at the anchors (1 compatible of 8,103; 1.13 expected by chance). A running
  key from any English text is eliminated for the registered alphabets (F17).

## 2026-11-04: Anchor elimination (phase 4)

- Added `eliminate`: each configuration gets the anchor checks a correct
  configuration must pass, with a chance probability per check. 15.5 million
  configurations. Zero survivors for Gronsfeld, ciphertext autokey, Gromark
  (lag 2–12), and keyed columnar width 2–8 plus periodic tableau. Periodic
  Quagmire I–IV and plaintext autokey leave only chance-level survivors (at
  most 1 and 3 checks).
- From the anchors alone: no pure transposition (needs three `E`, K4 has
  two), no Porta (two self-encryptions), no periodic substitution with any
  alphabet at periods 1–7, 9, 10, 14, 15, 17, 21, 25.
- Added `running-key --corpus FILE`. Not yet run on a real corpus.

## 2026-11-04: Slim-down phases 2 and 3

- Cut the CLI from about 100 commands to 19 and the source from about 45k lines
  to 7k. Removed every lane, observation, source-review, and evidence-gate
  command, plus the held-out key control and key-run summarizer. Five claim
  verifiers became one `verify-claim`. Release check now covers only no CI,
  claim-archive boundaries, and no leaked-plaintext markers.
- Replaced the progress log, stopped-lanes file, evidence summary, and three
  architecture/method docs with `README.md`, `docs/negative-results.md`, this
  journal, and `docs/research-plan.md`. Removed the per-lane preregistration
  and prediction files; the results archives hold the copies that were scored.
  Removed the continuous batch-loop scripts.

## 2026-11-03: Slim-down phase 1

- Pruned 60 duplicate or escalating-variant lanes (86 down to 26) and their 14
  archives. The surviving 26 archives are now tracked in git.
- Selection caveat: the lowest raw p of the phase (`p=0.0436`, terminal
  residue balance; corrected `p=1.0000`) was a pruned variant.
- Checked periodic Vigenère, Beaufort, and variant Beaufort in the standard and
  Kryptos alphabets against the anchors: inconsistent at every period 1 to 26.

## 2026-05-20 to 2026-06-01: Source-grounded tooling and independent lanes

- Built the source registry, anchor constraints, key-material tests, route
  screens, and Gromark-style recurrence baseline. All negative.
- Scored one source-backed observation (CIA web-page row boundaries, six
  positions) against 86 lanes. All negative; see `docs/negative-results.md`.
- Screened the SolveKryptos claim: anchor-compatible, but its published
  mechanism is not self-consistent.
