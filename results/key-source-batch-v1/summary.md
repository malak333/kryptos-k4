# Key-Source Batch v1: Results

Scored: 2026-12-27, against `experiments/key-source-batch/hypotheses-v1.json`
(preregistered in commit `a980f70` before any scoring). Not a claimed solution.

**No configuration reproduced all 24 anchor letters.** 21 of the 22
registered hypotheses were scored: 18 first, then H9-18, H9-20 and H9-21
after their corpora were downloaded and pinned (commit `008b465`). Each scorer first recovered planted true
keys at 24/24. Then an independent verifier re-implemented the core check,
planted keys with its own encryption code, and compared coverage with the
registration. All 21 verdicts are `confirmed`, with no bugs found. Every best
partial score is at the level expected by chance.

| ID | Hypothesis | Result | Best partial vs chance |
| --- | --- | --- | --- |
| H9-01 | pi, e, sqrt2, phi as numeric running keys (4 digit groupings, base 26), 2.4M configs | Eliminated | 8/24; 4.85 expected at ≥8 |
| H9-02 | Champernowne, Copeland–Erdős, Fibonacci, triangular, squares, 1/97, primes mod 26/10, T_n mod 26 | Eliminated | 7/24; 4.07 expected |
| H9-03 | Progressive periodic keys, any primer of length 2–20, step 1–25, plus sourced primers | Eliminated exactly (0 of 11,400 cells consistent) | (B) 7/24; 1.88 expected |
| H9-04 | Stepped Alberti-disk key a + b·⌊(i+s)/m⌋, m 2–48, all 4,107 registered tableaux, 3.1B configs | Eliminated | 11/24; 1.34 expected |
| H9-05 | Affine-multiplier polynomial progressive key αp + a + bi + di² | Eliminated | 8/24; 1.71 expected |
| H9-06 | Hill cipher, n = 2 and 3 linear and affine, n = 4 linear, every alignment and numbering, plus the tableau HILL matrix | Eliminated (single layer) | 0 survivors in 48 cells |
| H9-07 | Chaocipher with registered keyword wheels at all rotations, 3.7M wheel pairs | Eliminated | 7/24; at chance (two rotation classes) |
| H9-08 | Playfair, two-/four-square (one shared alphabet), 5×5 bifid, Polybius forms, Nihilist | Eliminated by proof: K4 uses all 26 letters | n/a |
| H9-09 | Trifid with any 27-symbol cube, periods 2–97 | Eliminated exactly (all 96 periods UNSAT) | n/a |
| H9-10 | Key schedules keyed to the five ciphertext W's (restart, nulls, W-count steps, per-segment) | Decidable cells eliminated; undecidable cells at chance | 8/24 in (c); 5.40 expected |
| H9-11 | Entrance Morse-plate text as a running key | Eliminated | 8/24 secondary; 24.95 expected |
| H9-12 | Sums of the periodic keys KRYPTOS, PALIMPSEST, ABSCISSA | Eliminated | 6/24; 5.08 expected |
| H9-13 | Keyword- and coordinate-keyed columnar, widths 9–16, single and double, plus a free periodic key | Eliminated | 0 survivors |
| H9-14 | Sculpture-phrase keyed alphabets in the solvable Quagmire I/II/IV cells | Eliminated | 0 survivors |
| H9-15 | Carved-panel layout (K4 from column 27 of 31) read by column and mirror routes | Eliminated | 0 survivors |
| H9-16 | K3-style rotations of `?` + K4 (98 symbols, `?` as pad) | Eliminated | 0 survivors |
| H9-17 | K1/K2-style key restarting at each carved line | Eliminated | 13/24 in (c); 2.88 expected |
| H9-22 | CIA lobby John 8:32 and Memorial Wall inscriptions as cyclic keys | Eliminated | 8/24 secondary; 6.72 expected |
| H9-18 | 27 routes (reversal, carved layout, K3 double rotations) × the 8 v1 running-key corpora, 553M configs | Eliminated | 11/24; 0.236 expected |
| H9-20 | Running key from any German prose (Fontane, *Effi Briest*), trigram test on all 8,103 tableaux | Eliminated: 0 of 8,103 compatible | 0.02 expected by chance |
| H9-21 | Word-initial (acrostic) keys from K1–K3 plaintext and Carter Vol. I | Eliminated | 7/24; 54.5 expected (33 observed) |

Not scored: H9-19 (German text of the GDR travel regulation of 9 Nov 1989).
Its registered source, the *Neues Deutschland* facsimile on ZEFYS, redirects
to a login page. It stays registered as written.

## Caveats

- **H9-08** covers two-square and four-square only when both squares share one
  25-letter alphabet. With two different 25-letter alphabets, the 26-letter
  argument does not apply.
- **H9-06** eliminates Hill only as the single layer. A Hill layer combined
  with a transposition is not tested. The optional comparison with the
  Bauer/Link/Molle analysis was skipped because it needs a download.
- **H9-22**: the registration asked for the wording to be checked against
  cia.gov before scoring. That check came after scoring (see the addendum in
  `experiments/key-source-batch/preregistration.md`). The cia.gov wording
  matches the registered letters exactly, so the result is unchanged.
- **H9-17**: the K1 ciphertext line used only in the control test was typed
  from memory. Its readable decryption under the K1 key confirms it.
- **H9-18** has 27 distinct routes, not the registered estimate of about 37.
  The carved layout gives 20 distinct routes, and one double-rotation pair
  coincides on 97 letters.
- **H9-20**: the registered CLI run came before the control. Nothing is tuned;
  the statistic is fixed by the CLI defaults. The verifier ran the real CLI
  code on planted ciphertexts (`corpora/H9-20-verify/plant-patch.diff` makes
  it read the ciphertext from an environment variable).
- Scorers added a few things that were not registered and disclosed each one:
  extra planted controls, alternative readings of ambiguous steps (each
  scored, none changing a result), and a family-wise minimum p in H9-10. These
  change no conclusion.

## Layout

- `g1-numeric/` … `g5-layout-text/`: scorer scripts, per-hypothesis
  `result.json` and `summary.md`.
- `*-verify/`: the verifiers' independent re-implementations.
- `corpora/`: H9-18, H9-20 and H9-21, with their verifiers, and
  `corpus-build/`, which rebuilds the corpus files from the downloads. The
  corpus texts themselves are not committed; see the preregistration addendum.
- `k4lib/k4.py`: the shared anchor helper.
- `verdicts.json`: every scorer result and verifier verdict.
- Large intermediates (>1 MB: per-config dumps, cached constant digits) are not
  committed. The scripts regenerate them.
