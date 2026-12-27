# Adversarial verification of g1-numeric (H9-01, H9-02, H9-03)

Verdict for all three: **confirmed**. No bug was found. No independent re-scan gives a 24/24 configuration.

## How the check was made independent
- **Tableau** (`vlib.py`): written from the registered equations. Implied keys are found by searching k = 0..25 through the encryption function, not by inverting the sign algebra. The anchors were rebuilt from the 1-based positions and checked against the ciphertext letters.
- **Constants** (`vconst.py`): computed with methods different from the scorer's:
  - pi by Chudnovsky binary splitting;
  - e as an exact rational sum of 1/k!;
  - sqrt2 and phi with the decimal module;
  - base-26 digits by the literal b_k = floor(frac*26) iteration.

  Over the overlap (50,001 decimal and 10,151 base-26 digits per constant), these agree digit for digit with the scorer's `constants.npz`. All registered prefixes match.
- **Sequences** (H9-02): primes by trial division, and 1/97 as floor(10^k/97) mod 10.
- **Plants**: every planted key was encrypted with my own code. Each plant was then scored by my scanner and also by the scorer's scanner.

## H9-01
- My independent scan of the 2,400,000 configurations gives a histogram identical to the scorer's to the count.
- Best: 8/24 at sqrt2 b26 o=5053, Vigenere, P=std, Q=KRY.
- 24 plants, covering all 12 tableaux and the start-range edges (o=0, 9999 and 4999, with phases 0 and 1), all came back at 24/24 in both scanners.
- Family-wise expected count: 4.85. In my 30-shuffle null, 29 of 30 shuffles (96.7%) scored 8 or more.

## H9-02
- My scan of the 168,624 configurations gives a histogram identical to the scorer's. Best: 7/24, from the same 4 configurations. Family-wise expected count: 4.07.
- 13 plants, including the edges n0=1 and n0=1000 for primes, n0=0 and n0=51 for T_n, and o=999 and o=499: all came back at 24/24 in both scanners.
- The 11 duplicate hits for 1/97 come from the stream's period of 96. They are genuine key equivalents.

## H9-03
- **(A)** Re-checked with an explicit phase phi = 0..L-1, without assuming phase absorption. The mod-26 check, the digit check at phase 0, the digit check at any phase, and the P2 phased-increment variant each give 0 consistent cells.
  - Phase absorption holds exactly for mod-26 primers: 0 mismatches.
  - c(L) matches the registered values.
  - Expected false consistent cells: 1.5e-7 (mod-26) and 1.4e-14 (digit).
  - With s=0, 0 of the 156 same-alphabet cells are consistent, which reproduces F15.
- **(B)** My histogram over the 78,000 configurations is identical to the scorer's. Best: 7/24 at M1 phase 6, s=23, P1, variant Beaufort, std/std. Family-wise expected count: 1.88.
- **Generic plants:** 48 random primers (mod-26 and digit) at random phases on all 12 tableaux. All were recovered by my check and judged consistent by the scorer's `cell_stats`.
- **Specific plants:** 8 specific plants, including the registered M1 and ABSCISSA ones, all came back at 24/24 in both scanners.
- **The scorer's deviation 1 holds up.** 10 of my 24 phased digit plants fail the literal phase-0 digit test. The scorer also scored the phase-extended reading, and the mod-26 superset count is 0, so nothing was missed.
