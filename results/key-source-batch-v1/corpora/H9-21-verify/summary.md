# H9-21 adversarial verification

Verdict: confirmed. The scorer's elimination holds.

## What was rebuilt independently
- Hashes: wiki SHA-1 8fd7ca7a... and Carter SHA-256 35508670... match the addendum.
- W1 tokenizer: whitespace tokens from wiki lines 173/187/193, with the HTML comment removed. Every token is pure letters or pure punctuation. The letters equal the pinned 769-letter k1k3-plain stream. Word counts: K1 13, K2 75 (5 X), K3 75 (1 X). That gives a = 163, b = 158, c = 157.
- W2 tokenizer: a character state machine, not a regex. It joins letter, hyphen, optional spaces, one newline, optional spaces, letter, which makes 590 joins. 62,678 words joined and 63,268 without joining. There are no non-ASCII letters in the OCR, so splitting on accents cannot affect the result.
- All 10 initials streams the scorer wrote are byte-identical to mine (W1a/b/c and W2, plus W2 without joining, each forward and reversed).
- Tableaux: I built the encryption tables from alphabet rows and got decryption by inverting each row. Scoring is decryption-based. The 18 configurations give 18 distinct decryption tables. Each maps one-to-one to a CLI label through the CLI control.

## Controls (my own encryption)
- Python: 108 plants (W1a, W1b, W2 x forward/reversed x 18 configs). Each plant is a real initials window at a random offset, encrypted with my tables into a synthetic anchor-bearing ciphertext. All 108 were recovered at 24/24 at the planted offset.
- CLI: 18 plants, one per config, into the real W2 stream against K4. The CLI's top hit was 24/24 at the planted offset with the matching tableau label every time.
- Pipeline: the plant contains the joined word "monstrous" (word 31518) inside the window. The joined stream gives 24/24. Without joining, the best is 14/24.

## K4 results
- Registered family: 2,257,596 configurations (offsets 0..words-97). Best is 7/24, reached by 33 configurations, with 0 full matches. FWE = 2,257,596 x 2.41e-5 = 54.5. Histogram: [965336, 828833, 347951, 94117, 18357, 2653, 316, 33, 0...].
- CLI window: 2,260,080 configurations, best 7/24. The CLI histograms equal mine on all 14 of my streams.
- Extra readings of mine: W1c, W2 without joining, and last-letter streams for W1a and W2 (not registered). 6,789,348 configurations in total, best 8/24 (6 configurations), FWE 13.7, 0 full matches.
- Best single-span scores at any offset: EASTNORTHEAST 6/13, BERLINCLOCK 7/11. No OCR follow-up threshold (11/13 or 9/11) was reached.

## Robustness note
Some text can sit between the two spans: page furniture (running heads, page numbers, the 18 page-break hyphens that were not joined), OCR word splits, or apostrophe handling. A true key spoiled by one such local change would still give 13/13 or 11/11 on the other span at some offset. The best span scores of 6/13 and 7/11 therefore cover those readings too. The exception is a key with OCR errors in both spans.
