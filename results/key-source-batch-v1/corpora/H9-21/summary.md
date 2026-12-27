# H9-21: acrostic (word-initial) running key from K1–K3 plaintext and Carter Vol. I

This is not a claimed solution. Result: **eliminated**. No configuration reproduces all 24 anchors, and none reaches either OCR follow-up threshold.

## Inputs (hashes checked first, in `score.py`)

- Wikipedia "Kryptos" revision 1383311672, `action=raw`. SHA-1 `8fd7ca7ae2187faa34925a36cd323d388848988e` matches the addendum. The three K1/K2/K3 plaintext `<blockquote>`s, with the HTML comment removed, give exactly the 769 letters of the pinned `k1k3-plain.txt` (SHA-256 `84d4ad42…6813`, matching).
- Carter Vol. I `_djvu.txt`. SHA-256 `355086705f8d…6e9b` matches the addendum, and the file is byte-identical to `corpus/carter-v1.txt`.
- CLI: `kryptos-k4` release build, repo HEAD `008b465`.

## Control (run first): passed (`control.py`, `control.json`)

- **A (registered).** I built a synthetic 5,000-word list from real Carter vocabulary and planted initials for `quagmire-ii variant-beaufort pt=standard ct=kryptos key=ct` at word offset 1074. A line-break hyphen sits inside the window, on the word for an EASTNORTHEAST letter. The extractor plus the CLI gives 24/24 at offset 1074, the only full match. The same text extracted without rejoining gives 10/24 there, so the rejoin step is what the test depends on. The Python histogram equals the CLI histogram.
- **B (task).** The true key was the real W2 initials stream at word offset 32487. I encrypted a synthetic plaintext carrying both anchors under `quagmire-ii vigenere pt=standard ct=kryptos key=ct`. The Python scorer recovers 24/24 at offset 32487, the only full match, and the decryption gives back the plaintext.

## K4 scoring (`score.py`, `result.json`)

Registered window: word offsets w0 = 0..words−97, so the key covers all 97 letters (registration note: "words − 96 offsets"). For every stream, the Python per-offset histograms equal the CLI's `match_histogram` exactly, over the CLI's wider range of 0..words−74.

| Stream | Registered | Words | Offsets | Best /24 |
| --- | :-: | ---: | ---: | ---: |
| W1a fwd / rev (X words kept) | yes | 163 | 67 | 4 / 5 |
| W1b fwd / rev (K2 X dropped) | yes | 158 | 62 | 5 / 4 |
| W2 fwd / rev (adjacent-line hyphens rejoined) | yes | 62,678 | 62,582 | 7 / 7 |
| W1c fwd / rev (every standalone X dropped) | extra | 157 | 61 | 5 / 4 |
| W2 without rejoining, fwd / rev | extra | 63,268 | 63,172 | 7 / 8 |
| W2 joined across whitespace-only gaps, fwd / rev | extra | 62,670 | 62,574 | 8 / 7 |
| W2 with apostrophes joined, fwd / rev | extra | 62,415 | 62,319 | 7 / 7 |

- **Registered family:** 2,257,596 configurations. Best 7/24 (33 configs). No full match. P(Bin(24,1/26) ≥ 7) = 2.41e-5, so the family-wise expected count is **54.5**, against 33 observed. That is chance level. The whole histogram sits at or below the binomial expectation (8+: expected 4.5, observed 0). The CLI range gives the same result: 2,260,080 configs, best 7, no full match.
- **All readings, including the extras:** 9,030,132 configurations. Best 8/24, with 2 configs, both in extra readings. P(≥ 8) = 2.02e-6, so the family-wise expected count is **18.3**, against 2 observed. Neither decrypt reads as language.
- **OCR follow-up thresholds:** at least 11/13 on EASTNORTHEAST, or at least 9/11 on BERLINCLOCK. Zero hits in any stream at any offset, including the CLI range. The best was 6/13 and 7/11. The expected chance counts in the registered family are 4.5e-8 and 2.1e-5, so no manual page-scan check is triggered.
- **Full-score configurations:** none. With no 24/24, no 97-letter candidate was decrypted. The top-10 configs per stream, with their decrypts, are in `result.json`.

**Decision (as registered):** word-initial running keys from the K1–K3 plaintext (Wikipedia spacing, both X variants, both directions) and from Carter Vol. I (archive.org OCR, both directions) are eliminated on the 18 `running-key` tableau configurations.

## Deviations and readings

1. **Offset range.** The registered test method is the CLI, which scans words−73 offsets (it needs only cover up to anchor 74). The registration note says words−96. I took words−96 as primary and scored the CLI range as a superset. Same conclusion.
2. **W1 size.** The registration estimated "about 140 words / about 44 offsets". The exact counts from the file are 163 (variant a) and 158 (variant b) words, giving 67 and 62 offsets. The note says exact counts come from the files.
3. **K3's standalone X** ("…MIST X CAN YOU SEE…") is not a K2 separator, so I kept it as a word in both registered variants. Extra reading W1c drops it too. Words are maximal letter runs within each blockquote: "?" is dropped, "Q" and "WW" are words, and K2 ends "WEST X LAYER TWO" as in this revision.
4. **Line-break hyphens.** The primary rule rejoins `letter - [spaces] newline [spaces] letter`: 590 joins. Another 18 hyphens fall at page breaks, with page numbers, running heads, footnotes or plate captions between the two halves. They are not rejoined, because no extractor can do it without guessing at the furniture. The extra reading "whitespace-gap join" is crude: it sometimes joins onto a page number such as "ven-" + "vii". Hyphens inside a line (Tut-ankh-Amen, semi-royal) split into separate words, as the registered example says.
5. **Extra readings, all disclosed and none registered:** no rejoining, whitespace-gap joining, and apostrophes joined (Carter's as one word; the registered rule splits on any non-letter). They are reported separately above, and none changes the result.
6. **Control A vocabulary.** The registered synthetic list draws its words from the real Carter word list, so the planted key letters are real corpus words. Control B adds the task's real-corpus key planted in a synthetic anchor-bearing ciphertext.

## Files

`h21lib.py` (extractor and the 18 configs), `control.py`, `control.json`, `control-A-*`, `score.py`, `result.json`, `initials-*.txt` (the 14 streams), `cli-*.json` (CLI output for every stream).
