# H9-08 Structural elimination of 25-symbol square ciphers (final layer)

Script: sq25.py. Result: result.json.

## Facts verified
- K4 has 97 letters and all 26 letters A-Z appear. M (1-based position 70) and Y (position 65) occur once each.
- Doubled adjacent pairs (1-based) match the registration exactly: BB 19-20, QQ 26-27, SS 33-34, SS 43-44, ZZ 47-48, TT 68-69.
  Digraph alignment from 1 contains BB, SS, SS, ZZ. Alignment from 2 contains QQ, TT.
- Anchor self-encryptions at 33 (S) and 74 (K) match F15. The anchors need 3 E, and K4 has 2 (F15: no pure transposition).

## Control (passed)
200 random English excerpts, each through a random 5x5 Playfair and a random four-square (with a shared 25-letter alphabet), plus 20 long-text stress runs. The maximum number of distinct output letters was 25 for both ciphers. Playfair output had 0 doubled digraphs and 0 self-encryptions.

## Verdict
The registered structural proof holds. Every cipher whose output comes from one 25-letter Polybius alphabet emits at most 25 letters, and K4 has 26. That covers Playfair, two-square and four-square (standard convention), 5x5 bifid, Polybius letter forms and merged-letter squares, so none of them can be K4's last layer. Playfair also fails through self-encryption, a doubled digraph in both alignments, and odd length. Numeric Nihilist outputs digits. Nihilist transposition is a pure transposition, which F15 already rules out.

## Coverage caveats / deviations
- Gap: step (1) assumes all squares share one 25-letter alphabet. A non-standard two-square or four-square whose ciphertext squares leave out different letters (e.g. J and Q) can emit 26 letters. The supplementary demo produced 26 distinct letters. The Playfair-only steps (2) do not apply to these ciphers, so the proof does not cover them.
- The registered note puts the single M and Y at "position 69 (M) or 63 (Y)". The actual 1-based positions are M = 70 and Y = 65 (0-based 69 and 64). This does not affect the proof. A one-letter transcription change at either position would leave 25 distinct letters and break step (1).
- Step (2a) assumes Playfair inserts no nulls (X padding) before the anchors. Step (1) does not need that assumption.
- Out of scope by registration: a 25-symbol layer followed by a 26-letter substitution, 6x6/ADFGVX, and trifid (H9-09).
