# H9-08 adversarial verification: confirmed

My own code: verify.py. Results: verify_result.json.

- K4 facts recomputed: 97 letters and 26 distinct letters. M occurs once, at 1-based 70; Y once, at 1-based 65. The registered note's "69 (M) or 63 (Y)" is wrong: 69 is M's 0-based index, and 63 is wrong in either base (Y is 0-based 64). The scorer flagged this correctly.
- Doubles: BB 19-20, QQ 26-27, SS 33-34, SS 43-44, ZZ 47-48, TT 68-69. The odd-start digraph alignment contains BB, SS, SS and ZZ. The even-start alignment contains QQ and TT. Self-encryptions are at 33 and 74. The anchors need 3 E and K4 has 2.
- Independent control: 300 random texts (J- or Q-omitted squares). Playfair was tested in both the encrypt and decrypt direction, and four-square, two-square and 5x5 bifid (random period 2-11) were also tested. Every output had at most 25 distinct letters. Playfair gave 0 doubled digraphs and 0 self-encryptions.
- The scorer's coverage caveat reproduced: a four-square whose ciphertext squares omit different letters (J and Q) emits 26 distinct letters. The registered proof does not cover that non-standard variant.
- No bug was found.
