# H9-07 Chaocipher: adversarial verification

Verdict: **confirmed (eliminated)**.

- Own code: vchao.py has a scalar reference written directly from the registered procedure (list pop/insert), and a numpy scanner over **all 3,701,776 registered configs**. The scanner does not rely on the joint-rotation symmetry. The 37 alphabets are parsed straight from the repo's src/eliminate.rs KEYWORDS, using the same from_keyword and dedup rule as registered_alphabets(). That gives 36 keywords, 37 alphabets, and with reversals 74 distinct base strings, identical to the scorer's alphabets.txt.
- Rubin vector: my encryptor gives OAHQHCNYNXTSZJRRHJBYHQKSOUJY, and my decryptor reverses it. The vector is the one written in the registration; it was not re-checked against the paper because downloads are not allowed.
- Control: 6 plants built with MY encryptor, using random registered bases and rotations on both wheels, with the anchors at 1-based 22-34 and 64-74. My scanner recovered each at 24/24, giving exactly 26 full configs, the joint-rotation class. The scorer's Rust binary also recovered each, with 26 full configs all at the planted relative offset.
- K4: the histogram over 0..7 is 1439230 1389518 642798 186368 37206 6006 598 52, **identical** to the scorer's. Best is 7/24, from 52 configs in 2 classes: langley/lucid at dL-dR=2 and abscissa-rev/carter at dL-dR=7. Neither plaintext reads as language. No config reaches 24/24.
- Chance: P(Bin(24,1/26)>=7) = 2.41e-5. The family-wise expected count is 89.4 over the 3.70e6 registered configs, or 3.44 over the 142,376 distinct ones. The best score is at chance.
- Symmetry proof: the first step uses only j = index of c in L and p = R[j], and a joint rotation shifts both indices equally. Each wheel is then re-zeroed on c and on p, so all later states are independent of the initial rotation. The full scan confirms this: every count is a multiple of 26.
