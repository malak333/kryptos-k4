# H9-07 Chaocipher (CHAO-1): summary

Status: **eliminated**. No wheel pair reproduces all 24 anchors. The best score is 7/24, which is at chance.

- Algorithm: Rubin (2010) as registered (zenith 0, nadir 13; left wheel: rotate c to 0, move index 1 to 13; right wheel: rotate p to 0, one more step, move index 2 to 13). Decipher: j = left.index(c), p = right[j].
- Validation: the registered Rubin test vector (left HXUCZVAMDSLKPEFJRIGTWOBNYQ, right PTLNBQDEOYSFAVZKGJRIHWXUMC, WELLDONEISBETTERTHANWELLSAID -> OAHQHCNYNXTSZJRRHJBYHQKSOUJY) reproduces exactly in both directions, in the Python reference (chao.py) and in the Rust scanner. The paper was not re-fetched, since no downloads are allowed. An exact 28-letter reproduction confirms the vector and the procedure together.
- Control: 3 random registered wheel pairs were planted on anchor-bearing random plaintext. Each was recovered at 24/24, together with exactly its 26 joint-rotation duplicates. The Rust plaintexts matched the Python reference.
- Configs: 74 base alphabets (the 37 from registered_alphabets() plus their reversals) x 26 rotations, on each wheel, gives 3,701,776. Rotating both wheels by the same amount gives identical output: after the first letter, each wheel is re-zeroed on c and on p. The plants confirmed this empirically. So there are 142,376 distinct configurations.
- K4 histogram (0..7): 1439230 1389518 642798 186368 37206 6006 598 52. This matches Bin(24, 1/26).
- Best 7/24: two classes, each with 26 duplicates (langley/lucid with dL-dR = 2, and abscissa-rev/carter with dL-dR = 7). Neither plaintext reads as language.
- Chance: P(Bin(24,1/26) >= 7) = 2.41e-5. The family-wise expected count is 89.4 over the registered 3.70e6 configs, or 3.4 over the 142,376 distinct ones. Best observed is at chance.
- Files: chao.py, control.py, chaoscan/src/main.rs, alphabets.txt, k4_scan_raw.txt, control_result.json, result.json.
