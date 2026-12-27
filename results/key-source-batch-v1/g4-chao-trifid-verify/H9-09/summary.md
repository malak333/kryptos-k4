# H9-09 Trifid: adversarial verification

Verdict: **confirmed (eliminated by proof)**.

- Own code (vtrifid.py) covers four pieces, none taken from the scorer:
  - The encryptor writes the coordinates vertically per block and reads them horizontally, as layer trits, then row trits, then column trits, in consecutive triples. Blocks start at 1-based position 1 and the last block is short.
  - The equality builder writes out t = u*n + i, with ct letter s + t//3 and axis t%3.
  - The connectivity check is a BFS over the equality graph, not union-find.
  - The complete solver backtracks over component values. It prunes on duplicate complete triples and on more than 9 uses per axis value, and settles each leaf with a symbol-to-cell bipartite matching.
- Control: 40 planted cubes at 35 distinct periods, including 2, 3, 13, 48, 49, 96 and 97, on anchor-bearing plaintext enciphered by MY encryptor. All 72 equalities held under the true cube at every plant, and the true cube gave 0 collisions. My solver found a decipher-verified cube in 40/40. The scorer's solver1 was decipher-verified and its solver2 returned SAT, both 40/40. The scorer's encipher() matched my encryptor byte for byte at all 40 plants. All 40 ciphertexts contained the 27th symbol, which the scorer's code handles as '+'.
- Corruption control (corrupt.py): of 60 plants at p=2..13, each with one corrupted anchor letter, 57 were UNSAT at the planted period. 3 stayed SAT, and every one of those solutions was decipher-verified, so they are genuine. This agrees with the scorer's finding that the literal wording "must make small periods impossible" cannot hold in every trial. That is a flaw in how the control was registered, not a solver bug.
- K4: at all 96 periods (2-97), my BFS finds distinct letters forced into one cell. The certificate groups are identical to the scorer's at every period; for example p=2 gives ACIKLPRSTVZ, BHNQ, GY and MO. My complete solver is also UNSAT at all 96 periods. Each certificate is a self-contained proof: for every axis, the letters' trit variables are joined by a chain of anchor equalities.
- Null (my own, seed 1000+p): 1,000 K4 letter-shuffles per period, 96,000 in all. 0 were SAT, and every one was UNSAT by a collision certificate alone. This agrees with the scorer's 0/10,000 per period. So r_p ~ 0, sum r_p ~ 0, the number of solvable periods is 0, and p = 1 with nothing for Holm to correct. Because a true trifid of period p would be SAT at p, UNSAT at every period eliminates trifid under the registered convention.
