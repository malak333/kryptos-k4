# H9-09 Trifid (TRIFID-1), periods 2-97: summary

Status: **eliminated by proof**. Trifid with the registered convention, with any 27-symbol cube, cannot reproduce the 24 anchors at any period from 2 to 97.

## Convention
Blocks of length p start at 0-based position 0, and the final block is short. Within a block, the digit sequence is layer trits, then row trits, then column trits, regrouped as consecutive triples. Each anchor gives 3 equalities, coord(P[q])[u] = coord(C[s + t//3])[t%3] with t = u*Lb + (q-s), for 72 equalities in total. There are 81 trit variables (26 letters plus '+'). The 27th symbol never appears in the ciphertext.

## Exactness of the shortcut
A cube satisfies the anchors if and only if it gives the same value to every variable in each union-find class of the 72 equalities, and the 27 triples are distinct (a bijection, which also forces each value to appear 9 times per coordinate). Solver 1 (trifid_ref.solve) runs an exhaustive DFS. It places every symbol touching a non-trivial class into a cell consistent with the class values, choosing the most constrained symbol first. Fully free symbols always fill the remaining cells. Solver 2 (solver2.solve2) is independent: it backtracks over the class values, then checks completion by bipartite matching. Both are complete. Every SAT answer is re-verified by deciphering the ciphertext under the solved cube and comparing the anchors.

## K4 result
All 96 periods are UNSAT. Both solvers agree, and the DFS needs at most 4 nodes per period. Each period also has a human-checkable certificate: two or more distinct symbols have all three coordinates in the same classes, so they would need the same cell, which is impossible. For example, at p=2 the groups ACIKLPRSTVZ, BHNQ, GY and MO are each forced to one cell. The full list is in result.json under k4[*].forced_identical_triples_certificate. No solution exists, so there is no decryption.

## Null (registered)
The same 10,000 K4 letter-shuffles (seed 20261227) were solved at each period. The pass count is 0 at every period, so r_p = 0 (95% upper bound about 3e-4 per period) and sum_p r_p = 0. Solver 2 checked 28,800 null instances (the first 300 shuffles of each period) and agreed on all of them. No period is solvable, so the statistic (number of solvable periods) is 0, p = 1, and Holm across the 96 periods has nothing to correct. Because chance solvability is about 0, an actual period-p trifid would have to be SAT at its period. The UNSAT results are therefore decisive, not merely unremarkable.

## Control
- control.py plants a random cube at periods 2, 3, 5, 7, 11, 13, 26, 40, 63 and 97, with a ciphertext free of '+'. Each planted period was SAT, the solution verified by decipher, and no other period was solvable.
- The solved cube equals the planted one on the anchor letters, up to a global trit permutation, at 7 of 10 periods. At 40, 63 and 97 the solver found a different cube that is also valid (decipher-verified); the anchors do not fix the cube uniquely there.
- Corrupting one anchor letter made the planted period UNSAT at 9 of 10 periods. The exception is p=13 (O->Z at pos 26). Z occurs in no other equality, so the corruption only relabels a symbol, and the decipher-verified solution is genuine.
- control2.py ran 40 corruptions for each of 11 plants. Corruptions stayed solvable at the planted period in 0-20% of trials, and in 0-1.25% of runs at periods 2-13. Every SAT answer was verified. The two solvers agreed on 200/200 mixed planted and corrupted instances.
- The literal reading, "a corrupted letter must make small periods impossible", is not met in every trial. The exceptions are mathematically genuine and come from the solver being correct, not from a bug.

Files: trifid_ref.py, solver2.py, control.py, control2.py, run.py, control_result.json, control2_result.json, result.json, run_stdout.txt.
