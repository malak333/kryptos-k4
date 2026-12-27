"""H9-09 control: plant random cube + period on anchor-bearing synthetic plaintext; solver must find the planted
period solvable, consistent with planted cube; corrupted anchor letter must make small periods impossible."""
import sys, random, json
D = "results/key-source-batch-v1/g4-chao-trifid/H9-09"
sys.path.insert(0, D)
from trifid_ref import *
rng = random.Random(909)
SYMS = [chr(65 + i) for i in range(26)] + ['+']
def global_perm_equiv(c1, c2, letters):
    import itertools
    for pi in itertools.permutations(range(3)):
        if all(tuple(pi[x] for x in CELLS[c1[sym(l)]]) == CELLS[c2[sym(l)]] for l in letters): return True
    return False
out = []
for p0 in [2, 3, 5, 7, 11, 13, 26, 40, 63, 97]:
    while True:  # resample cube+plaintext until the ciphertext avoids the 27th symbol, as K4 does
        cells = list(range(27)); rng.shuffle(cells); cube = {s: cells[s] for s in range(27)}
        pt = [chr(65 + rng.randrange(26)) for _ in range(97)]
        for q, ch in ANCH.items(): pt[q] = ch
        pt = "".join(pt)
        ct = encipher(pt, cube, p0)
        assert decipher(ct, cube, p0) == pt
        if '+' not in ct: break
    sat, sol, nodes = solve(classes(equalities(ct, ANCH, p0)))
    verify = sat and all(decipher(ct, sol, p0)[q] == ch for q, ch in ANCH.items())
    anchor_letters = sorted(set(ANCH.values()))
    consistent = sat and global_perm_equiv(cube, sol, anchor_letters)
    other_sat = [p for p in range(2, 98) if p != p0 and solve(classes(equalities(ct, ANCH, p)))[0]]
    # corrupt one anchor letter
    bad = dict(ANCH); q = rng.choice(sorted(ANCH)); bad[q] = chr(65 + (ord(ANCH[q]) - 65 + 1 + rng.randrange(25)) % 26)
    corrupted_sat_planted = solve(classes(equalities(ct, bad, p0)))[0]
    corrupted_small_sat = [p for p in range(2, 14) if solve(classes(equalities(ct, bad, p)))[0]]
    out.append({"planted_period": p0, "planted_sat": sat, "nodes": nodes, "solution_verifies_by_decipher": verify,
                "solution_equals_planted_on_anchor_letters_up_to_global_trit_perm": consistent,
                "other_periods_solvable": other_sat, "corrupted_anchor_pos0": q,
                "corrupted_planted_period_solvable": corrupted_sat_planted,
                "corrupted_periods_2_13_solvable": corrupted_small_sat})
    print(out[-1], flush=True)
ok = all(o["planted_sat"] and o["solution_verifies_by_decipher"] and not o["corrupted_planted_period_solvable"] and not o["corrupted_periods_2_13_solvable"] for o in out)
json.dump({"plants": out, "control_passed": ok}, open(D + "/control_result.json", "w"), indent=1)
print("CONTROL PASSED", ok)
