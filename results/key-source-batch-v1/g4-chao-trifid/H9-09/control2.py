"""H9-09 control, part 2: corruption experiment and planted-cube verification (extends control.py output)."""
import sys, random, json, itertools
D = "results/key-source-batch-v1/g4-chao-trifid/H9-09"
sys.path.insert(0, D)
from trifid_ref import *
rng = random.Random(9092)
anchor_letters = sorted(set(ANCH.values()))
rows = []
for p0 in [2, 3, 4, 5, 7, 11, 13, 26, 40, 63, 97]:
    while True:
        cells = list(range(27)); rng.shuffle(cells); cube = {s: cells[s] for s in range(27)}
        pt = [chr(65 + rng.randrange(26)) for _ in range(97)]
        for q, ch in ANCH.items(): pt[q] = ch
        pt = "".join(pt); ct = encipher(pt, cube, p0)
        if '+' not in ct: break
    planted_ok = all(decipher(ct, cube, p0)[q] == ch for q, ch in ANCH.items())
    sat, sol, _ = solve(classes(equalities(ct, ANCH, p0)))
    found_ok = sat and all(decipher(ct, sol, p0)[q] == ch for q, ch in ANCH.items())
    stats = {"any": [0, 0], "to_anchor_letter": [0, 0]}; small_sat_any = 0; small_tests = 0
    for trial in range(40):
        bad = dict(ANCH); q = rng.choice(sorted(ANCH))
        kind = "to_anchor_letter" if trial % 2 else "any"
        pool = [l for l in (anchor_letters if kind == "to_anchor_letter" else [chr(65 + i) for i in range(26)]) if l != ANCH[q]]
        bad[q] = rng.choice(pool)
        s = solve(classes(equalities(ct, bad, p0)))[0]
        stats[kind][0] += 1; stats[kind][1] += int(s)
        for p in range(2, 14):
            small_tests += 1; small_sat_any += int(solve(classes(equalities(ct, bad, p)))[0])
    rows.append({"planted_period": p0, "planted_cube_satisfies_anchors": planted_ok, "solver_sat": sat,
                 "solver_solution_verifies": found_ok,
                 "corrupt_random_letter_trials_solvable_at_planted_period": stats["any"],
                 "corrupt_to_anchor_letter_trials_solvable_at_planted_period": stats["to_anchor_letter"],
                 "corrupted_runs_solvable_at_periods_2_13": [small_sat_any, small_tests]})
    print(rows[-1], flush=True)
json.dump(rows, open(D + "/control2_result.json", "w"), indent=1)
