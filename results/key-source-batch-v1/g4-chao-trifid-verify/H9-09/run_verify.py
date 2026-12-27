import sys, json, random, time
D = "results/key-source-batch-v1/g4-chao-trifid-verify/H9-09"
S = "results/key-source-batch-v1/g4-chao-trifid/H9-09"
sys.path.insert(0, D)
from vtrifid import *
sys.path.insert(1, S)
import trifid_ref as TR
from solver2 import solve2
from multiprocessing import Pool

# (3) independent null: 2000 shuffles/period, different seed, my solver
NS = 1000


def nullp(p):
    r = random.Random(1000 + p)
    n_sat = 0; n_cert = 0
    for _ in range(NS):
        l = list(CT); r.shuffle(l); ct = "".join(l)
        if collisions(components(equalities(ct, ANCH, p))):
            n_cert += 1
            continue
        if solve(ct, ANCH, p) is not None:
            n_sat += 1
    return p, n_sat, n_cert



def main():
    res = {}
    rng = random.Random(9090)

    # (1) planted controls: my encryptor, my solver, and scorer's two solvers
    plants = []
    periods = [2, 3, 4, 5, 7, 13, 24, 25, 33, 34, 48, 49, 50, 64, 74, 96, 97] + [rng.randrange(2, 98) for _ in range(23)]
    for p in periods:
        cube = random_cube(rng)
        pt = [rng.choice(SYMS[:26]) for _ in range(97)]
        for q, ch in ANCH.items():
            pt[q] = ch
        pt = "".join(pt)
        ct = trifid_encrypt(pt, cube, p)
        assert trifid_decrypt(ct, cube, p) == pt
        eqs = equalities(ct, ANCH, p)
        eq_hold = all(cube[a][u] == cube[b][v] for (a, u), (b, v) in eqs)
        sol = solve(ct, ANCH, p)
        my_ok = sol is not None and all(trifid_decrypt(ct, sol, p)[q] == ch for q, ch in ANCH.items())
        ct_s = ct.replace("#", "+")
        cls = TR.classes(TR.equalities(ct_s, TR.ANCH, p))
        s1, cube1, _ = TR.solve(cls)
        s2 = solve2(cls)
        v1 = s1 and all(TR.decipher(ct_s, cube1, p)[q] == ch for q, ch in TR.ANCH.items())
        # scorer's encryptor vs mine on the same cube
        tcube = {TR.sym(k if k != "#" else "+"): v[0] * 9 + v[1] * 3 + v[2] for k, v in cube.items()}
        enc_same = TR.encipher(pt, tcube, p).replace("+", "#") == ct
        plants.append({"p": p, "ct_has_27th": "#" in ct, "equalities_hold_under_true_cube": eq_hold,
                       "my_solver_sat_verified": my_ok, "scorer_solver1_sat_verified": bool(v1), "scorer_solver2_sat": s2,
                       "scorer_encipher_matches_mine": enc_same, "n_collisions_true": len(collisions(components(eqs)))})
    res["plants"] = plants
    res["control_passed"] = all(x["equalities_hold_under_true_cube"] and x["my_solver_sat_verified"] and x["scorer_solver1_sat_verified"]
                                and x["scorer_solver2_sat"] and x["scorer_encipher_matches_mine"] and x["n_collisions_true"] == 0 for x in plants)
    print("control_passed", res["control_passed"]); sys.stdout.flush()

    # (2) K4: certificates by BFS (independent of union-find) and full solve
    sc = {r["period"]: r for r in json.load(open(S + "/result.json"))["k4"]}
    k4 = []
    for p in range(2, 98):
        comp = components(equalities(CT, ANCH, p))
        col = collisions(comp)
        t = time.time(); sol = solve(CT, ANCH, p); dt = time.time() - t
        k4.append({"p": p, "collisions": col, "my_solver_sat": sol is not None, "solve_s": round(dt, 3),
                   "scorer_cert_same": sorted(col) == sorted(x.replace("+", "#") for x in sc[p]["forced_identical_triples_certificate"]),
                   "scorer_sat": sc[p]["solvable"]})
    res["k4"] = k4
    res["k4_sat_periods"] = [x["p"] for x in k4 if x["my_solver_sat"]]
    res["k4_all_have_collision_cert"] = all(x["collisions"] for x in k4)
    res["k4_cert_agree_with_scorer"] = all(x["scorer_cert_same"] for x in k4)
    print("k4 sat periods", res["k4_sat_periods"], "certs", res["k4_all_have_collision_cert"], res["k4_cert_agree_with_scorer"]); sys.stdout.flush()

    json.dump(res, open(D + '/result_partial.json', 'w'), indent=1)
    with Pool(9) as pool:
        nl = pool.map(nullp, range(2, 98))
    res["null_shuffles_per_period"] = NS
    res["null_sat_counts"] = {p: s for p, s, _ in nl}
    res["null_unsat_by_collision_cert"] = {p: c for p, _, c in nl}
    res["null_total_sat"] = sum(s for _, s, _ in nl)
    json.dump(res, open(D + "/result.json", "w"), indent=1)
    print("null total sat", res["null_total_sat"], "min cert", min(c for _, _, c in nl))


if __name__ == '__main__':
    main()
