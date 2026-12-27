"""Score K4 under H9-06 exactly as registered, plus the named HILL sub-check and the
1,000-shuffle null for n=3 and n=4 survivor counts."""
import json
import math
import sys
import numpy as np
sys.path.insert(0, __file__.rsplit("/", 1)[0])
import hill as H

HERE = __file__.rsplit("/", 1)[0]
ctl = json.load(open(HERE + "/control_result.json"))
assert ctl["all_passed"], "control must pass first"


def binom_tail(c, k, p=1 / 26):
    return sum(math.comb(c, j) * p ** j * (1 - p) ** (c - j) for j in range(k, c + 1))


cells = []
for (n, a, np_, nc_, aff) in H.REGISTERED_CELLS:
    r = H.score_cell(n, a, np_, nc_, aff)
    m = n * n + (n if aff else 0)
    configs = 26 ** m
    r["configs"] = configs
    r["full_match_expectation"] = configs * 26.0 ** (-r["testable_letters"])
    r["p_bin_ge_best"] = binom_tail(r["testable_letters"], r["best_full_score"])
    r["fw_expected_ge_best"] = configs * r["p_bin_ge_best"]
    cells.append(r)
    print(f"n={n} a={a} {np_}/{nc_} {'aff' if aff else 'lin'} k={r['k']} rows={r['row_survivors']} "
          f"prod={r['survivors_product']} inv={r['invertible']} best={r['best_full_score']}/{r['testable_letters']}")

# full-score configurations (any row product > 0) -> decrypt the invertible ones
full_score_configs = []
for r in cells:
    for fs in r["full_survivors"]:
        rec = {"n": r["n"], "a": r["a"], "Np": r["Np"], "Nc": r["Nc"], "affine": r["affine"], **fs}
        if fs["invertible"]:
            rec["decryption"] = H.decrypt(H.CT, fs["M"], fs["v"], r["a"], r["Np"], r["Nc"])
        full_score_configs.append(rec)
    if r["survivors_product"] > 10 ** 6:
        full_score_configs.append({"cell": [r["n"], r["a"], r["Np"], r["Nc"], r["affine"]],
                                   "note": "product too large to enumerate", "product": r["survivors_product"]})

# named HILL sub-check
named = []
base = {"STD": [[7, 8], [11, 11]], "KRY": [[14, 15], [17, 17]]}
for num, M in base.items():
    MT = [list(x) for x in zip(*M)]
    variants = {"M": M, "M^T": MT, "M^-1": H.inv_mod26(M), "(M^T)^-1": H.inv_mod26(MT)}
    for vname, K in variants.items():
        for a in (0, 1):
            P, C, starts = H.build_system(2, a, num, num)
            pred = (np.array(K) @ P.T).T % 26
            score = int((pred == C).sum())
            named.append({"numbering": num, "variant": vname, "matrix": K, "a": a,
                          "score": score, "of": int(C.size),
                          "decryption": H.decrypt(H.CT, K, [0, 0], a, num, num)})
            print("named", num, vname, a, f"{score}/{C.size}")

# 1,000-shuffle null (CRT counts; brute-force cross-check on first 25 shuffles)
rng = np.random.default_rng(20261227)
null_cells = [c for c in H.REGISTERED_CELLS if c[0] in (3, 4)]
obs = {c: next(r["survivors_product"] for r in cells if (r["n"], r["a"], r["Np"], r["Nc"], r["affine"]) == c)
       for c in null_cells}
null = {c: [] for c in null_cells}
for s in range(1000):
    sh = "".join(rng.permutation(list(H.CT)))
    for c in null_cells:
        v = H.crt_cell_product(*c, ct=sh)
        if s < 25:
            br = H.score_cell(*c, ct=sh, enumerate_limit=0)["survivors_product"]
            assert br == v, (s, c, br, v)
        null[c].append(v)


def summarize(keys, label):
    o = sum(obs[c] for c in keys)
    arr = np.array([sum(null[c][s] for c in keys) for s in range(1000)])
    ge = int((arr >= o).sum())
    return {"group": label, "observed_total_survivors": int(o), "null_mean": float(arr.mean()),
            "null_frac_nonzero": float((arr > 0).mean()), "null_max": int(arr.max()),
            "n_null_ge_observed": ge, "p_value": (1 + ge) / 1001,
            "null_hist": {int(k): int(v) for k, v in zip(*np.unique(arr, return_counts=True))}}


null_summary = [
    summarize([c for c in null_cells if c[0] == 4], "n=4 linear, a in {1,2}, 4 numberings (registered survivor-vs-null test)"),
    summarize([c for c in null_cells if c[0] == 3 and not c[4]], "n=3 linear (all alignments/numberings)"),
    summarize([c for c in null_cells if c[0] == 3 and c[4]], "n=3 affine (all alignments/numberings)"),
]
per_cell_null = [{"cell": list(c), "observed": int(obs[c]), "null_mean": float(np.mean(null[c])),
                  "null_frac_nonzero": float(np.mean(np.array(null[c]) > 0))} for c in null_cells]
for x in null_summary:
    print(x["group"], "obs", x["observed_total_survivors"], "null mean", x["null_mean"], "p", x["p_value"])

# chance accounting
groups = {}
for r in cells:
    g = f"n{r['n']}_{'affine' if r['affine'] else 'linear'}"
    G = groups.setdefault(g, {"cells": 0, "configs": 0, "full_match_expectation": 0.0,
                              "fw_expected_ge_best": 0.0, "best": 0, "of": 0, "survivors": 0, "invertible": 0})
    G["cells"] += 1
    G["configs"] += r["configs"]
    G["full_match_expectation"] += r["full_match_expectation"]
    G["fw_expected_ge_best"] += r["fw_expected_ge_best"]
    if r["best_full_score"] / r["testable_letters"] >= (G["best"] / G["of"] if G["of"] else -1):
        G["best"], G["of"] = r["best_full_score"], r["testable_letters"]
    G["survivors"] += r["survivors_product"]
    G["invertible"] += r["invertible"]
for G in groups.values():
    G["configs"] = f"{G['configs']:.3e}"

named_best = max(named, key=lambda x: x["score"])
named_fw = 16 * binom_tail(22, named_best["score"])

for r in cells:
    r.pop("full_survivors")
    if r["survivors_product"] > 50:
        r["row_survivor_lists"] = "omitted (see counts)"
    r["configs"] = f"{r['configs']:.3e}"

result = {
    "hypothesis": "H9-06",
    "control_passed": ctl["all_passed"],
    "cells": cells,
    "groups": groups,
    "total_registered_matrix_configs": f"{sum(26 ** (c[0] ** 2 + (c[0] if c[4] else 0)) for c in H.REGISTERED_CELLS):.3e}",
    "total_cells": len(cells),
    "total_full_score_survivors": sum(r["survivors_product"] for r in cells),
    "total_invertible_full_score": sum(r["invertible"] for r in cells),
    "full_score_configs": full_score_configs,
    "named_hill": named,
    "named_hill_best": {"score": named_best["score"], "of": 22, "fw_expected": named_fw},
    "null_summary": null_summary,
    "null_per_cell": per_cell_null,
}
json.dump(result, open(HERE + "/result.json", "w"), indent=1, default=int)
print(json.dumps(groups, indent=1))
print("named best", named_best["score"], "/22 fw", named_fw)
print("total survivors", result["total_full_score_survivors"], "invertible", result["total_invertible_full_score"])
