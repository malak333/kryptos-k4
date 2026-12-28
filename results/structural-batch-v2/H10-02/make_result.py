#!/usr/bin/env python3
"""Build result.json (curated) from the Rust scorer's result_raw.json and check_k4.json."""
import hashlib
import json

raw = json.load(open("result_raw.json"))
chk = json.load(open("check_k4.json"))
prereg = "/Users/michaelnobile/Antigravity/Ciphers/experiments/structural-batch-v2/preregistration.md"
sha = hashlib.sha256(open(prereg, "rb").read()).hexdigest()

ctrl = raw["planted_control"]["rows"]
cells = []
for c in raw["cells"]:
    cells.append({k: c[k] for k in (
        "cell", "m", "r", "affine", "model", "unknowns", "equations_run1_run2", "k4_fits",
        "k4_undecided", "verdict", "null_mean", "null_sd", "null_max", "null_ge_k4",
        "p_value_plus_one", "p_value_raw", "null_undecided_total", "null_counts")})
    cells[-1]["significant_at_0.002"] = c["k4_fits"] > 0 and c["p_value_raw"] < 0.002

out = {
    "id": "H10-02",
    "preregistration_sha256": sha,
    "preregistration_sha256_matches_recorded": sha == open(prereg.replace(".md", ".sha256")).read().split()[0],
    "tableaux": raw["tableaux"],
    "shuffles": raw["shuffles"],
    "shuffle_method": raw["shuffle_method"],
    "control": {
        "passed": raw["planted_control"]["all_planted_accepted"],
        "trials_per_cell": raw["planted_control"]["trials_per_cell"],
        "cells": len(ctrl),
        "planted_accepted_total": sum(r["planted_accepted"] for r in ctrl),
        "planted_total": sum(r["trials"] for r in ctrl),
        "max_other_tableau_fit_rate": max(r["other_tableaux_fit_rate"] for r in ctrl),
        "rows": ctrl,
    },
    "solver_crosschecks": {
        "brute_force_vs_gauss_mismatches": raw["brute_force_crosscheck"]["mismatches"],
        "brute_force_rows": len(raw["brute_force_crosscheck"]["rows"]),
        "brute_force_positive_fits_compared": sum(r["brute_fits"] for r in raw["brute_force_crosscheck"]["rows"]),
        "independent_python_k4_mismatches": chk["mismatches"],
    },
    "k4": raw["k4"],
    "cells": cells,
}
json.dump(out, open("result.json", "w"), indent=1)
print("wrote result.json; control", out["control"]["planted_accepted_total"], "/", out["control"]["planted_total"],
      "max other rate", out["control"]["max_other_tableau_fit_rate"])
