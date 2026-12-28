#!/usr/bin/env python3
"""Collect H10-04 outputs into result.json and print the tables used in summary.md."""
import hashlib
import json
import os

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
PREREG = os.path.join(REPO, "experiments", "structural-batch-v2", "preregistration.md")


def load(name):
    with open(os.path.join(HERE, name)) as f:
        return json.load(f)


def ranges(xs):
    xs = sorted(xs)
    out, i = [], 0
    while i < len(xs):
        j = i
        while j + 1 < len(xs) and xs[j + 1] == xs[j] + 1:
            j += 1
        out.append(f"{xs[i]}" if i == j else f"{xs[i]}-{xs[j]}")
        i = j + 1
    return ", ".join(out) if out else "none"


def main():
    control = load("control.json")
    auto = load("autokey.json")
    selfk = load("selfkey.json")
    cross = load("crosscheck.json")
    indep = load("independent_check.json")
    sha = hashlib.sha256(open(PREREG, "rb").read()).hexdigest()
    cells = {(r["cell"], r["sign"], r["lag"]): r for r in auto["k4_cells"]}
    rows = []
    print("| cell | sign | impossible lags | solvable lags with >=1 check (checks) | vacuous lags (0 checks) | solvable lags: K4 / shuffle mean [min,max] | P(null >= K4) |")
    print("|---|---|---|---|---|---|---|")
    for s in auto["summary"]:
        c, sg = s["cell"], s["sign"]
        imp = [l for l in range(1, 97) if cells[(c, sg, l)]["verdict"] == "impossible"]
        und = [l for l in range(1, 97) if cells[(c, sg, l)]["verdict"] == "undecided"]
        sol = [l for l in range(1, 97) if cells[(c, sg, l)]["verdict"] == "solvable"]
        vac = [l for l in sol if cells[(c, sg, l)]["checks"] == 0]
        inf = [l for l in sol if cells[(c, sg, l)]["checks"] > 0]
        inf_txt = ", ".join(f"{l}({cells[(c, sg, l)]['checks']})" for l in inf) or "none"
        p = s["shuffle_at_or_above"] / s["shuffles"]
        print(f"| {c} | {sg} | {ranges(imp)} | {inf_txt} | {ranges(vac)} | {s['k4_solvable_count']} / {s['shuffle_mean']:.2f} [{s['shuffle_min']},{s['shuffle_max']}] | {s['shuffle_at_or_above']}/{s['shuffles']} |")
        rows.append({
            "cell": c, "sign": sg, "description": s["label"],
            "impossible_lags": imp, "undecided_lags": und,
            "solvable_lags_with_checks": {str(l): cells[(c, sg, l)]["checks"] for l in inf},
            "vacuous_lags": vac,
            "k4_solvable_lag_count": s["k4_solvable_count"],
            "shuffle_mean": s["shuffle_mean"], "shuffle_min": s["shuffle_min"], "shuffle_max": s["shuffle_max"],
            "shuffle_at_or_above": s["shuffle_at_or_above"], "shuffles": s["shuffles"],
            "empirical_p_upper": p,
            "per_lag_shuffle_solvable_fraction_at_k4_solvable_lags": {str(l): s["per_lag_shuffle_solvable_fraction"][l - 1] for l in inf},
            "witnesses": {str(l): cells[(c, sg, l)]["witness_alphabet"] for l in inf},
        })
    hist = selfk["histogram"]
    nh = selfk.get("shuffle_histograms")
    mean = lambda h: sum(m * x for m, x in enumerate(h)) / sum(h)
    self_null = {}
    if nh:
        means = [mean(h) for h in nh]
        k4m = mean(hist)
        self_null = {
            "k4_mean_matches_per_config": k4m,
            "chance_mean_matches": 24 / 26,
            "shuffle_mean_matches_mean": sum(means) / len(means),
            "shuffle_mean_matches_min": min(means), "shuffle_mean_matches_max": max(means),
            "shuffles_with_mean_at_or_below_k4": sum(1 for m in means if m <= k4m),
            "shuffles_with_mean_at_or_above_k4": sum(1 for m in means if m >= k4m),
        }
        print("self-key mean matches", self_null)
    cb = selfk["configs_at_best"]
    null_cb = selfk["shuffle_configs_at_or_above_k4_best"]
    result = {
        "id": "H10-04",
        "preregistration_sha256": sha,
        "preregistration_sha256_expected": "d563c1f8faf4d467949621b8176bbc798823dd5b83cbe5db3527b5efa6552a5b",
        "conventions": "Vigenere c=p+k, Beaufort c=k-p, variant Beaufort c=p-k (mod 26) on alphabet indices; lags 1..=96; anchors zero-based 21..=33 EASTNORTHEAST, 63..=73 BERLINCLOCK",
        "solver": "exact: CRT split Z26 = Z13 x Z2, branch on residues mod 13 with per-constraint forward checking, GF(2) parity system in an incremental XOR basis (crt.rs); budget 2e9 nodes per cell",
        "controls": control,
        "autokey_cells": rows,
        "autokey_max_nodes_k4": max(r["nodes"] for r in auto["k4_cells"]),
        "autokey_max_nodes_any_shuffle_cell": auto["max_nodes_any_shuffle_cell"],
        "autokey_undecided_cells_k4": sum(1 for r in auto["k4_cells"] if r["verdict"] == "undecided"),
        "autokey_undecided_cells_shuffles": sum(s["shuffle_undecided_cells"] for s in auto["summary"]),
        "selfkey_f": {
            "routes": selfk["routes"], "route_max_width": selfk["route_max_width"],
            "route_variant_counts": selfk["route_variant_counts"],
            "tableau_key_configs": selfk["tableau_key_configs"], "configs": selfk["configs"],
            "full_match_configs": selfk["full_match_configs"],
            "expected_full_by_chance": selfk["expected_full_by_chance"],
            "histogram": hist,
            "expected_at_least_m_by_binomial": selfk["expected_at_least_m_by_binomial"],
            "best_partial": selfk["best_partial"],
            "best_partial_by_route_variant": selfk["best_partial_by_route_variant"],
            "configs_at_best": cb,
            "best_examples": selfk["best_examples"],
            "shuffles": selfk["shuffles"],
            "shuffle_best_min": min(selfk["shuffle_best"]), "shuffle_best_max": max(selfk["shuffle_best"]),
            "shuffle_best_at_or_above_k4": selfk["shuffle_best_at_or_above_k4"],
            "shuffle_configs_at_or_above_k4_best_mean": sum(null_cb) / len(null_cb),
            "shuffle_configs_at_or_above_k4_best_min": min(null_cb),
            "shuffle_configs_at_or_above_k4_best_max": max(null_cb),
            "shuffles_with_at_most_k4_count_at_best": sum(1 for x in null_cb if x <= cb),
            "shuffle_full_match_total": selfk["shuffle_full_match_total"],
            "mean_match_comparison": self_null,
        },
        "cross_checks": {
            "python_independent": indep,
            "rust_dfs26_vs_crt": {k: v for k, v in cross.items()},
        },
    }
    with open(os.path.join(HERE, "result.json"), "w") as f:
        json.dump(result, f, indent=1)
    print("wrote result.json; prereg sha ok:", sha == result["preregistration_sha256_expected"])


if __name__ == "__main__":
    main()
