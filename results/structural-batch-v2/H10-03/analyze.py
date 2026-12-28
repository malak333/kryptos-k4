#!/usr/bin/env python3
"""Aggregate H10-03 raw outputs into result.json and the tables of summary.md.

Inputs (raw/): score.json, exact_repo_b2e7.jsonl, heavy_repo_*_b2e8.jsonl,
exact_indep_reps_b2e6.jsonl, null_cheap.json, null_d_b1e5.json, control.json,
and the archived F22 run results/eliminations/anchor-elimination-v6/result.json.
"""
import glob
import json
import os
import statistics
from collections import defaultdict

import canon

HERE = os.path.dirname(os.path.abspath(__file__))
RAW = os.path.join(HERE, "raw")
ARCH = os.path.join(HERE, "..", "..", "eliminations", "anchor-elimination-v6", "result.json")

CELLS = [(p, s) for p in range(1, 27) for s in range(p)]
VACUOUS = [(p, s) for p, s in CELLS if canon.checks(p, s) == 0]
QKEYS = [(k, sg) for k in ("quagmire-i", "quagmire-ii", "quagmire-iii", "quagmire-iv")
         for sg in ("vigenere-or-variant", "beaufort")]
CLASS = {}
for members in canon.classes().values():
    for c in members:
        CLASS[c] = canon.partition(*c)


def jl(path):
    with open(path) as f:
        return [json.loads(l) for l in f if l.strip()]


def load_exact():
    """Evidence per (kind, sign, partition): list of (source, result, nodes, cell)."""
    ev = defaultdict(list)
    for r in jl(os.path.join(RAW, "exact_repo_b2e7.jsonl")):
        ev[(r["kind"], r["sign"], CLASS[(r["period"], r["shift"])])].append(
            ("repo@2e7", r["result"], r["nodes"], (r["period"], r["shift"])))
    for path in sorted(glob.glob(os.path.join(RAW, "heavy_repo_*.jsonl"))):
        tag = "repo@" + path.split("_b")[-1].split(".")[0]
        for r in jl(path):
            cl = CLASS[(r["period"], r["shift"])]
            ev[(r["kind"], r["sign"], cl)].append((tag, r["result"], r["nodes"], (r["period"], r["shift"])))
            # Quagmire IV: Beaufort is Vigenere with the plaintext alphabet reflected.
            if r["kind"] == "quagmire-iv":
                other = "beaufort" if r["sign"] == "vigenere-or-variant" else "vigenere-or-variant"
                ev[(r["kind"], other, cl)].append((tag + " (reflected sign)", r["result"], r["nodes"],
                                                   (r["period"], r["shift"])))
    for r in jl(os.path.join(RAW, "exact_indep_reps_b2e6.jsonl")):
        ev[(r["kind"], r["sign"], CLASS[(r["period"], r["shift"])])].append(
            ("independent@2e6", r["result"], r["nodes"], (r["period"], r["shift"])))
    arch = json.load(open(ARCH))
    for r in arch["quagmire_exact_any_alphabet"]:
        res = {"possible": "solvable"}.get(r["result"], r["result"])
        ev[(r["kind"], r["sign"], CLASS[(r["period"], 0)])].append(
            ("archived F22 repo@2e9", res, r["nodes"], (r["period"], 0)))
    return ev


def decide(evs):
    decided = {e[1] for e in evs if e[1] != "undecided"}
    if len(decided) > 1:
        return "discrepancy"
    if decided:
        return decided.pop()
    return "undecided"


def main():
    score = json.load(open(os.path.join(RAW, "score.json")))
    ev = load_exact()
    out = {"hypothesis": "H10-03", "cells": len(CELLS), "vacuous_cells_zero_checks": VACUOUS,
           "distinct_column_partitions": len(set(CLASS.values()))}

    # ---------------- exact verdicts per cell
    exact = {}
    discrepancies = []
    for k, sg in QKEYS:
        for c in CELLS:
            evs = ev[(k, sg, CLASS[c])]
            v = decide(evs)
            if v == "discrepancy":
                discrepancies.append({"kind": k, "sign": sg, "cell": c, "evidence": evs})
            exact[(k, sg, c)] = (v, evs)
    # Within-class consistency of the repo stage-1 run (empirical check that
    # cells with the same partition behave identically).
    class_incons = []
    by = defaultdict(set)
    for r in jl(os.path.join(RAW, "exact_repo_b2e7.jsonl")):
        if r["result"] != "undecided":
            by[(r["kind"], r["sign"], CLASS[(r["period"], r["shift"])])].add(r["result"])
    for key, v in by.items():
        if len(v) > 1:
            class_incons.append(str(key))
    out["class_consistency_violations"] = class_incons
    out["solver_discrepancies"] = discrepancies

    # ---------------- shift-0 validation against the archived F22 table
    arch = {(r["kind"], r["sign"], r["period"]): r for r in json.load(open(ARCH))["quagmire_exact_any_alphabet"]}
    val = {"cells": 0, "result_and_nodes_match": 0, "result_match": 0, "not_reached_at_2e7": [],
           "independent_cells": 0, "independent_match": 0, "independent_undecided": 0, "mismatches": []}
    for r in jl(os.path.join(RAW, "exact_repo_b2e7.jsonl")):
        if r["shift"] != 0:
            continue
        a = arch[(r["kind"], r["sign"], r["period"])]
        ares = {"possible": "solvable"}.get(a["result"], a["result"])
        val["cells"] += 1
        if r["result"] == "undecided" and a["nodes"] > 20_000_000:
            val["not_reached_at_2e7"].append([r["kind"], r["sign"], r["period"], a["nodes"]])
        elif r["result"] == ares and r["nodes"] == a["nodes"]:
            val["result_and_nodes_match"] += 1
        else:
            val["mismatches"].append([r["kind"], r["sign"], r["period"], r["result"], r["nodes"], ares, a["nodes"]])
    for r in jl(os.path.join(RAW, "exact_indep_reps_b2e6.jsonl")):
        if r["shift"] != 0:
            continue
        a = arch[(r["kind"], r["sign"], r["period"])]
        ares = {"possible": "solvable"}.get(a["result"], a["result"])
        val["independent_cells"] += 1
        if r["result"] == "undecided":
            val["independent_undecided"] += 1
        elif r["result"] == ares:
            val["independent_match"] += 1
        else:
            val["mismatches"].append(["independent", r["kind"], r["sign"], r["period"], r["result"], ares])
    out["shift0_validation_vs_archived_F22"] = val

    # ---------------- per family / period tables
    def table(get):
        rows = {}
        for p in range(1, 27):
            row = defaultdict(list)
            for s in range(p):
                if (p, s) in VACUOUS:
                    row["vacuous"].append(s)
                row[get(p, s)].append(s)
            rows[p] = dict(row)
        return rows

    fam_b = {(r["period"], r["shift"]): r["solvable"] for r in score["family_b"]}
    out["family_b_general_periodic"] = table(lambda p, s: "solvable" if fam_b[(p, s)] else "impossible")
    for k, sg in QKEYS:
        out[f"family_{k}_{sg}"] = table(lambda p, s, k=k, sg=sg: exact[(k, sg, (p, s))][0])
    fam_a = {(r["period"], r["shift"]): r for r in score["family_a"]}
    out["family_a_registered_tableaux"] = {
        p: [{"shift": s, "fitting": fam_a[(p, s)]["fitting"], "checks": fam_a[(p, s)]["checks"],
             "expected_if_independent": round(fam_a[(p, s)]["expected_independent"], 3),
             "labels_if_at_most_40": fam_a[(p, s)]["labels"]}
            for s in range(p) if fam_a[(p, s)]["fitting"] > 0]
        for p in range(1, 27)}
    out["family_a_standard_or_kryptos_same_alphabet_fits"] = score["family_a_standard_kryptos_fits"]

    # ---------------- undecided detail
    out["undecided_cells"] = [
        {"kind": k, "sign": sg, "period": c[0], "shift": c[1], "deltas": canon.deltas(*c),
         "max_nodes_searched": max(e[2] for e in evs)}
        for (k, sg, c), (v, evs) in exact.items() if v == "undecided"]
    out["archived_transfer"] = [
        {"kind": k, "sign": sg, "period": c[0], "shift": c[1],
         "decided_by": [e for e in evs if e[1] != "undecided" and e[0].startswith("archived")],
         "result": v}
        for (k, sg, c), (v, evs) in exact.items()
        if v != "undecided" and all(e[1] == "undecided" for e in evs if not e[0].startswith("archived"))]

    # ---------------- robustness of F15-F22 eliminations
    def robust(get, periods):
        res = {}
        for p in periods:
            vals = [get(p, s) for s in range(p)]
            if all(v == "impossible" for v in vals):
                res[p] = "impossible at every shift"
            else:
                res[p] = {"solvable_shifts": [s for s in range(p) if vals[s] == "solvable"],
                          "undecided_shifts": [s for s in range(p) if vals[s] == "undecided"],
                          "vacuous_shifts": [s for s in range(p) if (p, s) in VACUOUS]}
        return res

    claims = {
        "F15 general periodic substitution": ("b", [1, 2, 3, 4, 5, 6, 7, 9, 10, 14, 15, 17, 21, 25]),
        "F19/F22 quagmire-i": ("quagmire-i", [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 14, 15, 17, 18, 20, 21, 22, 25]),
        "F19/F22 quagmire-ii": ("quagmire-ii", [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 17, 18, 21, 22, 25]),
        "F21/F22 quagmire-iii vigenere-or-variant": (("quagmire-iii", "vigenere-or-variant"), list(range(1, 27))),
        "F21/F22 quagmire-iii beaufort": (("quagmire-iii", "beaufort"), list(range(1, 23)) + [24, 25]),
        "F21 quagmire-iv": (("quagmire-iv", "vigenere-or-variant"), [1, 2, 3, 4, 5, 6, 7, 9, 10, 11, 12, 14, 15, 17, 18, 21, 22, 25]),
    }
    rob = {}
    for name, (fam, periods) in claims.items():
        if fam == "b":
            get = lambda p, s: "solvable" if fam_b[(p, s)] else "impossible"
        elif isinstance(fam, str):
            # Quagmire I/II: both signs must agree (reflection); use the union.
            def get(p, s, fam=fam):
                vs = {exact[(fam, sg, (p, s))][0] for sg in ("vigenere-or-variant", "beaufort")}
                return "solvable" if "solvable" in vs else ("undecided" if "undecided" in vs else "impossible")
        else:
            get = lambda p, s, fam=fam: exact[(fam[0], fam[1], (p, s))][0]
        r = robust(get, periods)
        rob[name] = {"shift0_impossible_periods": periods,
                     "survive_every_shift": [p for p in periods if r[p] == "impossible at every shift"],
                     "detail": r}
    # Standard/Kryptos tableaux (F15 Vigenere/Beaufort/variant, periods 1-26).
    sk_fit = {(r["period"], r["shift"]) for r in score["family_a_standard_kryptos_fits"]}
    rob["F15 Vigenere/Beaufort/variant, standard or Kryptos alphabet"] = {
        "shift0_impossible_periods": list(range(1, 27)),
        "survive_every_shift": [p for p in range(1, 27) if not any((p, s) in sk_fit for s in range(p))],
        "fitting_cells": sorted(sk_fit),
        "fitting_cells_all_vacuous": all(c in VACUOUS for c in sk_fit)}
    out["robustness_of_F15_F22"] = rob

    # ---------------- shuffle nulls
    nc = json.load(open(os.path.join(RAW, "null_cheap.json")))
    ncells = [tuple(c) for c in nc["cells"]]
    assert ncells == CELLS
    keep = [i for i, c in enumerate(CELLS) if c not in VACUOUS]

    def tot(v):
        return sum(int(v[i]) for i in keep)

    def null_stat(k4, null):
        return {"k4": k4, "null_mean": round(statistics.mean(null), 2), "null_sd": round(statistics.pstdev(null), 2),
                "null_min": min(null), "null_max": max(null), "shuffles": len(null),
                "p_upper": (sum(x >= k4 for x in null) + 1) / (len(null) + 1),
                "p_lower": (sum(x <= k4 for x in null) + 1) / (len(null) + 1)}

    rows = nc["rows"]
    k4a = [fam_a[c]["fitting"] for c in CELLS]
    k4b = [fam_b[c] for c in CELLS]
    nulls = {
        "a_total_fitting_tableaux_nonvacuous_cells": null_stat(tot(k4a), [tot(r["a"]) for r in rows]),
        "b_solvable_cells_nonvacuous": null_stat(tot(k4b), [tot(r["b"]) for r in rows]),
    }
    for k, key in (("quagmire-i", "exact_i"), ("quagmire-ii", "exact_ii")):
        k4 = [exact[(k, "vigenere-or-variant", c)][0] == "solvable" for c in CELLS]
        nulls[f"{k}_solvable_cells_nonvacuous"] = null_stat(tot(k4), [tot([x == "solvable" for x in r[key]]) for r in rows])
        nulls[f"{k}_null_undecided_cells"] = sum(x == "undecided" for r in rows for x in r[key])
    # per-period nulls for (a) and (b)
    per_p = {}
    for p in range(1, 27):
        idx = [i for i, c in enumerate(CELLS) if c[0] == p and c not in VACUOUS]
        if not idx:
            continue
        sa = lambda v: sum(int(v[i]) for i in idx)
        per_p[p] = {"a": null_stat(sa(k4a), [sa(r["a"]) for r in rows]),
                    "b": null_stat(sa(k4b), [sa(r["b"]) for r in rows])}
    nulls["per_period"] = per_p
    # (d) null at budget 1e5 on class representatives, weighted by class size.
    nd_path = os.path.join(RAW, "null_d_b1e5.json")
    if os.path.exists(nd_path) and os.path.getsize(nd_path) > 0:
        nd = json.load(open(nd_path))
        reps = [tuple(c) for c in nd["cells"]]
        weight = {}
        for c in CELLS:
            if c in VACUOUS:
                continue
            weight.setdefault(CLASS[c], 0)
            weight[CLASS[c]] += 1
        wrep = [weight.get(CLASS[c], 0) for c in reps]
        budget = nd["budget"]
        # K4 statistic at the same budget: solvable found within `budget` nodes by the repo search.
        k4rep = {}
        for r in jl(os.path.join(RAW, "exact_repo_b2e7.jsonl")):
            k4rep[(r["kind"], r["sign"], (r["period"], r["shift"]))] = (r["result"] == "solvable" and r["nodes"] <= budget)
        bykind = defaultdict(list)
        undec = defaultdict(int)
        for r in nd["rows"]:
            key = (r["kind"], r["sign"])
            bykind[key].append(sum(w for w, x in zip(wrep, r["results"]) if x == "solvable"))
            undec[key] += sum(w for w, x in zip(wrep, r["results"]) if x == "undecided")
        for key, null in bykind.items():
            k4 = sum(w for w, c in zip(wrep, reps) if k4rep[(key[0], key[1], c)])
            nulls[f"{key[0]}_{key[1]}_solvable_cells_nonvacuous_at_budget_{budget}"] = dict(
                null_stat(k4, null), null_undecided_cell_weight_total=undec[key])
    out["shuffle_nulls"] = nulls

    # ---------------- planted control summary
    ctl = json.load(open(os.path.join(RAW, "control.json")))
    cd = defaultdict(lambda: defaultdict(int))
    for r in ctl["families_c_d"]:
        k = f'{r["kind"]}/{r["sign"]}'
        cd[k]["trials"] += 1
        cd[k]["true_repo_" + r["repo"]] += 1
        cd[k]["true_independent_" + r["independent"]] += 1
        for a, b in r["wrong_shift"]:
            cd[k]["wrong_shift_repo_" + a] += 1
            if a != b and "undecided" not in (a, b):
                cd[k]["wrong_shift_solver_disagreements"] += 1
        cd[k]["random_ct_repo_" + r["random_ct_repo"]] += 1
        if r["period"] <= 12:
            cd[k]["random_ct_p_le_12_trials"] += 1
            cd[k]["random_ct_p_le_12_repo_" + r["random_ct_repo"]] += 1
        if r["random_ct_repo"] != r["random_ct_independent"] and "undecided" not in (r["random_ct_repo"], r["random_ct_independent"]):
            cd[k]["random_ct_solver_disagreements"] += 1
    out["planted_control"] = {"family_a": ctl["family_a"], "family_b": ctl["family_b"],
                              "families_c_d": {k: dict(v) for k, v in cd.items()}}
    json.dump(out, open(os.path.join(HERE, "result.json"), "w"), indent=1, default=list)
    print(json.dumps({"discrepancies": len(discrepancies), "class_inconsistencies": class_incons,
                      "undecided": len(out["undecided_cells"])}, default=list))


if __name__ == "__main__":
    main()
