"""Assemble result.json from the run artefacts in the given directory."""
import sys, json
d = sys.argv[1]
L = lambda n: json.load(open(f"{d}/{n}"))
reg, uni, ctl, rep, hist, bt = (L("cli-registered.json"), L("uniform.json"), L("control.json"),
                                L("replica-check.json"), L("histogram.json"), L("best-tail.json"))
res = {
 "hypothesis": "H9-20", "promoted_candidate": False,
 "command": open(f"{d}/command.txt").read(),
 "corpus": {"file": "german-v1.txt", "sha256": "feb2c22041ce9d8d2f6f34e3f5dd19dc17f3d4235ac283ce6a4547ae4dec626f",
            "letters": 477573, "raw": "pg5323.txt sha256 fc2cc841038004b845426452f808e6537045604d66d2878c7007a8909e9240df",
            "normalization_rederived_identical": True},
 "registered_statistic": {k: reg[k] for k in reg if k != "top"},
 "top10_cli": reg["top"],
 "configs": 8103, "compatible": reg["compatible"],
 "expected_compatible_by_chance": {"cli_registered": reg["expected_compatible_by_chance"],
     "cli_95pct_upper_bound_0_of_200000": uni["expected_compatible_upper95_from_cli_samples"],
     "refined_mc_20M": uni["expected_compatible_mc"], "refined_exact_dp_bounds": uni["expected_compatible_dp_bounds"]},
 "uniform_pass_rate": {"cli": reg["uniform_pass_rate"], "mc_20M": uni["mc_pass_rate"],
     "exact_dp_bounds": [uni["dp_exact_bounds"]["lower_bound"], uni["dp_exact_bounds"]["upper_bound"]]},
 "poisson_p_value_P_X_ge_observed": 1.0,
 "batch_threshold": 0.002,
 "decision": "eliminated: 0 compatible vs expected about 0.02 (CLI 0.0); consistent with Poisson at the batch-corrected level",
 "best": bt["best"], "best_uniform_tail": bt["uniform_tail_at_best_bounds"],
 "best_familywise_expected": bt["familywise_expected_at_or_above_best"],
 "best_p_any_of_8103": bt["p_any_of_8103_at_or_above_best"],
 "histogram_k4_scores": hist,
 "full_score_configs": [], "full_score_note": "No exact-match test in H9-20; no configuration is compatible, so none is decrypted.",
 "control": ctl, "replica_check": rep,
}
json.dump(res, open(f"{d}/result.json", "w"), indent=1)
print("ok")
