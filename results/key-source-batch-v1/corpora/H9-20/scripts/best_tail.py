"""Uniform tail probability at the best K4 score (context only)."""
import sys, json, importlib.util
spec = importlib.util.spec_from_file_location("h920", sys.argv[1]); m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
letters = [ord(c) - 65 for c in open(sys.argv[2]).read() if "A" <= c <= "Z"]
model = m.Model(letters[:len(letters)//2])
best = json.load(open(sys.argv[3]))[0]
dp = m.uniform_dp(model, [13, 11], best["score"])
n = 8103
out = {"best": best, "uniform_tail_at_best_bounds": [dp["lower_bound"], dp["upper_bound"]],
       "familywise_expected_at_or_above_best": [n*dp["lower_bound"], n*dp["upper_bound"]],
       "p_any_of_8103_at_or_above_best": [1-(1-dp["lower_bound"])**n, 1-(1-dp["upper_bound"])**n]}
print(json.dumps(out, indent=1)); json.dump(out, open(sys.argv[4], "w"), indent=1)
