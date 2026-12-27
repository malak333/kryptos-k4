import json, math
D = "results/key-source-batch-v1/g4-chao-trifid/H9-07"
lines = open(D + "/k4_scan_raw.txt").read().splitlines()
cfg = int(lines[0].split()[1]); best = int(lines[1].split()[1]); hist = list(map(int, lines[2].split()[1:]))
bests = [l.split()[1:] for l in lines if l.startswith("BEST")]
full = [l for l in lines if l.startswith("FULL")]
def tail(c, k, p=1/26): return sum(math.comb(c, j) * p**j * (1-p)**(c-j) for j in range(k, c+1))
classes = {}
for n1, r1, n2, r2, pt in bests: classes.setdefault((n1, n2, (int(r1)-int(r2)) % 26), []).append((int(r1), int(r2), pt))
exp_hist = [cfg * math.comb(24, j) * (1/26)**j * (25/26)**(24-j) for j in range(25)]
res = {"hypothesis": "H9-07", "configs_tested": cfg,
  "distinct_configs_after_joint_rotation_equivalence": cfg // 26,
  "best_score": best, "max_score": 24, "histogram_0_to_24": hist,
  "binomial_expected_histogram": [round(x, 2) for x in exp_hist],
  "n_full_score_configs": len(full), "full_score_configs": full,
  "best_configs_count": len(bests),
  "best_classes": [{"left": k[0], "right": k[1], "rotL_minus_rotR_mod26": k[2], "n_rotations": len(v),
                    "plaintext_pos1_74_example": v[0][2]} for k, v in classes.items()],
  "P_Bin24_ge_best": tail(24, best),
  "familywise_expected_registered": cfg * tail(24, best),
  "familywise_expected_distinct": cfg // 26 * tail(24, best),
  "control": json.load(open(D + "/control_result.json"))}
json.dump(res, open(D + "/result.json", "w"), indent=1)
print({k: v for k, v in res.items() if k not in ("control",)})
