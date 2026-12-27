import sys, json, random, subprocess
sys.path.insert(0, "results/key-source-batch-v1/g2-schedules-verify/common")
import vc
rnd = random.Random(4004)
surv, bests = 0, []
for _ in range(100):
    l = list(vc.K4); rnd.shuffle(l)
    r = json.loads(subprocess.run(["./h904/target/release/h904", "".join(l), "sub12"], capture_output=True, text=True).stdout)
    assert r["configs"] == 1175 * 25 * 26 * 12
    surv += r["hist"][24]; bests.append(max(i for i, v in enumerate(r["hist"]) if v))
res = {"shuffles": 100, "survivors_24": surv, "best_hist": {str(b): bests.count(b) for b in sorted(set(bests))},
       "k4_familywise_expected_at_11": 3136721250 * vc.binom_tail(24, 11), "full_match_expectation": 3136721250 * 26.0 ** -24}
print(res); json.dump(res, open("shuffle_null.json", "w"), indent=1)
