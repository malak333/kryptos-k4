"""H9-04 registered control: (1) plant random (tableau, m, s, b, a) on anchor-bearing synthetic plaintext,
scan all 4,107 tableaux, require the plant at 24/24 (list key-equivalent duplicates);
(2) standard/KRYPTOS subset (12 tableaux: P,Q in {standard,kryptos}, 3 signs) on 100 K4 shuffles: expect 0 survivors."""
import sys, json
sys.path.insert(0, "results/key-source-batch-v1/g2-schedules/common")
sys.path.insert(0, "results/key-source-batch-v1/g2-schedules/H9-04")
import numpy as np
import reg
from alberti import scan, keystream, MS

rng = np.random.default_rng(904)
out = {"plants": []}
for trial in range(2):
    ti = int(rng.integers(len(reg.TABLEAUX)))
    m = int(rng.integers(2, 49)); s = int(rng.integers(m)); b = int(rng.integers(1, 26)); a = int(rng.integers(26))
    t = reg.TABLEAUX[ti]
    pt = reg.synthetic_plain(rng)
    ct = reg.encrypt(t, pt, keystream(m, s, b, a))
    assert reg.decrypt(t, ct, keystream(m, s, b, a)) == pt
    res = scan(ct, reg.ANCHORS, reg.TABLEAUX)
    found = any(f["tableau_index"] == ti and (f["m"], f["s"], f["b"], f["a"]) == (m, s, b, a) for f in res["full"])
    # every reported full config must reproduce the anchors when re-encrypted (independent check)
    verified = all(all(reg.encrypt(reg.TABLEAUX[f["tableau_index"]], reg.ANCHORS[q], [keystream(f["m"], f["s"], f["b"], f["a"])[q]]) == ct[q] for q in reg.POS) for f in res["full"])
    out["plants"].append({"plant": {"tableau": reg.tlabel(t), "m": m, "s": s, "b": b, "a": a}, "recovered_at_24": found,
                          "n_full_score": len(res["full"]), "all_full_verified_by_reencryption": verified,
                          "full_score_configs": res["full"][:200], "configs": int(sum(res["hist"]))})
    print(out["plants"][-1]["plant"], found, len(res["full"]), verified)
    assert found and verified

sub = [t for t in reg.TABLEAUX if t[0] in ("standard", "kryptos") and t[2] in ("standard", "kryptos")]
assert len(sub) == 12
surv, bests = 0, []
letters = list(reg.CT)
for k in range(100):
    rng.shuffle(letters)
    res = scan("".join(letters), reg.ANCHORS, sub)
    surv += len(res["full"]); bests.append(res["best"])
out["shuffle_null"] = {"tableaux": [reg.tlabel(t) for t in sub], "shuffles": 100, "configs_per_shuffle": 1175 * 25 * 26 * 12,
                       "total_24_survivors": surv, "best_score_per_shuffle_hist": {str(v): bests.count(v) for v in sorted(set(bests))}}
print(out["shuffle_null"])
assert surv == 0
json.dump(out, open(sys.argv[1], "w"), indent=1)
