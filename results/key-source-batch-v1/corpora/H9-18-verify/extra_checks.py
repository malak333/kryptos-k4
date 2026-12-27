import json, random, sys
import numpy as np
sys.path.insert(0, "results/key-source-batch-v1/corpora/H9-18-verify")
from v918 import *
OUT = "results/key-source-batch-v1/corpora/H9-18-verify/"
res = json.load(open(OUT + "result.json"))
perms, _, _ = permutations()
theirs = json.load(open("results/key-source-batch-v1/corpora/H9-18/result.json"))["permutations"]
mine_set = {tuple(o) for _, o in perms}
their_set = {tuple(p["order"]) for p in theirs}
res["perm_set_equal_to_scorer"] = mine_set == their_set
print("perm sets equal:", mine_set == their_set, len(mine_set), len(their_set))
cor = load_corpora(); cfgs = configs()
# decrypt best
order = dict(perms)["global-reversal"]
cfg = [c for c in cfgs if cfg_label(c) == "variant-beaufort pt=kryptos ct=kryptos key=pt"][0]
C = [ord(ch) - 65 for ch in K4]
key = [int(x) for x in cor["carter-v1"][66222:66222 + N]]
P = decrypt(C, key, order, "A", cfg)
txt = "".join(chr(65 + x) for x in P)
key2 = [int(x) for x in cor["carter-v1-reversed"][216073:216073 + N]]
txt2 = "".join(chr(65 + x) for x in decrypt(C, key2, order, "B", cfg))
print(txt, txt == txt2)
res["best_decrypt"] = txt; res["best_decrypt_same_both"] = txt == txt2
rng = random.Random(7)
sh = []
for s in range(10):
    L = list(K4); rng.shuffle(L)
    h, _, _, _ = scan([ord(c) - 65 for c in L], perms, cor, cfgs)
    b = int(np.nonzero(h)[0].max()); sh.append(dict(best=b, n_at_best=int(h[b]))); print("shuffle", s, b, int(h[b]), flush=True)
res["my_shuffles"] = sh
json.dump(res, open(OUT + "result.json", "w"), indent=1)
