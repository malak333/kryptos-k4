import sys, os; sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import numpy as np, json
import multiprocessing as mp
from vcore import *
labels, table = build_tableaux()
obs = summary(stats(keys_for(table, CT))); names = list(obs)
NEXT = int(sys.argv[1])
def row(s): return [summary(stats(keys_for(table, shuffled(CT, s))))[n] for n in names]
with mp.get_context("fork").Pool(10) as pool:
    NE = np.array(pool.map(row, range(201, 201 + NEXT), chunksize=20))
np.save("null_ext.npy", NE)
N0 = np.load("null200.npy")
M = len(NE); P = np.empty(NE.shape)
for j in range(NE.shape[1]):
    srt = np.sort(NE[:, j]); P[:, j] = (M - np.searchsorted(srt, NE[:, j], side="left")) / M
minp = P.min(1)
pobs = np.array([((NE[:, j] >= obs[n]).sum() + 1) / (M + 1) for j, n in enumerate(names)])
res = {"seeds": [201, 200 + NEXT], "observed": obs, "stats": {}}
for j, n in enumerate(names):
    res["stats"][n] = dict(mean=float(NE[:, j].mean()), sd=float(NE[:, j].std(ddof=1)), p_ext=float(pobs[j]),
                           p200=float(((N0[:, j] >= obs[n]).sum() + 1) / 201),
                           wy_all=float(((minp <= pobs[j]).sum() + 1) / (M + 1)))
res["min_p_ext"] = float(pobs.min()); res["null_frac_minp_le"] = float((minp <= pobs.min()).mean())
json.dump(res, open("null_ext_result.json", "w"), indent=1)
for n, v in res["stats"].items(): print(f"{n:12s} obs={obs[n]:7d} mean={v['mean']:10.2f} sd={v['sd']:8.2f} p200={v['p200']:.4f} pext={v['p_ext']:.4f} WY={v['wy_all']:.3f}")
print("min p", res["min_p_ext"], "null frac minp<=", res["null_frac_minp_le"])
