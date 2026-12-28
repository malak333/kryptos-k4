import sys, os; sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import numpy as np, multiprocessing as mp
from vcore import *
labels, table = build_tableaux()
b = PAIRS.index((IDX[27], IDX[65])); keep = np.ones(len(PAIRS), bool); keep[b] = False
def f(ct):
    K = keys_for(table, ct); return int((K[:, PI[keep]] == K[:, PJ[keep]]).sum())
obs = f(CT)
with mp.get_context("fork").Pool(10) as pool:
    nul = np.array(pool.map(f, [shuffled(CT, s) for s in range(1, 201)]))
print("EQ_total excluding pair 27/65: K4", obs, "null mean", nul.mean(), "sd", nul.std(ddof=1), "p_upper", ((nul >= obs).sum() + 1) / 201, "p_lower", ((nul <= obs).sum() + 1) / 201)
