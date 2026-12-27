"""H9-10 control. (1) Plant KRYPTOS Vigenere period 6 under the deletion index (b) and under restart (a), with W's
inserted at one-based 21,37,49,59,75 (W never enciphered); both plants must be recovered (cell survives, recovered
key = planted key on the anchor classes, G cell solvable). (2) Null: 1,000 draws of five random non-anchor
'null' positions in K4; survivor counts of the free-key cells (Treg, a and b) must match configs x 26^-c."""
import sys, json
sys.path.insert(0, "results/key-source-batch-v1/g2-schedules/common")
sys.path.insert(0, "results/key-source-batch-v1/g2-schedules/H9-10")
import numpy as np
import reg
from wstop import (W_REG, offset_matrix, classes_restart, classes_delete, free_cell, run_g, run_free, T6_IDX)

rng = np.random.default_rng(1001)
KRYV = [i for i, t in enumerate(reg.TABLEAUX) if t[0] == "kryptos" and t[2] == "kryptos" and t[4] == "vigenere"][0]
tab = reg.TABLEAUX[KRYV]
out = {"plants": []}
for var in ("a", "b"):
    key6 = [int(x) for x in rng.integers(0, 26, 6)]
    while True:
        pt = reg.synthetic_plain(rng)
        ws = set(W_REG)
        if var == "a":
            starts = [0] + [w + 1 for w in W_REG]
            jj = {q: q - max(s for s in starts if s <= q) for q in range(97) if q not in ws}
        else:
            nonw = [q for q in range(97) if q not in ws]
            jj = {q: r for r, q in enumerate(nonw)}
        ct = "".join("W" if q in ws else reg.encrypt(tab, pt[q], [key6[jj[q] % 6]]) for q in range(97))
        if [i for i, c in enumerate(ct) if c == "W"] == W_REG:
            break
    O = offset_matrix(ct, reg.ANCHORS)
    cls = (classes_restart if var == "a" else classes_delete)(W_REG, 6)
    ok, sc, c = free_cell(O, cls)
    recovered_key = {int(l): int(O[KRYV][cls == l][0]) for l in np.unique(cls)}
    key_match = all(recovered_key[l] == key6[l] for l in recovered_key)
    g = run_g(ct, reg.ANCHORS, W_REG)
    gkey = f"a/L6" if var == "a" else "b/p6"
    surv = [reg.tlabel(reg.TABLEAUX[i]) for i in np.nonzero(ok)[0]]
    rec = {"variant": var, "planted_key": key6, "cell_c": c, "plant_survives": bool(ok[KRYV]), "recovered_key_matches": key_match,
           "survivors_in_cell_Treg": surv, "G_cell_solvable": g[gkey]}
    print(rec)
    assert ok[KRYV] and key_match and g[gkey]
    out["plants"].append(rec)

# (2) null draws
O = offset_matrix(reg.CT, reg.ANCHORS)
nonanchor = [q for q in range(97) if q not in reg.ANCHORS]
tot_obs = {"decidable": 0, "undecidable": 0}
tot_exp = {"decidable": 0.0, "undecidable": 0.0}
draw_full_decidable = 0
for d in range(1000):
    wpos = sorted(int(x) for x in rng.choice(nonanchor, 5, replace=False))
    for cell in run_free(O, wpos):
        if cell["tableau_set"] != "Treg":
            continue
        key = "decidable" if cell["decidable"] else "undecidable"
        tot_obs[key] += len(cell["survivors"])
        tot_exp[key] += cell["expected_full_by_chance"]
out["null_draws"] = {"draws": 1000, "observed_survivors": tot_obs, "expected_survivors": tot_exp}
print(out["null_draws"])
json.dump(out, open(sys.argv[1], "w"), indent=1)
