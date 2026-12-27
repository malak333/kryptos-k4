import sys, os, json
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from h918lib import *
base, perms, dups = h918_permutations()
allp = []
for rotation, name in (("rotate-cw", "columns-up"), ("rotate-ccw", "columns-down-rtl")):
    for w1, w2 in ((24, 8), (8, 24)):
        o = compose(grid_route(name, w1), grid_route(name, w2))
        allp += [(f"double-{rotation} widths={w1},{w2}", o), (f"double-{rotation} widths={w1},{w2} inverse", inverse(o))]
pd = {tuple(p): l for l, p in perms}
for l, p in allp:
    print(l, "->", pd.get(tuple(p)))
# independent recheck of best config by direct decryption and anchor count
data, _ = load_corpora()
cd = {c[0]: c for c in configs18()}; od = dict(ORDERS); pdl = dict(perms)
d = json.load(open("result.json"))
for h in d["k4"]["configs_at_best"]:
    _, t, ka = cd[h["config"]]
    pt = decrypt_full(pdl[h["permutation"]], od[h["order"]], t, ka, data[h["corpus"]], h["offset"])
    print(h["matches"], sum(pt[p] == ANCHORS[p] for p in ANCHORS), pt[21:34], pt[63:74])
