"""Spot-check of the shuffle null with my own scanner: 100 K4 shuffles, n=3 (lin+aff) and n=4 cells."""
import json, random, math, sys
sys.argv = ["x"]
exec(open(__file__.rsplit("/",1)[0] + "/verify.py").read().split("# registered block counts")[0])
rng = random.Random(99)
tot = {"n3lin": 0, "n3aff": 0, "n4": 0}
for s in range(100):
    sh = list(K4); rng.shuffle(sh); sh = "".join(sh)
    for cell in CELLS:
        if cell[0] < 3: continue
        _, rs, _ = my_scan(sh, *cell)
        g = "n4" if cell[0] == 4 else ("n3aff" if cell[4] else "n3lin")
        tot[g] += math.prod(len(x) for x in rs)
print(tot)
json.dump({"shuffles": 100, "total_survivors": tot}, open(__file__.rsplit("/",1)[0] + "/null_spot.json", "w"))
