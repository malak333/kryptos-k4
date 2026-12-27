"""H9-05 control: plant random (alpha,a,b,d,numbering) on anchor-bearing synthetic plaintext; must be unique or
near-unique 24/24 survivor; Bean consistency must hold for the plant's survivors only if the synthetic CT has the
same R->P coincidence (it need not), so here we check the plant's key equivalence instead."""
import sys, json
sys.path.insert(0, "results/key-source-batch-v1/g2-schedules/common")
sys.path.insert(0, "results/key-source-batch-v1/g2-schedules/H9-05")
import numpy as np
import reg
from prog import scan, encrypt, decrypt, UNITS, NUMB

rng = np.random.default_rng(905)
out = []
for t in range(5):
    (pl, Np), (cl, Nc) = NUMB[rng.integers(2)], NUMB[rng.integers(2)]
    al = UNITS[rng.integers(12)]; a, b, d = (int(x) for x in rng.integers(0, 26, 3))
    pt = reg.synthetic_plain(rng)
    ct = encrypt(pt, Np, Nc, al, a, b, d)
    assert decrypt(ct, Np, Nc, al, a, b, d) == pt
    res = scan(ct, reg.ANCHORS)
    plant = {"N_p": pl, "N_c": cl, "alpha": al, "a": a, "b": b, "d": d}
    found = plant in res["full"]
    # duplicates: configs producing identical keystream at anchors -> report whether they decrypt identically
    dup = [f for f in res["full"] if f != plant]
    same_text = [decrypt(ct, dict(NUMB)[f["N_p"]], dict(NUMB)[f["N_c"]], f["alpha"], f["a"], f["b"], f["d"]) == pt for f in dup]
    out.append({"plant": plant, "recovered": found, "n_full": len(res["full"]), "others": dup, "others_decrypt_identically": same_text})
    print(plant, found, len(res["full"]), dup, same_text)
    assert found
json.dump(out, open(sys.argv[1], "w"), indent=1)
