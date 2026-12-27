"""H9-12 control: plant PALIMPSEST o=3 (+) + ABSCISSA o=6 (-), KRYPTOS alphabet, s0=+1 on anchor-bearing synthetic
plaintext; must be recovered at 24/24, duplicates listed. Plus single-word (zero weight) plant recovery."""
import sys, json
sys.path.insert(0, "results/key-source-batch-v1/g2-schedules/common")
sys.path.insert(0, "results/key-source-batch-v1/g2-schedules/H9-12")
import numpy as np
import reg
from layer import scan, encrypt, decrypt, keystream

rng = np.random.default_rng(912)
pt = reg.synthetic_plain(rng)
cfg = ("kryptos", reg.KRY, ("PALIMPSEST", "ABSCISSA"), (3, 6), (1, 1, -1))
ct = encrypt(pt, cfg)
assert decrypt(ct, cfg) == pt
hist, full, _ = scan(ct, reg.ANCHORS)
plant = {"alphabet": "kryptos", "words": ["PALIMPSEST", "ABSCISSA"], "phases": [3, 6], "s0": 1, "signs": [1, -1]}
found = any({k: v for k, v in d.items() if k != "score"} == plant for d, _ in full)
dups = [{**d, "decrypts_identically": decrypt(ct, c) == pt, "same_keystream_97": keystream(c[1], c[2], c[3], c[4]) == keystream(cfg[1], cfg[2], cfg[3], cfg[4])} for d, c in full]
print(found, len(full), dups)
assert found
# single-word plant: KRYPTOS keyword, standard alphabet, phase 2, Beaufort-style (s0=-1, s=+1)
cfg1 = ("standard", reg.STD, ("KRYPTOS",), (2,), (-1, 1))
ct1 = encrypt(pt, cfg1)
h1, f1, _ = scan(ct1, reg.ANCHORS, sizes=(1,))
found1 = any(d["words"] == ["KRYPTOS"] and d["phases"] == [2] and d["s0"] == -1 and d["signs"] == [1] and d["alphabet"] == "standard" for d, _ in f1)
print(found1, len(f1))
assert found1
json.dump({"plant": plant, "recovered_at_24": found, "n_full": len(full), "full_score_configs": dups, "plant_histogram": hist,
           "single_word_plant": {"plant": "KRYPTOS phase 2 standard s0=-1 s=+1", "recovered": found1, "n_full": len(f1)}}, open(sys.argv[1], "w"), indent=1)
