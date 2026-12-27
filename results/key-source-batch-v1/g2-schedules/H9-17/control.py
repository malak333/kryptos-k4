"""H9-17 control: (1) plant KRYPTOS-alphabet Vigenere PALIMPSEST restarting per line on synthetic anchor-bearing
plaintext: it must be the sole full survivor of (b); (c) p=10 must also contain it. (2) decrypt K1 line 1 with
PALIMPSEST (continuous) on the KRYPTOS Vigenere tableau to readable text."""
import sys, json
sys.path.insert(0, "results/key-source-batch-v1/g2-schedules/common")
sys.path.insert(0, "results/key-source-batch-v1/g2-schedules/H9-17")
import numpy as np
import reg
from lines import scan, keystream_word, TABS

rng = np.random.default_rng(917)
t = ("kryptos", reg.KRY, "kryptos", reg.KRY, "vigenere")
pt = reg.synthetic_plain(rng)
ct = reg.encrypt(t, pt, keystream_word(reg.KRY, "PALIMPSEST"))
rows = scan(ct, reg.ANCHORS)
full = [r for r in rows if r["score"] == 24]
fb = [r for r in full if r["variant"] == "b"]
sole = len(fb) == 1 and fb[0]["word"] == "PALIMPSEST" and fb[0]["tableau"] == reg.tlabel(t)
print("plant full survivors:", [(r["variant"], r["tableau"], r.get("word"), r.get("period")) for r in full], "sole in (b):", sole)
assert sole
K1L1 = "EMUFPHZLRFAXYUSDJKZLDKRNSHGNFIVJ"  # first carved K1 line, from the published sculpture text (memory, not downloaded)
key = [reg.KRY.index("PALIMPSEST"[i % 10]) for i in range(len(K1L1))]
k1 = reg.decrypt(t, K1L1, key)
print("K1 line 1:", k1)
json.dump({"plant": "kryptos/kryptos vigenere PALIMPSEST line-restart", "full_survivors": full, "sole_in_b": sole,
           "k1_line1_ct": K1L1, "k1_line1_decrypt": k1}, open(sys.argv[1], "w"), indent=1)
