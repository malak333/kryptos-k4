"""H9-21 control tests. Run: python3 -I control.py <carter_djvu.txt> <cli>

A (registered): synthetic 5,000-word list (vocabulary drawn from the real Carter
   OCR words) with initials planted for one tableau at one word offset, and an
   artificial line-break hyphen inside the window, at an anchor word. The
   extractor plus the CLI must give 24/24 at that offset. Also checks that the
   same text extracted WITHOUT rejoining fails to give 24/24 there.
B (task): the true key is the real W2 initials stream at a random word offset;
   a synthetic anchor-bearing plaintext is encrypted with it under a random
   configuration, and the Python scorer must recover 24/24 at that offset.
"""
import json
import os
import random
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import h21lib as L  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
carter_path, cli = sys.argv[1], sys.argv[2]
raw = open(carter_path, encoding="utf-8").read()
rng = random.Random(2112721)
out = {}

# ---------- Control A ----------
vocab = [w for w in L.carter_words(raw) if len(w) >= 4]
by_init = {}
for w in vocab:
    by_init.setdefault(w[0].upper(), []).append(w)
assert all(ch in by_init for ch in L.STD), sorted(set(L.STD) - set(by_init))
N = 5000
cfg_idx = rng.randrange(18)
cfg = L.CONFIGS[cfg_idx]
w0 = rng.randrange(0, N - 97 + 1)
need = dict(zip([p for p, _ in L.ANCH], L.implied_keyletters(cfg)))
words = []
for w in range(N):
    i = w - w0
    if 0 <= i < 97 and i in need:
        words.append(rng.choice(by_init[chr(65 + int(need[i]))]))
    else:
        words.append(rng.choice(vocab))
# artificial line-break hyphen inside the window, at anchor word i=30 (position 31, in EASTNORTHEAST)
hy = w0 + 30
lines, cur = [], []
for w, word in enumerate(words):
    if w == hy:
        cut = len(word) // 2
        cur.append(word[:cut] + "-")
        lines.append(" ".join(cur))
        cur = [word[cut:]]
    else:
        cur.append(word)
    if len(cur) >= 11:
        lines.append(" ".join(cur))
        cur = []
lines.append(" ".join(cur))
synth = "\n".join(lines) + "\n"
open(os.path.join(HERE, "control-A-synthetic.txt"), "w").write(synth)

res_a = {}
for mode in ("adjacent", "none"):
    ini = L.initials(L.carter_words(synth, hyphen=mode))
    fn = os.path.join(HERE, f"control-A-initials-{mode}.txt")
    open(fn, "w").write(ini + "\n")
    j = json.loads(subprocess.run([cli, "running-key", "--corpus", fn, "--top", "5", "--format", "json"],
                                  check=True, capture_output=True, text=True).stdout)
    open(os.path.join(HERE, f"control-A-cli-{mode}.json"), "w").write(json.dumps(j, indent=1))
    py = L.score_all(ini)
    res_a[mode] = dict(words=len(ini), cli_full_matches=j["full_matches"], cli_top=j["top_hits"][:3],
                       py_score_at_planted=int(py[cfg_idx, w0]) if w0 < py.shape[1] else None,
                       py_hist_equals_cli=[int(x) for x in __import__("numpy").bincount(py.ravel(), minlength=25)] == j["match_histogram"])
pa = res_a["adjacent"]
ok_a = (pa["words"] == N and pa["cli_top"][0]["matches"] == 24 and pa["cli_top"][0]["offset"] == w0
        and pa["cli_top"][0]["tableau"] == cfg["label"] and pa["py_score_at_planted"] == 24 and pa["py_hist_equals_cli"]
        and res_a["none"]["py_score_at_planted"] != 24)
out["A"] = dict(config=cfg["label"], planted_word_offset=w0, hyphen_word_index=hy, results=res_a, passed=ok_a)

# ---------- Control B ----------
stream = L.initials(L.carter_words(raw))
o = rng.randrange(0, len(stream) - 97 + 1)
cb_idx = rng.randrange(18)
cb = L.CONFIGS[cb_idx]
P, C, K = L.ALPHA[cb["plain"]], L.ALPHA[cb["cipher"]], L.ALPHA[cb["keyalpha"]]
plain = [rng.choice(L.STD) for _ in range(97)]
for p, ch in L.ANCH:
    plain[p] = ch
synth_ct = "".join(C[L.sign_cipher(cb["sign"], K.index(stream[o + i]), P.index(plain[i]))] for i in range(97))
sc = L.score_all(stream, ct=synth_ct)
full = [(L.CONFIGS[j]["label"], int(x)) for j, x in zip(*__import__("numpy").nonzero(sc == 24))]
dec = L.decrypt(stream, o, cb, ct=synth_ct)
ok_b = int(sc[cb_idx, o]) == 24 and dec == "".join(plain)
out["B"] = dict(config=cb["label"], planted_word_offset=o, synthetic_ct=synth_ct, full_score_configs=full,
                score_at_planted=int(sc[cb_idx, o]), decrypt_round_trip=dec == "".join(plain), passed=ok_b)
out["passed"] = ok_a and ok_b
json.dump(out, open(os.path.join(HERE, "control.json"), "w"), indent=1)
print(json.dumps(out, indent=1))
sys.exit(0 if out["passed"] else 1)
