"""H9-21 scorer. Run: python3 -I score.py <wiki> <carter_djvu> <cli>

1. Verify pinned hashes (wiki SHA-1, Carter SHA-256).
2. Extract initials streams (registered + disclosed extra readings), write
   initials-<name>.txt, hash them.
3. Run `kryptos-k4 running-key --format json` on every file and the Python
   re-implementation; require identical histograms.
4. Registered window: word offsets w0 = 0..words-97 (key covers all 97 letters,
   per the registration note "words - 96 offsets"). The CLI range (0..words-74)
   is reported as a superset.
"""
import hashlib
import json
import os
import subprocess
import sys

import numpy as np

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import h21lib as L  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
wiki_path, carter_path, cli = sys.argv[1:4]
wiki_b = open(wiki_path, "rb").read()
carter_b = open(carter_path, "rb").read()
assert hashlib.sha1(wiki_b).hexdigest() == "8fd7ca7ae2187faa34925a36cd323d388848988e"
assert hashlib.sha256(carter_b).hexdigest() == "355086705f8d02be7f49efcb41f4652deaab74a3b438d8e3bf20e2fb6e0a6e9b"
wiki, raw = wiki_b.decode("utf-8"), carter_b.decode("utf-8")

# W1 sanity: block letters equal the pinned k1k3-plain letter stream
blocks_letters = "".join("".join(L.WORD.findall(b)).upper() for b in L.wiki_blocks(wiki))
assert len(blocks_letters) == 769, len(blocks_letters)
assert hashlib.sha256(open(os.path.join(os.path.dirname(carter_path), "k1k3-plain.txt"), "rb").read()).hexdigest() \
    == "84d4ad42279e8899e5bebefd4adbd98608a2345c9a0ab0b5d148680849676813"

streams = {}  # name -> (words list, registered?)
for xm, reg in (("a", True), ("b", True), ("c", False)):
    streams[f"W1{xm}"] = (L.w1_words(wiki, xm), reg)
streams["W2"] = (L.carter_words(raw, "adjacent", "split"), True)
streams["W2-nohyphenjoin"] = (L.carter_words(raw, "none", "split"), False)
streams["W2-blankgapjoin"] = (L.carter_words(raw, "blankgap", "split"), False)
streams["W2-apostrophejoin"] = (L.carter_words(raw, "adjacent", "join"), False)

P_HIT = 1 / 26
pos = [p for p, _ in L.ANCH]
span1 = np.array([p < 40 for p in pos])  # EASTNORTHEAST (13)
results, all_full, cli_ok = {}, [], True
for name, (words, reg) in streams.items():
    base = L.initials(words)
    for direction in ("forward", "reversed"):
        s = base if direction == "forward" else base[::-1]
        key = f"{name}-{direction}"
        fn = os.path.join(HERE, f"initials-{key}.txt")
        open(fn, "w").write(s + "\n")
        cj = json.loads(subprocess.run([cli, "running-key", "--corpus", fn, "--top", "10", "--format", "json"],
                                       check=True, capture_output=True, text=True).stdout)
        open(os.path.join(HERE, f"cli-{key}.json"), "w").write(json.dumps(cj, indent=1))
        # Python per-offset scores, plus per-span counts
        a = np.frombuffer(s.encode(), dtype=np.uint8).astype(np.int16) - 65
        n_cli = len(a) - 73
        win = a[np.arange(n_cli)[:, None] + np.array(pos)[None, :]]
        eq = np.stack([win == L.implied_keyletters(c)[None, :] for c in L.CONFIGS])  # 18 x off x 24
        tot = eq.sum(2)
        e13 = eq[:, :, span1].sum(2)
        b11 = eq[:, :, ~span1].sum(2)
        hist_cli_py = np.bincount(tot.ravel(), minlength=25).tolist()
        same = hist_cli_py == cj["match_histogram"] and cj["configurations"] == tot.size
        cli_ok &= same
        n_reg = max(0, len(a) - 96)  # w0 = 0..words-97
        R = tot[:, :n_reg]
        hist = np.bincount(R.ravel(), minlength=25).tolist() if n_reg else [0] * 25
        best = int(R.max()) if n_reg else None
        top = []
        if n_reg:
            order = np.dstack(np.unravel_index(np.argsort(-R.ravel(), kind="stable"), R.shape))[0][:10]
            for j, o in order:
                top.append(dict(config=L.CONFIGS[j]["label"], word_offset=int(o), matches=int(R[j, o]),
                                east13=int(e13[j, o]), berlin11=int(b11[j, o]),
                                decrypt=L.decrypt(s, int(o), L.CONFIGS[j])))
        full = [dict(stream=key, config=L.CONFIGS[j]["label"], word_offset=int(o),
                     decrypt=L.decrypt(s, int(o), L.CONFIGS[j])) for j, o in zip(*np.nonzero(tot == 24))]
        all_full += full
        ocr = [dict(config=L.CONFIGS[j]["label"], word_offset=int(o), east13=int(e13[j, o]), berlin11=int(b11[j, o]),
                    in_registered_window=bool(o < n_reg))
               for j, o in zip(*np.nonzero((e13 >= 11) | (b11 >= 9)))]
        results[key] = dict(
            registered=reg, words=len(s), initials_sha256=L.sha256(s + "\n"),
            registered_window=dict(offsets=n_reg, configs=int(R.size), histogram=hist, best=best,
                                   full_matches=int((R == 24).sum()), top=top),
            cli_window=dict(offsets=n_cli, configs=int(tot.size), histogram=cj["match_histogram"], best=cj["best_matches"],
                            full_matches=cj["full_matches"], cli_expected_at_best=cj["expected_at_best"],
                            best_east13=int(e13.max()), best_berlin11=int(b11.max())),
            python_matches_cli=same, ocr_followup_hits=ocr)


def family(keys, window):
    cfg = sum(results[k][window]["configs"] for k in keys)
    hist = np.sum([results[k][window]["histogram"] for k in keys], axis=0)
    best = int(np.nonzero(hist)[0].max())
    return dict(streams=keys, configs=int(cfg), histogram=hist.tolist(), best=best,
                full_matches=int(hist[24]), p_tail_best=L.binom_tail(24, best, P_HIT),
                familywise_expected=cfg * L.binom_tail(24, best, P_HIT))


reg_keys = [k for k, v in results.items() if v["registered"]]
all_keys = list(results)
summary = dict(
    hypothesis="H9-21", ciphertext=L.CT, configurations_18=[c["label"] for c in L.CONFIGS],
    pinned=dict(wiki_sha1="8fd7ca7ae2187faa34925a36cd323d388848988e",
                carter_sha256="355086705f8d02be7f49efcb41f4652deaab74a3b438d8e3bf20e2fb6e0a6e9b"),
    cli_histograms_reproduced=bool(cli_ok),
    registered_family=family(reg_keys, "registered_window"),
    registered_family_cli_window=family(reg_keys, "cli_window"),
    all_readings_family=family(all_keys, "registered_window"),
    all_readings_cli_window=family(all_keys, "cli_window"),
    ocr_thresholds=dict(east13_at_least=11, berlin11_at_least=9,
                        hits=[dict(stream=k, **h) for k in all_keys for h in results[k]["ocr_followup_hits"]],
                        expected_registered=dict(
                            east13=family(reg_keys, "registered_window")["configs"] * L.binom_tail(13, 11, P_HIT),
                            berlin11=family(reg_keys, "registered_window")["configs"] * L.binom_tail(11, 9, P_HIT))),
    full_score_configs=all_full, streams=results)
json.dump(summary, open(os.path.join(HERE, "result.json"), "w"), indent=1)
for k, v in results.items():
    print(f"{k:28s} reg={v['registered']!s:5s} words={v['words']:6d} regwin off={v['registered_window']['offsets']:6d} "
          f"best={v['registered_window']['best']} | cli off={v['cli_window']['offsets']} best={v['cli_window']['best']} "
          f"E13={v['cli_window']['best_east13']} B11={v['cli_window']['best_berlin11']} py==cli {v['python_matches_cli']}")
for f in ("registered_family", "registered_family_cli_window", "all_readings_family", "all_readings_cli_window"):
    d = summary[f]
    print(f, d["configs"], "best", d["best"], "full", d["full_matches"], "FWE %.3g" % d["familywise_expected"], d["histogram"][:14])
print("OCR follow-up hits:", summary["ocr_thresholds"]["hits"])
print("full-score configs:", all_full)
