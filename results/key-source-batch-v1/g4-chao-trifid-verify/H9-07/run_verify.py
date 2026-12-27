import sys, json, random, subprocess, math, time
sys.path.insert(0, "results/key-source-batch-v1/g4-chao-trifid-verify/H9-07")
from vchao import *

res = {}
kws, regs = repo_alphabets()
res["n_keywords_in_repo"] = len(kws)
res["n_registered_alphabets"] = len(regs)
bases = regs + [(n + "-rev", a[::-1]) for n, a in regs]
res["n_base"] = len(bases)
res["n_distinct_base_strings"] = len(set(a for _, a in bases))
# compare with scorer's alphabet file
sc = [l.split() for l in open("results/key-source-batch-v1/g4-chao-trifid/H9-07/alphabets.txt").read().splitlines()]
res["scorer_alphabets_identical"] = [tuple(x) for x in sc] == bases

# (a) Rubin vector
L, R = "HXUCZVAMDSLKPEFJRIGTWOBNYQ", "PTLNBQDEOYSFAVZKGJRIHWXUMC"
PT, CTV = "WELLDONEISBETTERTHANWELLSAID", "OAHQHCNYNXTSZJRRHJBYHQKSOUJY"
res["rubin_enc"] = chao_enc(L, R, PT)
res["rubin_enc_ok"] = res["rubin_enc"] == CTV
res["rubin_dec_ok"] = chao_dec(L, R, CTV) == PT

# (b) plants with MY encryptor, recovered by MY vectorized scanner (restricted base set for speed) and by scorer's Rust binary
rng = random.Random(77707)
BIN = "results/key-source-batch-v1/g4-chao-trifid/H9-07/chaoscan/target/release/chaoscan"
open(D + "/bases.txt", "w").write("".join(f"{n} {a}\n" for n, a in bases))
plants = []
for t in range(6):
    (nl, al), (nr, ar) = rng.choice(bases), rng.choice(bases)
    rl, rr = rng.randrange(26), rng.randrange(26)
    pt = [rng.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZ") for _ in range(97)]
    for q, ch in ANCH.items():
        pt[q] = ch
    pt = "".join(pt)
    ct = chao_enc(rot(al, rl), rot(ar, rr), pt)
    assert chao_dec(rot(al, rl), rot(ar, rr), ct) == pt
    # my scanner on a subset of 6 bases including the true ones
    sub = [(nl, al), (nr, ar)] + rng.sample(bases, 4)
    sub = list(dict(sub).items())
    tot, hist, b, bl, full = scan(ct, ANCH, sub)
    mine = ((nl, rl), (nr, rr)) in full
    out = subprocess.run([BIN, D + "/bases.txt", ct, "21:EASTNORTHEAST,63:BERLINCLOCK", "5"], capture_output=True, text=True).stdout
    rf = [l.split() for l in out.splitlines() if l.startswith("FULL")]
    theirs = any(f[1:5] == [nl, str(rl), nr, str(rr)] for f in rf)
    plants.append({"left": nl, "rotL": rl, "right": nr, "rotR": rr, "my_scanner_full": mine, "my_n_full": len(full),
                   "scorer_rust_full": theirs, "scorer_n_full": len(rf),
                   "scorer_full_all_same_relative_offset": all(f[1] == nl and f[3] == nr and (int(f[2]) - int(f[4])) % 26 == (rl - rr) % 26 for f in rf)})
res["plants"] = plants
res["control_passed"] = res["rubin_enc_ok"] and res["rubin_dec_ok"] and all(p["my_scanner_full"] and p["scorer_rust_full"] for p in plants)
print(json.dumps(res, indent=1)); sys.stdout.flush()

# (c) K4 full registered scan, no symmetry shortcut
t0 = time.time()
tot, hist, b, bl, full = scan(CT, ANCH, bases)
res["k4_configs"] = tot
res["k4_hist"] = hist.tolist()
res["k4_best"] = b
res["k4_n_best"] = len(bl)
res["k4_best_classes"] = sorted({(l[0], r[0], (l[1] - r[1]) % 26, pt) for l, r, pt in bl})
res["k4_full"] = full
pb = sum(math.comb(24, k) * (1 / 26) ** k * (25 / 26) ** (24 - k) for k in range(b, 25))
res["P_bin_ge_best"] = pb
res["FWE_registered"] = tot * pb
res["FWE_distinct"] = tot / 26 * pb
sc_hist = [1439230, 1389518, 642798, 186368, 37206, 6006, 598, 52]
res["hist_matches_scorer"] = res["k4_hist"][:8] == sc_hist and sum(res["k4_hist"][8:]) == 0
res["elapsed_s"] = time.time() - t0
json.dump(res, open(D + "/result.json", "w"), indent=1, default=list)
print(json.dumps({k: v for k, v in res.items() if k != "plants"}, indent=1, default=list))
