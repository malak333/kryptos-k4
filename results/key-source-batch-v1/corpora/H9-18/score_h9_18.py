"""H9-18: route x running key. Run: python3 -I score_h9_18.py  (from this directory)."""
import json, random, sys, time, os
import numpy as np
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from h918lib import *

REPO = "."
SHUFFLES = int(os.environ.get("H918_SHUFFLES", "10"))
t0 = time.time()
out = {"hypothesis": "H9-18", "promoted_candidate": False}

# 1. corpora
data, cinfo = load_corpora()
for name in CORPORA:
    cinfo[name]["registered_offsets"] = cinfo[name]["letters"] - 96
out["corpora"] = cinfo
total_offsets = sum(cinfo[n]["registered_offsets"] for n in CORPORA)
out["total_registered_offsets"] = total_offsets
EQ = {n: eq_tables(data[n]) for n in CORPORA}
CFGS = configs18()

# 2. permutations; check the H9-15 rebuild against the archived H9-15 result (read as data)
base, perms, dups = h918_permutations()
h915 = json.load(open(REPO + "/results/key-source-batch-v1/g5-layout-text/H9-15/result.json"))
assert [l[len("H9-15 "):] for l, _ in perms if l.startswith("H9-15 ")] == h915["routes"]
for k, v in base.items():
    assert h915["base_orders"][k] == v, k
out["permutations"] = [{"label": l, "order": p} for l, p in perms]
out["n_permutations"] = len(perms)
out["duplicate_permutations_removed"] = dups
configs_registered = len(perms) * 2 * 18 * total_offsets
out["configs_registered"] = configs_registered


def full_scan(ct, ext=False, hit_floor=25):
    """Scan every permutation x order x 18 configs x corpus x offset.
    Registered offsets: o in 0..len-97 (key covers all 97 positions).
    ext=True also scans the extra offsets where the key only covers the anchor key indices."""
    hist = np.zeros(25, dtype=np.int64); hist_ext = np.zeros(25, dtype=np.int64)
    hits, perperm = [], {}
    for plab, order in perms:
        for olab, on_out in ORDERS:
            pairs = routed_pairs(order, on_out, ct=ct)
            maxkp = max(kp for kp, _, _ in pairs)
            pbest = 0
            for cname in CORPORA:
                L = cinfo[cname]["letters"]
                n_reg = L - 96
                n_off = (L - maxkp) if ext else n_reg
                res = scan(EQ[cname], pairs, CFGS, n_off)
                for clab, acc in res.items():
                    reg = acc[:n_reg]
                    hist += np.bincount(reg, minlength=25)
                    if ext and n_off > n_reg:
                        hist_ext += np.bincount(acc[n_reg:], minlength=25)
                    m = int(reg.max()); pbest = max(pbest, m)
                    for o in np.nonzero(acc >= hit_floor)[0]:
                        hits.append({"permutation": plab, "order": olab, "config": clab, "corpus": cname,
                                     "offset": int(o), "matches": int(acc[o]), "registered_offset": bool(o < n_reg)})
            perperm[f"{plab} | {olab}"] = pbest
    return hist, hist_ext, hits, perperm


# 3. repo cross-check: identity route, the running-key command's own offsets (len-73) must reproduce archived histograms
xc = {}
ident_pairs = routed_pairs(list(range(N)), False)
for cname in CORPORA:
    L = cinfo[cname]["letters"]
    res = scan(EQ[cname], ident_pairs, CFGS, L - 73)
    h = np.zeros(25, dtype=np.int64)
    for acc in res.values():
        h += np.bincount(acc, minlength=25)
    arch = json.load(open(f"{REPO}/results/running-key/corpus-v1/{cname}.json"))
    xc[cname] = {"match": h.tolist() == arch["match_histogram"] and int(h.sum()) == arch["configurations"],
                 "configurations": int(h.sum())}
assert all(v["match"] for v in xc.values()), xc
out["repo_crosscheck_identity_vs_archived_running_key"] = xc
print("crosscheck ok", time.time() - t0, flush=True)

# 4. control: plant a k1k3-plain window (Kryptos Vigenere, route (e) of H9-15) in synthetic anchor-bearing text
rng = random.Random(918)
ROUTE_E = "H9-15 e col serpentine"
order_e = dict(perms)[ROUTE_E]
kv = [c for c in CFGS if c[0] == "quagmire-iii vigenere pt=kryptos ct=kryptos key=pt"][0]
controls = []
plants = [("k1k3-plain", olab, on) for olab, on in ORDERS] + [("carter-v1", ORDERS[0][0], False)]
for cname, olab, on_out in plants:
    off = rng.randrange(cinfo[cname]["letters"] - 96)
    pt = [chr(65 + rng.randrange(26)) for _ in range(N)]
    for p, ch in ANCHORS.items():
        pt[p] = ch
    pt = "".join(pt)
    syn = encrypt_full(order_e, on_out, kv[1], kv[2], data[cname], off, pt)
    assert decrypt_full(order_e, on_out, kv[1], kv[2], data[cname], off, syn) == pt
    hist, _, hits, _ = full_scan(syn, hit_floor=24)
    planted = [h for h in hits if h["permutation"] == ROUTE_E and h["order"] == olab and h["config"] == kv[0]
               and h["corpus"] == cname and h["offset"] == off]
    ok = len(planted) == 1 and planted[0]["matches"] == 24
    controls.append({"corpus": cname, "offset": off, "route": ROUTE_E, "order": olab, "config": kv[0],
                     "synthetic_ciphertext": syn, "planted_recovered_24of24": ok,
                     "all_24of24_configs": hits, "n_24of24": len(hits),
                     "decrypt_roundtrip_ok": True, "histogram": hist.tolist()})
    print("control", cname, olab, off, ok, len(hits), time.time() - t0, flush=True)
out["control_plant"] = controls
out["control_passed_plant"] = all(c["planted_recovered_24of24"] for c in controls)
assert out["control_passed_plant"]

# 5. K4
hist, hist_ext, hits, perperm = full_scan(CT, ext=True, hit_floor=8)
assert int(hist.sum()) == configs_registered
best = int(np.nonzero(hist)[0].max())
reg_hits = [h for h in hits if h["registered_offset"]]
ext_hits = [h for h in hits if not h["registered_offset"]]
best_ext = int(np.nonzero(hist_ext)[0].max()) if hist_ext.sum() else None
fw = configs_registered * binom_tail(24, best)
exp_hist = [configs_registered * math.comb(24, k) * (1 / 26) ** k * (25 / 26) ** (24 - k) for k in range(25)]
full = [h for h in hits if h["matches"] == 24]
out["k4"] = {
    "configs": configs_registered,
    "histogram": hist.tolist(),
    "expected_histogram_binomial": exp_hist,
    "best_matches": best,
    "familywise_expected_count_at_best": fw,
    "P_Bin24_ge_best": binom_tail(24, best),
    "n_configs_at_best": int(hist[best]),
    "configs_at_best": [h for h in reg_hits if h["matches"] == best],
    "full_matches_24of24": full,
    "hits_ge_8_registered": sorted(reg_hits, key=lambda h: -h["matches"]),
    "per_permutation_order_best": perperm,
    "chance_expected_full_matches": configs_registered * 26.0 ** -24,
    "extended_offsets_reading": {
        "description": "extra offsets len-96..len-1-max(anchor key index) where the corpus covers every anchor key index but not all 97 positions",
        "configs": int(hist_ext.sum()), "histogram": hist_ext.tolist(), "best_matches": best_ext,
        "hits_ge_8": ext_hits,
    },
}
# decision-rule threshold: smallest score whose family-wise expected count < 1e-3
thr = next(k for k in range(25) if configs_registered * binom_tail(24, k) < 1e-3)
out["k4"]["manual_check_threshold_score"] = thr
out["k4"]["configs_needing_manual_check"] = [h for h in hits if h["matches"] >= thr]
# decrypt the best configs (for the record; partial scores only)
pd = dict(perms); cd = {c[0]: c for c in CFGS}; od = dict(ORDERS)
for h in out["k4"]["configs_at_best"][:50] + full:
    _, t, ka = cd[h["config"]]
    h["decryption_97"] = decrypt_full(pd[h["permutation"]], od[h["order"]], t, ka, data[h["corpus"]], h["offset"]) \
        if h["offset"] + 97 <= cinfo[h["corpus"]]["letters"] else None
print("K4 best", best, "fw", fw, "n_best", int(hist[best]), "full", len(full), "ext best", best_ext, time.time() - t0, flush=True)

# 6. shuffled-ciphertext control
srng = random.Random(2027)
sh = []
for s in range(SHUFFLES):
    letters = list(CT); srng.shuffle(letters); sct = "".join(letters)
    h, _, _, _ = full_scan(sct)
    b = int(np.nonzero(h)[0].max())
    sh.append({"best": b, "familywise_expected_at_best": configs_registered * binom_tail(24, b),
               "n_at_best": int(h[b]), "histogram": h.tolist()})
    print("shuffle", s, b, int(h[b]), time.time() - t0, flush=True)
out["control_shuffles"] = {
    "n": SHUFFLES, "seed": 2027, "runs": sh,
    "best_distribution": {str(k): sum(1 for r in sh if r["best"] == k) for k in sorted({r["best"] for r in sh})},
    "k4_best": best,
    "empirical_frac_shuffle_best_ge_k4": sum(1 for r in sh if r["best"] >= best) / max(1, SHUFFLES),
}
out["runtime_seconds"] = time.time() - t0
json.dump(out, open(os.path.join(HERE, "result.json"), "w"), indent=1)
print("done", out["runtime_seconds"])
