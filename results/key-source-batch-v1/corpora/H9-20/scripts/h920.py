"""H9-20 scorer: Python replica of `kryptos-k4 key-language`, cross-checked
against the CLI output, plus the registered control tests.

Usage: python3 -I h920.py <german-v1.txt> <cli-all-configs.json> <cli-registered.json>
                          <carter-v1.txt> <out-dir>

Reads data files only. Writes control.json, replica-check.json, uniform.json,
all-scores.json into <out-dir>.
"""
import sys, json, math, random, re
import numpy as np

K4 = "OBKRUOXOGHULBSOLIFBBWFLRVQQPRNGKSSOTWTQSJQSSEKZZWATJKLUDIAWINFBNYPVTTMZFPKWGDKZXTJCDIGKUHUAUEKCAR"
SPANS = [(21, "EASTNORTHEAST"), (63, "BERLINCLOCK")]  # zero-based starts (one-based 22, 64)
KEYWORDS = ["KRYPTOS", "PALIMPSEST", "ABSCISSA", "IQLUSION", "UNDERGRUUND", "DIGETAL",
            "SHADOW", "LUCID", "MEMORY", "INVISIBLE", "LAYERTWO", "SANBORN", "SCHEIDT",
            "LANGLEY", "BERLIN", "CLOCK", "BERLINCLOCK", "WORLDCLOCK", "WELTZEITUHR",
            "URANIA", "ALEXANDERPLATZ", "MENGENLEHREUHR", "NORTHEAST", "EASTNORTHEAST",
            "COMPASS", "LODESTONE", "MAGNETIC", "EGYPT", "CAIRO", "GIZA", "PYRAMID",
            "TUTANKHAMUN", "CARTER", "HOWARDCARTER", "BERLINWALL", "ENIGMA"]
SIGNS = ["vigenere", "beaufort", "variant-beaufort"]
QUANTILE = 0.001


def norm(text):
    return [ord(ch) - 65 for ch in re.sub("[^A-Z]", "", text.upper()) if "A" <= ch <= "Z"]


def keyed(keyword):
    order = []
    for l in [ord(c) - 65 for c in keyword] + list(range(26)):
        if l not in order:
            order.append(l)
    pos = [0] * 26
    for i, l in enumerate(order):
        pos[l] = i
    return order, pos


def registered_alphabets():
    alphs = [("standard",) + keyed("")]
    for kw in KEYWORDS:
        a = (kw.lower(),) + keyed(kw)
        if not any(x[1] == a[1] for x in alphs):
            alphs.append(a)
    return alphs


def kind(p, c):
    ps, cs = p[1] == list(range(26)), c[1] == list(range(26))
    if ps and cs: return "standard"
    if not ps and cs: return "quagmire-i"
    if ps and not cs: return "quagmire-ii"
    return "quagmire-iii" if p[1] == c[1] else "quagmire-iv"


def configs():
    """8,103 (label, plain, cipher, sign, keyalph) in CLI order."""
    out = []
    A = registered_alphabets()
    for p in A:
        for c in A:
            for s in SIGNS:
                base = f"{kind(p, c)} {s} pt={p[0]} ct={c[0]}"
                kas = [("key=pt", p)] if p[1] == c[1] else [("key=pt", p), ("key=ct", c)]
                for kl, ka in kas:
                    out.append((f"{base} {kl}", p, c, s, ka))
    return out


def sign_key(s, p, c):
    if s == "vigenere": return (c - p) % 26
    if s == "beaufort": return (c + p) % 26
    return (p - c) % 26


def sign_enc(s, p, k):
    """cipher index from plain index p and key index k (inverse of sign_key)."""
    if s == "vigenere": return (p + k) % 26
    if s == "beaufort": return (k - p) % 26
    return (p - k) % 26


def anchors(ct):
    a = []
    for start, word in SPANS:
        run = []
        for i, ch in enumerate(word):
            run.append((start + i, ord(ch) - 65, ct[start + i]))
        a.append(run)
    return a  # list of runs


def implied(runs, cfg):
    _, p, c, s, ka = cfg
    return [[ka[1][sign_key(s, p[2][pl], c[2][ci])] for (_, pl, ci) in run] for run in runs]


class Model:
    def __init__(self, letters):
        counts = np.zeros(26 ** 3, dtype=np.int64)
        L = np.array(letters, dtype=np.int64)
        np.add.at(counts, (L[:-2] * 26 + L[1:-1]) * 26 + L[2:], 1)
        total = int(counts.sum())
        den = total + 0.5 * 26 ** 3
        self.lp = [math.log((int(x) + 0.5) / den) for x in counts]
        self.lp_np = np.array(self.lp)

    def score(self, runs):
        s, n = 0.0, 0
        for r in runs:
            for i in range(len(r) - 2):
                s += self.lp[(r[i] * 26 + r[i + 1]) * 26 + r[i + 2]]
                n += 1
        return s / n if n else 0.0


def rust_round(x):
    return int(math.floor(x + 0.5))


def quantile_value(sorted_vals, q):
    i = rust_round((len(sorted_vals) - 1) * q)
    return sorted_vals[min(i, len(sorted_vals) - 1)]


def window_scores(model, text, positions_runs, span):
    """Vectorised score of every window start in text (same float order not
    guaranteed; used for distributions, the threshold is recomputed exactly)."""
    T = np.array(text, dtype=np.int64)
    W = len(T) + 1 - span
    tot = np.zeros(W)
    n = 0
    for run in positions_runs:
        for j in range(len(run) - 2):
            a, b, c = run[j], run[j + 1], run[j + 2]
            idx = (T[a:a + W] * 26 + T[b:b + W]) * 26 + T[c:c + W]
            tot += model.lp_np[idx]
            n += 1
    return tot / n


def exact_window_scores(model, text, positions_runs, span):
    W = len(text) + 1 - span
    out = []
    for st in range(W):
        out.append(model.score([[text[st + p] for p in run] for run in positions_runs]))
    return out


def uniform_dp(model, run_lens, thr, w=0.01):
    """Bounds on P(mean trigram score >= thr) for uniform random letters, by
    exact DP over discretised log-probs (floor -> lower bound on score,
    ceil -> upper bound)."""
    lp = model.lp_np.reshape(26, 26, 26)
    lo = lp.min()
    res = {}
    for mode in ("floor", "ceil"):
        q = np.floor((lp - lo) / w) if mode == "floor" else np.ceil((lp - lo) / w)
        q = q.astype(np.int64)
        qmax = int(q.max())
        marg = []
        for L in run_lens:
            steps = L - 2
            size = steps * qmax + 1
            st = np.zeros((26, 26, size))
            st[:, :, 0] = 1.0 / 676
            for _ in range(steps):
                new = np.zeros_like(st)
                for a in range(26):
                    for b in range(26):
                        src = st[a, b]
                        nz = np.nonzero(src)[0]
                        if len(nz) == 0:
                            continue
                        hi = nz[-1] + 1
                        seg = src[:hi] / 26.0
                        for c in range(26):
                            sh = q[a, b, c]
                            new[b, c, sh:sh + hi] += seg
                st = new
            marg.append((st.sum(axis=(0, 1)), steps))
        (m1, s1), (m2, s2) = marg
        conv = np.convolve(m1, m2)
        n = s1 + s2
        # discretised sum (in units of w) relative to n*lo; score = lo + k*w/n
        k = np.arange(len(conv))
        score = lo + k * w / n
        res[mode] = float(conv[score >= thr].sum())
        res[mode + "_mass"] = float(conv.sum())
    return {"lower_bound": res["floor"], "upper_bound": res["ceil"], "bin_width": w,
            "mass_check": [res["floor_mass"], res["ceil_mass"]]}


def main():
    german_path, cli_all_path, cli_reg_path, carter_path, out = sys.argv[1:6]
    letters = [ord(c) - 65 for c in open(german_path).read() if "A" <= c <= "Z"]
    half = len(letters) // 2
    train, held = letters[:half], letters[half:]
    model = Model(train)
    runs_k4 = anchors([ord(c) - 65 for c in K4])
    pos_runs = [[p for (p, _, _) in r] for r in runs_k4]
    span = pos_runs[-1][-1] + 1

    eng = sorted(exact_window_scores(model, held, pos_runs, span))
    thr = quantile_value(eng, QUANTILE)
    med = quantile_value(eng, 0.5)

    cfgs = configs()
    hits = []
    for cfg in cfgs:
        k = implied(runs_k4, cfg)
        sc = model.score(k)
        import bisect
        hits.append({"tableau": cfg[0], "key_fragments": ["".join(chr(65 + x) for x in r) for r in k],
                     "score": sc, "english_quantile": bisect.bisect_right(eng, sc) / len(eng)})
    compatible = sum(h["score"] >= thr for h in hits)

    cli_all = json.load(open(cli_all_path))
    cli_reg = json.load(open(cli_reg_path))
    by_label = {h["tableau"]: h for h in cli_all["top"]}
    max_diff = 0.0
    frag_mismatch = 0
    q_mismatch = 0
    for h in hits:
        c = by_label[h["tableau"]]
        max_diff = max(max_diff, abs(c["score"] - h["score"]))
        frag_mismatch += c["key_fragments"] != h["key_fragments"]
        q_mismatch += abs(c["english_quantile"] - h["english_quantile"]) > 1e-12
    replica = {
        "configurations_replica": len(cfgs), "configurations_cli": cli_reg["configurations"],
        "labels_identical_set": set(by_label) == {h["tableau"] for h in hits},
        "training_letters": len(train), "heldout_windows": len(eng),
        "threshold_replica": thr, "threshold_cli": cli_reg["threshold"],
        "median_replica": med, "median_cli": cli_reg["english_median"],
        "compatible_replica": compatible, "compatible_cli": cli_reg["compatible"],
        "max_abs_score_diff_vs_cli": max_diff, "key_fragment_mismatches": frag_mismatch,
        "quantile_mismatches": q_mismatch,
    }
    json.dump(replica, open(f"{out}/replica-check.json", "w"), indent=1)
    print("REPLICA", json.dumps(replica, indent=1))

    scores = np.array([h["score"] for h in hits])
    json.dump(sorted(hits, key=lambda h: -h["score"]), open(f"{out}/all-scores.json", "w"))

    # --- Uniform null: independent Monte Carlo (numpy) + exact DP bounds
    rng = np.random.default_rng(20261227)
    N_MC = 20_000_000
    passes = 0
    unif_samples_hist = None
    for _ in range(N_MC // 1_000_000):
        tot = np.zeros(1_000_000)
        n = 0
        for L in [len(r) for r in runs_k4]:
            X = rng.integers(0, 26, size=(1_000_000, L))
            for j in range(L - 2):
                tot += model.lp_np[(X[:, j] * 26 + X[:, j + 1]) * 26 + X[:, j + 2]]
                n += 1
        m = tot / n
        passes += int((m >= thr).sum())
        if unif_samples_hist is None:
            unif_samples_hist = m
    dp = uniform_dp(model, [len(r) for r in runs_k4], thr)
    r_mc = passes / N_MC
    uniform = {
        "cli_uniform_samples": cli_reg["uniform_samples"], "cli_pass_rate": cli_reg["uniform_pass_rate"],
        "cli_passes": round(cli_reg["uniform_pass_rate"] * cli_reg["uniform_samples"]),
        "cli_rule_of_three_95_upper": 3.0 / cli_reg["uniform_samples"],
        "mc_samples": N_MC, "mc_passes": passes, "mc_pass_rate": r_mc,
        "mc_seed": 20261227, "mc_uniform_median": float(np.median(unif_samples_hist)),
        "dp_exact_bounds": dp,
        "expected_compatible_cli": cli_reg["expected_compatible_by_chance"],
        "expected_compatible_mc": len(cfgs) * r_mc,
        "expected_compatible_dp_bounds": [len(cfgs) * dp["lower_bound"], len(cfgs) * dp["upper_bound"]],
        "expected_compatible_upper95_from_cli_samples": len(cfgs) * 3.0 / cli_reg["uniform_samples"],
    }
    json.dump(uniform, open(f"{out}/uniform.json", "w"), indent=1)
    print("UNIFORM", json.dumps(uniform, indent=1))

    # --- Control A: the German model scores held-out German windows as German
    eng_np = np.array(eng)
    carter = norm(open(carter_path, encoding="utf-8", errors="replace").read())
    carter_held = carter[len(carter) // 2:]
    eng_under_de = window_scores(model, carter_held, pos_runs, span)
    controlA = {
        "heldout_german_windows": len(eng),
        "heldout_german_pass_fraction": float((eng_np >= thr).mean()),
        "heldout_german_median": med,
        "uniform_median_cli": cli_reg["uniform_median"],
        "german_median_minus_uniform_median": med - cli_reg["uniform_median"],
        "supplementary_english_carter_heldout_windows_under_german_model": {
            "windows": int(len(eng_under_de)),
            "median": float(np.median(eng_under_de)),
            "pass_fraction_at_german_threshold": float((eng_under_de >= thr).mean()),
        },
    }

    # --- Control B: plant held-out German windows as true keys on registered tableaux
    R = random.Random(20)  # seed 20 (H9-20)
    def plant_trial(cfg_index, start):
        label, p, c, s, ka = cfgs[cfg_index]
        key = held[start:start + 97]
        pt = [R.randrange(26) for _ in range(97)]
        for st0, word in SPANS:
            for i, ch in enumerate(word):
                pt[st0 + i] = ord(ch) - 65
        ct = [c[1][sign_enc(s, p[2][pt[i]], ka[2][key[i]])] for i in range(97)]
        runs = anchors(ct)
        k = implied(runs, cfgs[cfg_index])
        planted = [[key[pos] for (pos, _, _) in r] for r in runs]
        sc = model.score(k)
        # also check plaintext recovery of all 97 letters from the key
        dec = [p[1][(lambda kk, ci: {"vigenere": (ci - kk) % 26, "beaufort": (kk - ci) % 26,
                                     "variant-beaufort": (ci + kk) % 26}[s])(ka[2][key[i]], c[2][ct[i]])]
               for i in range(97)]
        return ct, k, planted, sc, dec == pt

    # primary single plant (registered control): one random tableau, one random held-out window
    ci = R.randrange(len(cfgs))
    st = R.randrange(len(held) - 97 + 1)
    ct, k, planted, sc, dec_ok = plant_trial(ci, st)
    # full 8,103-config scan of the synthetic ciphertext
    runs_syn = anchors(ct)
    syn_scores = [model.score(implied(runs_syn, cfg)) for cfg in cfgs]
    rank = 1 + sum(x > sc for x in syn_scores)
    primary = {
        "tableau": cfgs[ci][0], "heldout_window_start": st,
        "synthetic_ciphertext": "".join(chr(65 + x) for x in ct),
        "planted_key_fragments": ["".join(chr(65 + x) for x in r) for r in planted],
        "recovered_key_fragments": ["".join(chr(65 + x) for x in r) for r in k],
        "recovered_equals_planted": k == planted, "full_decrypt_ok": dec_ok,
        "score": sc, "threshold": thr, "compatible": sc >= thr,
        "rank_among_8103_on_synthetic": rank,
        "compatible_configs_on_synthetic": int(sum(x >= thr for x in syn_scores)),
    }
    # batch of plants: many tableaux / windows
    NT = 5000
    ok = rec = 0
    for _ in range(NT):
        i2 = R.randrange(len(cfgs)); s2 = R.randrange(len(held) - 97 + 1)
        _, k2, pl2, sc2, _ = plant_trial(i2, s2)
        rec += k2 == pl2
        ok += sc2 >= thr
    controlB = {"primary": primary, "batch_trials": NT, "batch_key_recovered": rec,
                "batch_compatible": ok, "batch_pass_fraction": ok / NT,
                "expected_pass_fraction": 1 - QUANTILE}
    control = {"control_A_german_windows": controlA, "control_B_planted_key": controlB,
               "control_C_uniform_rate": {"cli_pass_rate": cli_reg["uniform_pass_rate"],
                                          "independent_mc_pass_rate": r_mc,
                                          "dp_bounds": [dp["lower_bound"], dp["upper_bound"]]}}
    json.dump(control, open(f"{out}/control.json", "w"), indent=1)
    print("CONTROL", json.dumps(control, indent=1))

    # histogram of K4 config scores
    edges = np.arange(-16.0, -6.0 + 1e-9, 0.25)
    h, _ = np.histogram(scores, bins=edges)
    json.dump({"bin_edges": edges.tolist(), "counts": h.tolist(),
               "below_min_edge": int((scores < edges[0]).sum()), "above_max_edge": int((scores >= edges[-1]).sum()),
               "min": float(scores.min()), "median": float(np.median(scores)), "max": float(scores.max())},
              open(f"{out}/histogram.json", "w"), indent=1)


if __name__ == "__main__":
    main()
