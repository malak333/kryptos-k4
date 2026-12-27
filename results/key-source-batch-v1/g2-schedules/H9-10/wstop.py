"""H9-10 W-delimited key schedules (WSTOP-1 + L3). W's (0-based 20,36,48,58,74) are never deciphered.
(a) RESTART: j(q) = q - start(segment(q)); free key K[j mod L], L 1..15.
(b) DELETE:  j(q) = rank of q among non-W positions; free periodic key, p 1..46.
(c) W-COUNT: k(q) = a + b*w(q), w = #W before q, a 0..25, b 1..25, on Treg; G: per-W-segment monoalphabetic.
Tableau sets: T6 (std/std, KRY/KRY x 3 signs) subset of Treg (4,107 registered); G = arbitrary substitution per key column.
Free-key cells are exact: a config (tableau, period) reproduces all 24 anchors iff the implied key is constant on every
key class; the best key's score is the sum over classes of the modal implied-key count."""
import sys, json
sys.path.insert(0, "results/key-source-batch-v1/g2-schedules/common")
import numpy as np
import reg

W_REG = [20, 36, 48, 58, 74]
POS = np.array(reg.POS)
T6_IDX = [i for i, t in enumerate(reg.TABLEAUX) if (t[0], t[2]) in (("standard", "standard"), ("kryptos", "kryptos"))]
assert len(T6_IDX) == 6


def offset_matrix(ct, anchors, tabs=reg.TABLEAUX):
    return np.array([[reg.offsets(t, ct, anchors)[q] for q in reg.POS] for t in tabs], dtype=np.int64)


def classes_restart(wpos, L):
    starts = [0] + [w + 1 for w in sorted(wpos)]
    return np.array([(q - max(s for s in starts if s <= q)) % L for q in reg.POS])


def classes_delete(wpos, p, n=97):
    ws = set(wpos)
    rank = {}
    r = 0
    for q in range(n):
        if q not in ws:
            rank[q] = r; r += 1
    return np.array([rank[q] % p for q in reg.POS])


def free_cell(O, cls):
    """O (T,24) offsets; cls (24,) class labels. Returns (consistent bool (T,), modal score (T,), c)."""
    T = O.shape[0]
    score = np.zeros(T, dtype=np.int64)
    ok = np.ones(T, dtype=bool)
    labels = np.unique(cls)
    for lab in labels:
        cols = np.nonzero(cls == lab)[0]
        sub = O[:, cols]
        ok &= (sub == sub[:, :1]).all(axis=1)
        onehot = np.zeros((T, 26), dtype=np.int64)
        for c in cols:
            onehot[np.arange(T), O[:, c]] += 1
        score += onehot.max(axis=1)
    return ok, score, 24 - len(labels)


def g_consistent(ct, anchors, colfn):
    fwd, bwd = {}, {}
    for q in sorted(anchors):
        col = colfn(q)
        p, c = anchors[q], ct[q]
        if fwd.setdefault((col, p), c) != c or bwd.setdefault((col, c), p) != p:
            return False
    return True


def segment_of(wpos, q):
    return sum(1 for w in wpos if w < q)


def run_free(O, wpos):
    """Variants (a) and (b) for Treg (and T6 subset). Returns list of cell dicts."""
    cells = []
    for var, rng_, fn in (("a", range(1, 16), classes_restart), ("b", range(1, 47), classes_delete)):
        for per in rng_:
            cls = fn(wpos, per)
            ok, sc, c = free_cell(O, cls)
            for tset, idx in (("T6", T6_IDX), ("Treg", list(range(O.shape[0])))):
                n = len(idx)
                exp = n * 26.0 ** -c
                cells.append({"variant": var, "tableau_set": tset, "period": per, "c": c, "configs": n,
                              "expected_full_by_chance": exp, "decidable": exp <= 1e-3,
                              "survivors": [int(i) for i in np.array(idx)[ok[idx]]],
                              "best_score": int(sc[idx].max()),
                              "best_tableaux": [int(i) for i in np.array(idx)[sc[idx] == sc[idx].max()]][:20]})
    return cells


def run_wcount(O):
    """(c): k = a + b*w ; w(q)=1 on run 1 (0-based 21..33), 4 on run 2 (63..73). Exhaustive over a,b per tableau."""
    w = np.array([segment_of(W_REG, q) for q in reg.POS])
    assert set(w[:13]) == {1} and set(w[13:]) == {4}
    T = O.shape[0]
    hist = np.zeros(25, dtype=np.int64)
    full, best, best_cfg = [], -1, []
    for a in range(26):
        for b in range(1, 26):
            k = (a + b * w) % 26
            sc = (O == k[None, :]).sum(axis=1)
            hist += np.bincount(sc, minlength=25)
            for ti in np.nonzero(sc == 24)[0]:
                full.append({"tableau_index": int(ti), "tableau": reg.tlabel(reg.TABLEAUX[ti]), "a": a, "b": b})
            mx = int(sc.max())
            if mx > best:
                best, best_cfg = mx, []
            if mx == best:
                best_cfg += [{"tableau": reg.tlabel(reg.TABLEAUX[ti]), "a": a, "b": b} for ti in np.nonzero(sc == mx)[0]]
    hist_t6 = np.zeros(25, dtype=np.int64)
    for a in range(26):
        for b in range(1, 26):
            k = (a + b * w) % 26
            hist_t6 += np.bincount((O[T6_IDX] == k[None, :]).sum(axis=1), minlength=25)
    return {"configs": int(hist.sum()), "histogram": hist.tolist(), "best_score": best, "best_configs": best_cfg[:50],
            "n_best": int(hist[best]), "full": full, "t6_histogram": hist_t6.tolist(),
            "familywise_expected_at_best": int(hist.sum()) * reg.binom_sf(24, best)}


def run_g(ct, anchors, wpos):
    res = {}
    for L in range(1, 16):
        starts = [0] + [x + 1 for x in sorted(wpos)]
        res[f"a/L{L}"] = g_consistent(ct, anchors, lambda q: (q - max(s for s in starts if s <= q)) % L)
    ws = set(wpos)
    rank = {q: i for i, q in enumerate([x for x in range(97) if x not in ws])}
    for p in range(1, 47):
        res[f"b/p{p}"] = g_consistent(ct, anchors, lambda q: rank[q] % p)
    res["c/segment-mono"] = g_consistent(ct, anchors, lambda q: segment_of(wpos, q))
    return res


def shuffle_nonw(ct, wpos, rng):
    letters = [c for i, c in enumerate(ct) if i not in wpos]
    rng.shuffle(letters)
    it = iter(letters)
    return "".join(ct[i] if i in wpos else next(it) for i in range(97))


if __name__ == "__main__":
    assert [i for i, c in enumerate(reg.CT) if c == "W"] == W_REG
    O = offset_matrix(reg.CT, reg.ANCHORS)
    cells = run_free(O, W_REG)
    wc = run_wcount(O)
    g = run_g(reg.CT, reg.ANCHORS, W_REG)
    rng = np.random.default_rng(1010)
    NS = 10000
    passes = {k: 0 for k in g}
    per_shuffle = []
    for _ in range(NS):
        s = shuffle_nonw(reg.CT, set(W_REG), rng)
        rr = run_g(s, reg.ANCHORS, W_REG)
        per_shuffle.append([k for k, v in rr.items() if v])
        for k, v in rr.items():
            passes[k] += v
    # family-wise min-p calibration: statistic = smallest shuffle pass rate among cells a text solves
    rate = {k: passes[k] / NS for k in g}
    k4_stat = min([rate[k] for k, v in g.items() if v], default=1.0)
    null_stats = [min([rate[k] for k in ps], default=1.0) for ps in per_shuffle]
    fw_p = (sum(1 for x in null_stats if x <= k4_stat) + 1) / (NS + 1)
    gcells = [{"cell": k, "k4": "solvable" if v else "impossible", "shuffle_pass_rate": passes[k] / NS,
               "p_value": (passes[k] + 1) / (NS + 1) if v else None} for k, v in g.items()]
    full_decidable = [dict(c, survivor_labels=[reg.tlabel(reg.TABLEAUX[i]) for i in c["survivors"]]) for c in cells if c["decidable"] and c["survivors"]]
    undec = [{"variant": c["variant"], "tableau_set": c["tableau_set"], "period": c["period"], "c": c["c"],
              "survivors": len(c["survivors"]), "expected": c["expected_full_by_chance"]} for c in cells if not c["decidable"]]
    cfg_a = 15 * (4107 + 1); cfg_b = 46 * 4108; cfg_c = wc["configs"] + 1
    out = {"hypothesis": "H9-10", "configs_tested": {"a": cfg_a, "b": cfg_b, "c": cfg_c, "total": cfg_a + cfg_b + cfg_c},
           "free_cells": [{k: v for k, v in c.items()} for c in cells],
           "decidable_cells_with_24of24": full_decidable, "undecidable_cells": undec,
           "wcount": wc, "G_cells": gcells, "G_shuffles": NS,
           "G_familywise": {"statistic": "min shuffle pass rate over cells K4 solves", "k4_stat": k4_stat, "fw_p_value": fw_p}}
    json.dump(out, open(sys.argv[1], "w"), indent=1)
    print("configs", out["configs_tested"])
    print("decidable cells with survivors:", len(full_decidable))
    for c in cells:
        if c["survivors"] or not c["decidable"]:
            print(c["variant"], c["tableau_set"], c["period"], "c=", c["c"], "dec" if c["decidable"] else "UNDEC", "surv", len(c["survivors"]), "exp", round(c["expected_full_by_chance"], 5), "best", c["best_score"])
    print("wcount best", wc["best_score"], wc["n_best"], wc["familywise_expected_at_best"], "full", len(wc["full"]))
    for gc in gcells:
        if gc["k4"] == "solvable":
            print("G", gc)
    print("G familywise", out["G_familywise"])
    print("G impossible:", [gc["cell"] for gc in gcells if gc["k4"] == "impossible"])
