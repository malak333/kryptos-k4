"""H9-04 ALBERTI-1: stepped key k_i = a + b*floor((i+s)/m) mod 26, m 2..48, s 0..m-1, b 1..25, a 0..25,
on all 4,107 registered tableaux. Exact per-anchor scoring: for each (tableau,m,s,b) the residues
r_q = K_q - b*floor((q+s)/m) (K_q = implied key at anchor q) give, for every a, score(a) = #{q : r_q = a}.
This enumerates every registered config exactly (no sampling): 'solve a from anchor 1, verify the rest' is the
special case score(a)=24."""
import sys, json, time
sys.path.insert(0, "results/key-source-batch-v1/g2-schedules/common")
import numpy as np
import reg

MS = [(m, s) for m in range(2, 49) for s in range(m)]
assert len(MS) == 1175
BS = np.arange(1, 26)
POS = np.array(reg.POS)
F = np.array([[(q + s) // m for q in reg.POS] for m, s in MS], dtype=np.int64)  # (1175,24)
BF = (BS[None, :, None] * F[:, None, :]) % 26  # (1175,25,24)
NROW = len(MS) * 25
ROWBASE = (np.arange(NROW) * 26)[:, None]


def scan(ct, anchors, tableaux, keep_top=50):
    hist = np.zeros(25, dtype=np.int64)
    full, best, top = [], -1, []
    for ti, t in enumerate(tableaux):
        off = reg.offsets(t, ct, anchors)
        K = np.array([off[q] for q in reg.POS], dtype=np.int64)
        R = (K[None, None, :] - BF) % 26  # (1175,25,24)
        idx = (ROWBASE + R.reshape(NROW, 24)).ravel()
        cnt = np.bincount(idx, minlength=NROW * 26).reshape(NROW, 26)
        hist += np.bincount(cnt.ravel(), minlength=25)
        mx = int(cnt.max())
        if mx >= best:
            rows, avals = np.nonzero(cnt == mx)
            entries = []
            for r, a in zip(rows, avals):
                (m, s), b = MS[r // 25], int(BS[r % 25])
                entries.append({"tableau": reg.tlabel(t), "tableau_index": ti, "m": m, "s": s, "b": b, "a": int(a), "score": mx})
            if mx > best:
                best, top = mx, entries[:keep_top]
            else:
                top.extend(entries[: max(0, keep_top - len(top))])
        if mx == 24:
            rows, avals = np.nonzero(cnt == 24)
            for r, a in zip(rows, avals):
                (m, s), b = MS[r // 25], int(BS[r % 25])
                full.append({"tableau": reg.tlabel(t), "tableau_index": ti, "m": m, "s": s, "b": b, "a": int(a)})
    return {"hist": hist.tolist(), "best": best, "full": full, "top": top,
            "n_best": None}


def keystream(m, s, b, a, n=97):
    return [(a + b * ((i + s) // m)) % 26 for i in range(n)]


if __name__ == "__main__":
    out = sys.argv[1]
    t0 = time.time()
    res = scan(reg.CT, reg.ANCHORS, reg.TABLEAUX)
    configs = int(sum(res["hist"]))
    assert configs == 3136721250, configs
    best = res["best"]
    n_at_best = res["hist"][best]
    fw = configs * reg.binom_sf(24, best)
    result = {"hypothesis": "H9-04", "configs_tested": configs, "best_score": best,
              "n_configs_at_best": n_at_best, "histogram": {str(i): v for i, v in enumerate(res["hist"])},
              "familywise_expected_at_best": fw, "binomial_expected_hist": {str(k): configs * (reg.binom_sf(24, k) - reg.binom_sf(24, k + 1)) for k in range(25)},
              "full_score_configs": res["full"], "best_configs_sample": res["top"], "seconds": time.time() - t0}
    if res["full"]:
        dec = []
        for f in res["full"]:
            t = reg.TABLEAUX[f["tableau_index"]]
            dec.append({**f, "plaintext": reg.decrypt(t, reg.CT, keystream(f["m"], f["s"], f["b"], f["a"]))})
        result["full_score_decryptions"] = dec
    json.dump(result, open(out, "w"), indent=1)
    print(json.dumps({k: result[k] for k in ("configs_tested", "best_score", "n_configs_at_best", "familywise_expected_at_best", "seconds")}))
    print("full:", len(res["full"]))
