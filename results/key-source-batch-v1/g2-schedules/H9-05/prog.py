"""H9-05 PROG-1: N_c(c) = alpha*N_p(p) + a + b*i + d*i^2 (mod 26), alpha in units mod 26, a,b,d in 0..25,
numberings (N_p,N_c) in {standard,KRYPTOS}^2. i = 0-based position. Exhaustive (843,648 configs)."""
import sys, json
sys.path.insert(0, "results/key-source-batch-v1/g2-schedules/common")
import numpy as np
import reg

UNITS = [1, 3, 5, 7, 9, 11, 15, 17, 19, 21, 23, 25]
NUMB = [("standard", reg.STD), ("kryptos", reg.KRY)]
NPAIRS = [(np_, nc) for np_ in NUMB for nc in NUMB]


def scan(ct, anchors):
    q = np.array(sorted(anchors))
    hist = np.zeros(25, dtype=np.int64)
    full, best, top = [], -1, []
    for (pl, pa), (cl, ca) in NPAIRS:
        P = np.array([pa.index(anchors[x]) for x in q])
        C = np.array([ca.index(ct[x]) for x in q])
        for al in UNITS:
            b = np.arange(26)[:, None, None]
            d = np.arange(26)[None, :, None]
            R = (C - al * P - b * q - d * q * q) % 26  # (26,26,24)
            cnt = np.zeros((26, 26, 26), dtype=np.int64)
            for a in range(26):
                cnt[:, :, a] = (R == a).sum(axis=2)
            hist += np.bincount(cnt.ravel(), minlength=25)
            mx = int(cnt.max())
            ent = [{"N_p": pl, "N_c": cl, "alpha": al, "a": int(A), "b": int(B), "d": int(D), "score": mx}
                   for B, D, A in zip(*np.nonzero(cnt == mx))]
            if mx > best:
                best, top = mx, ent
            elif mx == best:
                top += ent
            for B, D, A in zip(*np.nonzero(cnt == 24)):
                full.append({"N_p": pl, "N_c": cl, "alpha": al, "a": int(A), "b": int(B), "d": int(D)})
    return {"hist": hist.tolist(), "best": best, "top": top, "full": full}


def encrypt(plain, Np, Nc, al, a, b, d):
    return "".join(Nc[(al * Np.index(p) + a + b * i + d * i * i) % 26] for i, p in enumerate(plain))


def decrypt(ct, Np, Nc, al, a, b, d):
    inv = pow(al, -1, 26)
    return "".join(Np[(inv * (Nc.index(c) - a - b * i - d * i * i)) % 26] for i, c in enumerate(ct))


if __name__ == "__main__":
    res = scan(reg.CT, reg.ANCHORS)
    configs = int(sum(res["hist"]))
    assert configs == 843648
    # consistency check 1: alpha=1,d=0 on std/std and KRY/KRY = period-26 key; independent periodic test at period 26
    slice_full = [f for f in res["full"] if f["alpha"] == 1 and f["d"] == 0 and f["N_p"] == f["N_c"]]
    per26 = {}
    for name, A in NUMB:
        off = {x: (A.index(reg.CT[x]) - A.index(reg.ANCHORS[x])) % 26 for x in reg.POS}
        cls = {}
        ok = True
        for x, k in off.items():
            if cls.setdefault(x % 26, k) != k:
                ok = False
        per26[name] = ok
    # consistency check 2: Bean
    bean_viol = [f for f in res["full"] if (f["b"] + f["d"]) % 13 != 0]
    best = res["best"]
    result = {"hypothesis": "H9-05", "configs_tested": configs, "best_score": best, "n_configs_at_best": res["hist"][best],
              "histogram": {str(i): v for i, v in enumerate(res["hist"])},
              "familywise_expected_at_best": configs * reg.binom_sf(24, best),
              "full_score_configs": res["full"], "best_configs": res["top"][:100],
              "check_alpha1_d0_same_numbering_survivors": slice_full,
              "check_period26_vigenere_consistent_independent": per26,
              "check_bean_violations": bean_viol}
    if res["full"]:
        result["full_score_decryptions"] = [{**f, "plaintext": decrypt(reg.CT, dict(NUMB)[f["N_p"]], dict(NUMB)[f["N_c"]], f["alpha"], f["a"], f["b"], f["d"])} for f in res["full"]]
    json.dump(result, open(sys.argv[1], "w"), indent=1)
    print(json.dumps({k: result[k] for k in ("configs_tested", "best_score", "n_configs_at_best", "familywise_expected_at_best", "check_period26_vigenere_consistent_independent")}), len(res["full"]), len(slice_full), len(bean_viol))
    print(result["histogram"])
