"""Independent forward brute force for H9-05 + plants by the verifier's own encryption, fed to the scorer's scan."""
import sys, json, random
import numpy as np
sys.path.insert(0, "results/key-source-batch-v1/g2-schedules-verify/common")
import vc
UNITS = [u for u in range(26) if np.gcd(u, 26) == 1]
assert UNITS == [1, 3, 5, 7, 9, 11, 15, 17, 19, 21, 23, 25]
NUM = {"standard": vc.STD_ORDER, "kryptos": vc.KRY_ORDER}
I = np.array(vc.AP)

def brute(ct):
    hist = np.zeros(25, dtype=np.int64); full = []; best = (-1, [])
    A = np.arange(26)[:, None, None, None]; B = np.arange(26)[None, :, None, None]; D = np.arange(26)[None, None, :, None]
    for npn, Np in NUM.items():
        for ncn, Nc in NUM.items():
            Nc_arr = np.array(Nc)
            pidx = np.array([Np.index(vc.L(vc.ANCH[q])) for q in vc.AP])
            ctl = np.array([vc.L(ct[q]) for q in vc.AP])
            for al in UNITS:
                cidx = (al * pidx + A + B * I + D * I * I) % 26          # forward: predicted ciphertext index
                pred_letter = Nc_arr[cidx]
                sc = (pred_letter == ctl).sum(axis=3)                    # (a,b,d)
                hist += np.bincount(sc.ravel(), minlength=25)
                for a, b, d in zip(*np.nonzero(sc == 24)):
                    full.append((npn, ncn, al, int(a), int(b), int(d)))
                mx = int(sc.max())
                cf = [(npn, ncn, al, int(a), int(b), int(d)) for a, b, d in zip(*np.nonzero(sc == mx))]
                if mx > best[0]: best = (mx, cf)
                elif mx == best[0]: best[1].extend(cf)
    return hist, full, best

def enc(pt, Np, Nc, al, a, b, d):
    return "".join(chr(65 + Nc[(al * Np.index(vc.L(p)) + a + b * i + d * i * i) % 26]) for i, p in enumerate(pt))

if __name__ == "__main__":
    hist, full, best = brute(vc.K4)
    print("K4", int(hist.sum()), hist.tolist(), "best", best[0], best[1], "full", full)
    sys.path.insert(0, "results/key-source-batch-v1/g2-schedules/common")
    sys.path.insert(0, "results/key-source-batch-v1/g2-schedules/H9-05")
    import reg, prog
    sres = prog.scan(reg.CT, reg.ANCHORS)
    print("scorer hist equal:", sres["hist"] == hist.tolist())
    rnd = random.Random(5005); plants = []
    for t in range(6):
        npn, ncn = rnd.choice(list(NUM)), rnd.choice(list(NUM)); al = rnd.choice(UNITS)
        a, b, d = rnd.randrange(26), rnd.randrange(26), rnd.randrange(26)
        pt = vc.anchored_plain(rnd)
        if t == 4:   # decipher form: Np(p) = al*Nc(c) + a + b i + d i^2
            ct = "".join(chr(65 + NUM[ncn][(pow(al, -1, 26) * (NUM[npn].index(vc.L(p)) - a - b * i - d * i * i)) % 26]) for i, p in enumerate(pt))
            form = "decipher-form"
        elif t == 5:  # 1-based indexing
            ct = "".join(chr(65 + NUM[ncn][(al * NUM[npn].index(vc.L(p)) + a + b * (i + 1) + d * (i + 1) ** 2) % 26]) for i, p in enumerate(pt))
            form = "one-based-i"
        else:
            ct = enc(pt, NUM[npn], NUM[ncn], al, a, b, d); form = "forward"
        sr = prog.scan(ct, reg.ANCHORS)
        mh, mf, _ = brute(ct)
        rec = {"form": form, "plant": [npn, ncn, al, a, b, d], "scorer_n_full": len(sr["full"]), "verifier_n_full": len(mf),
               "scorer_full": [[f["N_p"], f["N_c"], f["alpha"], f["a"], f["b"], f["d"]] for f in sr["full"]], "verifier_full": mf,
               "plant_in_scorer_full": form != "forward" or {"N_p": npn, "N_c": ncn, "alpha": al, "a": a, "b": b, "d": d} in sr["full"]}
        # every reported survivor must decrypt the WHOLE planted text
        rec["all_scorer_full_decrypt_plant"] = all(prog.decrypt(ct, NUM_S[f["N_p"]], NUM_S[f["N_c"]], f["alpha"], f["a"], f["b"], f["d"]) == pt
                                                   for f in sr["full"]) if (NUM_S := {"standard": reg.STD, "kryptos": reg.KRY}) else None
        print(rec); plants.append(rec)
        assert rec["scorer_n_full"] >= 1 and rec["all_scorer_full_decrypt_plant"] and rec["plant_in_scorer_full"]
    json.dump({"k4_hist": hist.tolist(), "k4_best": best[0], "k4_best_cfgs": best[1], "k4_full": full,
               "fw_expected_at_best": int(hist.sum()) * vc.binom_tail(24, best[0]), "plants": plants}, open("verify_h905.json", "w"), indent=1)
