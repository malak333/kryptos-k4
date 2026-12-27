"""Independent forward brute force for H9-12. Plants by the verifier's own encryption, fed to the scorer's scan."""
import sys, json, random, itertools
sys.path.insert(0, "results/key-source-batch-v1/g2-schedules-verify/common")
import vc
W = {"KRYPTOS": "KRYPTOS", "PALIMPSEST": "PALIMPSEST", "ABSCISSA": "ABSCISSA"}
AL = {"standard": vc.STD_ORDER, "kryptos": vc.KRY_ORDER}

def cfgs(sizes=(2, 3)):
    for an in AL:
        for r in sizes:
            for J in itertools.combinations(list(W), r):
                for ph in itertools.product(*[range(len(w)) for w in J]):
                    for s0 in (1, -1):
                        for sg in itertools.product((1, -1), repeat=r):
                            yield an, J, ph, s0, sg

def key_at(an, J, ph, sg, i):
    A = AL[an]
    return sum(s * A.index(vc.L(w[(i + o) % len(w)])) for w, o, s in zip(J, ph, sg))

def enc_letter(an, s0, S, p):
    A = AL[an]
    return chr(65 + A[(s0 * A.index(vc.L(p)) + S) % 26])

def score(ct, cfg):
    an, J, ph, s0, sg = cfg
    return sum(enc_letter(an, s0, key_at(an, J, ph, sg, q), vc.ANCH[q]) == ct[q] for q in vc.AP)

def brute(ct, sizes=(2, 3)):
    hist = [0] * 25; full = []; rows = []
    for c in cfgs(sizes):
        s = score(ct, c); hist[s] += 1; rows.append((s, c))
        if s == 24: full.append(c)
    return hist, full, rows

if __name__ == "__main__":
    hist, full, rows = brute(vc.K4)
    n = sum(hist); best = max(i for i, v in enumerate(hist) if v)
    print("K4", n, hist, best, [c for s, c in rows if s == best], "full", full)
    h1, f1, _ = brute(vc.K4, sizes=(1,))
    print("single word", sum(h1), max(i for i, v in enumerate(h1) if v), len(f1))
    sys.path.insert(0, "results/key-source-batch-v1/g2-schedules/common")
    sys.path.insert(0, "results/key-source-batch-v1/g2-schedules/H9-12")
    import reg, layer
    sh, sf, _ = layer.scan(reg.CT, reg.ANCHORS)
    print("scorer hist equal", sh == hist)
    rnd = random.Random(1212); plants = []
    allc = list(cfgs())
    picks = [("kryptos", ("PALIMPSEST", "ABSCISSA"), (3, 6), 1, (1, -1))] + rnd.sample(allc, 4)
    for c in picks:
        an, J, ph, s0, sg = c
        pt = vc.anchored_plain(rnd)
        ct = "".join(enc_letter(an, s0, key_at(an, J, ph, sg, i), p) for i, p in enumerate(pt))
        sh, sf, _ = layer.scan(ct, reg.ANCHORS)
        mh, mf, _ = brute(ct)
        want = {"alphabet": an, "words": list(J), "phases": list(ph), "s0": s0, "signs": list(sg)}
        found = any({k: v for k, v in d.items() if k != "score"} == want for d, _ in sf)
        rec = {"plant": want, "scorer_found": found, "scorer_n_full": len(sf), "verifier_n_full": len(mf),
               "scorer_dups_decrypt_plant": all(layer.decrypt(ct, cc) == pt for _, cc in sf), "hist_equal": sh == mh}
        print(rec); plants.append(rec); assert found
    json.dump({"k4_configs": n, "k4_hist": hist, "k4_best": best, "k4_best_cfgs": [list(map(str, c)) for s, c in rows if s == best],
               "fw_expected": n * vc.binom_tail(24, best), "single_word": {"configs": sum(h1), "hist": h1, "full": len(f1)},
               "plants": plants}, open("verify_h912.json", "w"), indent=1)
