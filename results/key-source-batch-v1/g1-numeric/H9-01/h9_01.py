import sys, os, json
from fractions import Fraction
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
import numpy as np
from common import *

Z = np.load(os.path.join(os.path.dirname(HERE), "constants.npz"))
CONSTS = ("pi", "e", "sqrt2", "phi")


def pair_stream(D, phase):
    D = D[phase:]
    m = len(D) // 2
    return 10 * D[0:2 * m:2].astype(np.int64) + D[1:2 * m:2]


def build_family():
    fam = Family()
    lengths = {}
    for c in CONSTS:
        D = Z[f"dec_{c}"].astype(np.int64)
        B = Z[f"b26_{c}"].astype(np.int64)
        st = np.arange(10000)
        fam.add({"constant": c, "grouping": "g1", "phase": None}, st, stream_windows(D, st))
        so = np.arange(5000)
        for ph in (0, 1):
            Pp = pair_stream(D, ph)
            # g2: k_i = (10 D[q+2i] + D[q+2i+1]) mod 26, q = phase + 2o  == Pp[o+i] mod 26
            fam.add({"constant": c, "grouping": "g2", "phase": ph}, so, stream_windows(Pp % 26, so))
            f3 = Pp[Pp <= 25]
            f4 = Pp[(Pp >= 1) & (Pp <= 26)] - 1
            lengths[f"{c} phase{ph} g3"] = len(f3)
            lengths[f"{c} phase{ph} g4"] = len(f4)
            fam.add({"constant": c, "grouping": "g3", "phase": ph}, so, stream_windows(f3, so))
            fam.add({"constant": c, "grouping": "g4", "phase": ph}, so, stream_windows(f4, so))
        fam.add({"constant": c, "grouping": "b26", "phase": None}, st, stream_windows(B, st))
    return fam, lengths


def key_stream(c, grouping, phase, o):
    D = Z[f"dec_{c}"].astype(np.int64)
    if grouping == "g1":
        return D[o:o + 97]
    if grouping == "b26":
        return Z[f"b26_{c}"].astype(np.int64)[o:o + 97]
    Pp = pair_stream(D, phase)
    if grouping == "g2":
        return Pp[o:o + 97] % 26
    if grouping == "g3":
        return Pp[Pp <= 25][o:o + 97]
    if grouping == "g4":
        return (Pp[(Pp >= 1) & (Pp <= 26)] - 1)[o:o + 97]


def direct_g2(c, phase, o):
    """Literal reading of the registered g2 formula, used to cross-check pair_stream."""
    D = Z[f"dec_{c}"].astype(np.int64)
    q = phase + 2 * o
    return np.array([(10 * D[q + 2 * i] + D[q + 2 * i + 1]) % 26 for i in range(97)])


def main():
    fam, lengths = build_family()
    assert fam.n_configs == 2_400_000, fam.n_configs
    out = {"hypothesis": "H9-01", "configs_tested": fam.n_configs, "filtered_lengths": lengths,
           "min_filtered_needed": 5096}
    assert min(lengths.values()) >= 5096
    # sanity: Feynman point (six 9s from decimal place 762) and literal g2 formula
    assert "".join(map(str, Z["dec_pi"][762:768])) == "999999"
    for c in CONSTS:
        for ph in (0, 1):
            for o in (0, 1, 2500, 4999):
                assert np.array_equal(direct_g2(c, ph, o), key_stream(c, "g2", ph, o))
    rng = np.random.default_rng(9101)
    controls = []
    plants = [("pi", "g1", None, 1234, ("kryptos", "standard", "beaufort")),
              ("e", "b26", None, 777, ("standard", "kryptos", "variant-beaufort")),
              ("sqrt2", "g3", 1, 2500, ("standard", "kryptos", "vigenere")),
              ("phi", "g4", 1, 31, ("kryptos", "kryptos", "beaufort"))]
    for c, g, ph, o, tab in plants:
        pt = anchor_plaintext(rng)
        k = key_stream(c, g, ph, o)
        ct = encrypt(pt, k, tab)
        assert decrypt(ct, k, tab) == pt
        r = fam.scan(ct, keep_at_least=24)
        found = any(h["constant"] == c and h["grouping"] == g and h["phase"] == ph and h["start"] == o
                    and TABLEAUX[h["tableau_index"]] == tab for h in r["hits"])
        controls.append({"plant": {"constant": c, "grouping": g, "phase": ph, "start": o, "tableau": tlabel(tab)},
                         "recovered_at_24": found, "best": r["best"], "full_score_hits": r["hits"]})
        assert found and r["best"] == 24
    # control 3: 10 base-26 digits back to decimal
    ref = {k: Fraction(int("".join(map(str, Z[f"dec_{k}"][:40]))), 10 ** 39) for k in CONSTS}
    back = {}
    for c in CONSTS:
        B = Z[f"b26_{c}"]
        v = sum(Fraction(int(B[j]), 26 ** j) for j in range(11))
        err = float(ref[c] - v)
        back[c] = {"value_from_B0..B10": f"{float(v):.17f}", "abs_error": err}
        assert 0 <= err < 26.0 ** -10
    out["control_base26_back_conversion"] = back
    out["controls"] = controls
    # control 4: shuffle null
    out["shuffle_null"] = shuffle_null(fam, 100, 20261227)
    # K4
    r = fam.scan(CT, keep_at_least=None)
    best = r["best"]
    r2 = fam.scan(CT, keep_at_least=best)
    out["k4"] = {"best": best, "hist": [int(x) for x in r["hist"]],
                 "best_configs": r2["hits"], "full_score_configs": [h for h in r2["hits"] if h["score"] == 24]}
    # per (constant, grouping) best
    K = implied_matrix(CT)
    per = {}
    for meta, starts, win in fam.blocks:
        key = f'{meta["constant"]} {meta["grouping"]}' + (f' phase{meta["phase"]}' if meta["phase"] is not None else "")
        per[key] = int(score_windows(win, K).max())
    out["k4"]["best_by_stream"] = per
    out["chance"] = chance(fam.n_configs, best)
    for h in out["k4"]["full_score_configs"]:
        k = key_stream(h["constant"], h["grouping"], h["phase"], h["start"])
        h["decryption"] = decrypt(CT, k, TABLEAUX[h["tableau_index"]])
    json.dump(out, open(os.path.join(HERE, "result.json"), "w"), indent=1)
    print(json.dumps({k: out[k] for k in ("configs_tested", "chance")}, indent=1))
    print("hist", out["k4"]["hist"]); print("best configs", len(r2["hits"]))
    for h in r2["hits"][:20]: print(h)
    print("controls", [(c["plant"], c["recovered_at_24"], len(c["full_score_hits"])) for c in controls])
    print("null chi2", out["shuffle_null"]["chi2_pooled_7bins"], "null bests", sorted(set(out["shuffle_null"]["best_per_shuffle"])))
    print("back", back)


if __name__ == "__main__":
    main()
