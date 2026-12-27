import sys, os, json, math
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
import numpy as np
from common import *

LS = range(2, 21)
SS = range(1, 26)
RULES = ("P1", "P2")


def inc(rule, s, L, i):
    i = np.asarray(i)
    return (s * (i // L)) % 26 if rule == "P1" else (s * i) % 26


def c_of_L(L):
    return 24 - len(set(int(p) % L for p in POS))


def cell_stats(K, L, rule, s):
    """K: (24,) implied keys. Returns dict with consistency (mod26 / digit readings) and partial scores."""
    r = (K - inc(rule, s, L, POS)) % 26
    cls = {}
    for p, v in zip(POS, r):
        cls.setdefault(int(p) % L, []).append(int(v))
    consistent = all(len(set(v)) == 1 for v in cls.values())
    best_mod26 = sum(max(v.count(x) for x in set(v)) for v in cls.values())
    best_digit = sum(max([v.count(x) for x in set(v) if x <= 9] or [0]) for v in cls.values())
    primer = {j: v[0] for j, v in cls.items()} if consistent else None
    digit_r1 = consistent and all(x <= 9 for x in primer.values())
    # extended digit readings (phase not absorbable for digit range):
    #  P1: m'_j = m[(j+phi)%L] + s*[j >= L-phi]  -> need m'_j - s*[j>=L-phi] in 0..9
    #  P2 with phased increment s*(i+phi):      -> need m'_j - s*phi in 0..9 for all j
    digit_r2 = []
    if consistent:
        for phi in range(L):
            if rule == "P1":
                ok = all((x - s * (j >= L - phi)) % 26 <= 9 for j, x in primer.items())
            else:
                ok = all((x - s * phi) % 26 <= 9 for x in primer.values())
            if ok:
                digit_r2.append(phi)
    return {"consistent_mod26": consistent, "consistent_digit_registered": digit_r1,
            "consistent_digit_phase_extended": bool(digit_r2), "digit_phases": digit_r2,
            "primer": primer, "best_mod26_anchors": best_mod26, "best_digit_anchors": best_digit,
            "classes": len(cls)}


def generic_scan(ct, collect=True):
    K12 = implied_matrix(ct)
    cells = []
    for ti, tab in enumerate(TABLEAUX):
        for L in LS:
            for s in SS:
                for rule in RULES:
                    st = cell_stats(K12[ti], L, rule, s)
                    st.update(tableau=tlabel(tab), tableau_index=ti, L=L, s=s, rule=rule)
                    cells.append(st)
    return cells


def materials():
    mats = {"M1_K2_coord_digits": [3, 8, 5, 7, 6, 5, 7, 7, 8, 4, 4],
            "M2_K2_coord_numbers_mod26": [x % 26 for x in [38, 57, 6, 5, 77, 8, 44]],
            "M3_1986": [1, 9, 8, 6],
            "M4_19891109": [int(c) for c in "19891109"],
            "M5_11091989": [int(c) for c in "11091989"],
            "M6_09111989": [int(c) for c in "09111989"],
            "M7_97": [9, 7]}
    assert mats["M2_K2_coord_numbers_mod26"] == [12, 5, 6, 5, 25, 8, 18]
    words = {}
    for w in ("KRYPTOS", "PALIMPSEST", "ABSCISSA", "QUAE", "LOEI", "EQUA", "ILOE"):
        words[f"{w}/std-index"] = [STD.index(c) for c in w]
        words[f"{w}/kryptos-index"] = [KRY.index(c) for c in w]
    return mats, words


def spec_key(m, rule, s, phi):
    L = len(m)
    i = np.arange(97)
    base = np.array([m[(x + phi) % L] for x in i])
    if rule == "P1":
        return (base + s * ((i + phi) // L)) % 26
    return (base + s * i) % 26


def specific_scan(ct, keep=None):
    K = implied_matrix(ct)
    mats, words = materials()
    allm = {**mats, **words}
    hist = np.zeros(25, dtype=np.int64)
    best, hits, n = -1, [], 0
    for name, m in allm.items():
        for phi in range(len(m)):
            for s in SS:
                for rule in RULES:
                    k = spec_key(m, rule, s, phi)[POS]
                    sc = (k[None, :] == K).sum(1)
                    n += 12
                    hist += np.bincount(sc, minlength=25)
                    best = max(best, int(sc.max()))
                    if keep is not None:
                        for t in np.nonzero(sc >= keep)[0]:
                            hits.append({"material": name, "phase": phi, "s": s, "rule": rule,
                                         "tableau": tlabel(TABLEAUX[t]), "tableau_index": int(t), "score": int(sc[t])})
    return {"configs": n, "hist": hist, "best": best, "hits": hits}


def fast_generic_best(ct):
    """Vectorised per-L max of best_mod26 excess over (s, rule, tableau), for the shuffle null."""
    K = implied_matrix(ct)  # (12,24)
    out = {}
    for L in LS:
        res = POS % L
        uniq = np.unique(res)
        onehot_cls = (res[:, None] == uniq[None, :]).astype(np.int64)  # (24,d)
        bestL = 0
        for rule in RULES:
            I = np.stack([inc(rule, s, L, POS) for s in SS])  # (25,24)
            R = (K[:, None, :] - I[None, :, :]) % 26  # (12,25,24)
            oh = (R[..., None] == np.arange(26)).astype(np.int64)  # (12,25,24,26)
            cnt = np.einsum("tsiv,id->tsdv", oh, onehot_cls)
            sc = cnt.max(-1).sum(-1) - len(uniq)
            bestL = max(bestL, int(sc.max()))
        out[L] = bestL
    return out


def main():
    out = {"hypothesis": "H9-03"}
    cL = {L: c_of_L(L) for L in range(2, 27)}
    expect = {2: 22, 3: 21, 4: 20, 5: 19, 6: 18, 7: 17, 8: 16, 9: 15, 10: 14, 11: 13, 12: 12, 13: 11, 14: 11,
              15: 9, 16: 8, 17: 7, 18: 7, 19: 9, 20: 11}
    assert all(cL[L] == expect[L] for L in expect), cL
    out["c_of_L"] = {L: cL[L] for L in LS}
    out["registered_c_of_L_verified"] = True
    # --- regression: s = 0 reproduces F15 periodic elimination (periods 1..26, std/std, KRY/KRY) ---
    K12 = implied_matrix(CT)
    reg = []
    for ti, tab in enumerate(TABLEAUX):
        if tab[0] != tab[1]:
            continue
        for L in range(1, 27):
            r = K12[ti]
            cls = {}
            for p, v in zip(POS, r):
                cls.setdefault(int(p) % L, set()).add(int(v))
            reg.append({"tableau": tlabel(tab), "period": L, "consistent": all(len(v) == 1 for v in cls.values())})
    assert not any(x["consistent"] for x in reg)
    out["regression_s0_F15"] = {"cells": len(reg), "consistent": 0,
                                "note": "matches F15: Vigenere/Beaufort/variant on standard or Kryptos alphabet eliminated at periods 1-26"}
    # --- controls ---
    rng = np.random.default_rng(9103)
    controls = []
    # (1) random mod-26 primer, L=9, s=5, P1, Beaufort P=KRY Q=std (phase 0, and also phase 4 to show absorption)
    m = [int(x) for x in rng.integers(0, 26, 9)]
    for phi in (0, 4):
        tab = ("kryptos", "standard", "beaufort")
        pt = anchor_plaintext(rng)
        ct = encrypt(pt, spec_key(m, "P1", 5, phi), tab)
        st = cell_stats(implied(ct, tab), 9, "P1", 5)
        if phi == 0:
            ok = st["consistent_mod26"] and all(st["primer"][j] == m[j] for j in st["primer"])
        else:
            mprime = [(m[(j + phi) % 9] + 5 * (j >= 9 - phi)) % 26 for j in range(9)]
            ok = st["consistent_mod26"] and all(st["primer"][j] == mprime[j] for j in st["primer"])
        cells = [c for c in generic_scan(ct) if c["consistent_mod26"]]
        controls.append({"plant": f"random mod-26 primer {m} L=9 s=5 P1 phase={phi} {tlabel(tab)}",
                         "consistent_and_primer_recovered": ok, "recovered_primer": st["primer"],
                         "all_consistent_cells_on_this_synthetic": [(c["tableau"], c["L"], c["s"], c["rule"]) for c in cells]})
        assert ok
    # (2) digit primer L=13 s=2 P2 Vigenere std/std
    md = [int(x) for x in rng.integers(0, 10, 13)]
    tab = ("standard", "standard", "vigenere")
    pt = anchor_plaintext(rng)
    ct = encrypt(pt, spec_key(md, "P2", 2, 0), tab)
    st = cell_stats(implied(ct, tab), 13, "P2", 2)
    ok = st["consistent_digit_registered"] and all(st["primer"][j] == md[j] for j in st["primer"])
    controls.append({"plant": f"digit primer {md} L=13 s=2 P2 phase=0 {tlabel(tab)}", "consistent_and_primer_recovered": ok,
                     "recovered_primer": st["primer"]})
    assert ok
    # (3) M1 P1 phi=3 s=7 and ABSCISSA P1 phase 2 s=7, Beaufort KRY/KRY -> 24/24 in (B)
    mats, words = materials()
    tab = ("kryptos", "kryptos", "beaufort")
    for name, m3, phi in (("M1_K2_coord_digits", mats["M1_K2_coord_digits"], 3),
                          ("ABSCISSA/std-index", words["ABSCISSA/std-index"], 2),
                          ("ABSCISSA/kryptos-index", words["ABSCISSA/kryptos-index"], 2)):
        pt = anchor_plaintext(rng)
        ct = encrypt(pt, spec_key(m3, "P1", 7, phi), tab)
        r = specific_scan(ct, keep=24)
        found = any(h["material"] == name and h["phase"] == phi and h["s"] == 7 and h["rule"] == "P1"
                    and TABLEAUX[h["tableau_index"]] == tab for h in r["hits"])
        stA = cell_stats(implied(ct, tab), len(m3), "P1", 7)
        controls.append({"plant": f"{name} P1 phase={phi} s=7 {tlabel(tab)}", "specific_24of24": found,
                         "full_score_hits": r["hits"], "generic_mod26_consistent": stA["consistent_mod26"],
                         "generic_digit_registered_reading": stA["consistent_digit_registered"],
                         "generic_digit_phase_extended": stA["consistent_digit_phase_extended"], "digit_phases": stA["digit_phases"]})
        assert found and stA["consistent_mod26"]
    out["controls"] = controls
    # --- K4 generic (A) ---
    cells = generic_scan(CT)
    nA = len(cells) * 2  # two primer types
    assert nA == 22_800
    cons = [c for c in cells if c["consistent_mod26"]]
    out["A_generic"] = {"configs": nA, "cells_per_type": len(cells),
                        "consistent_mod26": cons,
                        "consistent_digit_registered": [c for c in cells if c["consistent_digit_registered"]],
                        "consistent_digit_phase_extended": [c for c in cells if c["consistent_digit_phase_extended"]]}
    perL = {}
    for L in LS:
        cl = [c for c in cells if c["L"] == L]
        bm = max(c["best_mod26_anchors"] for c in cl) - cl[0]["classes"]
        bd = max(c["best_digit_anchors"] for c in cl) - cl[0]["classes"]
        n_cells = len(cl)
        perL[L] = {"c": cL[L], "best_excess_mod26": bm, "best_excess_digit": bd,
                   "argbest_mod26": [(c["tableau"], c["s"], c["rule"]) for c in cl if c["best_mod26_anchors"] - c["classes"] == bm][:10],
                   "expected_false_consistent_mod26": n_cells * 26.0 ** -cL[L],
                   "expected_false_consistent_digit": n_cells * 26.0 ** -cL[L] * (10 / 26) ** cl[0]["classes"],
                   "binomial_familywise_for_best_mod26": n_cells * binom_sf(cL[L], bm)}
    out["A_generic"]["per_L"] = perL
    out["A_generic"]["expected_false_consistent_total_mod26"] = sum(v["expected_false_consistent_mod26"] for v in perL.values())
    out["A_generic"]["expected_false_consistent_total_digit"] = sum(v["expected_false_consistent_digit"] for v in perL.values())
    # F15 flags (P2, period lcm(L, 26/gcd(s,26)) <= 26)
    flags = []
    for L in LS:
        for s in SS:
            per = math.lcm(L, 26 // math.gcd(s, 26))
            if per <= 26:
                flags.append({"L": L, "s": s, "rule": "P2", "key_period": per})
    out["A_generic"]["F15_covered_flags_P2_std_std_and_kry_kry"] = flags
    # shuffle null of per-L best excess (descriptive; mode selection makes binomial approx anticonservative)
    nrng = np.random.default_rng(20261229)
    k4fast = fast_generic_best(CT)
    assert all(k4fast[L] == perL[L]["best_excess_mod26"] for L in LS)
    nulls = {L: [] for L in LS}
    for _ in range(200):
        f = fast_generic_best("".join(nrng.permutation(list(CT))))
        for L in LS:
            nulls[L].append(f[L])
    out["A_generic"]["shuffle_null_200"] = {L: {"k4": k4fast[L], "null_mean": float(np.mean(nulls[L])),
                                               "null_max": int(max(nulls[L])),
                                               "frac_null_ge_k4": float(np.mean(np.array(nulls[L]) >= k4fast[L]))} for L in LS}
    # --- K4 specific (B) ---
    r = specific_scan(CT)
    assert r["configs"] == 78_000
    rb = specific_scan(CT, keep=r["best"])
    out["B_specific"] = {"configs": r["configs"], "best": r["best"], "hist": [int(x) for x in r["hist"]],
                         "best_configs": rb["hits"], "full_score_configs": [h for h in rb["hits"] if h["score"] == 24],
                         "chance": chance(r["configs"], r["best"])}
    out["configs_tested"] = nA + r["configs"]
    json.dump(out, open(os.path.join(HERE, "result.json"), "w"), indent=1, default=str)
    print("A consistent mod26:", len(cons), " digit:", len(out["A_generic"]["consistent_digit_registered"]),
          len(out["A_generic"]["consistent_digit_phase_extended"]))
    for L in LS:
        print(L, perL[L]["c"], perL[L]["best_excess_mod26"], perL[L]["best_excess_digit"],
              f'{perL[L]["binomial_familywise_for_best_mod26"]:.3g}', out["A_generic"]["shuffle_null_200"][L])
    print("expected false", out["A_generic"]["expected_false_consistent_total_mod26"], out["A_generic"]["expected_false_consistent_total_digit"])
    print("B", out["B_specific"]["best"], out["B_specific"]["hist"][:10], out["B_specific"]["chance"])
    for h in rb["hits"]: print(h)
    for c in controls: print({k: v for k, v in c.items() if k not in ("full_score_hits", "all_consistent_cells_on_this_synthetic")})
    print("flags", len(flags))


if __name__ == "__main__":
    main()
