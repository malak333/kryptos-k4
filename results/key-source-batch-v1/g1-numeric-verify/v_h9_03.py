"""Independent H9-03 check.
(A) For every tableau, L in 2..20, s in 1..25, rule P1/P2 and EXPLICIT phase phi in 0..L-1 (no absorption
    assumed), each anchor i pins primer slot j=(i+phi)%L to m_j = K_i - inc(i) (K_i found by search through the
    encryption function). A primer exists iff no slot receives two different values; for the digit type the
    values must also be in 0..9. This is the exact existence condition for the explicit-phase key.
(B) Direct 24-anchor comparison for each registered material, recomputed independently; histogram compared.
Plants: random primers / random phases / all tableaux encrypted with vlib.encrypt and fed to the scorer.
"""
import sys, os, json, math
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import numpy as np
from vlib import *

SC = os.path.join(os.path.dirname(HERE), "g1-numeric")


def inc(rule, s, L, i, phi, p2_phased=False):
    if rule == "P1":
        return s * ((i + phi) // L)
    return s * (i + phi) if p2_phased else s * i


def slot_solve(Krow, L, rule, s, phi, p2_phased=False):
    slots = {}
    for i, Ki in zip(APOS, Krow):
        j = (i + phi) % L
        v = (int(Ki) - inc(rule, s, L, i, phi, p2_phased)) % 26
        slots.setdefault(j, set()).add(v)
    ok26 = all(len(v) == 1 for v in slots.values())
    okdig = ok26 and all(min(v) <= 9 for v in slots.values())
    return ok26, okdig, slots


def generic(ct):
    K = implied_all(ct)
    res = {"mod26_any_phase": [], "mod26_phase0": [], "digit_phase0": [], "digit_any_phase": [],
           "digit_any_phase_P2phased": [], "phase_absorption_mismatch_mod26": 0}
    for t, tab in enumerate(TABS):
        for L in range(2, 21):
            for s in range(1, 26):
                for rule in ("P1", "P2"):
                    any26 = anydig = anydig2 = False
                    for phi in range(L):
                        ok26, okd, _ = slot_solve(K[t], L, rule, s, phi)
                        if phi == 0:
                            ok26_0, okd_0 = ok26, okd
                        any26 |= ok26
                        anydig |= okd
                        if rule == "P2":
                            anydig2 |= slot_solve(K[t], L, rule, s, phi, True)[1]
                    cell = (tab, L, s, rule)
                    if any26 != ok26_0:
                        res["phase_absorption_mismatch_mod26"] += 1
                    if any26: res["mod26_any_phase"].append(cell)
                    if ok26_0: res["mod26_phase0"].append(cell)
                    if okd_0: res["digit_phase0"].append(cell)
                    if anydig: res["digit_any_phase"].append(cell)
                    if anydig2: res["digit_any_phase_P2phased"].append(cell)
    return res


MATS = {"M1": [3, 8, 5, 7, 6, 5, 7, 7, 8, 4, 4], "M2": [38 % 26, 57 % 26, 6, 5, 77 % 26, 8, 44 % 26],
        "M3": [1, 9, 8, 6], "M4": [1, 9, 8, 9, 1, 1, 0, 9], "M5": [1, 1, 0, 9, 1, 9, 8, 9],
        "M6": [0, 9, 1, 1, 1, 9, 8, 9], "M7": [9, 7]}
assert MATS["M2"] == [12, 5, 6, 5, 25, 8, 18]
for w in ("KRYPTOS", "PALIMPSEST", "ABSCISSA", "QUAE", "LOEI", "EQUA", "ILOE"):
    MATS[w + "/std"] = [A.index(c) for c in w]
    MATS[w + "/kry"] = [KRY.index(c) for c in w]


def spec_key(m, rule, s, phi):
    L = len(m)
    return [(m[(i + phi) % L] + (s * ((i + phi) // L) if rule == "P1" else s * i)) % 26 for i in range(97)]


def specific(ct):
    K = implied_all(ct)
    hist = np.zeros(25, dtype=np.int64)
    n, best, hits = 0, -1, []
    for name, m in MATS.items():
        for phi in range(len(m)):
            for s in range(1, 26):
                for rule in ("P1", "P2"):
                    k = np.array(spec_key(m, rule, s, phi))[APOS]
                    sc = (k[None, :] == K).sum(1)
                    n += 12
                    hist += np.bincount(sc, minlength=25)
                    mx = int(sc.max())
                    if mx > best:
                        best, hits = mx, []
                    if mx == best:
                        hits += [(name, phi, s, rule, TABS[t]) for t in np.nonzero(sc == mx)[0]]
    return n, hist, best, hits


def main():
    out = {}
    # c(L) independently
    cL = {L: 24 - len({i % L for i in APOS}) for L in range(2, 21)}
    out["c_of_L"] = cL
    reg = {2: 22, 3: 21, 4: 20, 5: 19, 6: 18, 7: 17, 8: 16, 9: 15, 10: 14, 11: 13, 12: 12, 13: 11, 14: 11,
           15: 9, 16: 8, 17: 7, 18: 7, 19: 9, 20: 11}
    out["c_of_L_matches_registered"] = cL == reg
    exp26 = sum(12 * 25 * 2 * 26.0 ** -cL[L] for L in cL)
    expd = sum(12 * 25 * 2 * 26.0 ** -cL[L] * (10 / 26) ** (24 - cL[L]) for L in cL)
    out["expected_false_consistent"] = {"mod26": exp26, "digit_phase0": expd}
    g = generic(CT)
    out["A_k4"] = {k: (v if isinstance(v, int) else len(v)) for k, v in g.items()}
    out["A_k4_cells"] = {k: v for k, v in g.items() if not isinstance(v, int)}
    print("c(L) ok", out["c_of_L_matches_registered"], "expected", out["expected_false_consistent"])
    print("A K4:", out["A_k4"])
    # regression s=0 (periodic, F15) on same-alphabet tableaux, periods 1..26
    K = implied_all(CT)
    regc = 0
    for t, tab in enumerate(TABS):
        if tab[0] != tab[1]:
            continue
        for L in range(1, 27):
            cls = {}
            for i, Ki in zip(APOS, K[t]):
                cls.setdefault(i % L, set()).add(int(Ki))
            regc += all(len(v) == 1 for v in cls.values())
    out["regression_s0_consistent_cells"] = regc
    print("s=0 regression consistent:", regc)
    # B
    n, hist, best, hits = specific(CT)
    sres = json.load(open(os.path.join(SC, "H9-03", "result.json")))
    out["B"] = {"configs": n, "hist": [int(x) for x in hist], "best": best, "hits": hits,
                "hist_equals_scorer": [int(x) for x in hist] == sres["B_specific"]["hist"],
                "familywise_expected": n * binom_sf(24, best)}
    print("B:", n, best, hits, out["B"]["hist"][:9], "equal:", out["B"]["hist_equals_scorer"], out["B"]["familywise_expected"])
    # Plants: my encryption; check (i) my generic finds the cell, (ii) scorer's cell_stats / generic_scan finds it
    sys.path.insert(0, SC); sys.path.insert(0, os.path.join(SC, "H9-03"))
    import h9_03 as S3
    smap = {"STD": "standard", "KRY": "kryptos"}
    gmap = {"vig": "vigenere", "var": "variant-beaufort", "beau": "beaufort"}
    rng = np.random.default_rng(777003)
    ctl = []
    for trial in range(48):
        tab = TABS[trial % 12]
        L = int(rng.integers(2, 21)); s = int(rng.integers(1, 26)); rule = ("P1", "P2")[trial % 2]
        digit = trial % 4 >= 2
        m = [int(x) for x in rng.integers(0, 10 if digit else 26, L)]
        phi = int(rng.integers(0, L))
        k = spec_key(m, rule, s, phi)
        pt = random_anchor_pt(rng)
        ct = encrypt(pt, k, tab)
        assert decrypt(ct, k, tab) == pt
        Kp = implied_all(ct)
        ok26, okd, slots = slot_solve(Kp[TABS.index(tab)], L, rule, s, phi)
        rec = all(slots[j] == {m[j]} for j in slots)
        stab = (smap[tab[0]], smap[tab[1]], gmap[tab[2]])
        st = S3.cell_stats(S3.implied(ct, stab), L, rule, s)
        sc_ok = st["consistent_mod26"] and (not digit or st["consistent_digit_phase_extended"] or st["consistent_digit_registered"])
        ctl.append({"tab": list(tab), "L": L, "s": s, "rule": rule, "digit": digit, "phi": phi, "my_consistent": ok26 and (okd or not digit),
                    "my_primer_recovered": rec, "scorer_consistent": sc_ok,
                    "scorer_digit_registered_phase0_reading": st["consistent_digit_registered"],
                    "scorer_digit_phase_extended": st["consistent_digit_phase_extended"]})
    # registered specific plants and some random specific plants through scorer's specific_scan
    sp = [("M1", "M1_K2_coord_digits", "P1", 3, 7, ("KRY", "KRY", "beau")),
          ("ABSCISSA/std", "ABSCISSA/std-index", "P1", 2, 7, ("KRY", "KRY", "beau")),
          ("ABSCISSA/kry", "ABSCISSA/kryptos-index", "P1", 2, 7, ("KRY", "KRY", "beau")),
          ("M2", "M2_K2_coord_numbers_mod26", "P2", 6, 25, ("STD", "KRY", "var")),
          ("PALIMPSEST/kry", "PALIMPSEST/kryptos-index", "P2", 9, 1, ("KRY", "STD", "vig")),
          ("ILOE/std", "ILOE/std-index", "P1", 3, 13, ("STD", "STD", "beau")),
          ("M7", "M7_97", "P1", 1, 24, ("KRY", "STD", "var")),
          ("M6", "M6_09111989", "P2", 7, 11, ("STD", "KRY", "beau"))]
    sctl = []
    for mine_name, their_name, rule, phi, s, tab in sp:
        k = spec_key(MATS[mine_name], rule, s, phi)
        pt = random_anchor_pt(rng)
        ct = encrypt(pt, k, tab)
        r = S3.specific_scan(ct, keep=24)
        stab = (smap[tab[0]], smap[tab[1]], gmap[tab[2]])
        found = any(h["material"] == their_name and h["phase"] == phi and h["s"] == s and h["rule"] == rule and
                    S3.TABLEAUX[h["tableau_index"]] == stab for h in r["hits"])
        mine = int((np.array(k)[APOS] == implied_all(ct)[TABS.index(tab)]).sum())
        sctl.append({"plant": [mine_name, rule, phi, s, list(tab)], "my_score": mine, "scorer_found_24": found, "n_hits": len(r["hits"])})
        print(sctl[-1])
    out["generic_plants"] = ctl
    out["specific_plants"] = sctl
    gp = all(c["my_consistent"] and c["my_primer_recovered"] and c["scorer_consistent"] for c in ctl)
    out["all_controls_pass"] = gp and all(c["my_score"] == 24 and c["scorer_found_24"] for c in sctl)
    nd = [c for c in ctl if c["digit"]]
    out["digit_plants_failing_registered_phase0_digit_test"] = sum(not c["scorer_digit_registered_phase0_reading"] for c in nd)
    out["digit_plants_total"] = len(nd)
    print("generic plants pass:", gp, " digit plants failing phase-0 digit reading:",
          out["digit_plants_failing_registered_phase0_digit_test"], "/", len(nd))
    print("ALL CONTROLS PASS", out["all_controls_pass"])
    json.dump(out, open(os.path.join(HERE, "v_h9_03_result.json"), "w"), indent=1, default=str)


if __name__ == "__main__":
    main()
