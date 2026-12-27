"""Independent re-scan of H9-01 and planted-key controls against both scanners."""
import sys, os, json
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import numpy as np
from vlib import *

Z = np.load(os.path.join(HERE, "vconst.npz"))
SC = os.path.join(os.path.dirname(HERE), "g1-numeric")
ZS = np.load(os.path.join(SC, "constants.npz"))
CONSTS = ("pi", "e", "sqrt2", "phi")


def stream(c, g, ph):
    """Full key stream per the registered procedure, built literally."""
    D = [int(x) for x in Z[f"dec_{c}"]]
    if g == "g1":
        return D
    if g == "b26":
        return [int(x) for x in Z[f"b26_{c}"]]
    pairs = []
    j = ph
    while j + 1 < len(D):
        pairs.append(10 * D[j] + D[j + 1])
        j += 2
    if g == "g2":
        # literal: k_i = (10 D[q+2i] + D[q+2i+1]) mod 26, q = ph + 2o  -> pairs[o+i] mod 26
        return [n % 26 for n in pairs]
    if g == "g3":
        return [n for n in pairs if 0 <= n <= 25]
    if g == "g4":
        return [n - 1 for n in pairs if 1 <= n <= 26]


def configs():
    for c in CONSTS:
        yield c, "g1", None, range(10000)
        for ph in (0, 1):
            for g in ("g2", "g3", "g4"):
                yield c, g, ph, range(5000)
        yield c, "b26", None, range(10000)


def key_at(c, g, ph, o):
    if g == "g2":
        D = [int(x) for x in Z[f"dec_{c}"]]
        q = ph + 2 * o
        return [(10 * D[q + 2 * i] + D[q + 2 * i + 1]) % 26 for i in range(97)]
    return stream(c, g, ph)[o:o + 97]


def main():
    out = {}
    # 1. material agreement with scorer's constants
    agree = {}
    for c in CONSTS:
        a, b = Z[f"dec_{c}"], ZS[f"dec_{c}"]
        n = min(len(a), len(b))
        agree[f"dec_{c}"] = {"compared": int(n), "first_mismatch": int(np.argmax(a[:n] != b[:n])) if (a[:n] != b[:n]).any() else None}
        a, b = Z[f"b26_{c}"], ZS[f"b26_{c}"]
        n = min(len(a), len(b))
        agree[f"b26_{c}"] = {"compared": int(n), "first_mismatch": int(np.argmax(a[:n] != b[:n])) if (a[:n] != b[:n]).any() else None}
    out["material_agreement_with_scorer"] = agree
    print(agree)
    # 2. full independent scan of K4
    K = implied_all(CT)
    hist = np.zeros(25, dtype=np.int64)
    n = 0
    best = -1
    besthits = []
    lens = {}
    STREAMS = {}
    for c, g, ph, starts in configs():
        S = stream(c, g, ph)
        STREAMS[(c, g, ph)] = S
        lens[f"{c} {g} {ph}"] = len(S)
        sc = score_stream_starts(S, np.array(starts), K)
        n += sc.size
        hist += np.bincount(sc.ravel(), minlength=25)
        m = int(sc.max())
        if m > best:
            best, besthits = m, []
        if m == best:
            for w, t in zip(*np.nonzero(sc == best)):
                besthits.append((c, g, ph, int(starts[w]), TABS[t]))
    out["configs"] = n
    out["k4_hist"] = [int(x) for x in hist]
    out["k4_best"] = best
    out["k4_best_hits"] = besthits
    out["min_stream_len"] = min(lens.values())
    sres = json.load(open(os.path.join(SC, "H9-01", "result.json")))
    out["hist_equals_scorer"] = out["k4_hist"] == sres["k4"]["hist"]
    out["familywise_expected"] = n * binom_sf(24, best)
    print("configs", n, "best", best, besthits, "hist", out["k4_hist"][:10], "equal to scorer:", out["hist_equals_scorer"])
    # 3. plants: my encryption, random configs incl. edges, each of the 12 tableaux; test BOTH scanners
    sys.path.insert(0, SC)
    sys.path.insert(0, os.path.join(SC, "H9-01"))
    import h9_01 as S1
    fam, _ = S1.build_family()
    rng = np.random.default_rng(777001)
    plants = [("pi", "g1", None, 1234, ("KRY", "STD", "beau")), ("e", "b26", None, 777, ("STD", "KRY", "var"))]
    edge = [("pi", "g1", None, 9999), ("e", "g2", 1, 4999), ("sqrt2", "g3", 0, 4999), ("phi", "g4", 1, 4999),
            ("phi", "b26", None, 9999), ("sqrt2", "g1", None, 0), ("pi", "b26", None, 0), ("e", "g3", 1, 0),
            ("pi", "g4", 0, 2718), ("e", "g2", 0, 0)]
    for t_i, (c, g, ph, o) in enumerate(edge):
        plants.append((c, g, ph, o, TABS[t_i % 12]))
    for _ in range(12):
        c = CONSTS[rng.integers(4)]
        g = ["g1", "g2", "g3", "g4", "b26"][rng.integers(5)]
        ph = None if g in ("g1", "b26") else int(rng.integers(2))
        o = int(rng.integers(10000 if g in ("g1", "b26") else 5000))
        plants.append((c, g, ph, o, TABS[rng.integers(12)]))
    smap = {"STD": "standard", "KRY": "kryptos"}
    gmap = {"vig": "vigenere", "var": "variant-beaufort", "beau": "beaufort"}
    ctl = []
    for c, g, ph, o, tab in plants:
        k = key_at(c, g, ph, o)
        assert k == STREAMS[(c, g, ph)][o:o + 97]
        pt = random_anchor_pt(rng)
        ct = encrypt(pt, k, tab)
        assert decrypt(ct, k, tab) == pt
        # mine
        Kp = implied_all(ct)
        sc = score_stream_starts(STREAMS[(c, g, ph)], np.array([o]), Kp)[0]
        mine = int(sc[TABS.index(tab)])
        # scorer's
        r = fam.scan(ct, keep_at_least=24)
        stab = (smap[tab[0]], smap[tab[1]], gmap[tab[2]])
        theirs = any(h["constant"] == c and h["grouping"] == g and h["phase"] == ph and h["start"] == o and
                     S1.TABLEAUX[h["tableau_index"]] == stab for h in r["hits"])
        ctl.append({"plant": [c, g, ph, o, list(tab)], "my_score": mine, "scorer_recovers_24": theirs,
                    "scorer_n_24_hits": len(r["hits"])})
        print(ctl[-1])
    out["controls"] = ctl
    out["all_controls_pass"] = all(x["my_score"] == 24 and x["scorer_recovers_24"] for x in ctl)
    # 4. base-26 back-conversion
    from fractions import Fraction
    bc = {}
    for c in CONSTS:
        B = Z[f"b26_{c}"]
        v = sum(Fraction(int(B[j]), 26 ** j) for j in range(11))
        ref = Fraction(int("".join(map(str, Z[f"dec_{c}"][:41]))), 10 ** 40)
        bc[c] = float(ref - v)
    out["b26_backconv_err"] = bc
    print(bc)
    json.dump(out, open(os.path.join(HERE, "v_h9_01_result.json"), "w"), indent=1, default=str)
    print("ALL CONTROLS PASS", out["all_controls_pass"])


if __name__ == "__main__":
    main()
