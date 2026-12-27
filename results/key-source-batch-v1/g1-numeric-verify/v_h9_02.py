"""Independent re-scan of H9-02 with own generators (trial-division primes, Python-int sequences)."""
import sys, os, json
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import numpy as np
from vlib import *

SC = os.path.join(os.path.dirname(HERE), "g1-numeric")


def is_prime(n):
    if n < 2:
        return False
    d = 2
    while d * d <= n:
        if n % d == 0:
            return False
        d += 1
    return True


def first_primes(k):
    out, n = [], 1
    while len(out) < k:
        n += 1
        if is_prime(n):
            out.append(n)
    return out


PRIMES = first_primes(1200)
assert PRIMES[:10] == [2, 3, 5, 7, 11, 13, 17, 19, 23, 29] and PRIMES[999] == 7919


def concat_digits(seq_iter, need):
    s = ""
    for x in seq_iter:
        s += str(x)
        if len(s) >= need:
            break
    return [int(ch) for ch in s]


def fibs():
    a, b = 0, 1
    while True:
        yield a
        a, b = b, a + b


NEED = 1300
# 1/97 by exact rational expansion (not long division code): digits of floor(10^k/97) mod 10
rep = "".join(str((10 ** k // 97) % 10) for k in range(1, 97))
REG = "010309278350515463917525773195876288659793814432989690721649484536082474226804123711340206185567"
assert rep == REG
DIG = {
    "a": concat_digits(iter(range(1, 10 ** 6)), NEED),
    "b": concat_digits(iter(PRIMES), NEED),
    "c": concat_digits(fibs(), NEED),
    "d": concat_digits((n * (n + 1) // 2 for n in range(1, 10 ** 6)), NEED),
    "e": concat_digits((n * n for n in range(1, 10 ** 6)), NEED),
    "f": [int(ch) for ch in (REG * 20)[:NEED]],
}
assert "".join(map(str, DIG["a"][:15])) == "123456789101112"
assert "".join(map(str, DIG["b"][:16])) == "2357111317192329"
assert "".join(map(str, DIG["c"][:28])) == "0112358132134558914423337761"
assert "".join(map(str, DIG["d"][:21])) == "136101521283645556678"
assert "".join(map(str, DIG["e"][:21])) == "149162536496481100121"


def key(name, g, ph, o):
    if name in DIG:
        D = DIG[name]
        if g == "g1":
            return [D[o + i] for i in range(97)]
        q = ph + 2 * o
        return [(10 * D[q + 2 * i] + D[q + 2 * i + 1]) % 26 for i in range(97)]
    if name == "g":
        return [PRIMES[o + i - 1] % 26 for i in range(97)]   # p_{n0+i}, p_1 = 2
    if name == "h":
        return [PRIMES[o + i - 1] % 10 for i in range(97)]
    if name == "i":
        return [((o + i) * (o + i + 1) // 2) % 26 for i in range(97)]


def configs():
    for name in DIG:
        for o in range(1000):
            yield name, "g1", None, o
        for ph in (0, 1):
            for o in range(500):
                yield name, "g2", ph, o
    for o in range(1, 1001):
        yield "g", "term", None, o
    for o in range(1, 1001):
        yield "h", "term", None, o
    for o in range(52):
        yield "i", "term", None, o


def scan(ct):
    K = implied_all(ct)
    hist = np.zeros(25, dtype=np.int64)
    best, hits, n = -1, [], 0
    for cfg in configs():
        k = np.array(key(*cfg))[APOS] % 26
        sc = (k[None, :] == K).sum(1)
        n += 12
        hist += np.bincount(sc, minlength=25)
        m = int(sc.max())
        if m > best:
            best, hits = m, []
        if m == best:
            hits += [(cfg, TABS[t]) for t in np.nonzero(sc == m)[0]]
    return n, hist, best, hits


def main():
    out = {}
    n, hist, best, hits = scan(CT)
    sres = json.load(open(os.path.join(SC, "H9-02", "result.json")))
    out.update(configs=n, k4_hist=[int(x) for x in hist], k4_best=best, k4_best_hits=hits,
               hist_equals_scorer=[int(x) for x in hist] == sres["k4"]["hist"],
               familywise_expected=n * binom_sf(24, best))
    print(n, best, hits, out["k4_hist"][:9], "equal:", out["hist_equals_scorer"], out["familywise_expected"])
    # plants with my encryption, run through the scorer's family scan
    sys.path.insert(0, SC); sys.path.insert(0, os.path.join(SC, "H9-02"))
    import h9_02 as S2
    fam = S2.build()
    nm = {"a": "a_champernowne", "b": "b_copeland_erdos", "c": "c_fibonacci_F0", "d": "d_triangular_T1",
          "e": "e_squares_1", "f": "f_one_over_97", "g": "g_primes_mod26", "h": "h_primes_mod10", "i": "i_triangular_mod26"}
    smap = {"STD": "standard", "KRY": "kryptos"}
    gmap = {"vig": "vigenere", "var": "variant-beaufort", "beau": "beaufort"}
    rng = np.random.default_rng(777002)
    plants = [("b", "g2", 1, 300, ("KRY", "KRY", "vig")), ("g", "term", None, 97, ("STD", "STD", "beau")),
              ("a", "g1", None, 999, TABS[1]), ("f", "g2", 1, 499, TABS[2]), ("c", "g2", 0, 0, TABS[3]),
              ("g", "term", None, 1000, TABS[4]), ("h", "term", None, 1, TABS[5]), ("i", "term", None, 51, TABS[6]),
              ("i", "term", None, 0, TABS[7]), ("h", "term", None, 1000, TABS[8]), ("d", "g1", None, 0, TABS[9]),
              ("e", "g2", 1, 250, TABS[10]), ("f", "g1", None, 777, TABS[11])]
    ctl = []
    for nmk, g, ph, o, tab in plants:
        k = key(nmk, g, ph, o)
        pt = random_anchor_pt(rng)
        ct = encrypt(pt, k, tab)
        assert decrypt(ct, k, tab) == pt
        Kp = implied_all(ct)
        mine = int((np.array(k)[APOS] % 26 == Kp[TABS.index(tab)]).sum())
        r = fam.scan(ct, keep_at_least=24)
        stab = (smap[tab[0]], smap[tab[1]], gmap[tab[2]])
        theirs = any(h["stream"] == nm[nmk] and h["grouping"] == g and h["phase"] == ph and h["start"] == o and
                     S2.TABLEAUX[h["tableau_index"]] == stab for h in r["hits"])
        ctl.append({"plant": [nm[nmk], g, ph, o, list(tab)], "my_score": mine, "scorer_recovers_24": theirs,
                    "scorer_24_hits": len(r["hits"])})
        print(ctl[-1])
    out["controls"] = ctl
    out["all_controls_pass"] = all(c["my_score"] == 24 and c["scorer_recovers_24"] for c in ctl)
    json.dump(out, open(os.path.join(HERE, "v_h9_02_result.json"), "w"), indent=1, default=str)
    print("ALL CONTROLS PASS", out["all_controls_pass"])


if __name__ == "__main__":
    main()
