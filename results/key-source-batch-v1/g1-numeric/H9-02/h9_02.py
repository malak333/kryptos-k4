import sys, os, json
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
import numpy as np
from common import *

NDIG = 3000  # g1 needs index <= 1095, g2 <= 1192


def primes_upto(n):
    s = np.ones(n + 1, dtype=bool); s[:2] = False
    for i in range(2, int(n ** 0.5) + 1):
        if s[i]:
            s[i * i::i] = False
    return np.nonzero(s)[0]


PR = primes_upto(20000)  # p_1 = PR[0] = 2


def concat(gen):
    out = []
    for x in gen:
        out.append(str(x))
        if sum(map(len, out)) > NDIG:
            break
    return "".join(out)[:NDIG]


def fib():
    a, b = 0, 1
    while True:
        yield a
        a, b = b, a + b


def repetend_97():
    r, d = 1, []
    for _ in range(96):
        r *= 10
        d.append(r // 97); r %= 97
    assert r == 1  # period exactly 96 closes the cycle
    return "".join(map(str, d))


REP97 = "010309278350515463917525773195876288659793814432989690721649484536082474226804123711340206185567"
DIGIT_STREAMS = {
    "a_champernowne": concat(range(1, 10 ** 6)),
    "b_copeland_erdos": concat(int(p) for p in PR),
    "c_fibonacci_F0": concat(fib()),
    "d_triangular_T1": concat(n * (n + 1) // 2 for n in range(1, 10 ** 6)),
    "e_squares_1": concat(n * n for n in range(1, 10 ** 6)),
    "f_one_over_97": (repetend_97() * 40)[:NDIG],
}
PREFIX_CHECKS = {
    "a_champernowne": "123456789101112",
    "b_copeland_erdos": "2357111317192329",
    "c_fibonacci_F0": "0112358132134558914423337761",
    "d_triangular_T1": "136101521283645556678",
    "e_squares_1": "149162536496481100121",
    "f_one_over_97": REP97,
}


def digits(name):
    return np.frombuffer(DIGIT_STREAMS[name].encode(), dtype=np.uint8).astype(np.int64) - 48


def pair_stream(D, phase):
    D = D[phase:]
    m = len(D) // 2
    return 10 * D[0:2 * m:2] + D[1:2 * m:2]


def term_stream(name):
    if name == "g_primes_mod26":
        return np.concatenate([[0], PR[:1200] % 26])  # index n -> p_n
    if name == "h_primes_mod10":
        return np.concatenate([[0], PR[:1200] % 10])
    if name == "i_triangular_mod26":
        n = np.arange(0, 400)
        return (n * (n + 1) // 2) % 26


def build():
    fam = Family()
    st = np.arange(1000)
    so = np.arange(500)
    for name in DIGIT_STREAMS:
        D = digits(name)
        fam.add({"stream": name, "grouping": "g1", "phase": None}, st, stream_windows(D, st))
        for ph in (0, 1):
            fam.add({"stream": name, "grouping": "g2", "phase": ph}, so, stream_windows(pair_stream(D, ph) % 26, so))
    n0 = np.arange(1, 1001)
    fam.add({"stream": "g_primes_mod26", "grouping": "term", "phase": None}, n0, stream_windows(term_stream("g_primes_mod26"), n0))
    fam.add({"stream": "h_primes_mod10", "grouping": "term", "phase": None}, n0, stream_windows(term_stream("h_primes_mod10"), n0))
    t0 = np.arange(0, 52)
    fam.add({"stream": "i_triangular_mod26", "grouping": "term", "phase": None}, t0, stream_windows(term_stream("i_triangular_mod26"), t0))
    return fam


def key_stream(stream, grouping, phase, o):
    if grouping == "term":
        return term_stream(stream)[o:o + 97]
    D = digits(stream)
    if grouping == "g1":
        return D[o:o + 97]
    q = phase + 2 * o
    return np.array([(10 * D[q + 2 * i] + D[q + 2 * i + 1]) % 26 for i in range(97)])  # literal formula


def main():
    for k, p in PREFIX_CHECKS.items():
        assert DIGIT_STREAMS[k].startswith(p), k
    assert repetend_97() == REP97
    assert PR[999] == 7919 and PR[0] == 2 and len(PR) >= 1200
    T = term_stream("i_triangular_mod26")
    assert np.array_equal(T[:52], T[52:104]) and not any(np.array_equal(T[:52 - d], T[d:52]) and np.array_equal(T[:100], T[d:100 + d]) for d in range(1, 52))
    fam = build()
    assert fam.n_configs == 168_624, fam.n_configs
    # literal g2 formula vs pair stream
    for name in DIGIT_STREAMS:
        for ph in (0, 1):
            for o in (0, 1, 300, 499):
                assert np.array_equal(key_stream(name, "g2", ph, o), pair_stream(digits(name), ph)[o:o + 97] % 26)
    out = {"hypothesis": "H9-02", "configs_tested": fam.n_configs,
           "prefix_checks": {k: DIGIT_STREAMS[k][:40] for k in DIGIT_STREAMS},
           "term_prefixes": {n: [int(x) for x in term_stream(n)[:16]] for n in ("g_primes_mod26", "h_primes_mod10", "i_triangular_mod26")}}
    rng = np.random.default_rng(9102)
    controls = []
    for stream, g, ph, o, tab in [("b_copeland_erdos", "g2", 1, 300, ("kryptos", "kryptos", "vigenere")),
                                  ("g_primes_mod26", "term", None, 97, ("standard", "standard", "beaufort"))]:
        pt = anchor_plaintext(rng)
        k = key_stream(stream, g, ph, o)
        ct = encrypt(pt, k, tab)
        assert decrypt(ct, k, tab) == pt
        r = fam.scan(ct, keep_at_least=24)
        found = any(h["stream"] == stream and h["grouping"] == g and h["phase"] == ph and h["start"] == o
                    and TABLEAUX[h["tableau_index"]] == tab for h in r["hits"])
        controls.append({"plant": {"stream": stream, "grouping": g, "phase": ph, "start": o, "tableau": tlabel(tab)},
                         "recovered_at_24": found, "best": r["best"], "full_score_hits": r["hits"]})
        assert found
    out["controls"] = controls
    out["shuffle_null"] = shuffle_null(fam, 100, 20261228)
    r = fam.scan(CT)
    best = r["best"]
    r2 = fam.scan(CT, keep_at_least=best)
    K = implied_matrix(CT)
    per = {}
    for meta, starts, win in fam.blocks:
        per[f'{meta["stream"]} {meta["grouping"]}' + (f' phase{meta["phase"]}' if meta["phase"] is not None else "")] = int(score_windows(win, K).max())
    out["k4"] = {"best": best, "hist": [int(x) for x in r["hist"]], "best_configs": r2["hits"],
                 "full_score_configs": [h for h in r2["hits"] if h["score"] == 24], "best_by_stream": per}
    out["chance"] = chance(fam.n_configs, best)
    nb = out["shuffle_null"]["best_per_shuffle"]
    out["shuffle_null"]["fraction_null_best_ge_k4_best"] = sum(b >= best for b in nb) / len(nb)
    json.dump(out, open(os.path.join(HERE, "result.json"), "w"), indent=1)
    print(json.dumps(out["chance"], indent=1)); print("hist", out["k4"]["hist"][:12])
    for h in r2["hits"]: print(h)
    print("controls", [(c["plant"], c["recovered_at_24"], len(c["full_score_hits"])) for c in controls])
    sn = out["shuffle_null"]
    print([(k, o, round(e, 1)) for k, (o, e) in enumerate(zip(sn["observed_hist_total"], sn["binomial_expected_total"])) if k < 10])
    import collections; print(collections.Counter(nb), sn["fraction_null_best_ge_k4_best"])


if __name__ == "__main__":
    main()
