"""H9-12 layered keyword sum. A in {standard,KRYPTOS} on both sides. For J subset of {KRYPTOS,PALIMPSEST,ABSCISSA}
of size 2 or 3, phases o_j in 0..L_j-1, signs s_j in {+1,-1}: S_i = sum_j s_j*A.idx(w_j[(i+o_j) mod L_j]);
A.idx(c_i) = s0*A.idx(p_i) + S_i (mod 26). Exhaustive: 21,216 configs. Score = #anchors reproduced."""
import sys, json, itertools
sys.path.insert(0, "results/key-source-batch-v1/g2-schedules/common")
import numpy as np
import reg

WORDS = ["KRYPTOS", "PALIMPSEST", "ABSCISSA"]
ALPH = [("standard", reg.STD), ("kryptos", reg.KRY)]


def configs(sizes=(2, 3)):
    for an, A in ALPH:
        for size in sizes:
            for J in itertools.combinations(WORDS, size):
                for phases in itertools.product(*[range(len(w)) for w in J]):
                    for signs in itertools.product((1, -1), repeat=size + 1):
                        yield an, A, J, phases, signs


def keystream(A, J, phases, signs, n=97):
    return [sum(s * A.index(w[(i + o) % len(w)]) for w, o, s in zip(J, phases, signs[1:])) % 26 for i in range(n)]


def score(ct, anchors, cfg):
    an, A, J, phases, signs = cfg
    S = keystream(A, J, phases, signs)
    s0 = signs[0]
    return sum(1 for q, p in anchors.items() if A.index(ct[q]) == (s0 * A.index(p) + S[q]) % 26)


def decrypt(ct, cfg):
    an, A, J, phases, signs = cfg
    S = keystream(A, J, phases, signs)
    s0 = signs[0]  # p = s0*(c - S) since s0 = +-1
    return "".join(A[(s0 * (A.index(c) - S[i])) % 26] for i, c in enumerate(ct))


def encrypt(pt, cfg):
    an, A, J, phases, signs = cfg
    S = keystream(A, J, phases, signs)
    return "".join(A[(signs[0] * A.index(p) + S[i]) % 26] for i, p in enumerate(pt))


def scan(ct, anchors, sizes=(2, 3)):
    hist = [0] * 25
    full, rows = [], []
    for cfg in configs(sizes):
        sc = score(ct, anchors, cfg)
        hist[sc] += 1
        d = {"alphabet": cfg[0], "words": list(cfg[2]), "phases": list(cfg[3]), "s0": cfg[1 + 3][0] if False else cfg[4][0], "signs": list(cfg[4][1:]), "score": sc}
        rows.append(d)
        if sc == 24:
            full.append((d, cfg))
    return hist, full, rows


if __name__ == "__main__":
    hist, full, rows = scan(reg.CT, reg.ANCHORS)
    n = sum(hist)
    assert n == 21216, n
    best = max(i for i, v in enumerate(hist) if v)
    # zero-weight reduction: single keyword (F15 subset)
    h1, f1, _ = scan(reg.CT, reg.ANCHORS, sizes=(1,))
    # independent F15-style check: free periodic key, periods 7,8,10,40,56,70,280, same-alphabet Vig/Beau/Var std & KRY
    def periodic_ok(A, sign, p):
        seen = {}
        for q in reg.POS:
            k = reg.sign_key(sign, A.index(reg.ANCHORS[q]), A.index(reg.CT[q]))
            if seen.setdefault(q % p, k) != k:
                return False
        return True
    per = {f"{an}/{s}/p{p}": periodic_ok(A, s, p) for an, A in ALPH for s in reg.SIGNS for p in (7, 8, 10, 40, 56, 70, 280)}
    res = {"hypothesis": "H9-12", "configs_tested": n, "best_score": best, "n_configs_at_best": hist[best],
           "histogram": {str(i): v for i, v in enumerate(hist)}, "familywise_expected_at_best": n * reg.binom_sf(24, best),
           "full_score_configs": [d for d, _ in full], "full_score_decryptions": [{**d, "plaintext": decrypt(reg.CT, c)} for d, c in full],
           "best_configs": [r for r in rows if r["score"] == best],
           "zero_weight_single_word": {"configs": sum(h1), "histogram": {str(i): v for i, v in enumerate(h1) if v}, "n_full": len(f1)},
           "free_periodic_key_consistency_same_alphabet": per,
           "note": "free periodic key consistent at period p (True) would mean anchors alone cannot reject period p; 280 > 97 so trivially consistent"}
    json.dump(res, open(sys.argv[1], "w"), indent=1)
    print(n, best, hist[best], res["familywise_expected_at_best"], len(full), res["zero_weight_single_word"])
    print({k: v for k, v in per.items() if v})
