"""Independent verifier library (does not import the scorer's code).

Tableau semantics taken literally from the registration (H9-01 procedure):
  Vigenere:          Q.idx(c) = P.idx(p) + k
  variant Beaufort:  Q.idx(c) = P.idx(p) - k
  Beaufort:          Q.idx(c) = k - P.idx(p)          (all mod 26)
Implied keys are found by SEARCHING k in 0..25 for the one whose encryption maps p -> c,
so no algebraic inversion is shared with the scorer.
"""
import numpy as np

CT = "OBKRUOXOGHULBSOLIFBBWFLRVQQPRNGKSSOTWTQSJQSSEKZZWATJKLUDIAWINFBNYPVTTMZFPKWGDKZXTJCDIGKUHUAUEKCAR"
assert len(CT) == 97
A = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"


def kw_alpha(w):
    s = ""
    for ch in w + A:
        if ch not in s:
            s += ch
    return s


KRY = kw_alpha("KRYPTOS")
assert KRY == "KRYPTOSABCDEFGHIJLMNQUVWXZ" and len(set(KRY)) == 26
# 1-based anchors from the registration
ANCH = {}
for one_based_start, word in ((22, "EASTNORTHEAST"), (64, "BERLINCLOCK")):
    for j, ch in enumerate(word):
        ANCH[one_based_start - 1 + j] = ch
assert len(ANCH) == 24 and ANCH[21] == "E" and ANCH[33] == "T" and ANCH[63] == "B" and ANCH[73] == "K"
assert CT[21:34] == "FLRVQQPRNGKSS" and CT[63:74] == "NYPVTTMZFPK"
APOS = sorted(ANCH)

ALPHS = {"STD": A, "KRY": KRY}
SIGNS = ["vig", "var", "beau"]
TABS = [(P, Q, s) for P in ("STD", "KRY") for Q in ("STD", "KRY") for s in SIGNS]


def enc_letter(p, k, tab):
    P, Q = ALPHS[tab[0]], ALPHS[tab[1]]
    x = P.index(p)
    k %= 26
    if tab[2] == "vig":
        y = (x + k) % 26
    elif tab[2] == "var":
        y = (x - k) % 26
    else:
        y = (k - x) % 26
    return Q[y]


def encrypt(pt, keys, tab):
    return "".join(enc_letter(p, int(k), tab) for p, k in zip(pt, keys))


def dec_letter(c, k, tab):
    cands = [p for p in A if enc_letter(p, k, tab) == c]
    assert len(cands) == 1
    return cands[0]


def decrypt(ct, keys, tab):
    return "".join(dec_letter(c, int(k), tab) for c, k in zip(ct, keys))


def implied_key_search(p, c, tab):
    ks = [k for k in range(26) if enc_letter(p, k, tab) == c]
    assert len(ks) == 1
    return ks[0]


def implied_all(ct):
    """(12, 24) array of implied keys at anchor positions (APOS order)."""
    return np.array([[implied_key_search(ANCH[i], ct[i], t) for i in APOS] for t in TABS], dtype=np.int64)


def random_anchor_pt(rng):
    pt = [A[x] for x in rng.integers(0, 26, 97)]
    for i, ch in ANCH.items():
        pt[i] = ch
    return "".join(pt)


def score_stream_starts(S, starts, K):
    """For stream S, start offsets, implied matrix K (12,24): returns (len(starts),12) counts."""
    S = np.asarray(S, dtype=np.int64) % 26
    idx = np.asarray(starts)[:, None] + np.array(APOS)[None, :]
    assert idx.max() < len(S)
    W = S[idx]
    return (W[:, None, :] == K[None, :, :]).sum(-1)


def binom_sf(n, k, p=1 / 26):
    from math import comb
    return sum(comb(n, j) * p ** j * (1 - p) ** (n - j) for j in range(k, n + 1))
