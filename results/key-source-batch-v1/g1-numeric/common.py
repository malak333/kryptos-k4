"""Shared scanner for group g1-numeric (H9-01..03).

Tableau convention copied from src/eliminate.rs (Tableau::offset, Sign::key):
  key k = sign.key(P.index(p), Q.index(c))
  vigenere: k = Q(c) - P(p)      <=>  Q.idx(c) = P.idx(p) + k
  beaufort: k = Q(c) + P(p)      <=>  Q.idx(c) = k - P.idx(p)
  variant : k = P(p) - Q(c)      <=>  Q.idx(c) = P.idx(p) - k
P, Q in {standard, KRYPTOS keyword alphabet} -> 12 tableaux.
A numeric key stream k_i (ints mod 26) reproduces anchor i iff k_i == K_i (implied key),
so a stream's score under a tableau is the number of anchor positions with k_i == K_i.
"""
import math
import numpy as np

CT = "OBKRUOXOGHULBSOLIFBBWFLRVQQPRNGKSSOTWTQSJQSSEKZZWATJKLUDIAWINFBNYPVTTMZFPKWGDKZXTJCDIGKUHUAUEKCAR"
assert len(CT) == 97
ANCHORS = {}
for start, word in ((21, "EASTNORTHEAST"), (63, "BERLINCLOCK")):
    for j, ch in enumerate(word):
        ANCHORS[start + j] = ch
assert len(ANCHORS) == 24
POS = np.array(sorted(ANCHORS), dtype=np.int64)
PT_AT = [ANCHORS[p] for p in POS]

STD = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"


def keyword_alphabet(kw):
    out = []
    for ch in kw + STD:
        if ch not in out:
            out.append(ch)
    return "".join(out)


KRY = keyword_alphabet("KRYPTOS")
assert KRY == "KRYPTOSABCDEFGHIJLMNQUVWXZ"
ALPH = {"standard": STD, "kryptos": KRY}
SIGNS = ("vigenere", "beaufort", "variant-beaufort")
TABLEAUX = [(p, q, s) for p in ("standard", "kryptos") for q in ("standard", "kryptos") for s in SIGNS]
assert len(TABLEAUX) == 12


def tlabel(t):
    return f"{t[2]} P={t[0]} Q={t[1]}"


def sign_key(sign, p, c):
    if sign == "vigenere":
        return (c - p) % 26
    if sign == "beaufort":
        return (c + p) % 26
    return (p - c) % 26


def sign_cipher(sign, p, k):
    """Q-index of ciphertext from P-index p and key k."""
    if sign == "vigenere":
        return (p + k) % 26
    if sign == "beaufort":
        return (k - p) % 26
    return (p - k) % 26


def sign_plain(sign, c, k):
    if sign == "vigenere":
        return (c - k) % 26
    if sign == "beaufort":
        return (k - c) % 26
    return (c + k) % 26


def implied(ct, tab):
    P, Q = ALPH[tab[0]], ALPH[tab[1]]
    return np.array([sign_key(tab[2], P.index(ANCHORS[p]), Q.index(ct[p])) for p in POS], dtype=np.int64)


def implied_matrix(ct):
    return np.stack([implied(ct, t) for t in TABLEAUX])  # (12,24)


def encrypt(pt, keys, tab):
    P, Q = ALPH[tab[0]], ALPH[tab[1]]
    return "".join(Q[sign_cipher(tab[2], P.index(ch), int(keys[i]) % 26)] for i, ch in enumerate(pt))


def decrypt(ct, keys, tab):
    P, Q = ALPH[tab[0]], ALPH[tab[1]]
    return "".join(P[sign_plain(tab[2], Q.index(ch), int(keys[i]) % 26)] for i, ch in enumerate(ct))


def anchor_plaintext(rng):
    pt = [STD[x] for x in rng.integers(0, 26, 97)]
    for p, ch in ANCHORS.items():
        pt[p] = ch
    return "".join(pt)


def score_windows(win, K):
    """win: (W,24) key values at anchor positions; K: (12,24). Returns (W,12) match counts."""
    win = np.asarray(win, dtype=np.int64) % 26
    out = np.zeros((win.shape[0], K.shape[0]), dtype=np.int16)
    for t in range(K.shape[0]):
        out[:, t] = (win == K[t][None, :]).sum(axis=1)
    return out


def stream_windows(S, starts):
    """Windows of a stream S (1-D int array) at anchor positions for start offsets."""
    S = np.asarray(S, dtype=np.int64)
    idx = np.asarray(starts, dtype=np.int64)[:, None] + POS[None, :]
    assert idx.max() < len(S), (idx.max(), len(S))
    return S[idx]


def binom_sf(n, k, p=1 / 26):
    """P(Bin(n,p) >= k)."""
    return sum(math.comb(n, j) * p**j * (1 - p) ** (n - j) for j in range(k, n + 1))


def binom_pmf(n, k, p=1 / 26):
    return math.comb(n, k) * p**k * (1 - p) ** (n - k)


class Family:
    """A set of named stream-window blocks; scoring against any ciphertext."""

    def __init__(self):
        self.blocks = []  # (meta dict, starts array, windows (W,24))

    def add(self, meta, starts, windows):
        assert windows.shape == (len(starts), 24)
        self.blocks.append((meta, np.asarray(starts), np.asarray(windows, dtype=np.int64) % 26))

    @property
    def n_configs(self):
        return sum(len(s) for _, s, _ in self.blocks) * len(TABLEAUX)

    def scan(self, ct, keep_at_least=None):
        K = implied_matrix(ct)
        hist = np.zeros(25, dtype=np.int64)
        best = -1
        hits = []
        for meta, starts, win in self.blocks:
            sc = score_windows(win, K)
            hist += np.bincount(sc.ravel(), minlength=25)
            b = int(sc.max())
            best = max(best, b)
            if keep_at_least is not None:
                for w, t in zip(*np.nonzero(sc >= keep_at_least)):
                    hits.append(dict(meta, start=int(starts[w]), tableau=tlabel(TABLEAUX[t]),
                                     tableau_index=int(t), score=int(sc[w, t])))
        return {"best": best, "hist": hist, "hits": hits}

    def window_by(self, pred):
        for meta, starts, win in self.blocks:
            if pred(meta):
                return meta, starts, win
        raise KeyError


def shuffle_null(fam, n, seed):
    rng = np.random.default_rng(seed)
    tot = np.zeros(25, dtype=np.int64)
    bests = []
    letters = list(CT)
    for _ in range(n):
        perm = "".join(rng.permutation(letters))
        r = fam.scan(perm)
        tot += r["hist"]
        bests.append(r["best"])
    n_cfg = fam.n_configs
    expected = [n * n_cfg * binom_pmf(24, k) for k in range(25)]
    # pool tail >= 6 for a chi-square comparison
    obs_b = [int(tot[k]) for k in range(6)] + [int(tot[6:].sum())]
    exp_b = expected[:6] + [sum(expected[6:])]
    chi2 = sum((o - e) ** 2 / e for o, e in zip(obs_b, exp_b))
    return {"shuffles": n, "seed": seed, "configs_per_shuffle": n_cfg,
            "observed_hist_total": [int(x) for x in tot],
            "binomial_expected_total": expected,
            "pooled_bins": "0,1,2,3,4,5,>=6",
            "chi2_pooled_7bins": chi2,
            "best_per_shuffle": bests,
            "note": "configs are not independent (overlapping windows); chi2 is descriptive only"}


def chance(n_cfg, best, c=24):
    return {"configs": n_cfg, "best": best, "P_bin_ge_best": binom_sf(c, best),
            "familywise_expected": n_cfg * binom_sf(c, best),
            "expected_full_false_matches": n_cfg * 26.0 ** -c}
