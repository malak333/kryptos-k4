"""Independent verifier core for H10-06 (written from the preregistration text only).

Implied key on a tableau (P, C, sign), alphabet indices, mod 26:
  vigenere         k = C(c) - P(p)
  beaufort         k = C(c) + P(p)
  variant-beaufort k = P(p) - C(c)
"""
import numpy as np

CT = "OBKRUOXOGHULBSOLIFBBWFLRVQQPRNGKSSOTWTQSJQSSEKZZWATJKLUDIAWINFBNYPVTTMZFPKWGDKZXTJCDIGKUHUAUEKCAR"
assert len(CT) == 97
ANCH = {21: "EASTNORTHEAST", 63: "BERLINCLOCK"}
POS = []
PT = []
for s, w in ANCH.items():
    for i, ch in enumerate(w):
        POS.append(s + i)
        PT.append(ord(ch) - 65)
POS = np.array(POS)
PT = np.array(PT)
RUN1 = list(range(21, 34))
RUN2 = list(range(63, 74))
IDX = {p: n for n, p in enumerate(POS)}

KEYWORDS = ["KRYPTOS", "PALIMPSEST", "ABSCISSA", "IQLUSION", "UNDERGRUUND", "DIGETAL", "SHADOW",
            "LUCID", "MEMORY", "INVISIBLE", "LAYERTWO", "SANBORN", "SCHEIDT", "LANGLEY", "BERLIN",
            "CLOCK", "BERLINCLOCK", "WORLDCLOCK", "WELTZEITUHR", "URANIA", "ALEXANDERPLATZ",
            "MENGENLEHREUHR", "NORTHEAST", "EASTNORTHEAST", "COMPASS", "LODESTONE", "MAGNETIC",
            "EGYPT", "CAIRO", "GIZA", "PYRAMID", "TUTANKHAMUN", "CARTER", "HOWARDCARTER",
            "BERLINWALL", "ENIGMA"]


def keyed(word):
    seen = []
    for ch in word + "ABCDEFGHIJKLMNOPQRSTUVWXYZ":
        v = ord(ch) - 65
        if v not in seen:
            seen.append(v)
    return seen  # order: index -> letter


def alphabets():
    out = [("standard", list(range(26)))]
    for w in KEYWORDS:
        o = keyed(w)
        if all(o != a for _, a in out):
            out.append((w.lower(), o))
    return out


ALPHS = alphabets()
SIGNS = ["vigenere", "beaufort", "variant-beaufort"]


def build_tableaux():
    """Returns labels and table[t, p, c] = implied key index."""
    labels = []
    tabs = []
    for pn, po in ALPHS:
        ppos = np.empty(26, int)
        ppos[po] = np.arange(26)
        for cn, co in ALPHS:
            cpos = np.empty(26, int)
            cpos[co] = np.arange(26)
            P = ppos[:, None]
            C = cpos[None, :]
            for s in SIGNS:
                if s == "vigenere":
                    k = (C - P) % 26
                elif s == "beaufort":
                    k = (C + P) % 26
                else:
                    k = (P - C) % 26
                labels.append((pn, cn, s))
                tabs.append(k)
    return labels, np.array(tabs, dtype=np.int16)


def encrypt_letter(po, co, sign, p, k):
    """Encrypt plaintext letter p (0..25) with key index k on tableau (po, co are index->letter orders)."""
    pi = po.index(p)
    if sign == "vigenere":
        ci = (pi + k) % 26
    elif sign == "beaufort":
        ci = (k - pi) % 26
    else:
        ci = (pi - k) % 26
    return co[ci]


# ---- relation structures ----
PAIRS = [(a, b) for a in range(24) for b in range(a + 1, 24)]
PI = np.array([a for a, _ in PAIRS])
PJ = np.array([b for _, b in PAIRS])
CROSS = np.array([(POS[a] < 50) != (POS[b] < 50) for a, b in PAIRS])

# cross-run offsets d: (i in run1, i+d in run2)
XD = {}
for d in range(1, 97):
    lst = [(IDX[i], IDX[i + d]) for i in RUN1 if (i + d) in RUN2]
    if lst:
        XD[d] = (np.array([a for a, _ in lst]), np.array([b for _, b in lst]))

# 4-term APs of anchor positions, equally spaced (any spacing), all four anchors
APW = []
anchset = set(POS.tolist())
for a in POS:
    for s in range(1, 97):
        q = [a + s * t for t in range(4)]
        if all(x in anchset for x in q):
            APW.append([IDX[x] for x in q])
APW = np.array(APW)


def stats(K):
    """K: (T, 24) int key matrix. Returns dict of per-tableau arrays."""
    K = K.astype(np.int16)
    eqm = K[:, PI] == K[:, PJ]
    eq = eqm.sum(1)
    eqc = eqm[:, CROSS].sum(1)
    eqw = eqm[:, ~CROSS].sum(1)
    xd = np.zeros(K.shape[0], int)
    xd4 = np.zeros(K.shape[0], int)
    xdc4 = np.zeros(K.shape[0], int)
    xdmax_mult = np.zeros(K.shape[0], int)
    for d, (a, b) in XD.items():
        diff = (K[:, b] - K[:, a]) % 26  # (T, n)
        n = diff.shape[1]
        cnt = (diff[:, :, None] == AR26[None, None, :]).sum(1)
        xd += (cnt * (cnt - 1) // 2).sum(1)
        xd4 += (cnt >= 4).sum(1)
        xdmax_mult = np.maximum(xdmax_mult, cnt.max(1))
        # contiguous maximal blocks of equal difference, length >= 4
        if n >= 4:
            run = np.ones(K.shape[0], int)
            for j in range(1, n):
                same = diff[:, j] == diff[:, j - 1]
                ended = ~same & (run >= 4)
                xdc4 += ended
                run = np.where(same, run + 1, 1)
            xdc4 += run >= 4
    w = APW
    s1 = (K[:, w[:, 1]] - K[:, w[:, 0]]) % 26
    s2 = (K[:, w[:, 2]] - K[:, w[:, 1]]) % 26
    s3 = (K[:, w[:, 3]] - K[:, w[:, 2]]) % 26
    apm = (s1 == s2) & (s2 == s3)
    ap = apm.sum(1)
    apnc = (apm & (s1 != 0)).sum(1)
    return dict(EQ=eq, EQc=eqc, EQw=eqw, XD=xd, XD4=xd4, XDc4=xdc4, XDmult=xdmax_mult, AP=ap, APnc=apnc)


AR26 = np.arange(26)
STATNAMES = ["EQ", "EQc", "EQw", "XD", "XD4", "XDc4", "AP", "APnc"]


def summary(st):
    out = {}
    for n in STATNAMES:
        out[n + "_total"] = int(st[n].sum())
    for n in ["EQ", "XD", "AP", "XD4"]:
        out[n + "_max"] = int(st[n].max())
    out["XDmult_max"] = int(st["XDmult"].max())
    return out


def keys_for(table, ct_letters):
    c = np.array([ord(ch) - 65 for ch in ct_letters])
    return table[:, PT, c[POS]]


def shuffled(ct, seed):
    rng = np.random.default_rng(seed)
    arr = np.array(list(ct))
    return "".join(arr[rng.permutation(len(arr))])
