"""Re-implementation of src/eliminate.rs registered alphabets and tableaux (no repo edit).
Letters are standard indices 0..25. Tableau offset(p,c) = sign.key(P.index(p), Q.index(c)):
  vigenere  k = (c - p) ; beaufort k = (c + p) ; variant k = (p - c)   (indices in P / Q).
Encryption inverts this: vigenere Q.idx(c)=P.idx(p)+k, beaufort Q.idx(c)=k-P.idx(p), variant Q.idx(c)=P.idx(p)-k.
"""
import math
import numpy as np

CT = "OBKRUOXOGHULBSOLIFBBWFLRVQQPRNGKSSOTWTQSJQSSEKZZWATJKLUDIAWINFBNYPVTTMZFPKWGDKZXTJCDIGKUHUAUEKCAR"
assert len(CT) == 97
ANCHORS = {}
for start, word in ((21, "EASTNORTHEAST"), (63, "BERLINCLOCK")):
    for i, ch in enumerate(word):
        ANCHORS[start + i] = ch
POS = sorted(ANCHORS)
assert len(POS) == 24

KEYWORDS = ["KRYPTOS", "PALIMPSEST", "ABSCISSA", "IQLUSION", "UNDERGRUUND", "DIGETAL", "SHADOW", "LUCID",
            "MEMORY", "INVISIBLE", "LAYERTWO", "SANBORN", "SCHEIDT", "LANGLEY", "BERLIN", "CLOCK", "BERLINCLOCK",
            "WORLDCLOCK", "WELTZEITUHR", "URANIA", "ALEXANDERPLATZ", "MENGENLEHREUHR", "NORTHEAST",
            "EASTNORTHEAST", "COMPASS", "LODESTONE", "MAGNETIC", "EGYPT", "CAIRO", "GIZA", "PYRAMID",
            "TUTANKHAMUN", "CARTER", "HOWARDCARTER", "BERLINWALL", "ENIGMA"]
SIGNS = ("vigenere", "beaufort", "variant-beaufort")
STD = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
KRY = "KRYPTOSABCDEFGHIJLMNQUVWXZ"


def from_keyword(kw):
    order = []
    for ch in kw + STD:
        if ch.isalpha() and ch.upper() not in order:
            order.append(ch.upper())
    return "".join(order)


def registered_alphabets():
    al = [("standard", STD)]
    for kw in KEYWORDS:
        a = from_keyword(kw)
        if not any(a == b for _, b in al):
            al.append((kw.lower(), a))
    return al


ALPHAS = registered_alphabets()
assert len(ALPHAS) == 37, len(ALPHAS)
assert dict(ALPHAS)["kryptos"] == KRY


def all_tableaux():
    """Same order as all_tableaux(): plain outer, cipher middle, sign inner."""
    out = []
    for pl, pa in ALPHAS:
        for cl, ca in ALPHAS:
            for s in SIGNS:
                out.append((pl, pa, cl, ca, s))
    return out


TABLEAUX = all_tableaux()
assert len(TABLEAUX) == 4107


def T6():
    return [t for t in TABLEAUX if (t[0], t[2]) in (("standard", "standard"), ("kryptos", "kryptos"))]


def sign_key(sign, p, c):
    if sign == "vigenere":
        return (c - p) % 26
    if sign == "beaufort":
        return (c + p) % 26
    return (p - c) % 26


def sign_cipher(sign, p, k):
    """cipher index from plain index and key."""
    if sign == "vigenere":
        return (p + k) % 26
    if sign == "beaufort":
        return (k - p) % 26
    return (p - k) % 26


def sign_plain(sign, k, c):
    if sign == "vigenere":
        return (c - k) % 26
    if sign == "beaufort":
        return (k - c) % 26
    return (c + k) % 26


def offsets(tab, ct=CT, anchors=ANCHORS):
    """implied key at each anchor position (dict pos -> key)."""
    _, pa, _, ca, s = tab
    return {q: sign_key(s, pa.index(anchors[q]), ca.index(ct[q])) for q in sorted(anchors)}


def encrypt(tab, plain, keys):
    _, pa, _, ca, s = tab
    return "".join(ca[sign_cipher(s, pa.index(p), k)] for p, k in zip(plain, keys))


def decrypt(tab, ct, keys):
    _, pa, _, ca, s = tab
    return "".join(pa[sign_plain(s, k, ca.index(c))] for c, k in zip(ct, keys))


def tlabel(t):
    return f"{t[4]} pt={t[0]} ct={t[2]}"


def binom_sf(c, k, p=1 / 26):
    """P(Bin(c,p) >= k)."""
    return sum(math.comb(c, j) * p ** j * (1 - p) ** (c - j) for j in range(k, c + 1))


def synthetic_plain(rng, n=97, anchors=ANCHORS):
    pt = [STD[x] for x in rng.integers(0, 26, n)]
    for q, ch in anchors.items():
        pt[q] = ch
    return "".join(pt)
