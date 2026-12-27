"""Verifier's independent re-implementation (does NOT import the scorer's reg.py).
Source of truth: src/eliminate.rs (KEYWORDS, KeyedAlphabet::from_keyword, registered_alphabets, all_tableaux,
Sign::key, Tableau::offset) and src/alphabet.rs (KRYPTOS order).

Encryption is implemented FORWARD from the Rust definition offset(p,c) = sign.key(P.index(p), Q.index(c)) = k:
  vigenere:  k = (ci - pi)  =>  ci = pi + k
  beaufort:  k = (ci + pi)  =>  ci = k - pi
  variant:   k = (pi - ci)  =>  ci = pi - k
as an explicit 26x26 table ENC[k][p_letter] -> c_letter (standard letter indices).  The table is then
self-checked against the literal Rust Sign::key formula.
"""
import math, random

K4 = "OBKRUOXOGHULBSOLIFBBWFLRVQQPRNGKSSOTWTQSJQSSEKZZWATJKLUDIAWINFBNYPVTTMZFPKWGDKZXTJCDIGKUHUAUEKCAR"
assert len(K4) == 97
# public anchors, ONE-based 22-34 and 64-74, converted here to 0-based
ANCH = {}
for one_based_start, word in ((22, "EASTNORTHEAST"), (64, "BERLINCLOCK")):
    for j, ch in enumerate(word):
        ANCH[one_based_start - 1 + j] = ch
AP = sorted(ANCH)
assert len(AP) == 24 and AP[0] == 21 and AP[12] == 33 and AP[13] == 63 and AP[-1] == 73
assert K4[21:34] == "FLRVQQPRNGKSS" and K4[63:74] == "NYPVTTMZFPK"

RUST_KEYWORDS = """KRYPTOS PALIMPSEST ABSCISSA IQLUSION UNDERGRUUND DIGETAL SHADOW LUCID MEMORY INVISIBLE LAYERTWO
SANBORN SCHEIDT LANGLEY BERLIN CLOCK BERLINCLOCK WORLDCLOCK WELTZEITUHR URANIA ALEXANDERPLATZ MENGENLEHREUHR
NORTHEAST EASTNORTHEAST COMPASS LODESTONE MAGNETIC EGYPT CAIRO GIZA PYRAMID TUTANKHAMUN CARTER HOWARDCARTER
BERLINWALL ENIGMA""".split()
assert len(RUST_KEYWORDS) == 36

L = lambda ch: ord(ch) - 65


def kw_order(word):
    seen = []
    for x in [L(c) for c in word.upper() if c.isalpha()] + list(range(26)):
        if x not in seen:
            seen.append(x)
    return tuple(seen)


def reg_alphabets():
    out = [("standard", tuple(range(26)))]
    for w in RUST_KEYWORDS:
        o = kw_order(w)
        if all(o != b for _, b in out):
            out.append((w.lower(), o))
    return out


ALPHAS = reg_alphabets()
assert len(ALPHAS) == 37
KRY_ORDER = kw_order("KRYPTOS")
assert "".join(chr(65 + x) for x in KRY_ORDER) == "KRYPTOSABCDEFGHIJLMNQUVWXZ"  # src/alphabet.rs
STD_ORDER = tuple(range(26))
SIGNS = ("vigenere", "beaufort", "variant-beaufort")


def rust_sign_key(sign, p, c):  # literal transcription of Sign::key
    if sign == "vigenere":
        return (c + 26 - p) % 26
    if sign == "beaufort":
        return (c + p) % 26
    return (p + 26 - c) % 26


class Tab:
    def __init__(self, pname, porder, cname, corder, sign):
        self.pname, self.cname, self.sign = pname, cname, sign
        self.porder, self.corder = porder, corder
        ppos = [0] * 26
        for i, x in enumerate(porder):
            ppos[x] = i
        cpos = [0] * 26
        for i, x in enumerate(corder):
            cpos[x] = i
        self.ppos, self.cpos = ppos, cpos
        enc = [[0] * 26 for _ in range(26)]
        for k in range(26):
            for p in range(26):
                pi = ppos[p]
                ci = {"vigenere": pi + k, "beaufort": k - pi, "variant-beaufort": pi - k}[sign] % 26
                enc[k][p] = corder[ci]
        self.enc = enc
        dec = [[0] * 26 for _ in range(26)]
        for k in range(26):
            for p in range(26):
                dec[k][enc[k][p]] = p
        self.dec = dec
        # self-check vs the literal Rust offset
        for k in range(26):
            for p in range(26):
                assert rust_sign_key(sign, ppos[p], cpos[enc[k][p]]) == k

    def label(self):
        return f"{self.sign} pt={self.pname} ct={self.cname}"

    def e(self, pch, k):
        return chr(65 + self.enc[k % 26][L(pch)])

    def d(self, cch, k):
        return chr(65 + self.dec[k % 26][L(cch)])

    def encrypt(self, pt, keys):
        return "".join(self.e(p, k) for p, k in zip(pt, keys))

    def decrypt(self, ct, keys):
        return "".join(self.d(c, k) for c, k in zip(ct, keys))


def reg_tableaux():
    return [Tab(pn, po, cn, co, s) for pn, po in ALPHAS for cn, co in ALPHAS for s in SIGNS]


def same_alpha_tabs():
    """T6: standard/standard and KRYPTOS/KRYPTOS x 3 signs."""
    return [Tab(n, o, n, o, s) for n, o in (("standard", STD_ORDER), ("kryptos", KRY_ORDER)) for s in SIGNS]


def binom_tail(n, k, p=1 / 26):
    if k <= 0:
        return 1.0
    return sum(math.comb(n, j) * p ** j * (1 - p) ** (n - j) for j in range(k, n + 1))


def anchored_plain(rnd, n=97):
    pt = [chr(65 + rnd.randrange(26)) for _ in range(n)]
    for q, ch in ANCH.items():
        pt[q] = ch
    return "".join(pt)
