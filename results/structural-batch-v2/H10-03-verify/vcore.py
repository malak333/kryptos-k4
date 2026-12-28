"""Independent verifier core for H10-03 (written from the preregistration text only).

Model (one reading, disclosed): anchors at zero-based 21..33 (EASTNORTHEAST) use key
column i mod p; anchors at 63..73 (BERLINCLOCK) use key column (i + s) mod p,
s in 0..p-1. Ciphertext letters are read at their true positions.

Tableau convention (src/eliminate.rs Sign::key): with plaintext alphabet A and
ciphertext alphabet B (position maps letter -> 0..25):
  Vigenere:  k = B(c) - A(p)
  Beaufort:  k = B(c) + A(p)
  Variant:   k = A(p) - B(c)
"""
import itertools

CT = "OBKRUOXOGHULBSOLIFBBWFLRVQQPRNGKSSOTWTQSJQSSEKZZWATJKLUDIAWINFBNYPVTTMZFPKWGDKZXTJCDIGKUHUAUEKCAR"
assert len(CT) == 97
RUN1 = (21, "EASTNORTHEAST")
RUN2 = (63, "BERLINCLOCK")
POS = [RUN1[0] + j for j in range(len(RUN1[1]))] + [RUN2[0] + j for j in range(len(RUN2[1]))]
PT = {}
for start, word in (RUN1, RUN2):
    for j, ch in enumerate(word):
        PT[start + j] = ord(ch) - 65
assert len(POS) == 24 and POS[12] == 33 and POS[13] == 63 and POS[-1] == 73

def anchors(ct=CT):
    """List of (position, plain idx, cipher idx)."""
    return [(i, PT[i], ord(ct[i]) - 65) for i in POS]

def column(i, p, s):
    return (i % p) if i < 63 else ((i + s) % p)

def groups(p, s):
    """Anchor-index groups (indices into POS) per column, only groups of size >= 2."""
    cols = {}
    for idx, i in enumerate(POS):
        cols.setdefault(column(i, p, s), []).append(idx)
    return tuple(sorted(tuple(g) for g in cols.values() if len(g) >= 2))

def all_groups(p, s):
    cols = {}
    for idx, i in enumerate(POS):
        cols.setdefault(column(i, p, s), []).append(idx)
    return list(cols.values())

def checks(p, s):
    return 24 - len(all_groups(p, s))

CELLS = [(p, s) for p in range(1, 27) for s in range(p)]

# ---------------- registered alphabets (re-derived from KEYWORDS) -------------
KEYWORDS = ["KRYPTOS","PALIMPSEST","ABSCISSA","IQLUSION","UNDERGRUUND","DIGETAL","SHADOW",
    "LUCID","MEMORY","INVISIBLE","LAYERTWO","SANBORN","SCHEIDT","LANGLEY","BERLIN","CLOCK",
    "BERLINCLOCK","WORLDCLOCK","WELTZEITUHR","URANIA","ALEXANDERPLATZ","MENGENLEHREUHR",
    "NORTHEAST","EASTNORTHEAST","COMPASS","LODESTONE","MAGNETIC","EGYPT","CAIRO","GIZA",
    "PYRAMID","TUTANKHAMUN","CARTER","HOWARDCARTER","BERLINWALL","ENIGMA"]

def keyed(word):
    order = []
    for ch in word + "ABCDEFGHIJKLMNOPQRSTUVWXYZ":
        v = ord(ch) - 65
        if v not in order:
            order.append(v)
    return order

def registered_alphabets():
    alphs = [list(range(26))]
    for w in KEYWORDS:
        a = keyed(w)
        if a not in alphs:
            alphs.append(a)
    return alphs

def posmap(order):
    pm = [0] * 26
    for idx, l in enumerate(order):
        pm[l] = idx
    return pm

def keyval(sign, a, b):
    if sign == 0:
        return (b - a) % 26
    if sign == 1:
        return (b + a) % 26
    return (a - b) % 26

def encrypt_letter(sign, A_order, B_order, k, p):
    """Return cipher letter for plaintext letter p with key k (inverse of keyval)."""
    Apos = posmap(A_order)
    a = Apos[p]
    if sign == 0:
        b = (a + k) % 26
    elif sign == 1:
        b = (k - a) % 26
    else:
        b = (a - k) % 26
    return B_order[b]
