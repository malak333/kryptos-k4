"""Shared K4 constants and tableau helpers for phase-9 scoring scripts."""
CT = "OBKRUOXOGHULBSOLIFBBWFLRVQQPRNGKSSOTWTQSJQSSEKZZWATJKLUDIAWINFBNYPVTTMZFPKWGDKZXTJCDIGKUHUAUEKCAR"
assert len(CT) == 97
# 0-based anchor positions -> plaintext letter
ANCHORS = {}
for start, word in ((21, "EASTNORTHEAST"), (63, "BERLINCLOCK")):
    for i, ch in enumerate(word):
        ANCHORS[start + i] = ch
assert len(ANCHORS) == 24
STD = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
KRY = "KRYPTOSABCDEFGHIJLMNQUVWXZ"
ALPHABETS = {"standard": STD, "kryptos": KRY}

def enc(p, k, alpha, mode):
    """Encrypt plaintext letter p with key shift k (int) in alphabet alpha.
    vigenere: c = p + k; beaufort: c = k - p; variant: c = p - k (indices in alpha)."""
    pi = alpha.index(p)
    if mode == "vigenere":
        return alpha[(pi + k) % 26]
    if mode == "beaufort":
        return alpha[(k - pi) % 26]
    if mode == "variant":
        return alpha[(pi - k) % 26]
    raise ValueError(mode)

def implied_key(pos, alpha, mode):
    """Key shift required at anchor position pos."""
    pi, ci = alpha.index(ANCHORS[pos]), alpha.index(CT[pos])
    return {"vigenere": (ci - pi) % 26, "beaufort": (ci + pi) % 26, "variant": (pi - ci) % 26}[mode]

def score_stream(keys, alpha, mode, ct_index=lambda i: i):
    """Number of anchors reproduced by an integer key stream (keys[i] for K4 position i)."""
    return sum(1 for pos in ANCHORS if pos < len(keys) and enc(ANCHORS[pos], keys[pos], alpha, mode) == CT[pos])

MODES = ("vigenere", "beaufort", "variant")
