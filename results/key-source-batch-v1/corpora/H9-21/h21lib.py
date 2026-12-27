"""H9-21 shared code: initials extraction and the 18 `running-key` configurations.

The tableau set mirrors src/eliminate.rs scan_running_key: alphabets {standard,
KRYPTOS}; all_tableaux = plain x cipher x sign (vigenere, beaufort,
variant-beaufort); key_alphabets = [key=pt] if plain == cipher else
[key=pt, key=ct]. Match test: key_alphabet.index(key letter) ==
sign.key(plain.index(p), cipher.index(c)).
"""
import hashlib
import re

import numpy as np

CT = "OBKRUOXOGHULBSOLIFBBWFLRVQQPRNGKSSOTWTQSJQSSEKZZWATJKLUDIAWINFBNYPVTTMZFPKWGDKZXTJCDIGKUHUAUEKCAR"
assert len(CT) == 97
ANCHOR_SPANS = ((21, "EASTNORTHEAST"), (63, "BERLINCLOCK"))
STD = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
KRY = "KRYPTOSABCDEFGHIJLMNQUVWXZ"
ALPHA = {"standard": STD, "kryptos": KRY}
SIGNS = ("vigenere", "beaufort", "variant-beaufort")


def anchors():
    out = []
    for start, word in ANCHOR_SPANS:
        for i, ch in enumerate(word):
            out.append((start + i, ch))
    return out


ANCH = anchors()
assert len(ANCH) == 24 and ANCH[-1][0] == 73


def sign_key(sign, p, c):
    if sign == "vigenere":
        return (c - p) % 26
    if sign == "beaufort":
        return (c + p) % 26
    return (p - c) % 26


def sign_plain(sign, k, c):
    if sign == "vigenere":
        return (c - k) % 26
    if sign == "beaufort":
        return (k - c) % 26
    return (c + k) % 26


def sign_cipher(sign, k, p):
    if sign == "vigenere":
        return (p + k) % 26
    if sign == "beaufort":
        return (k - p) % 26
    return (p - k) % 26


def configs():
    """The 18 running-key configurations, in CLI order."""
    out = []
    for pl in ("standard", "kryptos"):
        for cl in ("standard", "kryptos"):
            for s in SIGNS:
                keys = [("key=pt", pl)] if pl == cl else [("key=pt", pl), ("key=ct", cl)]
                kind = {("standard", "standard"): "standard", ("kryptos", "standard"): "quagmire-i",
                        ("standard", "kryptos"): "quagmire-ii", ("kryptos", "kryptos"): "quagmire-iii"}[(pl, cl)]
                for kl, ka in keys:
                    out.append(dict(label=f"{kind} {s} pt={pl} ct={cl} {kl}", plain=pl, cipher=cl, sign=s, keyalpha=ka))
    assert len(out) == 18
    return out


CONFIGS = configs()


def implied_keyletters(cfg, ct=CT, anch=ANCH):
    """Standard-letter index (0..25) of the key letter each anchor requires."""
    P, C, K = ALPHA[cfg["plain"]], ALPHA[cfg["cipher"]], ALPHA[cfg["keyalpha"]]
    out = []
    for pos, ch in anch:
        k = sign_key(cfg["sign"], P.index(ch), C.index(ct[pos]))
        out.append(ord(K[k]) - 65)
    return np.array(out, dtype=np.int16)


def score_all(stream, ct=CT, anch=ANCH):
    """stream: str of A-Z. Returns matches[config, offset] for offsets 0..len-74 (CLI range)."""
    a = np.frombuffer(stream.encode(), dtype=np.uint8).astype(np.int16) - 65
    n_off = len(a) - 73
    pos = np.array([p for p, _ in anch])
    idx = np.arange(n_off)[:, None] + pos[None, :]
    window = a[idx]  # n_off x 24
    res = np.zeros((18, n_off), dtype=np.int16)
    for j, cfg in enumerate(CONFIGS):
        res[j] = (window == implied_keyletters(cfg, ct, anch)[None, :]).sum(axis=1)
    return res


def decrypt(stream, offset, cfg, ct=CT):
    P, C, K = ALPHA[cfg["plain"]], ALPHA[cfg["cipher"]], ALPHA[cfg["keyalpha"]]
    out = []
    for i, c in enumerate(ct):
        if offset + i >= len(stream):
            out.append("?")
            continue
        k = K.index(stream[offset + i])
        out.append(P[sign_plain(cfg["sign"], k, C.index(c))])
    return "".join(out)


# ---------------- extraction ----------------
WORD = re.compile(r"[A-Za-z]+")


def rejoin_hyphens(text, mode):
    """mode 'adjacent' (registered): letter '-' [spaces] newline [spaces] letter -> joined.
    'none': no rejoining. 'blankgap': also join across lines holding only whitespace."""
    if mode == "none":
        return text
    if mode == "adjacent":
        return re.sub(r"([A-Za-z])-[ \t]*\r?\n[ \t]*(?=[A-Za-z])", r"\1", text)
    if mode == "blankgap":
        return re.sub(r"([A-Za-z])-[ \t]*(?:\r?\n[ \t]*)+(?=[A-Za-z])", r"\1", text)
    raise ValueError(mode)


def words_of(text, apostrophe="split"):
    if apostrophe == "join":
        text = re.sub(r"(?<=[A-Za-z])['\u2019](?=[A-Za-z])", "", text)
    return WORD.findall(text)


def initials(words):
    return "".join(w[0].upper() for w in words)


def carter_words(raw, hyphen="adjacent", apostrophe="split"):
    return words_of(rejoin_hyphens(raw, hyphen), apostrophe)


def wiki_blocks(wikitext):
    """The three K1, K2, K3 plaintext blockquotes (lines 173, 187, 193 of the revision)."""
    blocks = re.findall(r"<blockquote>(.*?)</blockquote>", wikitext, flags=re.S)
    picked = [b for b in blocks if b.strip().startswith(("BETWEEN SUBTLE", "IT WAS TOTALLY", "SLOWLY DESPARATLY"))]
    assert len(picked) == 3, len(picked)
    return [re.sub(r"<!--.*?-->", "", b, flags=re.S) for b in picked]


def w1_words(wikitext, xmode):
    """xmode 'a': X separators are words; 'b': K2's standalone X dropped (registered);
    'c' (extra reading): every standalone X dropped, K2 and K3."""
    k1, k2, k3 = (WORD.findall(b) for b in wiki_blocks(wikitext))
    if xmode in ("b", "c"):
        k2 = [w for w in k2 if w != "X"]
    if xmode == "c":
        k3 = [w for w in k3 if w != "X"]
    return k1 + k2 + k3


def sha256(s):
    return hashlib.sha256(s.encode() if isinstance(s, str) else s).hexdigest()


def binom_tail(n, k, p):
    from math import comb
    return sum(comb(n, i) * p ** i * (1 - p) ** (n - i) for i in range(k, n + 1))
