"""Independent verifier for H9-18 (route x running key). Written from the
registration and src/eliminate.rs / src/route_elimination.rs, not from the
scorer's code."""
import hashlib, json, math, random, sys
import numpy as np

K4 = "OBKRUOXOGHULBSOLIFBBWFLRVQQPRNGKSSOTWTQSJQSSEKZZWATJKLUDIAWINFBNYPVTTMZFPKWGDKZXTJCDIGKUHUAUEKCAR"
N = 97
assert len(K4) == N
ANCH = [(21, "EASTNORTHEAST"), (63, "BERLINCLOCK")]  # 0-based starts (1-based 22, 64)
CORPUS_DIR = "<corpus dir>/"
NAMES = ["k1k3-plain", "k1k3-cipher", "tableau", "carter-v1"]
SHA = {"k1k3-plain": "84d4ad42279e8899e5bebefd4adbd98608a2345c9a0ab0b5d148680849676813",
       "k1k3-cipher": "23e71c225898eb2776995eebd5a190221cd4c38b7f8a5c5db743845ada9bcf85",
       "tableau": "14fc954ea275107889ea1b188149bc5c3b8dda2ecbee40dd22dcff7ca3ab39cc",
       "carter-v1": "355086705f8d02be7f49efcb41f4652deaab74a3b438d8e3bf20e2fb6e0a6e9b"}
LETTERS = {"k1k3-plain": 769, "k1k3-cipher": 768, "tableau": 871, "carter-v1": 282392}

def anchors(ct=K4):
    out = []
    for s, w in ANCH:
        for i, ch in enumerate(w):
            out.append((s + i, ord(ch) - 65))
    return out  # (pos, plain idx)

def norm(b):  # src/eliminate.rs normalize_letters: ASCII alphabetic, uppercased
    return np.frombuffer(bytes((x & ~32) - 65 for x in b if 65 <= x <= 90 or 97 <= x <= 122), dtype=np.uint8)

def load_corpora():
    cor = {}
    for n in NAMES:
        raw = open(CORPUS_DIR + n + ".txt", "rb").read()
        assert hashlib.sha256(raw).hexdigest() == SHA[n], n
        f = norm(raw)
        assert len(f) == LETTERS[n], (n, len(f))
        r = norm(open(CORPUS_DIR + n + "-reversed.txt", "rb").read())
        assert np.array_equal(r, f[::-1]), n
        cor[n] = f
        cor[n + "-reversed"] = f[::-1].copy()
    return cor

# ---- alphabets / tableaux (18 configs as scan_running_key) ----
def keyed(kw):
    o = []
    for ch in kw + "ABCDEFGHIJKLMNOPQRSTUVWXYZ":
        v = ord(ch) - 65
        if v not in o:
            o.append(v)
    pos = [0] * 26
    for i, v in enumerate(o):
        pos[v] = i
    return o, pos

STD = ("standard",) + keyed("")
KRY = ("kryptos",) + keyed("KRYPTOS")
SIGNS = ["vigenere", "beaufort", "variant-beaufort"]

def configs():
    out = []
    for pa in (STD, KRY):
        for ca in (STD, KRY):
            for s in SIGNS:
                kas = [("key=pt", pa)] if pa[0] == ca[0] else [("key=pt", pa), ("key=ct", ca)]
                for kl, ka in kas:
                    out.append((pa, ca, s, kl, ka))
    assert len(out) == 18
    return out

def enc_letter(p, keyletter, cfg):
    pa, ca, s, _, ka = cfg
    pi, k = pa[2][p], ka[2][keyletter]
    c = {"vigenere": pi + k, "beaufort": k - pi, "variant-beaufort": pi - k}[s] % 26
    return ca[1][c]

def dec_letter(c, keyletter, cfg):
    pa, ca, s, _, ka = cfg
    ci, k = ca[2][c], ka[2][keyletter]
    p = {"vigenere": ci - k, "beaufort": k - ci, "variant-beaufort": ci + k}[s] % 26
    return pa[1][p]

def required_key(p, c, cfg):
    # brute force: which key letter maps plaintext p to ciphertext c (independent of algebra)
    ks = [L for L in range(26) if enc_letter(p, L, cfg) == c]
    assert len(ks) == 1
    return ks[0]

def cfg_label(cfg):
    pa, ca, s, kl, _ = cfg
    return f"{s} pt={pa[0]} ct={ca[0]} {kl}"

# ---- permutations: order[j] = input index that output j takes ----
def inv(o):
    r = [0] * len(o)
    for j, x in enumerate(o):
        r[x] = j
    return r

def carved_bases():
    cellof = {i: divmod(27 + i, 31) for i in range(N)}  # (row, col)
    at = {v: k for k, v in cellof.items()}
    rows = 4
    def col_read(cols, down_fn):
        o = []
        for ci, c in enumerate(cols):
            rr = range(rows) if down_fn(ci) else range(rows - 1, -1, -1)
            for r in rr:
                if (r, c) in at:
                    o.append(at[(r, c)])
        return o
    L2R, R2L = list(range(31)), list(range(30, -1, -1))
    lines = [[i for i in range(N) if cellof[i][0] == r] for r in range(rows)]
    b = {
        "a": col_read(L2R, lambda ci: True),
        "b": col_read(L2R, lambda ci: False),
        "c": col_read(R2L, lambda ci: True),
        "d": col_read(R2L, lambda ci: False),
        "e": col_read(L2R, lambda ci: ci % 2 == 0),
        "f": [i for ln in lines for i in reversed(ln)],
        "g": [i for ln in reversed(lines) for i in ln],
    }
    for k, v in b.items():
        assert sorted(v) == list(range(N)), k
    return b

def grid_route(name, w):
    rows = -(-N // w)
    o = []
    cols = range(w) if name == "columns-up" else range(w - 1, -1, -1)
    for c in cols:
        rr = range(rows - 1, -1, -1) if name == "columns-up" else range(rows)
        for r in rr:
            x = r * w + c
            if x < N:
                o.append(x)
    return o

def permutations():
    ident, rev = list(range(N)), list(range(N - 1, -1, -1))
    perms, seen = [("global-reversal", rev)], {tuple(ident), tuple(rev)}
    for k, base in carved_bases().items():
        for suf, v in [("", base), (" inverse", inv(base)), (" reversed", base[::-1]),
                       (" inverse reversed", inv(base)[::-1])]:
            if tuple(v) not in seen:
                seen.add(tuple(v)); perms.append(("carved-" + k + suf, v))
    n15 = len(perms) - 1
    dups = []
    for rot, name in [("cw", "columns-up"), ("ccw", "columns-down-rtl")]:
        for w1, w2 in [(24, 8), (8, 24)]:
            g1, g2 = grid_route(name, w1), grid_route(name, w2)
            o = [g1[k] for k in g2]  # compose: first g1 then g2
            for suf, v in [("", o), (" inverse", inv(o))]:
                lab = f"double-rotate-{rot} {w1},{w2}{suf}"
                if tuple(v) not in seen:
                    seen.add(tuple(v)); perms.append((lab, v))
                else:
                    dups.append(lab)
    return perms, n15, dups

# ---- encryption under a model (my own, used for controls) ----
def encrypt(P, key, order, which, cfg):
    if which == "A":  # substitute (key on plaintext pos) then transpose
        S = [enc_letter(P[i], key[i], cfg) for i in range(N)]
        return [S[order[j]] for j in range(N)]
    T = [P[order[j]] for j in range(N)]  # transpose then substitute (key on output pos)
    return [enc_letter(T[j], key[j], cfg) for j in range(N)]

def decrypt(C, key, order, which, cfg):
    io = inv(order)
    if which == "A":
        return [dec_letter(C[io[i]], key[i], cfg) for i in range(N)]
    T = [dec_letter(C[j], key[j], cfg) for j in range(N)]
    P = [0] * N
    for j in range(N):
        P[order[j]] = T[j]
    return P

def anchor_triples(C, order, which):
    io = inv(order)
    out = []
    for pos, p in anchors():
        j = io[pos]                      # plaintext pos -> ciphertext pos
        kp = pos if which == "A" else j  # key index
        out.append((kp, p, C[j]))
    return out

def scan(C, perms, cor, cfgs, offset_mode="registered", record_min=None, want=None):
    """returns histogram, hits list (score >= record_min), and per-perm best"""
    hist = np.zeros(25, dtype=np.int64)
    hits, perbest, total = [], {}, 0
    for plab, order in perms:
        for which in "AB":
            tr = anchor_triples(C, order, which)
            kps = np.array([t[0] for t in tr])
            for ci, cfg in enumerate(cfgs):
                req = np.array([required_key(p, c, cfg) for _, p, c in tr], dtype=np.uint8)
                for cn, arr in cor.items():
                    L = len(arr)
                    if offset_mode == "registered":
                        no = L - 96          # o = 0..L-97: key covers all 97 indices
                        lo = 0
                    else:  # extra: offsets beyond L-97 that still cover the anchor key indices
                        lo, no = L - 96, L - int(kps.max())
                        if no <= lo:
                            continue
                    cnt = np.zeros(no - lo, dtype=np.int8)
                    for kp, r in zip(kps, req):
                        cnt += (arr[lo + kp: no + kp] == r)
                    total += no - lo
                    hist += np.bincount(cnt, minlength=25)[:25]
                    m = int(cnt.max())
                    key = plab
                    perbest[key] = max(perbest.get(key, 0), m)
                    if record_min is not None:
                        for o in np.nonzero(cnt >= record_min)[0]:
                            hits.append(dict(perm=plab, order=which, cfg=cfg_label(cfg), corpus=cn,
                                             offset=int(o + lo), score=int(cnt[o])))
    return hist, hits, perbest, total

def binom_tail(n, k, p):
    return sum(math.comb(n, i) * p**i * (1 - p)**(n - i) for i in range(k, n + 1))
