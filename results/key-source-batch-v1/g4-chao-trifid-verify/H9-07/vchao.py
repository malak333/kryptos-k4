"""Independent verifier for H9-07 (Chaocipher). Alphabets parsed directly from the repo's src/eliminate.rs."""
import re, json, sys, random, subprocess, math
import numpy as np

REPO = "."
D = "results/key-source-batch-v1/g4-chao-trifid-verify/H9-07"
CT = "OBKRUOXOGHULBSOLIFBBWFLRVQQPRNGKSSOTWTQSJQSSEKZZWATJKLUDIAWINFBNYPVTTMZFPKWGDKZXTJCDIGKUHUAUEKCAR"
ANCH = {}
for s, w in ((22, "EASTNORTHEAST"), (64, "BERLINCLOCK")):  # 1-based starts
    for i, ch in enumerate(w):
        ANCH[s - 1 + i] = ch
assert len(ANCH) == 24 and len(CT) == 97


def repo_alphabets():
    src = open(REPO + "/src/eliminate.rs").read()
    body = src.split("pub const KEYWORDS: &[&str] = &[")[1].split("];")[0]
    kws = re.findall(r'"([A-Z]+)"', body)
    std = [chr(65 + i) for i in range(26)]
    out = [("standard", "".join(std))]
    for kw in kws:
        seen = []
        for ch in list(kw) + std:
            if ch not in seen:
                seen.append(ch)
        a = "".join(seen)
        if a not in [x for _, x in out]:
            out.append((kw.lower(), a))
    return kws, out


# ---- scalar reference, written verbatim from the registered procedure ----
def step_left(w, c):
    w = list(w)
    i = w.index(c)
    w = w[i:] + w[:i]            # c at zenith (index 0)
    x = w.pop(1)                 # remove index 1; indices 2..13 move down by one
    w.insert(13, x)              # insert at nadir (13)
    return w


def step_right(w, p):
    w = list(w)
    i = w.index(p)
    w = w[i:] + w[:i]            # p at zenith
    w = w[1:] + w[:1]            # one more step: letter after p at index 0
    x = w.pop(2)                 # remove index 2; 3..13 move down
    w.insert(13, x)
    return w


def chao_enc(L, R, pt):
    L, R, out = list(L), list(R), []
    for p in pt:
        c = L[R.index(p)]
        out.append(c)
        L, R = step_left(L, c), step_right(R, p)
    return "".join(out)


def chao_dec(L, R, ct):
    L, R, out = list(L), list(R), []
    for c in ct:
        p = R[L.index(c)]
        out.append(p)
        L, R = step_left(L, c), step_right(R, p)
    return "".join(out)


def rot(a, r):
    return a[r:] + a[:r]


# ---- vectorized full scan of all (74*26)^2 configs, no symmetry shortcut ----
FL = np.array([0] + list(range(2, 14)) + [1] + list(range(14, 26)))
FR = np.array([1, 2] + list(range(4, 15)) + [3] + list(range(15, 27)))  # (1 + g(k)) with g=[0,1,3..13,2,14..25]


def scan(ct, anch, bases, chunk_left=None):
    nb = len(bases)
    W = np.array([[ord(ch) - 65 for ch in a] for _, a in bases], dtype=np.int16)
    # all rotated wheels: index = b*26 + r
    rows = np.array([[W[b][(r + k) % 26] for k in range(26)] for b in range(nb) for r in range(26)], dtype=np.int16)
    M = rows.shape[0]
    last = max(anch)
    ctv = [ord(ch) - 65 for ch in ct]
    hist = np.zeros(25, dtype=np.int64)
    best_rec = []
    total = 0
    full = []
    for li in range(M):
        L = np.repeat(rows[li:li + 1], M, axis=0)
        R = rows.copy()
        score = np.zeros(M, dtype=np.int16)
        ar = np.arange(M)
        pts = np.zeros((M, last + 1), dtype=np.int16)
        for i in range(last + 1):
            c = ctv[i]
            j = np.argmax(L == c, axis=1)
            p = R[ar, j]
            pts[:, i] = p
            if i in anch:
                score += (p == (ord(anch[i]) - 65))
            L = np.take_along_axis(L, (j[:, None] + FL[None, :]) % 26, axis=1)
            R = np.take_along_axis(R, (j[:, None] + FR[None, :]) % 26, axis=1)  # p is at index j of R
        hist += np.bincount(score, minlength=25)[:25]
        total += M
        mx = score.max()
        for ri in np.nonzero(score == mx)[0]:
            best_rec.append((int(mx), li, int(ri), "".join(chr(65 + x) for x in pts[ri])))
        for ri in np.nonzero(score == len(anch))[0]:
            full.append((li, int(ri)))
    b = max(x[0] for x in best_rec)
    best_rec = [x for x in best_rec if x[0] == b]
    name = lambda idx: (bases[idx // 26][0], idx % 26)
    return total, hist, b, [(name(l), name(r), pt) for _, l, r, pt in best_rec], [(name(l), name(r)) for l, r in full]
