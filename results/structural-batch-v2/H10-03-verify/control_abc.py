"""Planted controls for (a), (b), (c). Encryption code here is separate from the checkers.
Plaintext: 97 random letters with the public anchor words written at 21..33 and 63..73
(so the checkers, which read the anchor words, apply unchanged). Key column of position i:
i mod p for i < 63, (i + s) mod p for i >= 63.
"""
import random, sys
import numpy as np
from vabc import *

def col(i, p, s):
    return i % p if i < 63 else (i + s) % p

def make_plain(rng):
    pt = [rng.randrange(26) for _ in range(97)]
    for i in POS:
        pt[i] = PT[i]
    return pt

def to_text(v):
    return ''.join(chr(65 + x) for x in v)

def rand_alph(rng):
    a = list(range(26)); rng.shuffle(a); return a

def enc_tableau(pt, A, B, sign, key, p, s):
    out = []
    for i, x in enumerate(pt):
        out.append(encrypt_letter(sign, A, B, key[col(i, p, s)], x))
    return out

def run(n, seed=12345):
    rng = random.Random(seed)
    tally = {}
    def t(name, ok):
        a, b = tally.get(name, (0, 0)); tally[name] = (a + ok, b + 1)
    for trial in range(n):
        p = rng.randint(1, 26); s = rng.randrange(p)
        pt = make_plain(rng)
        g = groups(p, s)
        # (a) planted registered tableau
        ti = rng.randrange(4107)
        A = ALPHS[ti // 111]; B = ALPHS[(ti // 3) % 37]; sign = ti % 3
        key = [rng.randrange(26) for _ in range(p)]
        ct = to_text(enc_tableau(pt, A, B, sign, key, p, s))
        K = tableau_keys(anchors(ct))
        fa = fit_a(K, g)
        t('a planted accepted', bool(fa[ti]))
        if checks(p, s) > 0:
            others = [j for j in range(4107) if j != ti]
            # random other tableaux rejected (count how many of 20 random others are rejected)
            for j in rng.sample(others, 20):
                t('a random other tableau rejected', not fa[j])
            # wrong shift rejected
            if p > 1:
                s2 = rng.choice([x for x in range(p) if x != s])
                if checks(p, s2) > 0 and groups(p, s2) != g:
                    t('a wrong shift rejected (same tableau)', not fit_a(K[[ti]], groups(p, s2))[0])
        # (b) planted per-column random alphabets
        cols = [rand_alph(rng) for _ in range(p)]
        ctb = to_text([cols[col(i, p, s)][x] for i, x in enumerate(pt)])
        t('b planted accepted', fit_b(anchors(ctb), g))
        # (c) QI and QII planted, all signs
        for kind in ('I', 'II'):
            for sg in range(3):
                Pa = rand_alph(rng)
                A_, B_ = (Pa, list(range(26))) if kind == 'I' else (list(range(26)), Pa)
                key = [rng.randrange(26) for _ in range(p)]
                ctc = to_text(enc_tableau(pt, A_, B_, sg, key, p, s))
                uf, ex = fit_c(kind, sg, anchors(ctc), p, s)
                t(f'c Q{kind} sign{sg} planted accepted (exact)', ex)
                t(f'c Q{kind} sign{sg} planted accepted (uf)', uf)
        # random ciphertext rejection at the same (p,s), p<=12 and all
        rct = to_text([rng.randrange(26) for _ in range(97)])
        ra = anchors(rct)
        tag = 'p<=12' if p <= 12 else 'p>12'
        if checks(p, s) > 0:
            t(f'b random ct rejected {tag}', not fit_b(ra, g))
            for kind in ('I', 'II'):
                t(f'c Q{kind} random ct rejected {tag}', not fit_c(kind, 0, ra, p, s)[1])
    return tally

if __name__ == '__main__':
    n = int(sys.argv[1]) if len(sys.argv) > 1 else 1000
    for k, (a, b) in sorted(run(n).items()):
        print(f'{k}: {a}/{b}')
