"""Independent verifier library (does not import the scorer's g5lib or k4lib).
Conventions taken directly from the registration text and src/eliminate.rs:
  Vigenere:  Q.idx(c) = P.idx(p) + k
  Beaufort:  Q.idx(c) = k - P.idx(p)
  Variant:   Q.idx(c) = P.idx(p) - k
Keyword alphabet = keyword letters without repeats then rest of A-Z (KeyedAlphabet::from_keyword).
Permutation semantics: output j takes input order[j]."""
import random, re
from math import comb

K4 = "OBKRUOXOGHULBSOLIFBBWFLRVQQPRNGKSSOTWTQSJQSSEKZZWATJKLUDIAWINFBNYPVTTMZFPKWGDKZXTJCDIGKUHUAUEKCAR"
assert len(K4) == 97
# 1-based anchors 22-34 EASTNORTHEAST, 64-74 BERLINCLOCK
ANCH = {}
for one_based_start, w in ((22, "EASTNORTHEAST"), (64, "BERLINCLOCK")):
    for j, ch in enumerate(w):
        ANCH[one_based_start - 1 + j] = ch
assert len(ANCH) == 24 and K4[32] == "S" and ANCH[32] == "S" and K4[73] == "K" and ANCH[73] == "K"  # self-encryptions (F15)

def kw_alpha(word):
    seen = []
    for ch in (word.upper() + "ABCDEFGHIJKLMNOPQRSTUVWXYZ"):
        if ch.isalpha() and ch not in seen:
            seen.append(ch)
    return "".join(seen)

STDA = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
KRYA = kw_alpha("KRYPTOS")
assert KRYA == "KRYPTOSABCDEFGHIJLMNQUVWXZ"

def encipher(p, k, P, Q, sign):
    """p: plaintext letter, k: integer shift."""
    x = P.index(p)
    if sign == "vig": y = x + k
    elif sign == "beau": y = k - x
    elif sign == "var": y = x - k
    else: raise ValueError(sign)
    return Q[y % 26]

def implied(p, c, P, Q, sign):
    """Solve k by brute force over 0..25 using encipher (no algebra shared with scorer)."""
    ks = [k for k in range(26) if encipher(p, k, P, Q, sign) == c]
    assert len(ks) == 1
    return ks[0]

SIGNS = ("vig", "beau", "var")

def repo_keywords():
    src = open("src/eliminate.rs").read()
    block = src.split("pub const KEYWORDS: &[&str] = &[", 1)[1].split("];", 1)[0]
    return re.findall(r'"([A-Z]+)"', block)

def reg_alphas():
    out = [STDA]
    for w in repo_keywords():
        a = kw_alpha(w)
        if a not in out: out.append(a)
    return out

def rand_pt(seed):
    r = random.Random(seed)
    s = [chr(65 + r.randrange(26)) for _ in range(97)]
    for q, ch in ANCH.items(): s[q] = ch
    return "".join(s)

def btail(n, k, p=1/26):
    if k <= 0: return 1.0
    return sum(comb(n, i) * p**i * (1-p)**(n-i) for i in range(k, n+1))

def periodic_free_key_ok(triples, period, P, Q, sign):
    """triples: (key_position, plain_letter, cipher_letter). True iff a period-p key fits all.
    Returns (n_fail_vs_first, best_fit)."""
    first = {}; fails = 0; checks = 0
    from collections import Counter
    cnt = {}
    for kp, p, c in triples:
        k = implied(p, c, P, Q, sign)
        r = kp % period
        cnt.setdefault(r, Counter())[k] += 1
        if r in first:
            checks += 1; fails += (k != first[r])
        else: first[r] = k
    best_fit = sum(c.most_common(1)[0][1] for c in cnt.values())
    return checks, fails, best_fit
