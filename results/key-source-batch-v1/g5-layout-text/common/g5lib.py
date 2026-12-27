"""Group g5 shared helpers. Mirrors src/eliminate.rs and src/route_elimination.rs
semantics (KeyedAlphabet::from_keyword, Sign, Tableau::offset, periodic_outcome,
routed_pairs, grid_route, compose, inverse, key_alphabets, registered_alphabets)."""
import re, math, json, hashlib, itertools
from math import comb

REPO = "."
CT = "OBKRUOXOGHULBSOLIFBBWFLRVQQPRNGKSSOTWTQSJQSSEKZZWATJKLUDIAWINFBNYPVTTMZFPKWGDKZXTJCDIGKUHUAUEKCAR"
assert len(CT) == 97
N = 97
ANCHORS = {}
for start, word in ((21, "EASTNORTHEAST"), (63, "BERLINCLOCK")):
    for i, ch in enumerate(word):
        ANCHORS[start + i] = ch
assert len(ANCHORS) == 24
APOS = sorted(ANCHORS)

def L(ch):  # letter -> standard index
    return ord(ch) - 65

class KA:
    """KeyedAlphabet::from_keyword: keyword letters without repeats, then rest A-Z."""
    def __init__(self, label, keyword=""):
        order = []
        for ch in [c.upper() for c in keyword if c.isalpha()] + [chr(65 + i) for i in range(26)]:
            v = L(ch)
            if v not in order:
                order.append(v)
        assert len(order) == 26
        self.label = label
        self.order = tuple(order)
        self.pos = [0] * 26
        for i, l in enumerate(order):
            self.pos[l] = i
    def index(self, l): return self.pos[l]
    def letter(self, i): return self.order[i]
    def symbols(self): return "".join(chr(65 + l) for l in self.order)
    def is_standard(self): return self.order == tuple(range(26))
    def __eq__(self, o): return self.order == o.order
    def __hash__(self): return hash(self.order)

STD = KA("standard", "")
KRY = KA("kryptos", "KRYPTOS")
assert KRY.symbols() == "KRYPTOSABCDEFGHIJLMNQUVWXZ"

SIGNS = ("vigenere", "beaufort", "variant-beaufort")
def sign_key(sign, p, c):
    if sign == "vigenere": return (c - p) % 26
    if sign == "beaufort": return (c + p) % 26
    return (p - c) % 26
def sign_plain(sign, k, c):
    if sign == "vigenere": return (c - k) % 26
    if sign == "beaufort": return (k - c) % 26
    return (c + k) % 26
def sign_cipher(sign, k, p):
    if sign == "vigenere": return (p + k) % 26
    if sign == "beaufort": return (k - p) % 26
    return (p - k) % 26

class Tab:
    def __init__(self, plain, cipher, sign):
        self.plain, self.cipher, self.sign = plain, cipher, sign
    def offset(self, p, c):  # p, c standard letter indices
        return sign_key(self.sign, self.plain.index(p), self.cipher.index(c))
    def decrypt(self, k, c):
        return self.plain.letter(sign_plain(self.sign, k, self.cipher.index(c)))
    def encrypt(self, k, p):
        return self.cipher.letter(sign_cipher(self.sign, k, self.plain.index(p)))
    def kind(self):
        ps, cs = self.plain.is_standard(), self.cipher.is_standard()
        if ps and cs: return "standard"
        if not ps and cs: return "quagmire-i"
        if ps and not cs: return "quagmire-ii"
        return "quagmire-iii" if self.plain == self.cipher else "quagmire-iv"
    def label(self):
        return f"{self.kind()} {self.sign} pt={self.plain.label} ct={self.cipher.label}"

def all_tableaux(alphabets):
    return [Tab(p, c, s) for p in alphabets for c in alphabets for s in SIGNS]

def same_alpha_tableaux():
    """The 6 same-alphabet tableaux: standard/standard and KRYPTOS/KRYPTOS x 3 signs."""
    return [Tab(a, a, s) for a in (STD, KRY) for s in SIGNS]

def key_alphabets(t):
    if t.plain == t.cipher: return [("key=pt", t.plain)]
    return [("key=pt", t.plain), ("key=ct", t.cipher)]

def repo_keywords():
    src = open(REPO + "/src/eliminate.rs").read()
    block = src.split("pub const KEYWORDS: &[&str] = &[", 1)[1].split("];", 1)[0]
    return re.findall(r'"([A-Z]+)"', block)

def registered_alphabets():
    al = [STD]
    for kw in repo_keywords():
        a = KA(kw.lower(), kw)
        if a not in al:
            al.append(a)
    return al

def problem_pairs(ct=CT, anchors=ANCHORS):
    return [(p, L(anchors[p]), L(ct[p])) for p in sorted(anchors)]

# ---- periodic consistency (periodic_outcome semantics) ----
def periodic_outcome(offsets, period):
    """Return (checks, failures): within each residue class every key after the
    first must equal the first (repo convention, chance 1/26 per check)."""
    first = {}
    checks = fails = 0
    for pos, k in offsets:
        r = pos % period
        if r in first:
            checks += 1
            if k != first[r]: fails += 1
        else:
            first[r] = k
    return checks, fails

def best_fit_reproduced(offsets, period):
    """Max anchors a free periodic key can reproduce (sum of per-class modes)."""
    from collections import Counter
    cls = {}
    for pos, k in offsets:
        cls.setdefault(pos % period, Counter())[k] += 1
    return sum(c.most_common(1)[0][1] for c in cls.values())

def tableau_offsets(t, pairs):
    return [(pos, t.offset(p, c)) for pos, p, c in pairs]

# ---- transposition helpers (route_elimination.rs semantics) ----
def inverse(order):
    inv = [0] * len(order)
    for o, i in enumerate(order): inv[i] = o
    return inv
def compose(first, second):
    """Apply first, then second: output k takes input first[second[k]]."""
    return [first[k] for k in second]
def apply_perm(order, seq):
    """output j takes input order[j]."""
    return [seq[i] for i in order]

def grid_route(name, width, n):
    rows = -(-n // width)
    out = []
    def push(r, c):
        idx = r * width + c
        if idx < n: out.append(idx)
    if name == "columns-down":
        for c in range(width):
            for r in range(rows): push(r, c)
    elif name == "columns-up":
        for c in range(width):
            for r in reversed(range(rows)): push(r, c)
    elif name == "columns-down-rtl":
        for c in reversed(range(width)):
            for r in range(rows): push(r, c)
    elif name == "columns-up-rtl":
        for c in reversed(range(width)):
            for r in reversed(range(rows)): push(r, c)
    else:
        raise ValueError(name)
    assert len(out) == n
    return out

def routed_pairs(order, period_on_output, ct=CT, anchors=ANCHORS):
    inv = inverse(order)
    res = []
    for p in sorted(anchors):
        o = inv[p]
        kp = o if period_on_output else p
        res.append((kp, L(anchors[p]), L(ct[o])))
    return res

ORDERS = (("substitute-then-transpose", False), ("transpose-then-substitute", True))

# ---- chance ----
def binom_tail_ge(n, k, p=1/26):
    if k <= 0: return 1.0
    return sum(comb(n, i) * p**i * (1-p)**(n-i) for i in range(k, n+1))

def sha(s):
    return hashlib.sha256(s.encode()).hexdigest()

def synthetic_plaintext(seed=1, n=97, anchors=ANCHORS):
    import random
    rng = random.Random(seed)
    pt = [chr(65 + rng.randrange(26)) for _ in range(n)]
    for p, ch in anchors.items(): pt[p] = ch
    return "".join(pt)

def dump(path, obj):
    with open(path, "w") as f:
        json.dump(obj, f, indent=1, default=str)
