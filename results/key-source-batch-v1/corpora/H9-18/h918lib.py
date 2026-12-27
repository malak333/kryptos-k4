"""H9-18 scorer library: route x running key.

Mirrors src/eliminate.rs (KeyedAlphabet::from_keyword, Sign, Tableau::offset,
all_tableaux, key_alphabets, scan_running_key) and src/route_elimination.rs
(grid_route, compose, inverse, routed_pairs: output j takes input order[j]).
"""
import hashlib, json, math
import numpy as np

CT = "OBKRUOXOGHULBSOLIFBBWFLRVQQPRNGKSSOTWTQSJQSSEKZZWATJKLUDIAWINFBNYPVTTMZFPKWGDKZXTJCDIGKUHUAUEKCAR"
N = 97
assert len(CT) == N
ANCHORS = {}
for start, word in ((21, "EASTNORTHEAST"), (63, "BERLINCLOCK")):
    for i, ch in enumerate(word):
        ANCHORS[start + i] = ch
APOS = sorted(ANCHORS)
assert len(APOS) == 24
CORPUS_DIR = "<corpus dir>/"
CORPORA = ["k1k3-plain", "k1k3-cipher", "tableau", "carter-v1",
           "k1k3-plain-reversed", "k1k3-cipher-reversed", "tableau-reversed", "carter-v1-reversed"]
FORWARD_SHA = {  # experiments/running-key/preregistration.md v1 and the 2026-12-27 addendum
    "k1k3-plain": "84d4ad42279e8899e5bebefd4adbd98608a2345c9a0ab0b5d148680849676813",
    "k1k3-cipher": "23e71c225898eb2776995eebd5a190221cd4c38b7f8a5c5db743845ada9bcf85",
    "tableau": "14fc954ea275107889ea1b188149bc5c3b8dda2ecbee40dd22dcff7ca3ab39cc",
    "carter-v1": "355086705f8d02be7f49efcb41f4652deaab74a3b438d8e3bf20e2fb6e0a6e9b",
}
PINNED_FILE_SHA = {  # file bytes as found in the pinned corpus dir (reversed files: letters only, no newline)
    "k1k3-plain-reversed": "181cc4e082351699099de513da8af2d6d11f51d8b14d19df0fe8b7136ff017af",
    "k1k3-cipher-reversed": "a2b2ad5617307dab49463d734b436ba9ddb647ea60a8085373ea496f852dd0c3",
    "tableau-reversed": "541cd561a5e8dcd94d54bcee65dccad62d46cbc0596b0012c51270e68364b641",
    "carter-v1-reversed": "fc5069aebbc7f50c3faa27db3c5187df097f0dccaf39cf28ab60f7e2a3ed52d2",
}
V1_REV_PREFIX = {"k1k3-plain": "72726c9d", "k1k3-cipher": "fc30f98c", "tableau": "bcb700ab", "carter-v1": "d022910a"}


def normalize_letters(b):
    """normalize_letters: ASCII alphabetic bytes, uppercased, as 0..25."""
    return np.array([(x & 0xDF) - 65 for x in b if (65 <= x <= 90) or (97 <= x <= 122)], dtype=np.int16)


def load_corpora():
    info, data = {}, {}
    for name in CORPORA:
        raw = open(CORPUS_DIR + name + ".txt", "rb").read()
        sha = hashlib.sha256(raw).hexdigest()
        letters = normalize_letters(raw)
        data[name] = letters
        info[name] = {"file_sha256": sha, "letters": int(len(letters))}
    for f in FORWARD_SHA:
        assert info[f]["file_sha256"] == FORWARD_SHA[f], f
        info[f]["sha_check"] = "matches v1 preregistration / addendum"
        r = f + "-reversed"
        assert info[r]["file_sha256"] == PINNED_FILE_SHA[r], r
        assert np.array_equal(data[r], data[f][::-1]), r
        rv_nl = hashlib.sha256(bytes((data[r] + 65).astype(np.uint8)) + b"\n").hexdigest()
        info[r]["sha_check"] = ("letters == reversed(forward letters); pinned file sha matches; "
                                f"letters+newline sha prefix {rv_nl[:8]} vs v1 prefix {V1_REV_PREFIX[f]}")
        info[r]["v1_prefix_match_with_newline"] = rv_nl[:8] == V1_REV_PREFIX[f]
    return data, info


class KA:
    def __init__(self, label, keyword=""):
        order = []
        for ch in [c for c in keyword.upper() if c.isalpha()] + [chr(65 + i) for i in range(26)]:
            v = ord(ch) - 65
            if v not in order:
                order.append(v)
        self.label, self.order = label, tuple(order)
        self.pos = [0] * 26
        for i, l in enumerate(order):
            self.pos[l] = i
        self.pos_np = np.array(self.pos, dtype=np.int16)

    def index(self, l): return self.pos[l]
    def letter(self, i): return self.order[i]
    def is_standard(self): return self.order == tuple(range(26))
    def __eq__(self, o): return self.order == o.order


STD = KA("standard", "")
KRY = KA("kryptos", "KRYPTOS")
assert "".join(chr(65 + l) for l in KRY.order) == "KRYPTOSABCDEFGHIJLMNQUVWXZ"
SIGNS = ("vigenere", "beaufort", "variant-beaufort")


def sign_key(s, p, c):
    return {"vigenere": (c - p), "beaufort": (c + p), "variant-beaufort": (p - c)}[s] % 26


def sign_plain(s, k, c):
    return {"vigenere": (c - k), "beaufort": (k - c), "variant-beaufort": (c + k)}[s] % 26


def sign_cipher(s, k, p):
    return {"vigenere": (p + k), "beaufort": (k - p), "variant-beaufort": (p - k)}[s] % 26


class Tab:
    def __init__(self, plain, cipher, sign):
        self.plain, self.cipher, self.sign = plain, cipher, sign

    def offset(self, p, c): return sign_key(self.sign, self.plain.index(p), self.cipher.index(c))
    def decrypt(self, k, c): return self.plain.letter(sign_plain(self.sign, k, self.cipher.index(c)))
    def encrypt(self, k, p): return self.cipher.letter(sign_cipher(self.sign, k, self.plain.index(p)))

    def kind(self):
        ps, cs = self.plain.is_standard(), self.cipher.is_standard()
        if ps and cs: return "standard"
        if not ps and cs: return "quagmire-i"
        if ps and not cs: return "quagmire-ii"
        return "quagmire-iii" if self.plain == self.cipher else "quagmire-iv"

    def label(self): return f"{self.kind()} {self.sign} pt={self.plain.label} ct={self.cipher.label}"


def configs18():
    """scan_running_key: all_tableaux([standard, kryptos]) x key_alphabets (key=pt, plus key=ct if alphabets differ)."""
    out = []
    for p in (STD, KRY):
        for c in (STD, KRY):
            for s in SIGNS:
                t = Tab(p, c, s)
                kas = [("key=pt", p)] if p == c else [("key=pt", p), ("key=ct", c)]
                for kl, ka in kas:
                    out.append((f"{t.label()} {kl}", t, ka))
    assert len(out) == 18
    return out


# ---------------- permutations ----------------
def inverse(order):
    inv = [0] * len(order)
    for o, i in enumerate(order):
        inv[i] = o
    return inv


def compose(first, second):
    return [first[k] for k in second]


def grid_route(name, width):
    rows = -(-N // width)
    order = []
    def push(r, c):
        i = r * width + c
        if i < N:
            order.append(i)
    if name == "columns-up":
        for c in range(width):
            for r in reversed(range(rows)): push(r, c)
    elif name == "columns-down-rtl":
        for c in reversed(range(width)):
            for r in range(rows): push(r, c)
    else:
        raise ValueError(name)
    assert sorted(order) == list(range(N))
    return order


LINES = ["ECDMRIPFEIMEHNLSSTTRTVDOHW?OBKR", "UOXOGHULBSOLIFBBWFLRVQQPRNGKSSO",
         "TWTQSJQSSEKZZWATJKLUDIAWINFBNYP", "VTTMZFPKWGDKZXTJCDIGKUHUAUEKCAR"]


def h915_routes():
    """Rebuild the H9-15 carved-layout routes exactly as results/.../H9-15/score_h9_15.py does."""
    assert "".join(LINES)[27:] == CT
    W, ROWS = 31, 4
    grid = {divmod(27 + i, W): i for i in range(N)}
    col_cells = lambda c: [r for r in range(ROWS) if (r, c) in grid]
    row_cells = lambda r: [c for c in range(W) if (r, c) in grid]
    o = {}
    o["a cols TtB LtR"] = [grid[(r, c)] for c in range(W) for r in col_cells(c)]
    o["b cols BtT LtR"] = [grid[(r, c)] for c in range(W) for r in reversed(col_cells(c))]
    o["c cols TtB RtL"] = [grid[(r, c)] for c in reversed(range(W)) for r in col_cells(c)]
    o["d cols BtT RtL"] = [grid[(r, c)] for c in reversed(range(W)) for r in reversed(col_cells(c))]
    o["e col serpentine"] = [grid[(r, c)] for c in range(W) for r in (col_cells(c) if c % 2 == 0 else list(reversed(col_cells(c))))]
    o["f lines RtL"] = [grid[(r, c)] for r in range(ROWS) for c in reversed(row_cells(r))]
    o["g lines reversed order"] = [grid[(r, c)] for r in reversed(range(ROWS)) for c in row_cells(r)]
    seen = {tuple(range(N)), tuple(reversed(range(N)))}
    routes = []
    for name, pi in o.items():
        inv = inverse(pi)
        for suf, v in (("", pi), (" inverse", inv), (" reversed", pi[::-1]), (" inverse reversed", inv[::-1])):
            if tuple(v) not in seen:
                seen.add(tuple(v)); routes.append(("H9-15 " + name + suf, v))
    return o, routes


def h918_permutations():
    perms = [("global reversal", list(reversed(range(N))))]
    base, r15 = h915_routes()
    perms += r15
    for rotation, name in (("rotate-cw", "columns-up"), ("rotate-ccw", "columns-down-rtl")):
        for w1, w2 in ((24, 8), (8, 24)):
            order = compose(grid_route(name, w1), grid_route(name, w2))
            perms.append((f"double-{rotation} widths={w1},{w2}", order))
            perms.append((f"double-{rotation} widths={w1},{w2} inverse", inverse(order)))
    seen, out, dups = {tuple(range(N))}, [], []
    for lab, p in perms:
        assert sorted(p) == list(range(N))
        if tuple(p) in seen:
            dups.append(lab); continue
        seen.add(tuple(p)); out.append((lab, p))
    return base, out, dups


ORDERS = (("substitute-then-transpose", False), ("transpose-then-substitute", True))


def routed_pairs(order, on_output, ct=CT, anchors=ANCHORS):
    """(key_position, plain, cipher) per anchor, as route_elimination.rs routed_pairs."""
    inv = inverse(order)
    out = []
    for p in sorted(anchors):
        o = inv[p]
        out.append((o if on_output else p, ord(anchors[p]) - 65, ord(ct[o]) - 65))
    return out


# ---------------- scanning ----------------
def eq_tables(letters):
    """For each key alphabet label, a 26 x len uint8 table E[v][x] = (KA.index(letter[x]) == v)."""
    out = {}
    for ka in (STD, KRY):
        idx = ka.pos_np[letters]
        out[ka.label] = np.stack([(idx == v) for v in range(26)]).astype(np.uint8)
    return out


def scan(eq, pairs, cfgs, n_off):
    """Return dict label -> uint8 scores over offsets 0..n_off-1."""
    res = {}
    for lab, t, ka in cfgs:
        E = eq[ka.label]
        acc = np.zeros(n_off, dtype=np.uint8)
        for kp, p, c in pairs:
            k = t.offset(p, c)
            acc += E[k, kp:kp + n_off]
        res[lab] = acc
    return res


def binom_tail(n, k, p=1 / 26):
    return sum(math.comb(n, i) * p ** i * (1 - p) ** (n - i) for i in range(k, n + 1))


def decrypt_full(order, on_output, t, ka, corpus, off, ct=CT):
    """Full 97-letter decryption for a configuration (key index t = corpus[off + t])."""
    key = [ka.index(int(corpus[off + i])) for i in range(N)]
    inv = inverse(order)
    pt = [None] * N
    if not on_output:  # ct[j] = sub[order[j]], sub[i] = E(pt[i], key[i])
        for i in range(N):
            pt[i] = t.decrypt(key[i], ord(ct[inv[i]]) - 65)
    else:  # tr[j] = pt[order[j]], ct[j] = E(tr[j], key[j])
        for j in range(N):
            pt[order[j]] = t.decrypt(key[j], ord(ct[j]) - 65)
    return "".join(chr(65 + x) for x in pt)


def encrypt_full(order, on_output, t, ka, corpus, off, pt):
    key = [ka.index(int(corpus[off + i])) for i in range(N)]
    P = [ord(ch) - 65 for ch in pt]
    if not on_output:
        sub = [t.encrypt(key[i], P[i]) for i in range(N)]
        ct = [sub[order[j]] for j in range(N)]
    else:
        ct = [t.encrypt(key[j], P[order[j]]) for j in range(N)]
    return "".join(chr(65 + x) for x in ct)
