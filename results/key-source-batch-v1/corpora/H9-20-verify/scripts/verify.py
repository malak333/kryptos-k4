"""Independent re-implementation of H9-20 (German key-language test).

Written from the classical definitions, not from the scorer's replica.
Encryption is implemented forward; key recovery is by brute-force inversion
of that encryption (no algebraic key formula), so a sign or alphabet-role bug
in a formula cannot be shared with the scanner.
"""
import json, math, random, re, sys, hashlib
import numpy as np

REPO = '.'
CORPUS = sys.argv[1]
OUT = sys.argv[2]

K4 = "OBKRUOXOGHULBSOLIFBBWFLRVQQPRNGKSSOTWTQSJQSSEKZZWATJKLUDIAWINFBNYPVTTMZFPKWGDKZXTJCDIGKUHUAUEKCAR"
assert len(K4) == 97
# 1-based anchors from the task statement
ANCH = [(22, "EASTNORTHEAST"), (64, "BERLINCLOCK")]
POS = []
for start1, word in ANCH:
    for i, ch in enumerate(word):
        POS.append((start1 - 1 + i, ch))
RUNS = [[p for p, _ in POS if p < 50], [p for p, _ in POS if p >= 50]]
assert [len(r) for r in RUNS] == [13, 11]
SPAN = POS[-1][0] + 1

# keyword list parsed from the repo source (the registered set)
src = open(f'{REPO}/src/eliminate.rs').read()
block = src[src.index('pub const KEYWORDS'):]
block = block[:block.index('];')]
KEYWORDS = re.findall(r'"([A-Z]+)"', block)

def keyed(word):
    seen = []
    for ch in word + "ABCDEFGHIJKLMNOPQRSTUVWXYZ":
        if ch not in seen:
            seen.append(ch)
    return ''.join(seen)

ALPHS = [("standard", keyed(""))]
for w in KEYWORDS:
    a = keyed(w)
    if a not in [x[1] for x in ALPHS]:
        ALPHS.append((w.lower(), a))
STD = ALPHS[0][1]

def enc(P, K, pa, ca, ka, sign):
    p, k = pa.index(P), ka.index(K)
    if sign == 'vigenere':
        c = p + k
    elif sign == 'beaufort':
        c = k - p
    else:  # variant-beaufort: c = p - k
        c = p - k
    return ca[c % 26]

def implied_key(P, C, pa, ca, ka, sign):
    hits = [K for K in STD if enc(P, K, pa, ca, ka, sign) == C]
    assert len(hits) == 1
    return hits[0]

def kind(pa, ca):
    ps, cs = pa == STD, ca == STD
    if ps and cs: return 'standard'
    if not ps and cs: return 'quagmire-i'
    if ps and not cs: return 'quagmire-ii'
    return 'quagmire-iii' if pa == ca else 'quagmire-iv'

SIGNS = ['vigenere', 'beaufort', 'variant-beaufort']

def configs(extra=False):
    """Registered: key alphabet = pt, plus ct when different.
    extra: also standard key alphabet, and all 26 rotations of the key index."""
    out = []
    for pn, pa in ALPHS:
        for cn, ca in ALPHS:
            for s in SIGNS:
                kas = [('pt', pa)] + ([('ct', ca)] if pa != ca else [])
                if extra and pa != STD and ca != STD:
                    kas.append(('std', STD))
                for kl, ka in kas:
                    shifts = range(26) if extra else [0]
                    for sh in shifts:
                        kar = ka[sh:] + ka[:sh]
                        lab = f"{kind(pa, ca)} {s} pt={pn} ct={cn} key={kl}"
                        if extra:
                            lab += f" shift={sh}"
                        out.append((lab, pa, ca, kar, s))
    return out

# ---- corpus and model ----
raw = open(CORPUS).read()
L = [ord(c) - 65 for c in raw if 'A' <= c <= 'Z']
assert len(L) == len(raw.strip())
half = len(L) // 2
train, held = np.array(L[:half]), np.array(L[half:])
cnt = np.zeros(26 ** 3)
np.add.at(cnt, train[:-2] * 676 + train[1:-1] * 26 + train[2:], 1)
LP = np.log((cnt + 0.5) / (cnt.sum() + 0.5 * 26 ** 3))

def score_runs(runs):
    s, n = 0.0, 0
    for r in runs:
        for i in range(len(r) - 2):
            s += LP[r[i] * 676 + r[i + 1] * 26 + r[i + 2]]
            n += 1
    return s / n

# held-out windows, vectorized
nwin = len(held) + 1 - SPAN
tri_idx = []
for r in RUNS:
    for i in range(len(r) - 2):
        tri_idx.append((r[i], r[i + 1], r[i + 2]))
W = np.zeros(nwin)
for a, b, c in tri_idx:
    W += LP[held[a:a + nwin] * 676 + held[b:b + nwin] * 26 + held[c:c + nwin]]
W /= len(tri_idx)
Ws = np.sort(W)
q = 0.001
thr = Ws[int(math.floor((nwin - 1) * q + 0.5))]
pass_heldout = float((W >= thr).mean())

# uniform pass rate, my own RNG (not seed-matched to the CLI)
rng = np.random.default_rng(20261227)
NU = 4_000_000
passed = 0
for chunk in range(NU // 500_000):
    R = rng.integers(0, 26, size=(500_000, 24))
    sc = np.zeros(500_000)
    k = 0
    cols = list(range(13)), list(range(13, 24))
    for cl in cols:
        for i in range(len(cl) - 2):
            sc += LP[R[:, cl[i]] * 676 + R[:, cl[i + 1]] * 26 + R[:, cl[i + 2]]]
    sc /= 20
    passed += int((sc >= thr).sum())
r_u = passed / NU

def enc_idx(P, k, pa, ca, sign):
    """encrypt with key INDEX k (position of the key letter in its key alphabet)"""
    p = pa.index(P)
    c = {'vigenere': p + k, 'beaufort': k - p, 'variant-beaufort': p - k}[sign]
    return ca[c % 26]

_k0 = {}
def key_indices(ct, pa, ca, s):
    ck = (ct, pa, ca, s)
    if ck not in _k0:
        P = dict(POS)
        out = []
        for p, _ in POS:
            hits = [k for k in range(26) if enc_idx(P[p], k, pa, ca, s) == ct[p]]
            assert len(hits) == 1
            out.append(hits[0])
        _k0.clear(); _k0[ck] = out
    return _k0[ck]

def scan(ct, cfgs):
    res = []
    for lab, pa, ca, ka, s in cfgs:
        k0 = key_indices(ct, pa, ca, s)
        letters = [ka[k] for k in k0]          # key letter = the key alphabet's letter at that index
        frags = [''.join(letters[:13]), ''.join(letters[13:])]
        sc = score_runs([[ord(x) - 65 for x in f] for f in frags])
        res.append((lab, frags, sc))
    return res

def quant(x):
    return float(np.searchsorted(Ws, x, side='right') / nwin)

# ---- 1. control: plant true keys with my own encryption ----
cfg = configs()
print('alphabets', len(ALPHS), 'configs', len(cfg))
rnd = random.Random(97)
ctrl = []
NPLANT = int(sys.argv[3]) if len(sys.argv) > 3 else 60
for t in range(NPLANT):
    lab, pa, ca, ka, s = rnd.choice(cfg)
    off = rnd.randrange(0, nwin - 97 + SPAN) if False else rnd.randrange(0, len(held) - 97)
    key = ''.join(chr(65 + x) for x in held[off:off + 97])
    pt = [chr(65 + rnd.randrange(26)) for _ in range(97)]
    for p, ch in POS:
        pt[p] = ch
    ct = ''.join(enc(pt[i], key[i], pa, ca, ka, s) for i in range(97))
    res = scan(ct, cfg)
    mine = [r for r in res if r[0] == lab][0]
    want = [''.join(key[p] for p in r) for r in RUNS]
    rank = 1 + sum(1 for r in res if r[2] > mine[2])
    ctrl.append(dict(label=lab, offset_heldout=off, ct=ct, key_window=key, recovered=mine[1] == want,
                     score=mine[2], compatible=bool(mine[2] >= thr), rank=rank,
                     n_compatible_total=sum(1 for r in res if r[2] >= thr)))
n_rec = sum(c['recovered'] for c in ctrl)
n_cmp = sum(c['compatible'] for c in ctrl)
print('control recovered', n_rec, '/', NPLANT, 'compatible', n_cmp)

# ---- 2. K4, registered configurations ----
res = scan(K4, cfg)
res.sort(key=lambda r: -r[2])
compat = [r for r in res if r[2] >= thr]
best = res[0]

# ---- 3. compare to the CLI's full listing ----
cli = json.load(open('results/key-source-batch-v1/corpora/H9-20/cli-all-configs.json'))
cmap = {h['tableau']: h for h in cli['top']}
mmap = {r[0]: r for r in res}
same_labels = set(cmap) == set(mmap)
maxdiff = max(abs(cmap[k]['score'] - mmap[k][2]) for k in mmap) if same_labels else None
frag_mismatch = sum(1 for k in mmap if same_labels and cmap[k]['key_fragments'] != mmap[k][1])

# ---- 4. supplementary (not registered): key=std and 26 key-index rotations ----
cfgx = configs(extra=True)
resx = scan(K4, cfgx)
resx.sort(key=lambda r: -r[2])
compx = [r for r in resx if r[2] >= thr]

out = dict(
    corpus_sha256=hashlib.sha256(raw.encode()).hexdigest(), letters=len(L), training=half,
    heldout_windows=nwin, threshold=float(thr), heldout_pass=pass_heldout,
    german_median=float(Ws[int(math.floor((nwin - 1) * 0.5 + 0.5))]),
    uniform_samples=NU, uniform_pass=passed, r_u=r_u,
    configs=len(cfg), compatible=len(compat), expected=len(cfg) * r_u,
    best=dict(label=best[0], fragments=best[1], score=best[2], quantile=quant(best[2])),
    top10=[dict(label=r[0], fragments=r[1], score=r[2], quantile=quant(r[2])) for r in res[:10]],
    cli_compare=dict(threshold_cli=cli['threshold'], same_label_set=same_labels, max_score_diff=maxdiff,
                     fragment_mismatches=frag_mismatch, cli_compatible=cli['compatible']),
    control=dict(n=NPLANT, recovered=n_rec, compatible=n_cmp, trials=ctrl),
    supplementary=dict(configs=len(cfgx), compatible=len(compx), expected=len(cfgx) * r_u,
                       best=[dict(label=r[0], fragments=r[1], score=r[2], quantile=quant(r[2])) for r in resx[:15]],
                       compatible_list=[dict(label=r[0], fragments=r[1], score=r[2]) for r in compx]),
)
json.dump(out, open(OUT, 'w'), indent=1)
print(json.dumps({k: v for k, v in out.items() if k not in ('control', 'supplementary', 'top10')}, indent=1))
print('supp configs', len(cfgx), 'compatible', len(compx), 'expected', len(cfgx) * r_u)
for r in resx[:10]:
    print(r[0], r[1], round(r[2], 4), quant(r[2]))
