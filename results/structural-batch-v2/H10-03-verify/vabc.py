"""Independent verifier for H10-03 families (a), (b), (c), plus planted controls and
the ciphertext-shuffle null. Written from the preregistration only.

Usage: python3 vabc.py [nnull]   (default 200)
Writes vabc.json next to this script.
"""
import json, os, random, sys
import numpy as np
from vcore import *

HERE = os.path.dirname(os.path.abspath(__file__))
ALPHS = registered_alphabets()
assert len(ALPHS) == 37
APOS = np.array([posmap(a) for a in ALPHS])  # (37,26)
STD = list(range(26))

# ---------------------------------------------------------------- (a)
def tableau_keys(anc):
    """(4107,24) array of implied key per tableau (plain alph, cipher alph, sign)."""
    p = np.array([x[1] for x in anc]); c = np.array([x[2] for x in anc])
    A = APOS[:, p]  # (37,24)
    B = APOS[:, c]
    out = np.empty((37, 37, 3, 24), dtype=np.int16)
    out[:, :, 0, :] = (B[None, :, :] - A[:, None, :]) % 26
    out[:, :, 1, :] = (B[None, :, :] + A[:, None, :]) % 26
    out[:, :, 2, :] = (A[:, None, :] - B[None, :, :]) % 26
    return out.reshape(-1, 24)

def fit_a(K, g):
    ok = np.ones(K.shape[0], dtype=bool)
    for grp in g:
        base = K[:, grp[0]]
        for j in grp[1:]:
            ok &= K[:, j] == base
    return ok

# ---------------------------------------------------------------- (b)
def fit_b(anc, g):
    for grp in g:
        f, inv = {}, {}
        for j in grp:
            _, pl, cl = anc[j]
            if f.setdefault(pl, cl) != cl or inv.setdefault(cl, pl) != pl:
                return False
    return True

# ---------------------------------------------------------------- (c)
def uf_solve(eqs, nletters=26):
    """eqs: list of (letter, col, d) meaning X[letter] - Y[col] = d (mod 26).
    Returns (consistent_without_injectivity, exact_solvable)."""
    # Weighted union-find without path compression (sizes are tiny).
    par = {}
    off = {}
    def root(x):
        o = 0
        while par.setdefault(x, x) != x:
            o = (o + off[x]) % 26
            x = par[x]
        return x, o  # value(orig) = value(x) + o
    for (l, col, d) in eqs:
        a = ('L', l); b = ('C', col)
        off.setdefault(a, 0); off.setdefault(b, 0)
        ra, oa = root(a); rb, ob = root(b)
        # X - Y = d ; X = Ra + oa, Y = Rb + ob
        if ra == rb:
            if (oa - ob - d) % 26 != 0:
                return False, False
        else:
            # attach ra under rb: value(ra) = value(rb) + t; X = Rb + t + oa; need Rb+t+oa - Rb - ob = d
            par[ra] = rb
            off[ra] = (d + ob - oa) % 26
    # components of letters with relative offsets
    comps = {}
    for node in list(par.keys()):
        if node[0] == 'L':
            r, o = root(node)
            comps.setdefault(r, []).append(o)
    sets = []
    for r, offs in comps.items():
        if len(set(offs)) != len(offs):
            return False, False  # collision inside a component
        sets.append(sorted(offs))
    # exact completion: place components disjointly
    sets.sort(key=len, reverse=True)
    big = [s for s in sets if len(s) >= 2]
    nsingle = len(sets) - len(big)
    total = sum(len(s) for s in sets)
    if total > 26:
        return True, False
    masks = []
    for s in big:
        masks.append([sum(1 << ((x + t) % 26) for x in s) for t in range(26)])
    def place(i, used):
        if i == len(big):
            return True
        rng = [0] if i == 0 else range(26)
        for t in rng:
            m = masks[i][t]
            if m & used == 0 and place(i + 1, used | m):
                return True
        return False
    return True, place(0, 0)

def quag_eqs(kind, sign, anc, p, s):
    eqs = []
    for idx, (i, pl, cl) in enumerate(anc):
        col = column(i, p, s)
        if kind == 'I':
            # unknown A(pl); B = standard
            Sb = cl
            if sign == 0:   # k = Sb - A -> A + k = Sb -> A - (-k) = Sb
                eqs.append((pl, col, Sb % 26))
            elif sign == 1:  # k = Sb + A -> A - k = -Sb
                eqs.append((pl, col, (-Sb) % 26))
            else:            # k = A - Sb -> A - k = Sb
                eqs.append((pl, col, Sb % 26))
        else:
            Sa = pl
            if sign == 0:   # k = B - Sa -> B - k = Sa
                eqs.append((cl, col, Sa % 26))
            elif sign == 1:  # k = B + Sa -> B - k = -Sa
                eqs.append((cl, col, (-Sa) % 26))
            else:            # k = Sa - B -> B + k = Sa -> B - (-k) = Sa
                eqs.append((cl, col, Sa % 26))
    return eqs

def fit_c(kind, sign, anc, p, s):
    return uf_solve(quag_eqs(kind, sign, anc, p, s))

# ---------------------------------------------------------------- scoring
def score(ct):
    anc = anchors(ct)
    K = tableau_keys(anc)
    res = {}
    cache = {}
    for (p, s) in CELLS:
        g = groups(p, s)
        if g not in cache:
            fa = fit_a(K, g)
            entry = {
                'a_fits': int(fa.sum()),
                'a_fit_idx': [int(x) for x in np.nonzero(fa)[0]] if fa.sum() < 60 else None,
                'b': fit_b(anc, g),
            }
            for kind in ('I', 'II'):
                for sign in (0, 1, 2):
                    uf, ex = fit_c(kind, sign, anc, p, s)
                    entry[f'c{kind}_{sign}_uf'] = uf
                    entry[f'c{kind}_{sign}'] = ex
            cache[g] = entry
        res[(p, s)] = cache[g]
    return res

def summarize(res):
    nv = [c for c in CELLS if checks(*c) > 0]
    out = {
        'a_total_fits_nonvacuous': sum(res[c]['a_fits'] for c in nv),
        'b_solvable_nonvacuous': sum(res[c]['b'] for c in nv),
    }
    for kind in ('I', 'II'):
        out[f'c{kind}_solvable_nonvacuous'] = sum(res[c][f'c{kind}_0'] for c in nv)
        out[f'c{kind}_uf_not_exact'] = sum(res[c][f'c{kind}_0_uf'] and not res[c][f'c{kind}_0'] for c in CELLS)
    return out

def per_period(res, key):
    d = {}
    for p in range(1, 27):
        d[p] = [s for s in range(p) if res[(p, s)][key]]
    return d

if __name__ == '__main__':
    nnull = int(sys.argv[1]) if len(sys.argv) > 1 else 200
    res = score(CT)
    nv = [c for c in CELLS if checks(*c) > 0]
    print('cells', len(CELLS), 'nonvacuous', len(nv), 'vacuous', [c for c in CELLS if checks(*c) == 0])
    print('distinct partitions', len({groups(*c) for c in CELLS}))
    report = {'summary': summarize(res)}
    print(report['summary'])
    # sign identity for QI/QII
    for kind in ('I', 'II'):
        same = all(res[c][f'c{kind}_0'] == res[c][f'c{kind}_1'] == res[c][f'c{kind}_2'] for c in CELLS)
        print('Q', kind, 'signs identical:', same)
        report[f'c{kind}_signs_identical'] = same
    for key in ('b', 'cI_0', 'cII_0'):
        pp = per_period(res, key)
        report[f'{key}_solvable_shifts'] = pp
        print(key, 'impossible-at-every-shift periods:', [p for p in pp if not pp[p]])
        print(key, {p: v for p, v in pp.items() if v})
    # (a) by period
    afit = {p: {s: res[(p, s)]['a_fits'] for s in range(p) if res[(p, s)]['a_fits']} for p in range(1, 27)}
    report['a_fits_by_cell'] = {str(p): v for p, v in afit.items() if v}
    print('(a) first period with any nonvacuous fit:',
          min([p for (p, s) in nv if res[(p, s)]['a_fits']] or [None]))
    for p in range(1, 27):
        for s in range(p):
            if res[(p, s)]['a_fits']:
                print('  a', p, s, 'checks', checks(p, s), 'fits', res[(p, s)]['a_fits'])
    # standard / Kryptos alphabet (index 0 and 1) tableaux, homogeneous pairs
    kidx = 1  # KRYPTOS
    std_kry = []
    for ai in (0, kidx):
        for sign in range(3):
            std_kry.append((ai * 37 + ai) * 3 + sign)
    sk = []
    for c in CELLS:
        idxs = res[c]['a_fit_idx']
        if idxs is None:
            sk.append(c)  # many fits: check directly below
        elif any(t in idxs for t in std_kry):
            sk.append(c)
    report['std_kryptos_fit_cells'] = sk
    print('std/Kryptos homogeneous tableaux fit cells:', sk, 'checks', [checks(*c) for c in sk])
    # null
    stats = []
    letters = list(CT)
    for seed in range(1, nnull + 1):
        rng = np.random.default_rng(seed)
        perm = rng.permutation(97)
        ct = ''.join(letters[j] for j in perm)
        stats.append(summarize(score(ct)))
    report['null'] = stats
    k4 = report['summary']
    for key in ('a_total_fits_nonvacuous', 'b_solvable_nonvacuous', 'cI_solvable_nonvacuous', 'cII_solvable_nonvacuous'):
        arr = np.array([s[key] for s in stats])
        ge = int((arr >= k4[key]).sum())
        print(key, 'K4', k4[key], 'null mean %.1f sd %.1f' % (arr.mean(), arr.std(ddof=1)), 'n>=K4', ge, 'p=%.3f' % (ge / len(arr)),
              'p(+1)=%.3f' % ((ge + 1) / (len(arr) + 1)))
    for kind in ('I', 'II'):
        print('null uf-pass but exact-fail cells', kind, sum(s[f'c{kind}_uf_not_exact'] for s in stats))
    with open(os.path.join(HERE, 'vabc.json'), 'w') as f:
        json.dump(report, f, indent=1, default=str)
