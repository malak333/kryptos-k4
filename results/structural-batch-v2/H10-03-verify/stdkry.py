"""Which (p,s) cells admit a standard or KRYPTOS-alphabet Vigenere/Beaufort/variant tableau?"""
from vabc import *
anc = anchors(CT)
K = tableau_keys(anc)
names = ['std', 'kryptos']
assert ALPHS[1] == keyed('KRYPTOS')
for label, pairs in (('homogeneous', [(0,0),(1,1)]), ('all four pairs', [(0,0),(0,1),(1,0),(1,1)])):
    idx = [(a*37+b)*3+sg for a,b in pairs for sg in range(3)]
    hits = []
    for (p,s) in CELLS:
        fa = fit_a(K[idx], groups(p,s))
        if fa.any():
            hits.append(((p,s), checks(p,s), [ (names[pairs[j//3][0]], names[pairs[j//3][1]], ['vig','beau','var'][j%3]) for j in np.nonzero(fa)[0]] if checks(p,s)>0 else 'all'))
    print(label)
    for h in hits: print('  ', h)
