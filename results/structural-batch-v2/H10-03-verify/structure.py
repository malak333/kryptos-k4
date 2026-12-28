"""Structural checks: partition classes, delta alignments, the QIII-V witness."""
from vcore import *
cls = {}
for c in CELLS: cls.setdefault(groups(*c), []).append(c)
print('distinct partitions', len(cls))
def cls_of(c): return cls[groups(*c)]
print('class of (19,0):', cls_of((19,0)))
print('class of (24,0):', cls_of((24,0)))
print('class of (16,0):', cls_of((16,0)))
print('class of (12,7):', cls_of((12,7)))
# delta for p>=23
for p in range(23,27):
    for s in range(p):
        g = groups(p,s)
        deltas = {POS[b]-63 - 0 for b in []}
        ds = set()
        for grp in g:
            assert len(grp)==2 and grp[0]<13<=grp[1]
            ds.add(grp[0] - (grp[1]-13))
        assert len(ds) <= 1
# delta=1 alignment shift
print('delta=1 shifts', {p:(-41)%p for p in range(12,23)})
# QIII-V witness
alph = "EFTSYVCRALPMKOGHDJUZIQWXBN"
M = {ch:i for i,ch in enumerate(alph)}
p,s = 12,7
keys = {}
ok = 0
for (i,pl,cl) in anchors():
    k = (M[chr(65+cl)] - M[chr(65+pl)]) % 26
    col = column(i,p,s)
    if keys.setdefault(col,k)==k: ok+=1
print('witness consistent anchors', ok, '/24, keys', keys)
# full re-encryption with those keys of the anchor plaintext
inv = {i:ch for ch,i in M.items()}
re = ''.join(inv[(M[chr(65+pl)] + keys[column(i,p,s)])%26] for (i,pl,cl) in anchors())
print('re-encrypted', re, 'ct', ''.join(chr(65+cl) for (_,_,cl) in anchors()), re == ''.join(chr(65+cl) for (_,_,cl) in anchors()))
print('self-encryptions:', [(i, chr(65+pl)) for (i,pl,cl) in anchors() if pl==cl])
