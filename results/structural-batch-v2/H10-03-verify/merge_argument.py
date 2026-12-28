"""Exact necessary condition for any fixed-alphabet tableau (Quagmire I-IV, either sign):
the key is determined by any one (p, c) pair, so two columns that share a pair p->c have
the same key and the same substitution. Merge such columns (to a fixpoint) and require each
merged column to be a partial bijection. Reports the cells this alone rules out."""
import json
from vcore import *
anc = anchors()
def merged_ok(p, s):
    cols = [set((anc[j][1], anc[j][2]) for j in g) for g in all_groups(p, s)]
    changed = True
    while changed:
        changed = False
        for i in range(len(cols)):
            for j in range(i + 1, len(cols)):
                if cols[i] & cols[j]:
                    cols[i] |= cols[j]; del cols[j]; changed = True; break
            if changed: break
    for c in cols:
        ps = {}; cs = {}
        for a, b in c:
            if ps.setdefault(a, b) != b or cs.setdefault(b, a) != a: return False
    return True
d = json.load(open('d_cells.json'))
b = json.load(open('vabc.json'))['b_solvable_shifts']
ruled = [(p, s) for (p, s) in CELLS if not merged_ok(p, s)]
ruled_beyond_b = [(p, s) for (p, s) in ruled if s in b[str(p)]]
print('cells ruled out by merge argument:', len(ruled), ' of which (b)-solvable:', len(ruled_beyond_b))
print('  ', ruled_beyond_b)
print('consistency: every merge-ruled cell is QIV-impossible:', all(d['IV-V'][f'{p},{s}'] == 'impossible' for p, s in ruled))
print('s = -36 mod p cells ruled out:', all(not merged_ok(p, (-36) % p) for p in range(1, 27)))
