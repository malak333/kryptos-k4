"""Cell-by-cell comparison of my verdicts with the analyst's result.json."""
import json
from vcore import *
A = json.load(open('../H10-03/result.json'))
mine_abc = json.load(open('vabc.json'))
mine_d = json.load(open('d_cells.json'))
def analyst(fam):
    d = A[fam]; out = {}
    for p, v in d.items():
        for verdict, shifts in v.items():
            for s in shifts: out[(int(p), s)] = verdict
    return out
def mine_from_shifts(key):
    sol = mine_abc[key]
    return {(p, s): ('solvable' if s in sol[str(p)] else 'impossible') for (p, s) in CELLS}
pairs = [
 ('family_b_general_periodic', mine_from_shifts('b_solvable_shifts')),
 ('family_quagmire-i_vigenere-or-variant', mine_from_shifts('cI_0_solvable_shifts')),
 ('family_quagmire-i_beaufort', mine_from_shifts('cI_0_solvable_shifts')),
 ('family_quagmire-ii_vigenere-or-variant', mine_from_shifts('cII_0_solvable_shifts')),
 ('family_quagmire-ii_beaufort', mine_from_shifts('cII_0_solvable_shifts')),
 ('family_quagmire-iii_vigenere-or-variant', {tuple(map(int,k.split(','))): v for k, v in mine_d['III-V'].items()}),
 ('family_quagmire-iii_beaufort', {tuple(map(int,k.split(','))): v for k, v in mine_d['III-B'].items()}),
 ('family_quagmire-iv_vigenere-or-variant', {tuple(map(int,k.split(','))): v for k, v in mine_d['IV-V'].items()}),
 ('family_quagmire-iv_beaufort', {tuple(map(int,k.split(','))): v for k, v in mine_d['IV-B'].items()}),
]
for fam, mine in pairs:
    an = analyst(fam)
    missing = [c for c in CELLS if c not in an]
    dis = [(c, an[c], mine[c]) for c in CELLS if c in an and an[c] != mine[c]]
    hard = [d for d in dis if 'undecided' not in d[1:]]
    print(fam, 'cells', len(an), 'missing', missing, 'differences', dis)
# (a)
fa = A['family_a_registered_tableaux']
an_a = {}
for p, rows in fa.items():
    for row in rows: an_a[(int(p), row['shift'])] = row['fitting']
mine_a = {tuple(map(int, k.strip('()').split(','))) if False else None: None}
my = {}
for p, v in mine_abc['a_fits_by_cell'].items():
    for s, n in v.items(): my[(int(p), int(s))] = n
print('(a) analyst fits', sorted(an_a.items()) == sorted(my.items()), len(an_a), len(my))
if sorted(an_a.items()) != sorted(my.items()): print(sorted(an_a.items())); print(sorted(my.items()))
