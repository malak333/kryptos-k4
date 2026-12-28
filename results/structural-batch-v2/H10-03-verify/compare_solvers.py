import sys
from vcore import *
def load(fns):
    r = {}
    for fn in fns:
        for l in open(fn):
            f = l.rstrip('\n').split('\t')
            if f[0] != 'K4': continue
            if f[4] == 'solvable': assert f[6] == 'Some(true)', l
            key = (f[1], groups(int(f[2]), int(f[3])))
            if key not in r or f[4] != 'undecided': r[key] = (f[4], int(f[2]), int(f[3]))
    return r
A = load(sys.argv[1].split(','))
B = load(sys.argv[2].split(','))
dis = []; onlyA = []; onlyB = []; both_und = []
for k in set(A) | set(B):
    a = A.get(k, ('missing',))[0]; b = B.get(k, ('missing',))[0]
    rep = (A.get(k) or B.get(k))[1:]
    if a in ('solvable','impossible') and b in ('solvable','impossible') and a != b: dis.append((k[0], rep, a, b))
    elif a == 'undecided' and b != 'undecided': onlyB.append((k[0], rep, b))
    elif b == 'undecided' and a != 'undecided': onlyA.append((k[0], rep, a))
    elif a == b == 'undecided': both_und.append((k[0], rep))
print('DISAGREEMENTS', dis)
print('decided only by first', sorted(onlyA))
print('decided only by second', sorted(onlyB))
print('undecided by both', sorted(both_und))
