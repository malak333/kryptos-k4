"""Column-local impossibility for Quagmire III Beaufort: find a single key column in which
no key k and no injective M satisfy M(c) + M(p) = k for every anchor of that column.
Brute force (independent of both Rust solvers)."""
import sys
from vcore import *

def column_feasible(eqs):
    letters = sorted({x for e in eqs for x in e})
    for k in range(26):
        M = {}
        used = set()
        def bt(i):
            # propagate: all eqs with one side known force the other
            if i == len(letters):
                return all((M[c] + M[p]) % 26 == k for c, p in eqs)
            L = letters[i]
            if L in M: return bt(i + 1)
            for v in range(26):
                if v in used: continue
                M[L] = v; used.add(v)
                forced = []
                ok = True
                stack = [L]
                while stack and ok:
                    x = stack.pop()
                    for c, p in eqs:
                        for a, b in ((c, p), (p, c)):
                            if a == x:
                                need = (k - M[a]) % 26
                                if b in M:
                                    if M[b] != need: ok = False
                                elif need in used: ok = False
                                else:
                                    M[b] = need; used.add(need); forced.append(b); stack.append(b)
                if ok and bt(i + 1): return True
                for b in forced: used.discard(M[b]); del M[b]
                used.discard(v); del M[L]
            return False
        if bt(0): return True
    return False

def explain(p, s):
    anc = anchors()
    out = []
    for g in all_groups(p, s):
        if len(g) < 2: continue
        eqs = [(chr(65 + anc[j][2]), chr(65 + anc[j][1])) for j in g]
        if not column_feasible(eqs):
            out.append(([POS[j] for j in g], ' '.join(f'{p_}->{c}' for c, p_ in eqs)))
    return out

if __name__ == '__main__':
    for (p, s) in [(13, 1), (16, 0), (17, 3), (18, 6), (19, 9), (24, 0), (13, 6)]:
        print((p, s), explain(p, s))
