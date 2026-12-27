"""H9-09 reference (Python): trifid equalities, union-find, DFS solver, forward encipher/decipher."""
import sys
CT = "OBKRUOXOGHULBSOLIFBBWFLRVQQPRNGKSSOTWTQSJQSSEKZZWATJKLUDIAWINFBNYPVTTMZFPKWGDKZXTJCDIGKUHUAUEKCAR"
ANCH = {}
for s, w in ((21, "EASTNORTHEAST"), (63, "BERLINCLOCK")):
    for i, ch in enumerate(w): ANCH[s + i] = ch
N = 97
def sym(ch): return 26 if ch == '+' else ord(ch) - 65
CELLS = [(c // 9, (c // 3) % 3, c % 3) for c in range(27)]

def equalities(ct, anch, p):
    eqs = []
    for q, ch in anch.items():
        s = (q // p) * p; Lb = min(p, len(ct) - s); i = q - s
        for u in range(3):
            t = u * Lb + i
            eqs.append((3 * sym(ch) + u, 3 * sym(ct[s + t // 3]) + t % 3))
    return eqs

def classes(eqs):
    par = list(range(81))
    def f(x):
        while par[x] != x: par[x] = par[par[x]]; x = par[x]
        return x
    for a, b in eqs: par[f(a)] = f(b)
    return [f(x) for x in range(81)]

def solve(cls, nodes_limit=None):
    """Return (sat, cube dict sym->cell or None, nodes). DFS over constrained symbols, MRV."""
    size = {}
    for c in cls: size[c] = size.get(c, 0) + 1
    cons = [s for s in range(27) if any(size[cls[3*s+u]] > 1 for u in range(3))]
    val = {}; used = [False]*27; place = {}; nodes = [0]
    def feas(s):
        out = []
        for c, tr in enumerate(CELLS):
            if used[c]: continue
            ok = True; tmp = {}
            for u in range(3):
                k = cls[3*s+u]; v = val.get(k, tmp.get(k))
                if v is None: tmp[k] = tr[u]
                elif v != tr[u]: ok = False; break
            if ok: out.append(c)
        return out
    def dfs():
        nodes[0] += 1
        rest = [s for s in cons if s not in place]
        if not rest: return True
        best = None
        for s in rest:
            f = feas(s)
            if best is None or len(f) < len(best[1]): best = (s, f)
            if not f: return False
        s, f = best
        for c in f:
            new = []
            for u in range(3):
                k = cls[3*s+u]
                if k not in val: val[k] = CELLS[c][u]; new.append(k)
            used[c] = True; place[s] = c
            if dfs(): return True
            used[c] = False; del place[s]
            for k in new: del val[k]
        return False
    sat = dfs()
    if not sat: return False, None, nodes[0]
    free = [c for c in range(27) if not used[c]]
    cube = dict(place)
    for s in range(27):
        if s not in cube: cube[s] = free.pop()
    return True, cube, nodes[0]

def encipher(pt, cube, p):
    out = []; inv = {v: k for k, v in cube.items()}
    for s in range(0, len(pt), p):
        blk = pt[s:s+p]; Lb = len(blk)
        digs = [CELLS[cube[sym(ch)]][u] for u in range(3) for ch in blk]
        for k in range(Lb):
            cell = digs[3*k]*9 + digs[3*k+1]*3 + digs[3*k+2]
            x = inv[cell]; out.append('+' if x == 26 else chr(65 + x))
    return "".join(out)

def decipher(ct, cube, p):
    out = []; inv = {v: k for k, v in cube.items()}
    for s in range(0, len(ct), p):
        blk = ct[s:s+p]; Lb = len(blk)
        digs = [d for ch in blk for d in CELLS[cube[sym(ch)]]]
        for i in range(Lb):
            cell = digs[i]*9 + digs[Lb+i]*3 + digs[2*Lb+i]
            x = inv[cell]; out.append('+' if x == 26 else chr(65 + x))
    return "".join(out)

if __name__ == "__main__":
    import time
    for p in range(2, 98):
        t = time.time(); sat, cube, nodes = solve(classes(equalities(CT, ANCH, p)))
        print(p, sat, nodes, round(time.time() - t, 3))
