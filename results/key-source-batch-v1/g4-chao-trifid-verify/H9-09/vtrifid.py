"""Independent verifier for H9-09 (trifid). Own encryptor, own equality builder, own complete solver,
and an independent BFS check of the forced-collision certificates."""
import random, itertools, json, sys
from collections import defaultdict, deque

CT = "OBKRUOXOGHULBSOLIFBBWFLRVQQPRNGKSSOTWTQSJQSSEKZZWATJKLUDIAWINFBNYPVTTMZFPKWGDKZXTJCDIGKUHUAUEKCAR"
ANCH = {}
for s, w in ((22, "EASTNORTHEAST"), (64, "BERLINCLOCK")):
    for i, ch in enumerate(w):
        ANCH[s - 1 + i] = ch
SYMS = "ABCDEFGHIJKLMNOPQRSTUVWXYZ#"   # '#' = 27th symbol
IDX = {c: i for i, c in enumerate(SYMS)}


def random_cube(rng):
    cells = list(itertools.product(range(3), repeat=3))
    rng.shuffle(cells)
    return {SYMS[i]: cells[i] for i in range(27)}


def trifid_encrypt(pt, cube, p):
    inv = {v: k for k, v in cube.items()}
    out = []
    for s in range(0, len(pt), p):
        blk = pt[s:s + p]
        rows = [[cube[ch][axis] for ch in blk] for axis in range(3)]  # write coords vertically
        seq = rows[0] + rows[1] + rows[2]                              # read horizontally
        out += [inv[tuple(seq[3 * k:3 * k + 3])] for k in range(len(blk))]
    return "".join(out)


def trifid_decrypt(ct, cube, p):
    inv = {v: k for k, v in cube.items()}
    out = []
    for s in range(0, len(ct), p):
        blk = ct[s:s + p]
        seq = [d for ch in blk for d in cube[ch]]
        n = len(blk)
        out += [inv[(seq[i], seq[n + i], seq[2 * n + i])] for i in range(n)]
    return "".join(out)


def equalities(ct, anch, p):
    """((sym, axis), (sym, axis)) pairs. Derived from the encryptor: trit for plaintext letter at
    in-block index i, axis u sits at sequence index u*n+i; sequence index t belongs to ct letter t//3, axis t%3."""
    eqs = []
    N = len(ct)
    for q, ch in anch.items():
        s = q - q % p
        n = min(p, N - s)
        i = q - s
        for u in range(3):
            t = u * n + i
            eqs.append(((ch, u), (ct[s + t // 3], t % 3)))
    return eqs


def components(eqs):
    g = defaultdict(set)
    for a, b in eqs:
        g[a].add(b); g[b].add(a)
    comp = {}
    for v in [(c, u) for c in SYMS for u in range(3)]:
        if v in comp:
            continue
        cid = len(set(comp.values())) if comp else 0
        cid = v
        dq = deque([v]); comp[v] = cid
        while dq:
            x = dq.popleft()
            for y in g[x]:
                if y not in comp:
                    comp[y] = cid; dq.append(y)
    return comp


def collisions(comp):
    trip = defaultdict(list)
    for c in SYMS:
        trip[tuple(comp[(c, u)] for u in range(3))].append(c)
    return ["".join(v) for v in trip.values() if len(v) > 1]


def solve(ct, anch, p):
    """Complete solver: DFS assigning a value in {0,1,2} to every non-singleton component, in order of
    decreasing size; prune when two symbols whose 3 components are all valued coincide, or when a value
    is used by >9 symbols on one axis; at the leaf, decide completion with a bipartite matching of the
    remaining symbols to remaining cells. Returns a full cube or None."""
    comp = components(equalities(ct, anch, p))
    members = defaultdict(list)
    for v, cid in comp.items():
        members[cid].append(v)
    nontriv = sorted([c for c in members if len(members[c]) > 1], key=lambda c: -len(members[c]))
    val = {}
    cells = list(itertools.product(range(3), repeat=3))

    def coord(c, u):
        return val.get(comp[(c, u)])

    def ok_partial():
        seen = set()
        cnt = [[0] * 3 for _ in range(3)]
        for c in SYMS:
            t = tuple(coord(c, u) for u in range(3))
            for u in range(3):
                if t[u] is not None:
                    cnt[u][t[u]] += 1
            if None not in t:
                if t in seen:
                    return False
                seen.add(t)
        return all(x <= 9 for r in cnt for x in r)

    def complete():
        # symbols x cells, symbol fixed coords must match; singleton components are free
        adj = {}
        for c in SYMS:
            adj[c] = [k for k, cell in enumerate(cells)
                      if all(coord(c, u) is None or coord(c, u) == cell[u] for u in range(3))]
        match = {}

        def aug(c, seen):
            for k in adj[c]:
                if k in seen:
                    continue
                seen.add(k)
                if k not in match or aug(match[k], seen):
                    match[k] = c
                    return True
            return False
        for c in SYMS:
            if not aug(c, set()):
                return None
        return {match[k]: cells[k] for k in match}

    def rec(k):
        if k == len(nontriv):
            return complete()
        for v in range(3):
            val[nontriv[k]] = v
            if ok_partial():
                r = rec(k + 1)
                if r is not None:
                    return r
            del val[nontriv[k]]
        return None
    return rec(0)
