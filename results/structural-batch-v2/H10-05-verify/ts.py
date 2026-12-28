"""Exact two-square solver (both squares free) for the H10-05 verifier.

Vertical two-square: S1 above S2, shared column group "k", row groups "rA", "rB".
Horizontal = vertical on transposed squares (squares are free), so only the
vertical form is searched; `--check-H` in run_ts.py confirms the equivalence
on planted texts with the horizontal encoder.

Per anchor digraph we branch over {non-degenerate, degenerate}; each branch adds
union-find equalities and class disequalities; the leaf is a distinct-cell CSP
(same propagation as fs.fs_free_solve).
"""
import fs

GROUP = {"S1": ("rA", "k"), "S2": ("rB", "k")}


def options(item, order, deg):
    """Yield lists of constraints for one digraph.

    constraint kinds:
      ("eq", var, var)   union
      ("ne", var, var)   class disequality (values must differ)
      ("pres", sq, letter)
    vars: (sq, letter, 'r'|'c') or ("u", pos, 'r'|'c', sq) for unknown plaintext letters.
    """
    i, j, a, b, x, y = item
    ra = ("S1", a, "r") if a else ("u", i, "r", "S1")
    ca = ("S1", a, "c") if a else ("u", i, "c", "S1")
    rb = ("S2", b, "r") if b else ("u", j, "r", "S2")
    cb = ("S2", b, "c") if b else ("u", j, "c", "S2")
    pres = []
    if a:
        pres.append(("pres", "S1", a))
    if b:
        pres.append(("pres", "S2", b))
    # non-degenerate: corner in S1 = S1[ra][cb], corner in S2 = S2[rb][ca]
    k1, k2 = ("S1", None), ("S2", None)
    outs = [("S1", ra, cb), ("S2", rb, ca)]
    if order == "rev":
        outs = outs[::-1]
    cons = list(pres) + [("ne", ca, cb)]
    ok = True
    for (sq, rv, cv), ch in zip(outs, (x, y)):
        if ch is None:
            continue
        cons += [("pres", sq, ch), ("eq", (sq, ch, "r"), rv), ("eq", (sq, ch, "c"), cv)]
    yield cons
    # degenerate: same column; output (a,b) for T or (b,a) for S
    cons = list(pres) + [("eq", ca, cb)]
    lit = [("A", a), ("B", b)] if deg == "T" else [("B", b), ("A", a)]
    good = True
    for (who, p), ch in zip(lit, (x, y)):
        if ch is None:
            continue
        if p is not None:
            if p != ch:
                good = False
                break
        else:
            # unknown plaintext letter equals the ciphertext letter
            if who == "A":
                cons += [("pres", "S1", ch), ("eq", ("S1", ch, "r"), ra), ("eq", ("S1", ch, "c"), ca)]
            else:
                cons += [("pres", "S2", ch), ("eq", ("S2", ch, "r"), rb), ("eq", ("S2", ch, "c"), cb)]
    if good:
        yield cons


def leaf(cons_all, req, budget):
    uf = fs.UF()
    present = {"S1": set(), "S2": set()}
    ne = []
    for c in cons_all:
        if c[0] == "eq":
            uf.u(c[1], c[2])
        elif c[0] == "ne":
            ne.append((c[1], c[2]))
        else:
            present[c[1]].add(c[2])
    for s in present:
        if len(present[s] | req[s]) > 25:
            return "impossible", None
    cells = {s: {} for s in present}
    cls_group = {}
    for s in present:
        seen = {}
        for ch in present[s]:
            rc = (uf.f((s, ch, "r")), uf.f((s, ch, "c")))
            if rc in seen:
                return "impossible", None
            seen[rc] = ch
            cells[s][ch] = rc
            cls_group[rc[0]] = GROUP[s][0]
            cls_group[rc[1]] = GROUP[s][1]
    nes = []
    for p, q in ne:
        p, q = uf.f(p), uf.f(q)
        if p == q:
            return "impossible", None
        for z in (p, q):
            cls_group.setdefault(z, "k")
        nes.append((p, q))
    classes = list(cls_group)
    cons = []
    for s in present:
        cl = list(cells[s].values())
        for i1 in range(len(cl)):
            for i2 in range(i1 + 1, len(cl)):
                cons.append((cl[i1][0], cl[i1][1], cl[i2][0], cl[i2][1]))
    # a disequality p != q is the 4-ary constraint with a dummy equal pair
    DUMMY = ("dummy",)
    for p, q in nes:
        cons.append((DUMMY, p, DUMMY, q))
    by_cls = {c: [] for c in classes}
    for k, (r1, c1, r2, c2) in enumerate(cons):
        for c in {r1, c1, r2, c2}:
            if c != DUMMY:
                by_cls[c].append(k)
    dom = {c: set(range(5)) for c in classes}
    val = {DUMMY: 0}
    nodes = [0]
    maxv = {"rA": -1, "rB": -1, "k": -1}
    res = [None]

    def propagate(c, trail):
        for k in by_cls[c]:
            r1, c1, r2, c2 = cons[k]
            un = [z for z in {r1, c1, r2, c2} if z not in val]

            def st(p, q):
                if p == q:
                    return True
                if p in val and q in val:
                    return val[p] == val[q]
                return None
            e1, e2 = st(r1, r2), st(c1, c2)
            if e1 is False or e2 is False:
                continue
            if e1 and e2:
                return False
            if len(un) == 1:
                u = un[0]
                if e1 is None:
                    other = r2 if u == r1 else r1
                else:
                    other = c2 if u == c1 else c1
                v = val[other]
                if v in dom[u]:
                    dom[u].discard(v)
                    trail.append((u, v))
                    if not dom[u]:
                        return False
        return True

    def rec():
        nodes[0] += 1
        if nodes[0] > budget:
            raise TimeoutError
        un = [c for c in classes if c not in val]
        if not un:
            res[0] = dict(val)
            return True
        c = min(un, key=lambda z: (len(dom[z]), -len(by_cls[z])))
        g = cls_group[c]
        for v in sorted(w for w in dom[c] if w <= maxv[g] + 1):
            val[c] = v
            trail = []
            old = maxv[g]
            maxv[g] = max(old, v)
            if propagate(c, trail) and rec():
                return True
            maxv[g] = old
            for u, w in trail:
                dom[u].add(w)
            del val[c]
        return False

    try:
        ok = rec()
    except TimeoutError:
        return "undecided", None
    if not ok:
        return "impossible", None
    # build squares
    sqs = {}
    for s in present:
        grid = [[None] * 5 for _ in range(5)]
        used = set()
        for ch, (rc, cc) in cells[s].items():
            grid[res[0][rc]][res[0][cc]] = ch
            used.add(ch)
        fill = [ch for ch in sorted(req[s]) if ch not in used] + [ch for ch in fs.AL if ch not in used and ch not in req[s]]
        it = iter(fill)
        for r in range(5):
            for c in range(5):
                if grid[r][c] is None:
                    grid[r][c] = next(it)
        sqs[s] = fs.Sq("".join("".join(r) for r in grid))
    return "solvable", sqs


def quick_ok(cons_all):
    """Cheap incremental check: UF same-cell and ne on the partial constraint set."""
    uf = fs.UF()
    present = {"S1": set(), "S2": set()}
    ne = []
    for c in cons_all:
        if c[0] == "eq":
            uf.u(c[1], c[2])
        elif c[0] == "ne":
            ne.append((c[1], c[2]))
        else:
            present[c[1]].add(c[2])
    for p, q in ne:
        if uf.f(p) == uf.f(q):
            return False
    for s in present:
        seen = set()
        for ch in present[s]:
            rc = (uf.f((s, ch, "r")), uf.f((s, ch, "c")))
            if rc in seen:
                return False
            seen.add(rc)
    return True


def ts_solve(text, reading, order, deg, member=True, budget=200000):
    ap, mem = fs.build_pairs(text, reading, member)
    uniform = (order == "nat" and deg == "T") or (order == "rev" and deg == "S")
    req = {"S1": set(), "S2": set()}
    if uniform and member:
        f, s = ("S1", "S2") if order == "nat" else ("S2", "S1")
        for (i, j) in mem:
            req[f].add(text[i])
            req[s].add(text[j])
    opts = [list(options(it, order, deg)) for it in ap]
    if any(not o for o in opts):
        return "impossible", None, 0
    # order items by number of options (full digraphs first)
    idx = sorted(range(len(ap)), key=lambda k: len(opts[k]))
    leaves = [0]
    undecided = [False]
    found = [None]

    def dfs(k, acc):
        if k == len(idx):
            leaves[0] += 1
            st, w = leaf(acc, req, budget)
            if st == "solvable":
                found[0] = w
                return True
            if st == "undecided":
                undecided[0] = True
            return False
        for o in opts[idx[k]]:
            nacc = acc + o
            if quick_ok(nacc) and dfs(k + 1, nacc):
                return True
        return False

    if dfs(0, []):
        return "solvable", found[0], leaves[0]
    return ("undecided" if undecided[0] else "impossible"), None, leaves[0]


def ts_verify(text, reading, order, deg, sqs, member=True, orient="V"):
    S1, S2 = sqs["S1"], sqs["S2"]
    ap, mem = fs.build_pairs(text, reading, member)
    table = {}
    for a in S1.pos:
        for b in S2.pos:
            table[(a, b)] = fs.ts_enc(S1, S2, a, b, orient, order, deg)
    outs = set(table.values())
    uniform = (order == "nat" and deg == "T") or (order == "rev" and deg == "S")
    if uniform and member:
        for (i, j) in mem:
            if (text[i], text[j]) not in outs:
                return False
    for (i, j, a, b, x, y) in ap:
        if not any((a is None or p == a) and (b is None or q == b) and (x is None or u == x) and (y is None or v == y)
                   for (p, q), (u, v) in table.items()):
            return False
    return True
