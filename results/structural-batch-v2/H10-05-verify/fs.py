"""Independent verifier for H10-05 (two-square / four-square with different squares).

Written from the preregistration text only (before reading the analyst code).
Python 3 standard library only.

Four-square geometry (Delastelle): P1 top-left, C1 top-right, C2 bottom-left,
P2 bottom-right.  Plain digraph (a,b): a in P1 at (ra,ca), b in P2 at (rb,cb);
cipher x = C1[ra][cb], y = C2[rb][ca].

Two-square: S1 holds a, S2 holds b.
  vertical  (S1 above S2): degenerate iff ca == cb; corners S1[ra][cb], S2[rb][ca]
  horizontal(S1 left of S2): degenerate iff ra == rb; corners S1[rb][ca], S2[ra][cb]
  nat: x = corner in S1, y = corner in S2;  rev: x = corner in S2, y = corner in S1
  degenerate: T -> (a,b), S -> (b,a)
"""
import random
import string

AL = string.ascii_uppercase
CT = "OBKRUOXOGHULBSOLIFBBWFLRVQQPRNGKSSOTWTQSJQSSEKZZWATJKLUDIAWINFBNYPVTTMZFPKWGDKZXTJCDIGKUHUAUEKCAR"
N = len(CT)
RUN1 = (21, "EASTNORTHEAST")
RUN2 = (63, "BERLINCLOCK")
GAP = (34, 62)  # inclusive, zero-based positions strictly between the runs


def anchors():
    d = {}
    for s, w in (RUN1, RUN2):
        for i, c in enumerate(w):
            d[s + i] = c
    return d


ANCH = anchors()


# ---------------------------------------------------------------- squares
class Sq:
    def __init__(self, letters):
        assert len(letters) == 25 and len(set(letters)) == 25
        self.g = [letters[5 * r:5 * r + 5] for r in range(5)]
        self.pos = {ch: divmod(i, 5) for i, ch in enumerate(letters)}

    def at(self, r, c):
        return self.g[r][c]


def std_ij():
    return Sq("ABCDEFGHIKLMNOPQRSTUVWXYZ")


def std_noq():
    return Sq("ABCDEFGHIJKLMNOPRSTUVWXYZ")


def rand_sq(rng, omit=None):
    if omit is None:
        omit = rng.choice(AL)
    L = [c for c in AL if c != omit]
    rng.shuffle(L)
    return Sq("".join(L))


# ---------------------------------------------------------------- encoders
def fs_enc(P1, C1, C2, P2, a, b):
    ra, ca = P1.pos[a]
    rb, cb = P2.pos[b]
    return C1.at(ra, cb), C2.at(rb, ca)


def fs_dec(P1, C1, C2, P2, x, y):
    ra, cb = C1.pos[x]
    rb, ca = C2.pos[y]
    return P1.at(ra, ca), P2.at(rb, cb)


def ts_enc(S1, S2, a, b, orient, order, deg):
    ra, ca = S1.pos[a]
    rb, cb = S2.pos[b]
    if orient == "V":
        if ca == cb:
            return (a, b) if deg == "T" else (b, a)
        k1, k2 = S1.at(ra, cb), S2.at(rb, ca)
    else:
        if ra == rb:
            return (a, b) if deg == "T" else (b, a)
        k1, k2 = S1.at(rb, ca), S2.at(ra, cb)
    return (k1, k2) if order == "nat" else (k2, k1)


# ---------------------------------------------------------------- readings
def build_pairs(text, reading, member=True):
    if reading in ("G0", "G1"):
        p = int(reading[1])
        pl = [(i, i + 1) for i in range(p, N - 1, 2)]
        runs = [pl, pl]
        free_end = False
        mem = pl if member else []
    else:
        p1, p2 = int(reading[1]), int(reading[2])
        free_end = reading.endswith("'")
        r1 = [(i, i + 1) for i in range(p1, GAP[0] + 1, 2) if i + 1 <= GAP[0]]
        r2 = [(i, i + 1) for i in range(62 if p2 == 0 else 63, N - 1, 2)]
        runs = [r1, r2]
        mem = []
        if member:
            # pairs entirely outside the gap 34..62 (nulls may live in the gap)
            mem = [(i, j) for (i, j) in r1 if j < GAP[0]] + [(i, j) for (i, j) in r2 if i > GAP[1]]
    out = []
    seen = set()
    for pl_ in runs:
        for (i, j) in pl_:
            if (i, j) in seen:
                continue
            if i in ANCH or j in ANCH:
                seen.add((i, j))
                x, y = text[i], text[j]
                if free_end:
                    # run-end partner outside the anchor run is a free cipher letter
                    # only the gap-side ends (partner inside the gap 34..62)
                    if i == 62:
                        x = None
                    if j == 34:
                        y = None
                out.append((i, j, ANCH.get(i), ANCH.get(j), x, y))
    return out, mem


ALL_READINGS = ["G0", "G1", "R00", "R01", "R10", "R11", "R00'", "R01'", "R10'", "R11'"]


# ---------------------------------------------------------------- standard-P four-square (exact)
def fs_std_check(text, reading, P, member=True):
    """Exact: is there C1, C2 (any 25 of 26 letters each) consistent?"""
    ap, mem = build_pairs(text, reading, member)
    full = [t for t in ap if t[2] and t[3]]
    part = [t for t in ap if not (t[2] and t[3])]
    req1 = set(text[i] for i, j in mem)
    req2 = set(text[j] for i, j in mem)
    if len(req1) > 25 or len(req2) > 25:
        return False, "membership"
    C = [dict(), dict()]  # cell->letter
    L = [dict(), dict()]  # letter->cell

    def put(k, cell, ch, undo):
        if cell in C[k]:
            return C[k][cell] == ch
        if ch in L[k]:
            return False
        C[k][cell] = ch
        L[k][ch] = cell
        undo.append((k, cell, ch))
        return True

    def rollback(undo):
        for k, cell, ch in reversed(undo):
            del C[k][cell]
            del L[k][ch]

    def fits_membership():
        # letters placed in C1 must leave room for required letters
        for k, req in ((0, req1), (1, req2)):
            if len(set(L[k]) | req) > 25:
                return False
        return True

    undo = []
    for (i, j, a, b, x, y) in full:
        ra, ca = P.pos[a]
        rb, cb = P.pos[b]
        if not put(0, (ra, cb), x, undo) or not put(1, (rb, ca), y, undo):
            return False, f"conflict at full digraph ({i},{j}) {a}{b}->{x}{y}"
    if not fits_membership():
        return False, "membership after full"

    # partial pairs: branch over the unknown plaintext letter (any letter of P)
    def rec(k):
        if k == len(part):
            return fits_membership()
        i, j, a, b, x, y = part[k]
        cand_a = [a] if a else list(P.pos)
        cand_b = [b] if b else list(P.pos)
        for aa in cand_a:
            for bb in cand_b:
                ra, ca = P.pos[aa]
                rb, cb = P.pos[bb]
                u = []
                ok = True
                if x is not None:
                    ok = put(0, (ra, cb), x, u)
                if ok and y is not None:
                    ok = put(1, (rb, ca), y, u)
                if ok and rec(k + 1):
                    rollback(u)
                    return True
                rollback(u)
        return False

    ok = rec(0)
    rollback(undo)
    return ok, ("fits" if ok else "partial-pair branch exhausted")


# ---------------------------------------------------------------- free four-square (exact CSP)
SQS = ("P1", "C1", "C2", "P2")
# row group: top = P1,C1 ; bottom = C2,P2 ; col group: left = P1,C2 ; right = C1,P2


class UF:
    def __init__(self):
        self.p = {}

    def f(self, a):
        self.p.setdefault(a, a)
        while self.p[a] != a:
            self.p[a] = self.p[self.p[a]]
            a = self.p[a]
        return a

    def u(self, a, b):
        a, b = self.f(a), self.f(b)
        if a != b:
            self.p[a] = b


def fs_free_solve(text, reading, member=True, budget=2_000_000, want_witness=False, rng=None):
    ap, mem = build_pairs(text, reading, member)
    uf = UF()
    present = {s: set() for s in SQS}

    def R(s, ch):
        present[s].add(ch)
        return (s, ch, "r")

    def Cc(s, ch):
        present[s].add(ch)
        return (s, ch, "c")

    # free cells: unknown letter at a cell needs a class but no letter identity.
    fresh = [0]

    def anon(s):
        fresh[0] += 1
        return ("anon%d" % fresh[0], s)

    anon_cells = []  # (square, rowvar, colvar) occupied by some (unknown) letter
    for (i, j, a, b, x, y) in ap:
        # a in P1 at (ra,ca); b in P2 (rb,cb); x=C1[ra][cb]; y=C2[rb][ca]
        ra = R("P1", a) if a else ("u", i, "ra")
        ca = Cc("P1", a) if a else ("u", i, "ca")
        rb = R("P2", b) if b else ("u", j, "rb")
        cb = Cc("P2", b) if b else ("u", j, "cb")
        if x is not None:
            uf.u(R("C1", x), ra)
            uf.u(Cc("C1", x), cb)
        if y is not None:
            uf.u(R("C2", y), rb)
            uf.u(Cc("C2", y), ca)
        # unknown plaintext letters occupy some cell of P1 / P2 — any cell is
        # occupied by some letter (squares are full), so no further constraint;
        # but if a is unknown its cell (ra,ca) can coincide with a known letter's
        # cell (then a IS that letter) — still fine. So no constraint.
    req = {s: set() for s in SQS}
    for (i, j) in mem:
        req["C1"].add(text[i])
        req["C2"].add(text[j])
    for s in SQS:
        if len(present[s] | req[s]) > 25:
            return "impossible", None, 0
    group = {"P1": ("top", "left"), "C1": ("top", "right"), "C2": ("bottom", "left"), "P2": ("bottom", "right")}
    # Build per-square letter -> (rowclass, colclass)
    cells = {s: {} for s in SQS}
    for s in SQS:
        for ch in present[s]:
            cells[s][ch] = (uf.f((s, ch, "r")), uf.f((s, ch, "c")))
        seen = {}
        for ch, rc in cells[s].items():
            if rc in seen:
                return "impossible", ("same cell", s, ch, seen[rc]), 0
            seen[rc] = ch
    # classes and their group
    cls_group = {}
    for s in SQS:
        for ch, (rc, cc) in cells[s].items():
            cls_group[rc] = group[s][0]
            cls_group[cc] = group[s][1]
    classes = list(cls_group)
    # constraints: for each square, pairs of letters with (rowclass, colclass) – distinct cells
    # store per square list of (rc, cc)
    sqcells = {s: list(cells[s].values()) for s in SQS}
    # count classes in row group bounded: each row of a square holds <=5 letters automatically
    # Pairwise "distinct cell" constraints within each square.
    cons = []  # (r1, c1, r2, c2)
    for s in SQS:
        cl = sqcells[s]
        for i1 in range(len(cl)):
            for i2 in range(i1 + 1, len(cl)):
                cons.append((cl[i1][0], cl[i1][1], cl[i2][0], cl[i2][1]))
    by_cls = {c: [] for c in classes}
    for k, (r1, c1, r2, c2) in enumerate(cons):
        for c in {r1, c1, r2, c2}:
            by_cls[c].append(k)
    dom = {c: set(range(5)) for c in classes}
    val = {}
    nodes = [0]
    maxv = {"top": -1, "bottom": -1, "left": -1, "right": -1}
    result = [None]

    def propagate(c, trail):
        """After val[c] set: check constraints, prune singly-unassigned ones."""
        for k in by_cls[c]:
            r1, c1, r2, c2 = cons[k]
            # constraint violated iff val r1 == val r2 and val c1 == val c2
            un = [x for x in {r1, c1, r2, c2} if x not in val]
            # evaluate the two equalities where possible
            def eq_state(p, q):
                if p == q:
                    return True
                if p in val and q in val:
                    return val[p] == val[q]
                return None
            e1, e2 = eq_state(r1, r2), eq_state(c1, c2)
            if e1 is False or e2 is False:
                continue
            if e1 is True and e2 is True:
                return False
            # exactly one equality undecided, involving one unassigned class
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
            result[0] = dict(val)
            return True
        c = min(un, key=lambda x: (len(dom[x]), -len(by_cls[x])))
        g = cls_group[c]
        vals = sorted(v for v in dom[c] if v <= maxv[g] + 1)
        if rng is not None:
            rng.shuffle(vals)
        for v in vals:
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
        return "undecided", None, nodes[0]
    if not ok:
        return "impossible", None, nodes[0]
    if not want_witness:
        return "solvable", None, nodes[0]
    # build squares
    sqs = {}
    for s in SQS:
        grid = [[None] * 5 for _ in range(5)]
        used = set()
        for ch, (rc, cc) in cells[s].items():
            r, c = result[0][rc], result[0][cc]
            assert grid[r][c] is None
            grid[r][c] = ch
            used.add(ch)
        fill = [ch for ch in sorted(req[s]) if ch not in used] + [ch for ch in AL if ch not in used and ch not in req[s]]
        it = iter(fill)
        for r in range(5):
            for c in range(5):
                if grid[r][c] is None:
                    grid[r][c] = next(it)
        sqs[s] = Sq("".join("".join(row) for row in grid))
    return "solvable", sqs, nodes[0]


def fs_verify_witness(text, reading, sqs, member=True):
    """Independent check by decrypting with the explicit squares."""
    P1, C1, C2, P2 = (sqs[s] for s in SQS)
    ap, mem = build_pairs(text, reading, member)
    for (i, j) in mem:
        if text[i] not in C1.pos or text[j] not in C2.pos:
            return False, ("membership", i, j)
    for (i, j, a, b, x, y) in ap:
        xs = [x] if x is not None else list(C1.pos)
        ys = [y] if y is not None else list(C2.pos)
        ok = False
        for xx in xs:
            if xx not in C1.pos:
                continue
            for yy in ys:
                if yy not in C2.pos:
                    continue
                pa, pb = fs_dec(P1, C1, C2, P2, xx, yy)
                if (a is None or pa == a) and (b is None or pb == b):
                    ok = True
        if not ok:
            return False, ("anchor", i, j, a, b, x, y)
    return True, None


# ---------------------------------------------------------------- two-square lemma kill
def ts_lemma_kill(text, reading, order, deg):
    """Return list of full anchor digraphs that no pair of squares can produce."""
    ap, _ = build_pairs(text, reading, False)
    kills = []
    for (i, j, a, b, x, y) in ap:
        if not (a and b) or x is None or y is None:
            continue
        degen = (a, b) if deg == "T" else (b, a)
        if order == "nat":
            nondeg_ok = (x != a and y != b)
        else:
            nondeg_ok = (x != b and y != a)
        # also: nondeg needs x and y in the right squares; distinct letters etc. are possible
        if not nondeg_ok and (x, y) != degen:
            kills.append((i, j, a + b, x + y))
    return kills
