"""H10-05: two-square and four-square with two different squares.

Exact constraint solver for the anchor digraphs of K4 (or any 97-letter text).

Model
-----
A cipher variant is a set of 5x5 squares. Each square has a row family and a
column family; squares that share a family share its row (or column) indices
in the cipher rule. A square holds 25 of the 26 letters (it omits exactly one).
Free squares are searched with canonical labelling: within a family whose
squares are all free, unused row/column labels are interchangeable, so a
letter is placed only in an already-used label or the next new one. This is
exact symmetry breaking (the cipher rule never refers to absolute indices of a
free family). Fixed (standard) squares make their families fully labelled.

An "item" is one digraph (pos1, pos2) with plaintext letters (or None when the
plaintext letter is not an anchor) and ciphertext letters (or None when the
partner ciphertext letter is free, reading R').

Every solvable verdict is backed by a witness: the partial squares are
completed to full 25-letter squares and then checked by an independent
encryption / decryption routine (verify_witness), over every digraph of the
constrained region.
"""
import itertools
import json
import random
import sys
import time

CT = "OBKRUOXOGHULBSOLIFBBWFLRVQQPRNGKSSOTWTQSJQSSEKZZWATJKLUDIAWINFBNYPVTTMZFPKWGDKZXTJCDIGKUHUAUEKCAR"
assert len(CT) == 97
ANCH = {}
for s, w in ((21, "EASTNORTHEAST"), (63, "BERLINCLOCK")):
    for i, ch in enumerate(w):
        ANCH[s + i] = ch
assert len(ANCH) == 24
LET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
STD_IJ = "ABCDEFGHIKLMNOPQRSTUVWXYZ"   # I/J merged (J -> I)
STD_NOQ = "ABCDEFGHIJKLMNOPRSTUVWXYZ"  # Q omitted
RUN1 = range(21, 34)
RUN2 = range(63, 74)

# --------------------------------------------------------------------------
# Variants
# --------------------------------------------------------------------------
# Each variant: squares = list of (rowfam, colfam); pt squares (s1, s2);
# rule(c1, c2) -> list of outputs for (ct1, ct2), each output either
# ('cell', square, (r, c)) or ('pt', 0|1) (literal plaintext letter 1 or 2).
# member: for bijective variants, (square for ct1, square for ct2); None for
# the non-bijective "mixed" readings (decryptability checked on the witness).


def fs_rule(c1, c2):
    (r1, k1), (r2, k2) = c1, c2
    return [("cell", 1, (r1, k2)), ("cell", 2, (r2, k1))]


FOUR_SQUARE = dict(name="four-square", squares=[("R1", "K1"), ("R1", "K2"), ("R2", "K1"), ("R2", "K2")],
                   pt=(0, 3), rule=fs_rule, member=(1, 2))


def ts_variant(orient, order, degen):
    """orient: 'V' (A above B, shared columns) or 'H' (A left of B, shared rows).
    order: 'nat' (ct1 taken from the square of pt1) or 'rev' (ct1 from the square of pt2).
    degen: 'T' (same column/row -> plaintext unchanged) or 'S' (-> plaintext swapped)."""
    if orient == "V":
        squares = [("RA", "K"), ("RB", "K")]
    else:
        squares = [("R", "KA"), ("R", "KB")]

    def rule(c1, c2):
        (r1, k1), (r2, k2) = c1, c2
        degenerate = (k1 == k2) if orient == "V" else (r1 == r2)
        if degenerate:
            return [("pt", 0), ("pt", 1)] if degen == "T" else [("pt", 1), ("pt", 0)]
        if orient == "V":
            a_corner, b_corner = ("cell", 0, (r1, k2)), ("cell", 1, (r2, k1))
        else:
            a_corner, b_corner = ("cell", 0, (r2, k1)), ("cell", 1, (r1, k2))
        return [a_corner, b_corner] if order == "nat" else [b_corner, a_corner]

    uniform = (order == "nat" and degen == "T") or (order == "rev" and degen == "S")
    generic = (0, 1) if order == "nat" else (1, 0)
    member = generic if uniform else None
    # member_generic: square membership of generic (non-degenerate) digraphs; used only
    # as a completion heuristic for the non-bijective mixed readings, never to reject.
    return dict(name=f"two-square-{orient}-{order}-{degen}", squares=squares, pt=(0, 1), rule=rule,
                member=member, member_generic=generic, uniform=uniform)


# --------------------------------------------------------------------------
# Alignments / items
# --------------------------------------------------------------------------

def pairs_for(parity, lo, hi):
    """Adjacent pairs (i, i+1) with i % 2 == parity, both inside [lo, hi]."""
    start = lo if lo % 2 == parity else lo + 1
    return [(i, i + 1) for i in range(start, hi, 2) if i + 1 <= hi]


def build(ct, anch, alignment, free_gap_partner=False):
    """alignment: ('G', a) global parity, or ('R', a1, a2) per-run parities.
    Returns (items, member_pairs).  member_pairs: all digraphs of the
    constrained region (used for square-membership requirements)."""
    if alignment[0] == "G":
        a = alignment[1]
        region = pairs_for(a, 0, 96)
    else:
        _, a1, a2 = alignment
        p1 = [p for p in pairs_for(a1, 0, 96) if p[0] <= 33]   # run-1 segment (may end with (33,34))
        p2 = [p for p in pairs_for(a2, 0, 96) if p[1] >= 63]   # run-2 segment (may start with (62,63))
        region = p1 + p2
    items, member = [], []
    for (i, j) in region:
        if i in anch or j in anch:
            gap_side = alignment[0] == "R" and ((i == 33 and j == 34) or (i == 62 and j == 63))
            x, y = ct[i], ct[j]
            if gap_side and free_gap_partner:
                if i == 33:
                    y = None
                else:
                    x = None
            items.append(dict(pos=(i, j), pt=(anch.get(i), anch.get(j)), ct=(x, y)))
            if not (gap_side and free_gap_partner):
                member.append((i, j))
        else:
            member.append((i, j))
    return items, member


# --------------------------------------------------------------------------
# Solver
# --------------------------------------------------------------------------

class Budget(Exception):
    pass


class Solver:
    def __init__(self, variant, fixed=None, budget=10**7, randomize=None):
        """fixed: dict square_index -> 25-letter string (row-major) for fixed squares."""
        self.v = variant
        self.sq = variant["squares"]
        self.n = len(self.sq)
        fams = sorted({f for rc in self.sq for f in rc})
        self.fams = fams
        self.fixed_fams = set()
        self.fixed = fixed or {}
        for s in self.fixed:
            self.fixed_fams.update(self.sq[s])
        self.budget = budget
        self.nodes = 0
        self.rng = random.Random(randomize) if randomize is not None else None

    # state helpers ---------------------------------------------------------
    def init_state(self):
        pos = [dict() for _ in range(self.n)]   # letter -> (r, c)
        cell = [dict() for _ in range(self.n)]  # (r, c) -> letter or placeholder '?k'
        used = {f: (5 if f in self.fixed_fams else 0) for f in self.fams}
        for s, txt in self.fixed.items():
            for idx, ch in enumerate(txt):
                rc = (idx // 5, idx % 5)
                pos[s][ch] = rc
                cell[s][rc] = ch
        return pos, cell, used

    def options(self, state, s, letter):
        """Cells where letter (or an unknown letter if None) can sit in square s."""
        pos, cell, used = state
        if letter is not None and letter in pos[s]:
            return [pos[s][letter]]
        rf, cf = self.sq[s]
        rows = range(min(used[rf] + 1, 5))
        cols = range(min(used[cf] + 1, 5))
        out = []
        for r in rows:
            for c in cols:
                occ = cell[s].get((r, c))
                if letter is None:
                    out.append((r, c))            # unknown plaintext: any cell (occupied -> that letter)
                elif occ is None or occ.startswith("?"):
                    out.append((r, c))
        return out

    def put(self, state, s, rc, letter, trail):
        """Place letter at rc of square s. Returns False on conflict. Records undo in trail."""
        pos, cell, used = state
        occ = cell[s].get(rc)
        if occ == letter:
            return True
        if letter in pos[s]:
            return False
        if occ is not None:
            if not occ.startswith("?"):
                return False
            # unify placeholder with letter
            trail.append(("unify", s, rc, occ))
            cell[s][rc] = letter
            pos[s][letter] = rc
            return True
        trail.append(("put", s, rc, letter))
        cell[s][rc] = letter
        pos[s][letter] = rc
        rf, cf = self.sq[s]
        for f, lab in ((rf, rc[0]), (cf, rc[1])):
            if f not in self.fixed_fams and lab >= used[f]:
                assert lab == used[f]
                trail.append(("used", f, used[f]))
                used[f] = lab + 1
        return True

    def placeholder(self, state, s, rc, trail):
        pos, cell, used = state
        if rc in cell[s]:
            return cell[s][rc]
        tok = "?%d_%d_%d" % (s, rc[0], rc[1])
        trail.append(("put", s, rc, tok))
        cell[s][rc] = tok
        pos[s][tok] = rc
        rf, cf = self.sq[s]
        for f, lab in ((rf, rc[0]), (cf, rc[1])):
            if f not in self.fixed_fams and lab >= used[f]:
                trail.append(("used", f, used[f]))
                used[f] = lab + 1
        return tok

    def undo(self, state, trail, mark):
        pos, cell, used = state
        while len(trail) > mark:
            op = trail.pop()
            if op[0] == "put":
                _, s, rc, letter = op
                del cell[s][rc]
                del pos[s][letter]
            elif op[0] == "unify":
                _, s, rc, tok = op
                letter = cell[s][rc]
                del pos[s][letter]
                cell[s][rc] = tok
            else:
                _, f, old = op
                used[f] = old

    # search ----------------------------------------------------------------
    def apply_item(self, state, item, c1, c2, trail):
        pos, cell, used = state
        s1, s2 = self.v["pt"]
        letters = []
        for s, rc, p in ((s1, c1, item["pt"][0]), (s2, c2, item["pt"][1])):
            if p is None:
                letters.append(self.placeholder(state, s, rc, trail))
            else:
                if not self.put(state, s, rc, p, trail):
                    return False
                letters.append(p)
        outs = self.v["rule"](c1, c2)
        for k, out in enumerate(outs):
            want = item["ct"][k]
            if out[0] == "cell":
                _, s, rc = out
                if want is None:
                    continue
                if not self.put(state, s, rc, want, trail):
                    return False
            else:
                lit = letters[out[1]]
                if want is None:
                    continue
                if lit.startswith("?"):
                    # unknown plaintext letter must equal the ciphertext letter
                    s = (s1, s2)[out[1]]
                    rc = pos[s][lit]
                    if not self.put(state, s, rc, want, trail):
                        return False
                    letters[out[1]] = want
                elif lit != want:
                    return False
        return True

    def feasible(self, state, required):
        pos, cell, used = state
        for s in range(self.n):
            real = {l for l in pos[s] if not l.startswith("?")}
            if len(real | required[s]) > 25:
                return False
        return True

    def candidates(self, state, it, trail, limit=None):
        """All (c1, c2) cell choices for item it that apply without conflict."""
        s1, s2 = self.v["pt"]
        out = []
        for c1 in self.options(state, s1, it["pt"][0]):
            m1 = len(trail)
            if it["pt"][0] is None:
                # unknown plaintext letter: reserve its cell first, so that the
                # canonical labels it opens are visible to pt2's options
                self.placeholder(state, s1, c1, trail)
            elif not self.put(state, s1, c1, it["pt"][0], trail):
                self.undo(state, trail, m1)
                continue
            for c2 in self.options(state, s2, it["pt"][1]):
                m2 = len(trail)
                if self.apply_item(state, it, c1, c2, trail):
                    out.append((c1, c2))
                self.undo(state, trail, m2)
                if limit is not None and len(out) > limit:
                    break
            self.undo(state, trail, m1)
            if limit is not None and len(out) > limit:
                break
        return out

    def solve(self, items, required):
        """Depth-first search with forward checking: at every node each remaining
        item's consistent choices are counted, a node with an item that has none
        is a dead end, and the item with the fewest choices is branched on."""
        state = self.init_state()
        trail = []
        self.nodes = 0
        sol = []

        def rec(remaining):
            self.nodes += 1
            if self.nodes > self.budget:
                raise Budget()
            if not self.feasible(state, required):
                return False
            if not remaining:
                sol.append(([dict(c) for c in state[1]], dict(state[2])))
                return True
            best, best_c = None, None
            for idx in remaining:
                lim = None if best_c is None else len(best_c)
                c = self.candidates(state, items[idx], trail, limit=lim)
                if not c:
                    return False
                if best_c is None or len(c) < len(best_c):
                    best, best_c = idx, c
            if self.rng:
                self.rng.shuffle(best_c)
            rest = [i for i in remaining if i != best]
            it = items[best]
            s1 = self.v["pt"][0]
            for (c1, c2) in best_c:
                m = len(trail)
                ok = True
                if it["pt"][0] is not None:
                    ok = self.put(state, s1, c1, it["pt"][0], trail)
                else:
                    self.placeholder(state, s1, c1, trail)
                if ok and self.apply_item(state, it, c1, c2, trail) and rec(rest):
                    return True
                self.undo(state, trail, m)
            return False

        try:
            ok = rec(list(range(len(items))))
        except Budget:
            return "undecided", None
        return ("solvable", sol[0]) if ok else ("impossible", None)


def required_sets(variant, ct, member_pairs, n):
    req = [set() for _ in range(n)]
    m = variant.get("member")
    if m is None:
        return req
    for (i, j) in member_pairs:
        req[m[0]].add(ct[i])
        req[m[1]].add(ct[j])
    return req


# --------------------------------------------------------------------------
# Witness completion and independent verification
# --------------------------------------------------------------------------

def complete(cells, required, rng):
    """cells: list of dict (r,c)->letter/placeholder. Fill to full 25-letter squares."""
    grids = []
    for s, cd in enumerate(cells):
        g = [[None] * 5 for _ in range(5)]
        present = set()
        for (r, c), l in cd.items():
            if not l.startswith("?"):
                g[r][c] = l
                present.add(l)
        need = [l for l in sorted(required[s]) if l not in present]
        rest = [l for l in LET if l not in present and l not in required[s]]
        rng.shuffle(need)
        rng.shuffle(rest)
        empties = [(r, c) for r in range(5) for c in range(5) if g[r][c] is None]
        rng.shuffle(empties)
        pool = need + rest
        for (r, c), l in zip(empties, pool):
            g[r][c] = l
        grids.append("".join(g[r][c] for r in range(5) for c in range(5)))
    return grids


def make_cipher(variant, grids):
    """Independent implementation from full grids. Returns enc(a,b) dict-based tables."""
    name = variant["name"]
    loc = [{ch: (i // 5, i % 5) for i, ch in enumerate(g)} for g in grids]
    at = [lambda r, c, g=g: g[5 * r + c] for g in grids]
    table = {}
    if name == "four-square":
        for a in grids[0]:
            for b in grids[3]:
                (r1, c1), (r2, c2) = loc[0][a], loc[3][b]
                table[(a, b)] = (at[1](r1, c2), at[2](r2, c1))
    else:
        _, _, orient, order, degen = name.split("-")
        for a in grids[0]:
            for b in grids[1]:
                (r1, c1), (r2, c2) = loc[0][a], loc[1][b]
                if (orient == "V" and c1 == c2) or (orient == "H" and r1 == r2):
                    table[(a, b)] = (a, b) if degen == "T" else (b, a)
                    continue
                if orient == "V":
                    ac, bc = at[0](r1, c2), at[1](r2, c1)
                else:
                    ac, bc = at[0](r2, c1), at[1](r1, c2)
                table[(a, b)] = (ac, bc) if order == "nat" else (bc, ac)
    inv = {}
    for k, v in table.items():
        inv.setdefault(v, []).append(k)
    return table, inv


def verify_witness(variant, grids, ct, anch, items, member_pairs):
    for g in grids:
        assert len(g) == 25 and len(set(g)) == 25
    table, inv = make_cipher(variant, grids)
    for it in items:
        (i, j) = it["pos"]
        x, y = it["ct"]
        pa, pb = it["pt"]
        ok = False
        for (a, b), (cx, cy) in table.items():
            if pa is not None and a != pa:
                continue
            if pb is not None and b != pb:
                continue
            if x is not None and cx != x:
                continue
            if y is not None and cy != y:
                continue
            ok = True
            break
        if not ok:
            return False, f"anchor item {it['pos']} not reproduced"
    for (i, j) in member_pairs:
        if (ct[i], ct[j]) not in inv:
            return False, f"ciphertext digraph {i},{j} {ct[i]}{ct[j]} has no preimage"
    return True, "ok"


def decide(variant, ct, anch, alignment, fixed=None, budget=10**7, free_gap_partner=False,
           completion_tries=2000, seed=0):
    items, member = build(ct, anch, alignment, free_gap_partner)
    n = len(variant["squares"])
    req = required_sets(variant, ct, member, n)
    # quick necessary condition
    for s in range(n):
        if len(req[s]) > 25:
            return dict(verdict="impossible", reason=f"square {s} must hold {len(req[s])} letters", nodes=0)
    # order items: full digraphs first (by pair position), then partials
    items_sorted = sorted(items, key=lambda it: (None in it["pt"], it["pos"]))
    t0 = time.time()
    solver = Solver(variant, fixed=fixed, budget=budget)
    verdict, sol = solver.solve(items_sorted, req)
    res = dict(verdict=verdict, nodes=solver.nodes, seconds=round(time.time() - t0, 3),
               anchor_level={"solvable": "consistent", "impossible": "inconsistent",
                             "undecided": "budget"}[verdict])
    if verdict == "solvable":
        rng = random.Random(seed)
        cells, _ = sol
        req_c = req
        if variant.get("member") is None and variant.get("member_generic"):
            g = dict(variant, member=variant["member_generic"])
            rg = required_sets(g, ct, member, n)
            real = [{l for l in c.values() if not l.startswith("?")} for c in cells]
            if all(len(rg[s] | real[s]) <= 25 for s in range(n)):
                req_c = rg
        for t in range(completion_tries):
            grids = complete(cells, req_c, rng)
            ok, why = verify_witness(variant, grids, ct, anch, items, member)
            if ok:
                res["witness"] = grids
                res["completion_tries"] = t + 1
                break
        else:
            res["verdict"] = "undecided"
            res["reason"] = "anchor-consistent partial squares found, but no random completion made every ciphertext digraph decryptable: " + why
    return res


ALIGNMENTS = [("G", 0), ("G", 1), ("R", 0, 0), ("R", 0, 1), ("R", 1, 0), ("R", 1, 1)]


def al_name(a):
    return "G%d" % a[1] if a[0] == "G" else "R%d%d" % (a[1], a[2])
