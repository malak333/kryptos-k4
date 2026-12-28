#!/usr/bin/env python3
"""Independent Python cross-check of H10-03 families (a), (b) and the Quagmire
I/II union-find, on the K4 anchors, for periods 1..26 and every shift.
Does not import the repo. Compares with raw/score.json written by the Rust run.
Usage: python3 crosscheck.py raw/score.json
"""
import json
import sys

CT = "OBKRUOXOGHULBSOLIFBBWFLRVQQPRNGKSSOTWTQSJQSSEKZZWATJKLUDIAWINFBNYPVTTMZFPKWGDKZXTJCDIGKUHUAUEKCAR"
assert len(CT) == 97
ANCH = [(21 + i, ch) for i, ch in enumerate("EASTNORTHEAST")] + [(63 + i, ch) for i, ch in enumerate("BERLINCLOCK")]
KEYWORDS = ["KRYPTOS", "PALIMPSEST", "ABSCISSA", "IQLUSION", "UNDERGRUUND", "DIGETAL", "SHADOW", "LUCID",
            "MEMORY", "INVISIBLE", "LAYERTWO", "SANBORN", "SCHEIDT", "LANGLEY", "BERLIN", "CLOCK", "BERLINCLOCK",
            "WORLDCLOCK", "WELTZEITUHR", "URANIA", "ALEXANDERPLATZ", "MENGENLEHREUHR", "NORTHEAST",
            "EASTNORTHEAST", "COMPASS", "LODESTONE", "MAGNETIC", "EGYPT", "CAIRO", "GIZA", "PYRAMID",
            "TUTANKHAMUN", "CARTER", "HOWARDCARTER", "BERLINWALL", "ENIGMA"]
A = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"


def keyed(word):
    out = []
    for ch in word + A:
        if ch not in out:
            out.append(ch)
    return "".join(out)


alphs = [A]
for w in KEYWORDS:
    k = keyed(w)
    if k not in alphs:
        alphs.append(k)
assert len(alphs) == 37
pos = [{ch: i for i, ch in enumerate(a)} for a in alphs]


def anchors(s):
    return [((p + s) if p >= 63 else p, ord(pl) - 65, ord(CT[p]) - 65) for p, pl in ANCH]


def keyf(sign, pa, cb):
    return {"vig": (cb - pa) % 26, "beau": (cb + pa) % 26, "var": (pa - cb) % 26}[sign]


def fam_a(p, s):
    an = anchors(s)
    n = 0
    for ia in range(37):
        for ib in range(37):
            for sign in ("vig", "beau", "var"):
                key = {}
                ok = True
                for cp, pl, ci in an:
                    k = keyf(sign, pos[ia][A[pl]], pos[ib][A[ci]])
                    if key.setdefault(cp % p, k) != k:
                        ok = False
                        break
                n += ok
    return n


def fam_b(p, s):
    f, b = {}, {}
    for cp, pl, ci in anchors(s):
        col = cp % p
        if f.setdefault((col, pl), ci) != ci or b.setdefault((col, ci), pl) != pl:
            return False
    return True


def uf(p, s, side):
    # nodes: letters 0..25, columns 26..; value(letter) - value(col) = w
    parent = list(range(26 + p))
    off = [0] * (26 + p)  # value(x) - value(parent)

    def find(x):
        if parent[x] == x:
            return x, 0
        r, o = find(parent[x])
        parent[x] = r
        off[x] = (off[x] + o) % 26
        return r, off[x]

    for cp, pl, ci in anchors(s):
        letter, w = (pl, ci) if side == "i" else (ci, pl)
        col = 26 + cp % p
        rl, ol = find(letter)
        rc, oc = find(col)
        if rl == rc:
            if (ol - oc) % 26 != w:
                return False
        else:
            # value(rl) = value(letter) - ol = value(col) + w - ol = value(rc) + oc + w - ol
            parent[rl] = rc
            off[rl] = (oc + w - ol) % 26
    seen = set()
    for l in range(26):
        key = find(l)
        if key in seen:
            return False
        seen.add(key)
    return True


def main():
    rust = json.load(open(sys.argv[1]))
    ra = {(r["period"], r["shift"]): r["fitting"] for r in rust["family_a"]}
    rb = {(r["period"], r["shift"]): r["solvable"] for r in rust["family_b"]}
    ru = {(r["period"], r["shift"]): (r["quagmire-i"], r["quagmire-ii"]) for r in rust["family_c_union_find"]}
    mism = []
    for p in range(1, 27):
        for s in range(p):
            a = fam_a(p, s)
            b = fam_b(p, s)
            u = (uf(p, s, "i"), uf(p, s, "ii"))
            if a != ra[(p, s)]:
                mism.append(("a", p, s, a, ra[(p, s)]))
            if b != rb[(p, s)]:
                mism.append(("b", p, s, b, rb[(p, s)]))
            if u != ru[(p, s)]:
                mism.append(("uf", p, s, u, ru[(p, s)]))
    print(json.dumps({"cells_checked": 351, "mismatches": mism}))


if __name__ == "__main__":
    main()
