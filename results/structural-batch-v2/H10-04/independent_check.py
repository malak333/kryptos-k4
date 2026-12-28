#!/usr/bin/env python3
"""Independent re-check of H10-04 cells a, b, c, e-a, e-b, e-c (and witnesses
of cell d) written from the preregistration formulas, sharing no code with the
Rust scorer.

Method: every constraint in these cells involves at most two unknown letters of
the free alphabet X and has the form  X(a) = v,  X(a) - X(b) = d  or
X(a) + X(b) = s  (mod 26). Each connected component is solved by trying all 26
values of one letter and propagating; the surviving value-sets are combined by
backtracking so that no value is used twice. This is exact.

Usage: independent_check.py autokey.json [shuffled_ciphertexts.json]
"""
import json
import sys

CT = "OBKRUOXOGHULBSOLIFBBWFLRVQQPRNGKSSOTWTQSJQSSEKZZWATJKLUDIAWINFBNYPVTTMZFPKWGDKZXTJCDIGKUHUAUEKCAR"
ANCH = {}
for start, word in ((21, "EASTNORTHEAST"), (63, "BERLINCLOCK")):
    for o, ch in enumerate(word):
        ANCH[start + o] = ord(ch) - 65
SIGNS = ("vigenere", "beaufort", "variant-beaufort")


def constraints(cell, sign, lag, ct):
    """Return list of ('u', a, v) | ('d', a, b, d) | ('s', a, b, s), or None on a
    constant contradiction."""
    out = []
    pt_auto = cell.startswith("e-")
    base = cell[2:] if pt_auto else cell
    for i, p in ANCH.items():
        if i < lag:
            continue
        if pt_auto:
            if (i - lag) not in ANCH:
                continue
            kl = ANCH[i - lag]
        else:
            kl = ct[i - lag]
        c = ct[i]
        if base == "a":  # sign.key(S(p), S(c)) = K(kl)
            v = {"vigenere": c - p, "beaufort": c + p, "variant-beaufort": p - c}[sign] % 26
            out.append(("u", kl, v))
        elif base == "b":  # S(c) = P(p) (+) S(kl)
            v = {"vigenere": c - kl, "beaufort": kl - c, "variant-beaufort": c + kl}[sign] % 26
            out.append(("u", p, v))
        elif base == "c":  # C(c) = S(p) (+) C(kl)
            if sign == "vigenere":  # C(c) - C(kl) = p
                out.append(("d", c, kl, p % 26))
            elif sign == "beaufort":  # C(c) = C(kl) - p  ->  C(kl) - C(c) = p
                out.append(("d", kl, c, p % 26))
            else:  # C(c) = p - C(kl)  ->  C(c) + C(kl) = p
                out.append(("s", c, kl, p % 26))
        else:
            raise ValueError(cell)
    return out


def solve(cons):
    adj = {}
    for con in cons:
        for x in con[1:-1]:
            adj.setdefault(x, []).append(con)
    letters = sorted(adj)
    seen = set()
    comps = []
    for l in letters:
        if l in seen:
            continue
        stack, comp = [l], []
        seen.add(l)
        while stack:
            a = stack.pop()
            comp.append(a)
            for con in adj[a]:
                for b in con[1:-1]:
                    if b not in seen:
                        seen.add(b)
                        stack.append(b)
        comps.append(comp)
    options = []
    for comp in comps:
        root = comp[0]
        opts = []
        for r in range(26):
            val = {root: r}
            stack = [root]
            ok = True
            while stack and ok:
                a = stack.pop()
                for con in adj[a]:
                    if con[0] == "u":
                        if val[con[1]] != con[2]:
                            ok = False
                            break
                        continue
                    _, x, y, k = con
                    for (known, other) in ((x, y), (y, x)):
                        if known not in val:
                            continue
                        if con[0] == "d":  # X(x) - X(y) = k
                            want = (val[x] - k) % 26 if known == x else (val[y] + k) % 26
                        else:  # X(x) + X(y) = k
                            want = (k - val[known]) % 26
                        if other in val:
                            if val[other] != want:
                                ok = False
                        else:
                            val[other] = want
                            stack.append(other)
                    if not ok:
                        break
            if ok and len(set(val.values())) == len(val):
                opts.append(frozenset(val.values()))
        if not opts:
            return False
        options.append(sorted(set(opts), key=len))
    options.sort(key=len)

    def bt(k, used):
        if k == len(options):
            return True
        return any(bt(k + 1, used | o) for o in options[k] if not (used & o))

    return bt(0, frozenset())


def check_d_witness(sign, lag, ct, witness):
    pos = {ch: i for i, ch in enumerate(witness) if ch != "."}
    # Letters absent from the witness cancelled out of every constraint; give
    # them the unused values (any order works) so the check covers them too.
    free_vals = [v for v in range(26) if witness[v] == "."]
    for ch in map(chr, range(65, 91)):
        if ch not in pos:
            pos[ch] = free_vals.pop()
    for i, p in ANCH.items():
        if i < lag:
            continue
        c, kl = chr(65 + ct[i]), chr(65 + ct[i - lag])
        P, C, K = pos[chr(65 + p)], pos[c], pos[kl]
        want = {"vigenere": (P + K), "beaufort": (K - P), "variant-beaufort": (P - K)}[sign] % 26
        if C != want:
            return False
    return True


def main():
    data = json.load(open(sys.argv[1]))
    ct = [ord(ch) - 65 for ch in CT]
    rows = {(r["cell"], r["sign"], r["lag"]): r for r in data["k4_cells"]}
    agree = disagree = 0
    bad = []
    for cell in ("a", "b", "c", "e-a", "e-b", "e-c"):
        for sign in SIGNS:
            for lag in range(1, 97):
                cons = constraints(cell, sign, lag, ct)
                mine = "solvable" if solve(cons) else "impossible"
                theirs = rows[(cell, sign, lag)]["verdict"]
                if mine == theirs:
                    agree += 1
                else:
                    disagree += 1
                    bad.append((cell, sign, lag, mine, theirs))
    dw_ok = dw_bad = 0
    for (cell, sign, lag), r in rows.items():
        if cell == "d" and r["verdict"] == "solvable":
            if check_d_witness(sign, lag, ct, r["witness_alphabet"]):
                dw_ok += 1
            else:
                dw_bad += 1
    out = {"k4_cells_agree": agree, "k4_cells_disagree": disagree, "disagreements": bad,
           "d_witnesses_verified": dw_ok, "d_witnesses_failed": dw_bad}
    if len(sys.argv) > 2:
        sh = json.load(open(sys.argv[2]))
        summ = {(s["cell"], s["sign"]): s for s in data["summary"]}
        sa = sd = 0
        sbad = []
        for entry in sh["shuffles"]:
            seed, sct = entry["seed"], [ord(ch) - 65 for ch in entry["ciphertext"]]
            for cell in ("a", "b", "c", "e-a", "e-b", "e-c"):
                for sign in SIGNS:
                    n = sum(solve(constraints(cell, sign, lag, sct)) for lag in range(1, 97))
                    rust = summ[(cell, sign)]["shuffle_counts"][seed - 1]
                    if n == rust:
                        sa += 1
                    else:
                        sd += 1
                        sbad.append((seed, cell, sign, n, rust))
        out.update({"shuffle_counts_agree": sa, "shuffle_counts_disagree": sd,
                    "shuffle_disagreements": sbad, "shuffle_seeds_checked": len(sh["shuffles"])})
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()
