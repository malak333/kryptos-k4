#!/usr/bin/env python3
"""Independent re-check (no shared code with the Rust scorer) for H10-01.

1. For K4 G4/G3 example windows reported as fitting, rebuild the stream by the
   recurrence, construct explicit alphabets by an independent backtracking
   search, and re-encrypt the 24 anchors.
2. For a sample of K4 windows at small (m, L), recount fits for every variant
   and sign by brute force in pure Python and compare with the Rust counts.
"""
import itertools, json, sys, random

CT = "OBKRUOXOGHULBSOLIFBBWFLRVQQPRNGKSSOTWTQSJQSSEKZZWATJKLUDIAWINFBNYPVTTMZFPKWGDKZXTJCDIGKUHUAUEKCAR"
ANCH = [(21 + i, ch) for i, ch in enumerate("EASTNORTHEAST")] + [(63 + i, ch) for i, ch in enumerate("BERLINCLOCK")]
A = lambda ch: ord(ch) - 65


def stream(m, L, window):
    s = {21 + j: window[j] for j in range(L)}
    for i in range(21 + L, 74):
        s[i] = (s[i - L] + s[i - L + 1]) % m
    return [s[p] for p, _ in ANCH]


def g(sign, a, k):
    return {"vigenere": (a + k) % 26, "beaufort": (k - a) % 26, "variant": (a - k) % 26}[sign]


def fits_g1(sign, ks, ct):
    v2c, c2v = {}, {}
    for (pos, p), k in zip(ANCH, ks):
        v, c = g(sign, A(p), k), A(ct[pos])
        if v2c.setdefault(v, c) != c or c2v.setdefault(c, v) != v:
            return False
    return True


def fits_g2(sign, ks, ct):
    p2u, u2p = {}, {}
    for (pos, p), k in zip(ANCH, ks):
        c = A(ct[pos])
        u = {"vigenere": (c - k) % 26, "beaufort": (k - c) % 26, "variant": (c + k) % 26}[sign]
        if p2u.setdefault(A(p), u) != u or u2p.setdefault(u, A(p)) != A(p):
            return False
    return True


def solve_two(sign, ks, ct, one_alphabet):
    """Returns an explicit assignment {node: value} or None.
    Nodes are ('P', letter)/('C', letter), or ('X', letter) for G3 (P is C).
    Per component: try every value of its first node, propagate along the
    constraints (each constraint fixes the neighbour uniquely), keep consistent
    and internally injective options; then backtrack across components."""
    cons = []
    for (pos, p), k in zip(ANCH, ks):
        a = ("X" if one_alphabet else "P", A(p))
        b = ("X" if one_alphabet else "C", A(ct[pos]))
        cons.append((a, b, k))
    adj = {}
    for a, b, k in cons:
        adj.setdefault(a, []).append((b, k, "fwd"))
        adj.setdefault(b, []).append((a, k, "back"))
    comps, seen = [], set()
    for n in adj:
        if n in seen:
            continue
        comp, q = [], [n]
        seen.add(n)
        while q:
            x = q.pop()
            comp.append(x)
            for y, _, _ in adj[x]:
                if y not in seen:
                    seen.add(y)
                    q.append(y)
        comps.append(comp)

    def nbr_value(x_val, k, direction):
        # fwd: x is plain-side node, neighbour is cipher-side: c = g(p, k)
        if direction == "fwd":
            return g(sign, x_val, k)
        # back: x is cipher-side, neighbour is plain-side: solve g(p, k) = x_val
        return [p for p in range(26) if g(sign, p, k) == x_val][0]

    options = []
    for comp in comps:
        opts = []
        root = comp[0]
        for v0 in range(26):
            val = {root: v0}
            stack, okc = [root], True
            while stack and okc:
                x = stack.pop()
                for y, k, d in adj[x]:
                    vy = nbr_value(val[x], k, d)
                    if y in val:
                        if val[y] != vy:
                            okc = False
                            break
                    else:
                        val[y] = vy
                        stack.append(y)
            if not okc:
                continue
            groups = {}
            for (t, _), v in val.items():
                groups.setdefault(t, []).append(v)
            if all(len(v) == len(set(v)) for v in groups.values()):
                opts.append(val)
        if not opts:
            return None
        options.append(opts)

    used = {"P": set(), "C": set(), "X": set()}
    chosen = {}

    def rec(i):
        if i == len(options):
            return True
        for val in options[i]:
            if any(v in used[t] for (t, _), v in val.items()):
                continue
            for (t, _), v in val.items():
                used[t].add(v)
            chosen.update(val)
            if rec(i + 1):
                return True
            for (t, _), v in val.items():
                used[t].discard(v)
            for n in val:
                del chosen[n]
        return False

    return dict(chosen) if rec(0) else None


def reencrypt_ok(sign, ks, ct, assign, one_alphabet):
    for (pos, p), k in zip(ANCH, ks):
        pv = assign[("X" if one_alphabet else "P", A(p))]
        cv = assign[("X" if one_alphabet else "C", A(ct[pos]))]
        if g(sign, pv, k) != cv:
            return False
    vals = {}
    for (t, l), v in assign.items():
        vals.setdefault(t, []).append(v)
    return all(len(v) == len(set(v)) for v in vals.values())


def main():
    lin = json.load(open(sys.argv[1]))["rows"]
    out = {"example_fit_rechecks": [], "python_bruteforce_recounts": []}
    k4 = [r for r in lin if r["seed"] == 0]
    for r in k4:
        if r["fit"] == 0 or r["variant"] not in ("G3", "G4"):
            continue
        for w in r["example_windows"][:3]:
            ks = stream(r["m"], r["L"], w)
            sol = solve_two(r["sign"], ks, CT, r["variant"] == "G3")
            okk = sol is not None and reencrypt_ok(r["sign"], ks, CT, sol, r["variant"] == "G3")
            out["example_fit_rechecks"].append({"variant": r["variant"], "sign": r["sign"], "m": r["m"], "L": r["L"], "window": w, "alphabets_found": sol is not None, "reencrypts_24_anchors": okk})
    # pure-python brute force recount on small cells
    by = {(r["variant"], r["sign"], r["m"], r["L"]): r for r in k4}
    for (m, L) in [(10, 2), (10, 3), (10, 4), (26, 2), (26, 3)]:
        for var in ("G1", "G2", "G3", "G4"):
            for sign in ("vigenere", "beaufort", "variant"):
                cnt = 0
                for w in itertools.product(range(m), repeat=L):
                    ks = stream(m, L, w)
                    if var == "G1":
                        f = fits_g1(sign, ks, CT)
                    elif var == "G2":
                        f = fits_g2(sign, ks, CT)
                    else:
                        f = solve_two(sign, ks, CT, var == "G3") is not None
                    cnt += f
                rust = by[(var, sign, m, L)]["fit"]
                out["python_bruteforce_recounts"].append({"variant": var, "sign": sign, "m": m, "L": L, "python_fit": cnt, "rust_fit": rust, "agree": cnt == rust})
    out["all_rechecks_ok"] = all(x["reencrypts_24_anchors"] for x in out["example_fit_rechecks"])
    out["all_recounts_agree"] = all(x["agree"] for x in out["python_bruteforce_recounts"])
    json.dump(out, open(sys.argv[2], "w"), indent=1)
    print("rechecks", len(out["example_fit_rechecks"]), out["all_rechecks_ok"], "recounts", len(out["python_bruteforce_recounts"]), out["all_recounts_agree"])


if __name__ == "__main__":
    main()
