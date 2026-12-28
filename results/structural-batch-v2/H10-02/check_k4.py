#!/usr/bin/env python3
"""Independent re-implementation of the H10-02 K4 scoring (no repo code).

Rebuilds the 37 registered alphabets from the keyword list, the 4,107
tableaux, the implied keys, and decides every cell by its own Gaussian
elimination mod p (and, for the single-stream model, enumeration of the
run-1 solution space). Compares per-cell K4 fit counts and fitting tableau
labels with the Rust scorer's result_raw.json.
Usage: python3 check_k4.py result_raw.json
"""
import itertools
import json
import sys

CT = "OBKRUOXOGHULBSOLIFBBWFLRVQQPRNGKSSOTWTQSJQSSEKZZWATJKLUDIAWINFBNYPVTTMZFPKWGDKZXTJCDIGKUHUAUEKCAR"
PT = "EASTNORTHEAST" + "BERLINCLOCK"
POS = list(range(21, 34)) + list(range(63, 74))
RUNS = [(0, 13), (13, 11)]
KEYWORDS = ["KRYPTOS", "PALIMPSEST", "ABSCISSA", "IQLUSION", "UNDERGRUUND", "DIGETAL",
            "SHADOW", "LUCID", "MEMORY", "INVISIBLE", "LAYERTWO", "SANBORN", "SCHEIDT",
            "LANGLEY", "BERLIN", "CLOCK", "BERLINCLOCK", "WORLDCLOCK", "WELTZEITUHR",
            "URANIA", "ALEXANDERPLATZ", "MENGENLEHREUHR", "NORTHEAST", "EASTNORTHEAST",
            "COMPASS", "LODESTONE", "MAGNETIC", "EGYPT", "CAIRO", "GIZA", "PYRAMID",
            "TUTANKHAMUN", "CARTER", "HOWARDCARTER", "BERLINWALL", "ENIGMA"]
A = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"


def keyed(word):
    out = []
    for ch in word + A:
        if ch not in out:
            out.append(ch)
    return "".join(out)


alphs = [("standard", A)]
for w in KEYWORDS:
    a = keyed(w)
    if all(a != x for _, x in alphs):
        alphs.append((w.lower(), a))
assert len(alphs) == 37
SIGNS = ["vigenere", "beaufort", "variant-beaufort"]
tabs = [(s, pl, cl, pa, ca) for pl, pa in alphs for cl, ca in alphs for s in SIGNS]
assert len(tabs) == 4107


def key(sign, pa, ca, p, c):
    pi, ci = pa.index(p), ca.index(c)
    return {"vigenere": (ci - pi) % 26, "beaufort": (ci + pi) % 26,
            "variant-beaufort": (pi - ci) % 26}[sign]


def solve(rows, n, p):
    """rows: list of (coeffs, rhs) mod p. Returns None if inconsistent, else
    (particular solution, list of null-space basis vectors)."""
    M = [[c % p for c in co] + [rhs % p] for co, rhs in rows]
    piv = []
    r = 0
    for col in range(n):
        sel = next((i for i in range(r, len(M)) if M[i][col]), None)
        if sel is None:
            continue
        M[r], M[sel] = M[sel], M[r]
        inv = pow(M[r][col], p - 2, p)
        M[r] = [v * inv % p for v in M[r]]
        for i in range(len(M)):
            if i != r and M[i][col]:
                f = M[i][col]
                M[i] = [(a - f * b) % p for a, b in zip(M[i], M[r])]
        piv.append(col)
        r += 1
    if any(row[n] for row in M[r:]):
        return None
    free = [c for c in range(n) if c not in piv]
    part = [0] * n
    for i, pc in enumerate(piv):
        part[pc] = M[i][n]
    basis = []
    for fc in free:
        v = [0] * n
        v[fc] = 1
        for i, pc in enumerate(piv):
            v[pc] = (-M[i][fc]) % p
        basis.append(v)
    return part, basis


def rows_for(keys, r, affine, runs):
    rows = []
    for s, ln in runs:
        for t in range(r, ln):
            i = s + t
            co = [keys[i - j] for j in range(1, r + 1)] + ([1] if affine else [])
            rows.append((co, keys[i]))
    return rows


def fits(keys, m, r, affine, model):
    if m == 10 and any(k > 9 for k in keys):
        return False
    primes = (2, 13) if m == 26 else (2, 5)
    n = r + (1 if affine else 0)
    for p in primes:
        if model == "within":
            if solve(rows_for(keys, r, affine, RUNS), n, p) is None:
                return False
            continue
        sol = solve(rows_for(keys, r, affine, RUNS[:1]), n, p)
        if sol is None:
            return False
        part, basis = sol
        km = [k % p for k in keys]
        ok_any = False
        for coefs in itertools.product(range(p), repeat=len(basis)):
            x = [(part[j] + sum(c * b[j] for c, b in zip(coefs, basis))) % p for j in range(n)]
            b = x[r] if affine else 0
            seq = km[:13]
            good = True
            for t in range(13, 53):
                v = (b + sum(x[j - 1] * seq[t - j] for j in range(1, r + 1))) % p
                seq.append(v)
                if t >= 42 and v != km[13 + t - 42]:
                    good = False
                    break
            if good:
                ok_any = True
                break
        if not ok_any:
            return False
    return True


def main():
    raw = json.load(open(sys.argv[1]))
    rust = {c["cell"]: c["k4_fits"] for c in raw["cells"]}
    rust_labels = {d["cell"]: sorted(f["tableau"] for f in d["fits"]) for d in raw["k4"]["fit_details"]}
    all_keys = [[key(s, pa, ca, PT[j], CT[POS[j]]) for j in range(24)] for s, _, _, pa, ca in tabs]
    mism = 0
    out = {}
    for model in ("within", "single"):
        for m in (26, 10):
            for r in range(1, 8):
                for affine in (False, True):
                    name = f"m{m}-r{r}-{'affine' if affine else 'linear'}-{model}"
                    labels = sorted(f"{s} pt={pl} ct={cl}" for (s, pl, cl, _, _), k in zip(tabs, all_keys)
                                    if fits(k, m, r, affine, model))
                    ok = len(labels) == rust[name] and labels == rust_labels.get(name, [])
                    mism += not ok
                    out[name] = {"python_fits": len(labels), "rust_fits": rust[name], "same_tableaux": ok}
                    print(name, len(labels), rust[name], "OK" if ok else "MISMATCH")
    print("mismatches:", mism)
    json.dump({"mismatches": mism, "cells": out}, open("check_k4.json", "w"), indent=1)


if __name__ == "__main__":
    main()
