#!/usr/bin/env python3
"""Quagmire III, Vigenere (equivalently variant Beaufort) sign, any single
alphabet M on both sides: M(c) - M(p) = k[col] (mod 26).

Decides every period 1..96 independently of the repo:
  * impossible if the general periodic substitution test fails, or if the
    self-encryption rule fires (a column holding S->S or K->K has key 0, so
    every anchor in it must encrypt to itself);
  * otherwise exact backtracking over M with an explicit, re-verified witness.
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import audit as A  # local fresh-code module in this directory

ct = [A.L(ch) for ch in A.CT_TEXT]
pairs = A.anchor_pairs(ct)


def solve(period, budget=10_000_000):
    cols = {}
    for pos, p, c in pairs:
        cols.setdefault(pos % period, []).append((p, c))
    eqs = [(col, p, c) for col, lst in cols.items() if len(lst) > 1 for p, c in lst]
    if not eqs:
        return "solvable", {"note": "no column holds two anchors"}
    letters = []
    for _, p, c in eqs:
        for x in (p, c):
            if x not in letters:
                letters.append(x)
    nodes = [0]

    def propagate(M, key):
        changed = True
        while changed:
            changed = False
            for col, p, c in eqs:
                if p in M and c in M:
                    k = (M[c] - M[p]) % 26
                    if key.setdefault(col, k) != k:
                        return False
                elif col in key and (p in M or c in M):
                    x, v = (c, (M[p] + key[col]) % 26) if p in M else (p, (M[c] - key[col]) % 26)
                    if v in M.values():
                        return False
                    M[x] = v
                    changed = True
        return True

    def dfs(M, key, first):
        nodes[0] += 1
        if nodes[0] > budget:
            raise TimeoutError
        todo = [x for x in letters if x not in M]
        if not todo:
            return M, key
        x = todo[0]
        for v in ([0] if first else range(26)):  # translation symmetry: first letter at 0
            if v in M.values():
                continue
            M2, k2 = dict(M), dict(key)
            M2[x] = v
            if propagate(M2, k2):
                r = dfs(M2, k2, False)
                if r:
                    return r
        return None

    try:
        r = dfs({}, {}, True)
    except TimeoutError:
        return "undecided", {"nodes": nodes[0]}
    if not r:
        return "impossible", {"stage": "exhaustive search", "nodes": nodes[0]}
    M, _ = r
    used = set(M.values())
    free = [v for v in range(26) if v not in used]
    for x in range(26):
        if x not in M:
            M[x] = free.pop()
    key = [0] * period
    for col, p, c in eqs:
        key[col] = (M[c] - M[p]) % 26
    # verify every anchor (all columns) by encryption with a full alphabet
    inv = {v: x for x, v in M.items()}
    for pos, p, c in pairs:
        col = pos % period
        if col in cols and len(cols[col]) == 1:
            key[col] = (M[c] - M[p]) % 26
    for pos, p, c in pairs:
        assert inv[(M[p] + key[pos % period]) % 26] == c
    alphabet = "".join(A.CH(inv[v]) for v in range(26))
    return "solvable", {"alphabet": alphabet, "key": key, "nodes": nodes[0]}


def main():
    rows = {}
    for period in range(1, 97):
        if not A.general_periodic_ok(pairs, period):
            rows[period] = {"status": "impossible", "stage": "general periodic substitution"}
            continue
        rule = A.q3_vig_selfenc_rule(pairs, period)
        if rule:
            rows[period] = {"status": "impossible", "stage": "self-encryption rule", **rule}
            continue
        st, info = solve(period)
        rows[period] = {"status": st, **info}
    imp = [p for p, r in rows.items() if r["status"] == "impossible"]
    sol = [p for p, r in rows.items() if r["status"] == "solvable"]
    und = [p for p, r in rows.items() if r["status"] == "undecided"]
    by_rule_only = [p for p, r in rows.items() if r.get("stage") == "self-encryption rule"]
    out = {"impossible": A.compress(imp), "solvable": A.compress(sol), "undecided": und,
           "decided_by_selfenc_rule_after_general_test": A.compress(by_rule_only),
           "rows": rows}
    json.dump(out, open(os.path.join(HERE, "q3_vig_extension.json"), "w"), indent=1)
    print(json.dumps({k: out[k] for k in out if k != "rows"}, indent=1))
    for p in (30, 41):
        print(p, rows[p])


if __name__ == "__main__":
    main()
