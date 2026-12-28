#!/usr/bin/env python3
"""Canonical forms of the (period, shift) cells.

The constraint system of every family in H10-03 depends only on which anchors
share a key column (and on the anchor letters, which are fixed). Column labels
are irrelevant, so two cells with the same partition of the 24 anchors into
columns are the same problem. This module computes that partition, and the
run-to-run offsets delta = i - j (run-1 index i, run-2 index j) realised in it.
"""
RUN1 = list(range(21, 34))
RUN2 = list(range(63, 74))
ANCH = RUN1 + RUN2


def colpos(pos, s):
    return pos + s if pos >= 63 else pos


def partition(p, s):
    cols = {}
    for idx, pos in enumerate(ANCH):
        cols.setdefault(colpos(pos, s) % p, []).append(idx)
    groups = sorted(tuple(g) for g in cols.values() if len(g) >= 2)
    return tuple(groups)


def checks(p, s):
    return sum(len(g) - 1 for g in partition(p, s))


def deltas(p, s):
    """Offsets i - j (i in 0..12 index into run 1, j in 0..10 into run 2) for
    which run-2 letter j shares a column with run-1 letter i."""
    out = set()
    for i in range(13):
        for j in range(11):
            if (21 + i) % p == (63 + s + j) % p:
                out.add(i - j)
    return tuple(sorted(out))


def classes():
    cl = {}
    for p in range(1, 27):
        for s in range(p):
            cl.setdefault(partition(p, s), []).append((p, s))
    return cl


if __name__ == "__main__":
    import json
    cl = classes()
    print(json.dumps({"cells": 351, "distinct_partitions": len(cl)}))
