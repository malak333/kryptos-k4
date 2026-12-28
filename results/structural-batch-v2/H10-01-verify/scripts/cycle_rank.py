"""Cycle rank (E - V + components) of the G4 bipartite anchor graph for K4 and
shuffles 1..200. The shuffle order comes from the Rust binary (ChaCha8 + SliceRandom),
so this script reads ciphertexts printed by `vgromark shuffles`; if absent, K4 only."""
import sys
CT = "OBKRUOXOGHULBSOLIFBBWFLRVQQPRNGKSSOTWTQSJQSSEKZZWATJKLUDIAWINFBNYPVTTMZFPKWGDKZXTJCDIGKUHUAUEKCAR"
PT = [(21+i, ch) for i, ch in enumerate("EASTNORTHEAST")] + [(63+i, ch) for i, ch in enumerate("BERLINCLOCK")]
def rank(ct):
    par = {}
    def f(x):
        while par.setdefault(x, x) != x: x = par[x]
        return x
    cyc = 0
    for pos, p in PT:
        a, b = f('P'+p), f('C'+ct[pos])
        if a == b: cyc += 1
        else: par[a] = b
    return cyc
print(0, rank(CT))
