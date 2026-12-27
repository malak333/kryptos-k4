"""Plants by the verifier's encryption, scanned by the SCORER's wstop functions (and by the verifier's)."""
import sys, json, random
sys.path.insert(0, "results/key-source-batch-v1/g2-schedules-verify/common")
sys.path.insert(0, "results/key-source-batch-v1/g2-schedules-verify/H9-10")
import vc
from verify_h910 import TABS, WS, idx_restart, idx_delete, free_cells, keymat, wcount, g_cells
sys.path.insert(0, "results/key-source-batch-v1/g2-schedules/common")
sys.path.insert(0, "results/key-source-batch-v1/g2-schedules/H9-10")
import reg, wstop
rnd = random.Random(10101)
LBL = {t.label(): i for i, t in enumerate(TABS)}
out = []

def make_ct(enc_at):  # enc_at(q, p) -> cipher letter for non-W q ; W's inserted (never enciphered)
    pt = vc.anchored_plain(rnd)
    return "".join("W" if q in WS else enc_at(q, pt[q]) for q in range(97)), pt

def check_free(name, ti, var, per, key):
    T = TABS[ti]; f = (idx_restart if var == "a" else idx_delete)(WS, per)
    ct, pt = make_ct(lambda q, p: T.e(p, key[f(q)]))
    O = wstop.offset_matrix(ct, reg.ANCHORS)
    sc = [c for c in wstop.run_free(O, WS) if c["variant"] == var and c["period"] == per and c["tableau_set"] == "Treg"][0]
    mine = [c for c in free_cells(keymat(ct), WS) if c["variant"] == var and c["period"] == per and c["set"] == "Treg"][0]
    g = wstop.run_g(ct, reg.ANCHORS, WS)[f"{var}/{'L' if var == 'a' else 'p'}{per}"]
    rec = {"plant": name, "tableau": T.label(), "variant": var, "period": per, "scorer_survives": ti in sc["survivors"],
           "scorer_survivors": [TABS[i].label() for i in sc["survivors"]][:10], "verifier_survives": ti in mine["survivors"],
           "scorer_G_cell_solvable": g}
    print(rec); out.append(rec); assert rec["scorer_survives"] and rec["verifier_survives"] and g

KV = LBL["vigenere pt=kryptos ct=kryptos"]
check_free("registered (a) KRYPTOS Vig p6", KV, "a", 6, [rnd.randrange(26) for _ in range(6)])
check_free("registered (b) KRYPTOS Vig p6", KV, "b", 6, [rnd.randrange(26) for _ in range(6)])
check_free("(a) L=15 mixed", rnd.randrange(4107), "a", 15, [rnd.randrange(26) for _ in range(15)])
check_free("(a) L=13 beaufort", LBL["beaufort pt=enigma ct=standard"], "a", 13, [rnd.randrange(26) for _ in range(13)])
check_free("(b) p=46 mixed", rnd.randrange(4107), "b", 46, [rnd.randrange(26) for _ in range(46)])
check_free("(b) p=33 variant", LBL["variant-beaufort pt=standard ct=kryptos"], "b", 33, [rnd.randrange(26) for _ in range(33)])
check_free("(b) p=1", rnd.randrange(4107), "b", 1, [rnd.randrange(26)])
# (c) W-count plants
for _ in range(3):
    ti, a, b = rnd.randrange(4107), rnd.randrange(26), rnd.randrange(1, 26); T = TABS[ti]
    ct, pt = make_ct(lambda q, p: T.e(p, a + b * sum(1 for w in WS if w < q)))
    wc = wstop.run_wcount(wstop.offset_matrix(ct, reg.ANCHORS))
    rec = {"plant": "(c) W-count", "tableau": T.label(), "a": a, "b": b,
           "scorer_found": any(f["tableau_index"] == ti and f["a"] == a and f["b"] == b for f in wc["full"]),
           "verifier_found": (ti, a, b) in wcount(keymat(ct), WS)[1]}
    print(rec); out.append(rec); assert rec["scorer_found"] and rec["verifier_found"]
# G plants: arbitrary random permutation per key column
def perm(): l = list(range(26)); rnd.shuffle(l); return l
for name, colf, cell in (("G (a) L=8", idx_restart(WS, 8), "a/L8"), ("G (b) p=33", idx_delete(WS, 33), "b/p33"),
                         ("G (b) p=15", idx_delete(WS, 15), "b/p15"),
                         ("G (c) segment-mono", lambda q: sum(1 for w in WS if w < q), "c/segment-mono")):
    P = {}
    ct, pt = make_ct(lambda q, p: chr(65 + P.setdefault(colf(q), perm())[vc.L(p)]))
    rec = {"plant": name, "scorer_solvable": wstop.run_g(ct, reg.ANCHORS, WS)[cell], "verifier_solvable": g_cells(ct, WS)[cell]}
    print(rec); out.append(rec); assert rec["scorer_solvable"] and rec["verifier_solvable"]
json.dump(out, open("plant_h910.json", "w"), indent=1)
print("ALL PLANTS RECOVERED")
