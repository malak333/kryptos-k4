"""Controls, K4 cells and shuffle null for the H10-05 verifier.  Usage: python3 run_verify.py [nshuf]"""
import json
import random
import sys
import time

import fs

NSHUF = int(sys.argv[1]) if len(sys.argv) > 1 else 200
OUT = {}
t0 = time.time()


def set_anchor_text(pt):
    fs.ANCH = {i: pt[i] for i in list(range(21, 34)) + list(range(63, 74))}


def reset_anchor():
    fs.ANCH = fs.anchors()


def plant(rng, reading, enc_pair, sq_first, sq_second):
    """Random plaintext, encrypt under the pairing of `reading`; gap letters random."""
    pt = [rng.choice(fs.AL) for _ in range(fs.N)]
    ct = [rng.choice(fs.AL) for _ in range(fs.N)]
    if reading in ("G0", "G1"):
        p = int(reading[1])
        pairs = [(i, i + 1) for i in range(p, fs.N - 1, 2)]
    else:
        p1, p2 = int(reading[1]), int(reading[2])
        pairs = [(i, i + 1) for i in range(p1, 34, 2) if i + 1 <= 34]
        pairs += [(i, i + 1) for i in range(62 if p2 == 0 else 63, fs.N - 1, 2)]
    for i, j in pairs:
        pt[i] = rng.choice(sq_first)
        pt[j] = rng.choice(sq_second)
        ct[i], ct[j] = enc_pair(pt[i], pt[j])
    return "".join(pt), "".join(ct)


READ_G = ["G0", "G1", "R00", "R01", "R10", "R11"]

# ------------------------------------------------ lemma brute force (own encoder)
rng = random.Random(12345)
viol = 0
cnt = 0
for _ in range(20000):
    S1, S2 = fs.rand_sq(rng), fs.rand_sq(rng)
    for orient in "VH":
        for order in ("nat", "rev"):
            for deg in "TS":
                a = rng.choice(list(S1.pos))
                b = rng.choice(list(S2.pos))
                x, y = fs.ts_enc(S1, S2, a, b, orient, order, deg)
                cnt += 1
                ra, ca = S1.pos[a]
                rb, cb = S2.pos[b]
                degen = (ca == cb) if orient == "V" else (ra == rb)
                if degen:
                    if (x, y) != ((a, b) if deg == "T" else (b, a)):
                        viol += 1
                else:
                    if order == "nat" and (x == a or y == b):
                        viol += 1
                    if order == "rev" and (x == b or y == a):
                        viol += 1
OUT["lemma_bruteforce"] = {"digraphs": cnt, "violations": viol}
print("lemma", cnt, viol, flush=True)

# ------------------------------------------------ two-square planted control (lemma must never fire)
tsc = {"planted": 0, "false_kills": 0, "random_text_killed": 0, "random_texts": 0}
for orient in "VH":
    for order in ("nat", "rev"):
        for deg in "TS":
            for reading in READ_G:
                for t in range(20):
                    S1, S2 = fs.rand_sq(rng), fs.rand_sq(rng)
                    pt, ct = plant(rng, reading, lambda a, b: fs.ts_enc(S1, S2, a, b, orient, order, deg),
                                   list(S1.pos), list(S2.pos))
                    set_anchor_text(pt)
                    tsc["planted"] += 1
                    if fs.ts_lemma_kill(ct, reading, order, deg):
                        tsc["false_kills"] += 1
                    # random text with these anchors
                    rt = "".join(rng.choice(fs.AL) for _ in range(fs.N))
                    tsc["random_texts"] += 1
                    if fs.ts_lemma_kill(rt, reading, order, deg):
                        tsc["random_text_killed"] += 1
reset_anchor()
OUT["two_square_control"] = tsc
print("ts control", tsc, flush=True)

# ------------------------------------------------ standard-P four-square control
fsc = {}
for pname, P in (("IJ", fs.std_ij()), ("noQ", fs.std_noq())):
    acc = 0
    tot = 0
    rand_rej = 0
    rand_tot = 0
    rtxt_imp = 0
    for reading in READ_G:
        for t in range(20):
            C1, C2 = fs.rand_sq(rng), fs.rand_sq(rng)
            pt, ct = plant(rng, reading, lambda a, b: fs.fs_enc(P, C1, C2, P, a, b), list(P.pos), list(P.pos))
            set_anchor_text(pt)
            ok, why = fs.fs_std_check(ct, reading, P)
            tot += 1
            acc += ok
            # random keys rejected on planted text: decrypt anchors with random C1', C2'
            for _ in range(10):
                D1, D2 = fs.rand_sq(rng), fs.rand_sq(rng)
                ap, _ = fs.build_pairs(ct, reading, False)
                bad = False
                for (i, j, a, b, x, y) in ap:
                    if x not in D1.pos or y not in D2.pos:
                        bad = True
                        break
                    pa, pb = fs.fs_dec(P, D1, D2, P, x, y)
                    if (a and pa != a) or (b and pb != b):
                        bad = True
                        break
                rand_tot += 1
                rand_rej += bad
            rt = "".join(rng.choice(fs.AL) for _ in range(fs.N))
            rtxt_imp += (not fs.fs_std_check(rt, reading, P)[0])
    reset_anchor()
    fsc[pname] = {"planted_accepted": acc, "planted": tot, "random_keys_rejected": rand_rej,
                  "random_keys": rand_tot, "random_texts_impossible": rtxt_imp, "random_texts": tot}
OUT["four_square_std_control"] = fsc
print("fs std control", fsc, flush=True)

# ------------------------------------------------ free four-square control
ffc = {"planted": 0, "accepted": 0, "witness_verified": 0, "random_text_impossible": 0, "random_text_undecided": 0}
for reading in READ_G + ["R00'", "R10'"]:
    for t in range(15):
        P1, C1, C2, P2 = (fs.rand_sq(rng) for _ in range(4))
        base = reading.rstrip("'")
        pt, ct = plant(rng, base, lambda a, b: fs.fs_enc(P1, C1, C2, P2, a, b), list(P1.pos), list(P2.pos))
        set_anchor_text(pt)
        st, w, nodes = fs.fs_free_solve(ct, reading, want_witness=True, budget=2000000)
        ffc["planted"] += 1
        ffc["accepted"] += (st == "solvable")
        if st == "solvable" and fs.fs_verify_witness(ct, reading, w)[0]:
            ffc["witness_verified"] += 1
        rt = "".join(rng.choice(fs.AL) for _ in range(fs.N))
        st2, _, _ = fs.fs_free_solve(rt, reading, budget=200000)
        ffc["random_text_impossible"] += (st2 == "impossible")
        ffc["random_text_undecided"] += (st2 == "undecided")
reset_anchor()
OUT["four_square_free_control"] = ffc
print("fs free control", ffc, flush=True)

# ------------------------------------------------ K4 cells
k4 = {}
for reading in fs.ALL_READINGS:
    row = {}
    for pname, P in (("IJ", fs.std_ij()), ("noQ", fs.std_noq())):
        ok, why = fs.fs_std_check(fs.CT, reading, P)
        ok2, why2 = fs.fs_std_check(fs.CT, reading, P, member=False)
        row["std_" + pname] = [ok, why, ok2, why2]
    for mem in (True, False):
        st, w, nodes = fs.fs_free_solve(fs.CT, reading, member=mem, want_witness=True, budget=5_000_000)
        ver = fs.fs_verify_witness(fs.CT, reading, w, member=mem)[0] if st == 'solvable' else None
        row["free_member" if mem else "free_nomember"] = [st, nodes, ver,
                                                         {s: "".join("".join(r) for r in w[s].g) for s in fs.SQS} if st == 'solvable' else None]
    for orient in "VH":
        for order in ("nat", "rev"):
            for deg in "TS":
                row[f"ts_{orient}_{order}_{deg}"] = fs.ts_lemma_kill(fs.CT, reading, order, deg)
    k4[reading] = row
    print(reading, {k: (v[0] if isinstance(v, list) and v and not isinstance(v[0], tuple) else v) for k, v in row.items()}, flush=True)
OUT["k4"] = k4

# ------------------------------------------------ shuffle null
null = {}
for seed in range(1, NSHUF + 1):
    L = list(fs.CT)
    random.Random(seed).shuffle(L)
    txt = "".join(L)
    for reading in fs.ALL_READINGS:
        d = null.setdefault(reading, {})
        for pname, P in (("IJ", fs.std_ij()), ("noQ", fs.std_noq())):
            k = "std_" + pname
            d.setdefault(k, 0)
            d[k] += (not fs.fs_std_check(txt, reading, P)[0])
        st, _, _ = fs.fs_free_solve(txt, reading, budget=300000)
        d.setdefault("free_" + st, 0)
        d["free_" + st] += 1
        for order in ("nat", "rev"):
            for deg in "TS":
                k = f"ts_{order}_{deg}_lemmakilled"
                d.setdefault(k, 0)
                d[k] += bool(fs.ts_lemma_kill(txt, reading, order, deg))
    if seed % 20 == 0:
        print("null seed", seed, round(time.time() - t0), flush=True)
OUT["null"] = null
OUT["nshuf"] = NSHUF
OUT["seconds"] = round(time.time() - t0, 1)
json.dump(OUT, open("verify_out.json", "w"), indent=1)
print(json.dumps(null, indent=1))
