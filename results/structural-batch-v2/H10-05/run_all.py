"""Score H10-05 on K4, run the planted control and the ciphertext-shuffle null.

Usage: python3 run_all.py [n_null]   (default 200 shuffles, seeds 1..n_null)
Writes cells_k4.json, control.json, null.json in this directory.
"""
import json
import multiprocessing as mp
import random
import sys
import time

from squares import (ALIGNMENTS, ANCH, CT, FOUR_SQUARE, LET, STD_IJ, STD_NOQ, al_name, build,
                     decide, make_cipher, ts_variant, verify_witness, required_sets)

BUDGET = 2 * 10**6          # search nodes per K4 cell
PLANT_BUDGET = 2 * 10**5    # per planted control text
RAND_BUDGET = 5000          # per uniformly random control text
NULL_BUDGET = 5000          # per cell in the shuffle null (undecided beyond this, disclosed)


def variants():
    out = [("FS-std-IJ", FOUR_SQUARE, {0: STD_IJ, 3: STD_IJ}),
           ("FS-std-noQ", FOUR_SQUARE, {0: STD_NOQ, 3: STD_NOQ}),
           ("FS-free", FOUR_SQUARE, None)]
    for o in "VH":
        for order in ("nat", "rev"):
            for d in "TS":
                v = ts_variant(o, order, d)
                out.append(("TS-%s-%s-%s" % (o, order, d), v, None))
    return out


VARS = variants()
READINGS = [(al, False) for al in ALIGNMENTS] + [(al, True) for al in ALIGNMENTS if al[0] == "R"]


def rname(al, fg):
    return al_name(al) + ("'" if fg else "")


def run_cell(args):
    vi, al, fg, ct, anch, budget = args
    key, v, fx = VARS[vi]
    r = decide(v, ct, anch, al, fixed=fx, budget=budget, free_gap_partner=fg)
    return key, rname(al, fg), r


# ---------------------------------------------------------------- control
def planted(vi, al, rng):
    key, v, fx = VARS[vi]
    n = len(v["squares"])
    grids = []
    for s in range(n):
        if fx and s in fx:
            grids.append(fx[s])
        else:
            L = list(LET)
            rng.shuffle(L)
            grids.append("".join(L[:25]))
    table, _ = make_cipher(v, grids)
    s1, s2 = v["pt"]
    ct = [None] * 97
    pt = [None] * 97
    if al[0] == "G":
        pairs = [(i, i + 1) for i in range(al[1], 96, 2)]
    else:
        _, a1, a2 = al
        pairs = [(i, i + 1) for i in range(a1, 96, 2) if i <= 33] + \
                [(i, i + 1) for i in range(a2, 96, 2) if i + 1 >= 63]
    for (i, j) in pairs:
        p = (rng.choice(grids[s1]), rng.choice(grids[s2]))
        pt[i], pt[j] = p
        ct[i], ct[j] = table[p]
    for i in range(97):
        if ct[i] is None:            # unpaired end letter or gap null
            ct[i] = rng.choice(LET)
            pt[i] = ct[i]
    anch = {i: pt[i] for i in ANCH}
    return "".join(ct), anch, grids


def control_job(args):
    vi, al, seed = args
    rng = random.Random(seed)
    key, v, fx = VARS[vi]
    ct, anch, grids = planted(vi, al, rng)
    r = decide(v, ct, anch, al, fixed=fx, budget=PLANT_BUDGET)
    # rejection: random full configurations of the family checked on the planted text
    items, member = build(ct, anch, al)
    rej = 0
    for t in range(50):
        g = []
        for s in range(len(v["squares"])):
            if fx and s in fx:
                g.append(fx[s])
            else:
                L = list(LET)
                rng.shuffle(L)
                g.append("".join(L[:25]))
        ok, _ = verify_witness(v, g, ct, anch, items, member)
        rej += (not ok)
    # discriminating power: a uniformly random 97-letter text with the planted anchors
    rct = "".join(rng.choice(LET) for _ in range(97))
    rr = decide(v, rct, anch, al, fixed=fx, budget=RAND_BUDGET)
    return key, al_name(al), r["verdict"], r["anchor_level"], rej, rr["verdict"]


def main():
    n_null = int(sys.argv[1]) if len(sys.argv) > 1 else 200
    pool = mp.Pool(max(1, mp.cpu_count() - 1))
    t0 = time.time()

    # K4 cells
    jobs = [(vi, al, fg, CT, ANCH, BUDGET) for vi in range(len(VARS)) for (al, fg) in READINGS]
    k4 = {}
    for key, rn, r in pool.map(run_cell, jobs):
        k4.setdefault(key, {})[rn] = r
    json.dump(k4, open("cells_k4.json", "w"), indent=1)
    print("K4 done", round(time.time() - t0, 1), flush=True)

    # control: 20 planted texts per (variant, alignment) incl. per-run
    cjobs = [(vi, al, 1000 * vi + 10 * k + t) for vi in range(len(VARS))
             for k, al in enumerate(ALIGNMENTS) for t in range(20)]
    ctl = {}
    for key, an, verdict, alev, rej, rverdict in pool.map(control_job, cjobs, chunksize=4):
        d = ctl.setdefault(key, {}).setdefault(an, dict(planted_accepted=0, planted_anchor_consistent=0, planted_total=0,
                                                         random_configs_rejected=0, random_configs_total=0,
                                                         random_text_verdicts={}))
        d["planted_total"] += 1
        d["planted_accepted"] += verdict == "solvable"
        d["planted_anchor_consistent"] += alev == "consistent"
        d["random_configs_rejected"] += rej
        d["random_configs_total"] += 50
        d["random_text_verdicts"][rverdict] = d["random_text_verdicts"].get(rverdict, 0) + 1
    json.dump(ctl, open("control.json", "w"), indent=1)
    print("control done", round(time.time() - t0, 1), flush=True)

    # shuffle null: seeds 1..n_null, random.Random(seed).shuffle(list(CT)), anchors at same positions
    njobs = []
    for seed in range(1, n_null + 1):
        L = list(CT)
        random.Random(seed).shuffle(L)
        sct = "".join(L)
        for vi in range(len(VARS)):
            for (al, fg) in READINGS:
                if fg and VARS[vi][0] == "FS-free":
                    continue  # R' skipped for FS-free in the null (cost); K4's own R' cells are decided
                njobs.append((vi, al, fg, sct, ANCH, NULL_BUDGET))
    null = {}
    for key, rn, r in pool.map(run_cell, njobs, chunksize=8):
        d = null.setdefault(key, {}).setdefault(rn, {})
        d[r["verdict"]] = d.get(r["verdict"], 0) + 1
    json.dump(null, open("null.json", "w"), indent=1)
    print("null done", round(time.time() - t0, 1), flush=True)


if __name__ == "__main__":
    main()
