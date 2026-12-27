import sys, json, random
sys.path.insert(0, "results/key-source-batch-v1/g5-layout-text/common")
from g5lib import *

LINES = ["ECDMRIPFEIMEHNLSSTTRTVDOHW?OBKR", "UOXOGHULBSOLIFBBWFLRVQQPRNGKSSO",
         "TWTQSJQSSEKZZWATJKLUDIAWINFBNYP", "VTTMZFPKWGDKZXTJCDIGKUHUAUEKCAR"]
assert all(len(l) == 31 for l in LINES) and LINES[0][27:] == "OBKR"
assert "".join(LINES)[27:] == CT
W = 31
def cell_of(i): return divmod(27 + i, W)   # (row, col)
grid = {}  # (row,col) -> K4 index
for i in range(N): grid[cell_of(i)] = i
ROWS = 4

def base_orders():
    o = {}
    col_cells = lambda c: [r for r in range(ROWS) if (r, c) in grid]
    o["a cols TtB LtR"] = [grid[(r, c)] for c in range(W) for r in col_cells(c)]
    o["b cols BtT LtR"] = [grid[(r, c)] for c in range(W) for r in reversed(col_cells(c))]
    o["c cols TtB RtL"] = [grid[(r, c)] for c in reversed(range(W)) for r in col_cells(c)]
    o["d cols BtT RtL"] = [grid[(r, c)] for c in reversed(range(W)) for r in reversed(col_cells(c))]
    o["e col serpentine"] = [grid[(r, c)] for c in range(W) for r in (col_cells(c) if c % 2 == 0 else list(reversed(col_cells(c))))]
    row_cells = lambda r: [c for c in range(W) if (r, c) in grid]
    o["f lines RtL"] = [grid[(r, c)] for r in range(ROWS) for c in reversed(row_cells(r))]
    o["g lines reversed order"] = [grid[(r, c)] for r in reversed(range(ROWS)) for c in row_cells(r)]
    for k, v in o.items(): assert sorted(v) == list(range(N)), k
    return o

def route_set():
    seen = {tuple(range(N)), tuple(reversed(range(N)))}
    routes = []
    for name, pi in base_orders().items():
        inv = inverse(pi)
        for suf, v in (("", pi), (" inverse", inv), (" reversed", pi[::-1]), (" inverse reversed", inv[::-1])):
            if tuple(v) not in seen:
                seen.add(tuple(v)); routes.append((name + suf, v))
    return routes

TABS = same_alpha_tableaux()
def score(routes, ct=CT, anchors=ANCHORS, maxp=12, detail=True):
    rows = []
    for rname, perm in routes:
        for oname, on_out in ORDERS:
            pairs = routed_pairs(perm, on_out, ct=ct, anchors=anchors)
            for t in TABS:
                offs = tableau_offsets(t, pairs)
                for p in range(1, maxp + 1):
                    c, f = periodic_outcome(offs, p)
                    r = {"route": rname, "order": oname, "tableau": t.label(), "period": p, "checks": c, "failures": f}
                    if detail: r["best_fit"] = best_fit_reproduced(offs, p)
                    rows.append(r)
    return rows

if __name__ == "__main__":
    routes = route_set()
    out = {"n_routes": len(routes), "routes": [r[0] for r in routes], "base_orders": base_orders()}
    # Control 1: plant route (b)-inverse + Kryptos Vigenere period 7
    perm = dict(routes)["b cols BtT LtR inverse"]
    tab = Tab(KRY, KRY, "vigenere"); rng = random.Random(7); key = [rng.randrange(26) for _ in range(7)]
    ctrl = []
    for oname, on_out in ORDERS:
        pt = synthetic_plaintext(seed=15 + on_out)
        if not on_out:
            sub = [tab.encrypt(key[i % 7], L(pt[i])) for i in range(N)]; ct = [sub[perm[j]] for j in range(N)]
        else:
            tr = [L(pt[perm[j]]) for j in range(N)]; ct = [tab.encrypt(key[j % 7], tr[j]) for j in range(N)]
        syn = "".join(chr(65 + x) for x in ct)
        rows = score(routes, ct=syn)
        hit = [r for r in rows if r["route"] == "b cols BtT LtR inverse" and r["order"] == oname and r["tableau"] == tab.label() and r["period"] == 7][0]
        ctrl.append({"order": oname, "planted": hit, "survives": hit["failures"] == 0,
                     "n_survivors_synthetic": sum(1 for r in rows if r["failures"] == 0 and r["checks"] > 0)})
    out["control_plant"] = ctrl
    # K4
    rows = score(routes)
    surv = [r for r in rows if r["failures"] == 0 and r["checks"] > 0]
    minf = min(r["failures"] for r in rows)
    best = [r for r in rows if r["failures"] == minf]
    fwe = sum(sum(comb(r["checks"], i) * (25/26)**i * (1/26)**(r["checks"]-i) for i in range(0, minf+1)) for r in rows)
    exp_surv = sum((1/26)**r["checks"] for r in rows)
    out["k4"] = {"configs": len(rows), "survivors": surv, "min_failures": minf, "n_best": len(best), "best_configs": best[:30],
                 "familywise_expected_configs_at_or_better_than_best": fwe, "chance_expected_full_survivors": exp_surv,
                 "max_best_fit_reproduced": max(r["best_fit"] for r in rows),
                 "per_config_c_and_failures": "per_config.json"}
    json.dump(rows, open("per_config.json", "w"))
    # Control 2: 1,000 K4 letter shuffles; survivor count must match chance
    rng = random.Random(2026)
    tot_surv = 0; minfs = []
    for s in range(1000):
        letters = list(CT); rng.shuffle(letters); sh = "".join(letters)
        rr = score(routes, ct=sh, detail=False)
        tot_surv += sum(1 for r in rr if r["failures"] == 0 and r["checks"] > 0)
        minfs.append(min(r["failures"] for r in rr))
    from collections import Counter
    out["control_shuffles"] = {"shuffles": 1000, "total_survivors": tot_surv, "expected_total_survivors_chance": 1000 * exp_surv,
        "k4_min_failures": minf, "shuffle_min_failures_distribution": dict(sorted(Counter(minfs).items())),
        "empirical_p_shuffle_minfail_le_k4": sum(1 for m in minfs if m <= minf) / 1000}
    dump("result.json", out)
    print(out["n_routes"], ctrl[0]["survives"], ctrl[1]["survives"], ctrl[0]["n_survivors_synthetic"], ctrl[1]["n_survivors_synthetic"])
    print("K4 configs", len(rows), "surv", len(surv), "minf", minf, "nbest", len(best), "fwe", fwe, "exp", exp_surv, "maxbf", out["k4"]["max_best_fit_reproduced"])
    print(best[:4]); print(out["control_shuffles"])
