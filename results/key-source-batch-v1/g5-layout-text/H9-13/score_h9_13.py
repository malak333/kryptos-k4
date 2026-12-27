import sys, json, random
sys.path.insert(0, "results/key-source-batch-v1/g5-layout-text/common")
from g5lib import *

WORDS = ["PALIMPSEST", "UNDERGRUUND", "INVISIBLE", "BERLINCLOCK", "WORLDCLOCK", "WELTZEITUHR", "ALEXANDERPLATZ",
         "MENGENLEHREUHR", "NORTHEAST", "EASTNORTHEAST", "LODESTONE", "TUTANKHAMUN", "HOWARDCARTER", "BERLINWALL",
         "BERLINWORLDCLOCK", "KRYPTOSSCULPTURE", "VIGENERETABLE", "MATRIXCODING", "NINETYSEVEN"]
assert len(WORDS) == 19 and all(9 <= len(w) <= 16 for w in WORDS)
D11 = [3, 8, 5, 7, 6, 5, 7, 7, 8, 4, 4]
D10 = [3, 8, 5, 7, 6, 7, 7, 8, 4, 4]

def ranks(key, ties="ltr"):
    """rank[c] of each column; ties broken left to right (or right to left)."""
    cols = list(range(len(key)))
    if ties == "ltr":
        srt = sorted(cols, key=lambda c: (key[c], c))
    else:
        srt = sorted(cols, key=lambda c: (key[c], -c))
    r = [0] * len(key)
    for rank, c in enumerate(srt): r[c] = rank
    return r

def read_order(key, ties="ltr"):
    """Columns in reading order (rank 0 first)."""
    r = ranks(key, ties)
    return sorted(range(len(key)), key=lambda c: r[c])

def columnar_order(columns, n=N):
    """eliminate.rs columnar_order: output j takes input order[j]."""
    w = len(columns); order = []
    for c in columns: order.extend(range(c, n, w))
    return order

def textbook_check():
    # Textbook example (e.g. Wikipedia 'Transposition cipher', columnar section):
    # key ZEBRAS -> column order 6 3 2 4 1 5; plaintext WEAREDISCOVEREDFLEEATONCE (irregular, 25 letters)
    # ciphertext EVLNACDTESEAROFODEECWIREE (as published for the irregular case).
    key = "ZEBRAS"; pt = "WEAREDISCOVEREDFLEEATONCE"
    r = ranks(key); cols = read_order(key)
    ct = "".join(pt[i] for i in columnar_order(cols, len(pt)))
    # repeated-letter example: key 'BALLOON' -> ranks with ties left to right
    rk = ranks("BALLOON")
    return {"ZEBRAS_ranks_1based": [x + 1 for x in r], "ZEBRAS_ct": ct, "expected_ct": "EVLNACDTESEAROFODEECWIREE",
            "match": ct == "EVLNACDTESEAROFODEECWIREE", "BALLOON_ranks_1based": [x + 1 for x in rk],
            "BALLOON_expected": [2, 1, 3, 4, 6, 7, 5], "BALLOON_match": [x + 1 for x in rk] == [2, 1, 3, 4, 6, 7, 5]}

KEYS = [(w, [L(c) for c in w], "ltr") for w in WORDS] + [("D11", D11, "ltr"), ("D11", D11, "rtl"), ("D10", D10, "ltr"), ("D10", D10, "rtl")]
assert len(KEYS) == 23

def variants(tau):
    tt = compose(tau, tau)
    return [("tau", tau), ("tau^-1", inverse(tau)), ("tau.tau", tt), ("(tau.tau)^-1", inverse(tt))]

TABS = same_alpha_tableaux()

def score_all(ct=CT, anchors=ANCHORS, keys=KEYS, maxp=13):
    rows = []
    for name, key, ties in keys:
        tau = columnar_order(read_order(key, ties))
        for vname, perm in variants(tau):
            for oname, on_out in ORDERS:
                pairs = routed_pairs(perm, on_out, ct=ct, anchors=anchors)
                for t in TABS:
                    offs = tableau_offsets(t, pairs)
                    for p in range(1, maxp + 1):
                        c, f = periodic_outcome(offs, p)
                        rows.append({"key": name, "ties": ties, "width": len(key), "variant": vname, "order": oname,
                                     "tableau": t.label(), "period": p, "checks": c, "failures": f,
                                     "best_fit": best_fit_reproduced(offs, p)})
    return rows

def plant(keyname, keyseq, ties, vname, on_out, tab, period, seed):
    tau = columnar_order(read_order(keyseq, ties))
    perm = dict(variants(tau))[vname]
    rng = random.Random(seed)
    key = [rng.randrange(26) for _ in range(period)]
    pt = synthetic_plaintext(seed=seed)
    if not on_out:  # substitute (key on plaintext position) then transpose
        sub = [tab.encrypt(key[i % period], L(pt[i])) for i in range(N)]
        ct = [sub[perm[j]] for j in range(N)]
    else:  # transpose then substitute (key on output position)
        tr = [L(pt[perm[j]]) for j in range(N)]
        ct = [tab.encrypt(key[j % period], tr[j]) for j in range(N)]
    return "".join(chr(65 + x) for x in ct)

if __name__ == "__main__":
    out = {"textbook_rank_check": textbook_check()}
    # Controls
    ctrls = []
    for desc, keyname, keyseq, ties, vname, tab, period in [
        ("double columnar BERLINCLOCK + Kryptos Beaufort p9", "BERLINCLOCK", [L(c) for c in "BERLINCLOCK"], "ltr", "tau.tau", Tab(KRY, KRY, "beaufort"), 9),
        ("D11 (ties right to left) tau^-1 + Vigenere ABSCISSA (standard, p8)", "D11", D11, "rtl", "tau^-1", Tab(STD, STD, "vigenere"), 8)]:
        for oname, on_out in ORDERS:
            seed = 13 + period + on_out
            if "ABSCISSA" in desc:
                # keyword key ABSCISSA = fixed period-8 key
                ksh = [L(c) for c in "ABSCISSA"]
                tau = columnar_order(read_order(keyseq, ties)); perm = dict(variants(tau))[vname]
                pt = synthetic_plaintext(seed=seed)
                if not on_out:
                    sub = [tab.encrypt(ksh[i % 8], L(pt[i])) for i in range(N)]; ctl = [sub[perm[j]] for j in range(N)]
                else:
                    tr = [L(pt[perm[j]]) for j in range(N)]; ctl = [tab.encrypt(ksh[j % 8], tr[j]) for j in range(N)]
                syn = "".join(chr(65 + x) for x in ctl)
            else:
                syn = plant(keyname, keyseq, ties, vname, on_out, tab, period, seed)
            rows = score_all(ct=syn)
            hit = [r for r in rows if r["key"] == keyname and r["ties"] == ties and r["variant"] == vname and r["order"] == oname
                   and r["tableau"] == tab.label() and r["period"] == period]
            ctrls.append({"control": desc, "order": oname, "planted_row": hit[0], "survives": hit[0]["failures"] == 0,
                          "n_full_survivors_on_synthetic": sum(1 for r in rows if r["failures"] == 0 and r["checks"] > 0)})
    out["controls"] = ctrls
    rows = score_all()
    assert len(rows) == 14352, len(rows)
    surv = [r for r in rows if r["failures"] == 0]
    minf = min(r["failures"] for r in rows)
    best = [r for r in rows if r["failures"] == minf]
    fwe = sum(sum(comb(r["checks"], i) * (25/26)**i * (1/26)**(r["checks"]-i) for i in range(0, minf+1)) for r in rows)
    hist = {}
    for r in rows:
        hist.setdefault(f"p={r['period']} c={r['checks']}", {}).setdefault(r["checks"] - r["failures"], 0)
        hist[f"p={r['period']} c={r['checks']}"][r["checks"] - r["failures"]] += 1
    out["k4"] = {"configs": len(rows), "survivors": surv, "min_failures": minf, "n_best": len(best), "best_configs": best[:30],
        "familywise_expected_configs_at_or_better_than_best": fwe, "chance_expected_full_survivors": sum((1/26)**r["checks"] for r in rows),
        "max_best_fit_reproduced": max(r["best_fit"] for r in rows), "histogram_passed_checks_by_period": hist,
        "subresult_HS5_keyword_keys": "KRYPTOS (p7), PALIMPSEST (p10), ABSCISSA (p8) Vigenere keys are special cases of the free periodic key at those periods; see per-period survivors (none if survivors empty)"}
    # H-S5 sub-result explicitly: does the fitted key equal the keyword where the cell is consistent?
    json.dump(rows, open("per_config.json", "w"))
    dump("result.json", out)
    print(json.dumps(out["textbook_rank_check"]))
    for c in ctrls: print(c["control"], c["order"], c["survives"], c["planted_row"]["checks"], c["n_full_survivors_on_synthetic"])
    print("K4 survivors", len(surv), "minf", minf, "nbest", len(best), "fwe", fwe, "exp", out["k4"]["chance_expected_full_survivors"], "maxbf", out["k4"]["max_best_fit_reproduced"])
    print(best[:5])
