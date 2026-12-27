import sys, json, random
sys.path.insert(0, "results/key-source-batch-v1/g5-layout-text/common")
from g5lib import *

PHRASES = ["CANYOUSEEANYTHING", "VIRTUALLYINVISIBLE", "SHADOWFORCES", "LUCIDMEMORY",
           "TISYOURPOSITION", "DIGETALINTERPRETATIU", "DIGETALINTERPRETATIT", "XLAYERTWO"]
phr = [KA(w.lower(), w) for w in PHRASES]
assert len(set(phr)) == 8
partners = [STD, KRY, KA("palimpsest", "PALIMPSEST"), KA("abscissa", "ABSCISSA")]
pool = phr + partners
assert len(set(pool)) == 12
out = {"phrase_alphabets": {a.label: a.symbols() for a in phr}}

# ---- Validation A: reproduce the CLI periodic-tableau family (F15) exactly ----
cli = json.load(open("cli_eliminate_phrases.json"))
fam = {f["family"]: f for f in cli["families"]}
regs = registered_alphabets()
pairs = problem_pairs()
cfg = elim = surv = 0; exp = 0.0; survivors = []
for t in all_tableaux(regs):
    offs = tableau_offsets(t, pairs)
    for p in range(1, 27):
        c, f = periodic_outcome(offs, p)
        cfg += 1; exp += (1/26)**c
        if f: elim += 1
        else:
            surv += 1; survivors.append(f"{t.label()} period={p}")
pt = fam["periodic-tableau"]
valA = {"mine": [cfg, elim, surv, exp], "cli": [pt["configurations"], pt["eliminated"], pt["surviving"], pt["expected_chance_survivors"]],
        "survivor_sets_equal": sorted(survivors) == sorted(s["parameters"] for s in pt["top_survivors"])}
valA["match"] = valA["mine"][:3] == valA["cli"][:3] and abs(exp - valA["cli"][3]) < 1e-9 and valA["survivor_sets_equal"]
# F15 outcome for pt=PALIMPSEST ct=KRYPTOS (Quagmire IV), all 3 signs, periods 1..26
pal = KA("palimpsest", "PALIMPSEST")
pk = {}
for s in SIGNS:
    t = Tab(pal, KRY, s); offs = tableau_offsets(t, pairs)
    pk[s] = {p: periodic_outcome(offs, p) for p in range(1, 27)}
cli_pk = [s["parameters"] for s in pt["top_survivors"] if "pt=palimpsest ct=kryptos" in s["parameters"]]
mine_pk = [f"quagmire-iv {s} pt=palimpsest ct=kryptos period={p}" for s in SIGNS for p in range(1, 27) if pk[s][p][1] == 0]
valA["palimpsest_kryptos"] = {"cli_survivors": sorted(cli_pk), "my_survivors": sorted(mine_pk),
    "registered_cells_p8_13_16": {s: {p: {"checks": pk[s][p][0], "failures": pk[s][p][1]} for p in (8, 13, 16)} for s in SIGNS},
    "agree": sorted(cli_pk) == sorted(mine_pk)}
out["validation_reproduce_F15_periodic_tableau"] = valA

# ---- Validation B: CLI dictionary-quagmire on phrases.txt (Quagmire I/II/III, p 1..26) ----
dq = fam["dictionary-quagmire"]
cfg = elim = surv = 0; dsurv = []
for a in phr:
    for (pa, ca) in ((a, STD), (STD, a), (a, a)):
        for s in SIGNS:
            t = Tab(pa, ca, s); offs = tableau_offsets(t, pairs)
            for p in range(1, 27):
                c, f = periodic_outcome(offs, p); cfg += 1
                if f: elim += 1
                else: surv += 1; dsurv.append(f"{t.label()} period={p}")
out["validation_cli_dictionary_quagmire"] = {"mine": [cfg, elim, surv], "cli": [dq["configurations"], dq["eliminated"], dq["surviving"]],
    "survivors_equal": sorted(dsurv) == sorted(s["parameters"] for s in dq["top_survivors"]), "cli_survivors": [ (s["parameters"], s["checks"]) for s in dq["top_survivors"]]}

# ---- Control: planted Quagmire IV pt=SHADOWFORCES ct=KRYPTOS period 8 ----
ctrl = {}
rng = random.Random(8)
for s in SIGNS:
    t = Tab(KA("shadowforces", "SHADOWFORCES"), KRY, s)
    key = [rng.randrange(26) for _ in range(8)]
    ptxt = synthetic_plaintext(seed=14)
    syn = "".join(chr(65 + t.encrypt(key[i % 8], L(ptxt[i]))) for i in range(97))
    spairs = problem_pairs(ct=syn)
    res = {}
    for a in phr:
        for b in pool:
            if a == b: continue
            for (pa, ca) in ((a, b), (b, a)):
                tt = Tab(pa, ca, s)
                c, f = periodic_outcome(tableau_offsets(tt, spairs), 8)
                if f == 0: res[tt.label()] = c
    planted_label = t.label()
    # one-letter anchor change must kill it
    bad = dict(ANCHORS); bad[30] = "Z" if bad[30] != "Z" else "Y"
    c2, f2 = periodic_outcome(tableau_offsets(t, problem_pairs(ct=syn, anchors=bad)), 8)
    ctrl[s] = {"planted": planted_label, "planted_survives": planted_label in res, "checks": res.get(planted_label),
               "other_survivors_on_synthetic": {k: v for k, v in res.items() if k != planted_label},
               "one_anchor_changed": {"checks": c2, "failures": f2}}
out["control"] = ctrl

# ---- Registered scoring ----
cells = []
for a in phr:
    for p in (13, 16):
        for s in SIGNS: cells.append(("Quagmire I", Tab(a, STD, s), p))
    for s in SIGNS: cells.append(("Quagmire II", Tab(STD, a, s), 16))
qiv_pairs = [(x, y) for x in pool for y in pool if x != y and (x in phr or y in phr)]
assert len(qiv_pairs) == 120
for (x, y) in qiv_pairs:
    for p in (8, 13, 16):
        for s in SIGNS: cells.append(("Quagmire IV", Tab(x, y, s), p))
assert len(cells) == 1152
rows = []; hist = {}
fw = 0.0
for fam_name, t, p in cells:
    offs = tableau_offsets(t, pairs)
    c, f = periodic_outcome(offs, p)
    bf = best_fit_reproduced(offs, p)
    rows.append({"family": fam_name, "tableau": t.label(), "period": p, "checks": c, "failures": f,
                 "passed": c - f, "best_fit_anchors_reproduced": bf})
    hist.setdefault(f"p={p} c={c}", {}).setdefault(c - f, 0)
    hist[f"p={p} c={c}"][c - f] += 1
survivors = [r for r in rows if r["failures"] == 0]
minfail = min(r["failures"] for r in rows)
best = [r for r in rows if r["failures"] == minfail]
# family-wise expected count of configs with failures <= minfail
fwe = sum(sum(comb(r["checks"], i) * (25/26)**i * (1/26)**(r["checks"]-i) for i in range(0, minfail+1)) for r in rows)
out["registered"] = {"configs": len(rows), "survivors": survivors, "min_failures": minfail,
    "best_configs": best[:20], "n_best": len(best), "histogram_passed_checks_by_cell": hist,
    "chance_expected_full_survivors": sum((1/26)**r["checks"] for r in rows),
    "familywise_expected_configs_at_or_better_than_best": fwe,
    "max_best_fit_reproduced": max(r["best_fit_anchors_reproduced"] for r in rows)}
json.dump(rows, open("per_config.json", "w"), indent=0)

# ---- Optional all-period run 1..26 (same alphabets / kinds) ----
opt = []; expected = 0.0; n = 0
for a in phr:
    tabs = [("Quagmire I", Tab(a, STD, s)) for s in SIGNS] + [("Quagmire II", Tab(STD, a, s)) for s in SIGNS]
    for fam_name, t in tabs:
        offs = tableau_offsets(t, pairs)
        for p in range(1, 27):
            c, f = periodic_outcome(offs, p); n += 1; expected += (1/26)**c
            if f == 0: opt.append({"family": fam_name, "tableau": t.label(), "period": p, "checks": c, "decidable": c >= 8})
for (x, y) in qiv_pairs:
    if x == STD or y == STD: continue  # already run as Quagmire I/II above (dedupe)
    for s in SIGNS:
        t = Tab(x, y, s); offs = tableau_offsets(t, pairs)
        for p in range(1, 27):
            c, f = periodic_outcome(offs, p); n += 1; expected += (1/26)**c
            if f == 0: opt.append({"family": "Quagmire IV pool", "tableau": t.label(), "period": p, "checks": c, "decidable": c >= 8})
from math import exp, factorial
k = len(opt)
pois = 1 - sum(math.exp(-expected) * expected**i / math.factorial(i) for i in range(k))
out["optional_all_periods"] = {"configs": n, "survivors": len(opt), "expected_poisson": expected,
    "p_value_poisson_ge_observed": pois, "survivors_list": opt,
    "note": "survivors with c<8 are chance-level and carry no weight"}
dump("result.json", out)
print(json.dumps({k: (v if k != "registered" else {kk: vv for kk, vv in v.items() if kk in ('configs','survivors','min_failures','n_best','chance_expected_full_survivors','familywise_expected_configs_at_or_better_than_best','max_best_fit_reproduced')}) for k, v in out.items() if k not in ("optional_all_periods",)}, indent=1, default=str)[:6000])
print("optional:", out["optional_all_periods"]["configs"], out["optional_all_periods"]["survivors"], out["optional_all_periods"]["expected_poisson"], out["optional_all_periods"]["p_value_poisson_ge_observed"])
print([ (o['tableau'],o['period'],o['checks']) for o in opt])
