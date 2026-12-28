#!/usr/bin/env python3
"""Assemble result.json for H10-01 from the Rust outputs in this directory."""
import json, hashlib, statistics, os

D = os.path.dirname(os.path.abspath(__file__))
J = lambda f: json.load(open(os.path.join(D, f)))

prereg = "/Users/michaelnobile/Antigravity/Ciphers/experiments/structural-batch-v2/preregistration.md"
sha = hashlib.sha256(open(prereg, "rb").read()).hexdigest()
sha_rec = open(prereg.replace(".md", ".sha256")).read().split()[0]

control = J("control.json")
lin = J("linear_k4_null200.json")
brute_full = J("brute_full_k4.json")
brute_small = J("brute_small_k4_seeds1-5.json")
indep = J("independent_recheck.json") if os.path.exists(os.path.join(D, "independent_recheck.json")) else None

key = lambda r: (r["variant"], r["sign"], r["m"], r["L"])
VARS = ["G1", "G2", "G3", "G4"]
SIGNS = ["vigenere", "beaufort", "variant"]
MLS = [(10, L) for L in range(2, 9)] + [(26, L) for L in range(2, 7)]

k4 = {key(r): r for r in lin["rows"] if r["seed"] == 0}
null = {}
for r in lin["rows"]:
    if r["seed"] > 0:
        null.setdefault(key(r), []).append(r)

# ---- cross-validation: brute force (every window) vs linear filter + exact check, K4
bf = {key(r): r for r in brute_full["rows"] if r["seed"] == 0}
xval = []
for k, r in k4.items():
    b = bf[k]
    xval.append(dict(cell=k, brute_fit=b["fit"], linear_fit=r["fit"], brute_hash=b["hash"], linear_hash=r["hash"],
                     brute_undecided=b["undecided"], linear_undecided=r["undecided"],
                     agree=(b["fit"], b["hash"], b["undecided"]) == (r["fit"], r["hash"], r["undecided"])))
xval_ok = all(x["agree"] for x in xval)
# nulls 1..5, small spaces, exact rows only
bs = {(r["seed"],) + key(r): r for r in brute_small["rows"]}
xs = []
for r in lin["rows"]:
    kk = (r["seed"],) + key(r)
    if 1 <= r["seed"] <= 5 and kk in bs and r["exact"]:
        b = bs[kk]
        xs.append((b["fit"], b["hash"]) == (r["fit"], r["hash"]))
xval_null_ok = all(xs)

# ---- sign equivalences (proved in summary.md); check on K4 and every exact null row
EQUIV = {"G1": [("beaufort", "variant")], "G2": [("vigenere", "beaufort")], "G3": [("vigenere", "variant")],
         "G4": [("vigenere", "beaufort"), ("vigenere", "variant")]}
eq_checks, eq_bad = 0, []
for seed in range(0, 201):
    rows = {key(r): r for r in lin["rows"] if r["seed"] == seed}
    for v, pairs in EQUIV.items():
        for a, b in pairs:
            for (m, L) in MLS:
                ra, rb = rows[(v, a, m, L)], rows[(v, b, m, L)]
                if ra["exact"] and rb["exact"]:
                    eq_checks += 1
                    if (ra["fit"], ra["hash"]) != (rb["fit"], rb["hash"]):
                        eq_bad.append((seed, v, a, b, m, L))


def verdict(r):
    if r["fit"] > 0:
        return "solvable"
    if r["undecided"] > 0:
        return "undecided"
    return "impossible"


cells = []
for v in VARS:
    for s in SIGNS:
        for (m, L) in MLS:
            r = k4[(v, s, m, L)]
            ns = null[(v, s, m, L)]
            assert len(ns) == 200
            est = [x["fit_estimate"] for x in ns]
            obs = r["fit"]
            ge = sum(1 for x in ns if x["fit_estimate"] >= obs)
            # sampled rows whose estimate is within 3 SE of K4's count: ordering uncertain
            ambiguous = 0 if obs == 0 else sum(1 for x in ns if not x["exact"] and abs(x["fit_estimate"] - obs) <= 3 * x["fit_se"] + 0.5)
            cells.append(dict(
                variant=v, sign=s, m=m, L=L, streams_total=r["streams_total"],
                k4=dict(eq_full=r["eq_full"], eq_parity=r["eq_parity"], linear_candidates=r["candidates"],
                        union_find_pass=r["uf_pass"], fit=obs, undecided=r["undecided"], verdict=verdict(r),
                        fit_fraction=obs / r["streams_total"], example_windows=r["example_windows"][:5]),
                null=dict(n=len(ns), n_exact=sum(x["exact"] for x in ns), n_sampled=sum(not x["exact"] for x in ns),
                          mean_fit=statistics.mean(est), median_fit=statistics.median(est), max_fit=max(est),
                          n_seeds_solvable=sum(1 for x in ns if x["fit_estimate"] > 0),
                          n_ge_k4=ge, p_empirical=ge / 200, p_add_one=(ge + 1) / 201,
                          n_sampled_ambiguous_vs_k4=ambiguous,
                          null_union_find_pass_mean=statistics.mean(x["uf_pass_estimate"] for x in ns)),
            ))

ctrl = control["controls"]
res = dict(
    id="H10-01",
    hypothesis="Gromark (lagged-Fibonacci key k[i]=k[i-L]+k[i-L+1] mod m) with arbitrary mixed alphabets, variants G1-G4, all signs",
    preregistration=dict(path=prereg, sha256=sha, sha256_recorded=sha_rec, match=sha == sha_rec),
    control=dict(n=len(ctrl), all_ok=control["all_ok"],
                 planted_accepted=sum(c["planted_accepted"] for c in ctrl),
                 planted_in_linear_candidates=sum(c["planted_in_linear_candidates"] for c in ctrl),
                 brute_crosschecked=sum(c["brute_fit"] is not None for c in ctrl),
                 brute_matches_linear=sum(c["brute_matches_linear"] for c in ctrl),
                 max_fit_fraction_by_variant={v: max(c["fit_fraction"] for c in ctrl if c["variant"] == v) for v in VARS},
                 median_fit_fraction_by_variant={v: statistics.median(c["fit_fraction"] for c in ctrl if c["variant"] == v) for v in VARS}),
    crossvalidation=dict(k4_brute_vs_linear_cells=len(xval), k4_all_agree=xval_ok,
                         null_seeds_1_5_exact_cells_compared=len(xs), null_seeds_1_5_all_agree=xval_null_ok,
                         sign_equivalence_checks=eq_checks, sign_equivalence_violations=eq_bad),
    independent_python_recheck=indep and dict(all_rechecks_ok=indep["all_rechecks_ok"], n_rechecks=len(indep["example_fit_rechecks"]),
                                             all_recounts_agree=indep["all_recounts_agree"], n_recounts=len(indep["python_bruteforce_recounts"])),
    null_settings=dict(seeds="1..200", rng="rand_chacha ChaCha8Rng::seed_from_u64(seed), one SliceRandom::shuffle of the 97 K4 letters",
                       exact_cap=lin["cap"], sample_size=lin["nsample"]),
    cells=cells,
)
json.dump(res, open(os.path.join(D, "result.json"), "w"), indent=1)

# compact console table
for v in VARS:
    for s in SIGNS:
        row = [c for c in cells if c["variant"] == v and c["sign"] == s]
        print(v, s[:4], " ".join(f"{c['m']}/{c['L']}:{c['k4']['fit']}({c['null']['n_ge_k4']})" for c in row))
print("xval", xval_ok, xval_null_ok, len(xs), "equiv", eq_checks, len(eq_bad))
