"""Verdicts using one anchor run alone (other run ignored entirely), each parity.
Shows which eliminations need only one run.  Output: single_run.json"""
import json
from squares import *
import run_all as R
out = {}
for key, v, fx in R.VARS:
    for run_name, (lo, hi) in (("run1", (0, 34)), ("run2", (62, 96))):
        for p in (0, 1):
            anch = {i: c for i, c in ANCH.items() if lo <= i <= hi}
            # per-run reading with the other run's parity irrelevant (its anchors removed)
            al = ("R", p, 0) if run_name == "run1" else ("R", 0, p)
            r = decide(v, CT, anch, al, fixed=fx, budget=2 * 10**5)
            out.setdefault(key, {})[f"{run_name}_parity{p}"] = r["verdict"]
    print(key, out[key], flush=True)
json.dump(out, open("single_run.json", "w"), indent=1)
