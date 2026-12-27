"""Plants made with the verifier's own encryption (vc.Tab), scanned by the SCORER's alberti.scan and by the
verifier's Rust brute force. Includes edge parameters (m=2, m=48 s=47, b=25, a=0, Beaufort, mixed alphabets)."""
import sys, json, random, subprocess
sys.path.insert(0, "results/key-source-batch-v1/g2-schedules-verify/common")
import vc
TABS = vc.reg_tableaux()
sys.path.insert(0, "results/key-source-batch-v1/g2-schedules/common")
sys.path.insert(0, "results/key-source-batch-v1/g2-schedules/H9-04")
import reg, alberti
rnd = random.Random(40404)
plants = [(rnd.randrange(4107), 2, 1, 25, 0), (rnd.randrange(4107), 48, 47, 1, 13), (None, 23, 5, 7, 9),
          (rnd.randrange(4107), rnd.randrange(2, 49), None, rnd.randrange(1, 26), rnd.randrange(26))]
out = []
for ti, m, s, b, a in plants:
    if ti is None:  # beaufort pt=kryptos ct=palimpsest
        ti = [i for i, t in enumerate(TABS) if t.label() == "beaufort pt=kryptos ct=palimpsest"][0]
    if s is None:
        s = rnd.randrange(m)
    T = TABS[ti]
    pt = vc.anchored_plain(rnd)
    keys = [(a + b * ((i + s) // m)) % 26 for i in range(97)]
    ct = T.encrypt(pt, keys)
    assert T.decrypt(ct, keys) == pt
    res = alberti.scan(ct, reg.ANCHORS, reg.TABLEAUX)
    scorer_found = any(f["tableau_index"] == ti and (f["m"], f["s"], f["b"], f["a"]) == (m, s, b, a) for f in res["full"])
    scorer_label_ok = reg.tlabel(reg.TABLEAUX[ti]) == T.label()
    rr = json.loads(subprocess.run(["./h904/target/release/h904", ct], capture_output=True, text=True).stdout)
    mine_full = [(h["tab"], h["m"], h["s"], h["b"], h["a"]) for h in rr["hits_ge10"] if h["score"] == 24]
    rec = {"plant": {"tableau": T.label(), "index": ti, "m": m, "s": s, "b": b, "a": a}, "scorer_recovered_24": scorer_found,
           "scorer_tableau_label_matches_index": scorer_label_ok, "scorer_n_full": len(res["full"]),
           "verifier_recovered_24": (ti, m, s, b, a) in mine_full, "verifier_n_full": len(mine_full),
           "same_full_sets": sorted((f["tableau_index"], f["m"], f["s"], f["b"], f["a"]) for f in res["full"]) == sorted(mine_full),
           "hist_equal": rr["hist"] == res["hist"]}
    print(rec)
    out.append(rec)
json.dump(out, open("plant_control.json", "w"), indent=1)
