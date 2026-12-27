import sys, json, random, subprocess
import numpy as np
sys.path.insert(0, "results/key-source-batch-v1/g5-layout-text/common")
from g5lib import *

I1 = "ANDYESHALLKNOWTHETRUTHANDTHETRUTHSHALLMAKEYOUFREE"
I2 = I1 + "JOHNVIIIXXXII"
I3 = "INHONOROFTHOSEMEMBERSOFTHECENTRALINTELLIGENCEAGENCYWHOGAVETHEIRLIVESINTHESERVICEOFTHEIRCOUNTRY"
assert (len(I1), len(I2), len(I3)) == (49, 62, 94)
TEXTS = {}
for nm, s in (("I1", I1), ("I2", I2), ("I3", I3)):
    TEXTS[nm + "-forward"] = s; TEXTS[nm + "-reversed"] = s[::-1]
APOS_A = np.array(APOS)
CLI = "target/release/kryptos-k4"

def configs(alphabets):
    out = []
    for t in all_tableaux(alphabets):
        for kl, ka in key_alphabets(t):
            out.append((t, kl, ka))
    return out

def scan(text, cfgs, ct=CT, anchors=ANCHORS):
    n = len(text)
    offs = np.arange(n)
    cyc = (offs[:, None] + APOS_A[None, :]) % n
    cache = {}
    res = []
    for t, kl, ka in cfgs:
        if ka.order not in cache:
            idx = np.array([ka.index(L(ch)) for ch in text]); cache[ka.order] = idx[cyc]
        imp = np.array([t.offset(L(anchors[p]), L(ct[p])) for p in APOS])
        m = (cache[ka.order] == imp[None, :]).sum(1)
        res.append((f"{t.label()} {kl}", m))
    return res

def summarize(allres, label):
    hist = np.zeros(25, dtype=np.int64); n = 0; best = -1; bc = []; full = []
    for tname, (cfg, m) in allres:
        n += len(m); hist += np.bincount(m, minlength=25)
        mx = int(m.max())
        for o in np.nonzero(m == mx)[0]:
            row = {"text": tname, "tableau": cfg, "offset": int(o), "matches": mx}
            if mx > best: best = mx; bc = [row]
            elif mx == best: bc.append(row)
            if mx == 24: full.append(row)
    return {"set": label, "configs": n, "histogram": hist.tolist(), "best": best, "n_best": len(bc), "best_configs": bc[:50],
            "full_score_configs": full, "familywise_expected_at_best": n * binom_tail_ge(24, best)}

if __name__ == "__main__":
    out = {"material_sha256": {k: sha(v) for k, v in TEXTS.items()}, "material": {"I1": I1, "I2": I2, "I3": I3},
           "wording_check": "NOT performed against cia.gov (no web access/downloads in this scoring run); registered wording used as-is and frozen here by SHA-256"}
    prim_cfgs = configs([STD, KRY]); assert len(prim_cfgs) == 18
    sec_cfgs = configs(registered_alphabets()); assert len(sec_cfgs) == 8103
    # ---- Control: planted 49-letter cyclic key at a wrapping offset (synthetic ciphertext) ----
    rng = random.Random(22)
    keytext = "".join(chr(65 + rng.randrange(26)) for _ in range(49))
    o = 40  # wraps: (40+21) mod 49 = 12 ... (40+73) mod 49 = 15
    ctl = {}
    for t, kl, ka in [c for c in prim_cfgs if c[0].label().startswith("quagmire-ii ") or c[0].plain == c[0].cipher][:3] + [prim_cfgs[-1]]:
        pt = synthetic_plaintext(seed=49)
        syn = "".join(chr(65 + t.encrypt(ka.index(L(keytext[(o + i) % 49])), L(pt[i]))) for i in range(97))
        rep = keytext * 4  # repeated text, count offsets 0..48 only
        r = scan(keytext, prim_cfgs, ct=syn)
        lab = f"{t.label()} {kl}"
        mm = dict(r)[lab]
        # repeated-text (non-cyclic) scan of offsets 0..48 must agree with cyclic scan
        idx = np.array([ka.index(L(ch)) for ch in rep])
        imp = np.array([t.offset(L(ANCHORS[p]), L(syn[p])) for p in APOS])
        lin = np.array([(idx[oo + APOS_A] == imp).sum() for oo in range(49)])
        bad = dict(ANCHORS); bad[64] = "Z"
        mb = dict(scan(keytext, prim_cfgs, ct=syn, anchors=bad))[lab]
        ctl[lab] = {"score_at_planted_offset": int(mm[o]), "argmax_offsets": [int(x) for x in np.nonzero(mm == mm.max())[0]],
                    "repeated_text_scan_agrees": bool((lin == mm).all()), "one_anchor_changed_score": int(mb[o])}
    out["control_plant"] = {"offset": o, "keytext_sha256": sha(keytext), "results": ctl}
    # ---- CLI primary run on files of length len+73 (offsets exactly 0..len-1) and agreement ----
    cli_agree = {}
    prim_res = []
    for nm, s in TEXTS.items():
        n = len(s); body = (s * 4)[: n + 73]
        fn = f"cli_{nm}.txt"; open(fn, "w").write(body + "\n")
        r = subprocess.run([CLI, "running-key", "--corpus", fn, "--top", "100000", "--format", "json"], capture_output=True, text=True, check=True)
        rep = json.loads(r.stdout); open(f"cli_{nm}.json", "w").write(r.stdout)
        mine = scan(s, prim_cfgs)
        prim_res += [(nm, x) for x in mine]
        rows = {(h["offset"], h["tableau"]): h["matches"] for h in rep["top_hits"]}
        ok = rep["offsets"] == n and all(rows[(o2, lab)] == int(m[o2]) for lab, m in mine for o2 in range(n))
        cli_agree[nm] = {"cli_offsets": rep["offsets"], "cli_best": rep["best_matches"], "cli_full": rep["full_matches"], "cli_configs": rep["configurations"], "rowwise_agree": ok}
    out["cli_primary_agreement"] = cli_agree
    out["primary"] = summarize(prim_res, "18 running-key configurations")
    assert out["primary"]["configs"] == 7380
    sec_res = []
    for nm, s in TEXTS.items():
        sec_res += [(nm, x) for x in scan(s, sec_cfgs)]
    out["secondary"] = summarize(sec_res, "8,103 registered-tableau configurations")
    out["secondary"]["expected_histogram_binomial"] = [out["secondary"]["configs"] * comb(24, k) * (1/26)**k * (25/26)**(24-k) for k in range(25)]
    out["I1_exact_closure"] = "anchor pairs (21,70),(22,71),(23,72),(24,73) share key letter mod 49; no registered tableau gives equal implied keys on all 4 pairs, so I1 cannot reach 24/24 on any of the 8,103 configurations at any offset"
    dump("result.json", out)
    print(json.dumps(out["control_plant"], indent=0)); print(json.dumps(cli_agree, indent=0))
    for k in ("primary", "secondary"):
        d = out[k]; print(k, d["configs"], d["best"], d["n_best"], d["histogram"], d["familywise_expected_at_best"], len(d["full_score_configs"]), d["best_configs"][:3])
