"""H10-06 planted control.

Synthetic 97-letter texts: random plaintext with the anchor plaintext at the
anchor positions, encrypted on a random registered tableau under a key of a
structured family. Checks:
  (1) acceptance: on the true tableau the relation detector reports every
      planted relation;
  (2) rejection: on random other tableaux the planted signature (almost) never
      appears;
  (3) power: each statistic's p-value against 1000 shuffles (seeds 1..1000) of
      the synthetic ciphertext;
  (4) calibration: random iid keys, same p-values; false-positive rates.
"""
import json
import os
import random
import sys
import time
from multiprocessing import Pool

import numpy as np

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import k4rel as K  # noqa: E402

NSHUF = int(os.environ.get("H1006_CTRL_SHUF", "1000"))
NPLANT = int(os.environ.get("H1006_CTRL_PLANT", "20"))
NRAND = int(os.environ.get("H1006_CTRL_RAND", "100"))


def encrypt(tab, pt, key):
    _, pa, _, ca, s = tab
    out = []
    for p, k in zip(pt, key):
        P = pa.index(p)
        if s == "vigenere":
            ci = (P + k) % 26
        elif s == "beaufort":
            ci = (k - P) % 26
        else:
            ci = (P - k) % 26
        out.append(ca[ci])
    return "".join(out)


def make_text(rng, family):
    t = rng.randrange(K.T)
    tab = K.TABLEAUX[t]
    pt = [rng.choice(K.STD) for _ in range(97)]
    for pos, ch in zip(K.ANCHOR_POS, K.ANCHOR_PT):
        pt[pos] = ch
    params = {}
    if family == "linear":
        a, b = rng.randrange(26), rng.randrange(1, 26)
        key = [(a + b * i) % 26 for i in range(97)]
        params = {"a": a, "b": b}
    elif family == "periodic":
        L = rng.randrange(3, 13)
        kw = [rng.randrange(26) for _ in range(L)]
        key = [kw[i % L] for i in range(97)]
        params = {"period": L}
    elif family == "shifted":
        d0, delta = rng.choice([40, 41, 42]), rng.randrange(1, 26)
        key = [rng.randrange(26) for _ in range(97)]
        for j in range(63, 74):
            key[j] = (key[j - d0] + delta) % 26
        params = {"offset": d0, "delta": delta}
    elif family == "random":
        key = [rng.randrange(26) for _ in range(97)]
    else:
        raise ValueError(family)
    ct = encrypt(tab, pt, key)
    # sanity: decryption-implied key at anchors equals planted key
    r = K.relations_slow(tab, ct)
    assert r["keys"] == [key[p] for p in K.ANCHOR_POS]
    return t, ct, params


def signature_holds(family, params, r):
    """Does the planted relation set appear in relations r (from relations_slow)?"""
    if family == "linear":
        b = params["b"]
        want_eq = {(i, j) for i in K.ANCHOR_POS for j in K.ANCHOR_POS if i < j and (b * (j - i)) % 26 == 0}
        return len(r["aps"]) == 37 and r["xd_pairs"] == 495 and want_eq <= set(map(tuple, r["eq"]))
    if family == "periodic":
        L = params["period"]
        want_eq = {(i, j) for i in K.ANCHOR_POS for j in K.ANCHOR_POS if i < j and (j - i) % L == 0}
        return want_eq <= set(map(tuple, r["eq"]))
    if family == "shifted":
        return any(g["offset"] == params["offset"] and g["delta"] == params["delta"] and len(g["run_a_positions"]) == 11
                   for g in r["xd_groups"])
    raise ValueError(family)


def pvals(ct):
    obs, _ = K.stats(K.to_idx(ct))
    X = np.array([K.stats(K.to_idx(K.shuffled(ct, s)))[0] for s in range(1, NSHUF + 1)])
    return [(1 + int((X[:, j] >= obs[j]).sum())) / (NSHUF + 1) for j in range(len(obs))], obs.tolist()


def job(args):
    family, idx = args
    rng = random.Random(f"H10-06-control-{family}-{idx}")
    t, ct, params = make_text(rng, family)
    rec = {"family": family, "index": idx, "true_tableau": t, "params": params}
    if family != "random":
        r_true = K.relations_slow(K.TABLEAUX[t], ct)
        rec["accepted_on_true_tableau"] = signature_holds(family, params, r_true)
        # The Vigenere / variant-Beaufort mirror on the same alphabets has key -k,
        # so it carries every relation exactly; it is reported separately.
        mirror = t - 2 if K.TABLEAUX[t][4] == "variant-beaufort" else (t + 2 if K.TABLEAUX[t][4] == "vigenere" else None)
        rec["mirror_tableau"] = mirror
        rec["signature_on_mirror"] = (signature_holds(family, params, K.relations_slow(K.TABLEAUX[mirror], ct))
                                      if mirror is not None else None)
        others = rng.sample([x for x in range(K.T) if x != t and x != mirror], 300)
        rec["signature_on_300_wrong_tableaux"] = sum(
            signature_holds(family, params, K.relations_slow(K.TABLEAUX[x], ct)) for x in others)
    p, obs = pvals(ct)
    rec["p_upper"] = dict(zip(K.STAT_NAMES, p))
    rec["observed"] = dict(zip(K.STAT_NAMES, obs))
    return rec


def main():
    t0 = time.time()
    jobs = [(f, i) for f in ("linear", "periodic", "shifted") for i in range(NPLANT)] + \
           [("random", i) for i in range(NRAND)]
    with Pool(10) as pool:
        recs = pool.map(job, jobs, chunksize=1)
    summary = {}
    for fam in ("linear", "periodic", "shifted", "random"):
        rs = [r for r in recs if r["family"] == fam]
        s = {"texts": len(rs)}
        if fam != "random":
            s["accepted_on_true_tableau"] = sum(r["accepted_on_true_tableau"] for r in rs)
            s["wrong_tableaux_with_signature"] = sum(r["signature_on_300_wrong_tableaux"] for r in rs)
            s["wrong_tableaux_checked"] = 300 * len(rs)
            s["mirror_checked"] = sum(r["mirror_tableau"] is not None for r in rs)
            s["mirror_with_signature"] = sum(bool(r["signature_on_mirror"]) for r in rs)
        for thr in (0.05, 0.002):
            s[f"fraction_p_lt_{thr}"] = {n: sum(r["p_upper"][n] < thr for r in rs) / len(rs) for n in K.STAT_NAMES}
        s["fraction_any_of_11_p_lt_0.002"] = sum(any(r["p_upper"][n] < 0.002 for n in K.STAT_NAMES) for r in rs) / len(rs)
        summary[fam] = s
    out = {"shuffles_per_text": NSHUF, "summary": summary, "records": recs, "runtime_s": time.time() - t0}
    json.dump(out, open(os.path.join(HERE, "control_result.json"), "w"), indent=2)
    print(json.dumps(summary, indent=1))
    print("runtime", time.time() - t0)


if __name__ == "__main__":
    main()
