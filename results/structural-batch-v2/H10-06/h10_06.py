"""H10-06 driver: K4 relation counts on 4,107 registered tableaux vs ciphertext-shuffle nulls.

Primary null: seeds 1..200 (prereg). Extended null (disclosed, resolution only):
seeds 201..(200+EXT). Shuffle = random.Random(seed).shuffle of the 97 K4 letters.
"""
import json
import os
import sys
import time
from multiprocessing import Pool

import numpy as np

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import k4rel as K  # noqa: E402

EXT = int(os.environ.get("H1006_EXT", "100000"))
TYPES = ["EQ", "XD", "AP", "EQ_cross", "EQ_within", "XD_m4", "XD_contig4", "AP_nonconst"]


def worker(args):
    seeds, obs_counts = args
    out = np.zeros((len(seeds), len(K.STAT_NAMES)), dtype=np.int64)
    exceed = {t: np.zeros(K.T, dtype=np.int64) for t in TYPES}
    for n, seed in enumerate(seeds):
        s, c = K.stats(K.to_idx(K.shuffled(K.CT, seed)))
        out[n] = s
        for t in TYPES:
            exceed[t] += c[t] >= obs_counts[t]
    return out, exceed


def run_null(seeds, obs_counts, procs=10, chunk=500):
    chunks = [seeds[i:i + chunk] for i in range(0, len(seeds), chunk)]
    with Pool(procs) as pool:
        res = pool.map(worker, [(ch, obs_counts) for ch in chunks])
    X = np.concatenate([r[0] for r in res])
    exceed = {t: sum(r[1][t] for r in res) for t in TYPES}
    return X, exceed


def upper_p(obs, null):
    return (1 + int((null >= obs).sum())) / (len(null) + 1)


def lower_p(obs, null):
    return (1 + int((null <= obs).sum())) / (len(null) + 1)


def westfall_young(obs, X):
    """Single-step min-p adjustment using the null replicates' own p-values."""
    N, J = X.shape
    pn = np.empty((N, J))
    for j in range(J):
        srt = np.sort(X[:, j])
        pn[:, j] = (N - np.searchsorted(srt, X[:, j], side="left")) / N
    minp = pn.min(axis=1)
    pobs = np.array([upper_p(obs[j], X[:, j]) for j in range(J)])
    adj = np.array([(1 + int((minp <= pobs[j]).sum())) / (N + 1) for j in range(J)])
    return pobs, adj, minp


def main():
    t0 = time.time()
    assert K.check_against_repo_dump()
    obs, obs_counts = K.stats(K.to_idx(K.CT))
    obs_counts = {t: obs_counts[t] for t in TYPES}

    prim_seeds = list(range(1, 201))
    ext_seeds = list(range(201, 201 + EXT))
    Xp, exc_p = run_null(prim_seeds, obs_counts, chunk=20)
    Xe, exc_e = run_null(ext_seeds, obs_counts)
    np.save(os.path.join(HERE, "null_primary_stats.npy"), Xp)
    np.save(os.path.join(HERE, "null_extended_stats.npy"), Xe)

    J = len(K.STAT_NAMES)
    pobs_e, adj_e, minp_e = westfall_young(obs, Xe)
    pobs_p, adj_p, _ = westfall_young(obs, Xp)
    # Primary-only family (3 prereg types).
    pobs_e3, adj_e3, _ = westfall_young(obs[:3], Xe[:, :3])
    rows = []
    for j, name in enumerate(K.STAT_NAMES):
        rows.append({
            "statistic": name,
            "tier": "primary" if j < 3 else "secondary",
            "observed": int(obs[j]),
            "null200_mean": float(Xp[:, j].mean()),
            "null200_sd": float(Xp[:, j].std(ddof=1)),
            "null200_min": int(Xp[:, j].min()),
            "null200_max": int(Xp[:, j].max()),
            "p_upper_200": upper_p(obs[j], Xp[:, j]),
            "p_lower_200": lower_p(obs[j], Xp[:, j]),
            "p_upper_ext": upper_p(obs[j], Xe[:, j]),
            "p_lower_ext": lower_p(obs[j], Xe[:, j]),
            "null_ext_mean": float(Xe[:, j].mean()),
            "null_ext_sd": float(Xe[:, j].std(ddof=1)),
            "z_ext": float((obs[j] - Xe[:, j].mean()) / Xe[:, j].std(ddof=1)),
            "p_westfall_young_all11_ext": float(adj_e[j]),
            "p_westfall_young_all11_200": float(adj_p[j]),
            "p_westfall_young_primary3_ext": float(adj_e3[j]) if j < 3 else None,
            "p_bonferroni_all11_ext": min(1.0, upper_p(obs[j], Xe[:, j]) * J),
        })

    # Family-wise picture: how many of the 11 stats are at p<0.05 (upper), vs null.
    def n_small(pvec, thr):
        return int((pvec < thr).sum())
    pn_all = np.empty_like(Xe, dtype=float)
    N = Xe.shape[0]
    for j in range(J):
        srt = np.sort(Xe[:, j])
        pn_all[:, j] = (N - np.searchsorted(srt, Xe[:, j], side="left")) / N
    k4_n05 = n_small(pobs_e, 0.05)
    null_n05 = (pn_all < 0.05).sum(axis=1)
    family = {
        "k4_count_p_lt_0.05_of_11": k4_n05,
        "null_fraction_with_count_ge_k4": float((null_n05 >= k4_n05).mean()),
        "null_mean_count_p_lt_0.05": float(null_n05.mean()),
        "k4_min_p_upper_ext": float(pobs_e.min()),
        "null_fraction_min_p_le_k4_min_p": float((minp_e <= pobs_e.min()).mean()),
        "prereg_threshold": 0.002,
        "any_type_below_0.002_ext": bool((pobs_e < 0.002).any()),
        "any_type_below_0.002_200": bool((pobs_p < 0.002).any()),
        "min_attainable_p_with_200": 1 / 201,
    }

    # Per-tableau listing with per-tableau p-values (extended null).
    with open(os.path.join(HERE, "tableaux_relations.jsonl"), "w") as fh:
        for t, tab in enumerate(K.TABLEAUX):
            pl, pa, cl, ca, s = tab
            r = K.relations_slow(tab, K.CT)
            assert len(r["eq"]) == obs_counts["EQ"][t]
            rec = {
                "tableau_index": t, "plain": pl, "cipher": cl, "sign": s, "kind": K.kind(pa, ca),
                "implied_key_indices": r["keys"],
                "implied_key_index_letters": "".join(chr(65 + k) for k in r["keys"][:13]) + " " +
                                            "".join(chr(65 + k) for k in r["keys"][13:]),
                "equal_key_pairs_zero_based": r["eq"],
                "cross_run_constant_difference_groups": r["xd_groups"],
                "arithmetic_progressions_len4": r["aps"],
                "counts": {tt: int(obs_counts[tt][t]) for tt in TYPES},
                "per_tableau_p_upper_ext": {tt: (1 + int(exc_e[tt][t])) / (EXT + 1) for tt in TYPES},
            }
            fh.write(json.dumps(rec) + "\n")

    # Top tableaux per primary type.
    tops = {}
    for tt in ["EQ", "XD", "AP", "XD_contig4", "XD_m4"]:
        order = np.argsort(-obs_counts[tt], kind="stable")[:10]
        tops[tt] = [{
            "tableau_index": int(t), "label": f"{K.kind(K.TABLEAUX[t][1], K.TABLEAUX[t][3])} {K.TABLEAUX[t][4]} pt={K.TABLEAUX[t][0]} ct={K.TABLEAUX[t][2]}",
            "count": int(obs_counts[tt][t]),
            "per_tableau_p_upper_ext": (1 + int(exc_e[tt][t])) / (EXT + 1),
        } for t in order]
    # Smallest per-tableau p across all tableaux and types, with the number expected by chance.
    min_pt = {tt: float(((1 + exc_e[tt]) / (EXT + 1)).min()) for tt in TYPES}
    n_pt_below = {tt: int((((1 + exc_e[tt]) / (EXT + 1)) < 0.002).sum()) for tt in TYPES}

    # Distinct structures: relations are invariant under k -> u*k + v (u a unit mod 26).
    keys = K.implied_keys(K.to_idx(K.CT))
    distinct_raw = len({tuple(r) for r in keys.tolist()})
    canon = set()
    units = [u for u in range(26) if np.gcd(u, 26) == 1]
    for r in keys.tolist():
        best = None
        for u in units:
            v = (-u * r[0]) % 26
            c = tuple((u * x + v) % 26 for x in r)
            best = c if best is None or c < best else best
        canon.add(best)

    out = {
        "id": "H10-06",
        "observed_k4": dict(zip(K.STAT_NAMES, map(int, obs))),
        "rows": rows,
        "family_wise": family,
        "top_tableaux": tops,
        "per_tableau_min_p_ext": min_pt,
        "per_tableau_count_p_lt_0.002_ext": n_pt_below,
        "per_tableau_expected_count_p_lt_0.002_if_null": 0.002 * K.T,
        "distinct_key_vectors": distinct_raw,
        "distinct_relation_structures_up_to_affine": len(canon),
        "n_tableaux": K.T,
        "null_primary_seeds": [1, 200],
        "null_extended_seeds": [201, 200 + EXT],
        "runtime_s": time.time() - t0,
    }
    json.dump(out, open(os.path.join(HERE, "main_result.json"), "w"), indent=2)
    print(json.dumps({k: out[k] for k in ("observed_k4", "family_wise", "per_tableau_min_p_ext",
                                          "per_tableau_count_p_lt_0.002_ext", "distinct_key_vectors",
                                          "distinct_relation_structures_up_to_affine", "runtime_s")}, indent=1))
    for r in rows:
        print(f"{r['statistic']:18s} obs={r['observed']:7d} null200={r['null200_mean']:10.2f}±{r['null200_sd']:8.2f} "
              f"p200={r['p_upper_200']:.4f} pext={r['p_upper_ext']:.5f} plow_ext={r['p_lower_ext']:.5f} z={r['z_ext']:+.2f} "
              f"WY11={r['p_westfall_young_all11_ext']:.4f}")


if __name__ == "__main__":
    main()
