import sys, json, itertools
import numpy as np
sys.path.insert(0, "results/key-source-batch-v1/g5-layout-text/common")
from g5lib import *

# Lines as registered (tokens; '|' separators dropped)
LINES = {
 "L1": "E E VIRTUALLY E E E E E E E INVISIBLE",
 "L2": "DIGETAL E E E {SP}",
 "L3": "E E SHADOW E E FORCES E E E E E",
 "L4": "LUCID E E E MEMORY E",
 "L5": "T IS YOUR POSITION E",
 "L6": "SOS",
 "L7": "RQ",
}
def tokens(line, spelling):
    return line.replace("{SP}", spelling).split()

def line_letters(name, spelling, strip, trailing_e):
    toks = tokens(LINES[name], spelling)
    if name == "L5" and not trailing_e:
        assert toks[-1] == "E"; toks = toks[:-1]
    if strip:
        toks = [t for t in toks if t != "E"]
    return "".join(toks)

def stream(order, spelling, direction, strip, trailing_e):
    parts = []
    for name in order:
        s = line_letters(name, spelling, strip, trailing_e)
        parts.append(s[::-1] if direction == "reversed" else s)
    return "".join(parts)

WIKI = ["L1", "L2", "L3", "L4", "L5", "L6", "L7"]
s107 = stream(WIKI, "INTERPRETATIT", "forward", False, True)
assert s107 == "EEVIRTUALLYEEEEEEEINVISIBLEDIGETALEEEINTERPRETATITEESHADOWEEFORCESEEEEELUCIDEEEMEMORYETISYOURPOSITIONESOSRQ", s107
assert len(s107) == 107 and s107.count("E") == 32
s81 = stream(WIKI, "INTERPRETATIT", "forward", True, True)
assert s81 == "VIRTUALLYINVISIBLEDIGETALINTERPRETATITSHADOWFORCESLUCIDMEMORYTISYOURPOSITIONSOSRQ" and len(s81) == 81
assert len(stream(WIKI, "INTERPRETATIT", "forward", False, False)) == 106

TABS = same_alpha_tableaux()  # 6
APOS_A = np.array(APOS)
def implied(t, ct=CT, anchors=ANCHORS):
    return np.array([t.offset(L(anchors[p]), L(ct[p])) for p in APOS])
IMPL = [implied(t) for t in TABS]

def score_stream_all(S, cyclic, impl_list):
    """Return list of (tableau_index, offset, matches) for every offset."""
    n = len(S)
    res = []
    for ti, t in enumerate(TABS):
        a = t.plain  # same alphabet both sides; key letter read in that alphabet
        idx = np.array([a.index(L(ch)) for ch in S])
        if cyclic:
            offs = np.arange(n)
            g = idx[(offs[:, None] + APOS_A[None, :]) % n]
        else:
            offs = np.arange(n - 97 + 1)
            g = idx[offs[:, None] + APOS_A[None, :]]
        m = (g == impl_list[ti][None, :]).sum(1)
        res.append((ti, m))
    return res

def run(orders, impl_list, collect_full=True):
    hist = np.zeros(25, dtype=np.int64); configs = 0; best = -1; bestcfg = []; full = []
    for oi, order in orders:
        for sp in ("INTERPRETATIT", "INTERPRETATIU"):
            for d in ("forward", "reversed"):
                for variant, strip, te in (("E-kept-107", False, True), ("E-kept-106", False, False), ("stripped-81", True, True)):
                    S = stream(order, sp, d, strip, te)
                    for ti, m in score_stream_all(S, strip, impl_list):
                        configs += len(m)
                        hist += np.bincount(m, minlength=25)
                        mx = int(m.max())
                        for o in np.nonzero(m == mx)[0]:
                            cfg = {"order_index": oi, "order": "".join(x[1] for x in order), "spelling": sp, "direction": d,
                                   "variant": variant, "tableau": TABS[ti].label(), "offset": int(o), "matches": mx}
                            if mx > best: best = mx; bestcfg = [cfg]
                            elif mx == best and len(bestcfg) < 200: bestcfg.append(cfg)
                            if mx == 24 and collect_full: full.append(cfg)
    return {"configs": configs, "histogram": hist.tolist(), "best": best, "best_configs": bestcfg, "n_best_listed": len(bestcfg), "full_score_configs": full}

perms = list(itertools.permutations(WIKI))
assert len(perms) == 5040 and perms[0] == tuple(WIKI)

if __name__ == "__main__":
    out = {"streams_sha256": {"E107": sha(s107), "S81": sha(s81)}, "stream_E107": s107, "stream_S81": s81}
    # ---- Control 1: reproduce CLI best score/offset on the Wikipedia-order 107-letter file (same-alphabet rows) ----
    open("wiki107.txt", "w").write(s107 + "\n")
    open("wiki81_doubled.txt", "w").write(s81 + s81 + "\n")
    import subprocess
    cli = {}
    for f in ("wiki107.txt", "wiki81_doubled.txt"):
        r = subprocess.run(["target/release/kryptos-k4", "running-key", "--corpus", f, "--top", "100000", "--format", "json"], capture_output=True, text=True, check=True)
        open("cli_" + f.replace(".txt", ".json"), "w").write(r.stdout)
        cli[f] = json.loads(r.stdout)
    def same_rows(rep, max_off):
        rows = [h for h in rep["top_hits"] if (" pt=standard ct=standard" in h["tableau"] or " pt=kryptos ct=kryptos" in h["tableau"]) and h["offset"] <= max_off]
        b = max(h["matches"] for h in rows)
        return b, sorted((h["offset"], h["tableau"]) for h in rows if h["matches"] == b), len(rows)
    b107, at107, n107 = same_rows(cli["wiki107.txt"], 10)
    b81, at81, n81 = same_rows(cli["wiki81_doubled.txt"], 80)
    # my scanner on the same
    mine107 = score_stream_all(s107, False, IMPL); mine81 = score_stream_all(s81, True, IMPL)
    def mybest(res):
        b = max(int(m.max()) for _, m in res)
        return b, sorted((int(o), TABS[ti].label() + " key=pt") for ti, m in res for o in np.nonzero(m == b)[0])
    mb107, mat107 = mybest(mine107); mb81, mat81 = mybest(mine81)
    # full row-by-row agreement
    clirows107 = {(h["offset"], h["tableau"]): h["matches"] for h in cli["wiki107.txt"]["top_hits"]}
    agree107 = all(clirows107[(int(o), TABS[ti].label() + " key=pt")] == int(m[o]) for ti, m in mine107 for o in range(len(m)))
    clirows81 = {(h["offset"], h["tableau"]): h["matches"] for h in cli["wiki81_doubled.txt"]["top_hits"]}
    agree81 = all(clirows81[(int(o), TABS[ti].label() + " key=pt")] == int(m[o]) for ti, m in mine81 for o in range(len(m)))
    out["control_cli_reproduction"] = {"cli_107_same_alpha_best": b107, "cli_107_at": at107, "cli_107_rows": n107,
        "mine_107_best": mb107, "mine_107_at": mat107, "cli_81x2_same_alpha_best": b81, "cli_81_at": at81, "cli_81_rows": n81,
        "mine_81_best": mb81, "mine_81_at": mat81, "all_rows_agree_107": agree107, "all_rows_agree_81": agree81,
        "cli_107_all18_best": cli["wiki107.txt"]["best_matches"], "cli_81x2_all18_best": cli["wiki81_doubled.txt"]["best_matches"],
        "cli_107_configs": cli["wiki107.txt"]["configurations"], "cli_81x2_configs": cli["wiki81_doubled.txt"]["configurations"]}
    # ---- Control 2: plant order #1234 (0-based lexicographic index in itertools.permutations of L1..L7), INTERPRETATIU, reversed, o=5, Beaufort, KRYPTOS ----
    order = perms[1234]
    S = stream(order, "INTERPRETATIU", "reversed", False, True)
    t = Tab(KRY, KRY, "beaufort")
    ptxt = synthetic_plaintext(seed=11)
    syn = "".join(chr(65 + t.encrypt(KRY.index(L(S[5 + i])), L(ptxt[i]))) for i in range(97))
    impl_syn = [implied(tt, ct=syn) for tt in TABS]
    r = run([(1234, order)], impl_syn, True)
    planted = [c for c in r["full_score_configs"] if c["variant"] == "E-kept-107" and c["spelling"] == "INTERPRETATIU" and c["direction"] == "reversed" and c["offset"] == 5 and c["tableau"] == t.label()]
    bad = dict(ANCHORS); bad[63] = "Q"
    impl_bad = [implied(tt, ct=syn, anchors=bad) for tt in TABS]
    tib = [i for i, tt in enumerate(TABS) if tt.label() == t.label()][0]
    a = KRY; idx = np.array([a.index(L(ch)) for ch in S])
    m_bad = int((idx[5 + APOS_A] == impl_bad[tib]).sum())
    out["control_plant"] = {"order_1234": list(order), "stream": S, "planted_found_24": bool(planted), "full_score_configs_on_synthetic": r["full_score_configs"], "one_anchor_changed_score": m_bad}
    # ---- Primary: Wikipedia order, forward only ----
    prim = run([(0, tuple(WIKI))], IMPL)
    # restrict to forward
    out["note_primary"] = "primary subset computed separately below with direction=forward only"
    def run_dir(orders, impl_list, dirs):
        hist = np.zeros(25, dtype=np.int64); configs = 0; best = -1; bc = []
        for oi, order in orders:
            for sp in ("INTERPRETATIT", "INTERPRETATIU"):
                for d in dirs:
                    for variant, strip, te in (("E-kept-107", False, True), ("E-kept-106", False, False), ("stripped-81", True, True)):
                        S = stream(order, sp, d, strip, te)
                        for ti, m in score_stream_all(S, strip, impl_list):
                            configs += len(m); hist += np.bincount(m, minlength=25)
                            mx = int(m.max())
                            for o in np.nonzero(m == mx)[0]:
                                cfg = dict(order_index=oi, spelling=sp, direction=d, variant=variant, tableau=TABS[ti].label(), offset=int(o), matches=mx)
                                if mx > best: best = mx; bc = [cfg]
                                elif mx == best: bc.append(cfg)
        return {"configs": configs, "histogram": hist.tolist(), "best": best, "best_configs": bc}
    primary = run_dir([(0, tuple(WIKI))], IMPL, ("forward",))
    assert primary["configs"] == 1224, primary["configs"]
    primary["familywise_expected_at_best"] = primary["configs"] * binom_tail_ge(24, primary["best"])
    out["primary_wiki_order_forward"] = primary
    sec = run(list(enumerate(perms)), IMPL)
    assert sec["configs"] == 12337920, sec["configs"]
    sec["familywise_expected_at_best"] = sec["configs"] * binom_tail_ge(24, sec["best"])
    sec["expected_histogram_binomial"] = [sec["configs"] * comb(24, k) * (1/26)**k * (25/26)**(24-k) for k in range(25)]
    out["secondary_all_orders"] = sec
    dump("result.json", out)
    for k in ("control_cli_reproduction",):
        print(json.dumps(out[k], indent=0))
    print("plant", out["control_plant"]["planted_found_24"], out["control_plant"]["one_anchor_changed_score"], len(out["control_plant"]["full_score_configs_on_synthetic"]))
    print("primary", primary["best"], primary["histogram"], primary["familywise_expected_at_best"], primary["best_configs"][:5])
    print("secondary", sec["best"], sec["histogram"], sec["familywise_expected_at_best"], len(sec["full_score_configs"]), sec["best_configs"][:5])
