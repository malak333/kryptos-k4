#!/usr/bin/env python3
"""A0 independent audit for structural-batch-v2.

Fresh code: does not import the repo crate or results/key-source-batch-v1/k4lib.
Re-derives the structural facts, the general periodic substitution
impossible periods (1..96), the Quagmire I / II any-alphabet impossible
periods (1..26 and, as an extension, 1..96) for all three signs separately,
and checks the Quagmire III Vigenere period-24 proof.

Conventions (as in src/eliminate.rs and the preregistration):
  Vigenere        c = p + k
  Beaufort        c = k - p
  variant Beaufort c = p - k      (mod 26, on alphabet indices)
Quagmire I: unknown plaintext alphabet A, standard ciphertext side.
Quagmire II: standard plaintext side, unknown ciphertext alphabet C.

Usage: python3 audit.py [outdir]
"""
import json
import os
import random
import re
import sys

REPO = "/Users/michaelnobile/Antigravity/Ciphers"
OUT = sys.argv[1] if len(sys.argv) > 1 else os.path.dirname(os.path.abspath(__file__))

# Typed independently from the task statement, then cross-checked against src/data.rs.
CT_TEXT = ("OBKRUOXOGHULBSOLIFBBWFLRVQQPRNGKSSOTWTQSJQSSEKZZWATJ"
           "KLUDIAWINFBNYPVTTMZFPKWGDKZXTJCDIGKUHUAUEKCAR")
ANCHOR_RUNS = [(21, "EASTNORTHEAST"), (63, "BERLINCLOCK")]
SIGNS = ("vigenere", "beaufort", "variant-beaufort")

L = lambda ch: ord(ch) - 65
CH = lambda i: chr(65 + i)


def anchor_pairs(ct):
    """[(pos, p, c)] zero-based, letters as 0..25, read from ciphertext ct."""
    out = []
    for start, word in ANCHOR_RUNS:
        for off, ch in enumerate(word):
            out.append((start + off, L(ch), ct[start + off]))
    return out


def encrypt_index(sign, pi, k):
    if sign == "vigenere":
        return (pi + k) % 26
    if sign == "beaufort":
        return (k - pi) % 26
    return (pi - k) % 26


# ---------------------------------------------------------------- data checks
def data_checks():
    res = {}
    ct = CT_TEXT
    res["length"] = len(ct)
    res["all_upper_az"] = bool(re.fullmatch(r"[A-Z]+", ct))
    src = open(os.path.join(REPO, "src/data.rs")).read()
    m = re.search(r'K4_CIPHERTEXT: &str = "([A-Z]+)"', src)
    res["data_rs_ciphertext_matches"] = bool(m) and m.group(1) == ct
    anchors = re.findall(
        r'plaintext: "([A-Z]+)",\s*ciphertext: "([A-Z]+)",\s*start_zero_based: (\d+),\s*end_zero_based_inclusive: (\d+)',
        src)
    rows = []
    for pt, cts, s, e in anchors:
        s, e = int(s), int(e)
        rows.append({
            "plaintext": pt, "ciphertext": cts, "start": s, "end": e,
            "length_ok": e - s + 1 == len(pt) == len(cts),
            "ciphertext_matches_K4_slice": ct[s:e + 1] == cts,
        })
    res["data_rs_anchors"] = rows
    joined = {}
    for r in rows:
        joined[r["start"]] = r["plaintext"]
    res["data_rs_anchor_runs_match_task"] = (
        "".join(r["plaintext"] for r in rows if r["start"] < 40) == "EASTNORTHEAST"
        and min(r["start"] for r in rows) == 21
        and "".join(r["plaintext"] for r in rows if r["start"] >= 40) == "BERLINCLOCK"
        and min(r["start"] for r in rows if r["start"] >= 40) == 63)
    # Archive snapshots are quote-free: they do not contain the ciphertext.
    arch_dir = os.path.join(REPO, "sources/archives")
    texts = {f: open(os.path.join(arch_dir, f)).read() for f in sorted(os.listdir(arch_dir))}
    res["archives_containing_full_ciphertext"] = [f for f, t in texts.items() if ct in t]
    res["archives_containing_any_12_letter_ct_substring"] = sorted({
        f for f, t in texts.items() for i in range(len(ct) - 11) if ct[i:i + 12] in t})
    # Checkable statements in the snapshots:
    w_pos = [i + 1 for i, ch in enumerate(ct) if ch == "W"]
    res["W_positions_one_based"] = w_pos
    res["W_positions_match_kryptosbot_snapshot_21_37_49_59_75"] = w_pos == [21, 37, 49, 59, 75]
    i = ct.find("DIAWINFBN")
    res["DIAWINFBN_one_based"] = [i + 1, i + 9]
    res["DIAWINFBN_matches_snapshot_56_64"] = (i + 1, i + 9) == (56, 64)
    # Stehle lag-4 +5 relation claimed for that window (standard A=0).
    win = [L(x) for x in "DIAWINFBN"]
    res["DIAWINFBN_lag4_diffs"] = [(win[j + 4] - win[j]) % 26 for j in range(5)]
    cia = texts.get("cia-sculpture-2026-05-27.md", "")
    res["cia_snapshot_says_97"] = "97 characters" in cia
    elonka = texts.get("elonka-kryptos-2026-05-27.md", "")
    res["elonka_snapshot_lists_clue_words"] = all(w in elonka for w in ["EAST", "NORTHEAST", "BERLIN", "CLOCK"])
    res["archive_files"] = len(texts)
    return res


# ------------------------------------------------------------ structural F15
def structural(ct):
    pairs = anchor_pairs(ct)
    need = [0] * 26
    have = [0] * 26
    for _, p, _ in pairs:
        need[p] += 1
    for c in ct:
        have[c] += 1
    shortfall = [(CH(l), need[l], have[l]) for l in range(26) if need[l] > have[l]]
    selfenc = [pos + 1 for pos, p, c in pairs if p == c]
    by = {}
    for pos, p, c in pairs:
        by.setdefault((p, c), []).append(pos + 1)
    identical = [(CH(k[0]) + "->" + CH(k[1]), v) for k, v in sorted(by.items()) if len(v) > 1]
    # also: same plaintext letter, different cipher letters, and vice versa (for context)
    return {"anchor_letters": len(pairs), "transposition_shortfall": shortfall,
            "self_encrypting_one_based": selfenc, "identical_pt_ct_pairs_one_based": identical}


# --------------------------------------------- general periodic substitution
def general_periodic_ok(pairs, period):
    fwd, bwd = {}, {}
    for pos, p, c in pairs:
        col = pos % period
        if fwd.setdefault((col, p), c) != c:
            return False
        if bwd.setdefault((col, c), p) != p:
            return False
    return True


def general_periodic_witness(pairs, period):
    """First conflicting anchor pair (one-based) explaining impossibility."""
    seen = {}
    for pos, p, c in pairs:
        col = pos % period
        for key, val, kind in (((col, "f", p), c, "same pt -> different ct"),
                               ((col, "b", c), p, "same ct <- different pt")):
            if key in seen and seen[key][0] != val:
                q = seen[key][1]
                return {"positions_one_based": [q + 1, pos + 1], "reason": kind}
            seen.setdefault(key, (val, pos))
    return None


# ------------------------------------------- Quagmire I / II any alphabet
class WUF:
    """Weighted union-find: off[x] = val(x) - val(root)."""

    def __init__(self, n):
        self.par = list(range(n))
        self.off = [0] * n

    def find(self, x):
        if self.par[x] == x:
            return x, 0
        r, o = self.find(self.par[x])
        self.par[x] = r
        self.off[x] = (self.off[x] + o) % 26
        return r, self.off[x]

    def relate(self, x, y, w):
        """Impose val(x) - val(y) = w. Return False on contradiction."""
        rx, ox = self.find(x)
        ry, oy = self.find(y)
        if rx == ry:
            return (ox - oy) % 26 == w % 26
        # val(rx) = val(x) - ox = val(y) + w - ox = val(ry) + oy + w - ox
        self.par[rx] = ry
        self.off[rx] = (oy + w - ox) % 26
        return True


def quag_constraint(kind, sign, p, c):
    """Return (letter, beta, w) meaning X(letter) + beta*k = w (mod 26),
    X the unknown alphabet, k the column key, derived directly per sign."""
    if kind == "I":  # c = enc(A(p), k) on standard ct side
        x, s = p, c
        if sign == "vigenere":      # c = A + k     -> A + k = c
            return x, 1, s
        if sign == "beaufort":      # c = k - A     -> A - k = -c
            return x, -1, -s
        return x, -1, s             # c = A - k     -> A - k = c
    else:  # II: C(c) = enc(p, k)
        x, s = c, p
        if sign == "vigenere":      # C = p + k     -> C - k = p
            return x, -1, s
        if sign == "beaufort":      # C = k - p     -> C - k = -p
            return x, -1, -s
        return x, 1, s              # C = p - k     -> C + k = p


def quagmire_exact(pairs, period, kind, sign, want_witness=True):
    """Exact decision. Union-find over letters (0..25) and column keys
    (26..26+period-1) with X(letter) - val(col) = w, val(col) = -beta*k.
    Then exact completion: choose a translation per component so all 26
    letter positions are distinct. Returns (status, info)."""
    n = 26 + period
    uf = WUF(n)
    betas = {}
    for pos, p, c in pairs:
        x, beta, w = quag_constraint(kind, sign, p, c)
        col = pos % period
        betas[col] = beta  # same beta for every anchor at fixed (kind, sign)
        # X(x) + beta*k = w  <=>  X(x) - (-beta*k) = w ; node value of col := -beta*k
        if not uf.relate(x, 26 + col, w):
            return "impossible", {"stage": "difference-constraint contradiction",
                                  "position_one_based": pos + 1}
    comps = {}
    for letter in range(26):
        r, o = uf.find(letter)
        comps.setdefault(r, []).append((letter, o))
    for r, members in comps.items():
        offs = [o for _, o in members]
        if len(set(offs)) != len(offs):
            return "impossible", {"stage": "two letters forced to one alphabet position"}
    multi = sorted([m for m in comps.items() if len(m[1]) > 1], key=lambda kv: -len(kv[1]))
    used = [False] * 26
    shift = {}
    nodes = [0]

    def place(i):
        nodes[0] += 1
        if i == len(multi):
            return True
        r, members = multi[i]
        for t in range(26):
            slots = [(t + o) % 26 for _, o in members]
            if any(used[s] for s in slots):
                continue
            for s in slots:
                used[s] = True
            shift[r] = t
            if place(i + 1):
                return True
            for s in slots:
                used[s] = False
        return False

    if not place(0):
        return "impossible", {"stage": "no collision-free packing of components",
                              "components_with_2plus_letters": [len(m) for _, m in multi],
                              "packing_nodes": nodes[0]}
    if not want_witness:
        return "solvable", {}
    # Build an explicit alphabet and key, then verify by encryption.
    pos_of = [None] * 26
    for r, members in multi:
        for letter, o in members:
            pos_of[letter] = (shift[r] + o) % 26
    free = [s for s in range(26) if not used[s]]
    for letter in range(26):
        if pos_of[letter] is None:
            pos_of[letter] = free.pop()
    assert sorted(pos_of) == list(range(26))
    key = []
    for col in range(period):
        r, o = uf.find(26 + col)
        base = shift.get(r)
        if base is None:
            # component without multi-letter group: it may contain one letter
            lone = [l for l in range(26) if uf.find(l)[0] == r]
            if lone:
                l0 = lone[0]
                base = (pos_of[l0] - uf.find(l0)[1]) % 26
            else:
                base = 0
        val = (base + o) % 26          # = -beta*k
        beta = betas.get(col, 1)
        key.append((-beta * val) % 26 if beta == 1 else val % 26)
    # verify every anchor by direct encryption
    for pos, p, c in pairs:
        k = key[pos % period]
        if kind == "I":
            got = encrypt_index(sign, pos_of[p], k)
            ok = got == c
        else:
            got = encrypt_index(sign, p, k)
            ok = pos_of[c] == got
        if not ok:
            raise AssertionError(f"witness fails kind={kind} sign={sign} period={period} pos={pos}")
    alphabet = "".join(CH(l) for l in sorted(range(26), key=lambda l: pos_of[l]))
    return "solvable", {"alphabet": alphabet, "key": key}


# --------------------------------------------------- Quagmire III Vigenere
def q3_vig_selfenc_rule(pairs, period):
    """Under one shared alphabet with c = p + k (or p - k), a self-encrypting
    anchor forces its column key to 0, so every anchor in that column must be
    self-encrypting. Returns the first violating pair or None."""
    for pos, p, c in pairs:
        if p == c:
            for pos2, p2, c2 in pairs:
                if pos2 != pos and pos2 % period == pos % period and p2 != c2:
                    return {"self_encrypting_one_based": pos + 1,
                            "letter": CH(p), "other_one_based": pos2 + 1,
                            "other": CH(p2) + "->" + CH(c2), "column": pos % period}
    return None


# --------------------------------------------------------------- controls
def planted_controls(rng, trials=300):
    out = {}
    positions = [pos for pos, _, _ in anchor_pairs([0] * 97)]
    # general periodic substitution: random alphabet per column
    acc = 0
    for _ in range(trials):
        period = rng.randint(1, 96)
        alph = [rng.sample(range(26), 26) for _ in range(period)]
        pt = [rng.randrange(26) for _ in range(97)]
        ct = [alph[i % period][pt[i]] for i in range(97)]
        pairs = [(pos, pt[pos], ct[pos]) for pos in positions]
        acc += general_periodic_ok(pairs, period)
    out["general_periodic_planted_accepted"] = f"{acc}/{trials}"
    # Quagmire I/II all signs
    for kind in ("I", "II"):
        for sign in SIGNS:
            acc = 0
            for _ in range(trials):
                period = rng.randint(1, 26)
                perm = rng.sample(range(26), 26)  # perm[letter] = position
                key = [rng.randrange(26) for _ in range(period)]
                pt = [rng.randrange(26) for _ in range(97)]
                ct = []
                inv = [0] * 26
                for l, s in enumerate(perm):
                    inv[s] = l
                for i in range(97):
                    k = key[i % period]
                    if kind == "I":
                        ct.append(encrypt_index(sign, perm[pt[i]], k))
                    else:
                        ct.append(inv[encrypt_index(sign, pt[i], k)])
                pairs = [(pos, pt[pos], ct[pos]) for pos in positions]
                st, _ = quagmire_exact(pairs, period, kind, sign)
                acc += st == "solvable"
            out[f"quagmire_{kind}_{sign}_planted_accepted"] = f"{acc}/{trials}"
    # Rejection of random configurations: K4-like plaintext anchors, uniform random ct
    rej = {}
    for period in (1, 3, 5, 8, 13, 19, 24, 26):
        g = qi = qii = 0
        n = 200
        for _ in range(n):
            ct = [rng.randrange(26) for _ in range(97)]
            pairs = anchor_pairs(ct)
            g += not general_periodic_ok(pairs, period)
            qi += quagmire_exact(pairs, period, "I", "vigenere", False)[0] == "impossible"
            qii += quagmire_exact(pairs, period, "II", "vigenere", False)[0] == "impossible"
        rej[period] = {"general_rejected": f"{g}/{n}", "QI_rejected": f"{qi}/{n}",
                       "QII_rejected": f"{qii}/{n}"}
    out["random_ciphertext_rejection"] = rej
    # Q-III Vigenere self-encryption rule must never fire on a planted Q-III Vigenere
    bad = 0
    for _ in range(trials):
        period = rng.randint(1, 26)
        perm = rng.sample(range(26), 26)
        inv = [0] * 26
        for l, s in enumerate(perm):
            inv[s] = l
        key = [rng.randrange(26) for _ in range(period)]
        pt = [rng.randrange(26) for _ in range(97)]
        ct = [inv[(perm[pt[i]] + key[i % period]) % 26] for i in range(97)]
        pairs = [(pos, pt[pos], ct[pos]) for pos in positions]
        bad += q3_vig_selfenc_rule(pairs, period) is not None
    out["q3_vig_selfenc_rule_false_rejections_on_planted"] = f"{bad}/{trials}"
    return out


def compress(xs):
    xs = sorted(xs)
    out, i = [], 0
    while i < len(xs):
        j = i
        while j + 1 < len(xs) and xs[j + 1] == xs[j] + 1:
            j += 1
        out.append(str(xs[i]) if i == j else f"{xs[i]}-{xs[j]}")
        i = j + 1
    return ",".join(out)


def main():
    rng = random.Random(20261228)
    ct = [L(ch) for ch in CT_TEXT]
    pairs = anchor_pairs(ct)
    result = {"data": data_checks(), "structural": structural(ct)}

    # general periodic substitution 1..96
    gp_imp = [p for p in range(1, 97) if not general_periodic_ok(pairs, p)]
    result["general_periodic_impossible_1_96"] = gp_imp
    result["general_periodic_impossible_1_96_compressed"] = compress(gp_imp)
    result["general_periodic_witnesses"] = {p: general_periodic_witness(pairs, p) for p in gp_imp}
    doc = [1, 2, 3, 4, 5, 6, 7, 9, 10, 14, 15, 17, 21, 25, 34, 42, 43, 45]
    result["general_periodic_vs_negative_results"] = {
        "doc_list": doc, "missing_from_doc": [p for p in gp_imp if p not in doc],
        "doc_but_not_impossible": [p for p in doc if p not in gp_imp]}

    # Quagmire I/II exact, all three signs, 1..96 (1..26 is the claim range)
    quag = {}
    for kind in ("I", "II"):
        for sign in SIGNS:
            rows = {}
            for period in range(1, 97):
                st, info = quagmire_exact(pairs, period, kind, sign)
                rows[period] = {"status": st, **info}
            quag[f"{kind}/{sign}"] = rows
    result["quagmire_exact"] = quag
    lists = {}
    for kind in ("I", "II"):
        per_sign = {}
        for sign in SIGNS:
            per_sign[sign] = [p for p in range(1, 97) if quag[f"{kind}/{sign}"][p]["status"] == "impossible"]
        lists[kind] = per_sign
    result["quagmire_impossible_lists"] = {
        k: {s: compress(v) for s, v in d.items()} for k, d in lists.items()}
    f19_22 = {"I": [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 14, 15, 17, 18, 20, 21, 22, 25],
              "II": [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 17, 18, 21, 22, 25]}
    cmp = {}
    for kind in ("I", "II"):
        for sign in SIGNS:
            mine = [p for p in lists[kind][sign] if p <= 26]
            cmp[f"{kind}/{sign}"] = {"matches_F19_F22": mine == f19_22[kind],
                                     "mine_1_26": compress(mine)}
    result["quagmire_vs_F19_F22"] = cmp
    # Union-find stage alone (necessary condition, as eliminate.rs) vs exact
    stage = {}
    for kind in ("I", "II"):
        stage[kind] = {p: quag[f"{kind}/vigenere"][p].get("stage", "solvable") for p in range(1, 27)}
    result["quagmire_decision_stage_1_26"] = stage

    # Q-III Vigenere period 24 proof
    p24 = q3_vig_selfenc_rule(pairs, 24)
    result["q3_vig_period24"] = {
        "rule_fires": p24,
        "pos74_zero_based_73": {"pt": CTEXT(pairs, 73)[0], "ct": CTEXT(pairs, 73)[1], "col": 73 % 24},
        "pos26_zero_based_25": {"pt": CTEXT(pairs, 25)[0], "ct": CTEXT(pairs, 25)[1], "col": 25 % 24},
        "general_periodic_ok_at_24": general_periodic_ok(pairs, 24),
    }
    killed = {p: q3_vig_selfenc_rule(pairs, p) for p in range(1, 27)}
    result["q3_vig_selfenc_rule_kills_1_26"] = compress([p for p, v in killed.items() if v])
    result["q3_vig_not_killed_by_rule_or_general_1_26"] = [
        p for p in range(1, 27) if not killed[p] and general_periodic_ok(pairs, p)]

    # Ciphertext-shuffle null (context only; A0 does not register a count test)
    null_gp = [0] * 97
    null_qi = [0] * 27
    null_qii = [0] * 27
    for seed in range(1, 201):
        sh = list(ct)
        random.Random(seed).shuffle(sh)
        sp = anchor_pairs(sh)
        for p in range(1, 97):
            null_gp[p] += general_periodic_ok(sp, p)
        for p in range(1, 27):
            null_qi[p] += quagmire_exact(sp, p, "I", "vigenere", False)[0] == "solvable"
            null_qii[p] += quagmire_exact(sp, p, "II", "vigenere", False)[0] == "solvable"
    result["shuffle_null_solvable_counts_of_200"] = {
        "general_periodic": {p: null_gp[p] for p in range(1, 97)},
        "QI": {p: null_qi[p] for p in range(1, 27)},
        "QII": {p: null_qii[p] for p in range(1, 27)},
        "rng": "python random.Random(seed).shuffle(list of 97 ct indices), seeds 1..200"}

    result["controls"] = planted_controls(rng)
    with open(os.path.join(OUT, "audit_python.json"), "w") as f:
        json.dump(result, f, indent=1, default=str)
    print(json.dumps({k: result[k] for k in (
        "general_periodic_impossible_1_96_compressed", "general_periodic_vs_negative_results",
        "quagmire_impossible_lists", "quagmire_vs_F19_F22", "q3_vig_period24",
        "q3_vig_selfenc_rule_kills_1_26", "q3_vig_not_killed_by_rule_or_general_1_26",
        "structural", "controls")}, indent=1, default=str))


def CTEXT(pairs, pos):
    for q, p, c in pairs:
        if q == pos:
            return CH(p), CH(c)


if __name__ == "__main__":
    main()
