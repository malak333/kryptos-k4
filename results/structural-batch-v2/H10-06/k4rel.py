"""H10-06 core: implied key at the 24 anchors on the 4,107 registered tableaux,
and exact relations inside it. Independent re-implementation (does not call the
repo's code); checked against the crate's own dump in repo_dump.json.

Positions are zero-based. Run A = 21..=33 (EASTNORTHEAST), run B = 63..=73
(BERLINCLOCK). Signs as in src/eliminate.rs on alphabet indices:
  vigenere          k = C(c) - P(p)
  beaufort          k = C(c) + P(p)
  variant-beaufort  k = P(p) - C(c)       (mod 26)
"""
import json
import os
import numpy as np

HERE = os.path.dirname(os.path.abspath(__file__))

CT = "OBKRUOXOGHULBSOLIFBBWFLRVQQPRNGKSSOTWTQSJQSSEKZZWATJKLUDIAWINFBNYPVTTMZFPKWGDKZXTJCDIGKUHUAUEKCAR"
assert len(CT) == 97
RUN_A = (21, "EASTNORTHEAST")
RUN_B = (63, "BERLINCLOCK")
ANCHOR_POS = [RUN_A[0] + i for i in range(len(RUN_A[1]))] + [RUN_B[0] + i for i in range(len(RUN_B[1]))]
ANCHOR_PT = RUN_A[1] + RUN_B[1]
NA, NB = len(RUN_A[1]), len(RUN_B[1])
assert len(ANCHOR_POS) == 24 and NA == 13 and NB == 11

# Keyword list copied from src/eliminate.rs KEYWORDS (fixed before scoring).
KEYWORDS = [
    "KRYPTOS", "PALIMPSEST", "ABSCISSA", "IQLUSION", "UNDERGRUUND", "DIGETAL", "SHADOW",
    "LUCID", "MEMORY", "INVISIBLE", "LAYERTWO", "SANBORN", "SCHEIDT", "LANGLEY", "BERLIN",
    "CLOCK", "BERLINCLOCK", "WORLDCLOCK", "WELTZEITUHR", "URANIA", "ALEXANDERPLATZ",
    "MENGENLEHREUHR", "NORTHEAST", "EASTNORTHEAST", "COMPASS", "LODESTONE", "MAGNETIC",
    "EGYPT", "CAIRO", "GIZA", "PYRAMID", "TUTANKHAMUN", "CARTER", "HOWARDCARTER",
    "BERLINWALL", "ENIGMA",
]
STD = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
SIGNS = ("vigenere", "beaufort", "variant-beaufort")


def keyed(word):
    out = []
    for ch in word + STD:
        if ch not in out:
            out.append(ch)
    return "".join(out)


def registered_alphabets():
    alphas = [("standard", STD)]
    for w in KEYWORDS:
        a = keyed(w)
        if all(a != b for _, b in alphas):
            alphas.append((w.lower(), a))
    return alphas


ALPHABETS = registered_alphabets()


def tableaux():
    """Same order as all_tableaux(registered_alphabets()): plain, cipher, sign."""
    out = []
    for pl, pa in ALPHABETS:
        for cl, ca in ALPHABETS:
            for s in SIGNS:
                out.append((pl, pa, cl, ca, s))
    return out


TABLEAUX = tableaux()
T = len(TABLEAUX)
assert T == 4107, T


def kind(pa, ca):
    if pa == STD and ca == STD:
        return "standard"
    if ca == STD:
        return "quagmire-i"
    if pa == STD:
        return "quagmire-ii"
    if pa == ca:
        return "quagmire-iii"
    return "quagmire-iv"


# Position-of-letter tables.
PPOS = np.array([[pa.index(ch) for ch in STD] for (_, pa, _, _, _) in TABLEAUX], dtype=np.int16)
CPOS = np.array([[ca.index(ch) for ch in STD] for (_, _, _, ca, _) in TABLEAUX], dtype=np.int16)
SIGN_ID = np.array([SIGNS.index(s) for (*_, s) in TABLEAUX], dtype=np.int8)
PT_IDX = np.array([STD.index(ch) for ch in ANCHOR_PT], dtype=np.int16)
PI_FIXED = PPOS[:, PT_IDX]  # (T, 24)
POS_IDX = np.array(ANCHOR_POS)

# ---- relation index structures --------------------------------------------
# Offsets d with i in run A, i+d in run B.
XD_OFFSETS = []  # list of (d, [anchor indices in A], [anchor indices in B])
for d in range(RUN_B[0] - (RUN_A[0] + NA - 1), (RUN_B[0] + NB - 1) - RUN_A[0] + 1):
    ia, ib = [], []
    for a in range(NA):
        p = RUN_A[0] + a
        if RUN_B[0] <= p + d <= RUN_B[0] + NB - 1:
            ia.append(a)
            ib.append(NA + (p + d - RUN_B[0]))
    XD_OFFSETS.append((d, np.array(ia), np.array(ib)))
assert [d for d, _, _ in XD_OFFSETS] == list(range(30, 53))

# 4-term position progressions with every term an anchor.
AP_WINDOWS = []
apos = set(ANCHOR_POS)
idx_of = {p: n for n, p in enumerate(ANCHOR_POS)}
for a in ANCHOR_POS:
    for s in range(1, 97):
        terms = [a + t * s for t in range(4)]
        if all(x in apos for x in terms):
            AP_WINDOWS.append((tuple(terms), s))
AP_IDX = np.array([[idx_of[x] for x in w] for w, _ in AP_WINDOWS])
assert len(AP_WINDOWS) == 37, len(AP_WINDOWS)

STAT_NAMES = [
    # primary (one per relation type named in the prereg)
    "EQ_total",            # equal-key pairs, all 276 anchor pairs, summed over tableaux
    "XD_total",            # cross-run constant-difference coincidences, summed
    "AP_total",            # 4-term arithmetic progressions (key step any, incl. 0), summed
    # secondary readings (disclosed; included in the family-wise correction)
    "EQ_max",              # max over tableaux of equal-key pairs
    "XD_max",              # max over tableaux of XD coincidences
    "AP_max",              # max over tableaux of 4-term APs
    "EQ_cross_total",      # equal keys, one position in each run (143 pairs)
    "EQ_within_total",     # equal keys, both positions in one run (133 pairs)
    "XD_m4_total",         # (d, delta) cells holding on >= 4 pairs at offset d
    "XD_contig4_total",    # maximal contiguous blocks (>= 4) of constant difference at offset d
    "AP_nonconst_total",   # 4-term APs with nonzero key step
]
PRIMARY = STAT_NAMES[:3]


def implied_keys(ct_idx):
    """ct_idx: int array (97,) of standard indices. Returns (T, 24) keys."""
    c = ct_idx[POS_IDX]
    CI = CPOS[:, c]
    PI = PI_FIXED
    k = np.where(SIGN_ID[:, None] == 0, CI - PI, np.where(SIGN_ID[:, None] == 1, CI + PI, PI - CI))
    return np.mod(k, 26).astype(np.int16)


def _pairs_from_hist(h):
    return (h * (h - 1) // 2).sum(axis=-1)


AR26 = np.arange(26, dtype=np.int16)


# Precomputed flat structures for the fast path.
_XD_IA = np.concatenate([ia for _, ia, _ in XD_OFFSETS])
_XD_IB = np.concatenate([ib for _, _, ib in XD_OFFSETS])
_XD_DID = np.concatenate([np.full(len(ia), n) for n, (_, ia, _) in enumerate(XD_OFFSETS)])
_ND = len(XD_OFFSETS)
# contiguous windows of 4 consecutive pairs at the same offset: (col0..col3, prev col or -1)
_C4 = []
_col = 0
for _, ia, _ in XD_OFFSETS:
    n = len(ia)
    for w in range(n - 3):
        _C4.append((_col + w, _col + w - 1 if w > 0 else -1))
    _col += n
_C4_W = np.array([w for w, _ in _C4])
_C4_P = np.array([p for _, p in _C4])
_C4_HASPREV = _C4_P >= 0


def per_tableau_counts(keys):
    """Returns dict of per-tableau count arrays (T,)."""
    nt = keys.shape[0]
    rows = np.arange(nt, dtype=np.int64)[:, None]
    k64 = keys.astype(np.int64)
    hA = np.bincount((rows * 26 + k64[:, :NA]).ravel(), minlength=nt * 26).reshape(nt, 26)
    hB = np.bincount((rows * 26 + k64[:, NA:]).ravel(), minlength=nt * 26).reshape(nt, 26)
    hall = hA + hB
    eq = _pairs_from_hist(hall)
    eq_cross = (hA * hB).sum(axis=1)
    eq_within = eq - eq_cross
    diff = np.mod(k64[:, _XD_IB] - k64[:, _XD_IA], 26)  # (T, 143)
    flat = (rows * _ND + _XD_DID[None, :]) * 26 + diff
    h = np.bincount(flat.ravel(), minlength=nt * _ND * 26).reshape(nt, _ND * 26)
    xd = _pairs_from_hist(h)
    xd_m4 = (h >= 4).sum(axis=1)
    # same[:, col] = diff[col] == diff[col+1] within an offset (only used where valid)
    same = np.zeros_like(diff, dtype=bool)
    same[:, :-1] = diff[:, 1:] == diff[:, :-1]
    const = same[:, _C4_W] & same[:, _C4_W + 1] & same[:, _C4_W + 2]
    prev = np.where(_C4_HASPREV[None, :], same[:, np.maximum(_C4_P, 0)], False)
    xd_c4 = (const & ~prev).sum(axis=1)
    k4 = k64[:, AP_IDX]  # (T, 37, 4)
    d1 = np.mod(k4[:, :, 1] - k4[:, :, 0], 26)
    d2 = np.mod(k4[:, :, 2] - k4[:, :, 1], 26)
    d3 = np.mod(k4[:, :, 3] - k4[:, :, 2], 26)
    ap_mask = (d1 == d2) & (d2 == d3)
    ap = ap_mask.sum(axis=1)
    ap_nc = (ap_mask & (d1 != 0)).sum(axis=1)
    return {
        "EQ": eq, "EQ_cross": eq_cross, "EQ_within": eq_within,
        "XD": xd, "XD_m4": xd_m4, "XD_contig4": xd_c4,
        "AP": ap, "AP_nonconst": ap_nc,
    }


def stats_from_counts(c):
    return np.array([
        c["EQ"].sum(), c["XD"].sum(), c["AP"].sum(),
        c["EQ"].max(), c["XD"].max(), c["AP"].max(),
        c["EQ_cross"].sum(), c["EQ_within"].sum(),
        c["XD_m4"].sum(), c["XD_contig4"].sum(), c["AP_nonconst"].sum(),
    ], dtype=np.int64)


def stats(ct_idx):
    c = per_tableau_counts(implied_keys(ct_idx))
    return stats_from_counts(c), c


def to_idx(text):
    return np.array([ord(ch) - 65 for ch in text], dtype=np.int16)


def shuffled(ct_text, seed):
    import random
    letters = list(ct_text)
    random.Random(seed).shuffle(letters)
    return "".join(letters)


# ---- slow, loop-based relation listing (independent of the vectorized path) --
def key_one(tab, p, c):
    _, pa, _, ca, s = tab
    P, C = pa.index(p), ca.index(c)
    return {"vigenere": C - P, "beaufort": C + P, "variant-beaufort": P - C}[s] % 26


def relations_slow(tab, ct_text):
    keys = [key_one(tab, ANCHOR_PT[n], ct_text[ANCHOR_POS[n]]) for n in range(24)]
    kp = dict(zip(ANCHOR_POS, keys))
    eq = [(ANCHOR_POS[i], ANCHOR_POS[j]) for i in range(24) for j in range(i + 1, 24) if keys[i] == keys[j]]
    xd_groups = []
    xd_pairs = 0
    xd_m4 = 0
    xd_c4 = 0
    for d in range(30, 53):
        prs = [(i, i + d) for i in range(21, 34) if 63 <= i + d <= 73]
        byd = {}
        for i, j in prs:
            byd.setdefault((kp[j] - kp[i]) % 26, []).append(i)
        for delta, iis in byd.items():
            m = len(iis)
            xd_pairs += m * (m - 1) // 2
            if m >= 4:
                xd_m4 += 1
            if m >= 2:
                xd_groups.append({"offset": d, "delta": delta, "run_a_positions": iis})
        diffs = [(kp[j] - kp[i]) % 26 for i, j in prs]
        # maximal blocks of equal consecutive diffs
        run = 1
        for t in range(1, len(diffs) + 1):
            if t < len(diffs) and diffs[t] == diffs[t - 1]:
                run += 1
            else:
                if run >= 4:
                    xd_c4 += 1
                run = 1
    aps = []
    for terms, s in AP_WINDOWS:
        ks = [kp[x] for x in terms]
        st = {(ks[1] - ks[0]) % 26, (ks[2] - ks[1]) % 26, (ks[3] - ks[2]) % 26}
        if len(st) == 1:
            aps.append({"positions": list(terms), "position_step": s, "key_step": st.pop()})
    hA = [0] * 26
    hB = [0] * 26
    for n, k in enumerate(keys):
        (hA if n < NA else hB)[k] += 1
    eq_cross = sum(a * b for a, b in zip(hA, hB))
    return {
        "keys": keys, "eq": eq, "eq_cross": eq_cross, "xd_groups": xd_groups,
        "xd_pairs": xd_pairs, "xd_m4": xd_m4, "xd_contig4": xd_c4, "aps": aps,
    }


def check_against_repo_dump():
    d = json.load(open(os.path.join(HERE, "repo_dump.json")))
    assert d["ciphertext"] == CT, "ciphertext differs from crate"
    assert [a for _, a in ALPHABETS] == d["alphabets"], "alphabets differ from crate"
    assert [tuple(a) for a in d["anchors"]] == [
        (ANCHOR_POS[n], ANCHOR_PT[n], CT[ANCHOR_POS[n]]) for n in range(24)
    ], "anchors differ from crate"
    tbl = d["sign_key_table_p_c"]
    for s in SIGNS:
        for p in range(26):
            for c in range(26):
                mine = {"vigenere": c - p, "beaufort": c + p, "variant-beaufort": p - c}[s] % 26
                assert tbl[s][p][c] == mine, (s, p, c)
    return True
