"""H9-08: structural elimination of 25-symbol square ciphers as K4's final layer.
Registered test_method: assert len(set(K4)) == 26; list doubled adjacent pairs and their parity;
cite F15 for self-encryption. Registered control: random English through a random 5x5 Playfair and
a random four-square -> at most 25 distinct letters; Playfair output has no doubled digraph and no
self-encryption. Supplementary coverage checks are labelled as such."""
import json
import random
from collections import Counter

HERE = __file__.rsplit("/", 1)[0]
CT = "OBKRUOXOGHULBSOLIFBBWFLRVQQPRNGKSSOTWTQSJQSSEKZZWATJKLUDIAWINFBNYPVTTMZFPKWGDKZXTJCDIGKUHUAUEKCAR"
assert len(CT) == 97
ANCHORS = {}
for start, word in ((21, "EASTNORTHEAST"), (63, "BERLINCLOCK")):
    for i, ch in enumerate(word):
        ANCHORS[start + i] = ch
AZ = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
res = {"hypothesis": "H9-08"}

# ---- K4 facts ----------------------------------------------------------------
cnt = Counter(CT)
assert len(set(CT)) == 26
res["distinct_letters"] = len(set(CT))
res["singletons"] = {ch: [i + 1 for i, c in enumerate(CT) if c == ch] for ch in AZ if cnt[ch] == 1}
doubles = [(i + 1, i + 2, CT[i] * 2) for i in range(96) if CT[i] == CT[i + 1]]
res["doubled_pairs_1based"] = [{"pos": [a, b], "pair": p,
                                "in_digraph_alignment_starting_at_1": a % 2 == 1,
                                "in_digraph_alignment_starting_at_2": a % 2 == 0} for a, b, p in doubles]
self_enc = [p + 1 for p, ch in ANCHORS.items() if CT[p] == ch]
res["self_encryptions_1based"] = self_enc
res["E_needed_by_anchors"] = sum(1 for ch in ANCHORS.values() if ch == "E")
res["E_in_K4"] = cnt["E"]
res["length_odd"] = len(CT) % 2 == 1
registered_doubles = [(19, 20, "BB"), (26, 27, "QQ"), (33, 34, "SS"), (43, 44, "SS"), (47, 48, "ZZ"), (68, 69, "TT")]
res["doubles_match_registration"] = doubles == registered_doubles
res["self_enc_match_registration"] = sorted(self_enc) == [33, 74]
align1 = [d for d in doubles if d[0] % 2 == 1]
align2 = [d for d in doubles if d[0] % 2 == 0]
assert align1 and align2  # each Playfair digraph alignment contains a doubled ciphertext digraph
res["proof_steps"] = {
    "1_output_alphabet_<=25_vs_K4_26": len(set(CT)) == 26,
    "2a_playfair_no_self_encryption_vs_K4_self_enc_at": self_enc,
    "2b_playfair_doubled_digraph_alignment1": [d[2] + f"@{d[0]}-{d[1]}" for d in align1],
    "2b_playfair_doubled_digraph_alignment2": [d[2] + f"@{d[0]}-{d[1]}" for d in align2],
    "2c_odd_length": len(CT) % 2 == 1,
    "3_nihilist_transposition_is_pure_transposition_needs_3E_has": cnt["E"],
}
print(json.dumps(res, indent=1))

# ---- ciphers for the control ---------------------------------------------------
rng = random.Random(20261227)
ENGLISH = ("THE SURVEYOR WALKED SLOWLY ALONG THE RIVER BANK COUNTING HIS STEPS AND MAKING NOTES IN A SMALL "
           "BOOK WHILE THE WIND MOVED THE TALL GRASS AND A FEW BIRDS CALLED FROM THE TREES ON THE FAR SIDE "
           "HE STOPPED NEAR THE OLD BRIDGE TO MEASURE THE DISTANCE TO THE MILL AND FOUND THAT HIS EARLIER "
           "FIGURE WAS WRONG BY NEARLY TWENTY FEET SO HE BEGAN AGAIN FROM THE STONE MARKER BY THE ROAD "
           "QUIETLY JOTTING EACH NUMBER AS THE AFTERNOON LIGHT FADED BEHIND THE HILLS TO THE WEST")


def square(omit="J"):
    letters = [c for c in AZ if c != omit]
    rng.shuffle(letters)
    return letters  # 25 cells, row-major 5x5


def prep_playfair(text, omit="J", repl="I", filler="X"):
    t = [repl if c == omit else c for c in text if c.isalpha()]
    out = []
    i = 0
    while i < len(t):
        a = t[i]
        b = t[i + 1] if i + 1 < len(t) else None
        if b is None:
            out += [a, filler]
            i += 1
        elif a == b:
            out += [a, filler if a != filler else "Q"]
            i += 1
        else:
            out += [a, b]
            i += 2
    return "".join(out)


def playfair_enc(pt, sq):
    pos = {c: divmod(i, 5) for i, c in enumerate(sq)}
    out = []
    for i in range(0, len(pt), 2):
        a, b = pt[i], pt[i + 1]
        (ra, ca), (rb, cb) = pos[a], pos[b]
        if ra == rb:
            out += [sq[ra * 5 + (ca + 1) % 5], sq[rb * 5 + (cb + 1) % 5]]
        elif ca == cb:
            out += [sq[((ra + 1) % 5) * 5 + ca], sq[((rb + 1) % 5) * 5 + cb]]
        else:
            out += [sq[ra * 5 + cb], sq[rb * 5 + ca]]
    return "".join(out)


def four_square_enc(pt, s1, s2, s3, s4):
    """s1 (top-left) and s4 (bottom-right) are plaintext squares; s2, s3 ciphertext squares."""
    p1 = {c: divmod(i, 5) for i, c in enumerate(s1)}
    p4 = {c: divmod(i, 5) for i, c in enumerate(s4)}
    out = []
    for i in range(0, len(pt), 2):
        (ra, ca), (rb, cb) = p1[pt[i]], p4[pt[i + 1]]
        out += [s2[ra * 5 + cb], s3[rb * 5 + ca]]
    return "".join(out)


def prep_plain(text, omit="J", repl="I"):
    t = "".join(repl if c == omit else c for c in text if c.isalpha())
    return t + ("X" if len(t) % 2 else "")


control = {"trials": 200, "playfair": [], "four_square": []}
ok = True
for trial in range(200):
    # random English excerpt
    words = ENGLISH.split()
    s = rng.randrange(len(words) - 40)
    text = " ".join(words[s:s + 40 + rng.randrange(20)])
    sq = square()
    pt = prep_playfair(text)
    c = playfair_enc(pt, sq)
    distinct = len(set(c))
    dbl = sum(1 for i in range(0, len(c), 2) if c[i] == c[i + 1])
    selfe = sum(1 for a, b in zip(pt, c) if a == b)
    pf_ok = distinct <= 25 and dbl == 0 and selfe == 0
    control["playfair"].append({"distinct": distinct, "doubled_digraphs": dbl, "self_enc": selfe, "ok": pf_ok})
    s1, s2, s3, s4 = AZ.replace("J", ""), square(), square(), AZ.replace("J", "")
    pt4 = prep_plain(text)
    c4 = four_square_enc(pt4, s1, s2, s3, s4)
    fs_ok = len(set(c4)) <= 25
    control["four_square"].append({"distinct": len(set(c4)), "ok": fs_ok})
    ok &= pf_ok and fs_ok

# a long-text stress (all English concatenated, several squares) to push distinct counts to the cap
long_text = ENGLISH * 3
stress = []
for _ in range(20):
    sq = square()
    c = playfair_enc(prep_playfair(long_text), sq)
    c4 = four_square_enc(prep_plain(long_text), AZ.replace("J", ""), square(), square(), AZ.replace("J", ""))
    stress.append({"playfair_distinct": len(set(c)), "four_square_distinct": len(set(c4))})
    ok &= len(set(c)) <= 25 and len(set(c4)) <= 25
control["long_text_stress"] = stress
control["max_distinct_playfair"] = max(x["distinct"] for x in control["playfair"] + [{"distinct": s["playfair_distinct"]} for s in stress])
control["max_distinct_four_square"] = max(x["distinct"] for x in control["four_square"] + [{"distinct": s["four_square_distinct"]} for s in stress])
control["max_doubled_digraphs_playfair"] = max(x["doubled_digraphs"] for x in control["playfair"])
control["max_self_enc_playfair"] = max(x["self_enc"] for x in control["playfair"])
control["passed"] = bool(ok)
control_summary = {k: v for k, v in control.items() if k not in ("playfair", "four_square")}
print(json.dumps(control_summary, indent=1))

# ---- supplementary coverage check (not a registered search) --------------------
# Step (1) assumes every square of the cipher is over ONE common 25-letter alphabet. A non-standard
# four-square / two-square whose two ciphertext squares omit DIFFERENT letters emits from a 26-letter
# union. Demonstrate that this case is outside step (1).
s2 = square(omit="J")
s3 = square(omit="Q")
c4 = four_square_enc(prep_plain(long_text), AZ.replace("J", ""), s2, s3, AZ.replace("J", ""))
coverage = {
    "nonstandard_four_square_ct_squares_omit_J_and_Q_distinct": len(set(c4)),
    "note": ("If the ciphertext squares of a four-square (or the two squares of a two-square) are drawn over "
             "different 25-letter alphabets, the output alphabet is their 26-letter union and step (1) does not "
             "apply; Playfair-specific steps (2) do not apply to four-square/two-square either. Such variants "
             "are not covered by the registered proof. Under the standard convention (one 25-letter alphabet "
             "for all squares) every listed variant is covered by step (1)."),
}
print(json.dumps(coverage, indent=1))

res["control"] = control_summary
res["control_passed"] = control["passed"]
res["coverage"] = {
    "Playfair (one 5x5 square)": "covered by (1); also (2a) self-encryption, (2b) doubled digraph in both alignments",
    "two-square (horizontal/vertical), common 25-letter alphabet": "covered by (1)",
    "four-square, common 25-letter alphabet": "covered by (1)",
    "5x5 bifid (any period)": "covered by (1): output letters are cells of the single square",
    "Polybius-coordinate letter forms (5 or 10 coordinate letters)": "covered by (1): at most 10 distinct letters",
    "any merged-letter 5x5 square (I/J, K/C, omit Q, ...)": "covered by (1)",
    "Nihilist (numeric)": "covered by (3): output is digits, not letters",
    "Nihilist transposition": "covered by (3): pure transposition; anchors need 3 E, K4 has 2 (F15)",
    "two-/four-square with squares over different 25-letter alphabets (non-standard)": "NOT covered (see coverage demo)",
    "out of scope by registration": "25-symbol layer followed by a 26-letter substitution; 6x6 / ADFGVX; 27-symbol trifid (H9-09)",
}
res["coverage_demo"] = coverage
json.dump(res, open(HERE + "/result.json", "w"), indent=1)
print("CONTROL PASSED" if control["passed"] else "CONTROL FAILED")
