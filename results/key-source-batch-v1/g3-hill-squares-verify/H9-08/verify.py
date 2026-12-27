"""Independent check of H9-08 facts and an independent control (own Playfair, four-square,
two-square, 5x5 bifid implementations; random keyword squares; random English-like text)."""
import json, random
from collections import Counter

OUT = __file__.rsplit("/", 1)[0]
K4 = "OBKRUOXOGHULBSOLIFBBWFLRVQQPRNGKSSOTWTQSJQSSEKZZWATJKLUDIAWINFBNYPVTTMZFPKWGDKZXTJCDIGKUHUAUEKCAR"
AZ = "".join(chr(65 + i) for i in range(26))
crib = {21 + i: c for i, c in enumerate("EASTNORTHEAST")}
crib.update({63 + i: c for i, c in enumerate("BERLINCLOCK")})

cnt = Counter(K4)
facts = {
    "length": len(K4),
    "distinct": len(cnt),
    "missing": [c for c in AZ if c not in cnt],
    "singletons_1based": {c: [i + 1 for i, x in enumerate(K4) if x == c] for c in AZ if cnt[c] == 1},
    "doubles_1based": [[i + 1, i + 2, K4[i] * 2] for i in range(len(K4) - 1) if K4[i] == K4[i + 1]],
    "self_enc_1based": sorted(p + 1 for p, c in crib.items() if K4[p] == c),
    "E_in_K4": cnt["E"], "E_in_anchors": sum(c == "E" for c in crib.values()),
    "anchor_letter_needs_vs_K4": {c: (sum(x == c for x in crib.values()), cnt[c]) for c in sorted(set(crib.values()))
                                  if sum(x == c for x in crib.values()) > cnt[c]},
}
facts["playfair_alignment_odd_start_has_double"] = [d for d in facts["doubles_1based"] if d[0] % 2 == 1]
facts["playfair_alignment_even_start_has_double"] = [d for d in facts["doubles_1based"] if d[0] % 2 == 0]
print(json.dumps(facts, indent=1))

rng = random.Random(4242)
WORDS = ("the of and to in is was that for it with as his on be at by had are but from or have an they which one "
         "you were her all she there would their we him been has when who will more no if out so said what up its "
         "about into than them can only other new some could time these two may then do first any my now such like "
         "our over man me even most made after also did many before must through back years where much your way "
         "well down should because each just those people how too little state good very make world still own see "
         "men work long get here between both life being under never day same another know while last might us great "
         "old year off come since against go came right used take three quickly jazz vex fizz quiz box").upper().split()


def text(nchars):
    s = ""
    while len(s) < nchars:
        s += rng.choice(WORDS)
    return s


def rsquare(omit):
    a = [c for c in AZ if c != omit]
    rng.shuffle(a)
    return "".join(a)


def norm(t, omit):
    return t.replace(omit, "I" if omit == "J" else "K" if omit == "Q" else "X")


def pf_prep(t):
    out, i = [], 0
    while i < len(t):
        x = t[i]
        y = t[i + 1] if i + 1 < len(t) else "X"
        if x == y:
            out += [x, "X" if x != "X" else "Z"]; i += 1
        else:
            out += [x, y]; i += 2
    return "".join(out)


def pf(t, sq, d=1):
    P = {c: (i // 5, i % 5) for i, c in enumerate(sq)}
    o = []
    for i in range(0, len(t), 2):
        (r1, c1), (r2, c2) = P[t[i]], P[t[i + 1]]
        if r1 == r2:
            o += [sq[r1 * 5 + (c1 + d) % 5], sq[r2 * 5 + (c2 + d) % 5]]
        elif c1 == c2:
            o += [sq[((r1 + d) % 5) * 5 + c1], sq[((r2 + d) % 5) * 5 + c2]]
        else:
            o += [sq[r1 * 5 + c2], sq[r2 * 5 + c1]]
    return "".join(o)


def foursq(t, a, b, c, d):
    A = {x: (i // 5, i % 5) for i, x in enumerate(a)}
    D = {x: (i // 5, i % 5) for i, x in enumerate(d)}
    o = []
    for i in range(0, len(t), 2):
        (r1, c1), (r2, c2) = A[t[i]], D[t[i + 1]]
        o += [b[r1 * 5 + c2], c[r2 * 5 + c1]]
    return "".join(o)


def twosq(t, a, b):
    A = {x: (i // 5, i % 5) for i, x in enumerate(a)}
    B = {x: (i // 5, i % 5) for i, x in enumerate(b)}
    o = []
    for i in range(0, len(t), 2):
        (r1, c1), (r2, c2) = A[t[i]], B[t[i + 1]]
        o += [a[r1 * 5 + c2], b[r2 * 5 + c1]] if r1 != r2 else [b[r2 * 5 + c1], a[r1 * 5 + c2]]
    return "".join(o)


def bifid(t, sq, period):
    P = {c: (i // 5, i % 5) for i, c in enumerate(sq)}
    o = []
    for s in range(0, len(t), period):
        blk = t[s:s + period]
        rows = [P[c][0] for c in blk]; cols = [P[c][1] for c in blk]
        seq = rows + cols
        o += [sq[seq[2 * i] * 5 + seq[2 * i + 1]] for i in range(len(blk))]
    return "".join(o)


ctl = {"playfair": [], "four_square": [], "two_square": [], "bifid": []}
ok = True
for trial in range(300):
    omit = rng.choice("JQ")
    t = norm(text(rng.randrange(97, 600)), omit)
    sq = rsquare(omit)
    p = pf_prep(t)
    for d in (1, -1):  # encrypt and decrypt direction
        c = pf(p, sq, d)
        dbl = sum(c[i] == c[i + 1] for i in range(0, len(c), 2))
        se = sum(x == y for x, y in zip(p, c))
        ctl["playfair"].append((len(set(c)), dbl, se))
        ok &= len(set(c)) <= 25 and dbl == 0 and se == 0
    tt = t + ("X" if len(t) % 2 else "")
    c4 = foursq(tt, rsquare(omit), rsquare(omit), rsquare(omit), rsquare(omit))
    c2 = twosq(tt, rsquare(omit), rsquare(omit))
    cb = bifid(t, sq, rng.randrange(2, 12))
    ctl["four_square"].append(len(set(c4))); ctl["two_square"].append(len(set(c2))); ctl["bifid"].append(len(set(cb)))
    ok &= max(len(set(c4)), len(set(c2)), len(set(cb))) <= 25
summary = {"playfair_max_distinct": max(x[0] for x in ctl["playfair"]),
           "playfair_max_doubled_digraph": max(x[1] for x in ctl["playfair"]),
           "playfair_max_self_enc": max(x[2] for x in ctl["playfair"]),
           "four_square_max_distinct": max(ctl["four_square"]), "two_square_max_distinct": max(ctl["two_square"]),
           "bifid_max_distinct": max(ctl["bifid"]), "control_passed": bool(ok)}
# coverage caveat: ciphertext squares over different 25-letter alphabets
t = norm(text(3000), "J"); t += "X" if len(t) % 2 else ""
cmix = foursq(t, rsquare("J"), rsquare("J"), rsquare("Q").replace("J", "J"), rsquare("J"))
summary["mixed_alphabet_four_square_distinct"] = len(set(foursq(t, rsquare("J"), rsquare("J"),
                                                                 "".join(rsquare("Q")), rsquare("J"))))
print(json.dumps(summary, indent=1))
json.dump({"facts": facts, "control": summary}, open(OUT + "/verify_result.json", "w"), indent=1)
