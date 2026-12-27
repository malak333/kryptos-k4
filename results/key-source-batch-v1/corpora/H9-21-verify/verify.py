"""Independent adversarial verification of H9-21 (acrostic running key).

Run: python3 -I verify.py <wiki> <carter_djvu> <cli> <scorer_dir>

Independent of the scorer's h21lib.py: own tokenizers (character state machine
for Carter, whitespace tokens for W1), own tableau construction (encryption
tables built from the alphabet rows, decryption by table inversion, not by
the closed-form sign formulas), decryption-based scoring, own controls.
"""
import hashlib
import json
import os
import random
import subprocess
import sys
from math import comb

HERE = os.path.dirname(os.path.abspath(__file__))
wiki_path, carter_path, CLI, SCORER = sys.argv[1:5]

K4 = "OBKRUOXOGHULBSOLIFBBWFLRVQQPRNGKSSOTWTQSJQSSEKZZWATJKLUDIAWINFBNYPVTTMZFPKWGDKZXTJCDIGKUHUAUEKCAR"
assert len(K4) == 97
# 1-based anchors from the task statement
ANCHORS = {}
for start1, word in ((22, "EASTNORTHEAST"), (64, "BERLINCLOCK")):
    for j, ch in enumerate(word):
        ANCHORS[start1 + j - 1] = ch  # zero-based position
assert len(ANCHORS) == 24 and max(ANCHORS) == 73 and min(ANCHORS) == 21
APOS = sorted(ANCHORS)
EAST = [p for p in APOS if p <= 33]
BERL = [p for p in APOS if p >= 63]
assert len(EAST) == 13 and len(BERL) == 11
# sanity: the anchors as given in the repo's known plaintext spans
assert "".join(ANCHORS[p] for p in EAST) == "EASTNORTHEAST"


def keyed(kw):
    out = []
    for ch in kw + "ABCDEFGHIJKLMNOPQRSTUVWXYZ":
        if ch not in out:
            out.append(ch)
    return "".join(out)


STD = keyed("")
KRY = keyed("KRYPTOS")
assert KRY == "KRYPTOSABCDEFGHIJLMNQUVWXZ"


class Config:
    """Encryption: plaintext letter p, key letter k.
    pi = P.find(p), ki = KA.find(k); cipher index ci then C[ci].
    vigenere ci = pi + ki; beaufort ci = ki - pi; variant-beaufort ci = pi - ki
    (src/eliminate.rs Sign docs: c = p + k, c = k - p, c = p - k)."""

    def __init__(self, pname, cname, sign, kname):
        self.P = {"standard": STD, "kryptos": KRY}[pname]
        self.C = {"standard": STD, "kryptos": KRY}[cname]
        self.KA = {"standard": STD, "kryptos": KRY}[kname]
        self.sign = sign
        self.label = f"{pname}/{cname} {sign} keyalpha={kname} ({'key=pt' if kname == pname else 'key=ct'})"
        # encryption table enc[k][p] -> c
        self.enc = {}
        for k in STD:
            ki = self.KA.find(k)
            row = {}
            for p in STD:
                pi = self.P.find(p)
                ci = {"vigenere": pi + ki, "beaufort": ki - pi, "variant-beaufort": pi - ki}[sign] % 26
                row[p] = self.C[ci]
            assert len(set(row.values())) == 26
            self.enc[k] = row
        # decryption by inversion of each row
        self.dec = {k: {c: p for p, c in row.items()} for k, row in self.enc.items()}

    def encrypt(self, pt, key):
        return "".join(self.enc[k][p] for p, k in zip(pt, key))

    def decrypt(self, ct, key):
        return "".join(self.dec[k][c] for c, k in zip(ct, key))


CONFIGS = []
for pn in ("standard", "kryptos"):
    for cn in ("standard", "kryptos"):
        for sg in ("vigenere", "beaufort", "variant-beaufort"):
            kns = [pn] if pn == cn else [pn, cn]
            for kn in kns:
                CONFIGS.append(Config(pn, cn, sg, kn))
assert len(CONFIGS) == 18
# distinctness: no two configs give identical decryption tables (would mean a duplicated/missing tableau)
sigs = set()
for c in CONFIGS:
    sigs.add(tuple(c.dec[k][x] for k in STD for x in STD))
print("distinct decryption tables among 18 configs:", len(sigs))


def scan(stream, ct=K4, anchors=ANCHORS, n_off=None):
    """Per config, per offset: number of anchor positions where decrypting
    ct[pos] with key stream[w0+pos] gives the anchor plaintext. Offsets
    0..n_off-1 (default: CLI range len-73)."""
    if n_off is None:
        n_off = len(stream) - 73
    # good[cfg][pos] = set of key letters that decrypt ct[pos] to the anchor
    good = []
    for c in CONFIGS:
        good.append({p: frozenset(k for k in STD if c.dec[k][ct[p]] == anchors[p]) for p in anchors})
    import numpy as np
    arr = np.frombuffer(stream.encode(), dtype=np.uint8)
    out = []
    for g in good:
        for p in anchors:
            assert len(g[p]) == 1  # exactly one key letter per (pt, ct) pair
        keyletter = {p: ord(next(iter(g[p]))) for p in anchors}
        e = sum((arr[p:p + n_off] == keyletter[p]).astype(np.int32) for p in EAST)
        b = sum((arr[p:p + n_off] == keyletter[p]).astype(np.int32) for p in BERL)
        out.append(((e + b).tolist(), e.tolist(), b.tolist()))
    return out


# ---------------- tokenizers ----------------
def is_letter(ch):
    return ("A" <= ch <= "Z") or ("a" <= ch <= "z")


def carter_words_sm(text, join_linebreak_hyphen=True):
    """Character state machine. A '-' directly after a letter, followed by
    optional spaces/tabs, ONE newline, optional spaces/tabs, then a letter,
    continues the current word. Everything else that is not an ASCII letter
    ends a word."""
    words, cur = [], []
    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        if is_letter(ch):
            cur.append(ch)
            i += 1
            continue
        if ch == "-" and cur and join_linebreak_hyphen:
            j = i + 1
            while j < n and text[j] in " \t":
                j += 1
            if j < n and text[j] == "\n":
                j += 1
                while j < n and text[j] in " \t":
                    j += 1
                if j < n and is_letter(text[j]):
                    i = j  # continue word
                    continue
        if cur:
            words.append("".join(cur))
            cur = []
        i += 1
    if cur:
        words.append("".join(cur))
    return words


def w1_words_ws(wiki):
    lines = wiki.split("\n")
    # lines 173, 187, 193 (1-based) hold the K1, K2, K3 plaintext blockquotes
    blocks = []
    for ln in (173, 187, 193):
        s = lines[ln - 1]
        a = s.index("<blockquote>") + len("<blockquote>")
        b = s.index("</blockquote>")
        blocks.append(s[a:b])
    # remove the HTML comment in K2
    k2 = blocks[1]
    while "<!--" in k2:
        a = k2.index("<!--")
        b = k2.index("-->", a) + 3
        k2 = k2[:a] + " " + k2[b:]
    blocks[1] = k2
    out = []
    for blk in blocks:
        toks = []
        for t in blk.split():
            letters = "".join(ch for ch in t if is_letter(ch))
            assert letters == t or letters == "", t  # every token is pure letters or punctuation
            if letters:
                toks.append(letters)
        out.append(toks)
    return out


def tail(n, k, p=1 / 26):
    return sum(comb(n, i) * p ** i * (1 - p) ** (n - i) for i in range(k, n + 1))


def run_cli(path):
    r = subprocess.run([CLI, "running-key", "--corpus", path, "--top", "5", "--format", "json"],
                       check=True, capture_output=True, text=True)
    return json.loads(r.stdout)


def main():
    wb = open(wiki_path, "rb").read()
    cb = open(carter_path, "rb").read()
    assert hashlib.sha1(wb).hexdigest() == "8fd7ca7ae2187faa34925a36cd323d388848988e"
    assert hashlib.sha256(cb).hexdigest() == "355086705f8d02be7f49efcb41f4652deaab74a3b438d8e3bf20e2fb6e0a6e9b"
    wiki, raw = wb.decode("utf-8"), cb.decode("utf-8")
    report = {"hashes_ok": True}

    # ---------- W1 ----------
    k1, k2, k3 = w1_words_ws(wiki)
    pinned = open(os.path.join(os.path.dirname(carter_path), "k1k3-plain.txt")).read()
    assert "".join(k1 + k2 + k3) == "".join(ch for ch in pinned if is_letter(ch))
    assert len("".join(k1 + k2 + k3)) == 769
    w1a = k1 + k2 + k3
    w1b = k1 + [w for w in k2 if w != "X"] + k3
    w1c = k1 + [w for w in k2 if w != "X"] + [w for w in k3 if w != "X"]
    report["W1_counts"] = dict(k1=len(k1), k2=len(k2), k3=len(k3), a=len(w1a), b=len(w1b), c=len(w1c),
                               k2_X=k2.count("X"), k3_X=k3.count("X"))
    # ---------- W2 ----------
    w2 = carter_words_sm(raw, True)
    w2n = carter_words_sm(raw, False)
    report["W2_counts"] = dict(joined=len(w2), nojoin=len(w2n), joins=len(w2n) - len(w2))

    streams = {
        "W1a": ("".join(w[0] for w in w1a).upper(), True),
        "W1b": ("".join(w[0] for w in w1b).upper(), True),
        "W1c": ("".join(w[0] for w in w1c).upper(), False),
        "W2": ("".join(w[0] for w in w2).upper(), True),
        "W2-nohyphenjoin": ("".join(w[0] for w in w2n).upper(), False),
        # extra (not registered, not in the scorer's set): last letters of words
        "W1a-lastletter": ("".join(w[-1] for w in w1a).upper(), False),
        "W2-lastletter": ("".join(w[-1] for w in w2).upper(), False),
    }
    # compare to scorer's initials files
    cmp = {}
    for name in ("W1a", "W1b", "W1c", "W2", "W2-nohyphenjoin"):
        for d in ("forward", "reversed"):
            s = streams[name][0] if d == "forward" else streams[name][0][::-1]
            fn = os.path.join(SCORER, f"initials-{name}-{d}.txt")
            theirs = open(fn).read().strip()
            cmp[f"{name}-{d}"] = dict(identical=(s == theirs), mine=len(s), theirs=len(theirs))
    report["scorer_initials_identical"] = cmp
    print(json.dumps(cmp, indent=1))

    # ---------- controls (own encryption) ----------
    rng = random.Random(20261227)
    # synthetic plaintext: random letters with the anchors in place
    ctrl = []
    for name in ("W1a", "W1b", "W2"):
        base = streams[name][0]
        for d in ("forward", "reversed"):
            s = base if d == "forward" else base[::-1]
            for ci, c in enumerate(CONFIGS):
                w0 = rng.randrange(0, len(s) - 96)
                pt = "".join(ANCHORS.get(i, rng.choice(STD)) for i in range(97))
                key = s[w0:w0 + 97]
                ct = c.encrypt(pt, key)
                assert c.decrypt(ct, key) == pt
                res = scan(s, ct=ct)
                full = [(j, o) for j, (tot, _, _) in enumerate(res) for o, v in enumerate(tot) if v == 24]
                ok = (ci, w0) in full
                ctrl.append(dict(stream=f"{name}-{d}", config=c.label, w0=w0, recovered=ok,
                                 full_hits=len(full)))
                assert ok, (name, d, c.label, w0)
    report["control_python_all_18_configs"] = dict(n=len(ctrl), all_recovered=all(x["recovered"] for x in ctrl))
    # CLI control: one plant per config into a stream file, through the CLI.
    # The CLI scans the fixed K4 ciphertext, so plant by constructing a corpus:
    # take the real W2 initials, choose w0, and overwrite the 24 anchor-position
    # key letters by the letters MY encryption tables require for K4 itself.
    cli_ctrl = []
    s0 = streams["W2"][0]
    for ci, c in enumerate(CONFIGS):
        w0 = rng.randrange(0, len(s0) - 96)
        lst = list(s0)
        for p in APOS:
            # find key letter k with enc[k][anchor pt] == K4[p]
            ks = [k for k in STD if c.enc[k][ANCHORS[p]] == K4[p]]
            assert len(ks) == 1
            lst[w0 + p] = ks[0]
        planted = "".join(lst)
        fn = os.path.join(HERE, "ctrl-cli.txt")
        open(fn, "w").write(planted + "\n")
        j = run_cli(fn)
        top = j["top_hits"][0]
        cli_ctrl.append(dict(config=c.label, w0=w0, cli_full=j["full_matches"], cli_top_offset=top["offset"],
                             cli_top_tableau=top["tableau"], cli_top_matches=top["matches"]))
        assert j["full_matches"] >= 1 and top["offset"] == w0 and top["matches"] == 24, cli_ctrl[-1]
    os.remove(os.path.join(HERE, "ctrl-cli.txt"))
    report["control_cli_all_18_configs"] = cli_ctrl
    # Pipeline control: true Carter window containing a line-break hyphen join
    joins_at = []  # word indices in w2 whose word was produced by a join
    # recompute with a flag
    idx = 0
    import re
    # find windows: a joined word inside [w0, w0+97)
    joined_words = set()
    nj_words = w2n
    # align: walk both lists
    a = b = 0
    while a < len(w2):
        if w2[a] == nj_words[b]:
            a += 1
            b += 1
        else:
            assert w2[a] == nj_words[b] + nj_words[b + 1], (w2[a], nj_words[b], nj_words[b + 1])
            joined_words.add(a)
            a += 1
            b += 2
    assert len(joined_words) == report["W2_counts"]["joins"]
    jw = sorted(joined_words)[len(joined_words) // 2]
    w0 = jw - 40  # joined word sits at K4 position 41 (inside the window, between spans)
    c = CONFIGS[7]
    pt = "".join(ANCHORS.get(i, rng.choice(STD)) for i in range(97))
    ct = c.encrypt(pt, streams["W2"][0][w0:w0 + 97])
    res_j = scan(streams["W2"][0], ct=ct)
    res_n = scan(streams["W2-nohyphenjoin"][0], ct=ct)
    report["control_pipeline_joined_word"] = dict(
        joined_word=w2[jw], word_index=jw, w0=w0, config=c.label,
        joined_stream_score=res_j[7][0][w0], best_without_join=max(max(t) for t, _, _ in res_n))
    assert res_j[7][0][w0] == 24
    print("controls passed")

    # ---------- K4 scoring ----------
    results = {}
    fams = {"registered": [], "all": []}
    for name, (base, reg) in streams.items():
        for d in ("forward", "reversed"):
            s = base if d == "forward" else base[::-1]
            key = f"{name}-{d}"
            res = scan(s)
            n_cli = len(s) - 73
            n_reg = len(s) - 96
            hist_cli = [0] * 25
            hist_reg = [0] * 25
            best_e = best_b = 0
            fulls = []
            ocr = []
            for j, (tot, e13, b11) in enumerate(res):
                for o in range(n_cli):
                    hist_cli[tot[o]] += 1
                    if o < n_reg:
                        hist_reg[tot[o]] += 1
                    if tot[o] == 24:
                        fulls.append(dict(config=CONFIGS[j].label, w0=o,
                                          decrypt=CONFIGS[j].decrypt(K4[:len(s) - o], s[o:o + 97])))
                    if e13[o] >= 11 or b11[o] >= 9:
                        ocr.append(dict(config=CONFIGS[j].label, w0=o, e13=e13[o], b11=b11[o]))
                best_e = max(best_e, max(e13))
                best_b = max(best_b, max(b11))
            entry = dict(registered=reg, words=len(s), offsets_registered=n_reg, offsets_cli=n_cli,
                         hist_registered=hist_reg, hist_cli=hist_cli,
                         best_registered=max(i for i, v in enumerate(hist_reg) if v),
                         best_cli=max(i for i, v in enumerate(hist_cli) if v),
                         best_east13_any_offset=best_e, best_berlin11_any_offset=best_b,
                         full_matches=fulls, ocr_followup=ocr)
            # CLI cross-check on my own file
            fn = os.path.join(HERE, f"initials-{key}.txt")
            open(fn, "w").write(s + "\n")
            cj = run_cli(fn)
            entry["cli_histogram_equal"] = cj["match_histogram"] == hist_cli
            entry["cli_offsets"] = cj["offsets"]
            results[key] = entry
            if reg:
                fams["registered"].append(key)
            fams["all"].append(key)
            print(key, len(s), "reg best", entry["best_registered"], "cli best", entry["best_cli"],
                  "E13", best_e, "B11", best_b, "cli==mine", entry["cli_histogram_equal"], "full", len(fulls))

    def fam(keys, which):
        h = [sum(results[k][f"hist_{which}"][i] for k in keys) for i in range(25)]
        n = sum(h)
        best = max(i for i, v in enumerate(h) if v)
        return dict(configs=n, histogram=h, best=best, n_at_best=h[best], p_tail=tail(24, best),
                    fwe=n * tail(24, best), full=h[24])

    report["family_registered"] = fam(fams["registered"], "registered")
    report["family_registered_cli_window"] = fam(fams["registered"], "cli")
    report["family_all_my_readings"] = fam(fams["all"], "registered")
    report["streams"] = results
    json.dump(report, open(os.path.join(HERE, "result.json"), "w"), indent=1)
    for f in ("family_registered", "family_registered_cli_window", "family_all_my_readings"):
        d = report[f]
        print(f, d["configs"], "best", d["best"], "n", d["n_at_best"], "FWE %.3g" % d["fwe"], "full", d["full"])


main()
