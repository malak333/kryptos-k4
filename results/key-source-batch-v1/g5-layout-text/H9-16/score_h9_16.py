import sys, json, random
sys.path.insert(0, "results/key-source-batch-v1/g5-layout-text/common")
sys.path.insert(0, "results/key-source-batch-v1/g5-layout-text/H9-16")
from g5lib import *
from k3_from_memory import K3_CT, K3_PT

M = 98
WIDTHS = (2, 7, 14, 49)
ROT = {"cw": "columns-up", "ccw": "columns-down-rtl"}

def rot(d, w, n=M): return grid_route(ROT[d], w, n)

def perm_set():
    seen = set(); out = []
    base = []
    for d in ("cw", "ccw"):
        for w1 in WIDTHS:
            for w2 in WIDTHS:
                base.append((f"double-rot-{d}({w1},{w2})", compose(rot(d, w1), rot(d, w2))))
    for d in ("cw", "ccw"):
        for w in WIDTHS:
            base.append((f"rot-{d}({w})", rot(d, w)))
    assert len(base) == 40
    global ALIASES
    ALIASES = {}
    for name, p in base:
        for suf, v in (("", p), (" inverse", inverse(p))):
            ALIASES.setdefault(tuple(v), []).append(name + suf)
            if tuple(v) not in seen:
                seen.add(tuple(v)); out.append((name + suf, v))
    return out

def pairs_A(pi, ct=CT, anchors=ANCHORS):
    S = ["?"] + list(ct)
    X = [S[i] for i in pi]
    Y = [x for x in X if x != "?"]
    assert len(Y) == 97
    return [(a, L(anchors[a]), L(Y[a])) for a in sorted(anchors)]

def pairs_B(pi, ct=CT, anchors=ANCHORS):
    # D' index m'=pi[j]; final = Z with '?' (m'=0) deleted
    srcs = [m for m in pi if m != 0]   # final[a] = D'[srcs[a]] = D[srcs[a]-1]
    return [(srcs[a] - 1, L(anchors[a]), L(ct[srcs[a] - 1])) for a in sorted(anchors)]

TABS = same_alpha_tableaux()
def score(perms, ct=CT, anchors=ANCHORS, maxp=12):
    rows = []
    for name, pi in perms:
        for oname, fn in (("A: transpose(?+CT), delete ?, decrypt", pairs_A), ("B: decrypt CT, prepend ?, transpose, delete ?", pairs_B)):
            pr = fn(pi, ct, anchors)
            for t in TABS:
                offs = tableau_offsets(t, pr)
                for p in range(1, maxp + 1):
                    c, f = periodic_outcome(offs, p)
                    rows.append({"perm": name, "order": oname, "tableau": t.label(), "period": p, "checks": c, "failures": f,
                                 "best_fit": best_fit_reproduced(offs, p), "q_landing_index": pi.index(0)})
    return rows

def decrypt_full(pi, order, t, key):
    if order.startswith("A"):
        S = ["?"] + list(CT); X = [S[i] for i in pi]; Y = [x for x in X if x != "?"]
        return "".join(chr(65 + t.decrypt(key[i % len(key)], L(Y[i]))) for i in range(97))
    D = [chr(65 + t.decrypt(key[m % len(key)], L(CT[m]))) for m in range(97)]
    Dp = ["?"] + D; Z = [Dp[i] for i in pi]
    return "".join(z for z in Z if z != "?")

if __name__ == "__main__":
    perms = perm_set()
    out = {"n_perms": len(perms), "perms": {p[0]: ALIASES[tuple(p[1])] for p in perms},
           "identity_in_set": any(p == list(range(M)) for _, p in perms)}
    # ---- K3 sanity control ----
    k3 = []
    n3 = len(K3_CT)
    divs = [w for w in range(2, n3) if n3 % w == 0]
    for d in ("cw", "ccw"):
        for w1 in divs:
            for w2 in divs:
                p = compose(rot(d, w1, n3), rot(d, w2, n3))
                for suf, v in (("", p), (" inverse", inverse(p))):
                    dec = "".join(K3_CT[i] for i in v)
                    if dec == K3_PT:
                        k3.append(f"double-rot-{d}({w1},{w2}){suf}")
    out["k3_sanity"] = {"k3_ct_len": n3, "source": "typed from memory (no download); CT and PT letter multisets are identical",
                        "exact_reproductions": k3, "passed": bool(k3)}
    # ---- plant controls ----
    ctrls = []
    R = compose(rot("cw", 14), rot("cw", 7))
    E = inverse(R)  # encryption permutation = double-rot-cw(14,7) inverse
    tab = Tab(KRY, KRY, "vigenere"); rng = random.Random(5); key = [rng.randrange(26) for _ in range(5)]
    P = synthetic_plaintext(seed=16)
    # Order A plant: Y = enc(P) (key on Y index); insert '?' at q; S = apply(E, Y'); need S[0]=='?'
    Y = [chr(65 + tab.encrypt(key[i % 5], L(P[i]))) for i in range(97)]
    q = E[0]; Yp = Y[:q] + ["?"] + Y[q:]; S = [Yp[i] for i in E]; assert S[0] == "?"
    synA = "".join(S[1:])
    rowsA = score(perms, ct=synA)
    rname = [n for n, p in perms if p == R][0]
    hitA = [r for r in rowsA if r["perm"] == rname and r["order"].startswith("A") and r["tableau"] == tab.label() and r["period"] == 5]
    ctrls.append({"plant": "Order A: '?' inserted at plaintext-stream index %d, Kryptos Vigenere p5, then double-rot-cw(14,7) inverse applied" % q,
                  "recovered_row": hitA, "survives": bool(hitA) and hitA[0]["failures"] == 0,
                  "n_survivors_synthetic": sum(1 for r in rowsA if r["failures"] == 0 and r["checks"] > 0)})
    # Order B plant (extra): Z = P with '?' at q; D' = apply(inverse(pi), Z); C = enc(D) with key on D index
    pi = R
    ipi = inverse(pi); q2 = ipi[0]
    Z = list(P[:q2]) + ["?"] + list(P[q2:]); Dp = [Z[i] for i in ipi]; assert Dp[0] == "?"
    synB = "".join(chr(65 + tab.encrypt(key[m % 5], L(Dp[m + 1]))) for m in range(97))
    rowsB = score(perms, ct=synB)
    hitB = [r for r in rowsB if r["perm"] == rname and r["order"].startswith("B") and r["tableau"] == tab.label() and r["period"] == 5]
    ctrls.append({"plant": "Order B (extra): same key/permutation", "recovered_row": hitB, "survives": bool(hitB) and hitB[0]["failures"] == 0,
                  "n_survivors_synthetic": sum(1 for r in rowsB if r["failures"] == 0 and r["checks"] > 0)})
    out["controls"] = ctrls
    out["plant_perm_label_in_set"] = rname
    # ---- K4 ----
    rows = score(perms)
    surv = [r for r in rows if r["failures"] == 0 and r["checks"] > 0]
    minf = min(r["failures"] for r in rows)
    best = [r for r in rows if r["failures"] == minf]
    fwe = sum(sum(comb(r["checks"], i) * (25/26)**i * (1/26)**(r["checks"]-i) for i in range(0, minf+1)) for r in rows)
    out["k4"] = {"configs": len(rows), "survivors": surv, "min_failures": minf, "n_best": len(best), "best_configs": best[:30],
                 "familywise_expected_configs_at_or_better_than_best": fwe, "chance_expected_full_survivors": sum((1/26)**r["checks"] for r in rows),
                 "max_best_fit_reproduced": max(r["best_fit"] for r in rows)}
    json.dump(rows, open("per_config.json", "w"))
    dump("result.json", out)
    print(out["n_perms"], out["identity_in_set"], out["k3_sanity"])
    for c in ctrls: print(c["plant"], c["survives"], c["n_survivors_synthetic"])
    print("K4", len(rows), len(surv), minf, len(best), fwe, out["k4"]["chance_expected_full_survivors"], out["k4"]["max_best_fit_reproduced"])
    print(best[:3])
