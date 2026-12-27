"""H9-06 Hill cipher scorer (registered procedure, hypotheses-v1.json, commit a980f70).

Model: c_blk = M p_blk + v (mod 26), column-vector convention (row-vector convention and
encrypt/decrypt direction are absorbed by M being free, as registered).
Plaintext letters are numbered with N_p, ciphertext letters with N_c, (N_p, N_c) in {STD, KRY}^2.

Two independent row solvers:
  brute_row  -- the registered method: enumerate all 26^m row candidates (m = n, or n+1 affine)
                and keep those satisfying every testable block.
  crt_count  -- exact linear algebra: #solutions mod 26 = #solutions mod 2 * #solutions mod 13
                (CRT), each by Gaussian elimination over GF(p). Used for the 1,000-shuffle null
                and cross-checked against brute_row (equivalence check).
"""
import itertools
import numpy as np

CT = "OBKRUOXOGHULBSOLIFBBWFLRVQQPRNGKSSOTWTQSJQSSEKZZWATJKLUDIAWINFBNYPVTTMZFPKWGDKZXTJCDIGKUHUAUEKCAR"
assert len(CT) == 97
ANCHORS = {}
for start, word in ((21, "EASTNORTHEAST"), (63, "BERLINCLOCK")):
    for i, ch in enumerate(word):
        ANCHORS[start + i] = ch
assert len(ANCHORS) == 24
STD = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
KRY = "KRYPTOSABCDEFGHIJLMNQUVWXZ"   # src/alphabet.rs Alphabet::kryptos()
NUMBERINGS = {"STD": STD, "KRY": KRY}
PAIRS = [(a, b) for a in ("STD", "KRY") for b in ("STD", "KRY")]
RANGES = [(21, 33), (63, 73)]


def in_anchor(lo, hi):
    return any(r0 <= lo and hi <= r1 for r0, r1 in RANGES)


def testable_blocks(n, a, length=97):
    out = []
    s = a
    while s + n - 1 < length:
        if in_anchor(s, s + n - 1):
            out.append(s)
        s += n
    return out


def build_system(n, a, np_name, nc_name, ct=CT, anchors=ANCHORS):
    """Return (P, C, starts): P k x n plaintext numbers, C k x n ciphertext numbers."""
    Ap, Ac = NUMBERINGS[np_name], NUMBERINGS[nc_name]
    starts = testable_blocks(n, a, len(ct))
    P = np.array([[Ap.index(anchors[s + j]) for j in range(n)] for s in starts], dtype=np.int64)
    C = np.array([[Ac.index(ct[s + j]) for j in range(n)] for s in starts], dtype=np.int64)
    return P, C, starts


_CAND_CACHE = {}


def all_vectors(m):
    if m not in _CAND_CACHE:
        g = np.indices((26,) * m).reshape(m, -1).T.astype(np.int64)
        _CAND_CACHE[m] = g
    return _CAND_CACHE[m]


def augment(P, affine):
    if affine:
        return np.hstack([P, np.ones((P.shape[0], 1), dtype=np.int64)])
    return P


def brute_row(Paug, c):
    """All row candidates x (len m) with Paug x = c mod 26; also best match count."""
    X = all_vectors(Paug.shape[1])
    pred = (X @ Paug.T) % 26
    matches = (pred == c[None, :]).sum(axis=1)
    k = Paug.shape[0]
    surv = X[matches == k]
    return surv, int(matches.max()), np.bincount(matches, minlength=k + 1)


def count_mod_p(A, b, p):
    """Number of solutions x in GF(p)^m to A x = b (mod p)."""
    A = [list(map(lambda v: int(v) % p, row)) + [int(bb) % p] for row, bb in zip(A, b)]
    rows, m = len(A), len(A[0]) - 1
    r = 0
    for col in range(m):
        piv = None
        for i in range(r, rows):
            if A[i][col] % p:
                piv = i
                break
        if piv is None:
            continue
        A[r], A[piv] = A[piv], A[r]
        inv = pow(A[r][col], -1, p)
        A[r] = [(v * inv) % p for v in A[r]]
        for i in range(rows):
            if i != r and A[i][col]:
                f = A[i][col]
                A[i] = [(vi - f * vr) % p for vi, vr in zip(A[i], A[r])]
        r += 1
        if r == rows:
            break
    for i in range(r, rows):
        if A[i][m] % p:
            return 0
    return p ** (m - r)


def crt_count(Paug, c):
    return count_mod_p(Paug, c, 2) * count_mod_p(Paug, c, 13)


def det_int(M):
    """Exact integer determinant (Laplace expansion; n <= 4)."""
    M = [list(map(int, r)) for r in M]
    n = len(M)
    if n == 0:
        return 1
    if n == 1:
        return M[0][0]
    return sum(((-1) ** j) * M[0][j] * det_int([row[:j] + row[j + 1:] for row in M[1:]]) for j in range(n))


def det_mod(M, mod=26):
    return det_int(M) % mod


def inv_mod26(M):
    n = len(M)
    d = det_mod(M)
    di = pow(d, -1, 26)
    adj = [[0] * n for _ in range(n)]
    for i in range(n):
        for j in range(n):
            minor = [row[:j] + row[j + 1:] for k, row in enumerate(M) if k != i]
            cof = ((-1) ** (i + j)) * det_int(minor)
            adj[j][i] = cof
    return [[(adj[i][j] * di) % 26 for j in range(n)] for i in range(n)]


def encrypt(pt, M, v, a, np_name, nc_name):
    """Hill-encrypt the blocks starting at a; positions outside full blocks are copied."""
    n = len(M)
    Ap, Ac = NUMBERINGS[np_name], NUMBERINGS[nc_name]
    out = list(pt)
    s = a
    while s + n - 1 < len(pt):
        p = [Ap.index(pt[s + j]) for j in range(n)]
        for r in range(n):
            out[s + r] = Ac[(sum(M[r][k] * p[k] for k in range(n)) + v[r]) % 26]
        s += n
    return "".join(out)


def decrypt(ct, M, v, a, np_name, nc_name):
    n = len(M)
    Ap, Ac = NUMBERINGS[np_name], NUMBERINGS[nc_name]
    Mi = inv_mod26(M)
    out = ["?"] * len(ct)
    s = a
    while s + n - 1 < len(ct):
        c = [(Ac.index(ct[s + j]) - v[j]) % 26 for j in range(n)]
        for r in range(n):
            out[s + r] = Ap[sum(Mi[r][k] * c[k] for k in range(n)) % 26]
        s += n
    return "".join(out)


def score_cell(n, a, np_name, nc_name, affine, ct=CT, anchors=ANCHORS, enumerate_limit=10 ** 6,
               verify_crt=True):
    P, C, starts = build_system(n, a, np_name, nc_name, ct, anchors)
    Paug = augment(P, affine)
    rows = []
    for r in range(n):
        surv, best, hist = brute_row(Paug, C[:, r])
        cc = crt_count(Paug, C[:, r])
        if verify_crt:
            assert cc == len(surv), (n, a, np_name, nc_name, affine, r, cc, len(surv))
        rows.append({"survivors": surv, "best": best, "hist": hist, "crt": cc})
    product = 1
    for rr in rows:
        product *= len(rr["survivors"])
    full = []
    inv_count = noninv_count = 0
    if 0 < product <= enumerate_limit:
        for combo in itertools.product(*[rr["survivors"] for rr in rows]):
            M = [list(map(int, x[:n])) for x in combo]
            v = [int(x[n]) if affine else 0 for x in combo]
            d = det_mod(M)
            invertible = np.gcd(d, 26) == 1
            if invertible:
                inv_count += 1
            else:
                noninv_count += 1
            full.append({"M": M, "v": v, "det": d, "invertible": bool(invertible)})
    return {
        "n": n, "a": a, "Np": np_name, "Nc": nc_name, "affine": affine,
        "blocks": starts, "k": len(starts), "testable_letters": n * len(starts),
        "row_survivors": [len(rr["survivors"]) for rr in rows],
        "row_crt": [rr["crt"] for rr in rows],
        "row_best": [rr["best"] for rr in rows],
        "row_hist": [rr["hist"].tolist() for rr in rows],
        "best_full_score": sum(rr["best"] for rr in rows),
        "survivors_product": product,
        "invertible": inv_count, "noninvertible": noninv_count,
        "full_survivors": full,
        "row_survivor_lists": [rr["survivors"].tolist() for rr in rows],
    }


def crt_cell_product(n, a, np_name, nc_name, affine, ct, anchors=ANCHORS):
    P, C, _ = build_system(n, a, np_name, nc_name, ct, anchors)
    Paug = augment(P, affine)
    prod = 1
    for r in range(n):
        prod *= crt_count(Paug, C[:, r])
        if prod == 0:
            return 0
    return prod


REGISTERED_CELLS = (
    [(2, a, np_, nc_, aff) for a in (0, 1) for (np_, nc_) in PAIRS for aff in (False, True)] +
    [(3, a, np_, nc_, aff) for a in (0, 1, 2) for (np_, nc_) in PAIRS for aff in (False, True)] +
    [(4, a, np_, nc_, False) for a in (1, 2) for (np_, nc_) in PAIRS]
)
