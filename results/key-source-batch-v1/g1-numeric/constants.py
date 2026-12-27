"""Exact-integer generation of pi, e, sqrt2, phi digits (decimal and base-26).
Decimal: D[0] = integer digit, then fractional digits. Base-26: B[0] = integer part, then
b_k = floor(frac*26) iterated (== digits of floor(c*26^M)).
pi: two independent Machin-type formulas must agree. e: series at two guard sizes must agree.
sqrt2, phi: exact via math.isqrt. Base-26 digits of pi and e are certified by checking that
floor(X*26^M/10^N) == floor((X+1)*26^M/10^N) (the truncation interval maps to one integer).
"""
import math, sys, json, os
import numpy as np
sys.set_int_max_str_digits(0)

NDEC = 60000      # decimal fractional digits kept
GUARD = 40
M26 = 10200       # base-26 fractional digits kept (need >= 10096)
OUT = os.path.dirname(os.path.abspath(__file__))


def atan_inv(x, one):
    """atan(1/x) * one, fixed point."""
    total = term = one // x
    x2 = x * x
    n = 1
    sign = -1
    while term:
        term //= x2
        total += sign * (term // (2 * n + 1))
        sign = -sign
        n += 1
    return total


def pi_fixed(digits):
    one = 10 ** (digits + GUARD)
    a = 4 * (4 * atan_inv(5, one) - atan_inv(239, one))           # Machin
    b = 4 * (12 * atan_inv(18, one) + 8 * atan_inv(57, one) - 5 * atan_inv(239, one))  # Gauss
    assert abs(a - b) < 10 ** (GUARD - 5), "pi formulas disagree"
    return a // 10 ** GUARD, b // 10 ** GUARD


def e_fixed(digits, guard):
    one = 10 ** (digits + guard)
    total, term, k = 0, one, 0
    while term:
        total += term
        k += 1
        term //= k
    return total // 10 ** guard


def main():
    N = NDEC
    X = {}
    pa, pb = pi_fixed(N)
    assert pa == pb or abs(pa - pb) <= 1
    X["pi"] = pa
    e1, e2 = e_fixed(N, GUARD), e_fixed(N, GUARD + 17)
    assert abs(e1 - e2) <= 1
    X["e"] = e2
    X["sqrt2"] = math.isqrt(2 * 10 ** (2 * N))
    s5 = math.isqrt(5 * 10 ** (2 * N))
    X["phi"] = (10 ** N + s5) // 2
    # pi/e last digit uncertainty: drop final 10 digits from the stream for safety
    dec = {}
    for name, v in X.items():
        s = str(v)
        assert len(s) == N + 1
        dec[name] = s[: N + 1 - 10]
    # base-26
    a26 = 26 ** M26
    b26 = {}
    for name, v in X.items():
        if name == "sqrt2":
            Y = math.isqrt(2 * a26 * a26)
        elif name == "phi":
            Y = (a26 + math.isqrt(5 * a26 * a26)) // 2
        else:
            # true value c*10^N in [v-1, v+2) allowing +-1 uncertainty of the fixed-point result
            lo = (v - 1) * a26 // 10 ** N
            hi = (v + 2) * a26 // 10 ** N
            assert lo == hi, f"{name}: base-26 not certified"
            Y = lo
        digs = []
        for _ in range(M26):
            Y, r = divmod(Y, 26)
            digs.append(r)
        assert Y < 26
        digs.append(Y)
        b26[name] = digs[::-1]  # B[0] = integer part
        assert len(b26[name]) == M26 + 1
    np.savez(os.path.join(OUT, "constants.npz"),
             **{f"dec_{k}": np.frombuffer(v.encode(), dtype=np.uint8) - 48 for k, v in dec.items()},
             **{f"b26_{k}": np.array(v, dtype=np.int64) for k, v in b26.items()})
    info = {k: {"dec_digits": len(dec[k]), "dec_prefix": dec[k][:51], "b26_digits": len(b26[k]),
                "b26_prefix": b26[k][:11]} for k in X}
    json.dump(info, open(os.path.join(OUT, "constants_info.json"), "w"), indent=1)
    print(json.dumps(info, indent=1))


if __name__ == "__main__":
    main()
