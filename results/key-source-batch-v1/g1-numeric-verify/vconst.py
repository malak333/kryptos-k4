"""Independent constants: pi by Chudnovsky binary splitting, e by exact rational binary
splitting of sum 1/k!, sqrt2 and phi by the decimal module. Base-26 by the LITERAL
registered iteration b_k = floor(frac*26) on an exact fixed-point fraction.
"""
import sys, os, decimal, json
import numpy as np
sys.set_int_max_str_digits(0)
HERE = os.path.dirname(os.path.abspath(__file__))
N = 50000          # decimal fractional digits (>= 45,000 registered requirement)
G = 60             # guard digits
M26 = 10150        # base-26 fractional digits (need index <= 9999+96 = 10095)


def chudnovsky_bs(a, b):
    if b - a == 1:
        if a == 0:
            Pab = Qab = 1
        else:
            Pab = (6 * a - 5) * (2 * a - 1) * (6 * a - 1)
            Qab = a * a * a * 10939058860032000
        Tab = Pab * (13591409 + 545140134 * a)
        if a & 1:
            Tab = -Tab
        return Pab, Qab, Tab
    m = (a + b) // 2
    P1, Q1, T1 = chudnovsky_bs(a, m)
    P2, Q2, T2 = chudnovsky_bs(m, b)
    return P1 * P2, Q1 * Q2, Q2 * T1 + P1 * T2


def pi_scaled(digits):
    """floor(pi * 10^digits) approx (error a few ulp at most of 10^-(digits+G))."""
    terms = int(digits / 14.18) + 3
    P, Q, T = chudnovsky_bs(0, terms)
    one = 10 ** (digits + G)
    import math
    sqrtC = math.isqrt(10005 * one * one)
    return (Q * 426880 * sqrtC) // T


def e_scaled(digits):
    # sum_{k=0}^{n} 1/k! = P/Q exactly via binary splitting
    def bs(a, b):  # returns (p, q) with sum_{k=a+1}^{b} prod_{j=a+1}^{k} 1/j = p/q, q = prod_{a+1..b} j
        if b - a == 1:
            return 1, b
        m = (a + b) // 2
        p1, q1 = bs(a, m)
        p2, q2 = bs(m, b)
        return p1 * q2 + p2, q1 * q2
    n = 1
    import math
    lg = 0.0
    while lg < digits + G + 10:
        n += 1
        lg += math.log10(n)
    p, q = bs(0, n)
    return ((q + p) * 10 ** (digits + G)) // q


def dec_sqrt(x, digits):
    ctx = decimal.Context(prec=digits + G + 5)
    return ctx.sqrt(decimal.Decimal(x))


def main():
    vals = {}  # fixed point integers X with X/10^(N+G) ~ constant
    vals["pi"] = pi_scaled(N)
    vals["e"] = e_scaled(N)
    one = 10 ** (N + G)
    s2 = dec_sqrt(2, N)
    s5 = dec_sqrt(5, N)
    ctx = decimal.Context(prec=N + G + 30)
    vals["sqrt2"] = int(ctx.multiply(s2, decimal.Decimal(one)).to_integral_value(rounding=decimal.ROUND_FLOOR))
    vals["phi"] = int(ctx.multiply(ctx.divide(ctx.add(decimal.Decimal(1), s5), decimal.Decimal(2)), decimal.Decimal(one)).to_integral_value(rounding=decimal.ROUND_FLOOR))
    out = {}
    info = {}
    for name, X in vals.items():
        s = str(X)
        # decimal digits D[0] = integer digit; drop guard
        D = s[: N + 1]
        # sanity: guard digits not all 9s / 0s near the cut (no carry ambiguity)
        guard = s[N + 1: N + 1 + G]
        assert guard.strip("9") and guard.strip("0"), name
        out[f"dec_{name}"] = np.frombuffer(D.encode(), dtype=np.uint8).astype(np.int64) - 48
        # base 26: literal iteration on frac (fixed-point with N+G digits)
        ip, F = divmod(X, one)
        B = [ip]
        for _ in range(M26):
            F *= 26
            d, F = divmod(F, one)
            B.append(d)
        out[f"b26_{name}"] = np.array(B, dtype=np.int64)
        info[name] = {"dec_prefix": D[:51], "b26_prefix": B[:11]}
    np.savez(os.path.join(HERE, "vconst.npz"), **out)
    json.dump(info, open(os.path.join(HERE, "vconst_info.json"), "w"), indent=1)
    print(json.dumps(info, indent=1))


if __name__ == "__main__":
    main()
