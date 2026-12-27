"""Certify a single correction for the positive H=3 path at site A."""
from fractions import Fraction
from hashlib import sha256
import json
from math import isqrt
from struct import pack


SHIFT = 12
CENTER = 7 << 19
SPAN = 1 << 19
C0, C1, C2, C3 = 2008799291, 1147870123, -1320227367, 181
FIRST, END = 3 << 32, 4 << 32
MUTATIONS = {"low": (C0-8192, C3), "high": (C0+8192, C3), "curve": (C0, C3+2)}


def derive():
    """Reconstruct the rounded coefficients. Their validity is certified separately."""
    a = [Fraction(isqrt((7 << 31) << 80), 1 << 40)]
    for k in range(1, 6):
        a.append(a[-1] * (3-2*k) / (14*k))
    values = (a[0]-a[4]/8+Fraction(1, 2), a[1]-5*a[5]/16, a[2]+a[4], a[3]+5*a[5]/4)
    return tuple(round(v * (1 << k)) for v, k in zip(values, (14, 17, 22, 3), strict=True))


def estimate(d, constant=C0, slope=C3):
    square = (d*d) >> 7
    high = (square * (slope*d + C2)) >> 17
    return (((high+C1*d) >> 22) + constant) >> 14


def terminal(n, p):
    borrow = int(n < p*p)
    r = p - borrow
    k = n-p*p + (2*p-1 if borrow else 0)
    total = 2*r + int(k >= r) + int(k >= 2*r)
    return r, total, total//2


def witness(constant, slope):
    for d in range(-SPAN, SPAN):
        lo = (d+CENTER) << SHIFT
        hi = lo + (1 << SHIFT) - 1
        p = estimate(d, constant, slope)
        if isqrt(hi) <= p <= isqrt(lo)+1:
            continue
        n = hi if p < isqrt(hi) else lo
        after, total, _ = terminal(n, p)
        if after == isqrt(n):
            raise AssertionError("lost negative control")
        return {"n": n, "d": d, "p": p, "result": after, "sum": total, "expected": isqrt(n)}
    raise AssertionError("unobserved mutation")


def certificate():
    if derive() != (C0, C1, C2, C3):
        raise AssertionError("unreproducible coefficients")
    # Closed bounds use both signs of d, including -2**19.
    square = (SPAN*SPAN) >> 7
    linear = SPAN*C3 + abs(C2)
    product = square*linear
    after = ((product + (1 << 17)-1) >> 17) + C1*SPAN
    error = (after + (1 << 22)-1) >> 22
    if not (linear < 1 << 31 and product < 1 << 63 and after < 1 << 63 and
            0 < C0-error <= C0+error < 1 << 32):
        raise AssertionError("unrepresentable polynomial")
    exact = corrected = 0
    digest = sha256()
    head = FIRST
    for d in range(-SPAN, SPAN):
        lo = (d+CENTER) << SHIFT
        stop = lo + (1 << SHIFT)
        p = estimate(d)
        # On this entire bin p is constant and isqrt is nondecreasing.
        if not (lo == head and isqrt(stop-1) <= p <= isqrt(lo)+1):
            raise AssertionError("uncovered bin", d)
        split = min(stop, max(lo, p*p))
        corrected += split-lo
        exact += stop-split
        digest.update(pack("<QQQ", lo, p, split))
        head = stop
    if head != END or exact+corrected != END-FIRST:
        raise AssertionError("incomplete domain")
    roots = range(isqrt(FIRST), isqrt(END-1)+1)
    boundaries = 0
    for r in roots:
        for k in (0, 1, r-1, r, r+1, 2*r-1, 2*r):
            n = r*r+k
            if FIRST <= n < END:
                total = r+n//r
                p = estimate((n >> SHIFT)-CENTER)
                if terminal(n, p) != (r, total, total//2):
                    raise AssertionError("terminal threshold", n, p)
                boundaries += 1
    return {"bins": 2*SPAN, "domain": [FIRST, END], "covered": exact+corrected,
            "p_equals_r": exact, "p_equals_r_plus_one": corrected, "boundaries": boundaries,
            "max_absolute_product": product, "max_absolute_sum": after,
            "unsigned_pre_shift_bounds": [C0-error, C0+error], "bins_sha256": digest.hexdigest(),
            "counterexamples": {name: witness(*values) for name, values in MUTATIONS.items()}}


if __name__ == "__main__":
    print(json.dumps(certificate(), sort_keys=True, indent=2))
