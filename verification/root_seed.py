"""Integer-only certificate for the one-division terminal root calculation.

The proof uses inequalities over entire normalized intervals. It never
computes a reference root. Only the independent tests call math.isqrt.
"""
from typing import NamedTuple

LIMIT = 1 << 63
WORD = 1 << 32
MAX_T = 3037000500
FIRST = 1 << 17
D = 57000


class Result(NamedTuple):
    r: int
    s: int
    z: int


def polynomial(v, coefficient=91913705):
    w = (277658-v)**2 >> 16
    return coefficient*(v+279458) - w*(6133157+5*w)


def seed(m, *, coefficient=91913705, odd_factor=46341):
    if type(m) is not int or not 9 <= m <= LIMIT:
        raise ValueError("expected 9 <= m <= 2^63")
    exponent = m.bit_length()-1
    v = (m << (63-exponent)) >> 46
    a = odd_factor if exponent % 2 else 32768
    return (polynomial(v,coefficient)*a) >> (60-exponent//2)


def finish(n,t):
    square = t*t
    r = t - (n < square)
    z = t - (n+1 < square)
    return Result(r,t+z+(n >= square+t),z)


def solve(n, *, coefficient=91913705, odd_factor=46341):
    if type(n) is not int or not 8 <= n < LIMIT:
        raise ValueError("expected 8 <= n < 2^63")
    m = n+1
    y = seed(m,coefficient=coefficient,odd_factor=odd_factor)
    return finish(n,(y+m//y) >> 1)


def _check(condition, *description):
    if not condition:
        raise ArithmeticError(*description)


def certify(*, coefficient=91913705, odd_factor=46341):
    """Discharge the normalized, rounded and finite-width inequalities."""
    _check((MAX_T-1)**2 < LIMIT < MAX_T**2,"upper root bound")
    _check(MAX_T**2+2*MAX_T < 1<<64,"unsigned final square and adjacent thresholds")
    _check(0 < odd_factor < 1<<16 and 0 < coefficient < 1<<27,"coefficient widths")
    w_max = (277658-FIRST)**2 >> 16
    _check(277658-2*FIRST > 0 and 277658-FIRST < 1<<18,"centered word")
    _check(w_max < 1<<19 and 6133157+5*w_max < 1<<23,"quadratic term")
    _check(coefficient*(FIRST+279458) > w_max*(6133157+5*w_max),"positive subtraction")
    _check(2*FIRST+279458 < 1<<20,"linear term")
    # For each interval x in [v/2^17,(v+1)/2^17), the exact real root
    # lies between the roots of the two endpoints. Compare the *squares*
    # after clearing denominators so irrational endpoints need no rounding.
    count = 0
    max_product = 0
    for v in range(FIRST,2*FIRST):
        p = polynomial(v,coefficient)
        _check(0 < p < 1<<47,"polynomial width",v)
        for odd,a in enumerate((32768,odd_factor)):
            product = p*a
            _check(0 < product < 1<<63,"scaled seed width",v,odd)
            maximum = (v+1) << (120+odd)
            minimum = v << (120+odd)
            middle = FIRST*(D*product)**2
            _check((D-1)**2*maximum < middle < (D+1)**2*minimum,
                   "normalized relative error",v,odd)
            count += 1
            max_product = max(max_product,product)
    # For x = sqrt(m), integer rounding gives D*y > x*(D-1)-D and
    # D*abs(y-x) < x+D. Each left-minus-right quadratic below is convex
    # and therefore bounded above by its values at the two endpoints.
    for x in (3,MAX_T):
        lower = x*(D-1)-D
        _check(lower > 0 and x*(D+1) < WORD*D,"positive 32-bit divisor",x)
        _check(D*x*x < WORD*lower,"32-bit quotient",x)
        _check((x+D)**2 < D*lower,"Newton error below one half",x)
    return dict(normalized_intervals=count,max_product=max_product,
                relative_denominator=D,max_t=MAX_T)


if __name__=="__main__":
    print(certify())
