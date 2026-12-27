"""Positive seed bounds and instruction costs for the two upper supports."""
from math import isqrt

from benchmarks import compact_roots as bench
from . import linear_roots, mutation_refinement_roots as roots, piecewise_seed as arithmetic
from . import piecewise_roots as previous
from .root_flow import LOOPS, require


P = 3037000500
SMALL = 1 << 31
TOP = 1 << 61
SWITCH = SMALL*P
WIDE = 1 << 35
WORD = 1 << 32


def seed(n):
    require(0 <= n < roots.WORD, "input word")
    if n < 8 or n >= roots.SIGN:
        return linear_roots.seed(n)
    if n < WORD:
        shift = n.bit_length()//2
        return ((1 << shift)+(n >> shift))//2
    if n < TOP:
        return arithmetic.seed(n, "divide")
    if n < SWITCH:
        return (n >> 32)+(SMALL >> 1)
    return ((n*P) >> 64)+(P >> 1)


def proof():
    """The 32-bit positive quotient proof from H applies to both new bands."""
    require(P*(P-1) < roots.SIGN <= P*P and P == isqrt(roots.SIGN)+1, "rounded coefficient")
    require(P <= WORD-1 and P % 2 == 0 and P//2*WORD == SWITCH, "high-word threshold")
    require(P*(roots.SIGN-1) < 1 << 96, "high product fits EDX")
    intervals = []
    for lo, stop, p, f in (
            (TOP, 1 << 62, SMALL, arithmetic.line(SMALL)),
            (1 << 62, SWITCH, SMALL, arithmetic.line(SMALL)),
            (SWITCH, roots.SIGN, P, (P, 1 << 64, P//2))):
        m, d, c = f
        require(lo < stop and 2*p*m >= d and 2*c >= p and d > 0, "support")
        require(lo.bit_length() == (stop-1).bit_length(), "crosses power interval")
        ref = arithmetic.line(1 << ((lo.bit_length()+1)//2))
        for n in (lo, stop-1):
            require(arithmetic.below(f, ref, n) and arithmetic.below(f, arithmetic.line(1 << 17), n),
                    "higher real estimate", n)
            require(seed(n) == arithmetic.numerator(f, n)//d < WORD, "encoded estimate", n)
        intervals.append(dict(first=lo, last=stop-1, support=p, coefficient=m, denominator=d))
    for n in range(2, 32):
        v = 1 << ((n.bit_length()+1)//2)
        require(isqrt(n) <= seed(n) <= min(n//2, linear_roots.seed(n), (v+n//v)//2), "small", n)
        if n < 8:
            total = (3*n+24)//8
            require((seed(n), total, total//2) == roots.terminal(n), "A direct exit", n)
        for site in LOOPS:
            for ref in ("stock", "v9"):
                require(instructions(site, n) <= previous.instruction_count(n, ref)+int(site == "root_c"),
                        "tiny cost", site, n, ref)
    # For n >= 32 stock needs three rounds, and for n >= 2^35 at
    # least four. n >= 2*f^2 implies (n-f)^2 > f^2*n (f >= 4).
    # Thus after one (f=4) or two (f=8) updates floor(n/f) > sqrt(n).
    for lo, setup, width, minimum in ((32, 22, 16, 3), (WORD, 21, 15, 3), (WIDE, 25, 15, 4)):
        factor = 1 << (minimum-1)
        require(lo >= 2*factor**2 and factor >= 4, "stock lower bound")
        require(setup-6 <= (width-9)*minimum and setup-19 <= width-9, "positive cost")
    return dict(upper=intervals, old=arithmetic.proof(), small=30, direct=6)


def divisions(site, n):
    if n < 2 or n >= roots.SIGN:
        return 0, bench.calculate(n, "stock")[1]
    if n < 8:
        return 0, int(site != "root_a")
    y = seed(n)
    r, limit = bench.calculate(n, "v9")
    require(r <= y <= linear_roots.seed(n) and y < WORD, "upper estimate", n)
    for step in range(1, min(limit, 6)+1):
        z = (y+n//y)//2
        if z >= y:
            require(y == r, "terminal", n)
            return (0, step) if WIDE <= n < TOP else (step, 0)
        y = z
    raise ValueError("late convergence", n)


def instructions(site, n):
    require(site in LOOPS and 0 <= n < roots.SIGN, "nonnegative")
    if n < 2:
        return 4+int(site == "root_c")
    if n < 8:
        return 15 if site == "root_a" else 19+int(site == "root_c")
    if n < WORD:
        setup = 22+int(site == "root_c")
    elif n < WIDE:
        setup = (20 if n >> 32 == 2 else 21)-int(site == "root_b")
    elif n < TOP:
        setup = 25+int(site == "root_c")
    else:
        setup = (24 if n < SWITCH else 25)-int(site == "root_b")
    return setup+9*sum(divisions(site, n))
