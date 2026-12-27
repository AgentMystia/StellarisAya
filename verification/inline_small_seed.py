"""Arithmetic for the uniform small paths and both nearest-power regions."""
from math import isqrt

from benchmarks import compact_roots as bench
from . import mutation_refinement_roots as roots, piecewise_roots as previous
from . import split_seed as split
from .root_flow import LOOPS, require


def seed(n):
    if split.WIDE <= n < split.TOP:
        k = n.bit_length()//2
        return ((1 << k)+(n >> k))//2
    return split.seed(n)


def divisions(site, n):
    if 2 <= n < 8:
        return 0, int(n >= 6)
    if split.WIDE <= n < split.TOP:
        count = previous.calculate(n, "near")[1]
        require(1 <= count <= split.divisions(site, n)[1], "upper convergence", n)
        return 0, count
    return split.divisions(site, n)


def instructions(site, n):
    require(site in LOOPS and 0 <= n < roots.SIGN, "nonnegative")
    if n < 2:
        return 4+int(site == "root_c")
    if n < 8:
        tiny = {"root_a":15, "root_b":17, "root_c":18}
        return tiny[site]+int(n >= 6)*(13+int(site != "root_a"))
    if n < split.WORD or split.WIDE <= n < split.TOP:
        setup = 25+int(site == "root_c")
    elif n < split.WIDE:
        setup = 22-int(site == "root_b")
    else:
        setup = (21 if n < split.SWITCH else 23)-int(site == "root_b")
    return setup+9*sum(divisions(site, n))


def proof():
    # The previous "near" proof already certifies all 59 intervals.
    # Use only [2^35,2^61) in addition to S's 32-bit positive domain.
    prior = split.proof()
    tiny = {}
    for n in range(2, 8):
        y, s = n//2, (n+13)//4
        z = s//2
        if n < 6:
            require(z >= y and (y, s, z) == roots.terminal(n), "direct termination", n)
        else:
            require(z == isqrt(n) == 2 < y and (z, z+n//z, (z+n//z)//2) == roots.terminal(n),
                    "forced final IDIV", n)
        tiny[str(n)] = dict(y=y, total=s, next=z, repeat=z < y)
    for n in range(2, 32):
        for site in LOOPS:
            count = sum(divisions(site, n))
            for role in ("v9", "stock"):
                require(count <= bench.calculate(n, role)[1] and
                        instructions(site, n) <= previous.instruction_count(n, role)+int(site == "root_c"),
                        "small instruction count", n, site)
    for setup, width, minimum in ((25, 16, 3), (22, 15, 3), (25, 15, 4)):
        require(setup-6 <= (width-9)*minimum and setup-19 <= width-9, "round cost")
    return dict(common=prior, tiny=tiny, widened_near=[split.WIDE, split.TOP-1])
