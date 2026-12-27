"""Bounds for positive guarded inputs, including 2..7 and 8..31."""
from math import isqrt

from benchmarks import compact_roots as bench
from . import inline_small_seed as old, mutation_refinement_roots as roots
from . import piecewise_roots as previous, split_seed as split
from .root_flow import LOOPS, require


def seed(n):
    if 8 <= n < 32:
        return (728+n*(99-n)) >> 9
    return old.seed(n)


def divisions(site, n):
    if n < 8:
        return 0, 0
    if n < 32:
        return 1, 0
    count = sum(old.divisions(site, n))
    return (0, count) if n >= split.WIDE else (count, 0)


def instructions(site, n):
    require(site in LOOPS and 0 <= n < roots.SIGN, "positive count")
    if n < 2:
        return 4+int(site == "root_c")
    if n < 8:
        return {"root_a":15, "root_b":19, "root_c":20}[site]
    if n < split.WORD:
        setup = (20 if n < 32 else 24)+int(site == "root_c")
    elif n < split.WIDE:
        setup = (22 if n >> 32 == 2 else 24)-int(site == "root_b")
    elif split.TOP <= n < split.SWITCH:
        setup = 23+int(site == "root_c")
    else:
        setup = 25+int(site == "root_c")
    return setup+9*sum(divisions(site,n))


def proof():
    common = old.proof()
    tiny = {}
    for n in range(2, 32):
        r = seed(n)
        require(r == isqrt(n), "exact low root", n)
        total = (3*n+24)//8 if n < 8 else r+n//r
        require((r, total, total//2) == roots.terminal(n), "exact low registers", n)
        tiny[str(n)] = [r, total, total//2]
        for site in LOOPS:
            for label in ("stock", "v9"):
                require(instructions(site,n) <= previous.instruction_count(n,label)+int(site == "root_c")
                        and sum(divisions(site,n)) <= bench.calculate(n,label)[1], "tiny cost", site, n)
    # For 2^32 <= n < 2^35 the old bound of at least 3 rounds
    # suffices, including the +18 preparation cost over stock.
    for setup, width, minimum in ((24, 16, 3), (24, 15, 3), (25, 15, 4)):
        require(setup-6 <= (width-9)*minimum and setup-19 <= width-9, "round count")
    return dict(common=common, exact=tiny)
