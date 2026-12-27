"""Exact endpoint certificate for a division-free high-word-two estimate.

This standalone calculation does not build an ELF or run a clock. The
interpolation step proposes constants. All acceptance checks use integers.
"""
from __future__ import annotations

from argparse import ArgumentParser
from dataclasses import asdict, dataclass
from fractions import Fraction
import json
from math import comb, isqrt
from pathlib import Path


START, STOP = 2 << 32, 3 << 32
Q, S, SCALE = 1 << 30, 1 << 25, 1 << 43
MASK = (1 << 32) - 1


def require(condition, *why):
    if not condition:
        raise ValueError(*why)


@dataclass(frozen=True)
class Coefficients:
    b: int
    c: int
    linear: int
    constant: int

    def intermediate(self, x):
        return (x * (self.b - x)) >> 35

    def polynomial(self, x):
        w = self.intermediate(x)
        return self.constant + self.linear * x + w * (self.c - w)

    def seed(self, n):
        require(START <= n < STOP, "requires high word two")
        return self.polynomial((n & MASK) >> 2) >> 43


def choose():
    """Fold the powers above degree four into Chebyshev remainders.

    Start at sqrt(5 * 2^31) sqrt(1 + z/5), z in [-1,1]. Choosing -8
    for the leading coefficient makes the leading term -128*u^4 after
    z=2u-1. Its scale permits one product w*(c-w) with no division.
    """
    precision = 10**15
    t = [Fraction(isqrt((5 << 31) * precision**2), precision)]
    for i in range(1, 8):
        t.append(t[-1] * Fraction(3 - 2*i, 10*i))
    fifth = t[5] + 7*t[7]/4
    delta = -8 - (t[4] + 3*t[6]/2)
    a = (t[0] + t[6]/32 + delta/8 + Fraction(1, 4),
         t[1] + 7*t[7]/64 - 5*fifth/16,
         t[2] - 9*t[6]/16 - delta,
         t[3] - 7*t[7]/8 + 5*fifth/4,
         Fraction(-8))
    p = [sum(a[k] * comb(k, j) * 2**j * (-1)**(k-j) for k in range(j, 5))
         for j in range(5)]
    require(p[4] == -128 and S*S == 128*SCALE and Q*Q == S << 35, "factorization scale")
    b = round(p[3] * Q / 256)
    c = round((-p[2] - 128*Fraction(b, Q)**2) * SCALE / S)
    linear = round((p[1] - Fraction(c*S, SCALE)*Fraction(b, Q)) * SCALE / Q)
    return Coefficients(b, c, linear, round(p[0] * SCALE))


def ranges(coef):
    """Check unsigned extensions, monotonicity, and every intermediate width."""
    xmax = Q - 1
    require(2*xmax <= coef.b < 2**32, "b or x*(b-x) monotonicity")
    require(0 < coef.linear < 2**31 and 0 < coef.constant < 2**63, "literal widths")
    square = xmax * (coef.b - xmax)
    require(square < 2**63, "first signed product")
    wmax = coef.intermediate(xmax)
    require(2*wmax <= coef.c < 2**32, "c or w*(c-w) monotonicity")
    partial = coef.constant + coef.linear * xmax
    second = wmax * (coef.c - wmax)
    require(partial + second == coef.polynomial(xmax) < 2**63, "second product or final sum")
    low, high = coef.seed(START), coef.seed(STOP - 1)
    require(2*high + 1 < 2**32 and low > 0, "terminal word width")
    # 32-bit comparisons can be used only if all three thresholds and
    # the dividend have the same high word, also at the clipped ends.
    require(START <= low*low - 1 and high*high + high < STOP, "use 64-bit terminal comparisons")
    return {"x_max": xmax, "x_product_max": square, "w_max": wmax,
            "w_product_max": second, "sum_max": partial + second,
            "p_min": low, "p_max": high, "lower_margin": low*low - 1 - START,
            "upper_margin": STOP - 1 - high*high - high}


def terminal(n, p):
    """Model the original Band low-word comparisons and carry adjustments."""
    v, s = n & MASK, (p*p) & MASK
    accum = 2*p + 1 - int(v < ((s + p) & MASK))
    root = p - int(v < s)
    accum -= int(v < ((s - 1) & MASK))
    return root, accum, accum >> 1


def endpoints(coef):
    """Cover every input using at most three monotone checks per root.

    r^2 <= n <= r^2+2r. The seed p is either r or r+1. For k<r it
    must be r, for k=2r it must be r+1. For r<=k<2r either is valid.
    """
    first, last = isqrt(START), isqrt(STOP - 1)
    checked = covered = 0
    for r in range(first, last+1):
        sq = r*r
        lo, hi = max(sq, START), min(sq+2*r, STOP-1)
        end_small = min(hi, sq+r-1)
        require(lo == START+covered and lo <= hi, "gap in square partition", r)
        require(coef.seed(lo) >= r and coef.seed(hi) <= r+1, "bracket", r)
        if lo <= end_small:
            require(coef.seed(end_small) == r, "incorrect lower half", r)
        if hi == sq+2*r:
            require(coef.seed(hi) == r+1, "last value before next square", r)
        for n in sorted({lo, hi, end_small}):
            if n < lo:
                continue
            expected = r + n//r
            require(terminal(n, coef.seed(n)) == (r, expected, expected >> 1),
                    "endpoint arithmetic", r, n)
            checked += 1
        covered += hi-lo+1
    require(covered == STOP-START == 2**32, "incomplete high word")
    return {"first_root": first, "last_root": last, "squares": last-first+1,
            "distinct_endpoints": checked, "inputs": covered}


def instructions(coef, arg="edi"):
    """Instruction order up to the common tail. Names track data, including CF."""
    gate = [
        ("lea eax,[rdx-1400067908]", "offset", "n"),
        ("cmp eax,120300000", "test", "offset"),
        ("jmp band", "", ""),
        ("jae outside", "", "test"),
    ]
    linear = [
        ("imul rsi,rdx,175483154", "scaled", "n"),
        ("shr rsi,45", "half", "scaled"),
        ("add esi,50125", "p", "half"),
    ]
    quartic = [
        ("shr edx,2", "x", "n"),
        (f"mov esi,{coef.b}", "b", ""),
        ("sub esi,edx", "factor", "b x"),
        ("jmp polynomial", "", ""),
        ("imul rsi,rdx", "product", "factor x"),
        (f"imul rax,rdx,{coef.linear}", "slope", "x"),
        ("shr rsi,35", "w", "product"),
        (f"mov edx,{coef.c}", "c", ""),
        ("sub edx,esi", "other", "c w"),
        ("imul rsi,rdx", "square", "w other"),
        (f"movabs rdx,{coef.constant}", "t", ""),
        ("add rax,rdx", "base", "slope t"),
        ("add rsi,rax", "total", "square base"),
        ("shr rsi,43", "p", "total"),
    ]
    finish = [
        ("mov edx,esi", "copy", "p"),
        ("imul edx,esi", "sq", "copy p"),
        ("lea eax,[rdx+rsi]", "middle", "sq p"),
        (f"cmp {arg},eax", "carry1", "n middle"),
        ("lea eax,[rsi+rsi+1]", "twice", "p"),
        ("sbb eax,0", "adjust", "twice carry1"),
        (f"cmp {arg},edx", "carry2", "n sq"),
        ("sbb esi,0", "root", "p carry2"),
        ("dec edx", "last", "sq"),
        (f"cmp {arg},edx", "carry3", "n last"),
        ("sbb eax,0", "accumulator", "adjust carry3"),
        ("jmp cached_tail", "", ""),
    ]
    fallback = [
        ("imul rdx,rdx,175921861", "scaled", "n"),
        ("shr rdx,45", "half", "scaled"),
        ("add edx,50000", "initial", "half"),
        ("jmp middle", "", ""),
    ]
    shared = quartic[:3] + quartic[4:] + [("jmp common_finish", "", "")]
    return {"band_hit": gate + linear + finish, "band_miss_to_loop": gate + fallback,
            "quartic": quartic + finish, "quartic_after_miss": gate + shared + finish}


def cost(sequence):
    def depth(multiply):
        ready = {"n": 0}
        for insn, out, args in sequence:
            start = max((ready[x] for x in args.split()), default=0)
            delay = multiply if insn.startswith("imul ") else int(insn != "mov edx,esi")
            if out:
                ready[out] = start + delay
        return max(ready.values())
    return {"instructions": len(sequence), "imul": sum(i.startswith("imul ") for i, _, _ in sequence),
            "branches": sum(i.startswith("j") for i, _, _ in sequence),
            "depth_unit": depth(1), "depth_imul3": depth(3)}


def proof():
    coef = choose()
    widths = ranges(coef)
    return {"coefficients": asdict(coef), "ranges": widths, "coverage": endpoints(coef),
            "model": {k: cost(v) for k, v in instructions(coef).items()}}


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--check", type=Path)
    parser.add_argument("--instructions", action="store_true")
    args = parser.parse_args()
    result = proof()
    if args.check:
        require(result == json.loads(args.check.read_bytes()), "changed quartic certificate")
    print(json.dumps(result, indent=2, sort_keys=True))
    if args.instructions:
        for text, _, _ in instructions(choose())["quartic"]:
            print(text)
