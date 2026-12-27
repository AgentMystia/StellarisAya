"""Integer input domain of the three Motion root calls, allowing independent angle reads."""
from bisect import bisect_left
from collections import Counter
from hashlib import sha256
from itertools import accumulate
import json
from math import isqrt
from struct import pack


MOD = 1 << 64
SIGN = 1 << 63
WORD = 1 << 32
PERIOD = 628319
QUARTER = 157080
HALF = 314160
SCALE = 100000
FIRST_WRAP = SIGN-QUARTER
PIECE = 0x1ab3a5cc6945fdd
SQUARE = 0xa7c5ac471b47843
PRODUCT = 0x29f16b11c6d1e109
NEGATIVE = 0xd555555555555555
FIFTH = 0x8888888888888889


def require(ok, *why):
    if not ok:
        raise ValueError(*why)


def division_lemma(multiplier, divisor, shift, upper):
    """The positive scaled reciprocal is in (1/d,1/d+1/(d*upper))."""
    err = multiplier*divisor - (1 << shift)
    require(0 < err*upper < 1 << shift, "floor not proved", divisor)
    return dict(multiplier=hex(multiplier), divisor=divisor, shift=shift, max_abs=upper, error=err)


def bounds():
    term, products = QUARTER, []
    for _ in range(4):
        products.append(term * QUARTER)
        term = products[-1] // SCALE
    require(QUARTER+0xb504f333 < 0x16a09e667 and products[0] <= 0x11436ad99387f and
            all(x < SIGN and x//SCALE+0xb504f333 < 0x16a09e667 for x in products),
            "unexpected helper fallback")
    require(PERIOD == 4*QUARTER-1 and HALF == 2*QUARTER and SCALE == 32*3125, "fold constants")
    require(PIECE < SIGN and PRODUCT < SIGN <= NEGATIVE < MOD and SIGN <= FIFTH < MOD,
            "signed multiplier form")
    # The native high halves represent floor of the signed product. For
    # a negative nonzero operand the final sign adjustment adds exactly 1.
    return {"products": products, "lemmas": [
        division_lemma(PIECE, PERIOD, 76, SIGN),
        division_lemma(SQUARE, 3125, 71, products[0] >> 5),
        division_lemma(PRODUCT, SCALE, 78, max(products[1:])),
        division_lemma(MOD-NEGATIVE, 6, 64, products[1]//SCALE),
        division_lemma(FIFTH, 120, 70, products[3]//SCALE)]}


def signed(x):
    return (x+SIGN) % MOD-SIGN


def quarter(x):
    b = x*x//SCALE
    c = x*b//SCALE
    d = x*c//SCALE
    e = x*d//SCALE
    return x-c//6+e//120


def first(angle):
    phase = signed(angle) % PERIOD
    half = phase if phase < HALF else phase-(HALF-1)
    arg = half if half <= QUARTER else HALF-half
    y = quarter(arg)
    return y if phase < HALF else -y


def pair(left, right):
    x, y = first(left), first(signed(right+QUARTER))
    return x*x+y*y


def multiplicity(phase, length):
    """Frequency of a residue on [-2^63, -2^63+length)."""
    full, tail = divmod(length, PERIOD)
    return full + ((phase+SIGN) % PERIOD < tail)


def same_angle(table, wrap):
    """Classify all 64-bit inputs by exact period residues, splitting the wrapping suffix."""
    counts = Counter()
    n_values = set()
    bins = range(FIRST_WRAP, SIGN) if wrap else range(PERIOD)
    delta = QUARTER-MOD if wrap else QUARTER
    best, worst = (MOD, 0), (-1, 0)
    collisions = []
    different = changed_y = 0
    digest = sha256()
    for angle in bins:
        phase = angle % PERIOD
        n = table[phase]**2 + table[(phase+delta) % PERIOD]**2
        n_values.add(n)
        best, worst = min(best, (n, angle)), max(worst, (n, angle))
        weight = 1 if wrap else multiplicity(phase, MOD-QUARTER)
        counts[n >> 32] += weight
        if wrap:
            no_wrap = table[phase]**2 + table[(phase+QUARTER) % PERIOD]**2
            different += no_wrap != n
            y, widened = table[(phase+delta) % PERIOD], table[(phase+QUARTER) % PERIOD]
            changed_y += y != widened
            if n == no_wrap:
                collisions.append(dict(angle=angle, n=n, y=y, widened=widened))
        digest.update(pack("<QQ", n, weight))
    total = QUARTER if wrap else MOD-QUARTER
    require(counts == {2: total} and all(pair(a, a) == n for n, a in (best, worst)),
            "unexpected same-read class")
    return {"bins": len(bins), "angle_words": total, "different_without_wrap": different,
            "changed_component": changed_y, "unchanged_square": collisions,
            "distinct_sums": len(n_values), "high_word": 2, "sha256": digest.hexdigest(),
            "minimum": dict(n=best[0], angle=best[1], root=isqrt(best[0])),
            "maximum": dict(n=worst[0], angle=worst[1], root=isqrt(worst[0]))}


def independent(table):
    """Count ordered word pairs exactly, without assuming a probability distribution."""
    weights = Counter()
    witnesses = {}
    for phase, value in enumerate(table):
        sq = value*value
        weights[sq] += multiplicity(phase, MOD)
        witnesses.setdefault(sq, phase)
    squares = sorted(weights)
    prefix = list(accumulate((weights[s] for s in squares), initial=0))
    require(prefix[-1] == MOD and squares[0] == 0 and squares[-1]*2 < 5*WORD, "component bound")
    require(all(pair(v, -QUARTER) == s == pair(0, v-QUARTER) for s, v in witnesses.items()),
            "missing independent preimage")

    def example(record):
        n, u, v = record
        a, b = witnesses[u], witnesses[v]-QUARTER
        require(pair(a, b) == n, "wrong extent witness")
        return dict(n=n, left=a, right=b)

    per_high = {}
    for h in range(5):
        lo, stop = max(1, h*WORD), (h+1)*WORD
        count = 0
        minimum, maximum = (MOD, 0, 0), (-1, 0, 0)
        for u in squares:
            left, end = bisect_left(squares, lo-u), bisect_left(squares, stop-u)
            if left < end:
                count += weights[u] * (prefix[end]-prefix[left])
                minimum = min(minimum, (u+squares[left], u, squares[left]))
                maximum = max(maximum, (u+squares[end-1], u, squares[end-1]))
        require(count > 0 and lo <= minimum[0] <= maximum[0] < stop, "empty high word", h)
        per_high[str(h)] = {"pairs": count, "unequal_reads": count - (MOD if h == 2 else 0),
                            "minimum": example(minimum), "maximum": example(maximum)}
    bypass = weights[0]**2
    require(sum(x["pairs"] for x in per_high.values()) + bypass == MOD*MOD, "incomplete pairs")
    digest = sha256()
    for s in squares:
        digest.update(pack("<QQ", s, weights[s]))
    return {"component_count": len(squares), "component_max": isqrt(squares[-1]),
            "component_sha256": digest.hexdigest(), "bypass_pairs": bypass,
            "one_pairs": 2*weights[0]*weights[1], "all_pairs": MOD*MOD, "high_words": per_high}


def certificate():
    proof = bounds()
    table = [first(v) for v in range(PERIOD)]
    return {"arithmetic": proof, "ordinary": same_angle(table, False), "wrap": same_angle(table, True),
            "independent": independent(table), "edges": [
                dict(angle=a, n=pair(a, a), shifted=signed(a+QUARTER))
                for a in (-SIGN, FIRST_WRAP-1, FIRST_WRAP, SIGN-1)]}


if __name__ == "__main__":
    print(json.dumps(certificate(), indent=1, sort_keys=True))
