"""Exactly partition both H=2 Newton sequences with a one-unit tangent correction."""
from collections import Counter
import hashlib
from math import isqrt
import json
from struct import pack


P, SCALE = 100000, 1 << 45
MULTIPLIER = 175921861
THRESHOLD = (P + isqrt(2*P-1) + 1)**2
START, END = 2 << 32, 3 << 32


def seed(n):
    return (n*MULTIPLIER >> 45) + P//2


def path(n, y, limit):
    """Each quotient q stays constant for all n < y*(q+1)."""
    steps = 0
    while True:
        q = n//y
        limit = min(limit, y*(q+1))
        out = (y+q)//2
        steps += 1
        if out >= y:
            return (y, y+q, out), steps, limit
        y = out


def compare(n):
    if not START <= n < END:
        raise ValueError("outside high word two")
    y = seed(n)
    stop = min(END, ((y+1-P//2)*SCALE+MULTIPLIER-1)//MULTIPLIER)
    if n < THRESHOLD:
        stop = min(stop, THRESHOLD)
    estimate = y-int(n >= THRESHOLD)
    old, d0, stop = path(n, y, stop)
    new, d1, stop = path(n, estimate, stop)
    r, total, half = old
    if not (n < stop and r*r <= n and stop <= (r+1)**2 and old == new and
            seed(stop-1) == y and r <= estimate <= y and
            (total-r)*r <= n < stop <= (total-r+1)*r and total//2 == half and d1 <= d0):
        raise AssertionError("unproved interval", n, stop)
    return d0, d1, stop


def certificate():
    if not ((MULTIPLIER-1)*2*P < SCALE <= MULTIPLIER*2*P and
            (END-1)*MULTIPLIER < 1 << 63 and (isqrt(THRESHOLD)-P)**2 >= 2*P and
            START < THRESHOLD < END and THRESHOLD-START == 1499866112):
        raise AssertionError("invalid correction")
    # Lowering the threshold by one *whole root* is unsound. The old
    # tangent still obtains r exactly at this preceding square.
    root = isqrt(THRESHOLD)-1
    square = root*root
    if seed(square) != root or path(square, root-1, square+1)[0][0] == root:
        raise AssertionError("ineffective premature-correction control")
    history = hashlib.sha256()
    counts = Counter()
    first = {}
    bins = 0
    n = START
    while n < END:
        old, new, stop = compare(n)
        counts[old, new] += stop-n
        first.setdefault(f"{old}_to_{new}", n)
        history.update(pack("<4Q", n, stop, old, new))
        bins += 1
        n = stop
    if n != END or sum(counts.values()) != 1 << 32:
        raise AssertionError("partition gap")
    return {"threshold": THRESHOLD, "low": THRESHOLD-START,
            "intervals": bins, "partition_sha256": history.hexdigest(),
            "covered": sum(counts.values()), "changed_seed": END-THRESHOLD,
            "first_witnesses": first, "early_correction_counterexample": square,
            "fewer": sum(count for (a, b), count in counts.items() if b < a),
            "division_savings": sum((a-b)*count for (a, b), count in counts.items()),
            "transitions": {f"{a}_to_{b}": count for (a, b), count in sorted(counts.items())}}


if __name__ == "__main__":
    print(json.dumps(certificate(), sort_keys=True, indent=2))
