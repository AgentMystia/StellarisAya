"""Integer certificate for the non-hot cached 32-bit divisions at site A."""
from collections import Counter
from hashlib import sha256
import json
from math import isqrt
from struct import pack

from .band_adjust import path


P = 1 << 17
SLACK = isqrt(2*P)
HIGH = (1, 3, 4, 5, 6, 7)


def estimate(x, slack=SLACK):
    d = x - P//2
    correction = d*d*(P-d-slack) >> 35
    return x + P//2 - correction


def compare(n):
    h = n >> 32
    if h not in HIGH:
        raise ValueError("outside other cached upper words")
    x = n >> 18
    y = estimate(x)
    stop = (x+1) << 18
    before, old, stop = path(n, x + P//2, stop)
    after, new, stop = path(n, y, stop)
    r, total, z = before
    if not (n < stop and r*r <= n < stop <= (r+1)**2 and r <= y <= x+P//2 and
            (total-r)*r <= n < stop <= (total-r+1)*r and z == total//2 and
            before == after and new <= old):
        raise AssertionError("wrong terminal interval", n)
    return old, new, stop


def certificate():
    if SLACK**2 != 2*P or P*P*2 != 1 << 35:
        raise ValueError("incorrect fixed-point scale")
    counts, wrong, witness, digest = {}, 0, None, sha256()
    smallest, largest, biggest = 1 << 32, 0, 0
    total_bins = total_steps = 0
    for h in HIGH:
        changed = unchanged = 0
        costs = Counter()
        prior_iterations = next_iterations = 0
        bins = pieces = 0
        for x in range(h << 14, (h+1) << 14):
            lo, end = x << 18, (x+1) << 18
            d = x-P//2
            product = d*d*(P-d-SLACK)
            threshold = isqrt(end-1)
            y = estimate(x)
            if not (threshold <= y <= x+P//2 and 0 <= d*d < 1 << 32 and
                    0 < P-d-SLACK < 1 << 32 and 0 <= product < 1 << 63 and
                    0 <= product >> 35 <= x and h < y and (end-1)//threshold < 1 << 32):
                raise AssertionError("invalid width, root bracket or denominator", h, x)
            unguarded = estimate(x, 0)
            if unguarded < threshold:
                wrong += 1
                if witness is None:
                    witness = {"x": x, "n": end-1, "low_seed": unguarded, "root": threshold}
            smallest, largest, biggest = min(smallest, y), max(largest, y), max(biggest, product)
            bins += 1
            while lo < end:
                old, new, stop = compare(lo)
                if stop > end:
                    raise AssertionError("crossed x boundary")
                size = stop-lo
                costs[old, new] += size
                prior_iterations += old*size
                next_iterations += new*size
                changed += size if new < old else 0
                unchanged += size if new == old else 0
                digest.update(pack("<4Q", lo, stop, old, new))
                pieces += 1
                lo = stop
        if changed+unchanged != 1 << 32 or bins != 1 << 14:
            raise AssertionError("incomplete upper word", h)
        counts[str(h)] = {"reduced": changed, "same": unchanged, "old_steps": prior_iterations,
                          "new_steps": next_iterations, "bins": bins, "intervals": pieces,
                          "transitions": {f"{a}_to_{b}": n for (a,b),n in sorted(costs.items())}}
        total_bins += bins
        total_steps += pieces
    if wrong != 19 or not witness:
        raise AssertionError("unobserved unguarded underestimation")
    return {"high_words": counts, "covered": len(HIGH) << 32, "bins": total_bins, "intervals": total_steps,
            "min_seed": smallest, "max_seed": largest, "max_product": biggest, "bad_bins_without_slack": wrong,
            "first_bad_without_slack": witness, "interval_sha256": digest.hexdigest()}


if __name__ == "__main__":
    print(json.dumps(certificate(), sort_keys=True, indent=2))
