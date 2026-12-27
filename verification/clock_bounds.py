"""Exact integer clock comparisons with bounded, ordered request offsets.

Each bound is inclusive. Each returned set is a sorted list of disjoint,
maximal, half-open integer intervals. Request indices start at zero.
The two offset sequences are independently constrained to be nondecreasing.
They share one start time. No sampling, floating point or period-sized loop.
"""
from typing import NamedTuple


class _Request(NamedTuple):
    a_lo: int
    a_hi: int
    b_lo: int
    b_hi: int
    second: int | None


def _prepare(period, rows, conditioned):
    """Tighten the two chains, then intersect the baseline clock constraints."""
    if type(period) is not int or period <= 0:
        raise ValueError("expected a positive integer period")
    data = []
    left = right = 0
    for i, row in enumerate(rows):
        values = tuple(row)
        if len(values) != 4 + conditioned or any(type(x) is not int for x in values):
            raise ValueError(f"invalid clock fields at request {i}")
        a, b, c, d = values[:4]
        if not (0 <= a <= b and 0 <= c <= d):
            raise ValueError(f"invalid elapsed bounds at request {i}")
        left, right = max(left, a), max(right, c)
        data.append(_Request(left, b, right, d, values[-1] if conditioned else None))
    if not data:
        if conditioned:
            raise ValueError("a recorded second is needed to bound absolute start times")
        return data, (0, period)

    left, right = data[-1].a_hi, data[-1].b_hi
    for i in reversed(range(len(data))):
        r = data[i]
        left, right = min(left, r.a_hi), min(right, r.b_hi)
        data[i] = _Request(r.a_lo, left, r.b_lo, right, r.second)
        if r.a_lo > left or r.b_lo > right:
            return data, None

    if not conditioned:
        return data, (0, period)
    if any(r.second > t.second for r, t in zip(data, data[1:])):
        return data, None
    lo = max(r.second * period - r.a_hi for r in data)
    hi = min((r.second + 1) * period - r.a_lo for r in data)
    return data, (lo, hi) if lo < hi else None


def _union(domain, pieces):
    """Clip a constant number of pieces to the domain and merge adjacency."""
    lower, upper = domain
    result = []
    for a, b in sorted(pieces):
        lo, hi = max(a, lower), min(b, upper)
        if lo >= hi:
            continue
        if result and lo <= result[-1][1]:
            result[-1][1] = max(result[-1][1], hi)
        else:
            result.append([lo, hi])
    return result


def _complement(domain, pieces):
    cursor, upper = domain
    result = []
    for a, b in pieces:
        if cursor < a:
            result.append([cursor, a])
        cursor = b
    if cursor < upper:
        result.append([cursor, upper])
    return result


def _intersection(left, right):
    i = j = 0
    result = []
    while i < len(left) and j < len(right):
        a, b = left[i]
        c, d = right[j]
        lo, hi = max(a, c), min(b, d)
        if lo < hi:
            result.append([lo, hi])
        if b <= d:
            i += 1
        if d <= b:
            j += 1
    return result


def _arc(period, earlier, later):
    """Phases u for which floor((u+earlier)/T) < floor((u+later)/T)."""
    length = later - earlier
    if length <= 0:
        return []
    if length >= period:
        return [[0, period]]
    lo = (-later) % period
    hi = lo + length
    if hi <= period:
        return [[lo, hi]]
    return [[0, hi-period], [lo, period]]


def _phase_steps(period, data, domain):
    """Row predicates for some equality, universal equality and first mismatch."""
    previous = 0
    for r in data:
        latest_low = max(r.a_lo, r.b_lo)
        earliest_high = min(r.a_hi, r.b_hi)
        separate = _arc(period, earliest_high, latest_low)
        spread = _arc(period, min(r.a_lo, r.b_lo), max(r.a_hi, r.b_hi))
        # The previous minimum common second must also be attainable as
        # a lower bound for BOTH current choices. Merely testing spread
        # would permit the slower side's clock to move backwards.
        split = _arc(period, max(previous, r.b_lo), r.a_hi)
        split += _arc(period, max(previous, r.a_lo), r.b_hi)
        yield (_complement(domain, separate), _complement(domain, spread),
               _union(domain, split))
        previous = latest_low


def _replay_steps(period, data, domain):
    """Intervals are linear here, even if the start spans many seconds."""
    previous = None
    for r in data:
        lo = r.second * period
        hi = lo + period
        overlap = _union(domain, [(lo - r.b_hi, hi - r.b_lo)])
        fixed = _union(domain, [(lo - r.b_lo, hi - r.b_hi)])
        # Exceeding q is always allowed if the current upper endpoint does.
        # Falling below q requires room above the previous common second.
        split = [(hi - r.b_hi, domain[1])]
        if previous is None or previous < r.second:
            split.append((domain[0], lo - r.b_lo))
        yield overlap, fixed, _union(domain, split)
        previous = r.second


def _collect(period, data, domain, steps):
    result = dict(period=period, domain=[], possible_equal=[], guaranteed_equal=[],
                  possible_first={}, guaranteed_first={}, forced_by={})
    if domain is None:
        # No admissible pair. A vacuous universal truth is not a success.
        return result
    result["domain"] = [list(domain)]
    possible = [list(domain)]
    guaranteed = [list(domain)]
    for i, (overlap, fixed, split) in enumerate(steps(period, data, domain)):
        some_first = _intersection(possible, split)
        all_first = _intersection(guaranteed, _complement(domain, overlap))
        if some_first:
            result["possible_first"][i] = some_first
        if all_first:
            result["guaranteed_first"][i] = all_first
        possible = _intersection(possible, overlap)
        guaranteed = _intersection(guaranteed, fixed)
        forced = _complement(domain, possible)
        if forced:
            result["forced_by"][i] = forced
    result["possible_equal"] = possible
    result["guaranteed_equal"] = guaranteed
    return result


def clock_bounds(period, requests):
    """Compare all phases in [0, period) using rows (a_lo, a_hi, b_lo, b_hi).

    possible_equal and guaranteed_equal are the phase sets for agreement
    throughout some or every admissible execution, respectively. The maps
    possible_first and guaranteed_first require the first difference at the
    specified index. forced_by[i] instead means that every execution has
    diverged by i, possibly at different indices. Empty map entries are omitted.
    """
    data, domain = _prepare(period, requests, False)
    return _collect(period, data, domain, _phase_steps)


def replay_bounds(period, trace):
    """Condition the baseline on rows (a_lo, a_hi, b_lo, b_hi, second).

    All sets are absolute integer start times and can include negative values.
    Domain requires an admissible baseline with the recorded responses and an
    admissible candidate. Only such baselines enter either quantifier. Empty
    tapes are rejected since no finite absolute domain would be determined.
    """
    data, domain = _prepare(period, trace, True)
    return _collect(period, data, domain, _replay_steps)


def witness(period, rows, start, *, conditioned=False, first=None):
    """Return a pair of nondecreasing concrete elapsed lists or None.

    The requested first difference has zero-based index first, or first=None
    for agreement throughout. In unconditioned mode any absolute start may
    be supplied, since translation by whole periods preserves the relation.
    """
    if type(start) is not int or type(conditioned) is not bool:
        raise ValueError("invalid start time or conditioning flag")
    data, domain = _prepare(period, rows, conditioned)
    if first is not None and (type(first) is not int or not 0 <= first < len(data)):
        raise ValueError("invalid first difference index")
    if domain is None or (conditioned and not domain[0] <= start < domain[1]):
        return None
    a, b = [], []
    x = y = start // period
    for i, r in enumerate(data):
        if conditioned:
            lo_a = hi_a = r.second
        else:
            lo_a = max(x, (start + r.a_lo) // period)
            hi_a = (start + r.a_hi) // period
        lo_b = max(y, (start + r.b_lo) // period)
        hi_b = (start + r.b_hi) // period
        if first is None or i < first:
            x = y = max(lo_a, lo_b)
            if x > min(hi_a, hi_b):
                return None
        elif i == first:
            if hi_a > lo_b:
                x, y = hi_a, lo_b
            elif hi_b > lo_a:
                x, y = lo_a, hi_b
            else:
                return None
        else:
            x, y = lo_a, lo_b
        # Both arguments to each max are nondecreasing in i. This realizes
        # the chosen second while respecting previous elapsed values.
        a.append(max(r.a_lo, period*x - start))
        b.append(max(r.b_lo, period*y - start))
    return a, b
