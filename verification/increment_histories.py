"""Exact bounds for non-wrapping read, increment and publish histories.

The initial value is known. Every successful write publishes one more
than an earlier read of the shared counter. A worker may have at most one
outstanding read. Multiple workers may hold copies of the same value.
Unobserved reads and writes are allowed between recorded observations.
"""
from bisect import bisect_left, bisect_right
from heapq import heappop, heappush


MAX = (1 << 32) - 1


def _samples(initial, values, mode):
    if mode not in ("reads", "changes", "writes"):
        raise ValueError("unknown sampling mode")
    if type(initial) is not int or not 0 <= initial <= MAX:
        raise ValueError("invalid initial counter")
    previous = initial
    events = []
    for i, x in enumerate(values):
        if type(x) is not int or not 0 <= x <= MAX:
            raise ValueError(f"invalid counter at index {i}")
        if mode == "writes" or x != previous:
            events.append((i,x))
        previous = x
    return events


def _canonical(initial, events):
    """Delay each obligatory hidden record until the observation needing it.

    Each compressed segment needs a worker from the last publication of
    its first predecessor through the last increment of the segment.
    Reads of intermediate records by other workers are still possible.
    """
    ranges = []
    high = initial
    for sample, x in events:
        ranges.append((min(high+1,x), x, sample))
        high = max(x,high)
    needed = sorted({first-1 for first,_,_ in ranges})
    latest = {initial:0}
    segments = []
    total = 0
    for first, last, sample in ranges:
        start = latest[first-1]
        # Each multi-value segment covers new records, so no level is
        # enumerated twice here except for single observed publications.
        lo = bisect_left(needed,first)
        hi = bisect_right(needed,last)
        for value in needed[lo:hi]:
            latest[value] = total+1+value-first
        total += last-first+1
        segments.append(dict(first=first,last=last,read_after=start,sample=sample,end=total))
    # Optimal interval colouring. Endpoints are publication counts. The
    # worker is available to read again immediately after its last write.
    ends = []
    for i in sorted(range(len(segments)),key=lambda j:segments[j]["read_after"]):
        start = segments[i]["read_after"]
        if ends and ends[0][0] <= start:
            _, worker = heappop(ends)
        else:
            worker = len(ends)
        segments[i]["worker"] = worker
        heappush(ends,(segments[i]["end"],worker))
    return total, len(ends), segments


def _greedy(initial, events, workers, construct=False):
    """Smallest lexicographic vector of worker minima after each sample.

    A run gives a minimum value, number of workers, and one position
    at which all of them could read the minimum. A suffix is reset by
    the first publication of a segment. Ranks are stable worker IDs.
    """
    stack = [(initial,workers,0)]
    segments = []
    total = 0
    for sample,x in events:
        suffix = 0
        while stack and stack[-1][0] >= x:
            suffix += stack.pop()[1]
        if not stack:
            return None
        level, count, pos = stack.pop()
        if count > 1:
            stack.append((level,count-1,pos))
        worker = workers-suffix-1
        first = level+1
        total += 1
        if construct:
            segments.append(dict(worker=worker, read_after=pos, first=first, last=first,
                                 sample=sample if first==x else None, end=total))
        if first==x:
            stack.append((x,suffix+1,total))
        else:
            if suffix:
                stack.append((first,suffix,total))
            # All workers in this suffix can now read 'first'. Give the
            # remaining chain to the last rank to keep the worker IDs sorted.
            before = total
            total += x-first
            if construct:
                segments.append(dict(worker=workers-1, read_after=before, first=first+1,
                                     last=x, sample=sample, end=total))
            stack.append((x,1,total))
    return total, segments


def _width(initial, events, peak):
    if not events:
        return 0
    lo, hi = 1, peak
    while lo < hi:
        mid = (lo+hi)//2
        if _greedy(initial,events,mid) is None:
            lo = mid+1
        else:
            hi = mid
    return lo


def _limited(initial, events, workers, construct):
    """Also try the highest feasible serial prefix to avoid huge duplicate climbs."""
    lo, hi = initial, min(x for _,x in events)-1
    while lo < hi:
        mid=(lo+hi+1)//2
        if _greedy(mid,events,workers) is None:
            hi=mid-1
        else:
            lo=mid
    total, segments = _greedy(initial,events,workers,construct)
    if lo == initial:
        return total, segments
    prefix = lo-initial
    cost, trial = _greedy(lo,events,workers,construct)
    if cost+prefix >= total:
        return total, segments
    if construct:
        for row in trial:
            row["read_after"] += prefix
            row["end"] += prefix
        trial.insert(0,dict(worker=0, read_after=0, first=initial+1, last=lo,
                            sample=None, end=prefix))
    return cost+prefix, trial


def analyze(initial, values, *, mode="writes", workers=None, construct=True):
    """Return lower bounds, exact widths and a compressed feasible schedule.

    values excludes the initial value. 'writes' identifies distinct
    publications, including same-value writes. 'reads' permits repeated
    samples of one plateau. 'changes' keeps changes of observed value only.
    All three permit skipped intermediate publications.

    minimum_writes is exact without a width limit. minimum_workers is exact
    without a write limit. required_peak is the minimum number of workers
    to attain minimum_writes. With an intermediate worker budget the
    interval [lower_bound, constructed_writes] need not collapse.
    """
    if workers is not None and (type(workers) is not int or workers < 0):
        raise ValueError("invalid worker limit")
    values = list(values)
    events = _samples(initial,values,mode)
    result = dict(mode=mode, observations=len(values), distinct_required=len(events),
                  workers=workers, possible=False, minimum_writes=None, minimum_workers=None,
                  required_peak=None, lower_bound=None, constructed_writes=None, exact=False,
                  schedule=None, sample_positions=None, reason=None)
    for i,x in events:
        if x <= initial:
            result["reason"] = f"no non-wrapping publication can reach index {i}"
            return result
    minimum, peak, schedule = _canonical(initial,events)
    width = _width(initial,events,peak)
    result.update(minimum_writes=minimum, required_peak=peak, minimum_workers=width)
    if workers is not None and workers < width:
        result["reason"] = "worker limit below minimum"
        return result
    total = lower = minimum
    if workers is not None and workers < peak:
        total, schedule = _limited(initial,events,workers,construct)
        lower += 1
    result.update(possible=True, lower_bound=lower, constructed_writes=total, exact=lower==total)
    if construct:
        ends = {s["sample"]:s["end"] for s in schedule if s["sample"] is not None}
        pos = 0
        positions = []
        for i in range(len(values)):
            pos = ends.get(i,pos)
            positions.append(pos)
        result.update(schedule=schedule,sample_positions=positions)
    return result


def validate(initial, values, report):
    """Independently check a compressed read/write witness without expanding it."""
    values = list(values)
    events = _samples(initial,values,report["mode"])
    segments = report["schedule"]
    if not report["possible"] or segments is None:
        raise ValueError("no schedule")
    limit = report["workers"]
    if limit is None:
        limit = report["required_peak"]
    ends, available, samples = [], {}, []
    total = 0
    for row in segments:
        worker, source = row["worker"], row["read_after"]
        first, last = row["first"], row["last"]
        if not (0 <= worker < limit and available.get(worker,0) <= source <= total):
            raise ValueError("overlapping or invalid worker")
        if source:
            prior = segments[bisect_left(ends,source)]
            value = prior["last"]-(prior["end"]-source)
        else:
            value = initial
        if not (value+1 == first <= last <= MAX):
            raise ValueError("invalid predecessor")
        total += last-first+1
        if row["end"] != total:
            raise ValueError("invalid publication count")
        ends.append(total)
        available[worker] = total
        if row["sample"] is not None:
            samples.append((row["sample"],last))
    if samples!=events or total!=report["constructed_writes"]:
        raise ValueError("missing sample or wrong total")
    positions = report["sample_positions"]
    if len(values)!=len(positions):
        raise ValueError("missing positions")
    previous = 0
    for x,pos in zip(values,positions,strict=True):
        if not previous <= pos <= total or (report["mode"]=="writes" and previous==pos):
            raise ValueError("sample order")
        if pos:
            prior = segments[bisect_left(ends,pos)]
            value = prior["last"]-(prior["end"]-pos)
        else:
            value = initial
        if x != value:
            raise ValueError("sample value")
        previous = pos
    return True
