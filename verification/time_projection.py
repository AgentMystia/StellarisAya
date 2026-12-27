"""Exact first differences after a caller's projection of integer clock values.

The elapsed-time windows are ordered and disjoint except for shared endpoints.
Bounds on elapsed times are inclusive. Domains of integer origins are half-open.
"""
from collections import defaultdict


def check(ok,why):
    if not ok:
        raise ValueError(why)


def spans(period,domain,windows):
    """Split only at changes to a lower or upper attainable clock integer."""
    low,high=domain
    check(all(type(x) is int for x in (period,low,high)) and 0<high-low<=period,
          "nonempty start interval of at most one period required")
    breaks={low,high}
    previous=0
    for left,right in windows:
        check(type(left) is int and type(right) is int and previous<=left<=right and right-left<period,
              "need ordered independent subperiod windows")
        previous=right
        for offset in (left,right):
            edge=((low+offset)//period+1)*period-offset
            if low<edge<high:
                breaks.add(edge)
    cuts=sorted(breaks)
    return list(zip(cuts,cuts[1:]))


def seconds(period,origin,window):
    a,b=window
    return range((origin+a)//period,(origin+b)//period+1)


def table(period,domain,windows):
    """Every response integer attainable somewhere in the given domain."""
    spans(period,domain,windows)
    return [list(range((domain[0]+a)//period,(domain[1]-1+b)//period+1)) for a,b in windows]


def _extend(intervals,start,end):
    if intervals and intervals[-1][1]==start:
        intervals[-1][1]=end
    else:
        intervals.append([start,end])


def classify(period,domain,windows,same):
    """same[i] contains the seconds giving the reference value at request i."""
    check(len(windows)==len(same),"missing predicate")
    parts=spans(period,domain,windows)
    possible,necessary,by=defaultdict(list),defaultdict(list),defaultdict(list)
    can_equal,must_equal=[],[]
    for a,b in parts:
        first=[]
        can=True
        for index,(window,allowed) in enumerate(zip(windows,same,strict=True)):
            values=seconds(period,a,window)
            if not all(v in allowed for v in values):
                first.append(index)
            if not any(v in allowed for v in values):
                can=False
                _extend(by[index],a,b)
                break
        for index in first:
            _extend(possible[index],a,b)
        if can:
            _extend(can_equal,a,b)
        elif len(first)==1:
            _extend(necessary[first[0]],a,b)
        if not first:
            _extend(must_equal,a,b)
    return dict(domain=[list(domain)],possible_first=dict(possible),guaranteed_first=dict(necessary),
                possible_equal=can_equal,guaranteed_equal=must_equal,
                first_forced_at=dict(by),cells=len(parts))


def realize(period,origin,windows,same,first):
    """Give one ordered witness, or None if this first difference is impossible."""
    spans(period,(origin,origin+1),windows)
    check(len(windows)==len(same),"missing predicate")
    check(first is None or type(first) is int and 0<=first<len(windows),"request index")
    result=[]
    for i,(window,allowed) in enumerate(zip(windows,same,strict=True)):
        a,b=window
        choices=seconds(period,origin,window)
        second=next((x for x in choices
                     if (first is not None and i>first) or (x in allowed)==(first!=i)),None)
        if second is None:
            return None
        offset=max(a,second*period-origin)
        check(a<=offset<=b and (origin+offset)//period==second and
              (not result or result[-1]<=offset),"inconsistent elapsed time")
        result.append(offset)
    return result
