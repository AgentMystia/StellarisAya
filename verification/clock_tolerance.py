"""Exact clock tolerance after each request's integer-seconds projection.

Elapsed windows are inclusive, start-time domains half-open. All times use
integer units. A ratio scales each elapsed offset before the single floor.
Unknown seconds are distinct from seconds known to change the response.
"""
from bisect import bisect_right
from collections.abc import Mapping
from copy import deepcopy
from fractions import Fraction
from typing import NamedTuple

if __package__:
    from .clock_bounds import _prepare
else:
    from clock_bounds import _prepare


def _domain(domain, bounds):
    if domain is None:
        if bounds is None:
            raise ValueError("need a finite origin domain or at least one request")
        domain = [bounds]
    data = list(domain)
    if len(data)==2 and any(type(x) in (int,float,bool) for x in data):
        data = [data]
    pieces = []
    for left,right in data:
        if type(left) is not int or type(right) is not int or right < left:
            raise ValueError("invalid half-open origin interval")
        if bounds is not None:
            left,right = max(left,bounds[0]),min(right,bounds[1])
        if left < right:
            pieces.append((left,right))
    result = []
    for left,right in sorted(pieces):
        if result and left <= result[-1][1]:
            result[-1][1] = max(right,result[-1][1])
        else:
            result.append([left,right])
    return result


def _ratio(value):
    if type(value) is int or isinstance(value,(str,Fraction)):
        try:
            r = Fraction(value)
        except ZeroDivisionError as e:
            raise ValueError("nonzero denominator required") from e
    elif isinstance(value,(tuple,list)) and len(value)==2 and all(type(a) is int for a in value):
        if value[1]<=0:
            raise ValueError("positive denominator required")
        r = Fraction(*value)
    else:
        raise ValueError("use an exact ratio")
    if r<0:
        raise ValueError("negative ratio")
    return r


def _transform(kind, value):
    if kind=="ratio":
        r = _ratio(value)
        return r.numerator, r.denominator, 0
    if kind not in ("shift","nonnegative_shift") or type(value) is not int:
        raise ValueError("expected ratio or integer translation")
    return 1,1,value


def _status(table, baseline, observed):
    if baseline==observed:
        return "equal"
    if baseline not in table or observed not in table:
        return "unknown"
    return "equal" if table[baseline]==table[observed] else "different"


class _Problem:
    def __init__(self,period,domain,windows,reference,tables):
        if type(period) is not int or period<=0:
            raise ValueError("positive integer period required")
        self.period = period
        self.windows = [tuple(w) for w in windows]
        self.reference = list(reference)
        self.tables = list(tables)
        if not len(self.windows)==len(self.reference)==len(self.tables):
            raise ValueError("one table and reference per request")
        for table in self.tables:
            if not isinstance(table,Mapping) or any(type(k) is not int for k in table):
                raise ValueError("expected integer seconds as table keys")
        if not self.windows:
            self.domain = _domain(domain,None)
            self.boxes = []
        else:
            rows = [(lo,hi,lo,hi,q) for (lo,hi),q in zip(self.windows,self.reference,strict=True)]
            data, common = _prepare(period,rows,True)
            self.domain = _domain(domain,common or (0,0))
            # L, H are tightened by worker order. Q, P are the inclusive
            # ends of the recorded second in integer timestamp units.
            self.boxes = [(r.a_lo,r.a_hi,r.second*period,(r.second+1)*period-1)
                          for r in data]
        self.starts = [a for a,_ in self.domain]

    def run(self,i):
        """Maximal contiguous band of seconds with the reference label."""
        q = self.reference[i]
        table = self.tables[i]
        left = right = q
        while _status(table,q,left-1)=="equal":
            left -= 1
        while _status(table,q,right+1)=="equal":
            right += 1
        return left,right

    def nearest(self,point):
        """The two monotone sides may attain unequal values at equal distance."""
        right = bisect_right(self.starts,point)
        if right:
            yield min(point,self.domain[right-1][1]-1)
        if right < len(self.starts):
            yield self.starts[right]

    def witness(self,mode,probe,index,t,x):
        # Choose the minimum compatible prefix, then keep the suffix
        # above the selected marginal value. Tightened upper endpoints
        # are nondecreasing, so the entire vector remains feasible.
        elapsed = []
        for j,(lo,_,q,_) in enumerate(self.boxes):
            elapsed.append(x if j==index else max(lo,q-t,x if j>index else 0))
        u,v,d = _transform(mode,probe)
        seconds = [((t+d)*v+u*y)//(self.period*v) for y in elapsed]
        statuses = [_status(table,q,y) for table,q,y in
                    zip(self.tables,self.reference,seconds,strict=True)]
        if mode=="nonnegative_shift":
            statuses = ["negative_offset" if y+d<0 else s
                        for y,s in zip(elapsed,statuses,strict=True)]
        return dict(mode=mode, probe=str(probe) if mode=="ratio" else probe,
                    index=index, origin=t, offsets=elapsed, seconds=seconds,
                    statuses=statuses, kind=statuses[index])


class _Bound(NamedTuple):
    value: Fraction | int
    index: int
    origin: int
    offset: int
    status: str


def _endpoint(model,mode,lower,limits):
    """Return the binding requests and a concrete point outside the interval."""
    if not limits:
        if mode=="ratio" and lower:
            return dict(value="0",closed=True,kind="nonnegative",witness=None)
        return dict(value=None,closed=False,kind="unbounded",witness=None)
    extreme = (max if lower else min)(b.value for b in limits)
    ties = [b for b in limits if b.value==extreme]
    known = [b for b in ties if b.status=="different"]
    selected = (known or ties)[0]
    if mode=="ratio":
        # For any elapsed x, distinct rational breakpoints r and k/x
        # are separated by >= 1/(denominator(r)*x). A half-step cannot
        # cross a second boundary or a different request's nearer bound.
        if lower:
            largest = max(w[1] for w in model.boxes)
            probe = extreme-Fraction(1,2*extreme.denominator*largest)
        else:
            probe = extreme
        value = str(extreme)
    else:
        probe = extreme+(-1 if lower else 1)
        value = extreme
    proof = model.witness(mode,probe,selected.index,selected.origin,selected.offset)
    if proof["kind"]!=selected.status:
        raise ArithmeticError("boundary witness disagrees with classification")
    return dict(value=value, closed=lower or mode!="ratio", kind=selected.status,
                different=sorted({b.index for b in known}),
                unknown=sorted({b.index for b in ties if b.status=="unknown"}),
                witness=proof)


def tolerance(period, domain, windows, reference, tables):
    """Largest connected certified intervals containing multiplier 1 and shift 0.

    domain is one half-open integer interval or a union thereof. None uses
    all origins compatible with the recorded seconds. tables[i] maps known
    seconds to equality labels. A missing key is unknown. An unchanged second
    always has the same response. Fractions are returned as exact strings.
    """
    m = _Problem(period,domain,windows,reference,tables)
    if not m.domain:
        return dict(domain=[],ratio=None,shift=None,nonnegative_shift=None)
    first,last = m.domain[0][0],m.domain[-1][1]-1
    lower,upper,before,after = [],[],[],[]
    for i,(lo,hi,q,p) in enumerate(m.boxes):
        a,b = m.run(i)
        left,right = a*period,(b+1)*period
        down = _status(m.tables[i],m.reference[i],a-1)
        up = _status(m.tables[i],m.reference[i],b+1)
        xmin = max(lo,q-first)
        xmax = min(hi,p-last)
        before.append(_Bound(left-first-xmin,i,first,xmin,down))
        after.append(_Bound(right-1-last-xmax,i,last,xmax,up))
        if left > first:
            # Only positive lower multipliers can beat the universal bound 0.
            lower.append(_Bound(Fraction(left-first,xmin),i,first,xmin,down))
        for origin in m.nearest(p-hi):
            x = min(hi,p-origin)
            if x>0:
                upper.append(_Bound(Fraction(right-origin,x),i,origin,x,up))
    ratio = dict(lower=_endpoint(m,"ratio",True,lower),upper=_endpoint(m,"ratio",False,upper))
    shift = dict(lower=_endpoint(m,"shift",True,before),upper=_endpoint(m,"shift",False,after))
    constrained = deepcopy(shift)
    for endpoint in constrained.values():
        if endpoint["witness"] is not None:
            endpoint["witness"]["mode"] = "nonnegative_shift"
    if m.boxes:
        lo,_,q,_ = m.boxes[0]
        first_x = max(lo,q-last)
        if -first_x >= shift["lower"]["value"]:
            proof = m.witness("nonnegative_shift",-first_x-1,0,last,first_x)
            constrained["lower"] = dict(value=-first_x,closed=True,kind="nonnegative",witness=proof)
    return dict(domain=m.domain,ratio=ratio,shift=shift,nonnegative_shift=constrained)


def validate(period,domain,windows,reference,tables,proof):
    """Independently replay a returned witness using the original bounds."""
    m = _Problem(period,domain,windows,reference,tables)
    t, xs, i = proof["origin"],proof["offsets"],proof["index"]
    if type(t) is not int or not any(lo<=t<hi for lo,hi in m.domain):
        raise ValueError("infeasible origin")
    if type(i) is not int or not 0<=i<len(m.windows):
        raise ValueError("invalid request")
    mode = proof["mode"]
    u,v,d = _transform(mode,proof["probe"])
    previous = 0
    for j,((lo,hi),x,q,y,s,table) in enumerate(zip(
            m.windows,xs,m.reference,proof["seconds"],proof["statuses"],m.tables,strict=True)):
        if type(x) is not int or x<previous or not lo<=x<=hi or (t+x)//period!=q:
            raise ValueError("invalid baseline vector",j)
        actual = (t+d+Fraction(u*x,v))//period
        expected = ("negative_offset" if mode=="nonnegative_shift" and x+d<0
                    else _status(table,q,actual))
        if type(y) is not int or actual!=y or s!=expected:
            raise ValueError("inconsistent projected value",j)
        previous = x
    if proof["kind"]=="equal" or proof["kind"]!=proof["statuses"][i]:
        raise ValueError("missing witness")
    return True


def _reachable(period,span,box,low,high,u,v,d):
    """Find integer (t,x) reaching a candidate second in [low, high]."""
    a,end = span
    b = end-1
    lo,hi,q,p = box
    lower = low*period*v
    upper = (high+1)*period*v-1
    # At fixed x, t lies in [max(a,q-x), min(b,p-x)]. Its two ends
    # must bracket the target band. Successive t advance the numerator
    # by v, and the band contains at least v consecutive integers.
    lo = max(lo,q-b)
    hi = min(hi,p-a)
    for k,left,right in ((u,lower-v*(b+d),upper-v*(a+d)),
                         (u-v,lower-v*(p+d),upper-v*(q+d))):
        if k<0:
            k,left,right = -k,-right,-left
        if k:
            lo = max(lo,-((-left)//k))
            hi = min(hi,right//k)
        elif not left<=0<=right:
            return None
    if lo>hi:
        return None
    x = lo
    t = max(a,q-x,-((u*x-lower)//v)-d)
    if not (t<=b and t+x<=p and lower<=v*(t+d)+u*x<=upper):
        raise ArithmeticError("inconsistent integer clock constraints")
    return t,x


def _bands(table,q,keys,lo,hi):
    """Partition by explicitly known seconds, jumping over unknown gaps."""
    cursor = lo
    position = bisect_right(keys,lo-1)
    while position<len(keys) and keys[position]<=hi:
        second = keys[position]
        if cursor<second:
            yield cursor,second-1,"unknown"
        yield second,second,_status(table,q,second)
        cursor = second+1
        position += 1
    if cursor<=hi:
        yield cursor,hi,"unknown"


def classify(period,domain,windows,reference,tables,value,*,kind="ratio"):
    """Classify an exact multiplier or shift even beyond the connected region.

    A reachable known difference disproves universal equality. Otherwise
    any reachable unlabelled change gives unknown. Missing baseline data
    give empty. Under nonnegative_shift an invalid offset takes precedence.
    """
    m = _Problem(period,domain,windows,reference,tables)
    u,v,d = _transform(kind,value)
    probe = Fraction(u,v) if kind=="ratio" else d
    if not m.domain:
        return dict(kind="empty",witness=None)
    if kind=="nonnegative_shift" and m.boxes:
        last = m.domain[-1][1]-1
        lo,_,q,_ = m.boxes[0]
        first_x = max(lo,q-last)
        if first_x+d<0:
            proof = m.witness(kind,probe,0,last,first_x)
            return dict(kind="negative_offset",witness=proof)
    unknown = None
    for i,box in enumerate(m.boxes):
        table,q = m.tables[i],m.reference[i]
        keys = sorted(table) if q in table else [q]
        for a,end in m.domain:
            lo = ((a+d)*v+u*box[0])//(period*v)
            hi = ((end-1+d)*v+u*box[1])//(period*v)
            for left,right,status in _bands(table,q,keys,lo,hi):
                if status=="equal" or (status=="unknown" and unknown is not None):
                    continue
                pair = _reachable(period,(a,end),box,left,right,u,v,d)
                if pair is None:
                    continue
                proof = m.witness(kind,probe,i,*pair)
                if proof["kind"]!=status:
                    raise ArithmeticError("point witness disagrees with classification")
                if status=="different":
                    return dict(kind=status,witness=proof)
                unknown = proof
    return dict(kind="unknown" if unknown else "equal",witness=unknown)
