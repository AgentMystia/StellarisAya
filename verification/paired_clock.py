"""Two ordered tapes with a common integer origin and partial response labels.

Only the left tape's seconds are prescribed. A missing table key always
means unknown, including a missing key for the recorded reference second.
All elapsed windows are inclusive. Origin intervals are half-open.
"""
from bisect import bisect_left, bisect_right
from collections.abc import Mapping

if __package__:
    from .clock_bounds import _prepare
    from .clock_tolerance import _domain
else:
    from clock_bounds import _prepare
    from clock_tolerance import _domain


def _status(table,q,z):
    if q not in table or z not in table:
        return "unknown"
    return "equal" if table[q]==table[z] else "different"


def _gaps(keys):
    """For each present integer, index the first absent integer after it."""
    gaps = {}
    for k in reversed(keys):
        gaps[k] = gaps.get(k+1,k+1)
    return gaps


class _Labels:
    def __init__(self,table,q):
        if not isinstance(table,Mapping) or any(type(k) is not int for k in table):
            raise ValueError("expected integer second keys")
        self.known = sorted(table) if q in table else []
        self.equal = [k for k in self.known if table[k]==table[q]]
        self.different = [k for k in self.known if not table[k]==table[q]]
        self.unknown = _gaps(self.known)
        self.not_different = _gaps(self.different)

    def advance(self,path,lo,hi,kind):
        """The earliest possible next second for one prefix language."""
        if path is None:
            return None
        if path:
            lo = max(lo,path[0])
        choices = getattr(self,kind)
        if isinstance(choices,dict):
            z = choices.get(lo,lo)
        else:
            i = bisect_left(choices,lo)
            if i==len(choices):
                return None
            z = choices[i]
        return (z,path) if z<=hi else None


def _earlier(a,b):
    if a is None:
        return b
    if b is None:
        return a
    return a if a[0]<=b[0] else b


def _check_jitter(jitter):
    if type(jitter) is not int or jitter<0:
        raise ValueError("jitter must be a nonnegative integer")


class _Problem:
    def __init__(self,period,domain,left,right,reference,tables):
        if type(period) is not int or period<=0:
            raise ValueError("expected a positive integer period")
        self.period = period
        self.left = [tuple(w) for w in left]
        self.right = [tuple(w) for w in right]
        self.reference = list(reference)
        self.tables = list(tables)
        rows = [(*a,*b,q) for a,b,q in zip(self.left,self.right,self.reference,strict=True)]
        if any(len(w)!=2 for windows in (self.left,self.right) for w in windows):
            raise ValueError("expected pairs of inclusive elapsed bounds")
        self.labels = [_Labels(table,q) for table,q in zip(self.tables,self.reference,strict=True)]
        if rows:
            self.rows,bounds = _prepare(period,rows,True)
            self.domain = _domain(domain,bounds or (0,0))
        else:
            self.rows = []
            self.domain = _domain(domain,None)

    def windows(self,jitter):
        _check_jitter(jitter)
        return [(max(0,r.b_lo-jitter),r.b_hi+jitter) for r in self.rows]

    def cells(self,windows):
        """Split only when an attainable endpoint enters or leaves a known second."""
        if not self.domain:
            return
        low,high = self.domain[0][0],self.domain[-1][1]
        cuts = set()
        for (a,b),labels in zip(windows,self.labels,strict=True):
            for z in labels.known:
                for time in (z*self.period,(z+1)*self.period):
                    for cut in (time-a,time-b):
                        if low<cut<high:
                            cuts.add(cut)
        edges = sorted(cuts)
        for a,b in self.domain:
            previous = a
            for i in range(bisect_right(edges,a),bisect_left(edges,b)):
                yield previous,edges[i]
                previous = edges[i]
            yield previous,b

    def paths(self,t,windows):
        """Greedy earliest-second recurrence, retaining linked witness prefixes."""
        equal = no_diff = no_unknown = ()
        pending = later = None
        first_diff,first_unknown = {},{}
        any_diff,any_unknown = {},{}
        for i,((a,b),labels) in enumerate(zip(windows,self.labels,strict=True)):
            lo,hi = (t+a)//self.period,(t+b)//self.period
            d = labels.advance(equal,lo,hi,"different")
            u = labels.advance(equal,lo,hi,"unknown")
            if d is not None:
                first_diff[i] = d
            if u is not None:
                first_unknown[i] = u
            # A known difference anywhere and a difference after a wholly
            # equal prefix answer distinct questions on a partial table.
            d_any = labels.advance(no_diff,lo,hi,"different")
            u_any = labels.advance(no_unknown,lo,hi,"unknown")
            if d_any is not None:
                any_diff[i] = d_any
            if u_any is not None:
                any_unknown[i] = u_any
            if later is None:
                later = labels.advance(pending,lo,hi,"different")
            pending = _earlier(u,labels.advance(pending,lo,hi,"not_different"))
            equal = labels.advance(equal,lo,hi,"equal")
            no_diff = labels.advance(no_diff,lo,hi,"not_different")
            no_unknown = labels.advance(no_unknown,lo,hi,"known")
        return dict(equal=equal,different=first_diff,unknown=first_unknown,no_unknown=no_unknown,
                    any_different=any_diff,any_unknown=any_unknown,
                    unknown_only=pending,unknown_then_different=later)

    def has_difference(self,jitter):
        windows = self.windows(jitter)
        for t,_ in self.cells(windows):
            prefix = ()
            for (a,b),labels in zip(windows,self.labels,strict=True):
                lo,hi = (t+a)//self.period,(t+b)//self.period
                if labels.advance(prefix,lo,hi,"different") is not None:
                    return True
                prefix = labels.advance(prefix,lo,hi,"equal")
                if prefix is None:
                    break
        return False


def _append(spans,a,b):
    if spans and spans[-1][1]==a:
        spans[-1][1] = b
    else:
        spans.append([a,b])


def _classify(model,jitter):
    result = dict(domain=model.domain,possible_equal=[],possible_different=[],possible_unknown=[],
                  guaranteed_equal=[],guaranteed_different=[],guaranteed_unknown=[],
                  first_different={},first_unknown={},guaranteed_first_different={},
                  guaranteed_first_unknown={},any_different=[],any_unknown=[],
                  first_any_different={},first_any_unknown={},unknown_only=[],
                  unknown_then_different=[],guaranteed_any_different=[],
                  guaranteed_any_unknown=[],guaranteed_unknown_only=[])
    windows = model.windows(jitter)
    for a,b in model.cells(windows):
        p = model.paths(a,windows)
        same = p["equal"] is not None
        diff,unknown = bool(p["different"]),bool(p["unknown"])
        unresolved = p["unknown_only"] is not None
        flags = dict(possible_equal=same,possible_different=diff,possible_unknown=unknown,
                     guaranteed_equal=not (diff or unknown),
                     guaranteed_different=not (same or unknown),
                     guaranteed_unknown=not (same or diff),
                     any_different=bool(p["any_different"]),any_unknown=bool(p["any_unknown"]),
                     unknown_only=unresolved,unknown_then_different=p["unknown_then_different"] is not None,
                     guaranteed_any_different=not (same or unresolved),
                     guaranteed_any_unknown=p["no_unknown"] is None,
                     guaranteed_unknown_only=not (same or p["any_different"]))
        for key,value in flags.items():
            if value:
                _append(result[key],a,b)
        for kind in ("different","unknown","any_different","any_unknown"):
            for i in p[kind]:
                _append(result["first_"+kind].setdefault(i,[]),a,b)
            if kind in ("different","unknown") and flags["guaranteed_"+kind] and len(p[kind])==1:
                i = next(iter(p[kind]))
                _append(result["guaranteed_first_"+kind].setdefault(i,[]),a,b)
    return result


def paired_clock(period,domain,left,right,reference,tables,*,jitter=0):
    """Return exact origin sets. first_* requires a wholly equal prior prefix.

    first_any_* instead requires only that this particular status has not
    occurred before. Unknown and different are never treated as equal.
    """
    return _classify(_Problem(period,domain,left,right,reference,tables),jitter)


def _witness(model,start,kind,first,jitter):
    windows = model.windows(jitter)
    if type(start) is not int:
        raise ValueError("expected integer origin")
    if kind not in ("equal","unknown","different","any_unknown","any_different",
                    "unknown_only","unknown_then_different"):
        raise ValueError("unsupported outcome")
    if first is not None and (type(first) is not int or not 0<=first<len(windows) or
                              kind not in ("different","unknown","any_different","any_unknown")):
        raise ValueError("invalid first request")
    if not any(a<=start<b for a,b in model.domain):
        return None
    path = model.paths(start,windows)[kind]
    if isinstance(path,dict):
        if first is None and path:
            first = next(iter(path))
        path = path.get(first)
    if path is None:
        return None
    seconds = []
    while path:
        z,path = path
        seconds.append(z)
    seconds.reverse()
    for a,_ in windows[len(seconds):]:
        z = (start+a)//model.period
        seconds.append(max(seconds[-1],z) if seconds else z)
    left,right,baseline,statuses = [],[],[],[]
    for row,(lo,_),z,table in zip(model.rows,windows,seconds,model.tables,strict=True):
        left.append(max(row.a_lo,row.second*model.period-start))
        y = max(lo,z*model.period-start)
        right.append(y)
        baseline.append(min(row.b_hi,max(row.b_lo,y)))
        statuses.append(_status(table,row.second,z))
    return dict(start=start,kind=kind,first=first,jitter=jitter,left=left,right=right,
                original_right=baseline,reference=model.reference,seconds=seconds,statuses=statuses)


def witness(period,domain,left,right,reference,tables,start,*,kind="equal",first=None,jitter=0):
    """Construct complete ordered tapes for the given outcome or return None."""
    return _witness(_Problem(period,domain,left,right,reference,tables),start,kind,first,jitter)


def validate(period,domain,left,right,reference,tables,proof):
    """Replay a witness directly against the untightened input windows."""
    m = _Problem(period,domain,left,right,reference,tables)
    t,jitter = proof["start"],proof["jitter"]
    _check_jitter(jitter)
    if type(t) is not int or not any(a<=t<b for a,b in m.domain):
        raise ValueError("invalid origin")
    if proof["reference"]!=m.reference:
        raise ValueError("reference mismatch")
    previous = (0,0,0)
    for i,((a,b),(c,d),q,table,x,base,y,z,s) in enumerate(zip(
            m.left,m.right,m.reference,m.tables,proof["left"],proof["original_right"],
            proof["right"],proof["seconds"],proof["statuses"],strict=True)):
        current = (x,base,y)
        if (any(type(v) is not int or v<w for v,w in zip(current,previous,strict=True))
                or not a<=x<=b or not c<=base<=d or abs(y-base)>jitter):
            raise ValueError("invalid ordered offsets",i)
        if type(z) is not int or (t+x)//period!=q or (t+y)//period!=z or s!=_status(table,q,z):
            raise ValueError("invalid second or label",i)
        previous = current
    statuses = proof["statuses"]
    kind,first = proof["kind"],proof["first"]
    stop = next((i for i,s in enumerate(statuses) if s!="equal"),None)
    if first is not None and type(first) is not int:
        raise ValueError("invalid request index")
    if kind in ("unknown","different"):
        ok = stop is not None and stop==first and statuses[stop]==kind
    elif kind in ("any_unknown","any_different"):
        label = kind[4:]
        ok = label in statuses and statuses.index(label)==first
    elif kind=="equal":
        ok = stop is None and first is None
    elif kind in ("unknown_only","unknown_then_different"):
        ok = (first is None and stop is not None and statuses[stop]=="unknown" and
              ("different" in statuses)==(kind=="unknown_then_different"))
    else:
        ok = False
    if not ok:
        raise ValueError("outcome differs from the ordered tape")
    return True


def minimum_jitter(period,domain,left,right,reference,tables):
    """Smallest integer box expansion permitting a known first difference.

    Both the original and perturbed B offsets must be nonnegative and
    nondecreasing. A missing table entry cannot witness a difference.
    """
    m = _Problem(period,domain,left,right,reference,tables)
    if not m.domain:
        return None
    candidates = [labels.different[-1] for labels in m.labels if labels.different]
    if not candidates:
        return None
    limit = (max(candidates)+1)*period-1-m.domain[0][0]
    if limit<0:
        return None
    low,high = -1,max(limit,max(r.b_lo for r in m.rows))
    if m.has_difference(0):
        high = 0
    elif not m.has_difference(high):
        return None
    while high-low>1:
        middle = (low+high)//2
        if m.has_difference(middle):
            high = middle
        else:
            low = middle
    phases = _classify(m,high)["possible_different"]
    return dict(jitter=high,domain=phases,witness=_witness(m,phases[0][0],"different",None,high))
