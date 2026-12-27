"""An exact common-clock test for independently sampled annual counter histories.

Only the order of different calls of one reader is trusted. A day, a tick,
and a counter from a single call may have been observed at different times.
The objective is the smallest maximum peak-to-later-trough drop on a common
path containing every supplied observation in order. Inputs stay unmodified.
"""
from dataclasses import dataclass
from itertools import groupby


DAY,TICK,COUNT=range(3)
MAX=(1<<32)-1


def require(ok,why):
    if not ok:
        raise ValueError(why)


@dataclass(frozen=True)
class Read:
    day:int
    tick:int
    count:int
    fixed:bool=False


@dataclass(frozen=True)
class Rejection:
    reason:str
    chain:tuple


@dataclass(frozen=True)
class Optimum:
    drop:int
    positions:tuple
    lower:Rejection|None


def next_tick(start,tick):
    """Slot 10 is the transient ten, slot 11 a zero before date publication."""
    base,slot=divmod(start,12)
    if not tick:
        return start if not slot else base*12+11
    return base*12+tick+12*(slot>tick)


class Model:
    def __init__(self,streams,first,last):
        require(type(first) is int and type(last) is int and 0<=first<=last,"time window")
        self.first,self.last=first,last
        self.streams=tuple(tuple(s) for s in streams)
        require(self.streams and all(self.streams),"empty input")
        self.rows=[]
        self.source=[]
        self.peak=[]
        self.internal=0
        self.witness=()
        for owner,stream in enumerate(self.streams):
            top=-1
            for ordinal,row in enumerate(stream):
                require(isinstance(row,Read) and
                        all(type(x) is int for x in (row.day,row.tick,row.count)) and
                        type(row.fixed) is bool and row.day>=0 and 0<=row.tick<10 and 0<=row.count<=MAX,
                        "invalid observation")
                i=len(self.rows)
                if row.count>top:
                    top,idx=row.count,i
                if top-row.count>self.internal:
                    self.internal=top-row.count
                    self.witness=(3*idx+COUNT,3*i+COUNT)
                self.rows.append(row)
                self.source.append((owner,ordinal))
                self.peak.append(top)
        self.order=sorted(range(len(self.rows)),key=self.peak.__getitem__)
        self.by_count=sorted(range(len(self.rows)),key=lambda i:self.rows[i].count)

    def _try(self,budget,details=False):
        """Earliest possible placements, or a forcing chain of clock predicates."""
        if self.internal>budget:
            return Rejection("stream",self.witness) if details else False
        n=len(self.rows)
        end=[self.first]*len(self.streams)
        position=[-1]*n
        if details:
            prev=[-1]*len(self.streams)
            parent=[-1]*(3*n)
            result=[None]*n
        def conflict(v):
            if not details:
                return False
            chain=[]
            while v!=-1:
                chain.append(v)
                v=parent[v]
            return Rejection("clock",tuple(reversed(chain)))

        floor=self.first
        forcing=-1
        j=0
        for i in self.order:
            # If c[u]+budget<peak[i], peak[u]<=c[u]+budget<peak[i].
            # The source has already been placed. Its count is before some
            # count in this prefix and therefore before this particular row.
            while j<n and self.rows[self.by_count[j]].count+budget<self.peak[i]:
                u=self.by_count[j]
                require(position[u]>=0,"unprocessed predecessor")
                if position[u]>floor:
                    floor=position[u]
                    forcing=3*u+COUNT
                j+=1
            owner,_=self.source[i]
            start=end[owner]
            row=self.rows[i]
            now=max(floor,start)
            if details:
                parent[3*i+COUNT]=forcing if floor>start else prev[owner]
            if row.fixed:
                at=12*row.day+row.tick
                if at<now or at>self.last:
                    return conflict(3*i+COUNT)
                d=t=now=finish=at
                if details:
                    parent[3*i+COUNT]=-1
                    prev[owner]=3*i+COUNT
            else:
                # The count floor constrains the count only. Carrying that
                # floor into this same row's clock fields assumes atomicity.
                d=max(start,12*row.day)
                t=next_tick(start,row.tick)
                if details:
                    parent[3*i+DAY]=-1 if start<=12*row.day else prev[owner]
                    parent[3*i+TICK]=prev[owner]
                if d>=12*(row.day+1) or d>self.last:
                    return conflict(3*i+DAY)
                if t>self.last:
                    return conflict(3*i+TICK)
                finish=max(d,t,now)
                if details:
                    prev[owner]=3*i+(DAY if d==finish else TICK if t==finish else COUNT)
            end[owner]=finish
            position[i]=now
            if details:
                result[i]=(d,t,now)
        return tuple(result) if details else True

    def solve(self):
        low=self.internal
        if not self._try(low):
            high=max(self.peak)-min(row.count for row in self.rows)
            require(self._try(high),"inconsistent clock even without cross-process count constraints")
            while high>low+1:
                mid=(low+high)//2
                if self._try(mid):
                    high=mid
                else:
                    low=mid
            low=high
        result=Optimum(low,self._try(low,True),self._try(low-1,True) if low else None)
        self.check(result)
        return result

    def check(self,record):
        """Check the merge and its lower certificate without rerunning the search."""
        amount=record.drop
        require(type(amount) is int and 0<=amount<=MAX and isinstance(record.positions,tuple) and
                len(record.positions)==len(self.rows),"incomplete result")
        end=[self.first]*len(self.streams)
        events=[]
        for i,(row,times) in enumerate(zip(self.rows,record.positions,strict=True)):
            owner,at=self.source[i]
            require(len(times)==3 and all(type(t) is int for t in times) and
                    end[owner]<=min(times)<=max(times)<=self.last,"overlapping samples")
            d,t,c=times
            require(d//12==row.day and (0 if t%12==11 else t%12)==row.tick,"wrong clock reading")
            if row.fixed:
                require(d==t==c==row.day*12+row.tick,"unanchored synchronous record")
            end[owner]=max(times)
            events.append((c,self.peak[i],owner,at,row.count))
        peak=worst=0
        for *_,value in sorted(events):
            peak=max(peak,value)
            worst=max(worst,peak-value)
        require(worst==amount,"unwitnessed drop")
        if not amount:
            require(record.lower is None,"unexpected lower trace")
        else:
            self.check_lower(amount-1,record.lower)

    def check_lower(self,budget,proof):
        """A single stream decrease or an impossible ordered chain suffices."""
        require(isinstance(proof,Rejection) and proof.chain and
                all(type(v) is int and 0<=v<3*len(self.rows) for v in proof.chain),"invalid certificate")
        if proof.reason=="stream":
            require(len(proof.chain)==2 and all(v%3==COUNT for v in proof.chain),"decrease witness")
            a,b=(v//3 for v in proof.chain)
            require(a<b and self.source[a][0]==self.source[b][0] and
                    self.rows[a].count>self.rows[b].count+budget,"invalid stream order")
            return
        require(proof.reason=="clock","unknown certificate")
        prev=None
        earliest=self.first
        for index,v in enumerate(proof.chain):
            i,col=divmod(v,3)
            row=self.rows[i]
            require(not row.fixed or col==COUNT,"bad synchronous token")
            if prev is not None:
                j,field=divmod(prev,3)
                require((self.source[i][0]==self.source[j][0] and j<i) or
                        (field==col==COUNT and self.rows[j].count+budget<row.count),
                        "unjustified order")
            # Intersect an interval with a singleton, a day, or the
            # periodic tick labels by direct enumeration of one cycle.
            if row.fixed:
                point=row.day*12+row.tick
                earliest=point if point>=earliest else self.last+1
            elif col==DAY:
                earliest=max(earliest,row.day*12)
                if earliest//12!=row.day:
                    earliest=self.last+1
            elif col==TICK:
                earliest=next(s for s in range(earliest,earliest+12)
                              if (0 if s%12==11 else s%12)==row.tick)
            if earliest>self.last:
                require(index==len(proof.chain)-1,"unused certificate suffix")
                return
            prev=v
        raise ValueError("chain is satisfiable")

    def latest_monotone(self):
        """Place every field as late as possible, under a zero-drop budget."""
        require(not self.internal,"decreasing stream")
        before=[self.last]*len(self.streams)
        ceiling=self.last
        filled=[None]*len(self.rows)
        for _,group in groupby(reversed(self.order),key=self.peak.__getitem__):
            boundary=ceiling
            for i in group:
                row=self.rows[i]
                owner,_=self.source[i]
                latest=before[owner]
                if row.fixed:
                    d=t=c=12*row.day+row.tick
                    require(c<=min(latest,ceiling),"late anchor")
                else:
                    d=min(latest,12*row.day+11)
                    t=next(u for u in range(latest,latest-12,-1)
                           if (0 if u%12==11 else u%12)==row.tick)
                    c=min(latest,ceiling)
                filled[i]=(d,t,c)
                before[owner]=min(d,t,c)
                boundary=min(boundary,c)
            ceiling=boundary
        result=Optimum(0,tuple(filled),None)
        self.check(result)
        return result

    def monotone_envelopes(self,initial,final):
        """Exact extremes of one extra read in each ordinary interior tick.

        These are the extremes in the observation model, not a claim that the
        engine generates every admissible sequence. Include the known fixed
        endpoints and retain every observation already in the model.
        """
        require(0<=initial<=final<=MAX and all(initial<=r.count<=final for r in self.rows),
                "endpoint constraint")
        early=self.solve()
        require(early.drop==0,"positive decrease required")
        late=self.latest_monotone()
        require(all(all(a<=b for a,b in zip(x,y,strict=True))
                    for x,y in zip(early.positions,late.positions,strict=True)),"reversed extremes")
        lower,upper=[],[]
        lo=initial
        high=[final]*(self.last-self.first+1)
        low=[initial]*(self.last-self.first+1)
        for i,r in enumerate(self.rows):
            a=early.positions[i][COUNT]-self.first
            b=late.positions[i][COUNT]-self.first
            high[a]=min(high[a],r.count)
            low[b]=max(low[b],r.count)
        for i in range(len(high)-2,-1,-1):
            high[i]=min(high[i],high[i+1])
        for j,point in enumerate(range(self.first+1,self.last),1):
            lo=max(lo,low[j-1])
            d,t=divmod(point,12)
            if t<10:
                hi=high[j+1]
                require(lo<=hi,"infeasible envelope")
                lower.append(Read(d,t,lo,True))
                upper.append(Read(d,t,hi,True))
        d,t=divmod(self.first,12)
        day,last=divmod(self.last,12)
        require(t<10 and last<10,"ordinary endpoints")
        for edge in (lower,upper):
            probes=(Read(d,t,initial,True),*edge,Read(day,last,final,True))
            test=Model((*self.streams,probes),self.first,self.last)
            require(test._try(0),"incompatible joint envelope")
            test.check(Optimum(0,test._try(0,True),None))
        return lower,upper
