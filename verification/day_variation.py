"""Least extra downward variation for a common count at each observed date transition."""
from bisect import bisect_left,bisect_right
from itertools import product

from .root_flow import require


def down(values):
    return sum(max(0,a-b) for a,b in zip(values,values[1:]))


def distance(x,a,b):
    return max(0,min(a,b)-x,x-max(a,b))


def interval_gap(left,right):
    return max(0,min(left)-max(right),min(right)-max(left))


def parse(stream):
    dates,values=stream
    require(len(dates)==len(values)>0 and all(type(d) is int for d in dates) and
            all(a<=b for a,b in zip(dates,dates[1:])) and
            all(type(x) is int and 0<=x<1<<32 for x in values),"bad sample sequence")
    return list(dates),list(values)


def prepare(streams,targets):
    require(all(type(t) is int for t in targets) and all(a<b for a,b in zip(targets,targets[1:])),
            "date order")
    usable=[]
    missing=[]
    for day in targets:
        a,b=[bisect_left(dates,day) for dates,_ in streams]
        if all(2<=k<len(v)-1 for k,(_,v) in zip((a,b),streams,strict=True)):
            usable.append((day,a,b))
        else:
            missing.append(day)
    return usable,missing


def blocks(rows):
    # When neither run can reuse an edge, every future insertion position
    # exceeds every previous one. Split the optimization at that boundary.
    group=[]
    for record in rows:
        if group and min(record[j]-group[-1][j] for j in (1,2))>=3:
            yield group
            group=[]
        group.append(record)
    if group:
        yield group


def single(cuts,streams):
    day,a,b=cuts
    first,second=streams
    ranges=[v[k-2:k+2] for k,v in ((a,first),(b,second))]
    low=max(map(min,ranges))
    high=min(map(max,ranges))
    x=min(low,high)
    def choose(values,k):
        return min(range(k-1,k+2),key=lambda p:distance(x,values[p-1],values[p]))
    return max(0,low-high),[(day,choose(first,a),choose(second,b),x)]


def component(rows,streams):
    if len(rows)==1:
        return single(rows[0],streams)
    # For fixed positions every term is a positive part of a difference.
    # Simultaneously round inserted values in a gap between observed values
    # to its ends with a shared threshold. Expected cost is preserved.
    values=sorted({v for _,a,b in rows for k,t in zip((a,b),streams,strict=True)
                   for v in t[k-2:k+2]})
    dp={(0,0,0):0}
    links=[]
    for _,a,b in rows:
        new={}
        parents={}
        for p,q,x in product(range(a-1,a+2),range(b-1,b+2),values):
            def options():
                left,right=streams
                for (i,j,z),old in dp.items():
                    if i>p or j>q:
                        continue
                    ca=distance(x,z if i==p else left[p-1],left[p])
                    cb=distance(x,z if j==q else right[q-1],right[q])
                    yield old+ca+cb,(i,j,z)
            best=min(options(),default=None)
            if best is not None:
                new[p,q,x],parents[p,q,x]=best
        require(new,"infeasible boundary placement")
        links.append(parents)
        dp=new
    cost,last=min((v,k) for k,v in dp.items())
    witness=[]
    for (d,_,_),prev in zip(reversed(rows),reversed(links),strict=True):
        witness.append((d,*last))
        last=prev[last]
    return cost,list(reversed(witness))


def validate(left,right,targets,witness):
    streams=parse(left),parse(right)
    rows,_=prepare(streams,targets)
    require([d for d,*_ in witness]==[r[0] for r in rows],"incomplete witness")
    cuts=[r[0] for r in rows]
    costs=[]
    for role,(dates,values) in enumerate(streams,1):
        positions=[item[role] for item in witness]
        require(all(type(p) is int and 0<p<len(values) for p in positions)
                and all(a<=b for a,b in zip(positions,positions[1:])),"position order")
        # Count how many selected dates have begun at each date observation
        # and at each count observation. Both must precede the next call.
        last=0
        for i,d in enumerate(dates):
            stamp=bisect_right(cuts,d)
            count=bisect_right(positions,i)
            require(last<=min(stamp,count),"overlapping reads")
            last=max(stamp,count)
        enlarged=[]
        first=0
        for item in witness:
            p,x=item[role],item[3]
            require(type(x) is int and 0<=x<1<<32,"counter range")
            enlarged.extend(values[first:p])
            enlarged.append(x)
            first=p
        enlarged.extend(values[first:])
        costs.append(down(enlarged)-down(values))
    return costs


def solve(left,right,targets):
    targets=list(targets)
    streams=parse(left),parse(right)
    rows,missing=prepare(streams,targets)
    counts=streams[0][1],streams[1][1]
    individual=[]
    witness=[]
    optimum=0
    widths=[]
    for group in blocks(rows):
        widths.append(len(group))
        cost,events=component(group,counts)
        optimum+=cost
        witness.extend(events)
        for day,a,b in group:
            l=counts[0][a-2:a+2]
            r=counts[1][b-2:b+2]
            gap=interval_gap(l,r)
            if gap:
                individual.append(dict(day=day,gap=gap,left=[min(l),max(l)],right=[min(r),max(r)]))
    costs=validate(left,right,targets,witness)
    require(sum(costs)==optimum and optimum>=max((e["gap"] for e in individual),default=0),
            "invalid cost certificate")
    return dict(requested=len(targets),missing=missing,covered=len(rows),base=list(map(down,counts)),
                extra=optimum,by_stream=costs,witness=witness,joint_components=sum(n>1 for n in widths),
                largest_component=max(widths,default=0),separated=len(individual),
                first=individual[0] if individual else None,peak=max(individual,key=lambda e:e["gap"],default=None),
                independent=sum(e["gap"] for e in individual))
