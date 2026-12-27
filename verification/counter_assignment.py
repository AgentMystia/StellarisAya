"""Exact recipient projections for shared increment histories.

A workload is a sequence of workers, each with a string of named call sites.
A target is a multiset (relative write rank, site). A read takes the present
value, a later write publishes that value plus one. New reads on the same
worker wait for its previous write, other workers can intervene.
"""
from collections import Counter
from itertools import combinations

from .publication_orders import validate
from .root_flow import require


def _inputs(chains,targets,final):
    work=tuple(tuple(c) for c in chains)
    tags=tuple((rank,site) for rank,site in targets)
    n=sum(map(len,work))
    require(type(final) is int and 0<=final<=n<1<<32,"counter range")
    require(all(type(k) is str and k for c in work for k in c),"invalid source site")
    require(n==len(tags) and all(type(rank) is int and 1<=rank<=n and type(name) is str and name
            for rank,name in tags),"target size, rank or site")
    require(Counter(k for c in work for k in c)==Counter(k for _,k in tags),"different site counts")
    return work,tuple(sorted(tags)),n


def verify(chains,targets,final,trace):
    """Consume only the witness worker indices, reconstructing every step."""
    work,goal,n=_inputs(chains,targets,final)
    require(len(trace)==2*n,"truncated witness")
    writes=[[] for _ in work]
    pending={}
    used=[]
    count=0
    actions=[]
    for i in trace:
        require(type(i) is int and 0<=i<len(work),"bad worker")
        j=len(writes[i])
        require(j<len(work[i]),"extra call")
        if i in pending:
            count=pending.pop(i)+1
            writes[i].append(count)
            used.append((count,work[i][j]))
            actions.append((i,"write",j,count))
        else:
            pending[i]=count
            actions.append((i,"read",j,count))
    require(not pending and count==final and tuple(sorted(used))==goal,"other assignment or final")
    validate(0,writes,final,dict(possible=True,schedule=actions))
    return writes


def _possible(value,tasks,remaining,final):
    """Every future read and the last store require a possible preceding store."""
    writes={v for _,v in tasks if v}
    updates={v for v,_ in remaining}
    available=writes|updates
    if final not in available and (tasks or value!=final):
        return False
    return all(i==value+1 or i-1 in available for i in updates)


def _indices(work,decisions):
    """Lift one representative run of the symmetric machine to labelled workers."""
    state=[(c,0,i) for i,c in enumerate(work) if c]
    shared=0
    trace=[]
    for index in decisions:
        state.sort()
        c,write,i=state.pop(index)
        trace.append(i)
        if write:
            shared=write
            if len(c)>1:
                state.append((c[1:],0,i))
        else:
            state.append((c,shared+1,i))
    require(not state,"incomplete lifted history")
    return trace


def solve(chains,targets,final):
    """Count labelled read/write schedules without labelling equal observations."""
    work,goal,n=_inputs(chains,targets,final)
    initial=tuple(sorted((c,0) for c in work if c))
    current={(0,initial,goal):(1,())}
    widths=[1]
    for _ in range(2*n):
        following={}
        for (value,queue,unused),(ways,path) in current.items():
            # Each worker with the same remaining program and pending write
            # induces the same successor. Its identity still counts once.
            multiplicities=Counter(queue)
            for (c,held),m in multiplicities.items():
                index=queue.index((c,held))
                reduced=queue[:index]+queue[index+1:]
                rest=unused
                if held:
                    if len(c)>1:
                        reduced+=((c[1:],0),)
                    new=held
                else:
                    entry=value+1,c[0]
                    if entry not in unused:
                        continue
                    j=unused.index(entry)
                    rest=unused[:j]+unused[j+1:]
                    reduced+=((c,value+1),)
                    new=value
                if not _possible(new,reduced,rest,final):
                    continue
                state=new,tuple(sorted(reduced)),rest
                if state in following:
                    previous,example=following[state]
                    following[state]=(previous+ways*m,example)
                else:
                    following[state]=(ways*m,path+(index,))
        current=following
        widths.append(len(current))
        if not current:
            break
    count,path=current.get((final,(),()),(0,None))
    trace=None
    if count:
        trace=_indices(work,path)
        verify(work,goal,final,trace)
    return dict(schedules=count,trace=trace,layers=len(widths)-1,peak=max(widths),states=sum(widths))


def near_maximum(chains,targets,final):
    """Count distinct allocations when there is at most one surplus write.

    Reaching rank d requires a chain of d stores. With one extra store it
    must duplicate a rank r in this chain. Both reads producing r precede
    the first r, because the only occurrence of r-1 has already happened.
    Thus each worker uses strictly increasing ranks. Conversely all reads
    for rank r may run consecutively and then all corresponding stores.
    """
    work,goal,n=_inputs(chains,targets,final)
    require(n-final in (0,1),"more than one surplus write")
    rows=[[] for _ in range(final+1)]
    impossible=dict(allocations=0,blocked=0,peak=1)
    for i,tag in goal:
        if i>final:
            return impossible
        rows[i].append(tag)
    if any(not r for r in rows[1:]):
        return impossible
    frontier={tuple(sorted(c for c in work if c)):1}
    peak=1
    for rank,labels in enumerate(rows[1:],1):
        step={}
        for programs,count in frontier.items():
            # Labels are a multiset. In particular, a pair of equal
            # consumers at one rank does not give two allocations.
            for chosen in combinations(range(len(programs)),len(labels)):
                if sorted(programs[j][0] for j in chosen)!=labels:
                    continue
                items=(c[1:] if i in chosen else c for i,c in enumerate(programs))
                nxt=tuple(sorted(q for q in items if q))
                step[nxt]=step.get(nxt,0)+count
        if not step:
            return dict(allocations=0,blocked=rank,peak=peak)
        frontier=step
        peak=max(peak,len(frontier))
    require(set(frontier)=={()},"unspent workload")
    return dict(allocations=frontier[()],blocked=None,peak=peak)


def check(chains,targets,final):
    args=_inputs(chains,targets,final)
    source,goal,n=args
    general=solve(source,goal,final)
    if n-final in (0,1):
        compact=near_maximum(source,goal,final)
        require(bool(general["schedules"])==bool(compact["allocations"]),"inconsistent reachability")
        if n==final:
            require(general["schedules"]==compact["allocations"],"lost maximal count schedule")
        general["near"]=compact
    return general
