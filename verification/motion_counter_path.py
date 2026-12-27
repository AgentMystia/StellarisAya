"""Apply the existing annual counter model to independent and connected years."""
from collections import Counter
from itertools import chain

from .annual_counter_path import Model,Read,require
from .annual_counter_report import KIND,digest


def phase(state):
    return state["day"]*12+state["tick"]


def paused(state):
    return Read(state["day"],state["tick"],state["count"],True)


def full_witness(streams,first,last):
    """Keep the original criterion. Only encode the event source in the receipt."""
    names=tuple(streams)
    model=Model(streams.values(),first,last)
    result=model.solve()
    record=dict(rows=len(model.rows),own_drop=model.internal,drop=result.drop,
                placements=digest(result.positions))
    if result.lower:
        items=[]
        for n in result.lower.chain:
            i,kind=divmod(n,3)
            actor,index=model.source[i]
            row=model.rows[i]
            value=(row.day,row.tick,row.count)[kind]
            items.append([names[actor],index,KIND[kind],value,*([row.day,row.tick] if row.fixed else [])])
        record["lower"]=dict(reason=result.lower.reason,events=items)
    return record


def check_public(record):
    """Replay a lower bound using only forced observations in a public chain."""
    if not record["drop"]:
        require("lower" not in record,"unexpected negative certificate")
        return
    from .annual_counter_path import Rejection
    evidence=record["lower"]
    table={}
    for actor,index,field,value,*clock in evidence["events"]:
        require(type(index) is int and index>=0 and len(clock) in (0,2),"bad trace reference")
        values=table.setdefault((actor,index),[0,0,0,False])
        values[KIND.index(field)]=value
        if clock:
            require(field=="counter","unexpected checkpoint")
            values[0],values[1],values[3]=clock[0],clock[1],True
    actors=sorted({key[0] for key in table})
    order={item:i for i,item in enumerate(sorted(table))}
    streams=[[Read(*table[k]) for k in order if k[0]==actor] for actor in actors]
    encoded=tuple(3*order[actor,index]+KIND.index(field)
                  for actor,index,field,*_ in evidence["events"])
    model=Model(streams,record["first"],record["last"])
    model.check_lower(record["drop"]-1,Rejection(evidence["reason"],encoded))


def pair(streams,before,after):
    start,stop=phase(before),phase(after)
    record=full_witness(streams,start,stop)|dict(first=start,last=stop)
    check_public(record)
    return record


def controllers(a,b):
    x,y=a["ai"],b["ai"]
    shared=x.keys()&y.keys()
    fields=Counter(field for k in shared for field in x[k].keys()|y[k].keys()
                   if x[k].get(field)!=y[k].get(field))
    return dict(common=len(shared),different=sum(x[k]!=y[k] for k in shared),
                only_left=len(x.keys()-y.keys()),only_right=len(y.keys()-x.keys()),fields=fields)


def anchored(parts,states):
    """One paused observation per checkpoint, never two copies of a join."""
    require(len(states)==len(parts)+1 and parts and all(parts),"missing segment")
    path=[paused(states[0])]
    for i,rows in enumerate(parts):
        require(phase(states[i])<phase(states[i+1]),"unordered checkpoints")
        require(all(states[i]["day"]<=r.day<=states[i+1]["day"] for r in rows),
                "outside annual window")
        path.extend(rows)
        path.append(paused(states[i+1]))
    return tuple(path)


def bounds(ranges,segment_costs):
    """A concatenation of feasible segments is one particular global witness."""
    require(len(ranges)==len(segment_costs)>0,"missing year cost")
    peak=cross=0
    for (lowest,highest),cost in zip(ranges,segment_costs,strict=True):
        require(0<=cost<=highest-lowest and 0<=lowest<=highest,"invalid segment bounds")
        cross=max(cross,peak-lowest)
        peak=max(peak,highest)
    local=max(segment_costs)
    return dict(lower=local,cross=cross,upper=max(local,cross))


def locate(run,number,autosave=False):
    """Reverse the join for one event. Return original file number and row."""
    require(type(number) is int and number>=0,"bad joined index")
    for i,rows in enumerate(run["traces"]):
        if autosave:
            saves=run["automatic"].get(i,())
            if number<len(saves):
                return "save",i+1,number,saves[number]
            number-=len(saves)
        else:
            if number==0:
                return "pause",i,None,paused(run["states"][i])
            if number<=len(rows):
                return "sample",i+1,number-1,rows[number-1]
            number-=len(rows)+1
    if not autosave and number==0:
        return "pause",len(run["traces"]),None,paused(run["states"][-1])
    raise ValueError("invalid joined index")


def originals(runs,claim):
    events=claim.get("lower",{}).get("events",[])
    result=[]
    for code,index,field,value,*stamp in events:
        tag=code.removesuffix("-autosave")
        kind,year,line,row=locate(runs[tag],index,code!=tag)
        require((row.day,row.tick,row.count)[KIND.index(field)]==value and
                stamp==([row.day,row.tick] if row.fixed else []),"unbound original lower witness")
        result.append([tag,kind,year,line])
    return result


def connected(runs):
    """Compare all supplied years. Enforce the same observer's order across files."""
    keys=tuple(runs)
    require(len(keys)==2,"two streams")
    left,right=(runs[k] for k in keys)
    a,b=left["states"],right["states"]
    require(len(a)==len(b) and a[0]==b[0] and
            all((x["day"],x["tick"],x["seed"])==(y["day"],y["tick"],y["seed"])
                for x,y in zip(a,b,strict=True)),"incompatible starting history or calendar")
    segments={}
    for key,item in runs.items():
        body=anchored(item["traces"],item["states"])
        require(len(body)==sum(map(len,item["traces"]))+len(a),"duplicate join")
        segments[key]=body
    all_parts=segments.copy()
    ranges=[]
    costs=[]
    years=[]
    before_saves={}
    for i in range(len(a)-1):
        part={k:anchored((r["traces"][i],),r["states"][i:i+2]) for k,r in runs.items()}
        checkpoint_only=part.copy()
        for k,r in runs.items():
            auto=r["automatic"].get(i,())
            if auto:
                require(all(a[i]["day"]<entry.day<a[i+1]["day"] and entry.fixed for entry in auto),
                        "misplaced saved observation")
                part[k+"-autosave"]=auto
        result=pair(part,a[i],a[i+1])
        if part.keys()!=checkpoint_only.keys():
            check=pair(checkpoint_only,a[i],a[i+1])
            require(check["drop"]<=result["drop"],"inconsistent archive constraints")
            before_saves[str(i+1)]=check
        values=[x.count for x in chain.from_iterable(part.values())]
        ranges.append((min(values),max(values)))
        costs.append(result["drop"])
        years.append(result)
    for key,r in runs.items():
        obs=tuple(chain.from_iterable(r["automatic"].get(i,()) for i in range(len(a)-1)))
        if obs:
            all_parts[key+"-autosave"]=obs
    full=pair(all_parts,a[0],a[-1])
    proof=bounds(ranges,costs)
    require(proof["lower"]<=full["drop"]<=proof["upper"],"year-to-decade bound")
    require(sum(x["rows"] for x in years)-full["rows"]==2*(len(a)-2),"unaccounted rows at a join")
    # Restriction gives a lower bound by any annual checkpoint-only result.
    # Erasing save observations from the full witness gives an upper bound.
    low=max(before_saves.get(str(i+1),year)["drop"] for i,year in enumerate(years))
    require(low<=full["drop"],"archive-free lower bound")
    extra=None
    if low!=full["drop"]:
        extra=pair(segments,a[0],a[-1])
        require(low<=extra["drop"]<=full["drop"],"checkpoint-only joint order")
    return dict(years=years,joint=full,original_events=originals(runs,full),
                limits=proof,checkpoint_only_years=before_saves,
                checkpoint_only_drop=low if extra is None else extra["drop"],checkpoint_only_joint=extra)
