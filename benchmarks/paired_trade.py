"""Measure minimal disturbances of two ordered traces under one clock origin."""
from argparse import ArgumentParser
import json
from pathlib import Path

from . import trade_tolerance as prior
from .trade_predicates import SECOND,domains,require,digest,report
from verification import paired_clock as coupled

HERE=Path(__file__).resolve().parents[1]/"evidence"
FIELDS=("second","counter","remainder","decision")


def inputs():
    return tuple(json.loads((HERE/(k+".json")).read_bytes()) for k in
                 ("clock-observations","trade-predicates","trade-tolerance"))


def fewest(args,proof):
    """At one phase minimize how many requests must leave their own intervals.

    For each count keep the smallest attainable final time. Earlier is
    always at least as useful for the remaining nondecreasing suffix.
    The nearest point inside each original interval is nondecreasing too.
    """
    period,domain,left,right,ref,tables=args
    t,j=proof["start"],proof["jitter"]
    require(all(a<=x and b<=y for (a,b),(x,y) in zip(right,right[1:])),"unordered interval endpoints")
    states={0:(0,())}
    for (a,b),q,table in zip(right,ref,tables,strict=True):
        choices=[(z*period-t,(z+1)*period-1-t) for z,val in table.items() if val==table[q]]
        updated={}
        for count,(last,trace) in states.items():
            for lo,hi in choices:
                for extra,begin,end in ((0,a,b),(1,a-j,a-1),(1,b+1,b+j)):
                    value=max(begin,lo,last)
                    k=count+extra
                    if value<=min(end,hi) and (k not in updated or value<updated[k][0]):
                        updated[k]=(value,trace+(value,))
        states=updated
    require(states,"unreachable equality")
    n=min(states)
    offsets=list(states[n][1])
    original=[max(a,min(b,x)) for (a,b),x in zip(right,offsets,strict=True)]
    seconds=[(x+t)//period for x in offsets]
    result=proof|dict(right=offsets,original_right=original,seconds=seconds)
    require(coupled.validate(*args,result) and n==sum(x!=y for x,y in zip(offsets,original,strict=True)),
            "replacement witness")
    return result


def equal_limit(args):
    # At this upper bound the right tape can copy the entire left one.
    # The windows need not have equal widths.
    high=max(max(abs(a-c),abs(b-d)) for (a,b),(c,d) in zip(args[2],args[3],strict=True))
    low=-1
    while high-low>1:
        mid=(low+high)//2
        allowed=coupled.paired_clock(*args,jitter=mid)["possible_equal"]
        if allowed:
            high=mid
        else:
            low=mid
    return high


def mandatory(args,radius,edits):
    """Allow every original phase but require one request to stay in its interval."""
    period,domain,left,right,ref,tables=args
    out=[]
    for i,*_ in edits:
        wider=[(max(0,a-radius),b+radius) if j!=i else (a,b)
               for j,(a,b) in enumerate(right)]
        phases=coupled.paired_clock(period,domain,left,wider,ref,tables)
        if phases["guaranteed_any_different"]==phases["domain"]:
            out.append(i)
    return out


def endpoint(args,kind):
    if kind=="equal":
        radius=equal_limit(args)
    else:
        other=coupled.minimum_jitter(*args)
        require(other and coupled.validate(*args,other["witness"]),"missing difference")
        radius=other["jitter"]
    record=coupled.paired_clock(*args,jitter=radius)
    domain=record["possible_"+kind]
    require(domain,"empty threshold")
    if radius:
        previous=coupled.paired_clock(*args,jitter=radius-1)
        require(not previous["possible_"+kind],"not minimal")
        if kind=="equal":
            require(previous["guaranteed_any_different"]==previous["domain"],
                    "a missing response might permit earlier equality")
        else:
            require(previous["guaranteed_equal"]==previous["domain"],
                    "a missing response might permit earlier difference")
    proof=coupled.witness(*args,domain[0][0],kind=kind,jitter=radius)
    require(coupled.validate(*args,proof),"joint witness")
    if kind=="equal":
        proof=fewest(args,proof)
    edits=[]
    for i,(x,y,z,q) in enumerate(zip(proof["original_right"],proof["right"],proof["seconds"],
                                     args[4],strict=True)):
        if y!=x:
            edits.append([i,x,y,z,q])
    require(max((abs(x-y) for _,x,y,_,_ in edits),default=0)==radius,"slack at minimum")
    forced=mandatory(args,radius,edits) if kind=="equal" else []
    return dict(ns=radius,origin=proof["start"],domain=domain,first=proof["first"],mandatory=forced,
                unknown=record["any_unknown"],edits=edits,trace=digest(proof),
                prior=digest(previous) if radius else None)


def calculate(clock,history,nearby):
    report(clock,history)
    require(nearby["products"]==history["products"],"changed response sources")
    a=clock["times"]["A"]
    results={}
    for key in ("A","B","E","S"):
        windows=clock["times"][key]["windows"]
        for condition,domain in domains(clock["times"]).items():
            group=results.setdefault(key,{})[condition]={}
            for field in FIELDS:
                labels=prior.table(clock,history,nearby["local"],field)
                args=(SECOND,domain,a["windows"],windows,a["seconds"],labels)
                record=coupled.paired_clock(*args)
                require(record["domain"]==[domain] and not record["any_unknown"],"incomplete baseline")
                old=history["projection"][key][condition]["second" if field=="counter" else field]
                require(record["possible_equal"]==old["possible_equal"] and
                        record["guaranteed_equal"]==old["guaranteed_equal"] and
                        sorted(record["first_different"])==old["possible_first"],
                        "different fixed projection")
                group[field]=dict(first=record["first_different"],
                                  equal=endpoint(args,"equal"),different=endpoint(args,"different"))
    return dict(inputs=dict(clock=digest(clock),history=digest(history),nearby=digest(nearby)),
                results=results)


if __name__=="__main__":
    parser=ArgumentParser(description=__doc__)
    parser.add_argument("--check",type=Path)
    args=parser.parse_args()
    saved=json.dumps(calculate(*inputs()),sort_keys=True,indent=1)+"\n"
    if args.check:
        require(saved.encode()==args.check.read_bytes(),"different ordered timing results")
    else:
        print(saved,end="")
