"""Reconstruct the clock bounds using only relative, integer timing records."""
from hashlib import sha256
import json
from pathlib import Path

from patcher import ORIGINAL,V23S,V24E
from verification.clock_bounds import clock_bounds,replay_bounds,witness

HERE=Path(__file__).resolve().parents[1]
KEYS={"A":ORIGINAL,"B":ORIGINAL,"E":V24E,"S":V23S}
PAIRS=("AB","AE","AS","BE","BS")
SECOND=10**9


def require(ok,name):
    if not ok:
        raise ValueError(name)


def digest(result):
    return sha256(json.dumps(result,ensure_ascii=False,sort_keys=True,separators=(",",":")).encode()).hexdigest()


def measure(intervals,limit=None):
    if limit is None:
        return sum(b-a for a,b in intervals)
    lo,end=limit
    return sum(max(0,min(b,end)-max(lo,a)) for a,b in intervals)


def summary(part,limit=None):
    by=lambda groups: [i for i,v in groups.items() if measure(v,limit)]
    first=by(part["possible_first"])
    mandatory=by(part["guaranteed_first"])
    n=measure(part["domain"],limit)
    can=measure(part["possible_equal"],limit)
    must=measure(part["guaranteed_equal"],limit)
    deadlines=[i for i,v in part["forced_by"].items() if n and measure(v,limit)==n]
    return dict(domain=n,can_stay_equal=can,must_stay_equal=must,can_diverge=n-must,
                must_diverge=n-can,earliest_possible=min(first,default=None),
                earliest_necessary=min(mandatory,default=None),first_deadline=min(deadlines,default=None),
                intervals=digest(part))


def verify_witness(trace,t,i):
    offsets=witness(SECOND,trace,t,conditioned=True,first=i)
    require(offsets is not None,"missing witness")
    a,b=offsets
    require(sorted(a)==a and sorted(b)==b,"time reversal")
    first=None
    for j,(x,y,row) in enumerate(zip(a,b,trace,strict=True)):
        l,h,p,q,value=row
        require(l<=x<=h and p<=y<=q and (x+t)//SECOND==value,"witness outside measurement")
        if (y+t)//SECOND!=value and first is None:
            first=j
    require(first==i,"witness diverges at a different request")


def report(raw):
    require(raw["order"]=="ABES" and raw["period"]==SECOND and
            set(raw["matches"])==set(PAIRS),"trials")
    require(raw["source"]["source"]=="eq06bA" and raw["source"]["calls"]==50 and
            not raw["source"].get("shuffle_calls"),"different observations")
    require(len(raw["content"]["enabled"])==29 and not raw["content"]["disabled"] and
            len(raw["content"]["unknown"])==4,"different content")
    times=raw["times"]
    require(set(times)==set(KEYS)==set(raw["records"]),"process coverage")
    for key,identity in KEYS.items():
        t=times[key]
        record=raw["records"][key]
        require(record["image"]==identity and record["tag"]=="eq06b"+key,"process identity")
        require((record["date"],record["counter"],record["controllers"])==("2311.03.25",670338590,68),
                "annual outcome")
        require(len(t["seconds"])==len(t["windows"])==len(t["ticks"])==50 and
                t["seconds"]==times["A"]["seconds"] and t["ticks"]==times["A"]["ticks"] and
                t["ticks"]==sorted(t["ticks"]) and t["ticks"][26]==1028,"request mismatch")
        previous=0
        for x,y in t["windows"]:
            require(previous<=x<=y,"window order")
            previous=y
    require(len({q["sha256"] for q in times.values()})==4,"reused timestamps")
    output={}
    for name in PAIRS:
        entry=raw["matches"][name]
        left,right=name
        a,b=times[left],times[right]
        require(entry["equal"] and raw["records"][left]["history"]==raw["records"][right]["history"]
                and entry["ticks"]==dict(ticks=3594,global_changes=0,ai_changes=0,first=None),
                "unequal histories")
        deltas=[(*x,*y) for x,y in zip(a["windows"],b["windows"],strict=True)]
        trace=[(*r,q) for r,q in zip(deltas,a["seconds"],strict=True)]
        phases=clock_bounds(SECOND,deltas)
        replay=replay_bounds(SECOND,trace)
        require(entry["phases"]==summary(phases) and entry["conditional"]==summary(replay),
                "different interval calculation")
        point=output[name]=dict(phases=summary(phases),conditional=summary(replay))
        if left=="A":
            lo,hi=a["start"]
            measured=point["measured"]=summary(replay,(lo,hi+1))
            require(hi-lo+1==entry["start_range_ns"] and measured["domain"]==
                    entry["start_overlap_ns"]>0,"inconsistent measured start")
            for i,intervals in replay["possible_first"].items():
                for l,r in intervals:
                    if max(lo,l)<min(hi+1,r):
                        verify_witness(trace,max(lo,l),i)
            for l,r in replay["possible_equal"]:
                if max(lo,l)<min(hi+1,r):
                    verify_witness(trace,max(lo,l),None)
    return output


if __name__=="__main__":
    result=report(json.loads((HERE/"evidence/clock-observations.json").read_bytes()))
    for key,row in result.items():
        for label,s in row.items():
            print(key,label,s["domain"],s["can_stay_equal"],s["must_stay_equal"],
                  s["earliest_possible"],s["earliest_necessary"],s["first_deadline"])
