"""Recompute whole-window decision projections with only relative timestamps."""
import json
from pathlib import Path

from .clock_report import SECOND, digest, measure, report as clock_report, require, KEYS
from verification import time_projection as tp
from verification.clock_bounds import replay_bounds
from verification.random_event_fixture import word

HERE=Path(__file__).resolve().parents[1]


def domains(times):
    a=times["A"]
    rows=[(*w,*w,s) for w,s in zip(a["windows"],a["seconds"],strict=True)]
    only,=replay_bounds(SECOND,rows)["domain"]
    l,h=a["start"]
    require(only[0]<=l<=h<only[1],"original phase not admissible")
    return dict(conditional=only,measured=[l,h+1])


def choices(times):
    result=[set() for _ in times["A"]["seconds"]]
    for trial in times.values():
        rows=tp.table(SECOND,domains(times)["conditional"],trial["windows"])
        for row,possible in zip(result,rows,strict=True):
            row.update(possible)
    return [sorted(row) for row in result]


def summary(domain,windows,allowed):
    r=tp.classify(SECOND,domain,windows,allowed)
    first=r["possible_first"]
    joined=r["possible_equal"]
    proof=[]
    for k,parts in list(first.items())+[(None,joined)]:
        for lo,hi in parts:
            for t in sorted({lo,hi-1}):
                witness=tp.realize(SECOND,t,windows,allowed,k)
                require(witness is not None,"missing elapsed times")
                difference=next((i for i,(u,ok) in enumerate(zip(witness,allowed,strict=True))
                                 if (u+t)//SECOND not in ok),None)
                require(difference==k,"wrong first decision")
                proof.append((k,t,witness))
    return dict(origin=list(domain),possible_first=sorted(first),guaranteed_first=sorted(r["guaranteed_first"]),
                possible_equal=joined,guaranteed_equal=r["guaranteed_equal"],
                latest_required=None if joined else max(first),
                witnesses=len(proof),offsets=digest(proof),partition=digest(r),cells=r["cells"])


def project(clock,fields,table):
    times=clock["times"]
    require(len(table)==len(fields)==len(times["A"]["seconds"]),"request count")
    masks={name:[] for name in ("second","remainder","decision")}
    for q,tick,row,options,scope in zip(times["A"]["seconds"],times["A"]["ticks"],fields,
                                         table,choices(times),strict=True):
        require(row[0]==tick and len(row)==10,"different tick")
        _,a,b,n,h,quotient,remainder,passed,after,stream=row
        require(a!=b and 0<n<2**31 and h in (20,100) and not stream and
                0<=remainder<n and passed==int(remainder<h),"wrong recorded predicate")
        require([x[0] for x in options]==scope,"unmeasured second")
        for value,counter,draw in options:
            require(draw==word(counter,0)&0x7fffffff,"draw")
            if value==q:
                require((counter+1)&0xffffffff==after and divmod(draw,n)==(quotient,remainder),
                        "changed local state")
        masks["second"].append({q})
        masks["remainder"].append({x for x,c,y in options if y%n==remainder})
        masks["decision"].append({x for x,c,y in options if (y%n<h)==bool(passed)})
    result={}
    for key in ("A","B","E","S"):
        entry=result[key]={}
        windows=times[key]["windows"]
        for label,domain in domains(times).items():
            reports=entry[label]={k:summary(domain,windows,m) for k,m in masks.items()}
            seconds=reports["second"]
            if key!="A":
                previous=clock["matches"]["A"+key][label] if label=="conditional" else None
                if previous:
                    require((measure(seconds["possible_equal"]),seconds["latest_required"])==
                            (previous["can_stay_equal"],previous["first_deadline"]),"clock projection")
            n,h=fields[26][3:5]
            marker=tp.table(SECOND,domain,windows)[26]
            reports["marker"]=[[s-times["A"]["seconds"][26],y%n,int(y%n<h)]
                               for s,_,y in table[26] if s in marker]
            # For the original, the independent per-request time bounds may
            # allow other instants than the ones yielding the measured tape.
    return result


def report(clock,experiment):
    clock_report(clock)
    records=experiment["runs"]
    require(experiment["order"]==["AN","EN","EO","AO"],"order")
    require(experiment["products"]=={k:KEYS[k] for k in "AES"} and
            experiment["content"]==clock["content"] and experiment["sources"]["N"]["seconds"]==
            clock["source"]["seconds"],"input identity")
    for kind,n in (("O",53),("N",50)):
        series=experiment["fields"][kind]
        require(len(series)==n==experiment["sources"][kind]["calls"],"trace length")
        previous=0
        for tick,a,b,divisor,threshold,q,r,passed,after,stream in series:
            require(previous<=tick<3594 and a!=b and 0<divisor<2**31 and threshold in (20,100)
                    and 0<=after<2**32 and stream==0,"invalid record")
            draw=word((after-1)&0xffffffff,stream)&0x7fffffff
            require((q,r)==divmod(draw,divisor) and int(r<threshold)==passed,"integer decision")
            previous=tick
    for code in ("AN","EN","EO","AO"):
        row=records[code]
        require(row["tag"]=="eq12p"+code and row["product"]==KEYS[code[0]] and
                row["history"]==row["previous_history"] and row["first"]=={} and
                row["accepted"]==sum(x[7] for x in experiment["fields"][code[1]]),
                "trial observations")
        require(row["matched"] and row["repeated"]==dict(first=None,ticks=3594,global_changes=0,
                                                         ai_changes=0),"different history")
        require(row["predicates"]==digest(experiment["fields"][code[1]]),"record identity")
    for k in ("O","N"):
        a,b=records["A"+k],records["E"+k]
        require(all(a[name]==b[name] for name in ("raw","history","ticks","count","predicates")),
                "different original and candidate records")
    left,right=experiment["fields"]["O"],experiment["fields"]["N"]
    n=next((i for i,(a,b) in enumerate(zip(left,right)) if a[:3]!=b[:3]),min(len(left),len(right)))
    compare=lambda a,b:[i for i in range(n) if left[i][a:b]!=right[i][a:b]]
    require(experiment["comparison"]==dict(common_requests=n,inputs=compare(3,5),remainders=compare(6,7),
                                           outcomes=compare(7,8)),"paired sequence")
    result=project(clock,experiment["fields"]["N"],experiment["options"])
    require(result==experiment["projection"],"different projected outcomes")
    return result


if __name__=="__main__":
    clock=json.loads((HERE/"evidence/clock-observations.json").read_bytes())
    data=json.loads((HERE/"evidence/trade-predicates.json").read_bytes())
    for label,r in report(clock,data).items():
        for key,v in r.items():
            decision=v["decision"]
            bound=decision["latest_required"]
            print(label,key,v["marker"],[i+1 for i in decision["possible_first"]],
                  None if bound is None else bound+1)
