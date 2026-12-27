"""Exact retiming tolerance for the recorded 50-request original input."""
from fractions import Fraction
import json
from pathlib import Path

from .trade_predicates import SECOND,domains,require,report,digest
from verification import clock_tolerance
from verification.random_event_fixture import word

HERE=Path(__file__).resolve().parents[1]/"evidence"
RADIUS=10


def table(clock,history,local,field):
    timing=clock["times"]["A"]
    all_options=[]
    for q,row,measured,previous in zip(timing["seconds"],history["fields"]["N"],local,
                                      history["options"],strict=True):
        n,h=row[3:5]
        require([x[0] for x in measured]==list(range(q-RADIUS,q+RADIUS+1)),"response range")
        require(all(item in measured for item in previous),"unbound earlier counter")
        labels={}
        for sec,counter,x in measured:
            require(0<=counter<2**32 and x==word(counter,0)&0x7fffffff,"projected draw")
            if sec==q:
                require((counter+1)&0xffffffff==row[8] and x==n*row[5]+row[6],"baseline draw")
            labels[sec]={"second":sec,"counter":counter,"remainder":x%n,"decision":x%n<h}[field]
        all_options.append(labels)
    return all_options


def bounds(args):
    r=clock_tolerance.tolerance(*args)
    require(r["domain"],"empty baseline origin")
    output={}
    for mode in ("ratio","shift","nonnegative_shift"):
        saved=output[mode]={}
        for side,limit in r[mode].items():
            require(limit["kind"] in ("different","nonnegative"),"unknown endpoint")
            x=limit["value"]
            test=clock_tolerance.classify(*args,x,kind=mode)
            require((test["kind"]=="equal")==limit["closed"],"changed endpoint inclusion")
            point={k:v for k,v in limit.items() if k!="witness"}
            w=limit["witness"]
            if w is not None:
                require(clock_tolerance.validate(*args,w),"witness")
                k=w["index"]
                point.update(probe=w["probe"],index=k,origin=w["origin"],offset=w["offsets"][k],
                             seconds=w["seconds"][k],complete=digest(w))
            saved[side]=point
    return output


def compute(clock,history,local):
    report(clock,history)
    timing=clock["times"]["A"]
    result={}
    for label,domain in domains(clock["times"]).items():
        tests=result[label]={}
        for field in ("second","counter","remainder","decision"):
            response=table(clock,history,local,field)
            args=(SECOND,domain,timing["windows"],timing["seconds"],response)
            tests[field]=bounds(args)
    return result


if __name__=="__main__":
    clock,history,saved=[json.loads((HERE/f"{k}.json").read_bytes()) for k in
                         ("clock-observations","trade-predicates","trade-tolerance")]
    results=compute(clock,history,saved["local"])
    require(results==saved["limits"],"changed extremes")
    for key,rows in results.items():
        for field,r in rows.items():
            low,high=[Fraction(r["ratio"][side]["value"]) for side in ("lower","upper")]
            print(key,field,low,high,float(low),float(high))
