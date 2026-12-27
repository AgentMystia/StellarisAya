"""Re-evaluate the combined product's new original-clock and actual gate observations."""
from argparse import ArgumentParser
import json

from patcher import ORIGINAL,angle_product
from verification import trade_arithmetic
from verification.clock_bounds import clock_bounds,replay_bounds
from verification.random_event_fixture import word
from . import paired_trade as trade,trade_predicates as prior,clock_report as clock
from .clock_report import require,digest,SECOND
from .paired_trade import HERE,coupled


TICKS=dict(first=None,ticks=3594,global_changes=0,ai_changes=0)
IMAGES=dict(A=ORIGINAL,C=ORIGINAL,M=angle_product.PRODUCT)


def inputs():
    return tuple(json.loads((HERE/(k+".json")).read_bytes()) for k in ("clock-observations","trade-predicates"))


def cover(times):
    """Choose enough known values for every retiming up to the measured gap plus two seconds."""
    a=times["A"]
    lo,hi=prior.domains(times)["conditional"]
    rows=[set(range(q-10,q+11)) for q in a["seconds"]]
    for k in "CM":
        windows=times[k]["windows"]
        bound=max(max(abs(x-u),abs(y-v)) for (x,y),(u,v) in zip(a["windows"],windows,strict=True))
        bound+=2*SECOND
        for r,(x,y) in zip(rows,windows,strict=True):
            first=(lo+max(0,x-bound))//SECOND
            last=(hi-1+y+bound)//SECOND
            r.update(range(first,last+1))
    return [sorted(r) for r in rows]


def labels(data,history):
    times=data["times"]
    result={k:[] for k in trade.FIELDS}
    for q,options,required,info,older in zip(times["A"]["seconds"],data["table"],cover(times),
                                     history["fields"]["N"],history["options"],strict=True):
        require([x[0] for x in options]==required and all(x in options for x in older),
                "wrong retiming support")
        row={k:{} for k in trade.FIELDS}
        n,h=info[3:5]
        for sec,count,draw in options:
            require(type(count) is int and 0<=count<2**32 and draw==word(count,0)&0x7fffffff,
                    "different local draw")
            if sec==q:
                require((count+1)&0xffffffff==info[8] and divmod(draw,n)==tuple(info[5:7]),
                        "different actual predicate")
            for name,value in zip(trade.FIELDS,(sec,count,draw%n,draw%n<h),strict=True):
                row[name][sec]=value
        for name,r in row.items():
            result[name].append(r)
    return result


def window(a,b,entry,native):
    require(entry["equal"] and entry["first"]=={} and entry["ticks"]==TICKS,"different annual trace")
    trace=[(*w,*other) for w,other in zip(a["windows"],b["windows"],strict=True)]
    given=[(*x,q) for x,q in zip(trace,a["seconds"],strict=True)]
    phase=clock_bounds(SECOND,trace)
    conditional=replay_bounds(SECOND,given)
    require(entry["phases"]==clock.summary(phase) and
            entry["conditional"]==clock.summary(conditional),"wrong phase result")
    result=dict(phases=entry["phases"],conditional=entry["conditional"])
    if native:
        l,r=a["start"]
        actual=result["measured"]=clock.summary(conditional,(l,r+1))
        require(r-l+1==entry["start_range_ns"] and actual["domain"]==entry["start_overlap_ns"]>0,
                "wrong overlap")
        for i,spans in conditional["possible_first"].items():
            for begin,end in spans:
                if max(l,begin)<min(r+1,end):
                    clock.verify_witness(given,max(l,begin),i)
        for begin,end in conditional["possible_equal"]:
            if max(l,begin)<min(r+1,end):
                clock.verify_witness(given,max(l,begin),None)
    return result


def replays(data,old):
    require(data["order"]==["C","M","MN","MO"] and data["period"]==SECOND
            and all(data[k]==old[k] for k in ("content","display","start","save","settings")),
            "wrong annual conditions")
    records,times=data["records"],data["times"]
    require(set(records)==set(times)==set(IMAGES) and records["A"]==old["records"]["A"]
            and times["A"]==old["times"]["A"],"different stock record")
    a=times["A"]
    for k,identity in IMAGES.items():
        tag="eq06bA" if k=="A" else "eq28b"+k
        require(records[k]==records["A"]|dict(tag=tag,image=identity),"different clock replay")
        t=times[k]
        require(t["seconds"]==a["seconds"] and t["ticks"]==a["ticks"] and len(t["windows"])==50
                and 0<len(t["start"])==2 and t["start"][0]<=t["start"][1],"request coverage")
        last=0
        for x,y in t["windows"]:
            require(last<=x<=y and y-x<SECOND,"unusable window")
            last=y
    require(len({t["sha256"] for t in times.values()})==3,"reused time bounds")
    require(set(data["matches"])=={"AC","AM","CM"},"pair coverage")
    return {k:window(times[k[0]],times[k[1]],v,k[0]=="A") for k,v in data["matches"].items()}


def compare(data,history):
    arithmetic=data["arithmetic"]
    existing=json.loads((HERE/"trade-arithmetic.json").read_bytes())
    require(arithmetic["proof"]==trade_arithmetic.proof()==existing["proof"] and
            arithmetic["regions"]==existing["regions"] and arithmetic["rows"]=={
                k:existing["rows"]["A"]|dict(identity=IMAGES[k]) for k in "AM"},"arithmetic receipt")
    require(set(data["predicates"])=={"N","O"},"tape coverage")
    observations={}
    for tape,previous in (("N","eq28bM"),("O","eq25s2310M")):
        row=data["predicates"][tape]
        left,right=row["stock"],row["product"]
        require(left==history["runs"]["A"+tape] and right["product"]==IMAGES["M"] and
                right["tag"]=="eq28pM"+tape and right["previous"]==previous,"predicate labels")
        require(row["mismatch"] is None and row["ticks"]==TICKS and row["first"]=={} and
                row["history_equal"] and right["matched"] and right["repeated"]==TICKS and
                right["history"]==right["previous_history"] and not right["first"] and
                all(left[k]==right[k] for k in ("raw","history","count","predicates","ticks","accepted")),
                "diplomatic response mismatch")
        if tape=="N":
            require(right["history"]==data["records"]["M"]["history"],"wrong replay")
        fields=history["fields"][tape]
        marker=fields[26]
        require(marker[0]==1028 and marker[3:5]==[3500,20] and
                marker[6:8]==([12,1] if tape=="N" else [799,0]),"prediction at 27")
        observations[tape]=dict(length=len(fields),accepted=right["accepted"],history=right["history"],
                                marker=marker[6:8],counter=right["count"])
    return observations


def project(times,table):
    a=times["A"]
    results={}
    for key in "CM":
        windows=times[key]["windows"]
        output=results[key]={}
        for condition,domain in prior.domains(times).items():
            group=output[condition]={}
            for name,options in table.items():
                args=(SECOND,domain,a["windows"],windows,a["seconds"],options)
                record=coupled.paired_clock(*args)
                require(record["domain"]==[domain] and not record["any_unknown"],"coverage gap")
                choices=[{x for x,v in r.items() if v==r[q]}
                         for q,r in zip(a["seconds"],options,strict=True)]
                check=prior.summary(domain,windows,choices)
                require(record["possible_equal"]==check["possible_equal"] and
                        record["guaranteed_equal"]==check["guaranteed_equal"] and
                        sorted(record["first_different"])==check["possible_first"],"projection mismatch")
                pair={v:trade.endpoint(args,v) for v in ("equal","different")}
                require(not any(x["unknown"] for x in pair.values()),"retiming support too small")
                group[name]=dict(original=check,**pair)
    return results


def audit(data):
    old,history=inputs()
    prior.report(old,history)
    times=replays(data,old)
    predicates=compare(data,history)
    table=labels(data,history)
    return dict(checked=digest(data),inputs=[digest(old),digest(history)],
                support=sum(map(len,data["table"])),observations=predicates,clocks=times,
                results=project(data["times"],table))


if __name__=="__main__":
    parser=ArgumentParser(description=__doc__)
    parser.add_argument("--check",action="store_true")
    args=parser.parse_args()
    result=audit(json.loads((HERE/"v28m-clock.json").read_bytes()))
    saved=json.dumps(result,indent=1,sort_keys=True)+"\n"
    if args.check:
        require(saved.encode()==(HERE/"v28m-clock-response.json").read_bytes(),"different response analysis")
    else:
        print(saved,end="")
