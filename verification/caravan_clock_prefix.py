"""An independent reference with the task pool open. Do not infer missing gate inputs."""
import json
from struct import iter_unpack
from .annual_counter_path import Read
from .annual_counter_report import describe
from .caravan_history import (HEADER,LIVE,EVIDENCE,ORIGINAL,OUTPUT,branch,digest,eligible,load,
                              recorded,require,sha)
from .trade_decision import calculate


QUEUED="wall25ten"
PROBES={"O":"eq12pAO","N":"eq12pAN"}


def read_ticks(folder,opening,workers):
    """Read precisely year 1, keeping each controller word, order and unattached ID."""
    raw=bytearray()
    rows=[]
    payloads=[]
    with (folder/"home/ticks.bin").open("rb") as stream:
        for step in range(3600-opening["tick"]):
            header=stream.read(HEADER.size)
            d,t,seed,c,ai,w,n,k=HEADER.unpack(header)
            require((d,t)==divmod(10*opening["day"]+opening["tick"]+step,10) and
                    seed==opening["seed"] and (step or c==opening["count"]) and
                    (ai,w)==(1,workers),"different calendar or mode")
            body=stream.read(n*32+k*4)
            require(n and len(body)==n*32+k*4,"truncated body")
            if not step:
                keys=("count","seed","week","month","year","sync_count","sync_seed")
                expected={str(cid):dict(zip(keys,r,strict=True))
                          for cid,*r in iter_unpack("<8I",body[:n*32])}
                require(len(expected)==n and opening["ai"]==expected and
                        opening["untracked_countries"]==[x for x, in iter_unpack("<I",body[n*32:])],
                        "wrong opening controllers")
            raw+=header+body
            rows.append(Read(d,t,c,True))
            payloads.append((n,k,body))
    return dict(sync=rows,controllers=payloads,tick_prefix=sha(raw))


def read_requests(folder):
    home=folder/"home"
    log=(home/"foreign.tsv").read_bytes()
    seconds=(home/"seconds.bin").read_bytes()
    actual=[x for x, in iter_unpack("<q",seconds)]
    all_rows=[]
    shuffle=[]
    last=0
    for line in log.splitlines():
        step,kind,*other=line.split()
        require(last<=int(step),"clock index")
        last=int(step)
        if kind==b"shuffle":
            require(not other,"expected the older marker without a returned value")
            shuffle.append(last)
        else:
            a,b=other
            all_rows.append(tuple(map(int,(step,kind,a,b))))
    require([x[1] for x in all_rows]==actual and (not shuffle or shuffle[0]>3594),
            "mismatched seconds or early shuffle")
    requests=[row for row in all_rows if row[0]<=3594]
    return dict(requests=requests,seconds=sha(seconds),log=sha(log),first_shuffle=shuffle[0] if shuffle else None,
                missing_shuffle_values=len(shuffle))


def key(request):
    step,_,a,b=request
    return step,a,b


def decision(request,condition):
    return calculate(*request[1:],*condition)


def observe(source,gate_entry):
    """Bind observed fields to the same stock tape. Leave the queued gate unobserved."""
    folder=LIVE/gate_entry["tag"]
    payload=(folder/"home/predicates.tsv").read_bytes()
    require(sha(payload)==gate_entry["raw"] and gate_entry["ticks"]==source["tick_prefix"] and
            source["seconds"]==sha((folder/"home/seconds.bin").read_bytes()) and
            source["log"]==sha((folder/"home/foreign.tsv").read_bytes()),"not the same input")
    fields=[]
    for req,line in zip(source["requests"],payload.splitlines(),strict=True):
        step,a,b,modulus,threshold,q,r,passed,after,stream=map(int,line.split())
        require((step,a,b)==key(req),"out-of-order parameters")
        result=decision(req,(modulus,threshold))
        require((q,r,passed,after,stream)==(result["draw"]//modulus,result["remainder"],
                                            int(result["passed"]),result["next_count"],0),
                "unmatched gate")
        fields.append((modulus,threshold))
    return fields


def private(data,step):
    n,_,body=data["controllers"][step]
    entries={row[0]:row[1:] for row in iter_unpack("<8I",body[:32*n])}
    require(len(entries)==n,"duplicate controller")
    return entries


def first_difference(left,right):
    index=next(i for i,(x,y) in enumerate(zip(left["controllers"],right["controllers"],strict=True))
               if x!=y)
    first=next(i for i,(x,y) in enumerate(zip(left["sync"],right["sync"],strict=True))
               if x.count!=y.count)
    changed=next(i for i,(x,y) in enumerate(zip(left["requests"],right["requests"])) if key(x)!=key(y))
    require(0<index<first and key(left["requests"][changed])!=key(right["requests"][changed]),
            "not a witness")
    x,y=private(left,index),private(right,index)
    require(set(x)==set(y),"changed controller set")
    country,=(k for k in x if x[k]!=y[k])
    require(x[country][1:]==y[country][1:],"multiple changed fields")
    n,k,body=left["controllers"][index]
    j,m,other=right["controllers"][index]
    loc,=(a+4 for a in range(0,n*32,32) if int.from_bytes(body[a:a+4],"little")==country)
    require((n,k)==(j,m) and body[:loc]+body[loc+4:]==other[:loc]+other[loc+4:],"additional change")
    request,=(i for i,v in enumerate(left["requests"]) if v[0]==index)
    require(request<changed and left["requests"][request][2]==country and
            [i for i,v in enumerate(right["requests"]) if v[0]==index]==[request],"ambiguous step")
    pos=left["sync"][index]
    gp=left["sync"][first]
    return dict(index=index,day=pos.day,tick=pos.tick,global_count=pos.count,source=country,
                before=private(left,index-1)[country][0],after=[x[country][0],y[country][0]],
                request=request+1,changed_request=changed+1,
                different_keys=[key(s["requests"][changed]) for s in (left,right)],
                first_global=[first,gp.day,gp.tick,gp.count,right["sync"][first].count])


def report():
    census=load(OUTPUT)
    source=load(EVIDENCE/"v28m-clock.json")
    start=load(LIVE/"eq25dA/year00.json")
    require(digest(source)==census["clock"] and digest(start)==source["start"],"changed reference")
    raw={}
    conditions={}
    result=dict(history=digest(census),cohort={})
    for label in ("Q","N","O"):
        tag=QUEUED if label=="Q" else census["inputs"]["groups"][label]["source"]
        lab=LIVE/tag
        workers=int(label=="Q")
        ident=load(lab/"identity.json")
        require(eligible(lab,start,ORIGINAL,source["save"]) and tag in census["original"] and
                ident["observer"]=="clock" and ident["lab_layout"]=="0x555555554000" and
                ident["tick_trace"] and "lab_trade" not in ident and bool(ident.get("lab_queue"))==bool(workers),
                "unexpected recording")
        data=raw[label]=read_ticks(lab,start,workers)|read_requests(lab)
        if label!="Q":
            stock=source["predicates"][label]["stock"]
            require(stock["tag"]==PROBES[label],"unregistered gate")
            conditions[label]=observe(data,stock)
        events=branch(lab)
        require(census["panel"][tag]["events"]==events,"different arrival evidence")
        result["cohort"][label]=dict(tag=tag,workers=workers,events=events,
                                     calls=len(data["requests"]),delay_ms=ident.get("observer_delay_ms"),
                                     **{k:data[k] for k in ("log","seconds","first_shuffle","tick_prefix",
                                                           "missing_shuffle_values")})
    q=raw["Q"]
    n,o=[first_difference(q,raw[k]) for k in ("N","O")]
    require(n==o,"different early witnesses")
    result["first"]=n
    end=n["request"]
    require(conditions["N"][:end]==conditions["O"][:end],"different early gate parameters")
    expected=conditions["N"][:end]
    for k,s in raw.items():
        tests=[decision(x,y) for x,y in zip(s["requests"][:end],expected,strict=True)]
        req=s["requests"][end-1]
        result["cohort"][k].update(request=req,observed_in_stock_replay=PROBES.get(k),
                                   fields=expected[-1],outcome=tests[-1],
                                   passed=[i+1 for i,r in enumerate(tests) if r["passed"]])
    result["sensitivity"]=[dict(fields=fields,**decision(q["requests"][end-1],fields))
                           for fields in sorted(set(expected))]
    result["default_comparison"]={}
    for tag in ("eq25dA","eq25dM"):
        stream=recorded(LIVE/tag/"year01.trace",start)[0]
        full=describe({"Q":q["sync"],tag:stream},start)
        result["default_comparison"][tag]=dict(first_incompatible=full["first_incompatible_prefix_through_day"],
                                                lower=full["minimum_peak_drop"])
    return result


if __name__=="__main__":
    print(json.dumps(report(),sort_keys=True,indent=1))
