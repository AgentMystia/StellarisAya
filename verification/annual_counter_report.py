"""Offline positive and negative controls for a common annual counter path."""
from argparse import ArgumentParser
from bisect import bisect_left
from hashlib import sha256
import json
from pathlib import Path
from struct import Struct

from benchmarks.guarded_years import G,M,J,VISIBLE,summarize
from patcher import ORIGINAL
from .annual_counter_path import Read,Model,require


ROOT=Path(__file__).resolve().parents[1]
LIVE=ROOT.parent/"build/static-recompile/live"
EVIDENCE=ROOT/"evidence"
FIXED=("2200.01.01","2274.03.07","2310.03.25","2320.03.25")
HEADER=Struct("<iIIIBBHH")
KIND=("day","tick","counter")


def sha(data):
    return sha256(data).hexdigest()


def digest(data):
    return sha(json.dumps(data,ensure_ascii=False,sort_keys=True,separators=(",",":")).encode())


def fingerprint(data):
    return sha(json.dumps(data,sort_keys=True).encode())


def load(path):
    return json.loads(path.read_bytes())


def anchors(data,start,entry):
    """Bind every timestamp and the entire recorded controller payload."""
    require(sha(data)==entry["ticks_sha256"],"different synchronous stream")
    rows=[]
    cursor=controllers=others=0
    for i in range(3600-start["tick"]):
        require(cursor+HEADER.size<=len(data),"truncated tick header")
        d,t,seed,c,ai,workers,n,k=HEADER.unpack_from(data,cursor)
        require((d,t)==divmod(start["day"]*10+start["tick"]+i,10) and
                seed==start["seed"] and ai==1 and workers==0 and n>0 and
                (i or c==start["count"]),"synchronous phase")
        rows.append(Read(d,t,c,True))
        cursor+=HEADER.size+32*n+4*k
        controllers+=n
        others+=k
    require(cursor==len(data) and controllers==entry["controller_records"] and
            others==entry["unattached_ids"],"truncated payload or wrong coverage")
    return tuple(rows)


def recorded(path,start):
    raw=path.read_bytes()
    rows=[]
    for line in raw.splitlines():
        d,t,seed,c=map(int,line.split())
        require(seed==start["seed"] and start["day"]<=d<=start["day"]+360 and 0<=t<10 and
                0<=c<1<<32 and (not rows or rows[-1].day<=d),"invalid annual sample")
        rows.append(Read(d,t,c))
    require(rows,"missing trace rows")
    meta=dict(sha256=sha(raw),rows=len(rows),days=len({r.day for r in rows}),
              retreats=sum(a.count>b.count for a,b in zip(rows,rows[1:])),
              tick_retreats=sum((a.day,a.tick)>(b.day,b.tick) for a,b in zip(rows,rows[1:])))
    return tuple(rows),meta


def read_run(folder,mode,image,save,date,seen):
    require(folder.parent==LIVE and folder.name.startswith("eq"),"unexpected record")
    for name in ("identity.json","year00.json","year01.json","year01.trace","complete.json"):
        file=folder/name
        require(file.resolve().is_relative_to(LIVE.resolve()),"outside isolated logs")
        stat=file.stat()
        item=(stat.st_dev,stat.st_ino)
        require(item not in seen,"reused launch evidence")
        seen.add(item)
    ident=load(folder/"identity.json")
    ticked=mode=="serialai"
    expected=["-loadrandomseed"]+([] if mode=="sim" else ["-threads=1"])
    require((ident["image"],ident["save"],ident["date"])==(image,save,date) and
            ident["arguments"]==expected and ident["tick_trace"] is ticked and
            ident["observer"]==("clock" if ticked and date=="2310.03.25" else None),
            "launch identity")
    if ticked:
        require(ident["observer_delay_ms"]==125 and ident["lab_layout"]=="0x555555554000","fixed layout")
    for k in (0,1):
        require(load(folder/f"options{k:02d}.json")==dict(ai=1,workers=int(mode=="sim")),"annual switches")
    start,end=[load(folder/f"year{k:02d}.json") for k in (0,1)]
    summary={k:end[k] for k in ("day","date","tick","run_active","target_day","count","seed")}
    require(start["date"]==date and end["day"]==start["day"]+360 and end["tick"]==0 and
            end["seed"]==start["seed"] and not start["run_active"] and not end["run_active"] and
            load(folder/"complete.json")==dict(mode=mode,final=summary|dict(ai=None)),"incomplete run")
    rows,meta=recorded(folder/"year01.trace",start)
    return start,end,rows,meta


def day_bounds(left,right,day):
    """No assumptions on within-call order. Four observed rows per side."""
    days=[[r.day for r in block] for block in (left,right)]
    gaps=[]
    usable=0
    for boundary in range(day+1,day+360):
        k=[bisect_left(stamps,boundary) for stamps in days]
        if any(i<2 or i+1>=len(x) for i,x in zip(k,(left,right))):
            continue
        (a,b),(c,d)=[(x[i-2].count,x[i+1].count) for i,x in zip(k,(left,right))]
        usable+=1
        if max(a-d,c-b)>0:
            gaps.append((boundary,max(a-d,c-b)))
    return dict(usable=usable,separate=len(gaps),first=gaps[0] if gaps else None,
                largest=max((gap for _,gap in gaps),default=0))


def describe(streams,start,*,full=False):
    first=12*start["day"]+start["tick"]
    last=12*(start["day"]+360)
    names=tuple(streams)
    model=Model(streams.values(),first,last)
    result=model.solve()
    out=dict(streams=list(names),rows=len(model.rows),max_observed_drop=model.internal,
             minimum_peak_drop=result.drop,placements=digest(result.positions))
    if len(streams)==2:
        day=day_bounds(*streams.values(),start["day"])
        require(result.drop>=day["largest"],"missed earlier day certificate")
        out["day_only"]=day
    if result.lower:
        chain=[]
        for event in result.lower.chain:
            i,field=divmod(event,3)
            source,line=model.source[i]
            r=model.rows[i]
            chain.append([names[source],line,KIND[field],(r.day,r.tick,r.count)[field]])
        out["lower"]=dict(reason=result.lower.reason,nodes=len(chain),sha256=digest(chain),
                          chain=chain if full or len(chain)<=16 else None)
        # Keep the same end bound even when examining an early prefix.
        # Cutting the clock horizon with the file would turn a late read
        # within the last retained call into a spurious contradiction.
        lo,hi=start["day"]-1,start["day"]+360
        while hi>lo+1:
            mid=(lo+hi)//2
            prefix=[[r for r in s if r.day<=mid] for s in streams.values()]
            if not all(prefix) or Model(prefix,first,last)._try(0):
                lo=mid
            else:
                hi=mid
        out["first_incompatible_prefix_through_day"]=hi
    return out


def envelopes(streams,start,end,sync=None):
    """Bounds for new observations, keeping historical endpoint counts exact."""
    first=12*start["day"]+start["tick"]
    last=12*end["day"]+end["tick"]
    model=Model(streams.values(),first,last)
    if not model._try(0):
        return dict(reason="positive drop required")
    if any(not start["count"]<=r.count<=end["count"] for r in model.rows):
        return dict(reason="no monotone endpoint extension")
    low,high=model.monotone_envelopes(start["count"],end["count"])
    spans=[(a.day,a.tick,a.count,b.count) for a,b in zip(low,high,strict=True)]
    gaps=[v[3]-v[2] for v in spans]
    require(len(spans)==3599-start["tick"],"missing opportunity")
    out=dict(streams=list(streams),checks=len(spans),fixed=sum(not x for x in gaps),open=sum(x>0 for x in gaps),
             first_open=next((v for v in spans if v[2]!=v[3]),None),
             widest=spans[gaps.index(max(gaps))],max_width=max(gaps),intervals=digest(spans))
    if sync is not None:
        require(len(sync)==len(spans)+1 and sync[0].count==start["count"],"missing initial anchor")
        require(all((d,t)==(r.day,r.tick) and a<=r.count<=b
                    for (d,t,a,b),r in zip(spans,sync[1:],strict=True)),"observation outside envelope")
        out["actual_inside_including_initial"]=len(sync)
    return out


def saved_read(date,record,seed):
    y,m,d=map(int,date.removeprefix("autosave_").split("."))
    require(1<=m<=12 and 1<=d<=30 and record["seed"]==seed,"bad save anchor")
    return Read(360*y+30*(m-1)+d-1,record["tick"],record["count"],True)


def annual(cohort,code,seen,full):
    """Do not substitute parent-version runs for a missing product trial."""
    name=cohort.version+"-"+code
    trial=load(ROOT/"benchmarks"/(name+".json"))
    branches=load(EVIDENCE/(name+"-forks.json"))
    mode={"y":"serialtime","m":"sim"}[code[0]]
    require(trial["summary"]==summarize(trial,cohort=cohort) and
            branches["screen"]==digest(trial) and trial["mode"]==mode and
            branches["code"]==code and trial["products"]==cohort.products and
            branches["order"]==list(cohort.order),"annual identity or screening gate")
    require(branches["day_step"]["tick"]=="0xb996f0" and branches["day_step"]["reset"]=="0xb998b3" and
            branches["day_step"]["date"]=="0xb998cf","clock publication")
    archives=branches["archives"]
    rows={s["label"]:s for s in trial["runs"]}
    history={k:digest({field:row[field] for field in VISIBLE}) for k,row in rows.items()}
    require(all(label in branches["groups"][value] for label,value in history.items()),"joint observation")
    pairings=[("A1","A2")]
    if cohort==J:
        pairings.extend([("A1","J1"),("A2","J2"),("J1","J2"),("A1","J1","J2","A2")])
    if cohort==G and code=="m2200":
        pairings.append(("A1","R2"))
    if cohort==G and code=="m2310":
        pairings.append(("R2","A2"))
    participants=sorted({k for keys in pairings for k in keys})
    meta={}
    streams={}
    for k in participants:
        row=rows[k]
        start,end,stream,record=read_run(LIVE/row["tag"],mode,row["image"],trial["save"],trial["date"],seen)
        require(digest(start)==trial["start"] and fingerprint(end)==row["end"]["paused_sha256"] and
                record==branches["profiles"][k],"trace or checkpoint mismatch")
        streams[k]=stream
        meta[k]=dict(tag=row["tag"],profile=record,history=history[k])
    pairs={}
    for keys in pairings:
        result=describe({k:streams[k] for k in keys},start,full=full)
        result["identical_history"]=len({history[k] for k in keys})==1
        if len(keys)==2:
            a,b=keys
            prior=branches["separation"]
            edge=a+"/"+b if a+"/"+b in prior["by_pair"] else b+"/"+a
            if not prior["insufficient"]:
                old=prior["by_pair"][edge]
                require(result["day_only"]["first"]==((old["day"],old["gap"]) if old else None),
                        "old day gate")
            result["different_parts"]=[field for field in VISIBLE if rows[a][field]!=rows[b][field]]
            result["same_saved_counter_different_state"]=[
                date for date,archive in archives.items() if archive["position"][a]==archive["position"][b]
                and archive["entries"][a]["gamestate"]!=archive["entries"][b]["gamestate"]]
        pairs["/".join(keys)]=result
    out=dict(mode=mode,screen=branches["screen"],sampler=branches["sampler"],profiles=meta,pairs=pairs)
    if cohort==J and len({history[k] for k in participants})==1:
        out["without_saved_points"]=envelopes(streams,start,end)
        saved=[]
        for date,group in archives.items():
            require(all(group["position"][k]==group["position"]["A1"] and
                        group["entries"][k]==group["entries"]["A1"] for k in participants),
                    "same visible history but different archive")
            if date.startswith("autosave_"):
                saved.append(saved_read(date,group["position"]["A1"],start["seed"]))
        require(len(saved)==2,"expected both automatic archives")
        out["with_saved_points"]=envelopes(streams|{"saves":sorted(saved,key=lambda r:r.day)},start,end)
    return out


def control(seen,full):
    trial=load(EVIDENCE/"v29cb-control.json")
    require(set(trial["J"])==set(FIXED) and
            {r["image"] for r in trial["dlc"]["images"]}=={ORIGINAL,J.identity},"product coverage")
    out={}
    for date in FIXED:
        entry=trial["J"][date]
        a,j=entry["runs"]
        require(entry["same_history"] and entry["pairs"][0]["observations_equal"] and
                a["tag"]=="eq03s"+date[:4]+"A" and j==a|dict(tag="eq30s"+date[:4]+"J",role="C") and
                entry["images"]=={ORIGINAL:"B",J.identity:"C"},"existing fixed gate")
        meta={}
        streams={}
        frozen=None
        for role,row,image in (("A",a,ORIGINAL),("J",j,J.identity)):
            folder=LIVE/row["tag"]
            start,end,streams[role],meta[role]=read_run(folder,"serialai",image,entry["save"],date,seen)
            require(fingerprint(start)==entry["start_sha256"] and fingerprint(end)==row["paused"] and
                    all(start[k]==v for k,v in entry["start"].items()),"fixed endpoints")
            source=folder/"home/ticks.bin"
            stat=source.stat()
            require((stat.st_dev,stat.st_ino) not in seen,"shared synchronous trace")
            seen.add((stat.st_dev,stat.st_ino))
            binary=source.read_bytes()
            exact=anchors(binary,start,row)
            require(frozen is None or frozen==binary,"different controller history")
            frozen=binary
            if date=="2310.03.25":
                tape=entry["trade_input"]
                require(tape["calls"]==53 and sha((folder/"home/seconds.bin").read_bytes())==tape["seconds"]
                        and sha((folder/"home/foreign.tsv").read_bytes())==tape["log"],"trade inputs")
        result=describe(streams|{"sync":exact},start,full=full)
        out[date]=dict(profiles=meta,save=entry["save"],ticks=len(exact),controllers=a["controller_records"],
                       ticks_sha256=sha(frozen),joint=result,
                       asynchronous_only=envelopes(streams,start,end,exact if result["minimum_peak_drop"]==0 else None))
    require(sum(entry["ticks"] for entry in out.values())==14382 and
            sum(entry["controllers"] for entry in out.values())==932070,"wrong coverage")
    return out


def report(section="all",*,full=False):
    seen=set()
    out=dict(product=J.identity,original=ORIGINAL,clock_slots=12)
    if section in ("fixed","all"):
        out["fixed"]=control(seen,full)
    if section in ("serial","all"):
        out["serial"]=annual(J,"y2307",seen,full)
    if section in ("workers","all"):
        out["worker_controls"]={
            cohort.version+"-"+date:annual(cohort,"m"+date,seen,full)
            for cohort,dates in ((G,("2200","2274","2310","2320")),(M,("2200","2274","2310")))
            for date in dates}
        out["v29cb_default_years_in_this_batch"]=[]
    return out


if __name__=="__main__":
    parser=ArgumentParser(description=__doc__)
    parser.add_argument("--section",choices=("fixed","serial","workers","all"),default="all")
    parser.add_argument("--full-chain",action="store_true")
    parser.add_argument("--new-default",choices=[d[:4] for d in FIXED])
    args=parser.parse_args()
    if args.new_default:
        result=annual(J,"m"+args.new_default,set(),args.full_chain)
    else:
        result=report(args.section,full=args.full_chain)
    print(json.dumps(result,ensure_ascii=False,sort_keys=True,indent=1))
