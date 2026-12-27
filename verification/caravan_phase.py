"""Pair the two registered, stopped 150 + 30 day diagnostics; never launch a game."""
import json
from zipfile import ZipFile

from .annual_counter_report import describe, recorded, sha
from .caravan_history import (LIVE, M, ORIGINAL, OUTPUT, ROOT, SUFFIX, branch, digest, field,
                              load, local_probe, require, snapshot)


PLAN=ROOT/"benchmarks/caravan-phase-plan.zh-CN.md"
TAGS={"carA1":ORIGINAL,"carM1":M.products["M"]}
DATES=("2310.03.25","2310.08.25","2310.09.25")
DAYS=(831684,831834,831864)


def member(folder,label,part):
    path,=(folder/SUFFIX).glob("*/"+label+".sav")
    require(path.resolve().is_relative_to(LIVE.resolve()),"outside isolated saves")
    with ZipFile(path) as z:
        return z.read(part)


def phase(tag):
    require(tag in TAGS,"unregistered run")
    folder=LIVE/tag
    identity=load(folder/"identity.json")
    require(identity["image"]==TAGS[tag] and
            not any(k in identity for k in ("lab_trade","lab_capture","lab_queue","lab_layout")),
            "unregistered product or clock")
    probe=local_probe(tag)
    baseline=load(OUTPUT)
    start=snapshot(folder,DATES[0],identity["save"])
    require(start==baseline["opening"],"different starting order")
    saved=probe["states"]
    points=[load(folder/f"year{i:02d}.json") for i in range(3)]
    require([p["day"] for p in points]==list(DAYS) and
            len({p["seed"] for p in points})==1,"wrong calendar")
    intervals=[]
    trace=[]
    for i in (1,2):
        item=saved[DATES[i]]
        point=points[i]
        raw=member(folder,DATES[i],"gamestate")
        require(sha(raw)==item["member"] and
                all((int(field(raw,k))&0xffffffff)==point[key] for k,key in
                    ((b"tick","tick"),(b"random_count","count"),(b"random_seed","seed"))),
                "changed state inside checkpoint")
        rows,meta=recorded(folder/f"year{i:02d}.trace",points[i-1])
        require(all(DAYS[i-1]<=r.day<=DAYS[i] for r in rows),"escaped segment")
        intervals.append(dict(days=DAYS[i]-DAYS[i-1],trace=meta,
                              first=[rows[0].day,rows[0].tick,rows[0].count],
                              last=[rows[-1].day,rows[-1].tick,rows[-1].count]))
        trace.extend(rows)
    route=branch(folder,manual=True)
    require(route==probe["route"],"unstable log")
    a,b=(saved[k] for k in DATES[1:])
    returns=len(route)-1
    status="returned" if returns else "continued"
    if not returns and a["target"]!=b["target"]:
        status="target_changed_without_another_arrival"
    if b["phase"]!="active":
        status="same_day_transition"
    return (dict(**probe,start=start,paused=[dict(day=p["day"],tick=p["tick"],count=p["count"],
                  controllers=len(p["ai"]),full=digest(p)) for p in points],segments=intervals,
                  followup=dict(status=status,subsequent=returns,same_target=a["target"]==b["target"],
                                target_before=a["target"],target_after=b["target"])),
            tuple(trace),points[0])


def match_members(a,b,label):
    result={}
    for part in ("gamestate","meta"):
        left=member(LIVE/a,label,part)
        right=member(LIVE/b,label,part)
        match=left==right
        index=None
        if not match:
            index=next((k for k,(x,y) in enumerate(zip(left,right)) if x!=y),min(len(left),len(right)))
        result[part]=dict(equal=match,first_different_byte=index,sizes=[len(left),len(right)])
    return result


def report():
    a,b=TAGS
    x,tx,initial=phase(a)
    y,ty,other=phase(b)
    require(initial==other,"different starts")
    overlap={}
    for k in DATES[1:]:
        l,r=x["states"][k],y["states"][k]
        overlap[k]=dict(members=match_members(a,b,k),fleet_fields={
            field:l.get(field)==r.get(field) for field in sorted(set(l)|set(r)) if field not in ("member","meta")})
    earliest={}
    for day in (831833,831862):
        streams={tag:[v for v in raw if v.day<=day] for tag,raw in ((a,tx),(b,ty))}
        earliest[day]=describe(streams,initial,full=True)
    return dict(plan=sha(PLAN.read_bytes()),history=digest(load(OUTPUT)),runs=[x,y],comparison=overlap,
                same_arrivals=x["route"]==y["route"],prefix=earliest)


if __name__=="__main__":
    print(json.dumps(report(),sort_keys=True,indent=1))
